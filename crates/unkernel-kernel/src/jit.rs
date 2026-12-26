//! Runs guest code that was compiled for this host.
//!
//! The kernel's emulator, kwemu, interprets AArch64 programs. For a block of code
//! that runs often, it emits a WebAssembly module, and asks the host to compile it
//! into one of [`COUNT`] slots. How is the business of a [`Compiler`]; this is what
//! calls the result, and what the result calls.
//!
//! Compiling need not be done when [`Compiler::compile`] returns. Until then, the
//! kernel's own function in the slot runs, which makes kwemu interpret the block.

use std::any::Any;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::ptr::NonNull;
use std::sync::{Arc, OnceLock};

use crate::kernel::{Imports, Instance};
use crate::{Host, Trap};

include!(concat!(env!("OUT_DIR"), "/jit_slots.rs"));

/// Compiled code: a function of a context and the four arguments of the module's
/// function.
///
/// The context starts with a `u32`, which is 0. If the code has to stop, it writes a
/// code of [`trap_of`] there and returns.
pub type Entry = unsafe extern "C" fn(context: *mut u32, i64, i64, i64, i64) -> i64;

/// Calls the function at an index of the kernel's table. If the `u32` at the
/// context's address is not 0 after that, the code that called has to return at
/// once.
pub type Call = unsafe extern "C" fn(context: *mut u32, index: u32, i64, i64, i64, i64) -> i64;

/// What compiled code uses. It stays valid until the kernel is dropped.
#[derive(Clone, Copy)]
pub struct Env {
    /// The address of the guest's memory.
    pub memory: usize,
    pub size: usize,
    pub call: Call,
}

pub trait Compiler {
    /// Takes a module that kwemu emitted. It comes from the guest's memory: do not
    /// trust it. `None` refuses it, and kwemu then goes on without, for a while.
    fn compile(&mut self, module: &[u8]) -> Option<Arc<Block>>;
}

/// The place for the code of a module.
#[derive(Default)]
pub struct Block(OnceLock<Code>);

struct Code {
    entry: Entry,
    _owner: Box<dyn Any + Send + Sync>,
}

impl Block {
    /// Makes the kernel use the code from now on. It stays until the kernel does not
    /// need it any more, and `owner` is dropped after that.
    ///
    /// # Safety
    ///
    /// Until `owner` is dropped, `entry` must be a function that is sound to call
    /// with any arguments, on the kernel's thread, while what the [`Env`] names is
    /// valid.
    pub unsafe fn set(&self, entry: Entry, owner: Box<dyn Any + Send + Sync>) {
        let _ = self.0.set(Code { entry, _owner: owner });
    }
}

/// A trap of compiled code, by the number that it leaves in the context.
fn trap_of(code: u32) -> Trap {
    match code {
        1 => Trap::Unreachable,
        3 => Trap::IntegerDivideByZero,
        4 => Trap::IntegerOverflow,
        _ => Trap::OutOfBoundsMemoryAccess,
    }
}

/// In the context: the function that the code called panicked.
const PANICKED: u32 = u32::MAX;

/// A block in use.
pub struct Slot {
    block: Arc<Block>,
    /// The calls of it that have not returned. A task can sleep in one, while others
    /// go on, and kwemu gives the slot to other code.
    calls: Cell<u32>,
}

pub(crate) struct Jit {
    /// Until the kernel asks.
    compiler: Option<Option<Box<dyn Compiler>>>,
    slots: Box<[Option<Box<Slot>>]>,
    /// Out of use, but some call has not returned, or had not when we last looked.
    /// They are freed at the latest with the kernel, after all tasks: a task that is
    /// abandoned in a call never returns from it.
    #[allow(clippy::vec_box)] // They must not move.
    retired: Vec<Box<Slot>>,
}

impl Default for Jit {
    fn default() -> Self {
        Self { compiler: None, slots: (0..COUNT).map(|_| None).collect(), retired: Vec::new() }
    }
}

impl Jit {
    fn replace(&mut self, index: usize, slot: Option<Box<Slot>>) {
        self.retired.retain(|slot| slot.calls.get() > 0);
        self.retired
            .extend(std::mem::replace(&mut self.slots[index], slot).filter(|slot| slot.calls.get() > 0));
    }
}

/// The index in `Jit::slots`, from one in the kernel's table.
fn slot_index(slot: i32) -> Option<usize> {
    let function = SUM.checked_sub(slot as u32)?;
    function.checked_sub(FIRST).map(|i| i as usize).filter(|i| *i < COUNT)
}

/// The imports of kwemu.
impl Host {
    pub(crate) fn jit_caps(&mut self) -> i32 {
        const AVAILABLE: i32 = 1;
        // The memory has 32-bit addresses. That is not a wish: the kernel is built so.
        const MEMORY32: i32 = 2;
        const TABLE: i32 = 16;
        // Not SIMD, tail calls, and some more, which make better code.

        let env = Env { memory: self.memory.as_ptr() as usize, size: self.memory.len(), call: call::<Host> };
        let calls = &mut self.calls;
        let compiler = self.jit.compiler.get_or_insert_with(|| calls.jit(env));
        if compiler.is_some() { AVAILABLE | MEMORY32 | TABLE } else { 0 }
    }

    /// Returns how slow compiling is, from 0 to 2, or -1 if there will be no code.
    /// kwemu tries more or less hot blocks accordingly.
    pub(crate) fn jit_compile(&mut self, module: i64, len: i64, slot: i32) -> i32 {
        const NORMAL: i32 = 1;
        let block = || {
            let compiler = self.jit.compiler.as_mut()?.as_mut()?;
            let start = usize::try_from(module).ok()?;
            let end = start.checked_add(usize::try_from(len).ok()?)?;
            Some((slot_index(slot)?, compiler.compile(self.memory.get(start..end)?)?))
        };
        match { block }() {
            Some((index, block)) => {
                self.jit.replace(index, Some(Box::new(Slot { block, calls: Cell::new(0) })));
                NORMAL
            }
            None => -1,
        }
    }

    pub(crate) fn jit_free(&mut self, slot: i32) {
        if let Some(index) = slot_index(slot) {
            self.jit.replace(index, None);
        }
    }

    /// The code that replaces the kernel's function `f`, if it is there already. The
    /// slot does not move, and lives until the next call into the kernel, or longer
    /// if it has calls.
    #[inline(always)]
    pub(crate) fn compiled_code(&self, f: u32) -> Option<NonNull<Slot>> {
        let slot = self.jit.slots.get(f.wrapping_sub(FIRST) as usize)?.as_ref()?;
        slot.block.0.get().map(|_| NonNull::from(&**slot))
    }
}

/// Starts with the `u32` of [`Entry`].
#[repr(C)]
struct Context<H: Imports> {
    trap: u32,
    instance: *mut Instance<H>,
    panic: Option<Box<dyn Any + Send>>,
}

/// Calls compiled code. `slot` is from `Host::compiled_code`, just now.
#[inline]
pub(crate) fn enter<H: Imports>(
    instance: &mut Instance<H>,
    slot: NonNull<Slot>,
    [a, b, c, d]: [i64; 4],
) -> i64 {
    let mut context = Context { trap: 0, instance, panic: None };
    // SAFETY: it is there still, and `Jit` keeps it while `calls` is not 0. Once the
    // call returned, nothing uses it.
    let slot = unsafe { slot.as_ref() };
    let Some(code) = slot.block.0.get() else { unreachable!("`compiled_code` saw it") };
    slot.calls.set(slot.calls.get() + 1);
    // SAFETY: `Block::set` promises that this is sound. It does not unwind: `call`
    // catches panics. The instance is only used through the context meanwhile.
    let result = unsafe { (code.entry)((&raw mut context).cast(), a, b, c, d) };
    slot.calls.set(slot.calls.get() - 1);
    if context.trap != 0 {
        stop(context.trap, context.panic.take());
    }
    result
}

#[cold]
fn stop(trap: u32, panic: Option<Box<dyn Any + Send>>) -> ! {
    resume_unwind(panic.unwrap_or_else(|| Box::new(trap_of(trap))))
}

/// A [`Call`]. Compiled code has no information for unwinding, so a panic must not
/// go through it: this passes it on to `enter`.
unsafe extern "C" fn call<H: Imports>(context: *mut u32, index: u32, a: i64, b: i64, c: i64, d: i64) -> i64 {
    // SAFETY: compiled code passes on what `enter` gave it.
    let context = unsafe { &mut *context.cast::<Context<H>>() };
    // SAFETY: `enter` has it borrowed, and does not use it now.
    let instance = unsafe { &mut *context.instance };
    match catch_unwind(AssertUnwindSafe(|| instance.call_slot(index, a, b, c, d))) {
        Ok(result) => result,
        Err(panic) => {
            context.trap = PANICKED;
            context.panic = Some(panic);
            0
        }
    }
}
