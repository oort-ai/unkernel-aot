//! Runs guest code that was compiled for this host.
//!
//! The kernel's emulator, kwemu, interprets AArch64 programs. For a block of code
//! that runs often, it emits a WebAssembly module, and asks the host to compile it
//! into one of [`COUNT`] slots. How is the business of a [`Compiler`]; this is what
//! calls the result, and what the result calls. While a slot has no code, the kernel's
//! own function in it runs, which makes kwemu interpret the block.

use std::any::Any;
use std::cell::Cell;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::kernel::{Imports, Instance};
use crate::{Host, Memory, Trap};

include!(concat!(env!("OUT_DIR"), "/jit_slots.rs"));

/// Compiled code: a function of a context and the four arguments of the module's
/// function.
///
/// The context starts with a `u32`, which is 0. If the code has to stop, it writes a
/// code of [`trap_of`] there and returns. Code can go on in that of another slot, as
/// [`Links`] says.
pub type Entry = unsafe extern "C" fn(context: *mut u32, i64, i64, i64, i64) -> i64;

/// Calls the function at an index of the kernel's table. If the `u32` at the
/// context's address is not 0 after that, the code that called has to return at
/// once.
pub type Call = unsafe extern "C" fn(context: *mut u32, index: u32, i64, i64, i64, i64) -> i64;

/// Where compiled code finds that of other slots, to jump to it. Before that, it writes
/// the pointer 8 bytes into the context.
#[derive(Clone, Copy)]
pub struct Links {
    /// The address of [`COUNT`] pointers. Each is null, or points to an [`Entry`].
    /// They only change in calls of [`Env::call`].
    pub code: usize,
    /// The index of the first one in the kernel's table.
    pub first: u32,
    pub count: u32,
    /// The address of a `u64` that is never 0, and another number each time that one of the
    /// pointers changes, or that kwemu replaces a block that is in `linked`. Compiled code may
    /// add 1 as well.
    pub epoch: usize,
    /// The address of [`Links::BLOCKS`] of `u64`, one for each of kwemu's blocks, at the
    /// block's address in units of 8 bytes, modulo their number. Compiled code writes the
    /// epoch there when it keeps something about the block.
    pub linked: usize,
}

impl Links {
    pub const BLOCKS: usize = 1 << 15;
}

/// What compiled code uses. It stays valid until the kernel is dropped.
#[derive(Clone, Copy)]
pub struct Env {
    /// The address of the guest's memory.
    pub memory: usize,
    pub size: usize,
    pub call: Call,
    pub links: Links,
}

/// The largest module that a [`Compiler`] is asked for. kwemu's have up to 32 KiB.
pub const MAX_MODULE: usize = 64 << 10;

pub trait Compiler {
    /// Takes a module that kwemu emitted. It comes from the guest's memory: do not
    /// trust it. `None` refuses it, and kwemu then goes on without, for a while.
    fn compile(&mut self, module: &[u8]) -> Option<Code>;

    fn features(&self) -> Features {
        Features::default()
    }

    /// It is the same one for all processors of a machine.
    fn known(&self) -> Arc<Known> {
        Arc::default()
    }

    /// Compiles the guest's code itself, before kwemu makes a module of it. Also returns
    /// how many instructions that is. `None` makes kwemu emit the module.
    fn compile_directly(&mut self, _memory: Memory<'_>, _blocks: Blocks) -> Option<(Code, usize)> {
        None
    }

    /// This block has run often enough to be compiled.
    fn is_hot(&mut self, _block: Fingerprint) {}

    /// How many instructions have to run in a block that is new to kwemu before it is
    /// compiled: at least 1. Usually that is `usual`. `block` takes a moment to find out.
    fn countdown(&mut self, _block: &dyn Fn() -> Option<Fingerprint>, usual: u32) -> u32 {
        usual
    }
}

/// Says which block of a guest's code it is, by its instructions and their address. In another
/// machine, the same code at the same address has the same. So may other code, but only by
/// accident, or if a guest wants that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub u64);

/// What kwemu is about to make a module of: addresses of its own state. As they come
/// from the guest's memory, so does all that is there: do not trust it.
#[derive(Clone, Copy, Debug)]
pub struct Blocks {
    pub cpu: u32,
    pub block: u32,
    /// Or 0.
    pub region: u32,
    /// See [`INTERPRET`].
    pub interpret: u32,
    /// The registers of the program that ran last, or 0. It is probably the one that this
    /// is for, but that is not certain.
    pub regs: u32,
}

/// What a compiler can do beyond the instructions that kwemu always uses. It makes
/// better code with these.
#[derive(Clone, Copy, Debug, Default)]
pub struct Features {
    /// Vectors of 128 bits.
    pub vectors: bool,
    /// `relaxed_madd` and `relaxed_nmadd`, if they round once.
    pub multiply_add: bool,
    /// [`Compiler::compile_directly`] takes most code, so compiling costs little.
    pub direct: bool,
}

/// Which code was compiled before, on any processor of a machine and in any program.
///
/// Each processor counts for itself how much runs in a block, and starts again for each
/// program that has the same code at another address. That takes far longer than to compile
/// it. So blocks that are in here have to do less. It is only a hint: a block can also be
/// forgotten, or taken for another one.
pub struct Known {
    hashes: Box<[AtomicU64]>,
    /// How many blocks it had when they were decoded.
    found: AtomicUsize,
}

impl Known {
    /// Each block has one place. The most that a processor has compiled is 16,384.
    pub const SIZE: usize = 1 << 14;

    fn place(&self, hash: u64) -> &AtomicU64 {
        &self.hashes[hash as usize % Self::SIZE]
    }

    fn add(&self, hash: u64) {
        self.place(hash).store(hash, Ordering::Relaxed);
    }

    /// What it has, for [`restore`](Self::restore).
    pub fn save(&self) -> Vec<u64> {
        self.hashes.iter().map(|hash| hash.load(Ordering::Relaxed)).filter(|hash| *hash != 0).collect()
    }

    pub fn restore(&self, saved: &[u64]) {
        saved.iter().for_each(|hash| self.add(*hash));
    }

    fn has(&self, hash: u64) -> bool {
        let has = self.place(hash).load(Ordering::Relaxed) == hash;
        if has {
            self.found.fetch_add(1, Ordering::Relaxed);
        }
        has
    }

    /// How many blocks had less to do because of this.
    pub fn found(&self) -> usize {
        self.found.load(Ordering::Relaxed)
    }
}

impl Default for Known {
    fn default() -> Self {
        // 0 is an empty place.
        let hashes = std::iter::repeat_with(|| AtomicU64::new(0)).take(Self::SIZE).collect();
        Self { hashes, found: AtomicUsize::new(0) }
    }
}

impl fmt::Debug for Known {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Known({} found)", self.found())
    }
}

/// The code of a module.
pub struct Code {
    entry: Entry,
    direct: usize,
    owner: Box<dyn Any>,
}

impl Code {
    /// The kernel drops `owner` when it does not need the code any more.
    ///
    /// # Safety
    ///
    /// Until `owner` is dropped, `entry` must be a function that is sound to call
    /// with any arguments, on the kernel's thread, while what the [`Env`] names is
    /// valid.
    pub unsafe fn new(entry: Entry, owner: Box<dyn Any>) -> Self {
        Self { entry, direct: 0, owner }
    }

    /// Another way to enter it, that only the compiler's code knows.
    pub fn with_direct(self, direct: usize) -> Self {
        Self { direct, ..self }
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

/// Code in use. Compiled code knows that this starts with the entry.
#[repr(C)]
pub struct Slot {
    entry: Entry,
    /// Compiled code knows that this comes next.
    direct: usize,
    /// The calls out of it that have not returned. A task can sleep in one, while others
    /// go on, and kwemu gives the slot to other code.
    calls: Cell<u32>,
    _owner: Box<dyn Any>,
}

pub(crate) struct Jit {
    /// Until the kernel asks.
    compiler: Option<Option<Box<dyn Compiler>>>,
    /// In the order of the kernel's table. `None` is a null pointer to compiled code.
    slots: Box<[Option<Box<Slot>>; COUNT]>,
    /// Made before kwemu says where it goes.
    pending: Option<Code>,
    /// The registers of what ran last.
    regs: u32,
    /// See [`Links::epoch`]. Compiled code reads it, so it must not move.
    epoch: Box<Epoch>,
    /// See [`Links::linked`].
    linked: Box<[Cell<u64>]>,
    /// When to compile.
    hot: Hot,
    known: Arc<Known>,
    /// Of the blocks that are being compiled.
    hashes: Vec<u64>,
    /// Out of use, but some call has not returned, or had not when we last looked.
    /// They are freed at the latest with the kernel, after all tasks: a task that is
    /// abandoned in a call never returns from it.
    #[allow(clippy::vec_box)] // They must not move.
    retired: Vec<Box<Slot>>,
}

/// What a block has to do before it is compiled. kwemu's own numbers are for engines
/// like V8, where a module costs far more than it does here.
#[derive(Clone, Copy)]
struct Hot {
    /// How many instructions run in it.
    instructions: u32,
    /// How often another region goes on in it, for each KiB of that one's module, before
    /// it becomes a part of that, too.
    exits: u32,
}

impl Hot {
    const KWEMU: u32 = 1 << 17;
    const MODULES: Self = Self { instructions: 1 << 16, exits: 1 << 14 };
    const DIRECT: Self = Self { instructions: 1 << 14, exits: 1 << 13 };
    /// What is [`Known`] has to run this part of the instructions.
    const KNOWN: u32 = 8;
}

/// Alone in its cache line, as all code reads it all the time.
#[repr(align(64))]
struct Epoch(Cell<u64>);

impl Default for Jit {
    fn default() -> Self {
        Self {
            compiler: None,
            slots: Box::new([const { None }; COUNT]),
            pending: None,
            regs: 0,
            epoch: Box::new(Epoch(Cell::new(1))),
            linked: (0..Links::BLOCKS).map(|_| Cell::new(0)).collect(),
            hot: Hot::MODULES,
            known: Arc::default(),
            hashes: Vec::new(),
            retired: Vec::new(),
        }
    }
}

impl Jit {
    /// What compiled code keeps about blocks is not right any more.
    fn changed(&self) {
        self.epoch.0.set(self.epoch.0.get() + 1);
    }

    fn replace(&mut self, index: usize, slot: Option<Box<Slot>>) {
        self.changed();
        self.retired.retain(|slot| slot.calls.get() > 0);
        self.retired
            .extend(std::mem::replace(&mut self.slots[index], slot).filter(|slot| slot.calls.get() > 0));
    }
}

/// Where that number of [`Hot`] is in kwemu's state.
const INSTRUCTIONS: usize = 9_292_116;

/// The index of the first slot in the kernel's table, where the last function is.
const FIRST_SLOT: u32 = SUM - (FIRST + COUNT as u32 - 1);

/// The index in `Jit::slots`, from one in the kernel's table.
fn slot_index(slot: i32) -> Option<usize> {
    (slot as u32).checked_sub(FIRST_SLOT).map(|i| i as usize).filter(|i| *i < COUNT)
}

/// Of the instructions of a block that kwemu has decoded. Where they are does not
/// matter, as that is another place in each program.
fn hash(memory: Memory<'_>, cpu: u32, block: u32) -> Option<u64> {
    const OPS: u64 = 2_525_456;
    const MAX_LENGTH: usize = 64;
    let read = |at: u32, offset: u32| memory.read_u64(at.wrapping_add(offset) as usize).ok();
    // Its first operation, how many it has, and how many instructions.
    let block = read(block, 32)?;
    let (op, ops, length) = (block & 0xffff_ffff, block >> 32 & 0xffff, (block >> 48) as usize);
    // Operations are numbered. From one number on, the places for them are used again.
    let first_kept = read(cpu, 144)?;
    let index = match op.checked_sub(first_kept) {
        Some(kept) => first_kept.wrapping_add(kept & read(cpu, 168)?),
        None => op,
    };
    // Each has 16 bytes. The instructions come after those of the block.
    let at = u64::from(cpu) + OPS + index.checked_add(ops).filter(|i| *i < 1 << 28)? * 16;
    let mut code = [0; 4 * MAX_LENGTH];
    let code = code.get_mut(..4 * length)?;
    memory.read(usize::try_from(at).ok()?, code).ok()?;
    let mut hash = length as u64;
    for word in code.chunks(4) {
        let word = u32::from_le_bytes(word.try_into().unwrap());
        hash = (hash.rotate_left(5) ^ u64::from(word)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    // The upper bits are the better ones, and 0 stands for none.
    Some((hash ^ hash >> 32).max(1))
}

/// The same with where they are in the program, for other machines.
fn fingerprint(memory: Memory<'_>, cpu: u32, block: u32) -> Option<Fingerprint> {
    let pc = memory.read_u64(block as usize).ok()?;
    Some(Fingerprint(hash(memory, cpu, block)?.rotate_left(1) ^ pc))
}

/// The imports of kwemu.
impl Host {
    pub(crate) fn jit_caps(&mut self) -> i32 {
        const AVAILABLE: i32 = 1;
        // The memory has 32-bit addresses. That is not a wish: the kernel is built so.
        const MEMORY32: i32 = 2;
        // Several threads use the memory.
        const SHARED: i32 = 8;
        const TABLE: i32 = 16;
        const VECTORS: i32 = 32;
        const MULTIPLY_ADD: i32 = 64;
        const TAIL_CALLS: i32 = 128;
        // Blocks jump to others, with those.
        const CHAINS: i32 = 512;
        // There are some more, which we do not have.

        let links = Links {
            code: self.jit.slots.as_ptr() as usize,
            first: FIRST_SLOT,
            count: COUNT as u32,
            epoch: self.jit.epoch.0.as_ptr() as usize,
            linked: self.jit.linked.as_ptr() as usize,
        };
        let env = Env { memory: self.memory.address(), size: self.memory.len(), call: call::<Host>, links };
        let calls = &mut self.calls;
        let compiler = self.jit.compiler.get_or_insert_with(|| calls.jit(env));
        let Some(compiler) = compiler else { return 0 };
        let Features { vectors, multiply_add, direct } = compiler.features();
        self.jit.known = compiler.known();
        self.jit.hot = if direct { Hot::DIRECT } else { Hot::MODULES };
        let mut caps = AVAILABLE | MEMORY32 | TABLE | TAIL_CALLS | CHAINS;
        if cfg!(feature = "smp") {
            caps |= SHARED;
        }
        if vectors {
            caps |= VECTORS;
        }
        if vectors && multiply_add {
            caps |= MULTIPLY_ADD;
        }
        caps
    }

    /// Returns -1 if there will be no code. A positive number would say how slow compiling
    /// is, for kwemu to change what [`set_hot`](Self::set_hot) wrote.
    pub(crate) fn jit_compile(&mut self, module: i64, len: i64, slot: i32) -> i32 {
        let pending = self.jit.pending.take();
        let code = || {
            if let Some(code) = pending {
                return Some((slot_index(slot)?, code));
            }
            let compiler = self.jit.compiler.as_mut()?.as_mut()?;
            let (at, len) = (usize::try_from(module).ok()?, usize::try_from(len).ok()?);
            if len > MAX_MODULE {
                return None;
            }
            let module = self.memory.read_vec(at, len).ok()?;
            Some((slot_index(slot)?, compiler.compile(&module)?))
        };
        match { code }() {
            Some((index, Code { entry, direct, owner })) => {
                self.jit.hashes.drain(..).for_each(|hash| self.jit.known.add(hash));
                self.jit.replace(
                    index,
                    Some(Box::new(Slot { entry, direct, calls: Cell::new(0), _owner: owner })),
                );
                0
            }
            None => -1,
        }
    }

    /// Instead of kwemu's `emitModule`: whether it is done. If so, `result` is the size of
    /// the module, and that there was no error.
    pub(crate) fn jit_direct(&mut self, result: i64, cpu: i64, block: i64, region: i64, limit: i64) -> bool {
        self.jit.changed();
        self.hash_blocks(cpu as u32, block as u32, region as u32);
        self.jit.pending = None;
        if let Some(Some(compiler)) = &mut self.jit.compiler
            && let Some(block) = fingerprint(self.memory, cpu as u32, block as u32)
        {
            compiler.is_hot(block);
        }
        self.jit.pending = self.jit_directly(result, [cpu, block, region], limit);
        self.jit.pending.is_some()
    }

    fn jit_directly(&mut self, result: i64, blocks: [i64; 3], limit: i64) -> Option<Code> {
        // kwemu uses this to tell how large a region may grow. It is about what a module
        // has, of at most 32 KiB.
        const SIZE: usize = 40;
        let [cpu, block, region] = blocks.map(u32::try_from);
        let regs = self.jit.regs;
        let blocks =
            Blocks { cpu: cpu.ok()?, block: block.ok()?, region: region.ok()?, interpret: INTERPRET, regs };
        let compiler = self.jit.compiler.as_mut()?.as_mut()?;
        let (code, length) = compiler.compile_directly(self.memory, blocks)?;
        // The operations of the block, all of which are compiled.
        let ops = self.memory.read_u16(blocks.block as usize + 36).ok()?.into();
        let size = (length * SIZE).min(32 << 10) as u64;
        for (at, value) in [(limit, ops), (result, size)] {
            self.memory.write_u64(at as u32 as usize, value).ok()?;
        }
        self.memory.write_u16(result as u32 as usize + 8, 0).ok()?;
        Some(code)
    }

    /// kwemu has decoded a block. Returns how many instructions have to run in it before it
    /// is compiled.
    pub(crate) fn jit_decoded(&mut self, cpu: i64, block: i64) -> i32 {
        // What was there before may have been compiled.
        if self.jit.linked[block as usize / 8 % Links::BLOCKS].get() == self.jit.epoch.0.get() {
            self.jit.changed();
        }
        self.set_hot(cpu);
        let hot = self.memory.read_u32((cpu as u32 as usize).saturating_add(INSTRUCTIONS)).unwrap_or(0);
        let (cpu, block) = (cpu as u32, block as u32);
        let memory = self.memory;
        match &mut self.jit.compiler {
            // 0 means never, and less is for blocks that are compiled.
            Some(Some(compiler)) if hot != 0 => {
                if hash(memory, cpu, block).is_some_and(|hash| self.jit.known.has(hash)) {
                    hot.div_ceil(Hot::KNOWN) as i32
                } else {
                    // Perhaps it is from other machines.
                    compiler.countdown(&|| fingerprint(memory, cpu, block), hot).clamp(1, hot) as i32
                }
            }
            _ => hot as i32,
        }
    }

    /// Notes what is about to be compiled: a block, or all those of a region.
    fn hash_blocks(&mut self, cpu: u32, block: u32, region: u32) {
        const BLOCKS: u32 = 674_064;
        const BLOCK_SIZE: u32 = 56;
        const MAX_MEMBERS: u32 = 16;
        let mut hashes = std::mem::take(&mut self.jit.hashes);
        hashes.clear();
        hashes.extend(hash(self.memory, cpu, block));
        if region != 0 {
            let read = |offset: u32| self.memory.read_u32(region.wrapping_add(offset) as usize).ok();
            for i in 0..read(8).unwrap_or(0).min(MAX_MEMBERS) {
                let member = read(24 + 4 * i).filter(|i| *i < 1 << 15);
                hashes.extend(
                    member.and_then(|i| hash(self.memory, cpu, cpu.wrapping_add(BLOCKS + i * BLOCK_SIZE))),
                );
            }
        }
        self.jit.hashes = hashes;
    }

    #[inline(always)]
    pub(crate) fn jit_entered(&mut self, regs: i64) {
        self.jit.regs = regs as u32;
    }

    /// Says how hot blocks have to be from now on, if kwemu has just started, or a
    /// snapshot did.
    fn set_hot(&mut self, cpu: i64) {
        // There is no other way to change them.
        const EXITS: usize = 9_292_140;
        let at = |offset| cpu as u32 as usize + offset;
        if self.memory.read_u32(at(INSTRUCTIONS)) == Ok(Hot::KWEMU) {
            let Hot { instructions, exits } = self.jit.hot;
            // It is in memory, like what comes next.
            let _ = self.memory.write_u32(at(INSTRUCTIONS), instructions);
            let _ = self.memory.write_u32(at(EXITS), exits);
        }
    }

    pub(crate) fn jit_free(&mut self, slot: i32) {
        if let Some(index) = slot_index(slot) {
            self.jit.replace(index, None);
        }
    }

    /// The code that replaces the kernel's function `f`, if there is any. The slot does
    /// not move, and lives until the next call into the kernel, or longer if it has
    /// calls.
    #[inline(always)]
    pub(crate) fn compiled_code(&self, f: u32) -> Option<NonNull<Slot>> {
        let slot = SUM.wrapping_sub(f).wrapping_sub(FIRST_SLOT);
        self.jit.slots.get(slot as usize)?.as_deref().map(NonNull::from)
    }
}

/// Starts with the `u32` of [`Entry`], and has the pointer of [`Links`] at 8.
#[repr(C)]
struct Context<H: Imports> {
    trap: u32,
    /// What is running.
    slot: NonNull<Slot>,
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
    let mut context = Context { trap: 0, slot, instance, panic: None };
    // SAFETY: the slot is there still, and only `call` can change that, which sees to
    // it that `Jit` keeps the one that is running. `Code::new` promises that the rest is
    // sound. It does not unwind: `call` catches panics. The instance is only used
    // through the context meanwhile.
    let result = unsafe { (slot.as_ref().entry)((&raw mut context).cast(), a, b, c, d) };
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
    // SAFETY: the code of this slot called, and until `calls` is 0 again, it stays.
    let slot = unsafe { context.slot.as_ref() };
    slot.calls.set(slot.calls.get() + 1);
    let result = catch_unwind(AssertUnwindSafe(|| instance.call_slot(index, a, b, c, d)));
    slot.calls.set(slot.calls.get() - 1);
    match result {
        Ok(result) => result,
        Err(panic) => {
            context.trap = PANICKED;
            context.panic = Some(panic);
            0
        }
    }
}
