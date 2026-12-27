//! Compiles the WebAssembly that unkernel's emulator, kwemu, emits while it runs.
//!
//! kwemu interprets AArch64 programs. For code that runs often, it writes a small
//! module with a single function, `f`, and asks its host to compile it. This crate
//! does that, for the host's processor, in one pass and in microseconds. It is not a
//! WebAssembly engine: it knows modules of that one shape, and has no tables,
//! instances or linking.
//!
//! The modules come out of the guest's memory, so they are **not trusted**. Each
//! is validated, and the code made from it can read and write the guest's memory
//! call `Env::call`, and jump to the code in `Env::links`, and nothing else.
//!
//! ```text
//! (import "env" "memory" (memory 0))
//! (import "env" "table" (table 0 funcref))
//! (func (export "f") (param i64 i64 i64 i64) (result i64) ...)
//! ```
//!
//! They call functions of the table, or end by doing so. If such a function is compiled
//! as well, [`Links`] has it, and the code jumps there.

#[cfg(target_arch = "aarch64")]
#[path = "a64.rs"]
mod arch;
#[cfg(target_arch = "x86_64")]
#[path = "x64.rs"]
mod arch;
mod arena;
mod compile;
#[cfg(feature = "direct")]
pub mod direct;
mod module;
mod ops;

use std::fmt;
use std::io;
use std::sync::Arc;

use arena::{Arena, Region};

/// The largest module that is compiled. kwemu's have up to 32 KiB. It bounds the
/// time and memory that one takes.
pub const MAX_MODULE: usize = 64 << 10;

/// The signature of compiled code: a context, and the arguments of `f`.
///
/// The context starts with a `u32` that the caller sets to 0. If it is not 0 afterwards,
/// the code trapped, and the result means nothing. It is then a [`Trap`], or what
/// [`Env::call`] put there.
///
/// Code that needs the memory at a bounded distance from its first two arguments
/// checks this once. If they are too close to the end, it does nothing, and
/// returns its last argument times 256. To kwemu, whose last argument is a budget
/// of instructions, that says to interpret the block.
pub type Entry = unsafe extern "C" fn(context: *mut u32, i64, i64, i64, i64) -> i64;

/// What `call_indirect` calls: [`Entry`] with the index in the table as the second
/// argument. To trap, it sets the context's `u32`.
pub type Call = unsafe extern "C" fn(context: *mut u32, index: u32, i64, i64, i64, i64) -> i64;

/// Compiled code that other code can jump to, with `return_call_indirect`. That goes
/// through [`Env::call`] for all other functions of the table.
#[derive(Clone, Copy)]
pub struct Links {
    /// The address of an array of pointers. Each is null, or points to something that
    /// starts with an [`Entry`]. They can change while no compiled code runs, or in what
    /// it calls.
    ///
    /// Code that jumps writes the pointer 8 bytes into its context, so that the caller
    /// can tell what is running. The caller puts the one of the code that it calls there.
    pub code: usize,
    /// The index in the table of the first one.
    pub first: u32,
    pub count: u32,
    /// The address of a `u64` that is not 0, and has another value than ever before each time
    /// that one of those pointers changes, and that kwemu replaces a block that is in
    /// `linked`. Only code of `direct` uses it, for `direct::links`, and also changes it.
    pub epoch: usize,
    /// The address of 32,768 `u64`, one for each of kwemu's blocks. The index is the block's
    /// address in units of 8 bytes, modulo their number. Such code writes the epoch there
    /// when it makes a link to the block.
    pub linked: usize,
}

/// What compiled code can reach.
#[derive(Clone, Copy)]
pub struct Env {
    /// The address of the guest's memory, which must not move.
    pub memory: usize,
    /// Its size in bytes, at most 4 GiB.
    pub size: u64,
    /// Whether other threads use it, too. Modules say themselves where that matters.
    pub threads: bool,
    pub call: Call,
    pub links: Links,
}

/// Why compiled code stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Trap {
    Unreachable = 1,
    /// Also of an atomic access whose address is not a multiple of its size.
    OutOfBounds = 2,
    DivideByZero = 3,
    /// Of a division, or because a float does not fit in an integer.
    Overflow = 4,
}

impl Trap {
    pub const ALL: [Trap; 4] = [Trap::Unreachable, Trap::OutOfBounds, Trap::DivideByZero, Trap::Overflow];

    /// From a context's `u32`.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|trap| *trap as u32 == code)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The module is not valid, or not of the shape that kwemu emits.
    Module(String),
    /// It uses this, which is not supported.
    Unsupported(String),
    /// There is no room for it until other code is dropped.
    Full,
    /// The host does not let this process make code.
    Host(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Module(why) => write!(f, "bad module: {why}"),
            Error::Unsupported(what) => write!(f, "not supported: {what}"),
            Error::Full => write!(f, "no room for more code"),
            Error::Host(e) => write!(f, "cannot make code executable: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// How much code of one compiler there can be at a time. The host only provides what
/// is used.
pub const MAX_CODE: usize = 32 << 20;

/// A compiled function. Dropping it frees the code.
pub struct Code {
    region: Region,
    entry: usize,
}

impl Code {
    /// To call it, what the compiler's [`Env`] names has to be there still, and so does
    /// this `Code`, until it returns or jumps to another one.
    ///
    /// Only the thread that the [`Compiler`] is used on may call it: others need not
    /// see the code yet, and some hosts cannot run any while one compiles.
    pub fn entry(&self) -> Entry {
        // SAFETY: that is what `Compiler::compile` puts there.
        unsafe { std::mem::transmute::<*const u8, Entry>(self.region.start().add(self.entry)) }
    }

    /// The host's memory that it takes.
    pub fn size(&self) -> usize {
        self.region.size()
    }
}

/// What modules can use beyond the instructions that every processor can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features {
    /// Vectors of 128 bits. On x86-64 that takes AVX2.
    pub vectors: bool,
    /// Vectors that are multiplied and added, and rounded once: `relaxed_madd` and
    /// `relaxed_nmadd`.
    pub multiply_add: bool,
}

/// Compiles modules, one after the other.
pub struct Compiler {
    env: Env,
    arena: Arc<Arena>,
    reader: module::Reader,
    compiler: compile::Compiler,
    #[cfg(feature = "direct")]
    direct: Option<Direct>,
}

/// What code of `direct` needs, and what makes it.
#[cfg(feature = "direct")]
struct Direct {
    asm: arch::Asm,
    shared: arch::direct::Shared,
    _code: Region,
    _links: Box<[direct::links::Link]>,
}

impl Compiler {
    /// Fails if the host does not let this process make code.
    pub fn new(env: Env) -> Result<Self, Error> {
        assert!(env.size <= 1 << 32);
        let arena = Arena::new(MAX_CODE).map_err(Error::Host)?;
        let compiler = compile::Compiler::new(arch::Features::detect());
        Ok(Self {
            env,
            arena,
            reader: module::Reader::default(),
            compiler,
            #[cfg(feature = "direct")]
            direct: None,
        })
    }

    /// What this processor has. Modules that need more are [`Error::Unsupported`].
    pub fn features(&self) -> Features {
        self.compiler.features()
    }

    pub fn compile(&mut self, module: &[u8]) -> Result<Code, Error> {
        self.reader.read(module, &mut self.compiler.scan)?;
        let (code, entry) = self.compiler.compile(&self.env)?;
        let region = self.arena.add(code).map_err(Error::Host)?.ok_or(Error::Full)?;
        Ok(Code { region, entry })
    }

    /// Compiles the guest's code itself: see `direct`. Also returns where to enter the
    /// result from other code of this kind, and how many instructions it has.
    #[cfg(feature = "direct")]
    pub fn compile_direct(
        &mut self,
        memory: direct::Read,
        request: &direct::Request,
    ) -> Result<(Code, usize, usize), direct::Refusal> {
        use direct::{Refusal, layout};
        let blocks = direct::read_blocks(memory, request)?;
        let irq = direct::irq_pending(memory, request.cpu)?;
        let uses =
            |f: fn(&direct::decode::Inst) -> bool| blocks.iter().any(|b| b.code.iter().any(|at| f(&at.inst)));
        let vectors = self.compiler.features();
        if uses(|inst| inst.is_vector()) && !(vectors.vectors && vectors.multiply_add) {
            return Err(Refusal::Host);
        }
        let host = arch::Features::detect();
        if let Some(at) = blocks.iter().flat_map(|b| &b.code).find(|at| !host.has(&at.inst)) {
            return Err(Refusal::Instruction(at.raw));
        }
        if !arch::direct::ANY_FLOAT_MODE
            && uses(|inst| inst.is_float())
            && direct::is_unusual(memory, request.regs)
        {
            return Err(Refusal::Request);
        }
        let direct = match &mut self.direct {
            Some(direct) => direct,
            None => {
                if !host.direct() {
                    return Err(Refusal::Host);
                }
                let end = request.cpu.checked_add(layout::cpu::END).ok_or(Refusal::Request)?;
                if end > i32::MAX as u32 || u64::from(end.max(irq)) + 4096 > self.env.size {
                    return Err(Refusal::Request);
                }
                let mut asm = arch::Asm::new(host);
                let links = direct::links::table();
                let shared =
                    arch::direct::shared(&mut asm, &self.env, request.cpu, irq, links.as_ptr() as usize);
                let code = asm.finish().map_err(|_| Refusal::Host)?;
                let region = self.arena.add(code).ok().flatten().ok_or(Refusal::Host)?;
                let shared = shared.at(region.start() as usize);
                self.direct.insert(Direct { asm, shared, _code: region, _links: links })
            }
        };
        let is_low = blocks.iter().all(|b| i32::try_from(b.address).is_ok());
        if direct.shared.cpu != request.cpu || direct.shared.irq != irq || irq > i32::MAX as u32 || !is_low {
            return Err(Refusal::Request);
        }
        let fast = arch::direct::Direct::compile(
            &mut direct.asm,
            &self.env,
            direct.shared,
            &blocks,
            request.interpret,
        )
        .map_err(|_| Refusal::Host)?;
        let code = direct.asm.finish().map_err(|_| Refusal::Host)?;
        let region = self.arena.add(code).ok().flatten().ok_or(Refusal::Host)?;
        let fast = region.start() as usize + fast;
        let length = blocks.iter().map(|b| b.code.len()).sum();
        Ok((Code { region, entry: 0 }, fast, length))
    }
}

#[cfg(test)]
mod tests;
