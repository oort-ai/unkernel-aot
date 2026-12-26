//! Compiles the WebAssembly that unkernel's emulator, kwemu, emits while it runs.
//!
//! kwemu interprets AArch64 programs. For code that runs often, it writes a small
//! module with a single function, `f`, and asks its host to compile it. This crate
//! does that, for the host's processor, with Cranelift. It is not a WebAssembly
//! engine: it knows modules of that one shape, and has no tables, instances or
//! linking.
//!
//! The modules come out of the guest's memory, so they are **not trusted**. Each
//! is validated, and the code made from it can read and write the guest's memory
//! and call `Env::call`, and nothing else.
//!
//! ```text
//! (import "env" "memory" (memory 0))
//! (import "env" "table" (table 0 funcref))
//! (func (export "f") (param i64 i64 i64 i64) (result i64) ...)
//! ```

mod module;
mod translate;

use std::fmt;
use std::io;

use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::{Context as FunctionContext, control::ControlPlane};
use cranelift_frontend::FunctionBuilderContext;
use wasmtime_internal_jit_icache_coherence as icache;

/// The largest module that is compiled. kwemu's have up to 32 KiB. It bounds the
/// time and memory that one takes.
pub const MAX_MODULE: usize = 64 << 10;

/// The signature of compiled code: a context, which starts with a `u32` that the
/// caller sets to 0, and the arguments of `f`.
///
/// If the `u32` is not 0 afterwards, the code trapped, and the result means
/// nothing. It is then a [`Trap`], or what [`Env::call`] put there.
///
/// Code that needs the memory at a bounded distance from its first two arguments
/// checks this once. If they are too close to the end, it does nothing, and
/// returns its last argument times 256. To kwemu, whose last argument is a budget
/// of instructions, that says to interpret the block.
pub type Entry = unsafe extern "C" fn(context: *mut u32, i64, i64, i64, i64) -> i64;

/// What `call_indirect` calls: [`Entry`] with the index in the table as the second
/// argument. To trap, it sets the context's `u32`.
pub type Call = unsafe extern "C" fn(context: *mut u32, index: u32, i64, i64, i64, i64) -> i64;

/// What compiled code can reach.
#[derive(Clone, Copy)]
pub struct Env {
    /// The address of the guest's memory, which must not move.
    pub memory: usize,
    /// Its size in bytes, at most 4 GiB.
    pub size: u64,
    pub call: Call,
}

/// Why compiled code stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Trap {
    Unreachable = 1,
    OutOfBounds = 2,
    DivideByZero = 3,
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
    /// Cranelift failed.
    Codegen(String),
    /// The host does not let this process make code.
    Host(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Module(why) => write!(f, "bad module: {why}"),
            Error::Unsupported(what) => write!(f, "not supported: {what}"),
            Error::Codegen(why) => write!(f, "code generation failed: {why}"),
            Error::Host(e) => write!(f, "cannot make code executable: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// A compiled function. Dropping it frees the code.
pub struct Code(memmap2::Mmap);

impl Code {
    /// Writes the code to pages of its own. They are never writable and executable
    /// at the same time.
    fn new(code: &[u8]) -> io::Result<Self> {
        let mut map = memmap2::MmapMut::map_anon(code.len())?;
        map[..code.len()].copy_from_slice(code);
        // SAFETY: the range is mapped.
        unsafe { icache::clear_cache(map.as_ptr().cast(), code.len()) }.map_err(io::Error::other)?;
        let map = map.make_exec()?;
        // The code runs on another thread than this one.
        icache::pipeline_flush_mt().map_err(io::Error::other)?;
        Ok(Self(map))
    }

    /// To call it, the memory and the function of the compiler's [`Env`] have to be
    /// there still, and so does this `Code`, until it returns.
    pub fn entry(&self) -> Entry {
        // SAFETY: that is what `Compiler::compile` puts at the start.
        unsafe { std::mem::transmute::<*const u8, Entry>(self.0.as_ptr()) }
    }

    /// The host's memory that it takes.
    pub fn size(&self) -> usize {
        self.0.len().next_multiple_of(4096)
    }
}

/// Compiles modules, one after the other.
pub struct Compiler {
    env: Env,
    isa: OwnedTargetIsa,
    function: FunctionContext,
    builder: FunctionBuilderContext,
}

impl Compiler {
    /// Fails if the host's processor is not supported, or if the host does not let
    /// this process make code.
    pub fn new(env: Env) -> Result<Self, Error> {
        assert!(env.size <= 1 << 32);
        if cfg!(target_endian = "big") {
            return Err(Error::Unsupported("big-endian processors".into()));
        }
        let mut flags = settings::builder();
        for (name, value) in [
            // Code has to be there soon more than it has to be fast. Optimising
            // takes twice as long, and gained nothing.
            ("opt_level", "none"),
            // As `f` calls back into the kernel, on a stack with a guard page, which
            // large frames must not skip.
            ("enable_probestack", "true"),
            ("probestack_strategy", "inline"),
            ("unwind_info", "false"),
            ("enable_verifier", if cfg!(debug_assertions) { "true" } else { "false" }),
        ] {
            flags.set(name, value).map_err(|e| Error::Codegen(format!("{name}: {e}")))?;
        }
        let isa = cranelift_native::builder()
            .map_err(|e| Error::Unsupported(e.to_string()))?
            .finish(settings::Flags::new(flags))
            .map_err(|e| Error::Codegen(e.to_string()))?;
        Code::new(&[0]).map_err(Error::Host)?;
        Ok(Self { env, isa, function: FunctionContext::new(), builder: FunctionBuilderContext::new() })
    }

    pub fn compile(&mut self, module: &[u8]) -> Result<Code, Error> {
        let body = module::parse(module)?;
        self.function.clear();
        // An error or a panic can leave it half used.
        self.builder = FunctionBuilderContext::new();
        translate::translate(&mut self.function.func, &mut self.builder, &*self.isa, &self.env, &body)?;
        let code = self
            .function
            .compile(&*self.isa, &mut ControlPlane::default())
            .map_err(|e| Error::Codegen(format!("{:?}", e.inner)))?;
        // Such as calls of functions that stand in for missing instructions.
        if !code.buffer.relocs().is_empty() {
            return Err(Error::Unsupported("an instruction that this processor does not have".into()));
        }
        Code::new(code.code_buffer()).map_err(Error::Host)
    }
}

#[cfg(test)]
mod tests;
