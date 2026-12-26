//! Compiles guest code on a thread beside the machine's.
//!
//! Compiling a block takes milliseconds, and hundreds get hot in the first second
//! of a program. So the guest goes on, interpreted, and uses the code once it is
//! there.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};

use unkernel_jit::{Code, MAX_MODULE};
use unkernel_kernel::jit::{Block, Compiler, Env};

/// Of the code that a machine has in use. A shell script uses about 2 MiB.
const MAX_CODE: usize = 64 << 20;

/// Modules that wait. kwemu has 1024 slots, and each can only wait for one.
const MAX_QUEUE: usize = 1024;

/// Compiling is recursive in places.
const STACK_SIZE: usize = 8 << 20;

/// The machine's end of the thread. Dropping it ends that, but does not wait for
/// it: the thread uses nothing of the machine's.
pub struct Jit(Arc<Shared>);

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    counts: Arc<Counts>,
}

#[derive(Default)]
struct Queue {
    /// Without a strong reference, the slot is in other use by now.
    jobs: VecDeque<(Vec<u8>, Weak<Block>)>,
    closed: bool,
}

/// What a machine's JIT did.
#[derive(Debug, Default)]
pub struct Counts {
    pub compiled: AtomicUsize,
    pub failed: AtomicUsize,
    /// Of the code in use.
    pub bytes: AtomicUsize,
}

/// Code that is in use.
struct InUse {
    code: Code,
    counts: Arc<Counts>,
}

impl Drop for InUse {
    fn drop(&mut self) {
        self.counts.bytes.fetch_sub(self.code.size(), Ordering::Relaxed);
    }
}

/// Gives a machine a compiler.
pub type Start = fn(Env, Arc<Counts>) -> Option<Box<dyn Compiler>>;

/// The [`Start`] of [`Jit`]. `None` if this host cannot have one: its processor is
/// not supported, or it forbids making code.
pub fn start(env: Env, counts: Arc<Counts>) -> Option<Box<dyn Compiler>> {
    let env = unkernel_jit::Env { memory: env.memory, size: env.size as u64, call: env.call };
    let compiler = unkernel_jit::Compiler::new(env).ok()?;
    let shared = Arc::new(Shared { counts, ..Shared::default() });
    let for_thread = shared.clone();
    std::thread::Builder::new()
        .name("unkernel-jit".into())
        .stack_size(STACK_SIZE)
        .spawn(move || for_thread.work(compiler))
        .ok()?;
    Some(Box::new(Jit(shared)))
}

impl Drop for Jit {
    fn drop(&mut self) {
        self.0.queue().closed = true;
        self.0.wake.notify_one();
    }
}

impl Compiler for Jit {
    fn compile(&mut self, module: &[u8]) -> Option<Arc<Block>> {
        if module.len() > MAX_MODULE || self.0.counts.bytes.load(Ordering::Relaxed) > MAX_CODE {
            return None;
        }
        let block = Arc::new(Block::default());
        let mut queue = self.0.queue();
        if queue.jobs.len() >= MAX_QUEUE {
            queue.jobs.retain(|(_, block)| block.strong_count() > 0);
        }
        queue.jobs.push_back((module.to_vec(), Arc::downgrade(&block)));
        self.0.wake.notify_one();
        Some(block)
    }
}

impl Shared {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn work(&self, mut compiler: unkernel_jit::Compiler) {
        loop {
            let mut queue = self.queue();
            let (module, block) = loop {
                if queue.closed {
                    return;
                }
                match queue.jobs.pop_front() {
                    Some(job) => break job,
                    None => queue = self.wake.wait(queue).unwrap_or_else(PoisonError::into_inner),
                }
            };
            drop(queue);
            if block.strong_count() == 0 {
                continue;
            }
            if self.counts.bytes.load(Ordering::Relaxed) > MAX_CODE {
                self.counts.failed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Cranelift panics on its own bugs, which a hostile guest may know. A block
            // without code is interpreted.
            let code = catch_unwind(AssertUnwindSafe(|| compiler.compile(&module)));
            let Ok(Ok(code)) = code else {
                self.counts.failed.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            self.counts.compiled.fetch_add(1, Ordering::Relaxed);
            self.counts.bytes.fetch_add(code.size(), Ordering::Relaxed);
            let entry = code.entry();
            let code = InUse { code, counts: self.counts.clone() };
            let Some(block) = block.upgrade() else { continue };
            // SAFETY: the code only accesses the memory of `env`, within its bounds, and
            // calls its function. It lives as long as `code`.
            unsafe { block.set(entry, Box::new(code)) };
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::time::Duration;

    use unkernel_kernel::jit::{Call, Entry};

    use super::*;
    use crate::{Exit, Machine};

    const LOOP: &str = "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo turns: $i";

    /// Boots a machine that runs `script`, and returns its console and counts.
    fn run(script: &str, jit: bool) -> (String, Arc<Counts>) {
        let console = Arc::new(Mutex::new(Vec::new()));
        let sink = console.clone();
        let mut machine = Machine::builder()
            .jit(jit)
            .timeout(Duration::from_secs(120))
            .console(move |bytes| sink.lock().unwrap().extend_from_slice(bytes))
            .spawn()
            .unwrap();
        machine.write(format!("{script}; poweroff -f\n"));
        assert_eq!(machine.wait(), Exit::Halt(0));
        let console = String::from_utf8_lossy(&console.lock().unwrap()).into_owned();
        (console, machine.shared.jit.clone())
    }

    #[test]
    fn is_used() {
        let (console, counts) = run(LOOP, true);
        assert!(console.contains("turns: 20000"), "{console}");
        assert!(counts.compiled.load(Ordering::Relaxed) > 20, "{counts:?}");
        assert_eq!(counts.failed.load(Ordering::Relaxed), 0, "{counts:?}");
    }

    #[test]
    fn is_off_by_default() {
        let (console, counts) = run(LOOP, false);
        assert!(console.contains("turns: 20000"), "{console}");
        assert_eq!(counts.compiled.load(Ordering::Relaxed), 0, "{counts:?}");
    }

    /// Makes every module this function.
    struct Fake(Entry);

    impl Compiler for Fake {
        fn compile(&mut self, _: &[u8]) -> Option<Arc<Block>> {
            let block = Arc::new(Block::default());
            // SAFETY: the function stays, and only does what `Entry` allows.
            unsafe { block.set(self.0, Box::new(())) };
            Some(block)
        }
    }

    fn exit_with(jit: Start) -> Exit {
        let mut builder = Machine::builder().timeout(Duration::from_secs(120));
        builder.jit = Some(jit);
        let mut machine = builder.spawn().unwrap();
        machine.write(format!("{LOOP}; poweroff -f\n"));
        machine.wait()
    }

    /// What `unkernel_jit::Trap` stands for ends the machine, and not the process.
    #[test]
    fn traps_end_the_machine() {
        unsafe extern "C" fn trap<const CODE: u32>(context: *mut u32, _: i64, _: i64, _: i64, _: i64) -> i64 {
            // SAFETY: it points to the `u32` of the context.
            unsafe { *context = CODE };
            0
        }
        use unkernel_jit::Trap;
        let cases: [(Start, &str); 4] = [
            (|_, _| Some(Box::new(Fake(trap::<{ Trap::Unreachable as u32 }>))), "unreachable"),
            (
                |_, _| Some(Box::new(Fake(trap::<{ Trap::OutOfBounds as u32 }>))),
                "out of bounds memory access",
            ),
            (|_, _| Some(Box::new(Fake(trap::<{ Trap::DivideByZero as u32 }>))), "integer divide by zero"),
            (|_, _| Some(Box::new(Fake(trap::<{ Trap::Overflow as u32 }>))), "integer overflow"),
        ];
        for (jit, why) in cases {
            assert_eq!(exit_with(jit), Exit::Trap(why.into()));
        }
    }

    /// So does one of a function that compiled code calls.
    #[test]
    fn traps_pass_through_compiled_code() {
        static CALL: OnceLock<Call> = OnceLock::new();
        unsafe extern "C" fn entry(context: *mut u32, a: i64, b: i64, c: i64, d: i64) -> i64 {
            // SAFETY: the kernel gave us both.
            unsafe { CALL.get().unwrap()(context, u32::MAX, a, b, c, d) }
        }
        let exit = exit_with(|env, _| {
            let _ = CALL.set(env.call);
            Some(Box::new(Fake(entry)))
        });
        assert_eq!(exit, Exit::Trap("out of bounds table access".into()));
    }

    /// kwemu interprets a block whose code leaves the budget as it was: what code
    /// does whose arguments are too close to the end of the memory.
    #[test]
    fn code_can_decline() {
        unsafe extern "C" fn entry(_: *mut u32, _: i64, _: i64, _: i64, budget: i64) -> i64 {
            budget << 8
        }
        assert_eq!(exit_with(|_, _| Some(Box::new(Fake(entry)))), Exit::Halt(0));
    }
}
