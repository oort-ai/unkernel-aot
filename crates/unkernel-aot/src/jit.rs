//! Compiles guest code, while the guest waits.
//!
//! Compiling a block takes about 0.1 ms, which it makes up for the next few times that
//! it runs. A thread for this would cost more than it saves.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use unkernel_jit::Code;
use unkernel_kernel::MAX_CPUS;
#[cfg(feature = "jit-direct")]
use unkernel_kernel::Memory;
use unkernel_kernel::jit::{self, Compiler, Env, Fingerprint};

use crate::JitProfile;
use crate::profile::Profiler;

const _: () = assert!(jit::MAX_MODULE == unkernel_jit::MAX_MODULE);

/// Makes a machine's code.
pub struct Jit {
    compiler: unkernel_jit::Compiler,
    counts: Arc<Counts>,
    profiler: Option<Profiler>,
}

/// What a machine's JIT did.
#[derive(Debug, Default)]
pub struct Counts {
    pub compiled: AtomicUsize,
    pub failed: AtomicUsize,
    /// Blocks that the profile knew.
    pub expected: AtomicUsize,
    /// Of those compiled, the ones without a module.
    #[cfg(feature = "jit-direct")]
    pub direct: AtomicUsize,
    /// Of the code in use.
    pub bytes: AtomicUsize,
    /// What is likely to be worth it. All processors share this.
    pub known: Arc<jit::Known>,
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
pub type Start = fn(Env, Arc<Counts>, Option<JitProfile>) -> Option<Box<dyn Compiler>>;

/// The [`Start`] of [`Jit`]. `None` if this host cannot have one: it forbids making
/// code.
pub fn start(env: Env, counts: Arc<Counts>, profile: Option<JitProfile>) -> Option<Box<dyn Compiler>> {
    let jit::Links { code, first, count, epoch, linked } = env.links;
    let links = unkernel_jit::Links { code, first, count, epoch, linked };
    let jit::Env { memory, size, call, .. } = env;
    let env = unkernel_jit::Env { memory, size: size as u64, threads: MAX_CPUS > 1, call, links };
    let compiler = unkernel_jit::Compiler::new(env).ok()?;
    let mut jit = Jit { compiler, counts, profiler: None };
    // The sooner, the less kwemu knows about what comes after a block, and belongs to the same
    // code. That matters more for modules.
    let countdown = if jit.features().direct { 1 << 11 } else { 1 << 13 };
    jit.profiler = profile.map(|profile| Profiler::new(profile, countdown));
    Some(Box::new(jit))
}

impl Compiler for Jit {
    fn compile(&mut self, module: &[u8]) -> Option<jit::Code> {
        // The guest chooses the modules, so one that finds a bug must not end more than
        // this. The compiler starts anew with each.
        let code = catch_unwind(AssertUnwindSafe(|| self.compiler.compile(module)));
        let Ok(Ok(code)) = code else {
            self.counts.failed.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        self.counts.compiled.fetch_add(1, Ordering::Relaxed);
        self.counts.bytes.fetch_add(code.size(), Ordering::Relaxed);
        let entry = code.entry();
        let code = InUse { code, counts: self.counts.clone() };
        // SAFETY: the code only accesses the memory of `env`, within its bounds, calls its
        // function, and jumps to what its links have. It lives as long as `code`. This is
        // the kernel's thread.
        Some(unsafe { jit::Code::new(entry, Box::new(code)) })
    }

    #[cfg(feature = "jit-direct")]
    fn compile_directly(&mut self, memory: Memory<'_>, blocks: jit::Blocks) -> Option<(jit::Code, usize)> {
        let jit::Blocks { cpu, block, region, interpret, regs } = blocks;
        let request = unkernel_jit::direct::Request { cpu, block, region, interpret, regs };
        // If it has instructions that this does not know, kwemu may know them.
        let read = |at, out: &mut [u8]| memory.read(at as usize, out).is_ok();
        let code = catch_unwind(AssertUnwindSafe(|| self.compiler.compile_direct(&read, &request)));
        let (code, fast, length) = code.ok()?.ok()?;
        self.counts.direct.fetch_add(1, Ordering::Relaxed);
        self.counts.compiled.fetch_add(1, Ordering::Relaxed);
        self.counts.bytes.fetch_add(code.size(), Ordering::Relaxed);
        let entry = code.entry();
        let code = InUse { code, counts: self.counts.clone() };
        // SAFETY: like above.
        Some((unsafe { jit::Code::new(entry, Box::new(code)) }.with_direct(fast), length))
    }

    fn known(&self) -> Arc<jit::Known> {
        self.counts.known.clone()
    }

    fn features(&self) -> jit::Features {
        let unkernel_jit::Features { vectors, multiply_add } = self.compiler.features();
        // Hosts with those have all that it needs.
        let direct = multiply_add && cfg!(feature = "jit-direct");
        jit::Features { vectors, multiply_add, direct }
    }

    fn is_hot(&mut self, block: Fingerprint) {
        if let Some(profiler) = &mut self.profiler {
            profiler.is_hot(block);
        }
    }

    fn countdown(&mut self, block: &dyn Fn() -> Option<Fingerprint>, usual: u32) -> u32 {
        let Some(profiler) = &mut self.profiler else { return usual };
        let countdown = block().map_or(usual, |block| profiler.countdown(block, usual));
        if countdown < usual {
            self.counts.expected.fetch_add(1, Ordering::Relaxed);
        }
        countdown
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    use unkernel_kernel::jit::{Call, Entry};

    use super::*;
    use crate::{Command, Exit, Machine};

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

    /// kwemu uses vectors for these, if we say that we can. There must be none that we
    /// cannot.
    #[test]
    fn floats_are_compiled() {
        let script = "awk 'BEGIN { for (i = 1; i < 20000; i++) s += sin(i) * sqrt(i) / 7; printf \"sum: %.6f\\n\", s }'";
        let expected = (1..20000).map(f64::from).fold(0.0, |s, i| s + i.sin() * i.sqrt() / 7.0);
        let (console, counts) = run(script, true);
        assert!(console.contains(&format!("sum: {expected:.6}")), "{console}");
        assert!(counts.compiled.load(Ordering::Relaxed) > 20, "{counts:?}");
        assert_eq!(counts.failed.load(Ordering::Relaxed), 0, "{counts:?}");
    }

    /// The second `awk` has its code at another address, and is not to wait as long as the
    /// first one until that is compiled. With a path, the shell does not run it itself.
    #[test]
    fn code_is_known_again() {
        let run = |times: u32| {
            let awk = "/bin/awk 'BEGIN { for (i = 0; i < 5000; i++) s += i % 7; print s }'";
            let script = format!("for i in $(seq {times}); do {awk}; done");
            let command = Command::new("sh").args(["-c", &script]).jit(true);
            let mut child = command.timeout(Duration::from_secs(120)).spawn().unwrap();
            assert_eq!(child.wait().unwrap(), 0);
            child.machine.shared.jit.clone()
        };
        let (once, more) = (run(1), run(4));
        assert!(more.known.found() > once.known.found() + 60, "{once:?} {more:?}");
    }

    #[test]
    fn is_off_by_default() {
        let (console, counts) = run(LOOP, false);
        assert!(console.contains("turns: 20000"), "{console}");
        assert_eq!(counts.compiled.load(Ordering::Relaxed), 0, "{counts:?}");
    }

    /// Runs it to its end, and returns its output, and how many blocks the profile knew.
    fn expected(command: &Command) -> (Vec<u8>, usize) {
        let child = command.spawn().unwrap();
        let counts = child.machine.shared.jit.clone();
        let output = child.wait_with_output().unwrap();
        assert!(output.success(), "{output:?}");
        assert_eq!(counts.failed.load(Ordering::Relaxed), 0, "{counts:?}");
        (output.stdout, counts.expected.load(Ordering::Relaxed))
    }

    #[test]
    fn machines_learn_from_others() {
        let profile = JitProfile::new();
        let command = Command::new("sh").args(["-c", LOOP]).timeout(Duration::from_secs(120));
        let command = command.jit(true).fixed_addresses(true);
        let first = expected(&command.clone().jit_profile(&profile));
        assert_eq!(first, (b"turns: 20000\n".to_vec(), 0));
        let (output, known) = expected(&command.clone().jit_profile(&profile));
        assert_eq!(output, first.0);
        assert!(known > 20, "only {known} blocks");
        // Not without it, or with another one.
        assert_eq!(expected(&command), first);
        assert_eq!(expected(&command.jit_profile(&JitProfile::new())), first);
    }

    /// Their programs have the same addresses, which are random.
    #[test]
    fn restored_machines_learn_from_others() {
        let script = format!("echo ready; read x; {LOOP}");
        let command = Command::new("sh").args(["-c", &script]).timeout(Duration::from_secs(120));
        let mut child = command.jit(true).stdin_piped().spawn().unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
        let ready = child.snapshot().unwrap();
        drop(child);

        let command = Command::restore(&ready).stdin("\n").timeout(Duration::from_secs(120));
        let command = command.jit(true).jit_profile(&JitProfile::new());
        let first = expected(&command);
        assert_eq!(first, (b"turns: 20000\n".to_vec(), 0));
        let (output, known) = expected(&command);
        assert_eq!(output, first.0);
        assert!(known > 20, "only {known} blocks");
    }

    /// Makes every module this function.
    struct Fake(Entry);

    impl Compiler for Fake {
        fn compile(&mut self, _: &[u8]) -> Option<jit::Code> {
            // SAFETY: the function stays, and only does what `Entry` allows.
            Some(unsafe { jit::Code::new(self.0, Box::new(())) })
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
            (|_, _, _| Some(Box::new(Fake(trap::<{ Trap::Unreachable as u32 }>))), "unreachable"),
            (
                |_, _, _| Some(Box::new(Fake(trap::<{ Trap::OutOfBounds as u32 }>))),
                "out of bounds memory access",
            ),
            (|_, _, _| Some(Box::new(Fake(trap::<{ Trap::DivideByZero as u32 }>))), "integer divide by zero"),
            (|_, _, _| Some(Box::new(Fake(trap::<{ Trap::Overflow as u32 }>))), "integer overflow"),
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
        let exit = exit_with(|env, _, _| {
            let _ = CALL.set(env.call);
            Some(Box::new(Fake(entry)))
        });
        assert_eq!(exit, Exit::Trap("out of bounds table access".into()));
    }

    /// Compiled code can call itself, without any of the kernel's own functions in between.
    #[test]
    fn code_that_calls_itself_is_a_trap() {
        static LINKS: OnceLock<(Call, u32)> = OnceLock::new();
        /// Calls every slot, and so itself.
        unsafe extern "C" fn entry(context: *mut u32, a: i64, b: i64, c: i64, d: i64) -> i64 {
            let (call, first) = *LINKS.get().unwrap();
            for slot in first..first + 1024 {
                // SAFETY: the kernel gave us these.
                unsafe { call(context, slot, a, b, c, d) };
                // SAFETY: it points to the `u32` of the context.
                if unsafe { *context } != 0 {
                    break;
                }
            }
            0
        }
        let exit = exit_with(|env, _, _| {
            let _ = LINKS.set((env.call, env.links.first));
            Some(Box::new(Fake(entry)))
        });
        assert_eq!(exit, Exit::Trap("call stack exhausted".into()));
    }

    /// kwemu interprets a block whose code leaves the budget as it was: what code
    /// does whose arguments are too close to the end of the memory.
    #[test]
    fn code_can_decline() {
        unsafe extern "C" fn entry(_: *mut u32, _: i64, _: i64, _: i64, budget: i64) -> i64 {
            budget << 8
        }
        assert_eq!(exit_with(|_, _, _| Some(Box::new(Fake(entry)))), Exit::Halt(0));
    }
}

#[cfg(all(test, feature = "jit-direct"))]
mod direct;
