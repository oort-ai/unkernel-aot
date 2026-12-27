//! Kernel tasks as fibers.
//!
//! Linux gives every task a kernel stack. In WebAssembly that is the engine's
//! call stack, which a module cannot switch, so the kernel asks the host:
//! `wasm_switch_to(prev, next, ..)`. Here each task is a stackful coroutine, and
//! all of them run on one thread, under [`run`]. If the guest has several processors,
//! each has a thread, and tasks of its own: one that moves to another starts there on a
//! new stack.

use std::any::Any;
use std::cell::Cell;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use corosensei::stack::{DefaultStack, Stack};
use corosensei::{Coroutine, CoroutineResult, Yielder};
use unkernel_kernel::{Kernel, Trap};

use crate::Exit;

/// Native stack of a task. Only touched pages take memory, and a guard page
/// ends the stack.
///
/// The kernel needs less than 1 MiB. But a trap unwinds it, and Apple's unwinder takes
/// 4.6 kB for every `remember_state` that it finds on the way through a function's
/// unwind information, until it is done with that function. The largest of the kernel has more
/// than 1100.
const STACK_SIZE: usize = if cfg!(target_vendor = "apple") { 16 << 20 } else { 1 << 20 };

/// How much of it the kernel's own functions can use. If they call each other any deeper,
/// that is a trap. A signal, from the guard page, would end the whole process.
///
/// What is left is for the trap to unwind the stack, for host calls, for a frame of compiled
/// code, which has up to 64 KiB, and for one function of the kernel that does not check.
/// Booting and all that the tests do takes less than 16 KiB.
pub const KERNEL_STACK: usize = STACK_SIZE / 2;

/// How many tasks one processor can have. Each has memory of the host for its stack, and
/// mappings, of which Linux gives a process 65530 by default. A kernel that is as it should
/// be stops earlier, because each task takes some of the guest's memory, but not one that
/// makes them up. Only a guest with more than 2 GiB could have more.
const MAX_TASKS: usize = 16 << 10;

/// Stacks kept for the next task.
const MAX_FREE_STACKS: usize = 32;

/// What a fiber asks of the scheduler.
pub enum Event {
    Switch {
        prev: i64,
        next: i64,
        is_new: bool,
        prev_dead: bool,
    },
    /// Forget a task that is parked, and go on.
    #[cfg(feature = "smp")]
    Drop(i64),
    Exit(Exit),
}

/// Resumed with the task that switched to this one.
type TaskYielder = Yielder<i64, Event>;

/// The way from a host call back to the scheduler: the running fiber's yielder.
#[derive(Clone, Default)]
pub struct Current(Rc<Cell<Option<*const TaskYielder>>>);

impl Current {
    fn suspend(&self, event: Event) -> i64 {
        let yielder = self.0.get().expect("a host call outside a task");
        // SAFETY: the running fiber set the pointer, to a yielder that lives as
        // long as the fiber's stack does.
        let from = unsafe { (*yielder).suspend(event) };
        // Other fibers ran in between.
        self.0.set(Some(yielder));
        from
    }

    pub fn switch(&self, prev: i64, next: i64, is_new: bool, prev_dead: bool) -> i64 {
        self.suspend(Event::Switch { prev, next, is_new, prev_dead })
    }

    #[cfg(feature = "smp")]
    pub fn drop_stack(&self, task: i64) {
        self.suspend(Event::Drop(task));
    }

    pub fn exit(&self, exit: Exit) -> ! {
        self.suspend(Event::Exit(exit));
        unreachable!("resumed after the machine ended")
    }
}

struct Fiber(Option<Coroutine<i64, Event, (), DefaultStack>>);

impl Fiber {
    fn new(stack: DefaultStack, current: Current, body: impl FnOnce(i64) + 'static) -> Self {
        Fiber(Some(Coroutine::with_stack(stack, move |yielder, input| {
            current.0.set(Some(yielder));
            body(input);
        })))
    }

    fn resume(&mut self, input: i64) -> CoroutineResult<Event, ()> {
        self.0.as_mut().unwrap().resume(input)
    }

    /// Abandons the task where it is and gives its stack back.
    fn into_stack(mut self) -> DefaultStack {
        let mut co = self.0.take().unwrap();
        // SAFETY: the frames on the stack are those of the generated kernel
        // code, which owns nothing (integers and borrows of the instance), and
        // of our host calls, which hold no guard across a suspension.
        unsafe { co.force_reset() };
        co.into_stack()
    }
}

impl Drop for Fiber {
    fn drop(&mut self) {
        if let Some(co) = self.0.take() {
            // As a plain drop would unwind the kernel's frames.
            drop(Fiber(Some(co)).into_stack());
        }
    }
}

/// Runs the kernel until the machine ends. `first` is the code of the first task:
/// [`Kernel::start`] or another function that does not return. Each task can use `room` of its
/// stack: see [`KERNEL_STACK`].
pub fn run(
    kernel: Kernel,
    current: &Current,
    room: usize,
    first: impl FnOnce(&mut Kernel) + 'static,
) -> Exit {
    assert!(room <= KERNEL_STACK);
    // Every fiber has the kernel borrowed on its stack, so it is shared by raw
    // pointer. They never run at the same time, and a fiber is only left inside
    // `suspend`, an opaque call that the kernel's address has escaped to: no
    // instance field or guest memory is cached across it.
    let kernel = Box::into_raw(Box::new(kernel));
    let exit = schedule(kernel, current, room, first);
    // SAFETY: `schedule` has dropped all fibers.
    drop(unsafe { Box::from_raw(kernel) });
    exit
}

fn schedule(
    kernel: *mut Kernel,
    current: &Current,
    room: usize,
    first: impl FnOnce(&mut Kernel) + 'static,
) -> Exit {
    let mut free: Vec<DefaultStack> = Vec::new();
    let mut parked: HashMap<i64, Fiber> = HashMap::new();
    let recycle = |free: &mut Vec<DefaultStack>, fiber: Fiber| {
        let stack = fiber.into_stack();
        if free.len() < MAX_FREE_STACKS {
            free.push(stack);
        }
    };
    let new_stack = |free: &mut Vec<DefaultStack>| match free.pop() {
        Some(stack) => Ok(stack),
        None => DefaultStack::new(STACK_SIZE),
    };

    // The kernel, for a task that starts on this stack. Nothing that a task owns is ever
    // dropped, so what it runs is not in a box.
    let on = move |stack: &DefaultStack| {
        let limit = stack.base().get() - room;
        move || {
            // SAFETY: see `run`.
            let kernel = unsafe { &mut *kernel };
            kernel.set_stack_limit(limit);
            kernel
        }
    };

    let mut running = match new_stack(&mut free) {
        Ok(stack) => {
            let kernel = on(&stack);
            Fiber::new(stack, current.clone(), move |_| first(kernel()))
        }
        Err(e) => return Exit::Trap(format!("cannot allocate a task's stack: {e}")),
    };
    let mut from = 0;
    loop {
        let event = match catch_unwind(AssertUnwindSafe(|| running.resume(from))) {
            Ok(CoroutineResult::Yield(event)) => event,
            Ok(CoroutineResult::Return(())) => return Exit::Trap("a kernel task returned".into()),
            Err(payload) => return Exit::Trap(describe(payload.as_ref())),
        };
        let (prev, next, is_new, prev_dead) = match event {
            Event::Exit(exit) => return exit,
            #[cfg(feature = "smp")]
            Event::Drop(task) => {
                if let Some(fiber) = parked.remove(&task) {
                    recycle(&mut free, fiber);
                }
                continue;
            }
            Event::Switch { prev, next, is_new, prev_dead } => (prev, next, is_new, prev_dead),
        };
        let resumed = if is_new {
            // A task that died without a last switch may have had this address, or it was
            // on another processor since.
            if let Some(fiber) = parked.remove(&next) {
                recycle(&mut free, fiber);
            }
            if parked.len() >= MAX_TASKS {
                return Exit::Trap("the kernel has too many tasks".into());
            }
            match new_stack(&mut free) {
                Ok(stack) => {
                    let kernel = on(&stack);
                    Fiber::new(stack, current.clone(), move |prev| kernel().ret_from_fork(prev, next))
                }
                Err(e) => return Exit::Trap(format!("cannot allocate a task's stack: {e}")),
            }
        } else {
            match parked.remove(&next) {
                Some(fiber) => fiber,
                None => return Exit::Trap(format!("switch to the unknown task {next:#x}")),
            }
        };
        let left = std::mem::replace(&mut running, resumed);
        if !prev_dead {
            parked.insert(prev, left);
        } else {
            recycle(&mut free, left);
        }
        from = prev;
    }
}

fn describe(payload: &(dyn Any + Send)) -> String {
    if let Some(trap) = payload.downcast_ref::<Trap>() {
        trap.to_string()
    } else if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}
