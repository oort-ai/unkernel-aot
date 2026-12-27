//! What a program writes to its terminal, on the way to the caller.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use crate::host::Shared;

/// How much waits for the caller before the guest does.
const LIMIT: usize = 1 << 20;

/// How often a guest that waits looks whether it is to end.
const PAUSE: Duration = Duration::from_millis(20);

#[derive(Default)]
struct State {
    data: VecDeque<u8>,
    /// Nothing more comes, or nobody reads it.
    ended: bool,
    dropped: bool,
}

/// The console of the machine writes here, and [`ChildOutput`](crate::ChildOutput) reads.
#[derive(Default)]
pub struct Screen {
    state: Mutex<State>,
    changed: Condvar,
    machine: OnceLock<Arc<Shared>>,
}

/// The end that is written to. Dropping it ends the output.
pub struct Writer(pub Arc<Screen>);

impl Screen {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The machine that waits when nobody reads.
    pub fn of(&self, machine: &Arc<Shared>) {
        let _ = self.machine.set(machine.clone());
    }

    /// Waits for some. 0 is the end.
    pub fn read(&self, buf: &mut [u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        let mut state = self.state();
        while state.data.is_empty() && !state.ended {
            state = self.changed.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        let n = buf.len().min(state.data.len());
        for (to, byte) in buf.iter_mut().zip(state.data.drain(..n)) {
            *to = byte;
        }
        drop(state);
        self.changed.notify_all();
        n
    }

    /// What comes from now on is lost.
    pub fn close(&self) {
        let mut state = self.state();
        state.dropped = true;
        state.data = VecDeque::new();
        drop(state);
        self.changed.notify_all();
    }
}

impl Writer {
    pub fn write(&self, data: &[u8]) {
        let is_over = || self.0.machine.get().is_some_and(|machine| machine.is_over());
        let mut state = self.0.state();
        while state.data.len() >= LIMIT && !state.dropped && !is_over() {
            state = self.0.changed.wait_timeout(state, PAUSE).unwrap_or_else(PoisonError::into_inner).0;
        }
        if !state.dropped {
            state.data.extend(data);
        }
        drop(state);
        self.0.changed.notify_all();
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.0.state().ended = true;
        self.0.changed.notify_all();
    }
}
