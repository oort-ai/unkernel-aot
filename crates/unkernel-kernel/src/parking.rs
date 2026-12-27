//! Threads that wait for a change of the guest's memory: `memory.atomic.wait32` and
//! `notify`. The guest's processors sleep like that, and wake each other.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// More than there are processors, each of which waits for a word of its own.
const BUCKETS: usize = 64;

pub struct Parking {
    buckets: [Bucket; BUCKETS],
    closed: AtomicBool,
}

#[derive(Default)]
struct Bucket {
    waiting: Mutex<Vec<Waiting>>,
    changed: Condvar,
}

/// In the order in which they came.
struct Waiting {
    addr: u64,
    ticket: u64,
    woken: bool,
}

/// Why a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited {
    Woken = 0,
    /// The value was another one, so there was no wait.
    Different = 1,
    TimedOut = 2,
    /// Nobody can wait any more.
    Closed = 3,
}

impl Default for Parking {
    fn default() -> Self {
        Self { buckets: [const { Bucket::new() }; BUCKETS], closed: AtomicBool::new(false) }
    }
}

impl Bucket {
    const fn new() -> Self {
        Self { waiting: Mutex::new(Vec::new()), changed: Condvar::new() }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Waiting>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Parking {
    fn bucket(&self, addr: u64) -> &Bucket {
        // The words of the processors are 128 bytes apart.
        &self.buckets[(addr >> 7 ^ addr >> 2 & 31) as usize % BUCKETS]
    }

    /// Ends all waits, also those to come.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        for bucket in &self.buckets {
            // Who has looked at `closed` waits when this gets the lock.
            drop(bucket.lock());
            bucket.changed.notify_all();
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub(crate) fn wake(&self, addr: u64, count: u32) -> u32 {
        let bucket = self.bucket(addr);
        let mut waiting = bucket.lock();
        let mut woken = 0;
        for waiting in waiting.iter_mut().filter(|w| w.addr == addr && !w.woken).take(count as usize) {
            waiting.woken = true;
            woken += 1;
        }
        drop(waiting);
        if woken > 0 {
            bucket.changed.notify_all();
        }
        woken
    }

    /// `is_expected` compares the value. Who changes it calls `wake` afterwards. A
    /// negative `timeout`, in nanoseconds, is none.
    pub(crate) fn wait(&self, addr: u64, timeout: i64, is_expected: impl Fn() -> bool) -> Waited {
        let bucket = self.bucket(addr);
        let until =
            u64::try_from(timeout).ok().and_then(|t| Instant::now().checked_add(Duration::from_nanos(t)));
        let mut waiting = bucket.lock();
        // Under the lock, so that a `wake` after this finds it.
        if !is_expected() {
            return Waited::Different;
        }
        let ticket = waiting.last().map_or(0, |w| w.ticket + 1);
        waiting.push(Waiting { addr, ticket, woken: false });
        loop {
            let left = until.map(|until| until.saturating_duration_since(Instant::now()));
            let at = waiting.iter().position(|w| w.ticket == ticket).unwrap();
            let ended = if waiting[at].woken {
                Some(Waited::Woken)
            } else if self.closed.load(Ordering::SeqCst) {
                Some(Waited::Closed)
            } else if left == Some(Duration::ZERO) {
                Some(Waited::TimedOut)
            } else {
                None
            };
            if let Some(ended) = ended {
                waiting.remove(at);
                return ended;
            }
            waiting = match left {
                None => bucket.changed.wait(waiting).unwrap_or_else(PoisonError::into_inner),
                Some(left) => {
                    bucket.changed.wait_timeout(waiting, left).unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
    }
}
