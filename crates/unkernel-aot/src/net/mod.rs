//! The guest's network. It ends in this process: a small TCP/IP stack talks to
//! the guest, and ordinary sockets of the host talk to the world. So it needs no
//! privileges, and works the same on all systems.

mod dns;
mod incoming;
mod ping;
mod policy;
mod stack;

use std::collections::{BTreeSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Mutex, MutexGuard, PoisonError};

pub use incoming::Published;
pub use policy::{Network, Policy};
pub use stack::start;

/// The addresses are the ones that QEMU's user network has. `guest/init.sh` knows
/// them too.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

/// What the guest calls the host.
const HOST_NAME: &str = "host.internal";

pub type Mac = [u8; 6];
pub const GUEST_MAC: Mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const GATEWAY_MAC: Mac = [0x52, 0x55, 10, 0, 2, 2];

fn is_own_net(address: Ipv4Addr) -> bool {
    address & NETMASK == GATEWAY & NETMASK
}

/// The guest's port, and the other end, as the guest sees it.
pub type Flow = (u16, SocketAddrV4);

/// Frames that may wait, in each direction.
const MAX_QUEUED: usize = 1024;

/// The largest frame that the guest can send: an IP packet cannot be larger. With the size
/// that `Command` sets, they have a quarter of this.
pub const MAX_FRAME: usize = 14 + 65535;
/// What the frames that wait for the host may have together. That is `MAX_QUEUED` of the
/// usual size.
const MAX_QUEUED_BYTES: usize = 16 << 20;

/// The cable between the guest's network device and the stack's thread.
pub struct Link {
    queues: Mutex<Queues>,
    waker: mio::Waker,
}

#[derive(Default)]
struct Queues {
    to_host: Vec<Vec<u8>>,
    /// The sizes of these.
    bytes_to_host: usize,
    to_guest: VecDeque<Vec<u8>>,
    /// The stack has more for the guest than there was room for.
    full: bool,
    /// The guest's TCP connections, for a snapshot.
    connections: BTreeSet<Flow>,
    /// The machine has ended.
    down: bool,
}

/// The device's side, for the machine's thread.
impl Link {
    fn new(waker: mio::Waker) -> Self {
        Self { queues: Mutex::default(), waker }
    }

    fn lock(&self) -> MutexGuard<'_, Queues> {
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wake(&self) {
        // It fails if the stack is gone, or the system is out of resources. For
        // the guest, that is a broken cable.
        let _ = self.waker.wake();
    }

    /// Takes a frame from the guest. As on a real network, it may get lost.
    pub fn send(&self, frame: &[u8]) {
        let mut queues = self.lock();
        let first = queues.to_host.is_empty();
        let bytes = queues.bytes_to_host + frame.len();
        if queues.to_host.len() < MAX_QUEUED && bytes <= MAX_QUEUED_BYTES {
            queues.bytes_to_host = bytes;
            queues.to_host.push(frame.to_vec());
        }
        drop(queues);
        if first {
            self.wake();
        }
    }

    /// The size of the next frame for the guest, or 0.
    pub fn next_len(&self) -> usize {
        self.lock().to_guest.front().map_or(0, Vec::len)
    }

    pub fn receive(&self) -> Option<Vec<u8>> {
        let mut queues = self.lock();
        let frame = queues.to_guest.pop_front();
        let wake = queues.full && queues.to_guest.len() < MAX_QUEUED / 2;
        if wake {
            queues.full = false;
        }
        drop(queues);
        if wake {
            self.wake();
        }
        frame
    }

    pub fn connections(&self) -> Vec<Flow> {
        self.lock().connections.iter().copied().collect()
    }

    pub fn shut_down(&self) {
        self.lock().down = true;
        self.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stack may be slow, or the guest too fast.
    #[test]
    fn frames_that_wait_are_limited() {
        let poll = mio::Poll::new().unwrap();
        let link = Link::new(mio::Waker::new(poll.registry(), mio::Token(0)).unwrap());
        for size in [60, 15_014, MAX_FRAME] {
            (0..2 * MAX_QUEUED).for_each(|_| link.send(&vec![0; size]));
            let (frames, _) = link.take();
            let bytes: usize = frames.iter().map(Vec::len).sum();
            assert_eq!(frames.len(), MAX_QUEUED.min(MAX_QUEUED_BYTES / size));
            assert!(bytes <= MAX_QUEUED_BYTES, "{bytes}");
        }
    }
}
