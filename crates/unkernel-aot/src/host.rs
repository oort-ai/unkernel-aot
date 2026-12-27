//! The kernel's host calls: a small WASI preview 1, and the block, network
//! and socket drivers.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use unkernel_kernel::{HostCalls, PAGE_SIZE};

use crate::fiber::Current;
use crate::mem::{self, Fault};
use crate::net::{self, Link};
use crate::share::{self, Served};
use crate::snapshot::{self, Data, Disk, Memory, Snapshot};
use crate::vsock::{self, Vsock};
use crate::{BlockDevice, Error, Exit};

/// WASI errnos.
mod errno {
    pub const SUCCESS: i32 = 0;
    pub const AGAIN: i32 = 6;
    pub const BADF: i32 = 8;
    pub const FAULT: i32 = 21;
    pub const INVAL: i32 = 28;
    pub const IO: i32 = 29;
    pub const NOENT: i32 = 44;
    pub const NOTDIR: i32 = 54;
    pub const ROFS: i32 = 69;
}

/// Linux errnos, for the drivers.
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const EROFS: i32 = 30;
const EOPNOTSUPP: i32 = 95;

/// The bit of the interrupt word for console input and size changes.
const IRQ_CONSOLE: u32 = 1 << 1;
pub const IRQ_NET: u32 = 1 << 2;
pub const IRQ_VSOCK: u32 = 1 << 6;
/// Asks the kernel to park its tasks and call `snapshot_point`.
const IRQ_SNAPSHOT: u32 = 1 << 8;

/// How long to wait for a snapshot. If tasks do not park, the kernel gives up earlier.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(60);
/// When to ask for it again. The kernel does not take notice while it boots. Later it
/// does, and takes about 2 s to give up. To ask meanwhile would have it try again at once.
const SNAPSHOT_RETRY_AT_BOOT: Duration = Duration::from_millis(100);
const SNAPSHOT_RETRY: Duration = Duration::from_secs(5);
/// How often tasks may fail to park. That can be bad luck: one that waits for another to
/// start a program cannot, if that one has parked before.
const SNAPSHOT_ATTEMPTS: u32 = 5;
/// How long tasks can run before the second attempt. It is more before later ones.
const SNAPSHOT_PAUSE: Duration = Duration::from_millis(20);

/// The exit code of a kernel panic, whose message is on stderr.
const EXIT_PANIC: i32 = 253;

/// How much of stderr is kept for a panic's message.
const STDERR_KEPT: usize = 4096;

/// Whether someone waits for a snapshot.
#[derive(Default)]
enum Request {
    #[default]
    None,
    Waiting {
        /// Whether the machine is to end with it.
        last: bool,
        reply: Sender<Answer>,
    },
    /// There will not be any.
    Ended,
}

/// What becomes of a request.
enum Answer {
    /// It is over.
    Done(Result<Snapshot, Error>),
    /// The guest could not stop this task. The request still waits.
    Running(String),
}

/// What other threads use to reach a running machine.
#[derive(Default)]
pub struct Shared {
    input: Mutex<VecDeque<u8>>,
    wake: Condvar,
    /// Interrupts that the kernel has not been told of. Only the machine's
    /// thread touches guest memory, so it moves them to the interrupt word, in
    /// the kernel's next host call.
    irqs: AtomicU32,
    stop: AtomicBool,
    /// Rows in the high half, columns in the low.
    console_size: AtomicU32,
    request: Mutex<Request>,
    /// The kernel has read its initramfs.
    booted: AtomicBool,
    /// When the machine stops itself.
    deadline: Option<Instant>,
    pub vsock: Vsock,
    /// If the machine has a network device.
    pub net: Option<Link>,
    /// The directories that the machine has, if any.
    pub shares: OnceLock<Vec<Served>>,
    #[cfg(feature = "jit")]
    pub jit: Arc<crate::jit::Counts>,
}

impl Shared {
    pub fn new(deadline: Option<Instant>, net: Option<Link>) -> Self {
        Self { deadline, net, ..Self::default() }
    }

    /// The machine has ended. Lets go of what depends on it.
    pub fn shut_down(&self) {
        *self.request() = Request::Ended;
        self.vsock.shut_down();
        if let Some(net) = &self.net {
            net.shut_down();
        }
    }

    /// Everything that a restored machine has to be told of.
    pub fn restore(&self, data: &Data) {
        self.input().extend(&data.input);
        self.console_size.store(data.console_size, Ordering::Relaxed);
        self.vsock.restore(&data.vsock);
        self.booted.store(true, Ordering::Relaxed);
        // The kernel had not dealt with some of these, perhaps.
        self.raise(IRQ_CONSOLE | IRQ_NET | IRQ_VSOCK);
    }

    fn request(&self) -> MutexGuard<'_, Request> {
        self.request.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks the machine for a snapshot and waits for it. If it is the `last`, the
    /// machine ends, unless there is an error.
    pub fn snapshot(&self, last: bool) -> Result<Snapshot, Error> {
        let (reply, answers) = mpsc::channel();
        match &mut *self.request() {
            Request::Ended => return Err(ended()),
            request => *request = Request::Waiting { last, reply },
        }
        let give_up = Instant::now() + SNAPSHOT_TIMEOUT;
        let mut failed = 0;
        let why = loop {
            let booted = self.booted.load(Ordering::Relaxed);
            self.raise(IRQ_SNAPSHOT);
            match answers.recv_timeout(if booted { SNAPSHOT_RETRY } else { SNAPSHOT_RETRY_AT_BOOT }) {
                Ok(Answer::Done(result)) => return result,
                Ok(Answer::Running(why)) => {
                    failed += 1;
                    if failed == SNAPSHOT_ATTEMPTS {
                        break why;
                    }
                    std::thread::sleep(SNAPSHOT_PAUSE * failed);
                }
                Err(RecvTimeoutError::Disconnected) => return Err(ended()),
                Err(RecvTimeoutError::Timeout) if Instant::now() < give_up => {}
                Err(RecvTimeoutError::Timeout) => break "the guest does not react".into(),
            }
        };
        let mut request = self.request();
        if let Request::Waiting { .. } = *request {
            *request = Request::None;
        }
        // It may have come just now.
        let last = answers.try_iter().find_map(|answer| match answer {
            Answer::Done(result) => Some(result),
            Answer::Running(_) => None,
        });
        last.unwrap_or(Err(Error::Snapshot(why)))
    }

    fn input(&self) -> MutexGuard<'_, VecDeque<u8>> {
        self.input.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn send(&self, bytes: &[u8]) {
        self.input().extend(bytes);
        self.raise(IRQ_CONSOLE);
    }

    /// Interrupts the guest.
    pub fn raise(&self, irqs: u32) {
        let input = self.input();
        // Under the lock, so that `sleep` does not miss it.
        self.irqs.fetch_or(irqs, Ordering::Relaxed);
        drop(input);
        self.wake.notify_all();
    }

    fn is_late(&self) -> bool {
        self.deadline.is_some_and(|at| Instant::now() >= at)
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        self.console_size.store(u32::from(rows) << 16 | u32::from(cols), Ordering::Relaxed);
        self.raise(IRQ_CONSOLE);
    }

    pub fn stop(&self) {
        let input = self.input();
        self.stop.store(true, Ordering::Relaxed);
        drop(input);
        self.wake.notify_all();
    }
}

fn ended() -> Error {
    Error::Snapshot("the machine has ended".into())
}

enum Fd {
    Stdin,
    Stdout,
    Stderr,
    /// The preopened directory, which holds nothing but `initrd`.
    Root,
    Initrd {
        pos: usize,
    },
}

pub type ConsoleSink = Box<dyn FnMut(&[u8]) + Send>;

pub struct HostState {
    pub shared: Arc<Shared>,
    pub current: Current,
    /// Known once the kernel is instantiated.
    pub irq_word: Rc<Cell<usize>>,
    /// NUL-terminated.
    args: Vec<Vec<u8>>,
    initrd: Vec<u8>,
    console: ConsoleSink,
    disks: Vec<Box<dyn BlockDevice>>,
    stderr: Vec<u8>,
    fds: BTreeMap<i32, Fd>,
    started: Instant,
    /// What the guest's monotonic clock showed then.
    clock: Duration,
    #[cfg(feature = "jit")]
    pub jit: Option<crate::jit::Start>,
}

impl HostState {
    pub fn new(
        shared: Arc<Shared>,
        cmdline: &str,
        initrd: Vec<u8>,
        console: ConsoleSink,
        disks: Vec<Box<dyn BlockDevice>>,
        clock: Duration,
    ) -> Self {
        Self {
            shared,
            current: Current::default(),
            irq_word: Rc::default(),
            args: vec![b"vmlinux\0".to_vec(), [cmdline.as_bytes(), b"\0"].concat()],
            initrd,
            console,
            disks,
            stderr: Vec::new(),
            fds: [(0, Fd::Stdin), (1, Fd::Stdout), (2, Fd::Stderr), (3, Fd::Root)].into(),
            started: Instant::now(),
            clock,
            #[cfg(feature = "jit")]
            jit: None,
        }
    }

    /// Ends the machine if it was told to stop, and hands over interrupts.
    fn poll_host(&mut self, mem: &mut [u8]) {
        if self.shared.stop.load(Ordering::Relaxed) {
            self.current.exit(Exit::Stopped);
        }
        if self.shared.is_late() {
            self.current.exit(Exit::TimedOut);
        }
        if self.shared.irqs.load(Ordering::Relaxed) != 0 {
            self.take_irqs(mem);
        }
    }

    fn take_irqs(&mut self, mem: &mut [u8]) -> bool {
        let irqs = self.shared.irqs.swap(0, Ordering::Relaxed);
        let at = self.irq_word.get();
        let pending = mem::read_u32(mem, at).expect("the interrupt word is in memory");
        mem::write_u32(mem, at, pending | irqs).unwrap();
        irqs != 0
    }

    /// Nanoseconds; `None` for a clock that does not exist.
    fn clock(&self, id: u32) -> Option<u64> {
        let t = match id {
            0 => SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
            1..=3 => self.clock.saturating_add(self.started.elapsed()),
            _ => return None,
        };
        Some(t.as_nanos() as u64)
    }

    fn try_fd_write(
        &mut self,
        mem: &mut [u8],
        fd: i32,
        iovs: i32,
        n: i32,
    ) -> Result<Result<u32, i32>, Fault> {
        let mut total = 0;
        for i in 0..n as u32 as usize {
            let data = iovec(mem, iovs, i)?;
            let data = mem::slice(mem, data.0, data.1)?;
            match self.fds.get(&fd) {
                Some(Fd::Stdout) => (self.console)(data),
                Some(Fd::Stderr) => {
                    self.stderr.extend_from_slice(data);
                    let excess = self.stderr.len().saturating_sub(STDERR_KEPT);
                    self.stderr.drain(..excess);
                }
                _ => return Ok(Err(errno::BADF)),
            }
            total += data.len() as u32;
        }
        Ok(Ok(total))
    }

    fn try_fd_read(&mut self, mem: &mut [u8], fd: i32, iovs: i32, n: i32) -> Result<Result<u32, i32>, Fault> {
        let mut total = 0;
        for i in 0..n as u32 as usize {
            let (at, len) = iovec(mem, iovs, i)?;
            let out = mem::slice_mut(mem, at, len)?;
            let got = match self.fds.get_mut(&fd) {
                Some(Fd::Stdin) => {
                    let mut input = self.shared.input();
                    let got = input.len().min(len);
                    for (o, b) in out.iter_mut().zip(input.drain(..got)) {
                        *o = b;
                    }
                    if got == 0 && len != 0 && total == 0 {
                        return Ok(Err(errno::AGAIN));
                    }
                    got
                }
                Some(Fd::Initrd { pos }) => {
                    let rest = &self.initrd[*pos..];
                    let got = rest.len().min(len);
                    out[..got].copy_from_slice(&rest[..got]);
                    *pos += got;
                    got
                }
                _ => return Ok(Err(errno::BADF)),
            };
            total += got as u32;
            if got < len {
                break;
            }
        }
        Ok(Ok(total))
    }

    fn try_poll(
        &mut self,
        mem: &mut [u8],
        subs: i32,
        events: i32,
        n: i32,
        nevents: i32,
    ) -> Result<i32, Fault> {
        let n = n as u32 as usize;
        if n == 0 {
            return Ok(errno::INVAL);
        }
        // Checks the whole array, so that `n` is sane.
        mem::slice(mem, addr(subs), n.checked_mul(SUB_SIZE).ok_or(Fault)?)?;
        let subs = (0..n)
            .map(|i| self.subscription(mem, addr(subs) + SUB_SIZE * i))
            .collect::<Result<Vec<_>, _>>()?;

        self.poll_host(mem);
        let mut ready = self.ready(&subs);
        if ready.is_empty() {
            let deadline = subs.iter().filter_map(|s| match s.kind {
                SubKind::Clock { id, deadline } => Some((id, deadline)),
                _ => None,
            });
            // How long until the first of them, on its own clock.
            let wait = deadline.map(|(id, at)| at.saturating_sub(self.clock(id).unwrap_or(at))).min();
            self.sleep(wait.map(Duration::from_nanos));
            self.poll_host(mem);
            ready = self.ready(&subs);
        }

        for (i, (userdata, tag, error, nbytes)) in ready.iter().enumerate() {
            let at = addr(events) + EVENT_SIZE * i;
            mem::slice_mut(mem, at, EVENT_SIZE)?.fill(0);
            mem::write_u64(mem, at, *userdata)?;
            mem::write_u16(mem, at + 8, *error as u16)?;
            mem::write_u8(mem, at + 10, *tag)?;
            mem::write_u64(mem, at + 16, *nbytes)?;
        }
        mem::write_u32(mem, addr(nevents), ready.len() as u32)?;
        Ok(errno::SUCCESS)
    }

    /// Blocks the thread until an interrupt, a stop, or for `timeout`. The
    /// kernel only waits when it is idle, so there is no other task to run.
    fn sleep(&self, timeout: Option<Duration>) {
        let until = timeout.and_then(|t| Instant::now().checked_add(t));
        let until = until.into_iter().chain(self.shared.deadline).min();
        let mut input = self.shared.input();
        while self.shared.irqs.load(Ordering::Relaxed) == 0 && !self.shared.stop.load(Ordering::Relaxed) {
            input = match until {
                None => self.shared.wake.wait(input).unwrap_or_else(PoisonError::into_inner),
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return;
                    }
                    self.shared.wake.wait_timeout(input, left).unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
    }

    fn subscription(&self, mem: &[u8], at: usize) -> Result<Sub, Fault> {
        let kind = match mem::read_u8(mem, at + 8)? {
            0 => {
                let id = mem::read_u32(mem, at + 16)?;
                let timeout = mem::read_u64(mem, at + 24)?;
                let absolute = mem::read_u16(mem, at + 40)? & 1 != 0;
                let now = if absolute { 0 } else { self.clock(id).unwrap_or(0) };
                SubKind::Clock { id, deadline: now.saturating_add(timeout) }
            }
            1 => SubKind::Read(mem::read_u32(mem, at + 16)? as i32),
            tag => SubKind::Write(tag, mem::read_u32(mem, at + 16)? as i32),
        };
        Ok(Sub { userdata: mem::read_u64(mem, at)?, kind })
    }

    /// `(userdata, tag, errno, nbytes)` of what has happened.
    fn ready(&self, subs: &[Sub]) -> Vec<(u64, u8, i32, u64)> {
        let mut out = Vec::new();
        for s in subs {
            let (tag, error, nbytes) = match s.kind {
                SubKind::Clock { id, deadline } => match self.clock(id) {
                    Some(now) if now < deadline => continue,
                    Some(_) => (0, errno::SUCCESS, 0),
                    None => (0, errno::INVAL, 0),
                },
                SubKind::Read(fd) => match self.fds.get(&fd) {
                    Some(Fd::Stdin) => match self.shared.input().len() {
                        0 => continue,
                        n => (1, errno::SUCCESS, n as u64),
                    },
                    Some(Fd::Initrd { pos }) => (1, errno::SUCCESS, (self.initrd.len() - pos) as u64),
                    _ => (1, errno::BADF, 0),
                },
                SubKind::Write(tag, fd) => match self.fds.get(&fd) {
                    Some(Fd::Stdout | Fd::Stderr) => (tag, errno::SUCCESS, 0),
                    _ => (tag, errno::BADF, 0),
                },
            };
            out.push((s.userdata, tag, error, nbytes));
        }
        out
    }

    fn save(&mut self, mem: &[u8], free: &[u8], last: bool) -> Result<Snapshot, Error> {
        if !last && self.disks.iter().any(|d| !d.read_only()) {
            // The guest has parts of the file system in memory. It would not match
            // what this machine writes from now on.
            return Err(Error::Snapshot("a machine with a writable disk can only be suspended".into()));
        }
        let mut disks = Vec::new();
        for disk in &mut self.disks {
            disk.flush()?;
            disks.push(Disk::new(disk.as_mut())?);
        }
        // Before anything here is locked, because it waits for their threads.
        let served = self.shared.shares.get().map_or(&[][..], |served| served);
        let (shares, vsock) = share::save(served, &self.shared.vsock);
        Ok(Snapshot::new(Data {
            pages: mem.len() / PAGE_SIZE,
            memory: Memory::save(mem, free),
            clock: self.clock.saturating_add(self.started.elapsed()),
            console_size: self.shared.console_size.load(Ordering::Relaxed),
            input: self.shared.input().iter().copied().collect(),
            disks,
            network: self.shared.net.as_ref().map(Link::connections),
            vsock,
            shares,
        }))
    }

    fn try_block_submit(&mut self, mem: &mut [u8], req: usize) -> Result<i32, Fault> {
        let dev = mem::read_u32(mem, req)? as usize;
        let op = mem::read_u32(mem, req + 4)?;
        let sector = mem::read_u64(mem, req + 8)?;
        let bytes = mem::read_u64(mem, req + 16)?;
        let nseg = mem::read_u32(mem, req + 24)? as usize;
        let Some(disk) = self.disks.get_mut(dev) else { return Ok(-ENODEV) };
        if op == block::OP_FLUSH {
            return Ok(status(disk.flush()));
        }
        if op != block::OP_READ && op != block::OP_WRITE {
            return Ok(-EOPNOTSUPP);
        }
        if op == block::OP_WRITE && disk.read_only() {
            return Ok(-EROFS);
        }
        let Some(mut offset) = sector.checked_mul(512) else { return Ok(-EIO) };
        let end = offset.checked_add(bytes).filter(|end| *end <= disk.size());
        let Some(end) = end else { return Ok(-EIO) };
        for i in 0..nseg {
            let seg = req + block::REQ_SEGS + 16 * i;
            let (at, len) = (mem::read_u64(mem, seg)? as usize, mem::read_u64(mem, seg + 8)? as usize);
            if len as u64 > end - offset {
                return Ok(-EIO);
            }
            let result = if op == block::OP_READ {
                disk.read_at(offset, mem::slice_mut(mem, at, len)?)
            } else {
                disk.write_at(offset, mem::slice(mem, at, len)?)
            };
            if result.is_err() {
                return Ok(-EIO);
            }
            offset += len as u64;
        }
        Ok(0)
    }
}

mod block {
    pub const OP_READ: u32 = 0;
    pub const OP_WRITE: u32 = 1;
    pub const OP_FLUSH: u32 = 2;
    pub const FLAG_READ_ONLY: u32 = 1;
    pub const FLAG_FLUSH: u32 = 2;
    /// The offset of the segments in a request.
    pub const REQ_SEGS: usize = 32;
}

const SUB_SIZE: usize = 48;
const EVENT_SIZE: usize = 32;

struct Sub {
    userdata: u64,
    kind: SubKind,
}

enum SubKind {
    Clock { id: u32, deadline: u64 },
    Read(i32),
    Write(u8, i32),
}

/// A wasm32 pointer.
fn addr(p: i32) -> usize {
    p as u32 as usize
}

fn iovec(mem: &[u8], iovs: i32, i: usize) -> Result<(usize, usize), Fault> {
    let at = addr(iovs) + 8 * i;
    Ok((mem::read_u32(mem, at)? as usize, mem::read_u32(mem, at + 4)? as usize))
}

fn status(r: std::io::Result<()>) -> i32 {
    if r.is_ok() { 0 } else { -EIO }
}

fn wasi(r: Result<i32, Fault>) -> i32 {
    r.unwrap_or(errno::FAULT)
}

/// Stores the count of a read or write.
fn counted(mem: &mut [u8], at: i32, r: Result<Result<u32, i32>, Fault>) -> i32 {
    wasi(r.and_then(|r| match r {
        Ok(total) => mem::write_u32(mem, addr(at), total).map(|()| errno::SUCCESS),
        Err(e) => Ok(e),
    }))
}

impl HostCalls for HostState {
    fn switch_to(&mut self, _: &mut [u8], prev: i64, next: i64, is_new: i32, prev_dead: i32) -> i64 {
        self.current.switch(prev, next, is_new != 0, prev_dead != 0)
    }

    fn console_size(&mut self, _: &mut [u8]) -> i32 {
        self.shared.console_size.load(Ordering::Relaxed) as i32
    }

    fn block_info(&mut self, mem: &mut [u8], dev: i32, info: i64) -> i32 {
        let Some(disk) = self.disks.get(dev as u32 as usize) else { return -ENODEV };
        let mut flags = block::FLAG_FLUSH;
        if disk.read_only() {
            flags |= block::FLAG_READ_ONLY;
        }
        let at = info as usize;
        let write = |mem: &mut [u8]| {
            mem::write_u64(mem, at, disk.size())?;
            mem::write_u32(mem, at + 8, flags)?;
            mem::write_u32(mem, at + 12, 512)
        };
        write(mem).map_or(-EFAULT, |()| 0)
    }

    fn block_submit(&mut self, mem: &mut [u8], req: i64) -> i32 {
        self.try_block_submit(mem, req as usize).unwrap_or(-EFAULT)
    }

    fn net_init(&mut self, mem: &mut [u8], mac: i64) -> i64 {
        if self.shared.net.is_none() {
            return -i64::from(ENODEV);
        }
        let Ok(out) = mem::slice_mut(mem, mac as usize, 6) else { return -i64::from(EFAULT) };
        out.copy_from_slice(&net::GUEST_MAC);
        0
    }

    fn net_send(&mut self, mem: &mut [u8], buf: i64, len: i64) -> i64 {
        let Ok(frame) = mem::slice(mem, buf as usize, len as usize) else { return -i64::from(EFAULT) };
        if let Some(net) = &self.shared.net {
            net.send(frame);
        }
        len
    }

    fn net_rx_len(&mut self, _: &mut [u8]) -> i64 {
        self.shared.net.as_ref().map_or(0, |net| net.next_len() as i64)
    }

    fn net_recv(&mut self, mem: &mut [u8], buf: i64, max: i64) -> i64 {
        let Some(frame) = self.shared.net.as_ref().and_then(Link::receive) else { return 0 };
        if buf != 0 {
            let n = frame.len().min(max as usize);
            let Ok(out) = mem::slice_mut(mem, buf as usize, n) else { return -i64::from(EFAULT) };
            out.copy_from_slice(&frame[..n]);
        }
        frame.len() as i64
    }

    fn vsock_init(&mut self, _: &mut [u8], _guest_cid: i32, max_packet: i32) -> i32 {
        if self.shared.vsock.start(max_packet as u32) { 0 } else { -ENODEV }
    }

    fn vsock_send(&mut self, mem: &mut [u8], header: i64, data: i64, len: i32) -> i32 {
        let header = mem::slice(mem, header as usize, vsock::HEADER);
        // Without data, the pointer means nothing.
        let data = if len == 0 { Ok(&[][..]) } else { mem::slice(mem, data as usize, addr(len)) };
        let (Ok(header), Ok(data)) = (header, data) else { return -EFAULT };
        let mut raise = false;
        let taken = self.shared.vsock.send(header.try_into().unwrap(), data, &mut raise);
        if raise {
            self.shared.raise(IRQ_VSOCK);
        }
        if taken { 0 } else { -EAGAIN }
    }

    fn vsock_rx_len(&mut self, _: &mut [u8]) -> i32 {
        self.shared.vsock.next_len() as i32
    }

    fn vsock_recv(&mut self, mem: &mut [u8], buf: i64, max: i32) -> i32 {
        let mut raise = false;
        let packet = self.shared.vsock.receive(&mut raise);
        if raise {
            self.shared.raise(IRQ_VSOCK);
        }
        let Some(packet) = packet else { return 0 };
        if buf != 0 {
            let n = packet.len().min(addr(max));
            let Ok(out) = mem::slice_mut(mem, buf as usize, n) else { return -EFAULT };
            out.copy_from_slice(&packet[..n]);
        }
        packet.len() as i32
    }

    fn vsock_keep(&mut self, _: &mut [u8], guest_port: i32, host_port: i32) -> i32 {
        self.shared.vsock.is_connected(guest_port as u32, host_port as u32).into()
    }

    fn snapshot_point(
        &mut self,
        mem: &mut [u8],
        result: i32,
        blocker: i64,
        free_map: i64,
        free_bits: i64,
    ) -> i32 {
        if self.fds.values().any(|fd| matches!(fd, Fd::Initrd { .. })) {
            // It still boots, and is asked again.
            return -EBUSY;
        }
        if result != 0 {
            let name = mem::slice(mem, blocker as usize, 64).unwrap_or_default();
            let name = String::from_utf8_lossy(name.split(|b| *b == 0).next().unwrap_or_default());
            if let Request::Waiting { reply, .. } = &*self.shared.request() {
                let why = format!("the guest's task {name:?} did not stop (error {})", -result);
                let _ = reply.send(Answer::Running(why));
            }
            return 0;
        }
        let request = std::mem::take(&mut *self.shared.request());
        let Request::Waiting { last, reply } = request else { return -EBUSY };
        let answer = match snapshot::free_map(mem, free_map as u64, free_bits as u64) {
            Ok(free) => self.save(mem, free, last),
            Err(Fault) => return -EFAULT,
        };
        let done = answer.is_ok();
        // If it is gone, it has given up.
        let _ = reply.send(Answer::Done(answer));
        if done && last {
            self.current.exit(Exit::Stopped);
        }
        if done { 0 } else { -EIO }
    }

    fn random_get(&mut self, mem: &mut [u8], buf: i32, len: i32) -> i32 {
        wasi(mem::slice_mut(mem, addr(buf), addr(len)).map(|out| match getrandom::fill(out) {
            Ok(()) => errno::SUCCESS,
            Err(_) => errno::IO,
        }))
    }

    fn clock_time_get(&mut self, mem: &mut [u8], id: i32, _precision: i64, time: i32) -> i32 {
        self.poll_host(mem);
        match self.clock(id as u32) {
            Some(now) => wasi(mem::write_u64(mem, addr(time), now).map(|()| errno::SUCCESS)),
            None => errno::INVAL,
        }
    }

    fn proc_exit(&mut self, _: &mut [u8], code: i32) {
        self.current.exit(if code == EXIT_PANIC {
            Exit::Panic(String::from_utf8_lossy(&self.stderr).trim().to_string())
        } else {
            Exit::Halt(code)
        })
    }

    fn fd_write(&mut self, mem: &mut [u8], fd: i32, iovs: i32, n: i32, nwritten: i32) -> i32 {
        let r = self.try_fd_write(mem, fd, iovs, n);
        counted(mem, nwritten, r)
    }

    fn fd_read(&mut self, mem: &mut [u8], fd: i32, iovs: i32, n: i32, nread: i32) -> i32 {
        let r = self.try_fd_read(mem, fd, iovs, n);
        counted(mem, nread, r)
    }

    fn poll_oneoff(&mut self, mem: &mut [u8], subs: i32, events: i32, n: i32, nevents: i32) -> i32 {
        wasi(self.try_poll(mem, subs, events, n, nevents))
    }

    fn sched_yield(&mut self, mem: &mut [u8]) -> i32 {
        std::thread::yield_now();
        self.poll_host(mem);
        errno::SUCCESS
    }

    fn args_sizes_get(&mut self, mem: &mut [u8], argc: i32, size: i32) -> i32 {
        let total: usize = self.args.iter().map(Vec::len).sum();
        wasi(
            mem::write_u32(mem, addr(argc), self.args.len() as u32)
                .and_then(|()| mem::write_u32(mem, addr(size), total as u32))
                .map(|()| errno::SUCCESS),
        )
    }

    fn args_get(&mut self, mem: &mut [u8], argv: i32, buf: i32) -> i32 {
        let mut at = addr(buf);
        for (i, arg) in self.args.iter().enumerate() {
            let r = mem::write_u32(mem, addr(argv) + 4 * i, at as u32)
                .and_then(|()| mem::slice_mut(mem, at, arg.len()).map(|out| out.copy_from_slice(arg)));
            if r.is_err() {
                return errno::FAULT;
            }
            at += arg.len();
        }
        errno::SUCCESS
    }

    fn fd_prestat_get(&mut self, mem: &mut [u8], fd: i32, buf: i32) -> i32 {
        if !matches!(self.fds.get(&fd), Some(Fd::Root)) {
            return errno::BADF;
        }
        // A directory whose name, "/", has 1 byte.
        wasi(
            mem::write_u32(mem, addr(buf), 0)
                .and_then(|()| mem::write_u32(mem, addr(buf) + 4, 1))
                .map(|()| errno::SUCCESS),
        )
    }

    fn path_open(
        &mut self,
        mem: &mut [u8],
        dirfd: i32,
        _dirflags: i32,
        path: i32,
        path_len: i32,
        oflags: i32,
        _rights_base: i64,
        _rights_inheriting: i64,
        _fdflags: i32,
        opened: i32,
    ) -> i32 {
        const CREATE_OR_TRUNCATE: i32 = 1 | 8;
        const DIRECTORY: i32 = 2;
        match self.fds.get(&dirfd) {
            Some(Fd::Root) => {}
            Some(_) => return errno::NOTDIR,
            None => return errno::BADF,
        }
        if oflags & CREATE_OR_TRUNCATE != 0 {
            return errno::ROFS;
        }
        let Ok(name) = mem::slice(mem, addr(path), addr(path_len)) else { return errno::FAULT };
        if name.strip_prefix(b"./").or(name.strip_prefix(b"/")).unwrap_or(name) != b"initrd"
            || self.initrd.is_empty()
        {
            return errno::NOENT;
        }
        if oflags & DIRECTORY != 0 {
            return errno::NOTDIR;
        }
        let fd = (4..).find(|fd| !self.fds.contains_key(fd)).unwrap();
        self.fds.insert(fd, Fd::Initrd { pos: 0 });
        wasi(mem::write_u32(mem, addr(opened), fd as u32).map(|()| errno::SUCCESS))
    }

    fn fd_close(&mut self, _: &mut [u8], fd: i32) -> i32 {
        if !matches!(self.fds.get(&fd), Some(Fd::Initrd { .. })) {
            return errno::BADF;
        }
        self.fds.remove(&fd);
        self.shared.booted.store(true, Ordering::Relaxed);
        errno::SUCCESS
    }

    fn fd_filestat_get(&mut self, mem: &mut [u8], fd: i32, buf: i32) -> i32 {
        let (filetype, size) = match self.fds.get(&fd) {
            Some(Fd::Initrd { .. }) => (4, self.initrd.len() as u64),
            Some(Fd::Root) => (3, 0),
            Some(_) => (2, 0),
            None => return errno::BADF,
        };
        let at = addr(buf);
        let write = |mem: &mut [u8]| {
            mem::slice_mut(mem, at, 64)?.fill(0);
            mem::write_u8(mem, at + 16, filetype)?;
            mem::write_u64(mem, at + 24, 1)?;
            mem::write_u64(mem, at + 32, size)?;
            Ok(errno::SUCCESS)
        };
        wasi(write(mem))
    }

    #[cfg(feature = "jit")]
    fn jit(&mut self, env: unkernel_kernel::jit::Env) -> Option<Box<dyn unkernel_kernel::jit::Compiler>> {
        self.jit?(env, self.shared.jit.clone())
    }
}
