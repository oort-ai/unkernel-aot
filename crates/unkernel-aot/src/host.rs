//! The kernel's host calls: a small WASI preview 1, and the block, network
//! and socket drivers.
//!
//! Each of the guest's processors has a thread and a [`HostState`]. All devices are the
//! first one's.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use unkernel_kernel::{Fault, HostCalls, Memory, PAGE_SIZE, Parking, SharedMemory};

use crate::disk::Attached;
use crate::fiber::{self, Current};
use crate::net::{self, Link};
use crate::share::{self, Served};
use crate::shm;
use crate::snapshot::{self, Data, Snapshot};
use crate::vsock::{self, Vsock};
use crate::{Error, Exit};
#[cfg(feature = "smp")]
use unkernel_kernel::Kernel;

/// WASI errnos.
mod errno {
    pub const SUCCESS: i32 = 0;
    pub const AGAIN: i32 = 6;
    pub const BADF: i32 = 8;
    pub const FAULT: i32 = 21;
    pub const INVAL: i32 = 28;
    pub const IO: i32 = 29;
    pub const NFILE: i32 = 41;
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
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
#[cfg(feature = "smp")]
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;

/// The bit of the interrupt word for console input and size changes.
const IRQ_CONSOLE: u32 = 1 << 1;
pub const IRQ_NET: u32 = 1 << 2;
pub const IRQ_VSOCK: u32 = 1 << 6;
pub const IRQ_SHM: u32 = 1 << 7;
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

// The kernel is not trusted, since programs in the guest may have found a way into it. It has
// numbers for sizes and counts that are only limited by its memory, and that can name the
// same memory many times. The following keeps what one call takes of the host's memory far
// below that, and the call short enough that the machine can be stopped.

/// How much is copied at a time.
const CHUNK: usize = 1 << 20;
/// How many buffers a read or write can have, like Linux's `IOV_MAX`.
const MAX_IOVECS: usize = 1024;
/// How much is written to the console at once. The caller is told if that is less.
const MAX_CONSOLE_WRITE: usize = 16 << 20;
/// What the kernel can wait for at once: it has a clock and the console.
const MAX_SUBSCRIPTIONS: usize = 64;
/// How many random bytes it gets at once.
const MAX_RANDOM: usize = 1 << 20;
/// How many files it can have open. It needs one more than there are at the start.
const MAX_FDS: usize = 16;

/// Whether someone waits for a snapshot.
#[derive(Default)]
enum Request {
    #[default]
    None,
    Waiting {
        /// Whether the machine is to end with it.
        last: bool,
        reply: Sender<Answer>,
        /// How often the guest has said that it could not stop. After the last attempt,
        /// nobody listens to that.
        failed: u32,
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
    /// The first processor waits for `wake`, or is about to. It only changes with `input`
    /// locked.
    sleeping: AtomicBool,
    /// Interrupts that the kernel has not been told of. Only the threads of processors
    /// touch guest memory, so the first one moves them to the interrupt word, in the
    /// kernel's next host call.
    irqs: AtomicU32,
    /// The address of that word, once there is a kernel.
    pub irq_word: AtomicUsize,
    stop: AtomicBool,
    /// Where the other processors wait.
    parking: Arc<Parking>,
    /// How the machine ended, by the processor that was first.
    exit: Mutex<Option<Exit>>,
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
    /// If the machine shares files in memory.
    pub shm: Option<shm::Device>,
    /// The directories that the machine has, if any.
    pub shares: OnceLock<Vec<Served>>,
    #[cfg(feature = "jit")]
    pub jit: Arc<crate::jit::Counts>,
}

impl Shared {
    pub fn new(deadline: Option<Instant>, parking: Arc<Parking>, net: Option<Link>) -> Self {
        Self { deadline, parking, net, ..Self::default() }
    }

    /// A processor has ended, and with it the machine.
    pub fn end(&self, exit: Exit) {
        self.exit().get_or_insert(exit);
        self.stop();
    }

    pub fn exit(&self) -> MutexGuard<'_, Option<Exit>> {
        self.exit.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The machine has ended. Lets go of what depends on it.
    pub fn shut_down(&self) {
        *self.request() = Request::Ended;
        self.vsock.shut_down();
        if let Some(net) = &self.net {
            net.shut_down();
        }
        if let Some(shm) = &self.shm {
            shm.end();
        }
    }

    /// Everything that a restored machine has to be told of.
    pub fn restore(&self, data: &Data) {
        self.input().extend(&data.input);
        self.console_size.store(data.console_size, Ordering::Relaxed);
        self.vsock.restore(&data.vsock);
        self.booted.store(true, Ordering::Relaxed);
        #[cfg(feature = "jit")]
        self.jit.known.restore(&data.known);
        // The kernel had not dealt with some of these, perhaps.
        self.raise(IRQ_CONSOLE | IRQ_NET | IRQ_VSOCK | IRQ_SHM);
    }

    /// Which code was compiled, for a snapshot.
    fn known_code(&self) -> Vec<u64> {
        #[cfg(feature = "jit")]
        return self.jit.known.save();
        #[cfg(not(feature = "jit"))]
        Vec::new()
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
            request => *request = Request::Waiting { last, reply, failed: 0 },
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

    /// Whether the machine is to end as soon as it can.
    pub fn is_over(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || self.is_late()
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
        self.parking.close();
    }

    /// Wakes the first processor, if it waits, because the interrupt word has changed.
    fn wake_first(&self) {
        let input = self.input();
        let sleeping = self.sleeping.load(Ordering::Relaxed);
        drop(input);
        if sleeping {
            self.wake.notify_all();
        }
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

/// What the guest writes.
pub struct Console {
    pub sink: ConsoleSink,
    stderr: Vec<u8>,
}

/// What all processors of a machine have in common.
#[derive(Clone)]
pub struct Common {
    pub shared: Arc<Shared>,
    #[cfg_attr(not(feature = "smp"), allow(dead_code))]
    pub memory: SharedMemory,
    console: Arc<Mutex<Console>>,
    started: Instant,
    /// What the guest's monotonic clock showed then.
    clock: Duration,
    /// How many processors there are to be.
    pub cpus: usize,
    /// How much stack a task of the kernel can use.
    pub kernel_stack: usize,
    /// The machine goes on from a snapshot.
    pub restored: bool,
    /// The threads of all but the first.
    pub threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    #[cfg(feature = "jit")]
    pub jit: Option<crate::jit::Start>,
    #[cfg(feature = "jit")]
    pub jit_profile: Option<crate::JitProfile>,
}

impl Common {
    pub fn new(shared: Arc<Shared>, memory: SharedMemory, sink: ConsoleSink, clock: Duration) -> Self {
        Self {
            shared,
            memory,
            console: Arc::new(Mutex::new(Console { sink, stderr: Vec::new() })),
            started: Instant::now(),
            clock,
            cpus: 1,
            kernel_stack: fiber::KERNEL_STACK,
            restored: false,
            threads: Arc::default(),
            #[cfg(feature = "jit")]
            jit: None,
            #[cfg(feature = "jit")]
            jit_profile: None,
        }
    }

    fn monotonic(&self) -> Duration {
        self.clock.saturating_add(self.started.elapsed())
    }

    fn console(&self) -> MutexGuard<'_, Console> {
        self.console.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs one more processor.
    #[cfg(feature = "smp")]
    fn start_cpu(&self, cpu: usize, idle: i64) -> std::io::Result<()> {
        let common = self.clone();
        let run = move || {
            let host = HostState::another(common.clone(), cpu);
            let current = host.current.clone();
            let exit = match Kernel::another(common.memory, Box::new(host)) {
                Some(kernel) if common.restored => {
                    fiber::run(kernel, &current, common.kernel_stack, move |kernel| kernel.resume_cpu(idle))
                }
                Some(kernel) => {
                    fiber::run(kernel, &current, common.kernel_stack, move |kernel| kernel.start_cpu(idle))
                }
                None => Exit::Trap("the kernel starts a processor too early".into()),
            };
            common.shared.end(exit);
        };
        let thread = std::thread::Builder::new().name(format!("unkernel-{cpu}")).spawn(run)?;
        self.threads.lock().unwrap_or_else(PoisonError::into_inner).push(thread);
        Ok(())
    }
}

/// One processor.
pub struct HostState {
    common: Common,
    cpu: usize,
    pub current: Current,
    /// NUL-terminated.
    args: Vec<Vec<u8>>,
    initrd: Vec<u8>,
    disks: Vec<Attached>,
    fds: BTreeMap<i32, Fd>,
    /// The bits of the others that the first one has started.
    #[cfg(feature = "smp")]
    running: u32,
    /// For data on its way between a device and the guest's memory, to which nobody can
    /// have a reference: other processors use it.
    buffer: Vec<u8>,
}

impl HostState {
    /// The first processor.
    pub fn new(common: Common, cmdline: &str, initrd: Vec<u8>, disks: Vec<Attached>) -> Self {
        Self {
            common,
            cpu: 0,
            current: Current::default(),
            args: vec![b"vmlinux\0".to_vec(), [cmdline.as_bytes(), b"\0"].concat()],
            initrd,
            disks,
            fds: [(0, Fd::Stdin), (1, Fd::Stdout), (2, Fd::Stderr), (3, Fd::Root)].into(),
            #[cfg(feature = "smp")]
            running: 0,
            buffer: Vec::new(),
        }
    }

    /// One that has no devices, as the kernel knows.
    #[cfg(feature = "smp")]
    fn another(common: Common, cpu: usize) -> Self {
        let fds = [(1, Fd::Stdout), (2, Fd::Stderr)].into();
        Self { cpu, args: Vec::new(), fds, ..Self::new(common, "", Vec::new(), Vec::new()) }
    }

    /// Ends the machine if it was told to stop, and hands over interrupts.
    fn poll_host(&mut self, mem: Memory<'_>) {
        if self.common.shared.stop.load(Ordering::Relaxed) {
            self.current.exit(Exit::Stopped);
        }
        if self.cpu != 0 {
            return;
        }
        if self.common.shared.is_late() {
            self.current.exit(Exit::TimedOut);
        }
        if let Some(shm) = &self.common.shared.shm {
            shm.gate.pass();
        }
        if self.common.shared.irqs.load(Ordering::Relaxed) != 0 {
            self.take_irqs(mem);
        }
    }

    fn take_irqs(&mut self, mem: Memory<'_>) {
        let irqs = self.common.shared.irqs.swap(0, Ordering::Relaxed);
        let at = self.common.shared.irq_word.load(Ordering::Relaxed);
        mem.fetch_or_u32(at, irqs).expect("the interrupt word is in memory");
    }

    /// Nanoseconds; `None` for a clock that does not exist.
    fn clock(&self, id: u32) -> Option<u64> {
        let t = match id {
            0 => SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
            1..=3 => self.common.monotonic(),
            _ => return None,
        };
        Some(t.as_nanos() as u64)
    }

    fn try_fd_write(
        &mut self,
        mem: Memory<'_>,
        fd: i32,
        iovs: i32,
        n: i32,
    ) -> Result<Result<u32, i32>, Fault> {
        let mut total = 0;
        if addr(n) > MAX_IOVECS {
            return Ok(Err(errno::INVAL));
        }
        for i in 0..addr(n) {
            let (at, len) = iovec(mem, iovs, i)?;
            mem.check(at, len)?;
            let len = len.min(MAX_CONSOLE_WRITE - total);
            // Also once if there is nothing, for the error.
            for done in (0..len.max(1)).step_by(CHUNK) {
                let data = mem.read_vec(at + done, (len - done).min(CHUNK))?;
                let mut console = self.common.console();
                let Console { sink, stderr } = &mut *console;
                match self.fds.get(&fd) {
                    Some(Fd::Stdout) => sink(&data),
                    Some(Fd::Stderr) => {
                        stderr.extend_from_slice(&data);
                        let excess = stderr.len().saturating_sub(STDERR_KEPT);
                        stderr.drain(..excess);
                    }
                    _ => return Ok(Err(errno::BADF)),
                }
            }
            total += len;
        }
        Ok(Ok(total as u32))
    }

    fn try_fd_read(
        &mut self,
        mem: Memory<'_>,
        fd: i32,
        iovs: i32,
        n: i32,
    ) -> Result<Result<u32, i32>, Fault> {
        let mut total = 0;
        if addr(n) > MAX_IOVECS {
            return Ok(Err(errno::INVAL));
        }
        for i in 0..addr(n) {
            let (at, len) = iovec(mem, iovs, i)?;
            mem.check(at, len)?;
            let got = match self.fds.get_mut(&fd) {
                Some(Fd::Stdin) => {
                    let mut input = self.common.shared.input();
                    let got = input.len().min(len);
                    let data: Vec<u8> = input.drain(..got).collect();
                    mem.write(at, &data)?;
                    if got == 0 && len != 0 && total == 0 {
                        return Ok(Err(errno::AGAIN));
                    }
                    got
                }
                Some(Fd::Initrd { pos }) => {
                    let rest = &self.initrd[*pos..];
                    let got = rest.len().min(len);
                    mem.write(at, &rest[..got])?;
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
        mem: Memory<'_>,
        subs: i32,
        events: i32,
        n: i32,
        nevents: i32,
    ) -> Result<i32, Fault> {
        let n = addr(n);
        if !(1..=MAX_SUBSCRIPTIONS).contains(&n) {
            return Ok(errno::INVAL);
        }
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
            self.sleep(mem, wait.map(Duration::from_nanos));
            self.poll_host(mem);
            ready = self.ready(&subs);
        }

        for (i, (userdata, tag, error, nbytes)) in ready.iter().enumerate() {
            let at = addr(events) + EVENT_SIZE * i;
            mem.fill(at, EVENT_SIZE, 0)?;
            mem.write_u64(at, *userdata)?;
            mem.write_u16(at + 8, *error as u16)?;
            mem.write_u8(at + 10, *tag)?;
            mem.write_u64(at + 16, *nbytes)?;
        }
        mem.write_u32(addr(nevents), ready.len() as u32)?;
        Ok(errno::SUCCESS)
    }

    /// Blocks the thread until an interrupt, a stop, or for `timeout`. The
    /// kernel only waits when it is idle, so there is no other task to run.
    fn sleep(&self, mem: Memory<'_>, timeout: Option<Duration>) {
        let until = timeout.and_then(|t| Instant::now().checked_add(t));
        let until = until.into_iter().chain(self.common.shared.deadline).min();
        let shared = &self.common.shared;
        // Other processors change this, and call `wake_first` then.
        let word = shared.irq_word.load(Ordering::Relaxed);
        let interrupted = || cfg!(feature = "smp") && mem.read_u32(word) != Ok(0);
        if let Some(shm) = &shared.shm {
            shm.gate.sleep();
        }
        let mut input = shared.input();
        shared.sleeping.store(true, Ordering::Relaxed);
        while shared.irqs.load(Ordering::Relaxed) == 0
            && !shared.stop.load(Ordering::Relaxed)
            && !interrupted()
        {
            input = match until {
                None => shared.wake.wait(input).unwrap_or_else(PoisonError::into_inner),
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    shared.wake.wait_timeout(input, left).unwrap_or_else(PoisonError::into_inner).0
                }
            };
        }
        shared.sleeping.store(false, Ordering::Relaxed);
        drop(input);
        if let Some(shm) = &shared.shm {
            shm.gate.wake();
        }
    }

    fn subscription(&self, mem: Memory<'_>, at: usize) -> Result<Sub, Fault> {
        let kind = match mem.read_u8(at + 8)? {
            0 => {
                let id = mem.read_u32(at + 16)?;
                let timeout = mem.read_u64(at + 24)?;
                let absolute = mem.read_u16(at + 40)? & 1 != 0;
                let now = if absolute { 0 } else { self.clock(id).unwrap_or(0) };
                SubKind::Clock { id, deadline: now.saturating_add(timeout) }
            }
            1 => SubKind::Read(mem.read_u32(at + 16)? as i32),
            tag => SubKind::Write(tag, mem.read_u32(at + 16)? as i32),
        };
        Ok(Sub { userdata: mem.read_u64(at)?, kind })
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
                    Some(Fd::Stdin) => match self.common.shared.input().len() {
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

    fn save(&mut self, mem: Memory<'_>, free: &[u8], last: bool) -> Result<Snapshot, Error> {
        if !last && self.disks.iter().any(|d| !d.read_only()) {
            // The guest has parts of the file system in memory. It would not match
            // what this machine writes from now on.
            return Err(Error::Snapshot("a machine with a writable disk can only be suspended".into()));
        }
        let mut disks = Vec::new();
        for disk in &mut self.disks {
            disks.push(disk.save()?);
        }
        // Before anything here is locked, because it waits for their threads.
        let served = self.common.shared.shares.get().map_or(&[][..], |served| served);
        let (shares, vsock) = share::save(served, &self.common.shared.vsock);
        let save = || snapshot::Memory::save(mem, free);
        let (memory, shm) = match &self.common.shared.shm {
            Some(shm) => {
                let (memory, files) = shm.save(save);
                (memory, Some(files))
            }
            None => (save(), None),
        };
        Ok(Snapshot::new(Data {
            pages: mem.len() / PAGE_SIZE,
            memory,
            shm,
            cpus: self.common.cpus,
            clock: self.common.monotonic(),
            console_size: self.common.shared.console_size.load(Ordering::Relaxed),
            input: self.common.shared.input().iter().copied().collect(),
            disks,
            network: self.common.shared.net.as_ref().map(Link::connections),
            vsock,
            shares,
            known: self.common.shared.known_code(),
        }))
    }

    fn try_block_submit(&mut self, mem: Memory<'_>, req: usize) -> Result<i32, Fault> {
        let dev = mem.read_u32(req)? as usize;
        let op = mem.read_u32(req + 4)?;
        let sector = mem.read_u64(req + 8)?;
        let bytes = mem.read_u64(req + 16)?;
        let nseg = mem.read_u32(req + 24)? as usize;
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
            let (at, len) = (mem.read_u64(seg)? as usize, mem.read_u64(seg + 8)? as usize);
            if len as u64 > end - offset {
                return Ok(-EIO);
            }
            mem.check(at, len)?;
            for done in (0..len).step_by(CHUNK) {
                // All of a disk can be a single request.
                if self.common.shared.is_over() {
                    return Ok(-EIO);
                }
                let (at, len) = (at + done, (len - done).min(CHUNK));
                self.buffer.resize(len.max(self.buffer.len()), 0);
                let data = &mut self.buffer[..len];
                if op == block::OP_READ {
                    if disk.read_at(offset, data).is_err() {
                        return Ok(-EIO);
                    }
                    mem.write(at, data)?;
                } else {
                    mem.read(at, data)?;
                    if disk.write_at(offset, data).is_err() {
                        return Ok(-EIO);
                    }
                }
                offset += len as u64;
            }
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

fn iovec(mem: Memory<'_>, iovs: i32, i: usize) -> Result<(usize, usize), Fault> {
    let at = addr(iovs) + 8 * i;
    Ok((mem.read_u32(at)? as usize, mem.read_u32(at + 4)? as usize))
}

fn status(r: std::io::Result<()>) -> i32 {
    if r.is_ok() { 0 } else { -EIO }
}

fn wasi(r: Result<i32, Fault>) -> i32 {
    r.unwrap_or(errno::FAULT)
}

/// Stores the count of a read or write.
fn counted(mem: Memory<'_>, at: i32, r: Result<Result<u32, i32>, Fault>) -> i32 {
    wasi(r.and_then(|r| match r {
        Ok(total) => mem.write_u32(addr(at), total).map(|()| errno::SUCCESS),
        Err(e) => Ok(e),
    }))
}

impl HostCalls for HostState {
    fn switch_to(&mut self, _: Memory<'_>, prev: i64, next: i64, is_new: i32, prev_dead: i32) -> i64 {
        self.current.switch(prev, next, is_new != 0, prev_dead != 0)
    }

    #[cfg(feature = "smp")]
    fn cpu_count(&mut self, _: Memory<'_>) -> i32 {
        self.common.cpus as i32
    }

    #[cfg(feature = "smp")]
    fn cpu_start(&mut self, _: Memory<'_>, cpu: i32, idle: i64) -> i32 {
        let cpu = cpu as u32 as usize;
        if self.cpu != 0 || !(1..self.common.cpus).contains(&cpu) {
            return -ENOSYS;
        }
        if self.running & 1 << cpu != 0 {
            return -EBUSY;
        }
        self.running |= 1 << cpu;
        self.common.start_cpu(cpu, idle).map_or(-EAGAIN, |()| 0)
    }

    #[cfg(feature = "smp")]
    fn stack_drop(&mut self, _: Memory<'_>, task: i64) {
        self.current.drop_stack(task);
    }

    fn notified(&mut self, addr: u64) {
        let shared = &self.common.shared;
        if self.cpu != 0 && addr == shared.irq_word.load(Ordering::Relaxed) as u64 {
            shared.wake_first();
        }
    }

    fn closed(&mut self) -> ! {
        self.current.exit(Exit::Stopped)
    }

    fn console_size(&mut self, _: Memory<'_>) -> i32 {
        self.common.shared.console_size.load(Ordering::Relaxed) as i32
    }

    fn block_info(&mut self, mem: Memory<'_>, dev: i32, info: i64) -> i32 {
        let Some(disk) = self.disks.get(dev as u32 as usize) else { return -ENODEV };
        let mut flags = block::FLAG_FLUSH;
        if disk.read_only() {
            flags |= block::FLAG_READ_ONLY;
        }
        let at = info as usize;
        let write = || {
            mem.write_u64(at, disk.size())?;
            mem.write_u32(at + 8, flags)?;
            mem.write_u32(at + 12, 512)
        };
        write().map_or(-EFAULT, |()| 0)
    }

    fn block_submit(&mut self, mem: Memory<'_>, req: i64) -> i32 {
        self.try_block_submit(mem, req as usize).unwrap_or(-EFAULT)
    }

    fn net_init(&mut self, mem: Memory<'_>, mac: i64) -> i64 {
        if self.common.shared.net.is_none() {
            return -i64::from(ENODEV);
        }
        mem.write(mac as usize, &net::GUEST_MAC).map_or(-i64::from(EFAULT), |()| 0)
    }

    fn net_send(&mut self, mem: Memory<'_>, buf: i64, len: i64) -> i64 {
        if len as u64 > net::MAX_FRAME as u64 {
            return -i64::from(EINVAL);
        }
        let Ok(frame) = mem.read_vec(buf as usize, len as usize) else { return -i64::from(EFAULT) };
        if let Some(net) = &self.common.shared.net {
            net.send(&frame);
        }
        len
    }

    fn net_rx_len(&mut self, _: Memory<'_>) -> i64 {
        self.common.shared.net.as_ref().map_or(0, |net| net.next_len() as i64)
    }

    fn net_recv(&mut self, mem: Memory<'_>, buf: i64, max: i64) -> i64 {
        let Some(frame) = self.common.shared.net.as_ref().and_then(Link::receive) else { return 0 };
        if buf != 0 {
            let n = frame.len().min(max as usize);
            if mem.write(buf as usize, &frame[..n]).is_err() {
                return -i64::from(EFAULT);
            }
        }
        frame.len() as i64
    }

    fn vsock_init(&mut self, _: Memory<'_>, _guest_cid: i32, max_packet: i32) -> i32 {
        if self.common.shared.vsock.start(max_packet as u32) { 0 } else { -ENODEV }
    }

    fn vsock_send(&mut self, mem: Memory<'_>, header: i64, data: i64, len: i32) -> i32 {
        // No connection takes more.
        if addr(len) > vsock::BUFFER as usize {
            return -EINVAL;
        }
        let mut header_bytes = [0; vsock::HEADER];
        let header = mem.read(header as usize, &mut header_bytes);
        // Without data, the pointer means nothing.
        let data = if len == 0 { Ok(Vec::new()) } else { mem.read_vec(data as usize, addr(len)) };
        let (Ok(()), Ok(data)) = (header, data) else { return -EFAULT };
        let mut raise = false;
        let taken = self.common.shared.vsock.send(&header_bytes, &data, &mut raise);
        if raise {
            self.common.shared.raise(IRQ_VSOCK);
        }
        if taken { 0 } else { -EAGAIN }
    }

    fn vsock_rx_len(&mut self, _: Memory<'_>) -> i32 {
        self.common.shared.vsock.next_len() as i32
    }

    fn vsock_recv(&mut self, mem: Memory<'_>, buf: i64, max: i32) -> i32 {
        let mut raise = false;
        let packet = self.common.shared.vsock.receive(&mut raise);
        if raise {
            self.common.shared.raise(IRQ_VSOCK);
        }
        let Some(packet) = packet else { return 0 };
        if buf != 0 {
            let n = packet.len().min(addr(max));
            if mem.write(buf as usize, &packet[..n]).is_err() {
                return -EFAULT;
            }
        }
        packet.len() as i32
    }

    fn vsock_keep(&mut self, _: Memory<'_>, guest_port: i32, host_port: i32) -> i32 {
        self.common.shared.vsock.is_connected(guest_port as u32, host_port as u32).into()
    }

    fn shm_init(&mut self, _: Memory<'_>, size: i32) -> i32 {
        match self.common.shared.shm {
            Some(_) if addr(size) == shm::REQUEST => 0,
            Some(_) => -EINVAL,
            None => -ENODEV,
        }
    }

    fn shm_request(&mut self, mem: Memory<'_>, buf: i64, max: i32) -> i32 {
        let request = self.common.shared.shm.as_ref().and_then(shm::Device::next_request);
        let Some(request) = request else { return 0 };
        let n = request.len().min(addr(max));
        // Nobody else gives it a wrong address.
        let _ = mem.write(buf as usize, &request[..n]);
        n as i32
    }

    fn shm_reply(&mut self, _: Memory<'_>, tag: i32, result: i32) {
        if self.common.shared.shm.as_ref().is_some_and(|shm| shm.reply(tag as u32, result)) {
            self.common.shared.raise(IRQ_SHM);
        }
    }

    fn shm_attach(
        &mut self,
        mem: Memory<'_>,
        id: i32,
        flags: i32,
        _generation: i32,
        size: i64,
        pages: i64,
        count: i32,
    ) {
        let Some(shm) = &self.common.shared.shm else { return };
        // Without any, the pointer means nothing. No file has more than all pages.
        let pages = match addr(count) {
            0 => Ok(Vec::new()),
            count if count > mem.len() / shm::PAGE as usize => Err(Fault),
            count => mem.read_vec(pages as usize, count * 4),
        };
        // If they are wrong, there is no such file.
        shm.attach(id as u32, flags as u32, size as u64, &pages.unwrap_or_default());
    }

    fn shm_detach(&mut self, _: Memory<'_>, id: i32) {
        if let Some(shm) = &self.common.shared.shm {
            shm.detach(id as u32);
        }
    }

    fn snapshot_point(
        &mut self,
        mem: Memory<'_>,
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
            if let Request::Waiting { reply, failed, .. } = &mut *self.common.shared.request()
                && *failed < SNAPSHOT_ATTEMPTS
            {
                *failed += 1;
                let name = mem.read_vec(blocker as usize, 64).unwrap_or_default();
                let name = String::from_utf8_lossy(name.split(|b| *b == 0).next().unwrap_or_default());
                let why = format!("the guest's task {name:?} did not stop (error {})", result.wrapping_neg());
                let _ = reply.send(Answer::Running(why));
            }
            return 0;
        }
        let request = std::mem::take(&mut *self.common.shared.request());
        let Request::Waiting { last, reply, .. } = request else { return -EBUSY };
        let answer = match snapshot::free_map(mem, free_map as u64, free_bits as u64) {
            Ok(free) => self.save(mem, &free, last),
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

    fn random_get(&mut self, mem: Memory<'_>, buf: i32, len: i32) -> i32 {
        if mem.check(addr(buf), addr(len)).is_err() {
            return errno::FAULT;
        }
        if addr(len) > MAX_RANDOM {
            return errno::INVAL;
        }
        let mut bytes = vec![0; addr(len)];
        match getrandom::fill(&mut bytes) {
            Ok(()) => wasi(mem.write(addr(buf), &bytes).map(|()| errno::SUCCESS)),
            Err(_) => errno::IO,
        }
    }

    fn clock_time_get(&mut self, mem: Memory<'_>, id: i32, _precision: i64, time: i32) -> i32 {
        self.poll_host(mem);
        match self.clock(id as u32) {
            Some(now) => wasi(mem.write_u64(addr(time), now).map(|()| errno::SUCCESS)),
            None => errno::INVAL,
        }
    }

    fn proc_exit(&mut self, _: Memory<'_>, code: i32) {
        self.current.exit(if code == EXIT_PANIC {
            Exit::Panic(String::from_utf8_lossy(&self.common.console().stderr).trim().to_string())
        } else {
            Exit::Halt(code)
        })
    }

    fn fd_write(&mut self, mem: Memory<'_>, fd: i32, iovs: i32, n: i32, nwritten: i32) -> i32 {
        let r = self.try_fd_write(mem, fd, iovs, n);
        counted(mem, nwritten, r)
    }

    fn fd_read(&mut self, mem: Memory<'_>, fd: i32, iovs: i32, n: i32, nread: i32) -> i32 {
        let r = self.try_fd_read(mem, fd, iovs, n);
        counted(mem, nread, r)
    }

    fn poll_oneoff(&mut self, mem: Memory<'_>, subs: i32, events: i32, n: i32, nevents: i32) -> i32 {
        wasi(self.try_poll(mem, subs, events, n, nevents))
    }

    fn sched_yield(&mut self, mem: Memory<'_>) -> i32 {
        std::thread::yield_now();
        self.poll_host(mem);
        errno::SUCCESS
    }

    fn args_sizes_get(&mut self, mem: Memory<'_>, argc: i32, size: i32) -> i32 {
        let total: usize = self.args.iter().map(Vec::len).sum();
        wasi(
            mem.write_u32(addr(argc), self.args.len() as u32)
                .and_then(|()| mem.write_u32(addr(size), total as u32))
                .map(|()| errno::SUCCESS),
        )
    }

    fn args_get(&mut self, mem: Memory<'_>, argv: i32, buf: i32) -> i32 {
        let mut at = addr(buf);
        for (i, arg) in self.args.iter().enumerate() {
            let r = mem.write_u32(addr(argv) + 4 * i, at as u32).and_then(|()| mem.write(at, arg));
            if r.is_err() {
                return errno::FAULT;
            }
            at += arg.len();
        }
        errno::SUCCESS
    }

    fn fd_prestat_get(&mut self, mem: Memory<'_>, fd: i32, buf: i32) -> i32 {
        if !matches!(self.fds.get(&fd), Some(Fd::Root)) {
            return errno::BADF;
        }
        // A directory whose name, "/", has 1 byte.
        wasi(
            mem.write_u32(addr(buf), 0)
                .and_then(|()| mem.write_u32(addr(buf) + 4, 1))
                .map(|()| errno::SUCCESS),
        )
    }

    fn path_open(
        &mut self,
        mem: Memory<'_>,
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
        let Ok(name) = mem.read_vec(addr(path), addr(path_len)) else { return errno::FAULT };
        if name.strip_prefix(b"./").or(name.strip_prefix(b"/")).unwrap_or(&name) != b"initrd"
            || self.initrd.is_empty()
        {
            return errno::NOENT;
        }
        if oflags & DIRECTORY != 0 {
            return errno::NOTDIR;
        }
        if self.fds.len() >= MAX_FDS {
            return errno::NFILE;
        }
        let fd = (4..).find(|fd| !self.fds.contains_key(fd)).unwrap();
        self.fds.insert(fd, Fd::Initrd { pos: 0 });
        wasi(mem.write_u32(addr(opened), fd as u32).map(|()| errno::SUCCESS))
    }

    fn fd_close(&mut self, _: Memory<'_>, fd: i32) -> i32 {
        if !matches!(self.fds.get(&fd), Some(Fd::Initrd { .. })) {
            return errno::BADF;
        }
        self.fds.remove(&fd);
        self.common.shared.booted.store(true, Ordering::Relaxed);
        errno::SUCCESS
    }

    fn fd_filestat_get(&mut self, mem: Memory<'_>, fd: i32, buf: i32) -> i32 {
        let (filetype, size) = match self.fds.get(&fd) {
            Some(Fd::Initrd { .. }) => (4, self.initrd.len() as u64),
            Some(Fd::Root) => (3, 0),
            Some(_) => (2, 0),
            None => return errno::BADF,
        };
        let at = addr(buf);
        let write = || {
            mem.fill(at, 64, 0)?;
            mem.write_u8(at + 16, filetype)?;
            mem.write_u64(at + 24, 1)?;
            mem.write_u64(at + 32, size)?;
            Ok(errno::SUCCESS)
        };
        wasi(write())
    }

    #[cfg(feature = "jit")]
    fn jit(&mut self, env: unkernel_kernel::jit::Env) -> Option<Box<dyn unkernel_kernel::jit::Compiler>> {
        self.common.jit?(env, self.common.shared.jit.clone(), self.common.jit_profile.clone())
    }
}
