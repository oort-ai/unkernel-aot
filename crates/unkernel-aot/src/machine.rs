use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(feature = "smp")]
use unkernel_kernel::MAX_CPUS;
use unkernel_kernel::{Kernel, PAGE_SIZE, SharedMemory};

use crate::disk::Attached;
use crate::host::{Common, ConsoleSink, HostState, Shared};
use crate::layer::LayerDisk;
use crate::net::{self, Policy, Published};
use crate::snapshot::Snapshot;
use crate::{BlockDevice, Error, Network, Shm, fiber, shm};

/// Room that the kernel needs besides its image and the initramfs.
const MIN_FREE: usize = 32 << 20;

/// How a machine ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exit {
    /// The guest powered off or rebooted, with the kernel's exit code.
    Halt(i32),
    /// The kernel panicked, with this message.
    Panic(String),
    /// The kernel did something undefined, such as an access outside its
    /// memory. The host process is unharmed.
    Trap(String),
    /// [`Machine::stop`] or [`Machine::suspend`] was called, or the machine was dropped.
    Stopped,
    /// The time from [`MachineBuilder::timeout`] was up.
    TimedOut,
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Exit::Halt(code) => write!(f, "halted with code {code}"),
            Exit::Panic(why) => write!(f, "kernel panic: {why}"),
            Exit::Trap(why) => write!(f, "trap: {why}"),
            Exit::Stopped => f.write_str("stopped by the host"),
            Exit::TimedOut => f.write_str("timed out"),
        }
    }
}

/// Configures a [`Machine`].
pub struct MachineBuilder {
    memory_mib: usize,
    cpus: usize,
    cmdline: String,
    initrd: Vec<u8>,
    console: ConsoleSink,
    disks: Vec<Attached>,
    network: Network,
    shm: bool,
    timeout: Option<Duration>,
    restored: Option<Snapshot>,
    /// Whether that is of a `Child`.
    program: bool,
    kernel_stack: usize,
    #[cfg(feature = "jit")]
    pub(crate) jit: Option<crate::jit::Start>,
    #[cfg(feature = "jit")]
    jit_profile: Option<crate::JitProfile>,
}

impl MachineBuilder {
    /// The guest's memory (default 256 MiB, at most 4096). The host only
    /// commits what the guest touches.
    pub fn memory_mib(mut self, mib: usize) -> Self {
        self.memory_mib = mib;
        self
    }

    /// How many processors the guest has (default 1, at most 16). Each is a thread of the
    /// host. All but the first start when the guest has booted.
    #[cfg(feature = "smp")]
    pub fn cpus(mut self, cpus: usize) -> Self {
        self.cpus = cpus;
        self
    }

    /// Replaces the kernel command line.
    pub fn cmdline(mut self, cmdline: impl Into<String>) -> Self {
        self.cmdline = cmdline.into();
        self
    }

    /// Replaces the bundled initramfs. Its programs must be `linux/arm64`.
    pub fn initrd(mut self, cpio: impl Into<Vec<u8>>) -> Self {
        self.initrd = cpio.into();
        self
    }

    /// Receives what the guest writes to its console (`hvc0`), on a thread of the
    /// machine. By default it is discarded.
    pub fn console(mut self, sink: impl FnMut(&[u8]) + Send + 'static) -> Self {
        self.console = Box::new(sink);
        self
    }

    /// Attaches a disk: the first is `/dev/wda`, then `/dev/wdb`, up to 16.
    pub fn disk(mut self, disk: impl BlockDevice + 'static) -> Self {
        self.disks.push(Attached::Other(Box::new(disk)));
        self
    }

    pub(crate) fn layer(mut self, layer: LayerDisk) -> Self {
        self.disks.push(Attached::Layer(layer));
        self
    }

    /// Attaches a network device, `eth0`, with which the guest can reach what
    /// `network` allows, and be reached where that says so. If that is nothing, there is
    /// no device. The guest can get its address by DHCP, as the bundled initramfs does.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Lets the host use files in the guest's memory, with [`Machine::shm`] (default: no).
    /// A restored machine can if the saved one could.
    pub fn shm(mut self, on: bool) -> Self {
        self.shm = on;
        self
    }

    /// Stops the machine after this long (default: never).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Compiles guest code that runs often, like [`Command::jit`](crate::Command::jit).
    #[cfg(feature = "jit")]
    pub fn jit(mut self, on: bool) -> Self {
        self.jit = on.then_some(crate::jit::start);
        self
    }

    /// Compiles sooner what ran often in earlier machines, like
    /// [`Command::jit_profile`](crate::Command::jit_profile).
    #[cfg(feature = "jit")]
    pub fn jit_profile(mut self, profile: &crate::JitProfile) -> Self {
        self.jit_profile = Some(profile.clone());
        self
    }

    /// Boots the machine, on a thread of its own.
    pub fn spawn(self) -> Result<Machine, Error> {
        self.spawn_with(|_| ()).map(|(machine, ())| machine)
    }

    /// `setup` runs before the machine does.
    pub(crate) fn spawn_with<T>(
        mut self,
        setup: impl FnOnce(&Arc<Shared>) -> T,
    ) -> Result<(Machine, T), Error> {
        if self.memory_mib > 4096 {
            return Err(Error::Config("a guest can have at most 4096 MiB of memory".into()));
        }
        #[cfg(feature = "smp")]
        if !(1..=MAX_CPUS).contains(&self.cpus) {
            return Err(Error::Config(format!("a guest can have 1 to {MAX_CPUS} processors")));
        }
        if self.disks.len() > 16 {
            return Err(Error::Config("a guest can have at most 16 disks".into()));
        }
        if self.cmdline.contains('\0') {
            return Err(Error::Config("the command line contains a NUL".into()));
        }
        if let Some(snapshot) = self.restored.clone() {
            self.check_restored(&snapshot)?;
        }
        let pages = self.memory_mib * (1 << 20) / PAGE_SIZE;
        // The image is about 11 MiB; it is measured below, on the instance.
        let floor = self.initrd.len() + MIN_FREE;
        if pages * PAGE_SIZE < floor + (16 << 20) {
            return Err(Error::Config(format!(
                "{} MiB of memory is too little: the kernel and its initramfs need {}",
                self.memory_mib,
                (floor >> 20) + 17,
            )));
        }

        let memory = SharedMemory::new(pages);
        let parking = memory.parking().clone();
        let deadline = self.timeout.and_then(|t| Instant::now().checked_add(t));
        let old = self.restored.as_ref().and_then(|s| s.data().network.as_deref());
        let has_shm = match &self.restored {
            Some(snapshot) => snapshot.data().shm.is_some(),
            None => self.shm,
        };
        let new_shared = |net| {
            let mut shared = Shared::new(deadline, parking.clone(), net);
            shared.shm = has_shm.then(shm::Device::default);
            Arc::new(shared)
        };
        let (mut published, mut published_udp) = (Vec::new(), Vec::new());
        let (shared, network) = match Policy::new(&self.network)? {
            Some(policy) => {
                let ports = Published::listen(&self.network)?;
                published.extend(ports.iter().map(|p| (p.guest_port, p.address)));
                let udp = Published::listen_udp(&self.network)?;
                published_udp.extend(udp.iter().map(|p| (p.guest_port, p.address)));
                let (shared, thread) = net::start(policy, ports, udp, old, |link| new_shared(Some(link)))?;
                (shared, Some(thread))
            }
            None => (new_shared(None), None),
        };
        // From here on, also if the thread cannot be started, or panics.
        let down = ShutDown(shared.clone());
        if let Some(snapshot) = &self.restored {
            shared.restore(snapshot.data());
        }
        let extra = setup(&shared);
        let (tx, exit) = mpsc::channel();
        let for_thread = shared.clone();
        let thread = std::thread::Builder::new().name("unkernel".into()).spawn(move || {
            let _down = down;
            let clock = self.restored.as_ref().map_or(Duration::ZERO, |s| s.data().clock_to_restore());
            let mut common = Common::new(for_thread.clone(), memory.clone(), self.console, clock);
            common.cpus = self.cpus;
            common.kernel_stack = self.kernel_stack;
            common.restored = self.restored.is_some();
            #[cfg(feature = "jit")]
            {
                common.jit = self.jit;
                common.jit_profile = self.jit_profile;
            }
            let others = common.threads.clone();
            let host = HostState::new(common, &self.cmdline, self.initrd, self.disks);
            let current = host.current.clone();
            let host = Box::new(host);
            let shm_memory = memory.clone();
            let files = self.restored.as_ref().and_then(|s| s.data().shm.clone()).unwrap_or_default();
            let (kernel, first): (_, fn(&mut Kernel)) = match self.restored {
                Some(snapshot) => {
                    let saved = &snapshot.data().memory;
                    (Kernel::restore(memory, host, |mem| saved.restore(mem)), Kernel::resume)
                }
                None => (Kernel::new(memory, host), Kernel::start),
            };
            for_thread.irq_word.store(kernel.irq_word(), Ordering::Relaxed);
            if let Some(shm) = &for_thread.shm {
                shm.start(shm_memory, files);
            }
            debug_assert!(kernel.image_end() + floor <= pages * PAGE_SIZE);
            for_thread.end(fiber::run(kernel, &current, self.kernel_stack, first));
            // This was the only one that starts them.
            let others = std::mem::take(&mut *others.lock().unwrap_or_else(PoisonError::into_inner));
            for thread in others {
                let _ = thread.join();
            }
            // The receiver is gone if the machine was dropped.
            let _ = tx.send(for_thread.exit().take().unwrap());
        })?;
        let machine = Machine {
            shared,
            exit: Mutex::new(exit),
            ended: None,
            thread: Some(thread),
            network,
            published,
            published_udp,
            servers: Vec::new(),
        };
        Ok((machine, extra))
    }
}

impl MachineBuilder {
    /// Whether the machine is like the one that was saved.
    fn check_restored(&mut self, snapshot: &Snapshot) -> Result<(), Error> {
        let config = |why: &str| Err(Error::Config(format!("the snapshot cannot be restored: {why}")));
        if self.memory_mib != snapshot.memory_mib() || !self.cmdline.is_empty() || !self.initrd.is_empty() {
            return config("its memory, command line and initramfs cannot be changed");
        }
        if self.cpus != snapshot.data().cpus {
            return config("the number of its processors cannot be changed");
        }
        match (snapshot.data().vsock.is_used(), self.program) {
            (true, false) => return config("it is of a program, for `Command::restore`"),
            (false, true) => return config("it is of a machine, for `Machine::restore`"),
            _ => {}
        }
        match (snapshot.data().network.is_some(), self.network != Network::new()) {
            (true, false) => return config("the machine had a network, and needs one again"),
            (false, true) => return config("the machine had no network"),
            _ => {}
        }
        if self.shm && snapshot.data().shm.is_none() {
            return config("the machine did not share files in memory");
        }
        let expected = &snapshot.data().disks;
        if self.disks.len() != expected.len() {
            return config(&format!("it needs {} disks, not {}", expected.len(), self.disks.len()));
        }
        for (i, (disk, expected)) in self.disks.iter_mut().zip(expected).enumerate() {
            if disk.describe()? != *expected {
                return match disk {
                    Attached::Layer(_) => config("the layer has changed since, or is another one"),
                    Attached::Other(_) => config(&format!("disk {i} is not as it was")),
                };
            }
        }
        Ok(())
    }
}

struct ShutDown(Arc<Shared>);

impl Drop for ShutDown {
    fn drop(&mut self) {
        self.0.shut_down();
    }
}

/// A running Linux machine. Dropping it stops it.
pub struct Machine {
    pub(crate) shared: Arc<Shared>,
    /// In a mutex only so that threads can share the machine.
    exit: Mutex<mpsc::Receiver<Exit>>,
    ended: Option<Exit>,
    thread: Option<JoinHandle<()>>,
    network: Option<JoinHandle<()>>,
    /// Ports of the guest, and where the host listens for them.
    published: Vec<(u16, SocketAddr)>,
    published_udp: Vec<(u16, SocketAddr)>,
    /// Threads that serve the machine, and end after it.
    pub(crate) servers: Vec<JoinHandle<()>>,
}

impl Machine {
    /// A machine with the bundled busybox initramfs, 256 MiB of memory, and no
    /// access to anything of the host.
    pub fn builder() -> MachineBuilder {
        MachineBuilder {
            memory_mib: 256,
            cpus: 1,
            cmdline: unkernel_kernel::CMDLINE.to_string(),
            initrd: unkernel_kernel::INITRD.to_vec(),
            console: Box::new(|_| {}),
            disks: Vec::new(),
            network: Network::new(),
            shm: false,
            timeout: None,
            restored: None,
            program: false,
            kernel_stack: fiber::KERNEL_STACK,
            #[cfg(feature = "jit")]
            jit: None,
            #[cfg(feature = "jit")]
            jit_profile: None,
        }
    }

    /// A machine that goes on where another one was saved, by
    /// [`snapshot`](Self::snapshot) or [`suspend`](Self::suspend).
    ///
    /// It needs the same number of disks, with the same contents: only some blocks are
    /// compared. It needs a network if there was one, which can allow something else.
    /// The memory, processors, command line and initramfs cannot be set.
    pub fn restore(snapshot: &Snapshot) -> MachineBuilder {
        Self::restore_any(snapshot, false)
    }

    /// `program` says that the snapshot has to be of a [`Child`](crate::Child).
    pub(crate) fn restore_any(snapshot: &Snapshot, program: bool) -> MachineBuilder {
        MachineBuilder {
            memory_mib: snapshot.memory_mib(),
            cpus: snapshot.data().cpus,
            cmdline: String::new(),
            initrd: Vec::new(),
            restored: Some(snapshot.clone()),
            program,
            ..Self::builder()
        }
    }

    /// Saves the machine as it is now, and lets it go on.
    ///
    /// This takes as long as it takes the guest to stop all of its programs for a
    /// moment, and to copy the memory that it uses. In a restored machine, connections
    /// to the network are broken.
    ///
    /// Fails with [`Error::Snapshot`] if the machine has a disk that it can write:
    /// it would go on to change it, so that it does not fit the saved memory any more.
    /// Use [`suspend`](Self::suspend) then.
    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        self.shared.snapshot(false)
    }

    /// Saves the machine as it is now, and ends it with [`Exit::Stopped`]. If that
    /// fails, it goes on.
    ///
    /// Its disks are part of what was saved. Do not change them until it is restored,
    /// and to restore it more than once, give each a copy of its own; see
    /// [`MemDisk::fork`](crate::MemDisk::fork).
    pub fn suspend(&mut self) -> Result<Snapshot, Error> {
        let snapshot = self.shared.snapshot(true)?;
        self.wait();
        Ok(snapshot)
    }

    /// Where the host listens for a port of the guest that was
    /// [published](Network::publish). If there are several addresses, this is the first.
    pub fn published(&self, guest_port: u16) -> Option<SocketAddr> {
        self.published.iter().find(|(port, _)| *port == guest_port).map(|(_, address)| *address)
    }

    /// The same for a [UDP port](Network::publish_udp).
    pub fn published_udp(&self, guest_port: u16) -> Option<SocketAddr> {
        self.published_udp.iter().find(|(port, _)| *port == guest_port).map(|(_, address)| *address)
    }

    /// Types on the console.
    pub fn write(&self, bytes: impl AsRef<[u8]>) {
        self.shared.send(bytes.as_ref());
    }

    /// The files in the guest's memory, if it was [told](MachineBuilder::shm) to share
    /// them. Wait with [`Shm::create`] until the guest has its `/dev/shm`.
    pub fn shm(&self) -> Option<Shm> {
        self.shared.shm.as_ref().map(|_| Shm(self.shared.clone()))
    }

    /// Tells the guest the size of its console.
    pub fn resize(&self, cols: u16, rows: u16) {
        self.shared.resize(cols, rows);
    }

    /// Ends the machine without shutting the guest down, like pulling the plug.
    pub fn stop(&self) {
        self.shared.stop();
    }

    fn exit(&mut self) -> &mut mpsc::Receiver<Exit> {
        self.exit.get_mut().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the machine ends.
    pub fn wait(&mut self) -> Exit {
        if self.ended.is_none() {
            let exit = self.exit().recv();
            self.finish(exit.ok());
        }
        self.ended.clone().unwrap()
    }

    /// Waits until the machine ends, but no longer than `timeout`.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Option<Exit> {
        if self.ended.is_none() {
            match self.exit().recv_timeout(timeout) {
                Ok(exit) => self.finish(Some(exit)),
                Err(RecvTimeoutError::Timeout) => return None,
                Err(RecvTimeoutError::Disconnected) => self.finish(None),
            }
        }
        self.ended.clone()
    }

    fn join(&mut self) {
        let threads = self.thread.take().into_iter().chain(self.network.take());
        for thread in threads.chain(self.servers.drain(..)) {
            let _ = thread.join();
        }
    }

    fn finish(&mut self, exit: Option<Exit>) {
        self.join();
        self.ended = Some(exit.unwrap_or_else(|| Exit::Trap("the machine's thread panicked".into())));
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.shared.stop();
        self.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot(kernel_stack: usize) -> Exit {
        let mut builder = Machine::builder().timeout(Duration::from_secs(120));
        builder.kernel_stack = kernel_stack;
        let mut machine = builder.spawn().unwrap();
        machine.write("poweroff -f\n");
        machine.wait()
    }

    /// The kernel ends, and not this process. It is the same if it needs too much of a stack
    /// of the usual size.
    #[test]
    fn too_deep_calls_are_a_trap() {
        // With nothing, the first function traps, and with little, one that others called.
        for room in [0, 1 << 10, 2 << 10, 3 << 10] {
            assert_eq!(boot(room), Exit::Trap("call stack exhausted".into()), "{room}");
        }
        // There is far more than it needs.
        assert_eq!(boot(fiber::KERNEL_STACK / 8), Exit::Halt(0));
    }
}
