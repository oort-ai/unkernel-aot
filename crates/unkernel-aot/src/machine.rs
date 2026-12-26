use std::fmt;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Duration;

use unkernel_kernel::{Kernel, PAGE_SIZE};

use crate::host::{ConsoleSink, HostState, Shared};
use crate::{BlockDevice, Error, fiber};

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
    /// [`Machine::stop`] was called, or the machine was dropped.
    Stopped,
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Exit::Halt(code) => write!(f, "halted with code {code}"),
            Exit::Panic(why) => write!(f, "kernel panic: {why}"),
            Exit::Trap(why) => write!(f, "trap: {why}"),
            Exit::Stopped => f.write_str("stopped by the host"),
        }
    }
}

/// Configures a [`Machine`].
pub struct MachineBuilder {
    memory_mib: usize,
    cmdline: String,
    initrd: Vec<u8>,
    console: ConsoleSink,
    disks: Vec<Box<dyn BlockDevice>>,
}

impl MachineBuilder {
    /// The guest's memory (default 256 MiB, at most 4096). The host only
    /// commits what the guest touches.
    pub fn memory_mib(mut self, mib: usize) -> Self {
        self.memory_mib = mib;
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

    /// Receives what the guest writes to its console (`hvc0`), on the machine's
    /// thread. By default it is discarded.
    pub fn console(mut self, sink: impl FnMut(&[u8]) + Send + 'static) -> Self {
        self.console = Box::new(sink);
        self
    }

    /// Attaches a disk: the first is `/dev/wda`, then `/dev/wdb`, up to 16.
    pub fn disk(mut self, disk: impl BlockDevice + 'static) -> Self {
        self.disks.push(Box::new(disk));
        self
    }

    /// Boots the machine, on a thread of its own.
    pub fn spawn(self) -> Result<Machine, Error> {
        if self.memory_mib > 4096 {
            return Err(Error::Config("a guest can have at most 4096 MiB of memory".into()));
        }
        if self.disks.len() > 16 {
            return Err(Error::Config("a guest can have at most 16 disks".into()));
        }
        if self.cmdline.contains('\0') {
            return Err(Error::Config("the command line contains a NUL".into()));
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

        let shared = Arc::new(Shared::default());
        let (tx, exit) = mpsc::channel();
        let for_thread = shared.clone();
        let thread = std::thread::Builder::new().name("unkernel".into()).spawn(move || {
            let host = HostState::new(for_thread, &self.cmdline, self.initrd, self.console, self.disks);
            let current = host.current.clone();
            let irq_word = host.irq_word.clone();
            let kernel = Kernel::new(pages, Box::new(host));
            irq_word.set(kernel.irq_word());
            debug_assert!(kernel.image_end() + floor <= pages * PAGE_SIZE);
            // The receiver is gone if the machine was dropped.
            let _ = tx.send(fiber::run(kernel, &current));
        })?;
        Ok(Machine { shared, exit, ended: None, thread: Some(thread) })
    }
}

/// A running Linux machine. Dropping it stops it.
pub struct Machine {
    shared: Arc<Shared>,
    exit: mpsc::Receiver<Exit>,
    ended: Option<Exit>,
    thread: Option<JoinHandle<()>>,
}

impl Machine {
    /// A machine with the bundled busybox initramfs, 256 MiB of memory, and no
    /// access to anything of the host.
    pub fn builder() -> MachineBuilder {
        MachineBuilder {
            memory_mib: 256,
            cmdline: unkernel_kernel::CMDLINE.to_string(),
            initrd: unkernel_kernel::INITRD.to_vec(),
            console: Box::new(|_| {}),
            disks: Vec::new(),
        }
    }

    /// Types on the console.
    pub fn write(&self, bytes: impl AsRef<[u8]>) {
        self.shared.send(bytes.as_ref());
    }

    /// Tells the guest the size of its console.
    pub fn resize(&self, cols: u16, rows: u16) {
        self.shared.resize(cols, rows);
    }

    /// Ends the machine without shutting the guest down, like pulling the plug.
    pub fn stop(&self) {
        self.shared.stop();
    }

    /// Waits until the machine ends.
    pub fn wait(&mut self) -> Exit {
        if self.ended.is_none() {
            let exit = self.exit.recv();
            self.finish(exit.ok());
        }
        self.ended.clone().unwrap()
    }

    /// Waits until the machine ends, but no longer than `timeout`.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Option<Exit> {
        if self.ended.is_none() {
            match self.exit.recv_timeout(timeout) {
                Ok(exit) => self.finish(Some(exit)),
                Err(RecvTimeoutError::Timeout) => return None,
                Err(RecvTimeoutError::Disconnected) => self.finish(None),
            }
        }
        self.ended.clone()
    }

    fn finish(&mut self, exit: Option<Exit>) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.ended = Some(exit.unwrap_or_else(|| Exit::Trap("the machine's thread panicked".into())));
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.shared.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
