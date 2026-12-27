//! The unkernel Linux kernel (`arch/wasm`), transpiled ahead of time to Rust.
//!
//! This crate holds the generated code and nothing else, so that it is compiled
//! once: the generated `Instance` is generic over its host, and is instantiated
//! here with the concrete [`Host`]. The policy (what a host call does) lives
//! behind [`HostCalls`], in the `unkernel-aot` crate.
//!
//! The compiled form of this crate contains Linux and is **GPL-2.0-only**.

#[allow(warnings, clippy::all)]
mod kernel {
    include!(concat!(env!("OUT_DIR"), "/kernel/lib.rs"));
}

#[cfg(feature = "jit")]
pub mod jit;
mod memory;
mod parking;
mod stack;

pub use kernel::Wasm2RsTrap as Trap;
pub use memory::{Fault, Memory, SharedMemory};
pub use parking::Parking;
use parking::Waited;

/// The initramfs that unkernel bundles: an uncompressed `newc` cpio archive
/// with busybox.
pub static INITRD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/initrd.cpio"));

/// The kernel command line that goes with [`INITRD`].
pub static CMDLINE: &str = include_str!(concat!(env!("OUT_DIR"), "/cmdline.txt"));

/// The SHA-256 of the kernel's module. The memory of a machine is of use to the same
/// kernel only.
pub static ID: [u8; 32] = include!(concat!(env!("OUT_DIR"), "/id.rs"));

pub const PAGE_SIZE: usize = 65536;

/// How many processors a guest can have.
pub const MAX_CPUS: usize = if cfg!(feature = "smp") { 16 } else { 1 };

/// The host interface of the kernel. Pointers are offsets into `mem`, the
/// guest's memory, and come from the guest.
///
/// Each processor of the guest has a [`Kernel`], and a value of this. All but the first
/// only use `switch_to` to `notified`, `random_get` to `fd_write`, `sched_yield` and `jit`.
///
/// `clock_time_get` to `fd_filestat_get` are WASI preview 1 calls and return a
/// WASI errno. The drivers return 0 or a negative Linux errno.
#[allow(clippy::too_many_arguments)]
pub trait HostCalls {
    /// Parks the running task `prev` and runs `next`: resumes it, or if
    /// `is_new`, calls [`Kernel::ret_from_fork`] on a new stack. Returns when
    /// `prev` is switched to again, with the task that did so. If `prev_dead`,
    /// it never returns and the stack can be dropped.
    fn switch_to(&mut self, mem: Memory<'_>, prev: i64, next: i64, is_new: i32, prev_dead: i32) -> i64;

    /// How many processors to use, if this is the first.
    #[cfg(feature = "smp")]
    fn cpu_count(&mut self, mem: Memory<'_>) -> i32;
    /// Calls [`Kernel::start_cpu`] with `idle`, in a new [`Kernel::another`] on another
    /// thread, if this is the first processor. Returns 0, or a negative errno.
    #[cfg(feature = "smp")]
    fn cpu_start(&mut self, mem: Memory<'_>, cpu: i32, idle: i64) -> i32;
    /// A task that `switch_to` has parked runs on another processor now. Its stack here
    /// can be dropped.
    #[cfg(feature = "smp")]
    fn stack_drop(&mut self, mem: Memory<'_>, task: i64);
    /// The guest wakes who waits for a change of this address: another processor, or the
    /// first one in `poll_oneoff`, if it is that of [`Kernel::irq_word`].
    fn notified(&mut self, addr: u64);
    /// The memory's [`Parking`] is closed. Must not return.
    fn closed(&mut self) -> !;

    fn console_size(&mut self, mem: Memory<'_>) -> i32;
    fn block_info(&mut self, mem: Memory<'_>, dev: i32, info: i64) -> i32;
    fn block_submit(&mut self, mem: Memory<'_>, req: i64) -> i32;
    /// Writes the network device's address, of 6 bytes, to `mac`.
    fn net_init(&mut self, mem: Memory<'_>, mac: i64) -> i64;
    fn net_send(&mut self, mem: Memory<'_>, buf: i64, len: i64) -> i64;
    /// The size of the frame that `net_recv` returns next, or 0.
    fn net_rx_len(&mut self, mem: Memory<'_>) -> i64;
    /// Returns the frame's size. If `buf` is 0, the frame is dropped.
    fn net_recv(&mut self, mem: Memory<'_>, buf: i64, max: i64) -> i64;
    fn vsock_init(&mut self, mem: Memory<'_>, guest_cid: i32, max_packet: i32) -> i32;
    fn vsock_send(&mut self, mem: Memory<'_>, header: i64, data: i64, len: i32) -> i32;
    /// The size of the packet that `vsock_recv` returns next, or 0.
    fn vsock_rx_len(&mut self, mem: Memory<'_>) -> i32;
    /// Returns the packet's size. If `buf` is 0, the packet is dropped.
    fn vsock_recv(&mut self, mem: Memory<'_>, buf: i64, max: i32) -> i32;
    /// Asked for each connection after [`Kernel::resume`]: whether the host still has
    /// it, or it is to be reset.
    fn vsock_keep(&mut self, mem: Memory<'_>, guest_port: i32, host_port: i32) -> i32;

    /// Whether there is a device that shares files in memory (`/dev/kwshm`). Its requests
    /// have `size` bytes. Bit 7 of the interrupt word says that there are some.
    fn shm_init(&mut self, mem: Memory<'_>, size: i32) -> i32;
    /// Writes the next request to `buf`, of `max` bytes, and returns its size, or 0.
    fn shm_request(&mut self, mem: Memory<'_>, buf: i64, max: i32) -> i32;
    /// The answer to a request: what it asked for, or a negative errno.
    fn shm_reply(&mut self, mem: Memory<'_>, tag: i32, result: i32);
    /// The file `id` has `size` bytes in `count` pages of 4 KiB, whose addresses are at
    /// `pages`, 32 bits each. These replace those that it had. If `flags` has bit 0, the
    /// host may write them. Bit 1 is set if a program of the guest asked for this.
    fn shm_attach(
        &mut self,
        mem: Memory<'_>,
        id: i32,
        flags: i32,
        generation: i32,
        size: i64,
        pages: i64,
        count: i32,
    );
    /// When this returns, the pages of file `id` are the guest's.
    fn shm_detach(&mut self, mem: Memory<'_>, id: i32);

    /// Bit 8 of the interrupt word asks for this. All tasks are parked such that
    /// [`Kernel::resume`] can go on with a copy of `mem`, if `result` is 0. Otherwise,
    /// it is a negative errno, and `blocker` a C string of up to 64 bytes: the name of
    /// the task that did not park, or `-`.
    ///
    /// `free_map` has `free_bits` bits. One is set if that page of 4 KiB is unused.
    ///
    /// When this returns, the tasks go on. It returns 0, or a negative errno: -EBUSY if
    /// nobody has asked, which the guest can cause.
    fn snapshot_point(
        &mut self,
        mem: Memory<'_>,
        result: i32,
        blocker: i64,
        free_map: i64,
        free_bits: i64,
    ) -> i32;

    fn random_get(&mut self, mem: Memory<'_>, buf: i32, len: i32) -> i32;
    fn clock_time_get(&mut self, mem: Memory<'_>, id: i32, precision: i64, time: i32) -> i32;
    /// Must not return.
    fn proc_exit(&mut self, mem: Memory<'_>, code: i32);
    fn fd_write(&mut self, mem: Memory<'_>, fd: i32, iovs: i32, n: i32, nwritten: i32) -> i32;
    fn fd_read(&mut self, mem: Memory<'_>, fd: i32, iovs: i32, n: i32, nread: i32) -> i32;
    fn poll_oneoff(&mut self, mem: Memory<'_>, subs: i32, events: i32, n: i32, nevents: i32) -> i32;
    fn sched_yield(&mut self, mem: Memory<'_>) -> i32;
    fn args_sizes_get(&mut self, mem: Memory<'_>, argc: i32, size: i32) -> i32;
    fn args_get(&mut self, mem: Memory<'_>, argv: i32, buf: i32) -> i32;
    fn fd_prestat_get(&mut self, mem: Memory<'_>, fd: i32, buf: i32) -> i32;
    fn path_open(
        &mut self,
        mem: Memory<'_>,
        dirfd: i32,
        dirflags: i32,
        path: i32,
        path_len: i32,
        oflags: i32,
        rights_base: i64,
        rights_inheriting: i64,
        fdflags: i32,
        opened: i32,
    ) -> i32;
    fn fd_close(&mut self, mem: Memory<'_>, fd: i32) -> i32;
    fn fd_filestat_get(&mut self, mem: Memory<'_>, fd: i32, buf: i32) -> i32;

    /// What compiles guest code for this kernel. Asked for once, when the emulator
    /// starts. If there is none, it interprets.
    #[cfg(feature = "jit")]
    fn jit(&mut self, env: jit::Env) -> Option<Box<dyn jit::Compiler>>;
}

/// The memory is a field, not a method of `dyn HostCalls`: every guest load and
/// store goes through it.
struct Host {
    /// Of `owner`.
    memory: Memory<'static>,
    /// The task that runs may not use its stack below this address.
    stack_limit: usize,
    owner: SharedMemory,
    calls: Box<dyn HostCalls>,
    #[cfg(feature = "jit")]
    jit: jit::Jit,
}

include!(concat!(env!("OUT_DIR"), "/host_impl.rs"));

/// The kernel used a device whose `init` said that it is absent.
#[cold]
fn absent_device(import: &str) -> ! {
    panic!("the kernel called {import}, of a device this host does not have")
}

impl Host {
    fn new(owner: SharedMemory, calls: Box<dyn HostCalls>) -> Self {
        Self {
            // SAFETY: nothing keeps a copy of this for longer than the host is there.
            memory: unsafe { std::mem::transmute::<Memory<'_>, Memory<'static>>(owner.view()) },
            owner,
            stack_limit: 0,
            calls,
            #[cfg(feature = "jit")]
            jit: jit::Jit::default(),
        }
    }

    /// Traps if the task has used all of the stack that it may. What is below that is for
    /// this trap, for host calls, and for one function that does not check.
    #[inline(always)]
    fn check_stack(&self) {
        if stack::pointer() < self.stack_limit {
            stack::exhausted();
        }
    }

    fn switch_to(&mut self, mem: Memory<'_>, prev: i64, next: i64, is_new: i32, prev_dead: i32) -> i64 {
        let limit = self.stack_limit;
        let from = self.calls.switch_to(mem, prev, next, is_new, prev_dead);
        // Others ran on their stacks, and have set theirs. For the compiler, nobody could
        // have done that while we have `self`, so it would leave out a plain store.
        // SAFETY: it is a field of ours.
        unsafe { std::ptr::write_volatile(&mut self.stack_limit, limit) };
        from
    }

    /// The kernel looks whether another processor has done something, in a loop. It may
    /// never do that, if the machine ends.
    #[inline(always)]
    fn relaxed(&mut self) {
        std::hint::spin_loop();
        if self.owner.parking().is_closed() {
            self.calls.closed();
        }
    }

    fn waited(&mut self, addr: u64, expected: u64, width: usize, timeout: i64) -> i32 {
        match self.owner.wait(addr, expected, width, timeout) {
            Waited::Closed => self.calls.closed(),
            waited => waited as i32,
        }
    }

    fn notified(&mut self, addr: u64, count: u32) -> i32 {
        let woken = self.owner.notify(addr, count);
        self.calls.notified(addr);
        woken as i32
    }
}

/// What the generated code uses while it starts, before anything else can.
#[cfg(not(feature = "smp"))]
impl Host {
    fn bytes(&self) -> &[u8] {
        self.memory.bytes()
    }
    fn bytes_mut(&mut self) -> &mut [u8] {
        self.memory.bytes_mut()
    }
}

/// An instantiated kernel, for one processor of a guest.
pub struct Kernel {
    instance: kernel::Instance<Host>,
}

impl Kernel {
    /// Instantiates the kernel in zeroed memory, for the first processor.
    ///
    /// # Panics
    ///
    /// If the memory is too small for the kernel image.
    pub fn new(memory: SharedMemory, calls: Box<dyn HostCalls>) -> Self {
        #[cfg(feature = "smp")]
        let instance = kernel::Instance::new(memory.clone(), Host::new(memory, calls));
        #[cfg(not(feature = "smp"))]
        let instance = kernel::Instance::new(Host::new(memory, calls));
        Self { instance }
    }

    /// Instantiates the kernel with the memory of an earlier one, which `fill` copies
    /// into zeroed memory. It then goes on with [`resume`](Self::resume). Pending
    /// interrupts are forgotten.
    ///
    /// # Panics
    ///
    /// Like [`new`](Self::new).
    pub fn restore(memory: SharedMemory, calls: Box<dyn HostCalls>, fill: impl FnOnce(Memory<'_>)) -> Self {
        let kernel = Self::new(memory.clone(), calls);
        let memory = memory.view();
        // The image that the instance starts with, whose data has changed since.
        let end = kernel.image_end().next_multiple_of(PAGE_SIZE).min(memory.len());
        memory.fill(0, end, 0).unwrap();
        fill(memory);
        memory.write_u32(kernel.irq_word(), 0).unwrap();
        kernel
    }

    /// Another processor, for [`start_cpu`](Self::start_cpu) or
    /// [`resume_cpu`](Self::resume_cpu). `None` if the first one has not started: this
    /// one would overwrite the kernel's data.
    #[cfg(feature = "smp")]
    pub fn another(memory: SharedMemory, calls: Box<dyn HostCalls>) -> Option<Self> {
        const INITIALIZED: u64 = 2;
        let is_initialized = memory.view().atomic_load(kernel::INIT_FLAG as u64, 4) == INITIALIZED;
        is_initialized.then(|| Self::new(memory, calls))
    }

    /// Has the kernel trap instead of using the stack below this address. This is for the
    /// stack that it runs on next, by [`start`](Self::start) or another method that does
    /// not return. Until there is a limit, it can overflow, which ends the process.
    ///
    /// Host calls and the trap itself go below, by what the caller has to know.
    pub fn set_stack_limit(&mut self, limit: usize) {
        self.instance.imports.stack_limit = limit;
    }

    /// What another processor does. Does not return.
    #[cfg(feature = "smp")]
    pub fn start_cpu(&mut self, idle: i64) {
        self.instance.kw_secondary_entry(idle);
    }

    /// Like [`start_cpu`](Self::start_cpu), if the first one did [`resume`](Self::resume).
    #[cfg(feature = "smp")]
    pub fn resume_cpu(&mut self, idle: i64) {
        self.instance.kw_secondary_resume(idle);
    }

    /// Continues what [`HostCalls::snapshot_point`] saw. Does not return, like
    /// [`start`](Self::start).
    pub fn resume(&mut self) {
        self.instance.kw_resume();
    }

    /// Boots. Does not return: the kernel ends through [`HostCalls::proc_exit`].
    pub fn start(&mut self) {
        self.instance._start();
    }

    /// The first code of a new task. Does not return.
    pub fn ret_from_fork(&mut self, prev: i64, next: i64) {
        self.instance.ret_from_fork(prev, next);
    }

    /// The address of the 32-bit word of pending host interrupts. It is the first
    /// processor's.
    pub fn irq_word(&self) -> usize {
        self.instance.wasm_host_irqs() as usize
    }

    /// The end of the kernel image in memory.
    pub fn image_end(&self) -> usize {
        self.instance._end() as usize
    }
}
