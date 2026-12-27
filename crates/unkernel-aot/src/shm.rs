//! Files in the guest's memory that the host reads and writes in place.
//!
//! The guest's driver keeps the pages of such a file where they are, and tells us their
//! addresses, until it takes them back. That is a call from the kernel, which waits for
//! `table` to be unlocked, so nobody uses a page after that.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, ErrorKind};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use unkernel_kernel::{Fault, Memory, SharedMemory};

use crate::Error;
use crate::host::{IRQ_SHM, Shared};
use crate::snapshot::{Decoder, Encoder};

/// The size of a request: an operation, a tag, an export and flags of 32 bits each, 64
/// bits for a size, and a name of up to 255 bytes with a NUL.
pub const REQUEST: usize = 24 + NAME;
const NAME: usize = 256;

const OPEN: u32 = 1;
const CREATE: u32 = 2;
const REFRESH: u32 = 3;
const CLOSE: u32 = 5;

/// The flags of an export.
const WRITABLE: u32 = 1;
const OF_GUEST: u32 = 2;

/// The driver has no more.
const MAX_EXPORTS: u32 = 4096;

pub const PAGE: u64 = 4096;

/// How long the guest may take for an answer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait before the next attempt, while the guest boots.
const RETRY: Duration = Duration::from_millis(5);

/// Files in the guest's memory, which the guest's programs have in `/dev/shm`, from
/// [`Child::shm`](crate::Child::shm) or [`Machine::shm`](crate::Machine::shm).
///
/// This is the fastest way to pass much data: the program can `mmap` such a file, and the
/// host copies to and from the same memory.
///
/// ```no_run
/// # use std::io::Write;
/// # use unkernel_aot::Command;
/// let script = "read size; sha256sum /dev/shm/input > /dev/shm/output; echo done";
/// let mut child = Command::new("sh").args(["-c", script]).shm(true).stdin_piped().spawn()?;
/// let shm = child.shm().unwrap();
/// let input = shm.create("input", 1 << 20)?;
/// input.write_at(0, &[7; 1 << 20])?;
/// // Tells the program that it is there.
/// writeln!(child.stdin.as_mut().unwrap(), "{}", 1 << 20)?;
/// # let mut line = [0; 5];
/// # std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut line)?;
/// // Once the program has said that it is done:
/// let output = shm.open("output")?;
/// let mut hash = vec![0; output.len()? as usize];
/// output.read_at(0, &mut hash)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// Clones are for the same machine. They do not keep it running, and all methods fail with
/// [`ErrorKind::BrokenPipe`] when it has ended.
#[derive(Clone)]
pub struct Shm(pub(crate) Arc<Shared>);

/// A file of [`Shm`]. The guest keeps its memory until this is dropped, also if it deletes
/// the file.
///
/// Without the feature `smp`, the guest does not run while the host copies. With it, the
/// guest can change the data at the same time, and what is read can then be any mix. The
/// two have to agree on who may write, and when: over the program's standard streams, or by
/// numbers in the file, with [`load_u32`](Self::load_u32) and
/// [`store_u32`](Self::store_u32).
///
/// Without `smp`, each access waits until the guest is idle, or looks at the time. If it
/// computes, that takes about 50 µs.
pub struct ShmFile {
    shared: Arc<Shared>,
    id: u32,
}

impl Shm {
    fn device(&self) -> &Device {
        device(&self.0)
    }

    /// Makes `/dev/shm/NAME`, for all users of the guest, with `size` bytes that are 0. It
    /// must not exist. While the guest boots, this waits.
    ///
    /// The guest needs its memory for more than this: all files that the host has open can
    /// use up to half of it.
    pub fn create(&self, name: &str, size: u64) -> io::Result<ShmFile> {
        const MODE: u32 = 0o666;
        let give_up = Instant::now() + TIMEOUT;
        loop {
            match self.device().request(&self.0, CREATE, 0, MODE, size, name) {
                // There is no `/dev/shm` yet.
                Err(e) if e.kind() == ErrorKind::NotFound && Instant::now() < give_up => {
                    std::thread::sleep(RETRY);
                }
                result => return result.map(|id| self.file(id)),
            }
        }
    }

    /// Opens `/dev/shm/NAME`, which a program has made. If the guest lets nobody write it,
    /// then the host cannot either.
    pub fn open(&self, name: &str) -> io::Result<ShmFile> {
        self.device().request(&self.0, OPEN, 0, 0, 0, name).map(|id| self.file(id))
    }

    /// Opens a file that has no name (`memfd_create`), by the number that a program got for
    /// it from the ioctl `KWSHM_IOC_EXPORT` of `/dev/kwshm`, and told the host.
    ///
    /// The host can use it until the program releases it, or closes that device.
    pub fn open_id(&self, id: u32) -> io::Result<ShmFile> {
        self.device().export(id, |_| ())?;
        Ok(self.file(id))
    }

    fn file(&self, id: u32) -> ShmFile {
        ShmFile { shared: self.0.clone(), id }
    }
}

impl ShmFile {
    fn device(&self) -> &Device {
        device(&self.shared)
    }

    /// Its number, which is another one each time that it is opened.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The size in bytes, as of when it was opened, or [`refresh`](Self::refresh)ed.
    #[allow(clippy::len_without_is_empty)] // As with `Metadata`.
    pub fn len(&self) -> io::Result<u64> {
        self.device().export(self.id, |e| e.size)
    }

    /// Whether the host may write it.
    pub fn is_writable(&self) -> io::Result<bool> {
        self.device().export(self.id, |e| e.flags & WRITABLE != 0)
    }

    /// Follows the file if a program has changed its size. Until then, the host has the old
    /// one, also of what is no longer in the file. Returns whether there was a change.
    pub fn refresh(&self) -> io::Result<bool> {
        self.device().request(&self.shared, REFRESH, self.id, 0, 0, "").map(|changed| changed != 0)
    }

    /// Fills `out` with what is at `offset`. Fails if the file does not have that much.
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let mut out = out;
        self.device().access(self.id, offset, out.len(), false, |mem, at, len| {
            let (now, later) = std::mem::take(&mut out).split_at_mut(len);
            out = later;
            mem.read(at, now)
        })
    }

    /// Writes at `offset`. Fails if it would not fit into the file.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut data = data;
        self.device().access(self.id, offset, data.len(), true, |mem, at, len| {
            let (now, later) = data.split_at(len);
            data = later;
            mem.write(at, now)
        })
    }

    /// Loads the little-endian number at `offset`, which has to be a multiple of 4. What the
    /// guest wrote before it stored this number, with an atomic store, is there as well.
    pub fn load_u32(&self, offset: u64) -> io::Result<u32> {
        let mut value = 0;
        self.atomic(offset, false, |mem, at| mem.load_u32(at).map(|v| value = v))?;
        Ok(value)
    }

    /// Stores a number like [`load_u32`](Self::load_u32) loads it. If the guest loads it, it
    /// also sees what was written before.
    pub fn store_u32(&self, offset: u64, value: u32) -> io::Result<()> {
        self.atomic(offset, true, |mem, at| mem.store_u32(at, value))
    }

    fn atomic(
        &self,
        offset: u64,
        write: bool,
        mut f: impl FnMut(Memory<'_>, usize) -> Result<(), Fault>,
    ) -> io::Result<()> {
        if !offset.is_multiple_of(4) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "the offset is not a multiple of 4"));
        }
        self.device().access(self.id, offset, 4, write, |mem, at, _| f(mem, at))
    }
}

impl Drop for ShmFile {
    fn drop(&mut self) {
        // The guest's own ones are not ours to close.
        if self.device().export(self.id, |e| e.flags & OF_GUEST == 0).unwrap_or(false) {
            self.device().close(self.id);
            self.shared.raise(IRQ_SHM);
        }
    }
}

fn device(shared: &Shared) -> &Device {
    shared.shm.as_ref().expect("there is only a handle if there is a device")
}

/// What a machine has if its guest is to have the driver.
#[derive(Default)]
pub struct Device {
    table: Mutex<Table>,
    started: Condvar,
    requests: Mutex<Requests>,
    /// Who may use the memory.
    pub gate: Gate,
}

#[derive(Default)]
struct Table {
    /// Once the guest runs, and as long as it does.
    memory: Option<SharedMemory>,
    has_ended: bool,
    exports: BTreeMap<u32, Export>,
}

#[derive(Default)]
struct Requests {
    /// Those that the driver has not taken.
    queue: VecDeque<(u32, [u8; REQUEST])>,
    /// By tag, who waits for the answer. If nobody does, a file that was opened is closed.
    waiting: HashMap<u32, Option<Sender<i32>>>,
    last_tag: u32,
    has_ended: bool,
}

/// What the driver has told of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    flags: u32,
    size: u64,
    pages: Vec<Run>,
}

/// Pages that are next to each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    /// In the file.
    offset: u64,
    /// In the guest's memory.
    address: u32,
    len: u64,
}

impl Export {
    /// `None` if there are not as many pages as it takes.
    fn new(flags: u32, size: u64, addresses: impl IntoIterator<Item = u32>) -> Option<Self> {
        let mut pages: Vec<Run> = Vec::new();
        let mut offset = 0;
        for address in addresses {
            match pages.last_mut() {
                Some(run) if u64::from(run.address) + run.len == u64::from(address) => run.len += PAGE,
                _ => pages.push(Run { offset, address, len: PAGE }),
            }
            offset += PAGE;
        }
        (size <= offset).then_some(Self { flags, size, pages })
    }

    /// Calls `f` with the addresses of a range, which has to be in the file.
    fn each(
        &self,
        offset: u64,
        len: usize,
        mut f: impl FnMut(usize, usize) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        let (mut at, mut left) = (offset, len);
        let first = self.pages.partition_point(|run| run.offset + run.len <= offset);
        for run in &self.pages[first..] {
            if left == 0 {
                break;
            }
            let skipped = at - run.offset;
            let n = left.min((run.len - skipped) as usize);
            f(run.address as usize + skipped as usize, n)?;
            at += n as u64;
            left -= n;
        }
        if left == 0 { Ok(()) } else { Err(Fault) }
    }

    pub fn encode(&self, w: &mut Encoder) {
        w.u32(self.flags);
        w.u64(self.size);
        w.u32(self.pages.iter().map(|run| (run.len / PAGE) as u32).sum());
        for run in &self.pages {
            (0..run.len / PAGE).for_each(|i| w.u32(run.address + (i * PAGE) as u32));
        }
    }

    pub fn decode(r: &mut Decoder<impl io::Read>, max_pages: u32) -> Result<Self, Error> {
        let (flags, size) = (r.u32()?, r.u64()?);
        let pages = (0..r.count(max_pages)?).map(|_| r.u32()).collect::<Result<Vec<_>, _>>()?;
        Self::new(flags, size, pages).ok_or_else(|| Error::Config("the snapshot is damaged".into()))
    }
}

/// All files that a snapshot has.
pub type Saved = BTreeMap<u32, Export>;

pub fn encode(saved: &Saved, w: &mut Encoder) {
    w.u32(saved.len() as u32);
    for (id, export) in saved {
        w.u32(*id);
        export.encode(w);
    }
}

pub fn decode(r: &mut Decoder<impl io::Read>, max_pages: u32) -> Result<Saved, Error> {
    (0..r.count(MAX_EXPORTS)?).map(|_| Ok((r.u32()?, Export::decode(r, max_pages)?))).collect()
}

fn has_ended() -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, "the machine has ended")
}

/// The guest's errno.
fn refusal(errno: i32) -> io::Error {
    let (kind, why) = match errno {
        1 | 13 | 30 => (ErrorKind::PermissionDenied, "the guest does not permit it"),
        2 => (ErrorKind::NotFound, "the guest has no such file"),
        11 => (ErrorKind::Interrupted, "the file became smaller meanwhile"),
        12 => (ErrorKind::OutOfMemory, "the guest has not enough memory for it"),
        17 => (ErrorKind::AlreadyExists, "the guest has such a file already"),
        21 | 22 | 95 => (ErrorKind::InvalidInput, "this is not a regular file in the guest's memory"),
        _ => return io::Error::other(format!("the guest failed with errno {errno}")),
    };
    io::Error::new(kind, why)
}

impl Device {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn requests(&self) -> MutexGuard<'_, Requests> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The guest is about to run, with this memory. If it goes on from a snapshot, it had
    /// these files, of which it says nothing again. Nobody has those that were opened for
    /// the host.
    pub fn start(&self, memory: SharedMemory, files: Saved) {
        for (id, _) in files.iter().filter(|(_, e)| e.flags & OF_GUEST == 0) {
            self.close(*id);
        }
        *self.table() = Table { memory: Some(memory), has_ended: false, exports: files };
        self.started.notify_all();
    }

    /// The guest does not run any more.
    pub fn end(&self) {
        self.gate.end();
        *self.table() = Table { has_ended: true, ..Table::default() };
        self.started.notify_all();
        // Those who wait hear of it, because this drops the other ends.
        *self.requests() = Requests { has_ended: true, ..Requests::default() };
    }

    /// Calls `save` while the host does not write to the guest's memory. For that, all files
    /// that there are.
    pub fn save<T>(&self, save: impl FnOnce() -> T) -> (T, Saved) {
        let table = self.table();
        (save(), table.exports.clone())
    }

    fn export<T>(&self, id: u32, f: impl FnOnce(&Export) -> T) -> io::Result<T> {
        let mut table = self.table();
        while table.memory.is_none() && !table.has_ended {
            table = self.started.wait(table).unwrap_or_else(PoisonError::into_inner);
        }
        table.export(id).map(f)
    }

    /// Calls `f` with the addresses of a range.
    fn access(
        &self,
        id: u32,
        offset: u64,
        len: usize,
        write: bool,
        mut f: impl FnMut(Memory<'_>, usize, usize) -> Result<(), Fault>,
    ) -> io::Result<()> {
        let _guest_waits = self.gate.enter().ok_or_else(has_ended)?;
        // Nobody else of the host's uses the memory meanwhile, by this file or another one.
        let table = self.table();
        let export = table.export(id)?;
        if write && export.flags & WRITABLE == 0 {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "the file is read-only for the host"));
        }
        if offset.checked_add(len as u64).is_none_or(|end| end > export.size) {
            let why = format!("{len} bytes at {offset} are not in the file, which has {}", export.size);
            return Err(io::Error::new(ErrorKind::InvalidInput, why));
        }
        let memory = table.memory.as_ref().ok_or_else(has_ended)?.view();
        export
            .each(offset, len, |at, n| f(memory, at, n))
            .map_err(|Fault| io::Error::other("the guest has given a wrong address"))
    }

    /// Asks the driver for something, and waits for its answer.
    fn request(
        &self,
        shared: &Shared,
        operation: u32,
        id: u32,
        flags: u32,
        size: u64,
        name: &str,
    ) -> io::Result<u32> {
        if matches!(operation, OPEN | CREATE)
            && (name.is_empty() || name.len() >= NAME || name.contains(['/', '\0']))
        {
            return Err(io::Error::new(ErrorKind::InvalidInput, format!("bad name for a file: {name:?}")));
        }
        let (answer, answers) = mpsc::channel();
        let tag = {
            let mut requests = self.requests();
            if requests.has_ended {
                return Err(has_ended());
            }
            requests.push(operation, id, flags, size, name, Some(answer))
        };
        shared.raise(IRQ_SHM);
        let answer = match answers.recv_timeout(TIMEOUT) {
            Ok(answer) => answer,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(has_ended()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut requests = self.requests();
                let queued = requests.queue.len();
                requests.queue.retain(|(t, _)| *t != tag);
                if requests.queue.len() < queued || matches!(operation, REFRESH) {
                    requests.waiting.remove(&tag);
                } else if let Some(waiting) = requests.waiting.get_mut(&tag) {
                    *waiting = None;
                }
                // It may have come just now.
                answers.try_recv().map_err(|_| {
                    io::Error::new(ErrorKind::TimedOut, "the guest does not react, or has no driver for this")
                })?
            }
        };
        if answer < 0 { Err(refusal(answer.saturating_neg())) } else { Ok(answer as u32) }
    }

    /// Somebody has to raise the interrupt afterwards.
    fn close(&self, id: u32) {
        let mut requests = self.requests();
        if !requests.has_ended {
            let tag = requests.push(CLOSE, id, 0, 0, "", None);
            // There is nothing to do then.
            requests.waiting.remove(&tag);
        }
    }

    /// The next request for the driver.
    pub fn next_request(&self) -> Option<[u8; REQUEST]> {
        self.requests().queue.pop_front().map(|(_, request)| request)
    }

    /// The driver's answer. Returns whether there is a request because of it.
    pub fn reply(&self, tag: u32, result: i32) -> bool {
        let abandoned = match self.requests().waiting.remove(&tag) {
            Some(Some(waiting)) => waiting.send(result).is_err(),
            Some(None) => true,
            None => false,
        };
        if abandoned && result > 0 {
            self.close(result as u32);
        }
        abandoned
    }

    /// The driver has a new file, or other pages of one, at these addresses.
    pub fn attach(&self, id: u32, flags: u32, size: u64, pages: &[u8]) {
        let (pages, _) = pages.as_chunks::<4>();
        let export = Export::new(flags, size, pages.iter().map(|b| u32::from_le_bytes(*b)));
        let mut table = self.table();
        table.exports.remove(&id);
        // The driver only gives half of the memory away, but the same file can be open more
        // than once. This is for one that is not as it should be: a run takes more memory here
        // than the addresses did there.
        let all = table.memory.as_ref().map_or(0, |memory| memory.view().len() / PAGE as usize);
        let runs = |export: &Export| export.pages.len();
        let known: usize = table.exports.values().map(runs).sum();
        if let Some(export) = export
            && table.exports.len() < MAX_EXPORTS as usize
            && known + runs(&export) <= 2 * all
        {
            table.exports.insert(id, export);
        }
    }

    /// The driver takes a file's pages back when this returns.
    pub fn detach(&self, id: u32) {
        self.table().exports.remove(&id);
    }
}

impl Table {
    fn export(&self, id: u32) -> io::Result<&Export> {
        if self.has_ended {
            return Err(has_ended());
        }
        let gone =
            || io::Error::new(ErrorKind::NotFound, "the guest has released this file, or never had it");
        self.exports.get(&id).ok_or_else(gone)
    }
}

impl Requests {
    fn push(
        &mut self,
        operation: u32,
        id: u32,
        flags: u32,
        size: u64,
        name: &str,
        answer: Option<Sender<i32>>,
    ) -> u32 {
        self.last_tag = self.last_tag.wrapping_add(1);
        let tag = self.last_tag;
        let mut request = [0; REQUEST];
        for (i, field) in [operation, tag, id, flags].into_iter().enumerate() {
            request[4 * i..][..4].copy_from_slice(&field.to_le_bytes());
        }
        request[16..24].copy_from_slice(&size.to_le_bytes());
        request[24..][..name.len()].copy_from_slice(name.as_bytes());
        self.queue.push_back((tag, request));
        self.waiting.insert(tag, answer);
        tag
    }
}

pub use gate::Gate;

/// With several processors, the memory is made for others to use it at the same time.
#[cfg(feature = "smp")]
mod gate {
    #[derive(Default)]
    pub struct Gate;

    /// The guest goes on.
    pub struct Entered;

    impl Gate {
        pub fn enter(&self) -> Option<Entered> {
            Some(Entered)
        }
        pub fn pass(&self) {}
        pub fn sleep(&self) {}
        pub fn wake(&self) {}
        pub fn end(&self) {}
    }
}

/// With one, its code takes for granted that nobody else uses the memory. So it has to
/// wait, or sleep, while the host does.
#[cfg(not(feature = "smp"))]
mod gate {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

    #[derive(Default)]
    pub struct Gate {
        state: Mutex<State>,
        changed: Condvar,
        /// How many wait to enter. It only changes with `state` locked.
        waiting: AtomicUsize,
    }

    #[derive(Default)]
    struct State {
        guest: Guest,
        /// How many have entered.
        inside: usize,
    }

    #[derive(Default)]
    enum Guest {
        #[default]
        Runs,
        Sleeps,
        /// It waits for this many to enter, and for all to leave. Others have to wait, so
        /// that it gets its turn.
        Waits(usize),
        Ended,
    }

    /// The guest does not run while this is there.
    pub struct Entered<'a>(&'a Gate);

    impl Gate {
        fn state(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
            self.changed.wait(state).unwrap_or_else(PoisonError::into_inner)
        }

        /// Waits until the guest does not run. `None` if it has ended.
        pub fn enter(&self) -> Option<Entered<'_>> {
            let mut state = self.state();
            self.waiting.fetch_add(1, Ordering::Relaxed);
            let may_enter = loop {
                match &mut state.guest {
                    Guest::Sleeps => break true,
                    Guest::Waits(others) if *others > 0 => {
                        *others -= 1;
                        break true;
                    }
                    Guest::Ended => break false,
                    Guest::Runs | Guest::Waits(_) => state = self.wait(state),
                }
            };
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            state.inside += usize::from(may_enter);
            // Not `then_some`: to drop one means to leave.
            may_enter.then(|| Entered(self))
        }

        /// The guest runs, and lets those enter who wait.
        pub fn pass(&self) {
            if self.waiting.load(Ordering::Relaxed) != 0 {
                let mut state = self.state();
                state.guest = Guest::Waits(self.waiting.load(Ordering::Relaxed));
                self.changed.notify_all();
                self.run(state);
            }
        }

        /// The guest does not use its memory until `wake`.
        pub fn sleep(&self) {
            self.state().guest = Guest::Sleeps;
            if self.waiting.load(Ordering::Relaxed) != 0 {
                self.changed.notify_all();
            }
        }

        pub fn wake(&self) {
            let mut state = self.state();
            state.guest = Guest::Waits(0);
            self.run(state);
        }

        fn run(&self, mut state: MutexGuard<'_, State>) {
            while state.inside > 0 || matches!(state.guest, Guest::Waits(1..)) {
                state = self.wait(state);
            }
            state.guest = Guest::Runs;
        }

        pub fn end(&self) {
            self.state().guest = Guest::Ended;
            self.changed.notify_all();
        }
    }

    impl Drop for Entered<'_> {
        fn drop(&mut self) {
            self.0.state().inside -= 1;
            self.0.changed.notify_all();
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::atomic::{AtomicBool, AtomicU64};

        use super::*;

        /// Nobody is inside while the guest runs, and everybody gets a turn.
        #[test]
        fn takes_turns() {
            let (gate, memory, done) = (Gate::default(), AtomicU64::new(0), AtomicBool::new(false));
            // They would lose some of these otherwise.
            let count = || memory.store(memory.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
            let lock = Mutex::new(());
            std::thread::scope(|s| {
                let (gate, lock, count, done) = (&gate, &lock, &count, &done);
                let guest = s.spawn(move || {
                    let mut turns = 0;
                    while !done.load(Ordering::Relaxed) {
                        count();
                        turns += 1;
                        gate.pass();
                        count();
                        turns += 1;
                        if turns % 8 == 0 {
                            gate.sleep();
                            std::thread::yield_now();
                            gate.wake();
                        }
                    }
                    gate.end();
                    turns
                });
                let hosts: Vec<_> = (0..3)
                    .map(|_| {
                        s.spawn(move || {
                            for _ in 0..5000 {
                                let _inside = gate.enter().unwrap();
                                let _one = lock.lock().unwrap();
                                count();
                            }
                        })
                    })
                    .collect();
                hosts.into_iter().for_each(|h| h.join().unwrap());
                done.store(true, Ordering::Relaxed);
                let turns = guest.join().unwrap();
                assert!(gate.enter().is_none());
                assert_eq!(memory.load(Ordering::Relaxed), 15000 + turns);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_of_pages() {
        let export = Export::new(0, 3 * PAGE + 5, [0x5000, 0x6000, 0x1000, 0x2000]).unwrap();
        assert_eq!(export.pages.len(), 2);
        let ranges = |offset, len| {
            let mut out = Vec::new();
            let each = |at, n| {
                out.push((at, n));
                Ok(())
            };
            export.each(offset, len, each).map(|()| out)
        };
        assert_eq!(ranges(1, 2).unwrap(), [(0x5001, 2)]);
        assert_eq!(ranges(0x1ffe, 4).unwrap(), [(0x6ffe, 2), (0x1000, 2)]);
        assert_eq!(ranges(0x2000, 1).unwrap(), [(0x1000, 1)]);
        assert_eq!(ranges(0x4000, 0).unwrap(), []);
        assert!(ranges(0x3fff, 2).is_err());
        assert!(Export::new(0, PAGE + 1, [0x1000]).is_none());

        let mut w = Encoder::default();
        let saved = Saved::from([(7, export)]);
        encode(&saved, &mut w);
        let bytes = w.finish();
        assert_eq!(decode(&mut Decoder::new(&bytes[..]), 4).unwrap(), saved);
        assert!(decode(&mut Decoder::new(&bytes[..]), 3).is_err());
    }

    /// A guest can name the same pages in any number of files.
    #[test]
    fn files_are_limited() {
        let device = Device::default();
        // 16 pages.
        device.start(SharedMemory::new(1), Saved::new());
        // Every other one, so that none are next to each other.
        let pages: Vec<u8> = (0..8u32).flat_map(|i| (i * 0x2000).to_le_bytes()).collect();
        let count = |device: &Device| device.table().exports.len();
        (1..100).for_each(|id| device.attach(id, 0, 0, &pages));
        assert_eq!(count(&device), 4);
        // Others can take their place, also those of the same file.
        device.attach(4, 0, 5, &pages);
        assert_eq!(device.export(4, |e| e.size).unwrap(), 5);
        device.detach(1);
        device.attach(7, 0, 0, &pages);
        assert_eq!(count(&device), 4);
        (100..2 * MAX_EXPORTS).for_each(|id| device.attach(id, 0, 0, &[]));
        assert_eq!(count(&device), MAX_EXPORTS as usize);
    }

    #[test]
    fn without_a_guest() {
        let mut shared = Shared::default();
        shared.shm = Some(Device::default());
        let shared = Arc::new(shared);
        let shm = Shm(shared.clone());
        for name in ["", "a/b", "a\0", &"x".repeat(256)] {
            assert_eq!(shm.open(name).err().unwrap().kind(), ErrorKind::InvalidInput, "{name:?}");
        }
        let device = device(&shared);
        // An answer that nobody waits for any more.
        device.requests().waiting.insert(9, None);
        assert!(device.reply(9, 5) && !device.reply(9, 5));
        let close = device.next_request().unwrap();
        assert_eq!((close[0], close[8]), (CLOSE as u8, 5));
        assert!(device.next_request().is_none());

        std::thread::scope(|s| {
            let waiting = s.spawn(|| shm.open("x").err().unwrap());
            while device.next_request().is_none() {
                std::thread::yield_now();
            }
            device.end();
            assert_eq!(waiting.join().unwrap().kind(), ErrorKind::BrokenPipe);
        });
        assert_eq!(shm.open_id(1).err().unwrap().kind(), ErrorKind::BrokenPipe);
        assert_eq!(shm.create("x", 1).err().unwrap().kind(), ErrorKind::BrokenPipe);
    }
}
