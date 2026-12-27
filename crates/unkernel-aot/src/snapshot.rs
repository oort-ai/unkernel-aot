//! Machines that were saved, to go on later or many times.
//!
//! The guest's kernel parks all of its tasks, so that nothing of them is left on the
//! host's stacks: then its memory is all there is, besides what our devices know.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use unkernel_kernel::{Fault, MAX_CPUS, Memory as Guest, PAGE_SIZE};

use crate::net::Flow;
use crate::share::{self, Saved};
use crate::shm;
use crate::vsock;
use crate::{BlockDevice, Error};

/// What the kernel manages memory in.
const PAGE: usize = 4096;

/// Ends in the version of the format.
const MAGIC: [u8; 8] = *b"UNKSNAP\x06";

/// More than any machine has.
const MAX_CONNECTIONS: u32 = 1 << 10;

/// Blocks of a disk that are looked at to tell it from others.
const SAMPLES: u64 = 64;

/// A machine as it was at one moment, from [`Child::snapshot`](crate::Child::snapshot),
/// [`Machine::snapshot`](crate::Machine::snapshot) or
/// [`Machine::suspend`](crate::Machine::suspend).
///
/// It can be restored any number of times, with
/// [`Command::restore`](crate::Command::restore) or
/// [`Machine::restore`](crate::Machine::restore), by any build of this crate that has
/// the same kernel. Clones share its memory.
///
/// It holds the guest's memory, but for unused pages: also passwords, keys, and the
/// state of random number generators. The guest's kernel takes new random numbers when
/// it is restored, but programs do not know that they were. If you restore one more
/// than once, let it draw its secrets afterwards.
#[derive(Clone)]
pub struct Snapshot(Arc<Data>);

pub(crate) struct Data {
    /// The size of the memory, in pages of 64 KiB.
    pub pages: usize,
    pub memory: Memory,
    /// How many processors it has.
    pub cpus: usize,
    /// The guest's monotonic clock.
    pub clock: Duration,
    pub console_size: u32,
    /// Typed on the console, and not read yet.
    pub input: Vec<u8>,
    pub disks: Vec<Disk>,
    /// If it has a network device: its TCP connections, which will be gone.
    pub network: Option<Vec<Flow>>,
    pub vsock: vsock::State,
    /// The directories of the host that it had.
    pub shares: Vec<Saved>,
    /// If it shares files in memory: these.
    pub shm: Option<shm::Saved>,
    /// Which code was compiled. The code itself is not saved.
    pub known: Vec<u64>,
}

/// The most of those.
const MAX_KNOWN: u32 = 1 << 14;

impl Data {
    /// Where the monotonic clock goes on. If there are shared directories, that is a
    /// moment later: the guest believes what it knows of their files for a second, but
    /// for us it may be years.
    pub fn clock_to_restore(&self) -> Duration {
        let skipped = if self.shares.is_empty() { Duration::ZERO } else { share::CACHED_FOR };
        self.clock.saturating_add(skipped)
    }
}

/// The pages that are in use, and not zero.
#[derive(Default)]
pub(crate) struct Memory {
    /// Ranges of them: the first, and how many. They are in order.
    runs: Vec<(u32, u32)>,
    data: Vec<u8>,
}

impl Memory {
    /// Copies the memory without the pages whose bits are set in `free`.
    pub fn save(mem: Guest<'_>, free: &[u8]) -> Self {
        let is_free = |page: usize| free.get(page / 8).is_some_and(|bits| bits & 1 << (page % 8) != 0);
        let mut runs: Vec<(u32, u32)> = Vec::new();
        let mut data = Vec::new();
        let mut page = [0; PAGE];
        for i in 0..mem.len() / PAGE {
            if is_free(i) {
                continue;
            }
            mem.read(i * PAGE, &mut page).unwrap();
            if page == [0; PAGE] {
                continue;
            }
            data.extend_from_slice(&page);
            match runs.last_mut() {
                Some((first, n)) if (*first + *n) as usize == i => *n += 1,
                _ => runs.push((i as u32, 1)),
            }
        }
        data.shrink_to_fit();
        Self { runs, data }
    }

    /// Copies them to where they were. The rest of `mem` has to be zero.
    pub fn restore(&self, mem: Guest<'_>) {
        let mut data = &self.data[..];
        for (first, n) in &self.runs {
            let (run, rest) = data.split_at(*n as usize * PAGE);
            mem.write(*first as usize * PAGE, run).expect("the memory is as large as it was");
            data = rest;
        }
    }
}

/// What is known of a disk. Its contents are not saved.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Disk {
    size: u64,
    read_only: bool,
    /// A hash of some of its blocks.
    sample: u64,
    /// Of a [`Layer`](crate::Layer), the number that tells whether it has changed since. Others
    /// have 0.
    stamp: u64,
}

impl Disk {
    pub fn new(disk: &mut dyn BlockDevice, stamp: u64) -> io::Result<Self> {
        let size = disk.size();
        // FNV-1a, which is not going to change.
        let mut sample: u64 = 0xcbf2_9ce4_8422_2325;
        let blocks = size.div_ceil(PAGE as u64);
        let count = blocks.min(SAMPLES);
        let mut block = [0; PAGE];
        for i in 0..count {
            let at = u128::from(i) * u128::from(blocks) / u128::from(count);
            let at = at as u64 * PAGE as u64;
            let block = &mut block[..(size - at).min(PAGE as u64) as usize];
            disk.read_at(at, block)?;
            for byte in block {
                sample = (sample ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
            }
        }
        Ok(Self { size, read_only: disk.read_only(), sample, stamp })
    }

    pub fn is_layer(&self) -> bool {
        self.stamp != 0
    }
}

impl Snapshot {
    pub(crate) fn new(data: Data) -> Self {
        Self(Arc::new(data))
    }

    pub(crate) fn data(&self) -> &Data {
        &self.0
    }

    /// The memory of the machine, which is also that of those that are restored.
    pub fn memory_mib(&self) -> usize {
        (self.0.pages * PAGE_SIZE) >> 20
    }

    /// Saves it, for [`read_from`](Self::read_from).
    ///
    /// This makes large writes only, but for a few at the start, so there is no need
    /// for a [`BufWriter`](io::BufWriter). It does not compress.
    pub fn write_to(&self, mut out: impl Write) -> io::Result<()> {
        let Data {
            pages,
            cpus,
            memory,
            clock,
            console_size,
            input,
            disks,
            network,
            vsock,
            shares,
            shm,
            known,
        } = self.data();
        let mut w = Encoder(Vec::new());
        w.0.extend_from_slice(&MAGIC);
        w.0.extend_from_slice(&unkernel_kernel::ID);
        w.u32(*pages as u32);
        w.u32(*cpus as u32);
        w.u64(clock.as_nanos() as u64);
        w.u32(*console_size);
        w.bytes(input);
        w.u32(disks.len() as u32);
        for disk in disks {
            w.u64(disk.size);
            w.bool(disk.read_only);
            w.u64(disk.sample);
            w.u64(disk.stamp);
        }
        w.bool(network.is_some());
        let connections = network.as_deref().unwrap_or_default();
        w.u32(connections.len() as u32);
        for (port, to) in connections {
            w.u32((*port).into());
            w.u32(to.ip().to_bits());
            w.u32(to.port().into());
        }
        vsock.encode(&mut w);
        w.u32(shares.len() as u32);
        shares.iter().for_each(|share| share.encode(&mut w));
        w.bool(shm.is_some());
        if let Some(files) = shm {
            shm::encode(files, &mut w);
        }
        w.u32(known.len() as u32);
        known.iter().for_each(|hash| w.u64(*hash));
        w.u32(memory.runs.len() as u32);
        for (first, n) in &memory.runs {
            w.u32(*first);
            w.u32(*n);
        }
        out.write_all(&w.0)?;
        out.write_all(&memory.data)
    }

    /// Reads what [`write_to`](Self::write_to) has written, but no further.
    ///
    /// Fails with [`Error::Config`] if it is something else, or of another version of
    /// the kernel. A snapshot that somebody has tampered with can make the guest do
    /// anything, but gives it no more access to the host than it had.
    pub fn read_from(input: impl Read) -> Result<Self, Error> {
        let mut r = Decoder(input);
        let mut magic = [0; MAGIC.len()];
        r.fill(&mut magic)?;
        if magic != MAGIC {
            return Err(malformed("this is not a snapshot, or one of another version"));
        }
        let mut id = [0; 32];
        r.fill(&mut id)?;
        if id != unkernel_kernel::ID {
            return Err(malformed("the snapshot was made with another kernel"));
        }
        let pages = r.u32()? as usize;
        if pages > 65536 {
            return Err(malformed("the snapshot has too much memory"));
        }
        let cpus = r.u32()? as usize;
        if !(1..=MAX_CPUS).contains(&cpus) {
            return Err(malformed("the snapshot has too many processors"));
        }
        let clock = Duration::from_nanos(r.u64()?);
        let console_size = r.u32()?;
        let input = r.bytes()?;
        let disks = (0..r.count(16)?)
            .map(|_| Ok(Disk { size: r.u64()?, read_only: r.bool()?, sample: r.u64()?, stamp: r.u64()? }))
            .collect::<Result<_, Error>>()?;
        let has_network = r.bool()?;
        let connections = (0..r.count(MAX_CONNECTIONS)?)
            .map(|_| {
                let (port, ip) = (r.u32()? as u16, Ipv4Addr::from_bits(r.u32()?));
                Ok((port, SocketAddrV4::new(ip, r.u32()? as u16)))
            })
            .collect::<Result<_, Error>>()?;
        let network = has_network.then_some(connections);
        let vsock = vsock::State::decode(&mut r)?;
        let shares = (0..r.count(1 << 16)?).map(|_| Saved::decode(&mut r)).collect::<Result<_, _>>()?;

        let limit = (pages * PAGE_SIZE / PAGE) as u32;
        let shm = if r.bool()? { Some(shm::decode(&mut r, limit)?) } else { None };
        let known = (0..r.count(MAX_KNOWN)?).map(|_| r.u64()).collect::<Result<_, _>>()?;
        let mut runs = Vec::new();
        let (mut end, mut count) = (0, 0);
        for _ in 0..r.count(limit)? {
            let (first, n) = (r.u32()?, r.u32()?);
            if first < end || n > limit || first > limit - n {
                return Err(malformed("the snapshot is damaged"));
            }
            end = first + n;
            count += n as usize;
            runs.push((first, n));
        }
        let data = r.take(count * PAGE)?;
        let memory = Memory { runs, data };
        Ok(Self::new(Data {
            pages,
            cpus,
            memory,
            clock,
            console_size,
            input,
            disks,
            network,
            vsock,
            shares,
            shm,
            known,
        }))
    }
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("memory_mib", &self.memory_mib())
            .field("bytes", &self.0.memory.data.len())
            .finish_non_exhaustive()
    }
}

/// The part of `mem` that is a map of `bits` bits, of which there is one for each page.
pub(crate) fn free_map(mem: Guest<'_>, at: u64, bits: u64) -> Result<Vec<u8>, Fault> {
    let bits = bits.min((mem.len() / PAGE) as u64);
    mem.read_vec(at as usize, (bits / 8) as usize)
}

fn malformed(why: &str) -> Error {
    Error::Config(why.into())
}

/// Writes numbers, little-endian, and byte strings with their length.
#[derive(Default)]
pub(crate) struct Encoder(Vec<u8>);

impl Encoder {
    #[cfg(test)]
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
    pub fn bool(&mut self, v: bool) {
        self.0.push(v.into());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.u64(v.len() as u64);
        self.0.extend_from_slice(v);
    }
}

/// Reads what an [`Encoder`] has written. It can come from anybody.
pub(crate) struct Decoder<R>(R);

impl<R: Read> Decoder<R> {
    #[cfg(test)]
    pub fn new(input: R) -> Self {
        Self(input)
    }
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        self.0.read_exact(out).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => malformed("the snapshot is incomplete"),
            _ => e.into(),
        })
    }
    pub fn bool(&mut self) -> Result<bool, Error> {
        let mut b = [0];
        self.fill(&mut b)?;
        Ok(b[0] != 0)
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        let mut b = [0; 4];
        self.fill(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        let mut b = [0; 8];
        self.fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    /// The number of things that follow.
    pub fn count(&mut self, limit: u32) -> Result<u32, Error> {
        let n = self.u32()?;
        if n > limit { Err(malformed("the snapshot is damaged")) } else { Ok(n) }
    }
    pub fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let len = self.u64()?;
        self.take(usize::try_from(len).map_err(|_| malformed("the snapshot is damaged"))?)
    }
    /// Takes no more memory than there is data, whatever `len` is.
    fn take(&mut self, len: usize) -> Result<Vec<u8>, Error> {
        let mut data = Vec::new();
        // As much as needed, if that is not much.
        data.reserve_exact(len.min(64 << 20));
        self.0.by_ref().take(len as u64).read_to_end(&mut data)?;
        if data.len() == len { Ok(data) } else { Err(malformed("the snapshot is incomplete")) }
    }
}

#[cfg(test)]
mod tests {
    use unkernel_kernel::SharedMemory;

    use super::*;
    use crate::MemDisk;

    fn snapshot() -> Snapshot {
        let saved = SharedMemory::new(1);
        for page in [1, 2, 3, 7, 15] {
            saved.view().write_u8(page * PAGE + 5, page as u8).unwrap();
        }
        // Page 3 is free.
        let memory = Memory::save(saved.view(), &[1 << 3]);
        assert_eq!(memory.runs, [(1, 2), (7, 1), (15, 1)]);
        let restored = SharedMemory::new(1);
        memory.restore(restored.view());
        saved.view().write_u8(3 * PAGE + 5, 0).unwrap();
        let all = |memory: SharedMemory| memory.view().read_vec(0, PAGE_SIZE).unwrap();
        assert!(all(saved) == all(restored));

        Snapshot::new(Data {
            pages: 1,
            cpus: 1,
            memory,
            clock: Duration::from_nanos(123),
            console_size: 7,
            input: b"typed".to_vec(),
            disks: vec![Disk::new(&mut MemDisk::new(5000), 9).unwrap()],
            network: Some(vec![(4000, "192.0.2.1:80".parse().unwrap())]),
            vsock: vsock::State::default(),
            shares: Vec::new(),
            shm: Some(shm::Saved::new()),
            known: vec![1, u64::MAX],
        })
    }

    #[test]
    fn survives_a_file() {
        let mut bytes = Vec::new();
        let saved = snapshot();
        saved.write_to(&mut bytes).unwrap();
        let end = bytes.len();
        bytes.extend_from_slice(b"more");
        let mut input = &bytes[..];
        let read = Snapshot::read_from(&mut input).unwrap();
        assert_eq!(input, b"more");
        let (a, b) = (saved.data(), read.data());
        assert_eq!(
            (a.pages, a.cpus, a.clock, a.console_size, &a.network),
            (b.pages, b.cpus, b.clock, b.console_size, &b.network)
        );
        assert!(a.input == b.input && a.disks == b.disks && a.known == b.known);
        assert!(a.memory.runs == b.memory.runs && a.memory.data == b.memory.data);

        for len in 0..end {
            let e = Snapshot::read_from(&bytes[..len]).unwrap_err();
            assert!(matches!(e, Error::Config(_)), "{len}: {e}");
        }
        // Whatever it says, it does not panic, or take much memory. The first bytes
        // are the version and the kernel.
        for i in 40..end - 4 * PAGE {
            for value in [0, 1, 0x7f, 0xff] {
                let mut bytes = bytes.clone();
                bytes[i] = value;
                let _ = Snapshot::read_from(&bytes[..]);
            }
        }
        bytes[8] ^= 1;
        assert!(Snapshot::read_from(&bytes[..]).unwrap_err().to_string().contains("another kernel"));
    }

    #[test]
    fn disks_differ() {
        let disk = MemDisk::new(1 << 20);
        let empty = Disk::new(&mut disk.clone(), 0).unwrap();
        disk.write(1024, b"x").unwrap();
        assert!(empty != Disk::new(&mut disk.clone(), 0).unwrap());
        assert!(empty != Disk::new(&mut MemDisk::new(2 << 20), 0).unwrap());
        assert!(empty != Disk::new(&mut MemDisk::new(1 << 20), 1).unwrap());
        assert!(empty == Disk::new(&mut MemDisk::new(1 << 20), 0).unwrap());
    }
}
