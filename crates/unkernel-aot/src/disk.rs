//! Block devices for the guest (`/dev/wda`, `/dev/wdb`, ...).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::layer::LayerDisk;
use crate::snapshot::Disk;

/// A disk. Requests are made one at a time, on the machine's thread, which they
/// block; they are within [`size`](Self::size).
pub trait BlockDevice: Send {
    /// In bytes; the guest sees whole sectors of 512. Must not change.
    fn size(&self) -> u64;
    /// Whether the guest may not write.
    fn read_only(&self) -> bool {
        false
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
    /// Makes the writes so far durable.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A disk of a machine.
pub(crate) enum Attached {
    /// What [`Command::layer`](crate::Command::layer) is about.
    Layer(LayerDisk),
    Other(Box<dyn BlockDevice>),
}

impl Attached {
    /// What a snapshot has to know of it.
    pub fn describe(&mut self) -> io::Result<Disk> {
        let stamp = match self {
            Self::Layer(layer) => layer.stamp(),
            Self::Other(_) => 0,
        };
        Disk::new(&mut **self, stamp)
    }

    /// The same, for a snapshot that is made now.
    pub fn save(&mut self) -> io::Result<Disk> {
        if let Self::Layer(layer) = self {
            layer.mark()?;
        }
        self.flush()?;
        self.describe()
    }
}

impl Deref for Attached {
    type Target = dyn BlockDevice;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Layer(layer) => layer,
            Self::Other(disk) => disk.as_ref(),
        }
    }
}

impl DerefMut for Attached {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Layer(layer) => layer,
            Self::Other(disk) => disk.as_mut(),
        }
    }
}

/// A disk in memory. Only blocks that were written take space.
///
/// Clones share their contents, so that a disk can be read once the machine it
/// was attached to has ended.
#[derive(Clone)]
pub struct MemDisk {
    size: u64,
    blocks: Arc<Mutex<BTreeMap<u64, Box<Block>>>>,
}

const BLOCK: usize = 4096;
type Block = [u8; BLOCK];

impl MemDisk {
    /// An empty (zeroed) disk of `size` bytes.
    pub fn new(size: u64) -> Self {
        Self { size, blocks: Arc::default() }
    }

    /// A disk with the same contents, which then changes on its own, unlike a clone.
    pub fn fork(&self) -> Self {
        Self { size: self.size, blocks: Arc::new(Mutex::new(self.blocks().clone())) }
    }

    fn blocks(&self) -> MutexGuard<'_, BTreeMap<u64, Box<Block>>> {
        self.blocks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check(&self, offset: u64, len: usize) -> io::Result<()> {
        match offset.checked_add(len as u64) {
            Some(end) if end <= self.size => Ok(()),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    /// Copies out of the disk.
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.check(offset, buf.len())?;
        let blocks = self.blocks();
        each_block(offset, buf.len(), |index, at, range| {
            let out = &mut buf[range];
            match blocks.get(&index) {
                Some(block) => out.copy_from_slice(&block[at..at + out.len()]),
                None => out.fill(0),
            }
        });
        Ok(())
    }

    /// Copies onto the disk.
    pub fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.check(offset, data.len())?;
        let mut blocks = self.blocks();
        each_block(offset, data.len(), |index, at, range| {
            let data = &data[range];
            let block = blocks.entry(index).or_insert_with(|| Box::new([0; BLOCK]));
            block[at..at + data.len()].copy_from_slice(data);
        });
        Ok(())
    }
}

/// Calls `f(block index, offset in the block, range of the buffer)`.
fn each_block(offset: u64, len: usize, mut f: impl FnMut(u64, usize, std::ops::Range<usize>)) {
    let mut done = 0;
    while done < len {
        let pos = offset + done as u64;
        let at = (pos % BLOCK as u64) as usize;
        let n = (BLOCK - at).min(len - done);
        f(pos / BLOCK as u64, at, done..done + n);
        done += n;
    }
}

impl BlockDevice for MemDisk {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.read(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.write(offset, data)
    }
}

/// A disk image in a host file.
pub struct FileDisk {
    file: File,
    size: u64,
    read_only: bool,
}

impl FileDisk {
    /// Opens an image that the guest can only read.
    pub fn open_read_only(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::new(File::open(path)?, true)
    }

    /// Opens an image that the guest can write.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::new(File::options().read(true).write(true).open(path)?, false)
    }

    pub(crate) fn new(mut file: File, read_only: bool) -> io::Result<Self> {
        let size = file.seek(SeekFrom::End(0))?;
        Ok(Self { file, size, read_only })
    }
}

impl BlockDevice for FileDisk {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_only(&self) -> bool {
        self.read_only
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_disk_across_blocks() {
        let disk = MemDisk::new(3 * BLOCK as u64);
        disk.write(BLOCK as u64 - 2, b"abcd").unwrap();
        let mut buf = [1; 6];
        disk.read(BLOCK as u64 - 3, &mut buf).unwrap();
        assert_eq!(&buf, b"\0abcd\0");
        assert_eq!(disk.blocks().len(), 2);
    }

    #[test]
    fn mem_disk_forks() {
        let disk = MemDisk::new(1024);
        disk.write(0, b"a").unwrap();
        let (fork, clone) = (disk.fork(), disk.clone());
        disk.write(0, b"b").unwrap();
        let read = |disk: &MemDisk| {
            let mut buf = [0];
            disk.read(0, &mut buf).unwrap();
            buf[0]
        };
        assert_eq!((read(&fork), read(&clone)), (b'a', b'b'));
    }

    #[test]
    fn mem_disk_is_bounded() {
        let disk = MemDisk::new(1024);
        assert!(disk.write(1023, b"ab").is_err());
        assert!(disk.read(u64::MAX, &mut [0; 2]).is_err());
    }
}
