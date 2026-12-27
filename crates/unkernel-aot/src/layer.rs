use std::fmt::Display;
use std::fs::{File, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::disk::BlockDevice;
use crate::sparse::{clone_file, make_sparse};
use crate::{Error, FileDisk, Image, ext4};

/// A file that keeps what programs change in the root file system of an [`Image`], for
/// [`Command::layer`](crate::Command::layer). It holds a file system, which only the guest reads.
#[derive(Clone, Debug)]
pub struct Layer {
    path: PathBuf,
    size: u64,
}

impl Layer {
    /// If there is no such file, or an empty one, the first command makes it.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), size: 8 << 30 }
    }

    /// How large it can get, in bytes (default: 8 GiB). It has this size from the start, but only
    /// takes the room of what was written, if the host's file system can do that. That of files
    /// that are deleted is used again, but not given back.
    ///
    /// This is for new ones. Others keep theirs.
    pub fn size(mut self, bytes: u64) -> Self {
        self.size = bytes;
        self
    }

    /// Makes a copy at `path`, where there must be no file yet, which then changes on its own.
    ///
    /// Where the file system can have two files share their blocks (btrfs, XFS and APFS can), this
    /// takes no time and no room, whatever the size. Elsewhere, it copies what was written.
    ///
    /// This is how to use a layer more than once at a time, and how to
    /// [restore](crate::Command::restore) a program with a layer more than once.
    ///
    /// ```no_run
    /// # use std::io::Read;
    /// use unkernel_aot::{Command, Image, Layer};
    ///
    /// let image = Image::pull_missing("alpine:3.22")?;
    /// let base = Layer::new("base.layer");
    /// let script = "echo prepared > /state; echo ready; read name; echo $name >> /state; cat /state";
    /// let command = image.command_with(["sh", "-c", script])?.layer(base.clone()).stdin_piped();
    /// let mut child = command.spawn()?;
    /// child.stdout.as_mut().unwrap().read_exact(&mut [0; 6])?;
    /// let ready = child.suspend()?;
    ///
    /// for name in ["one", "two"] {
    ///     let layer = base.clone_to(format!("{name}.layer"))?;
    ///     let command = Command::restore(&ready).image(image.clone()).layer(layer);
    ///     let out = command.stdin(format!("{name}\n")).output()?;
    ///     assert_eq!(out.stdout, format!("prepared\n{name}\n").as_bytes());
    /// }
    /// # Ok::<(), unkernel_aot::Error>(())
    /// ```
    ///
    /// Fails with [`Error::Config`] if a machine uses the layer, or if there is none yet.
    pub fn clone_to(&self, path: impl Into<PathBuf>) -> Result<Layer, Error> {
        let path = path.into();
        // Only to read, so that it can be protected.
        let file = File::open(&self.path).map_err(|e| self.wrong(e))?;
        match file.try_lock_shared() {
            Err(TryLockError::WouldBlock) => return Err(self.wrong("a machine uses it")),
            Err(TryLockError::Error(e)) if e.kind() != ErrorKind::Unsupported => return Err(e.into()),
            _ => {}
        }
        clone_file(&file, &path)
            .map_err(|e| self.wrong(format!("it cannot be copied to {}: {e}", path.display())))?;
        Ok(Self { path, size: self.size })
    }

    fn wrong(&self, why: impl Display) -> Error {
        Error::Config(format!("the layer {}: {why}", self.path.display()))
    }

    /// Nobody else can use it as long as the disk exists. If there is none, this makes it, if it
    /// `can_be_new`.
    pub(crate) fn open(&self, image: &Image, can_be_new: bool) -> Result<LayerDisk, Error> {
        let wrong = |why: String| self.wrong(why);
        let mut file = File::options()
            .read(true)
            .write(true)
            .create(can_be_new)
            .truncate(false)
            .open(&self.path)
            .map_err(|e| wrong(e.to_string()))?;
        match file.try_lock() {
            Err(TryLockError::WouldBlock) => {
                return Err(wrong("another machine uses it, or it is being copied".into()));
            }
            // Not every file system has locks.
            Err(TryLockError::Error(e)) if e.kind() != ErrorKind::Unsupported => return Err(e.into()),
            _ => {}
        }
        let uuid = image.uuid()?;
        if can_be_new && file.metadata()?.len() == 0 {
            if !(ext4::MIN_SIZE..=ext4::MAX_SIZE).contains(&self.size) {
                return Err(wrong(format!("it cannot have {} bytes", self.size)));
            }
            let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
            let mut seed = [0; 16];
            getrandom::fill(&mut seed).map_err(io::Error::from)?;
            let made = make_sparse(&file)
                .and_then(|()| file.set_len(self.size))
                .and_then(|()| ext4::format(&mut file, self.size, uuid, seed, now.as_secs() as u32));
            if let Err(e) = made {
                // So that the next one can try again.
                let _ = file.set_len(0);
                return Err(wrong(e.to_string()));
            }
        }
        let mut disk = FileDisk::new(file, false)?;
        let mut superblock = [0; 1024];
        if disk.size() < ext4::MIN_SIZE {
            return Err(wrong("this is another kind of file".into()));
        }
        disk.read_at(ext4::SUPERBLOCK, &mut superblock)?;
        let (at, magic) = ext4::MAGIC;
        if superblock[at..][..2] != magic {
            return Err(wrong("this is another kind of file".into()));
        }
        if superblock[ext4::UUID..][..16] != uuid {
            return Err(wrong("it belongs to another image".into()));
        }
        let mut stamp = [0; STAMP_SIZE];
        disk.read_at(0, &mut stamp)?;
        Ok(LayerDisk { disk, stamp: u64::from_le_bytes(stamp) })
    }
}

/// An open [`Layer`].
///
/// A saved program has parts of the file system in its memory, so that it can only go on with the
/// file as it was then. That is what the stamp tells: a number that the file gets when the program
/// is saved, and loses as soon as anybody writes to it. Copies have it, too.
///
/// It is where ext4 leaves room for a boot loader. The guest sees zeros there, and cannot change it.
pub(crate) struct LayerDisk {
    disk: FileDisk,
    /// 0 if there is none.
    stamp: u64,
}

const STAMP_SIZE: usize = 8;

impl LayerDisk {
    pub fn stamp(&self) -> u64 {
        self.stamp
    }

    /// Gives it a new stamp.
    pub fn mark(&mut self) -> io::Result<()> {
        // Not zero.
        self.set_stamp(getrandom::u64().map_err(io::Error::from)? | 1)
    }

    fn set_stamp(&mut self, stamp: u64) -> io::Result<()> {
        self.disk.write_at(0, &stamp.to_le_bytes())?;
        self.stamp = stamp;
        Ok(())
    }
}

/// How much of `len` bytes at `offset` is the stamp's.
fn in_stamp(offset: u64, len: usize) -> usize {
    STAMP_SIZE.saturating_sub(offset.min(STAMP_SIZE as u64) as usize).min(len)
}

impl BlockDevice for LayerDisk {
    fn size(&self) -> u64 {
        self.disk.size()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.disk.read_at(offset, buf)?;
        let hidden = in_stamp(offset, buf.len());
        buf[..hidden].fill(0);
        Ok(())
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.stamp != 0 {
            self.set_stamp(0)?;
        }
        let skipped = in_stamp(offset, data.len());
        self.disk.write_at(offset + skipped as u64, &data[skipped..])
    }
    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }
}

impl From<PathBuf> for Layer {
    fn from(path: PathBuf) -> Self {
        Self::new(path)
    }
}

impl From<&Path> for Layer {
    fn from(path: &Path) -> Self {
        Self::new(path)
    }
}

impl From<&PathBuf> for Layer {
    fn from(path: &PathBuf) -> Self {
        Self::new(path)
    }
}

impl From<&str> for Layer {
    fn from(path: &str) -> Self {
        Self::new(path)
    }
}

impl From<String> for Layer {
    fn from(path: String) -> Self {
        Self::new(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps() {
        let path = std::env::temp_dir().join(format!("unkernel-aot-{}-stamp", std::process::id()));
        std::fs::write(&path, [7; 4096]).unwrap();
        let mut disk = LayerDisk { disk: FileDisk::open(&path).unwrap(), stamp: 0 };
        disk.mark().unwrap();
        let stamp = disk.stamp();
        let in_file = || {
            let file = std::fs::read(&path).unwrap();
            assert_eq!(file.len(), 4096);
            (u64::from_le_bytes(file[..8].try_into().unwrap()), file[8..].to_vec())
        };
        assert!(stamp != 0 && in_file() == (stamp, vec![7; 4088]));

        // The guest does not see it,
        for (at, len) in [(0, 4096), (0, 3), (5, 2), (5, 20), (8, 8), (512, 512)] {
            let mut read = vec![1; len];
            disk.read_at(at, &mut read).unwrap();
            let expected: Vec<u8> = (at..).take(len).map(|i| if i < 8 { 0 } else { 7 }).collect();
            assert_eq!(read, expected, "{at}, {len}");
        }
        assert_eq!(in_file().0, stamp);
        // and cannot write one. Whatever it writes, the old one is gone.
        for (at, len) in [(0, 4096), (0, 3), (5, 20), (512, 512)] {
            disk.mark().unwrap();
            disk.write_at(at, &vec![9; len]).unwrap();
            let (stamp, rest) = in_file();
            assert_eq!((stamp, disk.stamp()), (0, 0));
            assert!((8..).zip(rest).all(|(i, b)| b == 9 || !(at..at + len as u64).contains(&i)));
        }
        std::fs::remove_file(path).unwrap();
    }
}
