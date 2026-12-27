use std::fs::{File, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::disk::BlockDevice;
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

    /// Nobody else can use it as long as the disk exists.
    pub(crate) fn open(&self, image: &Image) -> Result<FileDisk, Error> {
        let wrong = |why: String| Error::Config(format!("the layer {}: {why}", self.path.display()));
        let mut file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)
            .map_err(|e| wrong(e.to_string()))?;
        match file.try_lock() {
            Err(TryLockError::WouldBlock) => return Err(wrong("another machine uses it".into())),
            // Not every file system has locks.
            Err(TryLockError::Error(e)) if e.kind() != ErrorKind::Unsupported => return Err(e.into()),
            _ => {}
        }
        let uuid = image.uuid()?;
        if file.metadata()?.len() == 0 {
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
        Ok(disk)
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

/// Elsewhere, files are when they can be.
#[cfg(not(windows))]
fn make_sparse(_: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn make_sparse(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    let mut returned = 0;
    // SAFETY: the handle is open, and this has neither input nor output.
    unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    // If it fails, the file system has no such files, and the layer takes all of its size.
    Ok(())
}
