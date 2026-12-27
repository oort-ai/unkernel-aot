//! What differs between Unix and Windows.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cap_fs_ext::{DirExt, MetadataExt, SystemTimeSpec};
use cap_std::fs::{Dir, File, FileExt, Metadata, OpenOptions};

use super::Errno;
use super::wire::{Qid, Writer};

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

const QID_DIR: u8 = 0x80;
const QID_LINK: u8 = 0x02;

/// Seconds since 1970, and nanoseconds.
type Time = (i64, u32);

/// What `stat` tells the guest, in Linux's terms.
pub struct Attributes {
    pub qid: Qid,
    pub device: u64,
    pub mode: u32,
    links: u64,
    size: u64,
    blocks: u64,
    /// Of the last access, modification and change.
    times: [Time; 3],
}

impl Attributes {
    /// `root` is the device of the shared directory. The guest sees one device,
    /// so files on others get inode numbers that hardly collide. With another `salt`,
    /// all files seem to have changed.
    pub fn new(m: &Metadata, root: u64, salt: u32) -> Self {
        let device = m.dev();
        let mode = mode(m);
        let times = times(m);
        let (seconds, nanos) = times[1];
        // The guest keeps what it has read for as long as this does not change.
        // With 0, it would keep nothing.
        let version = (seconds as u32).rotate_left(16) ^ nanos ^ (m.len() as u32).rotate_left(24) ^ salt;
        let kind = match mode & S_IFMT {
            S_IFDIR => QID_DIR,
            S_IFLNK => QID_LINK,
            _ => 0,
        };
        let path = m.ino() ^ (device ^ root).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        Self {
            qid: Qid { kind, version: version.max(1), path },
            device,
            mode,
            links: m.nlink(),
            size: m.len(),
            blocks: blocks(m),
            times,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    pub fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    /// The answer to `Tgetattr`.
    pub fn write(&self, uid: u32, gid: u32, out: &mut Writer) {
        const BASIC: u64 = 0x7ff;
        out.u64(BASIC);
        out.qid(self.qid);
        out.u32(self.mode);
        out.u32(uid);
        out.u32(gid);
        out.u64(self.links);
        out.u64(0); // The number of a device, which we do not give.
        out.u64(self.size);
        out.u64(4096);
        out.u64(self.blocks);
        for (seconds, nanos) in self.times {
            out.u64(seconds as u64);
            out.u64(nanos.into());
        }
        // The time of creation, generation and data version: not in `BASIC`.
        (0..4).for_each(|_| out.u64(0));
    }
}

/// Of a file system.
#[derive(Default)]
pub struct Statistics {
    block: u32,
    blocks: [u64; 3],
    files: [u64; 2],
}

impl Statistics {
    /// The answer to `Tstatfs`.
    pub fn write(&self, out: &mut Writer) {
        out.u32(0x0102_1997);
        out.u32(self.block);
        self.blocks.iter().chain(&self.files).for_each(|n| out.u64(*n));
        out.u64(0);
        out.u32(255);
    }
}

/// Of the guest: seconds and nanoseconds.
pub fn time((seconds, nanos): (u64, u64)) -> Result<SystemTimeSpec, Errno> {
    if nanos >= 1_000_000_000 {
        return Err(Errno::INVAL);
    }
    let seconds = seconds as i64;
    let distance = Duration::from_secs(seconds.unsigned_abs());
    let time = if seconds < 0 { UNIX_EPOCH.checked_sub(distance) } else { UNIX_EPOCH.checked_add(distance) };
    let time = time.and_then(|t| t.checked_add(Duration::from_nanos(nanos))).ok_or(Errno::INVAL)?;
    Ok(SystemTimeSpec::Absolute(cap_std::time::SystemTime::from_std(time)))
}

/// `file` is what is at the path, if it is open, but may have been removed since.
pub fn set_times(
    dir: &Dir,
    path: &Path,
    file: Option<&File>,
    atime: Option<SystemTimeSpec>,
    mtime: Option<SystemTimeSpec>,
) -> io::Result<()> {
    // On Windows, that takes a right that the file was not opened with.
    let Some(file) = file.filter(|_| cfg!(unix)) else {
        return dir.set_symlink_times(path, atime, mtime);
    };
    let absolute = |spec| match spec {
        SystemTimeSpec::SymbolicNow => SystemTime::now(),
        SystemTimeSpec::Absolute(time) => time.into_std(),
    };
    let mut times = std::fs::FileTimes::new();
    if let Some(atime) = atime {
        times = times.set_accessed(absolute(atime));
    }
    if let Some(mtime) = mtime {
        times = times.set_modified(absolute(mtime));
    }
    file.try_clone()?.into_std().set_times(times)
}

#[cfg(unix)]
mod system {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    use cap_std::fs::{DirBuilder, DirBuilderExt, MetadataExt, OpenOptionsExt, Permissions, PermissionsExt};

    use super::*;

    pub fn mode(m: &Metadata) -> u32 {
        m.mode()
    }

    pub fn blocks(m: &Metadata) -> u64 {
        m.blocks()
    }

    pub fn times(m: &Metadata) -> [Time; 3] {
        [(m.atime(), m.atime_nsec()), (m.mtime(), m.mtime_nsec()), (m.ctime(), m.ctime_nsec())]
            .map(|(seconds, nanos)| (seconds, nanos as u32))
    }

    pub fn statistics(dir: &Dir) -> Result<Statistics, Errno> {
        let s = rustix::fs::fstatvfs(dir).map_err(io::Error::from)?;
        Ok(Statistics {
            block: s.f_frsize as u32,
            blocks: [s.f_blocks, s.f_bfree, s.f_bavail],
            files: [s.f_files, s.f_ffree],
        })
    }

    /// Opening a pipe, for example, then does not wait for its other end.
    pub fn nonblocking(options: &mut OpenOptions) {
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }

    pub fn set_mode(options: &mut OpenOptions, mode: u32) {
        options.mode(mode);
    }

    pub fn create_dir(dir: &Dir, path: &Path, mode: u32) -> io::Result<()> {
        dir.create_dir_with(path, DirBuilder::new().mode(mode))
    }

    pub fn set_permissions(dir: &Dir, path: &Path, file: Option<&File>, mode: u32) -> io::Result<()> {
        let permissions = Permissions::from_mode(mode);
        match file {
            Some(file) => file.set_permissions(permissions),
            None => dir.set_permissions(path, permissions),
        }
    }

    /// The target can be anything. Whoever follows it, on the host too, should
    /// think of that.
    pub fn symlink(dir: &Dir, target: &[u8], path: &Path) -> Result<(), Errno> {
        Ok(dir.symlink_contents(OsStr::from_bytes(target), path)?)
    }

    pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        file.read_at(buf, offset)
    }

    pub fn write_at(file: &File, data: &[u8], offset: u64) -> io::Result<usize> {
        file.write_at(data, offset)
    }

    pub fn to_guest(name: &OsStr) -> Cow<'_, [u8]> {
        name.as_bytes().into()
    }

    /// `name` is a single component.
    pub fn from_guest(name: &[u8]) -> Result<OsString, Errno> {
        Ok(OsString::from_vec(name.to_vec()))
    }
}

#[cfg(windows)]
mod system {
    use super::*;

    /// Whoever may do something to a file may also run it.
    pub fn mode(m: &Metadata) -> u32 {
        let kind = if m.is_dir() {
            S_IFDIR
        } else if m.is_symlink() {
            S_IFLNK
        } else {
            S_IFREG
        };
        kind | if m.permissions().readonly() && !m.is_dir() { 0o555 } else { 0o755 }
    }

    pub fn blocks(m: &Metadata) -> u64 {
        m.len().div_ceil(512)
    }

    pub fn times(m: &Metadata) -> [Time; 3] {
        let since = |time: io::Result<cap_std::time::SystemTime>| {
            let since = time.ok().and_then(|t| t.into_std().duration_since(UNIX_EPOCH).ok());
            since.map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_nanos()))
        };
        [since(m.accessed()), since(m.modified()), since(m.modified())]
    }

    /// Unknown.
    pub fn statistics(_: &Dir) -> Result<Statistics, Errno> {
        Ok(Statistics { block: 4096, ..Statistics::default() })
    }

    pub fn nonblocking(_: &mut OpenOptions) {}

    pub fn set_mode(_: &mut OpenOptions, _: u32) {}

    pub fn create_dir(dir: &Dir, path: &Path, _: u32) -> io::Result<()> {
        dir.create_dir(path)
    }

    /// There is only a flag against writing.
    pub fn set_permissions(dir: &Dir, path: &Path, _: Option<&File>, mode: u32) -> io::Result<()> {
        let metadata = dir.symlink_metadata(path)?;
        let mut permissions = metadata.permissions();
        if metadata.is_dir() || permissions.readonly() == (mode & 0o200 == 0) {
            return Ok(());
        }
        permissions.set_readonly(mode & 0o200 == 0);
        dir.set_permissions(path, permissions)
    }

    /// They need a privilege, and to know what the target is.
    pub fn symlink(_: &Dir, _: &[u8], _: &Path) -> Result<(), Errno> {
        Err(Errno::PERM)
    }

    pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        file.seek_read(buf, offset)
    }

    pub fn write_at(file: &File, data: &[u8], offset: u64) -> io::Result<usize> {
        file.seek_write(data, offset)
    }

    pub fn to_guest(name: &OsStr) -> Cow<'_, [u8]> {
        name.to_string_lossy().into_owned().into_bytes().into()
    }

    /// `name` is a single component for Linux. Here it could still be a path, a
    /// stream of a file, or another spelling of a name.
    pub fn from_guest(name: &[u8]) -> Result<OsString, Errno> {
        let name = str::from_utf8(name).map_err(|_| Errno::INVAL)?;
        let bad = |c| matches!(c, '\0'..='\x1f' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
        if name.contains(bad) || name.ends_with(['.', ' ']) {
            return Err(Errno::INVAL);
        }
        Ok(name.into())
    }
}

pub use system::*;
