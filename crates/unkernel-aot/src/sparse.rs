//! Files of the host with holes, which take no room.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;

/// What is copied at a time, unless it is zero.
const CHUNK: usize = 64 << 10;

/// Makes the file `to` with the contents of `from`, and fails if there is one. They share their
/// blocks until one of them changes, if the file system can do that. Otherwise this copies what is
/// not a hole.
///
/// The owner can write it, even if `from` is protected against that.
pub fn clone_file(from: &File, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;

        use rustix::fs::{CWD, CloneFlags, fclonefileat};

        match fclonefileat(from, CWD, to, CloneFlags::empty()) {
            Ok(()) => {
                let mode = std::fs::metadata(to)?.permissions().mode();
                if mode & 0o200 == 0 {
                    std::fs::set_permissions(to, PermissionsExt::from_mode(mode | 0o200))?;
                }
                return Ok(());
            }
            Err(e) if e == rustix::io::Errno::EXIST => return Err(e.into()),
            // It is on another file system, or on one that cannot.
            Err(_) => {}
        }
    }
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // It can hold secrets, like the other one.
        options.mode(from.metadata()?.permissions().mode() & 0o777 | 0o200);
    }
    let file = options.open(to)?;
    // So that nobody uses it before it is complete. Not every file system has locks.
    let _ = file.try_lock();
    let done = if share_blocks(from, &file) { Ok(()) } else { copy(from, &file) };
    if done.is_err() {
        drop(file);
        let _ = std::fs::remove_file(to);
    }
    done
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn share_blocks(from: &File, to: &File) -> bool {
    rustix::fs::ioctl_ficlone(to, from).is_ok()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn share_blocks(_: &File, _: &File) -> bool {
    false
}

/// `to` is empty.
fn copy(mut from: &File, mut to: &File) -> io::Result<()> {
    let size = from.metadata()?.len();
    make_sparse(to)?;
    to.set_len(size)?;
    let zeros = vec![0; CHUNK];
    let mut buffer = vec![0; CHUNK];
    let mut start = Vec::new();
    let mut at = 0;
    while let Some(range) = next_data(from, at, size) {
        at = range.start;
        from.seek(SeekFrom::Start(at))?;
        while at < range.end {
            let data = &mut buffer[..(range.end - at).min(CHUNK as u64) as usize];
            from.read_exact(data)?;
            if at == 0 {
                start = data.to_vec();
            } else if data != &zeros[..data.len()] {
                to.seek(SeekFrom::Start(at))?;
                to.write_all(data)?;
            }
            at += data.len() as u64;
        }
    }
    // Last, so that nobody takes it for a layer if this process ends in the middle.
    to.seek(SeekFrom::Start(0))?;
    to.write_all(&start)
}

/// The next part of the file, which has `size` bytes, that may be something else than zero.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn next_data(file: &File, at: u64, size: u64) -> Option<Range<u64>> {
    use rustix::fs::{SeekFrom, seek};

    if at >= size {
        return None;
    }
    let start = match seek(file, SeekFrom::Data(at)) {
        Ok(start) => start,
        Err(rustix::io::Errno::NXIO) => return None,
        // It does not know its holes.
        Err(_) => return Some(at..size),
    };
    let end = seek(file, SeekFrom::Hole(start)).unwrap_or(size);
    // It could have grown.
    (start < size).then(|| start..end.min(size))
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn next_data(_: &File, at: u64, size: u64) -> Option<Range<u64>> {
    (at < size).then_some(at..size)
}

/// Elsewhere, files are when they can be.
#[cfg(not(windows))]
pub fn make_sparse(_: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
pub fn make_sparse(file: &File) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies() {
        let dir = std::env::temp_dir().join(format!("unkernel-sparse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Shorter than a chunk, one that ends within one, and an empty one.
        for (i, size) in [100, 40 * CHUNK + 7, 0].into_iter().enumerate() {
            let mut data = vec![0; size];
            for at in [0, 99, 3 * CHUNK - 1, 20 * CHUNK + 5, 40 * CHUNK + 6] {
                if let Some(byte) = data.get_mut(at) {
                    *byte = 1 + i as u8;
                }
            }
            let path = |name: &str| dir.join(format!("{name}{i}"));
            let mut file = File::options().read(true).write(true).create_new(true).open(path("a")).unwrap();
            make_sparse(&file).unwrap();
            file.set_len(size as u64).unwrap();
            for (chunk, data) in data.chunks(CHUNK).enumerate().filter(|(_, d)| d.iter().any(|b| *b != 0)) {
                file.seek(SeekFrom::Start((chunk * CHUNK) as u64)).unwrap();
                file.write_all(data).unwrap();
            }
            // Whatever this file system can do.
            copy(&file, &File::create_new(path("b")).unwrap()).unwrap();
            clone_file(&file, &path("c")).unwrap();
            assert!(std::fs::read(path("b")).unwrap() == data);
            assert!(std::fs::read(path("c")).unwrap() == data);
            let again = clone_file(&file, &path("c")).unwrap_err();
            assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
            assert!(std::fs::read(path("c")).unwrap() == data);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn copies_have_the_mode() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!("unkernel-mode-{}", std::process::id()));
        let copy = path.with_extension("copy");
        std::fs::write(&path, "x").unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o400)).unwrap();
        clone_file(&File::open(&path).unwrap(), &copy).unwrap();
        assert_eq!(std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(copy).unwrap();
    }
}
