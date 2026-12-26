use std::ffi::c_void;
use std::{io, ptr};

/// Two mappings of the same memory.
pub struct Views {
    write: *mut u8,
    code: *mut u8,
    size: usize,
}

// SAFETY: only `write` uses the pointers, and `Arena` gives each range to one caller.
unsafe impl Send for Views {}
unsafe impl Sync for Views {}

const READ_WRITE: i32 = libc::PROT_READ | libc::PROT_WRITE;
const READ_EXEC: i32 = libc::PROT_READ | libc::PROT_EXEC;

impl Views {
    pub fn new(size: usize) -> io::Result<Self> {
        // Some systems do not let shared memory be executable.
        Self::shared(size).or_else(|_| Self::single(size))
    }

    /// One mapping, whose protection changes for every write.
    pub fn single(size: usize) -> io::Result<Self> {
        let map = map(size, READ_WRITE, libc::MAP_PRIVATE | libc::MAP_ANON, -1)?;
        let views = Self { write: map, code: map, size };
        protect(map, size, READ_EXEC)?;
        Ok(views)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn shared(size: usize) -> io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // SAFETY: the name is a string, and the result, if it is one, a new file.
        let file = unsafe {
            let fd = libc::memfd_create(c"unkernel-jit".as_ptr(), libc::MFD_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        // SAFETY: it is a file.
        if unsafe { libc::ftruncate(file.as_raw_fd(), size as libc::off_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let write = map(size, READ_WRITE, libc::MAP_SHARED, file.as_raw_fd())?;
        // Drops the first one if there is no second one.
        let mut views = Self { write, code: write, size };
        views.code = map(size, READ_EXEC, libc::MAP_SHARED, file.as_raw_fd())?;
        Ok(views)
    }

    #[cfg(target_vendor = "apple")]
    fn shared(size: usize) -> io::Result<Self> {
        unsafe extern "C" {
            static mach_task_self_: u32;
            #[allow(clippy::too_many_arguments)]
            fn mach_vm_remap(
                target: u32,
                address: *mut u64,
                size: u64,
                mask: u64,
                flags: i32,
                source: u32,
                source_address: u64,
                copy: i32,
                current: *mut i32,
                maximum: *mut i32,
                inheritance: u32,
            ) -> i32;
        }
        const ANYWHERE: i32 = 1;
        const INHERIT_NONE: u32 = 2;

        let write = map(size, READ_WRITE, libc::MAP_SHARED | libc::MAP_ANON, -1)?;
        let mut views = Self { write, code: write, size };
        let (mut address, mut current, mut maximum) = (0, 0, 0);
        // SAFETY: maps memory of this process, at an address that is free.
        let result = unsafe {
            let task = mach_task_self_;
            mach_vm_remap(
                task,
                &mut address,
                size as u64,
                0,
                ANYWHERE,
                task,
                write as u64,
                0,
                &mut current,
                &mut maximum,
                INHERIT_NONE,
            )
        };
        if result != 0 {
            return Err(io::Error::other(format!("mach_vm_remap failed with {result}")));
        }
        views.code = address as *mut u8;
        protect(views.code, size, READ_EXEC)?;
        Ok(views)
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    fn shared(_: usize) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn code(&self) -> *const u8 {
        self.code
    }

    /// # Safety
    ///
    /// The range has to be within the mappings, and nobody may use it. With a single
    /// one, nobody may use any of it.
    pub unsafe fn write(&self, offset: usize, code: &[u8]) -> io::Result<()> {
        let is_single = self.write == self.code;
        if is_single {
            protect(self.write, self.size, READ_WRITE)?;
        }
        // SAFETY: the caller promises that.
        unsafe { ptr::copy_nonoverlapping(code.as_ptr(), self.write.add(offset), code.len()) };
        if is_single {
            protect(self.write, self.size, READ_EXEC)?;
        }
        // SAFETY: the same bytes.
        unsafe { super::synchronize(self.write.add(offset), self.code.add(offset), code.len()) };
        Ok(())
    }
}

fn map(size: usize, protection: i32, flags: i32, file: i32) -> io::Result<*mut u8> {
    // SAFETY: a new mapping does not change any that is there.
    let map = unsafe { libc::mmap(ptr::null_mut(), size, protection, flags, file, 0) };
    if map == libc::MAP_FAILED { Err(io::Error::last_os_error()) } else { Ok(map.cast()) }
}

/// Of a mapping of ours, that nobody is using.
fn protect(map: *mut u8, size: usize, protection: i32) -> io::Result<()> {
    // SAFETY: only `Views` calls this, on what it made.
    let result = unsafe { libc::mprotect(map.cast::<c_void>(), size, protection) };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

impl Drop for Views {
    fn drop(&mut self) {
        // SAFETY: these are ours, and nobody uses them any more.
        unsafe {
            libc::munmap(self.write.cast(), self.size);
            if self.code != self.write {
                libc::munmap(self.code.cast(), self.size);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the second mapping is not to be had.
    #[test]
    fn one_mapping_works_too() {
        let views = Views::single(1 << 20).unwrap();
        for i in 0..3 {
            // SAFETY: nobody else uses it.
            let code = unsafe {
                views.write(5000, &[i; 100]).unwrap();
                std::slice::from_raw_parts(views.code().add(5000), 100)
            };
            assert_eq!(code, [i; 100]);
        }
    }
}
