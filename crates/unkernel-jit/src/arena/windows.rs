use std::{io, ptr};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP, FILE_MAP_EXECUTE, FILE_MAP_READ, FILE_MAP_WRITE,
    MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_EXECUTE_READWRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Two mappings of the same memory.
pub struct Views {
    write: *mut u8,
    code: *mut u8,
}

// SAFETY: only `write` uses the pointers, and `Arena` gives each range to one caller.
unsafe impl Send for Views {}
unsafe impl Sync for Views {}

impl Views {
    pub fn new(size: usize) -> io::Result<Self> {
        // SAFETY: a new object, without a name. This is the most that views of it may
        // allow, and neither of them does.
        let memory = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                ptr::null(),
                PAGE_EXECUTE_READWRITE,
                (size as u64 >> 32) as u32,
                size as u32,
                ptr::null(),
            )
        };
        if memory.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut views = Self { write: ptr::null_mut(), code: ptr::null_mut() };
        let mapped = map(memory, FILE_MAP_READ | FILE_MAP_WRITE, size).and_then(|write| {
            views.write = write;
            views.code = map(memory, FILE_MAP_READ | FILE_MAP_EXECUTE, size)?;
            Ok(())
        });
        // SAFETY: it is ours. The views keep the memory.
        unsafe { CloseHandle(memory) };
        mapped.map(|()| views)
    }

    pub fn code(&self) -> *const u8 {
        self.code
    }

    /// # Safety
    ///
    /// The range has to be within the mappings, and nobody may use it.
    pub unsafe fn write(&self, offset: usize, code: &[u8]) -> io::Result<()> {
        // SAFETY: the caller promises that.
        unsafe {
            let (write, start) = (self.write.add(offset), self.code.add(offset));
            ptr::copy_nonoverlapping(code.as_ptr(), write, code.len());
            super::synchronize(write, start, code.len());
            if FlushInstructionCache(GetCurrentProcess(), start.cast(), code.len()) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

fn map(memory: HANDLE, access: FILE_MAP, size: usize) -> io::Result<*mut u8> {
    // SAFETY: a new view does not change any that is there.
    let view = unsafe { MapViewOfFile(memory, access, 0, 0, size) };
    if view.Value.is_null() { Err(io::Error::last_os_error()) } else { Ok(view.Value.cast()) }
}

impl Drop for Views {
    fn drop(&mut self) {
        for view in [self.write, self.code] {
            if !view.is_null() {
                // SAFETY: it is ours, and nobody uses it any more.
                unsafe { UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: view.cast() }) };
            }
        }
    }
}
