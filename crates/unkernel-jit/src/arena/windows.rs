use std::sync::{Mutex, PoisonError};
use std::{io, ptr};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP, FILE_MAP_EXECUTE, FILE_MAP_READ, FILE_MAP_WRITE, MEM_COMMIT,
    MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, SEC_RESERVE,
    UnmapViewOfFile, VirtualAlloc,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Two mappings of the same memory.
pub struct Views {
    write: *mut u8,
    code: *mut u8,
    size: usize,
    /// How much of it there is, from the start. Windows sets memory aside for all of
    /// that, whether it is used or not.
    committed: Mutex<usize>,
}

/// How much there is more at a time.
const STEP: usize = 1 << 20;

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
                PAGE_EXECUTE_READWRITE | SEC_RESERVE,
                (size as u64 >> 32) as u32,
                size as u32,
                ptr::null(),
            )
        };
        if memory.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut views =
            Self { write: ptr::null_mut(), code: ptr::null_mut(), size, committed: Mutex::new(0) };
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
        self.commit(offset + code.len())?;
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

    /// Makes sure that there is this much from the start.
    fn commit(&self, end: usize) -> io::Result<()> {
        let mut committed = self.committed.lock().unwrap_or_else(PoisonError::into_inner);
        if end > *committed {
            let new = end.next_multiple_of(STEP).min(self.size);
            // SAFETY: this is within our mapping, and nobody uses it yet. The memory is
            // then there for the other one as well, which has its own protection.
            let at = unsafe {
                VirtualAlloc(self.write.add(*committed).cast(), new - *committed, MEM_COMMIT, PAGE_READWRITE)
            };
            if at.is_null() {
                return Err(io::Error::last_os_error());
            }
            *committed = new;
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
