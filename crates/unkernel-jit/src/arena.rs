//! Memory for machine code.
//!
//! An arena is one range of memory that is mapped twice: code is written through one
//! mapping, and runs in the other. So new code needs no system call, and no page is
//! ever writable and executable at the same address.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as os;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

/// Code starts at multiples of this, a line of most caches.
const ALIGN: usize = 64;

/// Dropped with the last [`Region`] in it.
pub struct Arena {
    views: os::Views,
    /// Offsets and sizes of what is free, in order. No two of them touch.
    free: Mutex<Vec<(usize, usize)>>,
}

impl Arena {
    /// `size` is a multiple of any page's size.
    pub fn new(size: usize) -> io::Result<Arc<Self>> {
        let views = os::Views::new(size)?;
        Ok(Arc::new(Self { views, free: Mutex::new(vec![(0, size)]) }))
    }

    /// Copies the code there. `None` if there is no room.
    ///
    /// Nothing in the arena may run meanwhile.
    pub fn add(self: &Arc<Self>, code: &[u8]) -> io::Result<Option<Region>> {
        let size = code.len().max(1).next_multiple_of(ALIGN);
        let mut free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(i) = free.iter().position(|(_, free)| *free >= size) else { return Ok(None) };
        let offset = free[i].0;
        if free[i].1 == size {
            free.remove(i);
        } else {
            free[i] = (offset + size, free[i].1 - size);
        }
        drop(free);
        let region = Region { arena: self.clone(), offset, size };
        // SAFETY: the range was free, and it is within the arena.
        unsafe { self.views.write(offset, code) }?;
        Ok(Some(region))
    }

    fn release(&self, offset: usize, size: usize) {
        let mut free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        let i = free.partition_point(|(start, _)| *start < offset);
        let joins_next = free.get(i).is_some_and(|(start, _)| offset + size == *start);
        let joins_last = i > 0 && free[i - 1].0 + free[i - 1].1 == offset;
        match (joins_last, joins_next) {
            (true, true) => {
                free[i - 1].1 += size + free[i].1;
                free.remove(i);
            }
            (true, false) => free[i - 1].1 += size,
            (false, true) => free[i] = (offset, size + free[i].1),
            (false, false) => free.insert(i, (offset, size)),
        }
    }
}

/// Code in an arena. Dropping it frees its place.
pub struct Region {
    arena: Arc<Arena>,
    offset: usize,
    size: usize,
}

impl Region {
    /// Where it runs.
    pub fn start(&self) -> *const u8 {
        // SAFETY: it is within the arena.
        unsafe { self.arena.views.code().add(self.offset) }
    }

    pub fn size(&self) -> usize {
        self.size
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        self.arena.release(self.offset, self.size);
    }
}

/// Makes the processor see code that was just written, on the thread that wrote it.
///
/// # Safety
///
/// Both are mappings of the same `len` bytes.
#[cfg(target_arch = "x86_64")]
unsafe fn synchronize(_write: *const u8, _code: *const u8, _len: usize) {
    use std::arch::x86_64::__cpuid_count;
    use std::sync::OnceLock;

    // The caches agree with each other. But as the code was written at another address
    // than it runs at, the processor may have started on what was there before. A
    // serializing instruction makes it start again. In virtual machines `cpuid`, which
    // all processors have, takes 100 times as long as the one that is only for this.
    // Newer versions of Rust have it as a safe function.
    #[allow(unused_unsafe)]
    // SAFETY: every x86-64 has `cpuid`.
    let cpuid = |leaf| unsafe { __cpuid_count(leaf, 0) };
    static SERIALIZE: OnceLock<bool> = OnceLock::new();
    if *SERIALIZE.get_or_init(|| cpuid(0).eax >= 7 && cpuid(7).edx & 1 << 14 != 0) {
        // SAFETY: `serialize`, which the processor has.
        unsafe { std::arch::asm!(".byte 0x0f, 0x01, 0xe8", options(nostack, preserves_flags)) };
    } else {
        std::hint::black_box(cpuid(0));
    }
}

/// See above.
#[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
unsafe fn synchronize(write: *const u8, code: *const u8, len: usize) {
    unsafe extern "C" {
        fn sys_dcache_flush(start: *mut std::ffi::c_void, len: usize);
        fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
    }
    // SAFETY: these are mapped.
    unsafe {
        sys_dcache_flush(write.cast_mut().cast(), len);
        sys_icache_invalidate(code.cast_mut().cast(), len);
    }
}

/// See above.
#[cfg(all(target_arch = "aarch64", not(target_vendor = "apple")))]
unsafe fn synchronize(write: *const u8, code: *const u8, len: usize) {
    use std::arch::asm;

    // SAFETY: the instructions for this, on memory that is mapped.
    unsafe {
        let types: u64;
        asm!("mrs {}, ctr_el0", out(reg) types, options(nomem, nostack, preserves_flags));
        let data_line = 4usize << (types >> 16 & 15);
        let code_line = 4usize << (types & 15);
        for at in (write as usize & !(data_line - 1)..write as usize + len).step_by(data_line) {
            asm!("dc cvau, {}", in(reg) at, options(nostack, preserves_flags));
        }
        asm!("dsb ish", options(nostack, preserves_flags));
        for at in (code as usize & !(code_line - 1)..code as usize + len).step_by(code_line) {
            asm!("ic ivau, {}", in(reg) at, options(nostack, preserves_flags));
        }
        asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 1 << 20;

    fn free(arena: &Arena) -> Vec<(usize, usize)> {
        arena.free.lock().unwrap().clone()
    }

    #[test]
    fn places_are_used_again() {
        let arena = Arena::new(SIZE).unwrap();
        let add = |len: usize| arena.add(&vec![0xc3; len]).unwrap();
        let mut regions: Vec<_> = [1, 64, 65, 100, 200].map(|len| add(len).unwrap()).into();
        let sizes: Vec<_> = regions.iter().map(|r| (r.offset, r.size())).collect();
        assert_eq!(sizes, [(0, 64), (64, 64), (128, 128), (256, 128), (384, 256)]);
        assert_eq!(free(&arena), [(640, SIZE - 640)]);
        // With a neighbour on neither side, on both, and on one.
        regions.remove(1);
        regions.remove(2);
        assert_eq!(free(&arena), [(64, 64), (256, 128), (640, SIZE - 640)]);
        assert_eq!(add(70).unwrap().offset, 256);
        regions.remove(1);
        assert_eq!(free(&arena), [(64, 320), (640, SIZE - 640)]);
        assert_eq!(add(1).unwrap().offset, 64);
        regions.remove(0);
        assert_eq!(free(&arena), [(0, 384), (640, SIZE - 640)]);
        regions.clear();
        assert_eq!(free(&arena), [(0, SIZE)]);

        let all = add(SIZE).unwrap();
        assert!(add(1).is_none());
        drop(all);
        assert!(add(SIZE + 1).is_none());
        assert!(add(1).is_some());
    }

    /// The host may only provide memory as it is needed.
    #[test]
    fn all_of_it_can_be_used() {
        let size = 5 * SIZE;
        let arena = Arena::new(size).unwrap();
        let regions = [0, 1, 2].map(|i| arena.add(&vec![i; size / 3 / ALIGN * ALIGN]).unwrap().unwrap());
        for (i, region) in regions.iter().enumerate() {
            // SAFETY: it is as long as the code.
            let code = unsafe { std::slice::from_raw_parts(region.start(), region.size()) };
            assert!(code.iter().all(|b| usize::from(*b) == i));
        }
    }

    #[test]
    fn code_is_what_was_written() {
        let arena = Arena::new(SIZE).unwrap();
        for i in 0..3u8 {
            let code: Vec<u8> = (0..200).map(|j| i ^ j).collect();
            let region = arena.add(&code).unwrap().unwrap();
            // SAFETY: it is as long as the code.
            assert_eq!(unsafe { std::slice::from_raw_parts(region.start(), code.len()) }, code);
        }
    }
}
