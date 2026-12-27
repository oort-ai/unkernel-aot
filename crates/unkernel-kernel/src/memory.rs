//! The guest's memory.
//!
//! With the feature `smp`, several threads use it at once, one for each processor of the
//! guest. So nobody has a reference to it, not even this process: all accesses go
//! through raw pointers, here.
//!
//! The guest's kernel has plain loads where C has `READ_ONCE`, so the compiler must not
//! keep a value in a loop that waits for another one, or load it twice. Like there, they
//! are volatile: for LLVM, one that races with a store has the result that the processor
//! gives it. Relaxed atomics would have to be aligned, and to check that made the guest
//! 10% slower. Stores that are aligned are relaxed atomics. What copies ranges is
//! neither, as with a device's DMA: if the guest changes them meanwhile, it gets any mix.

use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
use std::marker::PhantomData;
#[cfg(feature = "smp")]
use std::ops::{Index, IndexMut, Range};
use std::sync::Arc;
#[cfg(feature = "smp")]
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64};

use crate::parking::{Parking, Waited};
use crate::{PAGE_SIZE, Trap};

/// An access outside the guest's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault;

/// Owns the memory. Clones share it.
#[derive(Clone)]
pub struct SharedMemory {
    allocation: Arc<Allocation>,
    parking: Arc<Parking>,
}

struct Allocation {
    start: *mut u8,
    layout: Layout,
}

// SAFETY: it is only memory, which no thread has a reference to.
unsafe impl Send for Allocation {}
// SAFETY: like above.
unsafe impl Sync for Allocation {}

impl Drop for Allocation {
    fn drop(&mut self) {
        // SAFETY: that is how it was allocated.
        unsafe { dealloc(self.start, self.layout) }
    }
}

impl SharedMemory {
    /// `pages` pages of 64 KiB, which are zero. It never gets more.
    ///
    /// # Panics
    ///
    /// If there are none, or more than 65536.
    pub fn new(pages: usize) -> Self {
        assert!((1..=65536).contains(&pages), "the guest is limited to 4 GiB");
        // Atomic accesses need no more, and allocators give this without writing to it.
        let layout = Layout::from_size_align(pages * PAGE_SIZE, 16).unwrap();
        // SAFETY: the size is not 0.
        let start = unsafe { alloc_zeroed(layout) };
        if start.is_null() {
            handle_alloc_error(layout);
        }
        Self { allocation: Arc::new(Allocation { start, layout }), parking: Arc::default() }
    }

    pub fn view(&self) -> Memory<'_> {
        let Allocation { start, layout } = *self.allocation;
        Memory { start, size: layout.size() as u64, _owner: PhantomData }
    }

    /// Where its processors wait for each other.
    pub fn parking(&self) -> &Arc<Parking> {
        &self.parking
    }

    /// For the generated code, which has no `Memory` where it copies data.
    #[cfg(feature = "smp")]
    pub(crate) fn bytes(&self) -> Bytes<'_> {
        Bytes(self.view())
    }

    #[allow(dead_code)] // Not used by all kernels.
    pub(crate) fn grow(&self, _pages: u32) -> i32 {
        -1
    }
}

/// The guest's memory, while its owner is there. The generated functions keep this in
/// registers: `build.rs` makes them do so.
#[derive(Clone, Copy)]
pub struct Memory<'a> {
    start: *mut u8,
    size: u64,
    _owner: PhantomData<&'a Allocation>,
}

/// What loads and stores the unsigned integers of a size.
trait Cell: Copy {
    /// # Safety
    ///
    /// The pointer has to be valid for this. It need not be aligned.
    unsafe fn load(from: *const Self) -> Self;
    /// # Safety
    ///
    /// Like `load`.
    unsafe fn store(to: *mut Self, value: Self);
}

/// A volatile load of this need not be aligned, and is a single instruction.
#[cfg(feature = "smp")]
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Unaligned<T>(T);

macro_rules! cells {
    ($($int:ty, $atomic:ty;)*) => {$(
        impl Cell for $int {
            #[inline(always)]
            unsafe fn load(from: *const Self) -> Self {
                #[cfg(feature = "smp")]
                // SAFETY: it is valid.
                return Self::from_le(unsafe { from.cast::<Unaligned<Self>>().read_volatile().0 });
                #[cfg(not(feature = "smp"))]
                // SAFETY: it is valid.
                return Self::from_le(unsafe { from.read_unaligned() });
            }

            #[inline(always)]
            unsafe fn store(to: *mut Self, value: Self) {
                #[cfg(feature = "smp")]
                if to.is_aligned() {
                    // SAFETY: it is valid, and aligned.
                    return unsafe { (*to.cast::<$atomic>()).store(value.to_le(), Relaxed) };
                }
                // SAFETY: it is valid.
                unsafe { to.write_unaligned(value.to_le()) }
            }
        }
    )*};
}

cells! {
    u8, AtomicU8;
    u16, AtomicU16;
    u32, AtomicU32;
    u64, AtomicU64;
}

macro_rules! accessors {
    ($($load:ident, $store:ident: $cell:ty, $stored:ty as $t:ty;)*) => {$(
        #[inline(always)]
        pub(crate) fn $load(self, addr: i32, offset: u32) -> $t {
            // SAFETY: `at` returns a valid pointer.
            unsafe { <$cell as Cell>::load(self.at::<$cell>(addr, offset)) as $stored as $t }
        }
        accessors!(@store $store $cell as $t);
    )*};
    (@store _none $cell:ty as $t:ty) => {};
    (@store $store:ident $cell:ty as $t:ty) => {
        #[inline(always)]
        pub(crate) fn $store(self, addr: i32, offset: u32, value: $t) {
            // SAFETY: `at` returns a valid pointer.
            unsafe { <$cell as Cell>::store(self.at::<$cell>(addr, offset), value as $cell) }
        }
    };
}

/// Does `$body` with the atomic type of `$width` bytes, and a cell of it.
macro_rules! atomic {
    ($self:ident, $addr:ident, $width:ident, |$cell:ident, $int:ident| $body:expr) => {
        match $width {
            1 => {
                type $int = u8;
                let $cell = $self.atomic::<AtomicU8>($addr);
                $body
            }
            2 => {
                type $int = u16;
                let $cell = $self.atomic::<AtomicU16>($addr);
                $body
            }
            4 => {
                type $int = u32;
                let $cell = $self.atomic::<AtomicU32>($addr);
                $body
            }
            _ => {
                type $int = u64;
                let $cell = $self.atomic::<AtomicU64>($addr);
                $body
            }
        }
    };
}

/// What the generated functions use. An address beyond the end is a trap. Like the
/// methods that these replace, they have no `unsafe` that depends on the guest behaving.
#[allow(dead_code)] // Not all kernels use all of these.
#[allow(clippy::useless_conversion)] // One of the types in `atomic` is `u64`.
impl Memory<'_> {
    /// The pointer is valid for reads and writes, as long as the owner is there. The
    /// memory is never resized.
    #[inline(always)]
    fn at<T>(self, addr: i32, offset: u32) -> *mut T {
        // `SharedMemory::new` makes sure that this does not wrap.
        const { assert!(size_of::<T>() <= PAGE_SIZE) };
        let at = u64::from(addr as u32) + u64::from(offset);
        if at > self.size - size_of::<T>() as u64 {
            out_of_bounds();
        }
        // SAFETY: the end is within the allocation.
        unsafe { self.start.add(at as usize).cast() }
    }

    accessors! {
        r8u, w8: u8, u8 as i32;
        r8s, _none: u8, i8 as i32;
        r16u, w16: u16, u16 as i32;
        r16s, _none: u16, i16 as i32;
        r32, w32: u32, i32 as i32;
        r8u64, w8_64: u8, u8 as i64;
        r8s64, _none: u8, i8 as i64;
        r16u64, w16_64: u16, u16 as i64;
        r16s64, _none: u16, i16 as i64;
        r32u64, w32_64: u32, u32 as i64;
        r32s64, _none: u32, i32 as i64;
        r64, w64: u64, i64 as i64;
    }

    #[inline(always)]
    pub(crate) fn rf32(self, addr: i32, offset: u32) -> f32 {
        f32::from_bits(self.r32(addr, offset) as u32)
    }

    #[inline(always)]
    pub(crate) fn rf64(self, addr: i32, offset: u32) -> f64 {
        f64::from_bits(self.r64(addr, offset) as u64)
    }

    #[inline(always)]
    pub(crate) fn wf32(self, addr: i32, offset: u32, value: f32) {
        self.w32(addr, offset, value.to_bits() as i32);
    }

    #[inline(always)]
    pub(crate) fn wf64(self, addr: i32, offset: u32, value: f64) {
        self.w64(addr, offset, value.to_bits() as i64);
    }

    pub(crate) fn memory_fill(self, to: u32, value: i32, len: u32) {
        match self.range(to as usize, len as usize) {
            // SAFETY: `range` checks it.
            Ok(to) => unsafe { to.write_bytes(value as u8, len as usize) },
            Err(Fault) => out_of_bounds(),
        }
    }

    pub(crate) fn memory_copy(self, to: u32, from: u32, len: u32) {
        match (self.range(from as usize, len as usize), self.range(to as usize, len as usize)) {
            // SAFETY: `range` checks both. They may overlap.
            (Ok(from), Ok(to)) => unsafe { from.copy_to(to, len as usize) },
            _ => out_of_bounds(),
        }
    }

    /// Checks the address of an atomic access.
    #[inline(always)]
    fn atomic<T>(&self, addr: u64) -> &T {
        if !addr.is_multiple_of(size_of::<T>() as u64) {
            unaligned();
        }
        if addr > self.size - size_of::<T>() as u64 {
            out_of_bounds();
        }
        // SAFETY: it is within the allocation, and aligned, as the allocation is. All `T`
        // are atomic integers.
        unsafe { &*self.start.add(addr as usize).cast::<T>() }
    }

    #[inline(always)]
    pub(crate) fn atomic_load(self, addr: u64, width: usize) -> u64 {
        atomic!(self, addr, width, |cell, Int| Int::from_le(cell.load(SeqCst)).into())
    }

    #[inline(always)]
    pub(crate) fn atomic_store(self, addr: u64, width: usize, value: u64) {
        atomic!(self, addr, width, |cell, Int| cell.store((value as Int).to_le(), SeqCst))
    }

    /// Returns what was there.
    #[inline(always)]
    pub(crate) fn atomic_rmw(self, addr: u64, width: usize, operation: u8, value: u64) -> u64 {
        const { assert!(cfg!(target_endian = "little")) };
        atomic!(self, addr, width, |cell, Int| {
            let value = value as Int;
            match operation {
                0 => cell.fetch_add(value, SeqCst),
                1 => cell.fetch_sub(value, SeqCst),
                2 => cell.fetch_and(value, SeqCst),
                3 => cell.fetch_or(value, SeqCst),
                4 => cell.fetch_xor(value, SeqCst),
                _ => cell.swap(value, SeqCst),
            }
            .into()
        })
    }

    /// Returns what was there.
    #[inline(always)]
    pub(crate) fn atomic_cmpxchg(self, addr: u64, width: usize, expected: u64, new: u64) -> u64 {
        atomic!(self, addr, width, |cell, Int| {
            match cell.compare_exchange(expected as Int, new as Int, SeqCst, SeqCst) {
                Ok(found) | Err(found) => found.into(),
            }
        })
    }
}

impl SharedMemory {
    /// `memory.atomic.notify`
    pub(crate) fn notify(&self, addr: u64, count: u32) -> u32 {
        self.view().atomic::<AtomicU32>(addr);
        self.parking.wake(addr, count)
    }

    /// `memory.atomic.wait32`, or 64.
    pub(crate) fn wait(&self, addr: u64, expected: u64, width: usize, timeout: i64) -> Waited {
        // A trap comes before anything else.
        self.view().atomic_load(addr, width);
        let expected = if width == 4 { expected & 0xffff_ffff } else { expected };
        self.parking.wait(addr, timeout, || self.view().atomic_load(addr, width) == expected)
    }
}

/// What the host calls use. The addresses come from the guest.
impl Memory<'_> {
    #[allow(clippy::len_without_is_empty)] // It never is.
    pub fn len(self) -> usize {
        self.size as usize
    }

    /// Where it is in this process.
    #[cfg(feature = "jit")]
    pub(crate) fn address(self) -> usize {
        self.start as usize
    }

    /// The pointer is valid for `len` bytes.
    fn range(self, at: usize, len: usize) -> Result<*mut u8, Fault> {
        match at.checked_add(len) {
            // SAFETY: the end is within the allocation.
            Some(end) if end <= self.len() => Ok(unsafe { self.start.add(at) }),
            _ => Err(Fault),
        }
    }

    /// Checks that `len` bytes at `at` are there.
    pub fn check(self, at: usize, len: usize) -> Result<(), Fault> {
        self.range(at, len).map(|_| ())
    }

    pub fn read(self, at: usize, out: &mut [u8]) -> Result<(), Fault> {
        let from = self.range(at, out.len())?;
        // SAFETY: `range` checks it, and nobody has a reference to that.
        unsafe { from.copy_to_nonoverlapping(out.as_mut_ptr(), out.len()) };
        Ok(())
    }

    pub fn write(self, at: usize, data: &[u8]) -> Result<(), Fault> {
        let to = self.range(at, data.len())?;
        // SAFETY: like above.
        unsafe { to.copy_from_nonoverlapping(data.as_ptr(), data.len()) };
        Ok(())
    }

    /// Takes memory for as many bytes as there really are, at most.
    pub fn read_vec(self, at: usize, len: usize) -> Result<Vec<u8>, Fault> {
        self.check(at, len)?;
        let mut out = vec![0; len];
        self.read(at, &mut out).map(|()| out)
    }

    pub fn fill(self, at: usize, len: usize, value: u8) -> Result<(), Fault> {
        // SAFETY: `range` checks it.
        self.range(at, len).map(|to| unsafe { to.write_bytes(value, len) })
    }

    /// Sees all that was written before what stored the value. Has to be aligned.
    pub fn load_u32(self, at: usize) -> Result<u32, Fault> {
        self.check_aligned(at)?;
        Ok(u32::from_le(self.atomic::<AtomicU32>(at as u64).load(SeqCst)))
    }

    /// Who loads the value sees all that was written before. Has to be aligned.
    pub fn store_u32(self, at: usize, value: u32) -> Result<(), Fault> {
        self.check_aligned(at)?;
        self.atomic::<AtomicU32>(at as u64).store(value.to_le(), SeqCst);
        Ok(())
    }

    fn check_aligned(self, at: usize) -> Result<(), Fault> {
        self.check(at, 4)?;
        if at.is_multiple_of(4) { Ok(()) } else { Err(Fault) }
    }

    /// What other processors see at once, if it is aligned. The value before.
    pub fn fetch_or_u32(self, at: usize, bits: u32) -> Result<u32, Fault> {
        self.check_aligned(at)?;
        Ok(self.atomic::<AtomicU32>(at as u64).fetch_or(bits.to_le(), SeqCst))
    }
}

macro_rules! numbers {
    ($($int:ident $read:ident $write:ident)*) => {
        impl Memory<'_> {$(
            #[inline]
            pub fn $read(self, at: usize) -> Result<$int, Fault> {
                let from = self.range(at, size_of::<$int>())?;
                // SAFETY: `range` checks it.
                Ok(unsafe { <$int as Cell>::load(from.cast()) })
            }

            #[inline]
            pub fn $write(self, at: usize, value: $int) -> Result<(), Fault> {
                let to = self.range(at, size_of::<$int>())?;
                // SAFETY: `range` checks it.
                unsafe { <$int as Cell>::store(to.cast(), value) };
                Ok(())
            }
        )*}
    };
}

numbers! {
    u8 read_u8 write_u8
    u16 read_u16 write_u16
    u32 read_u32 write_u32
    u64 read_u64 write_u64
}

#[cfg(not(feature = "smp"))]
impl Memory<'static> {
    /// Only for code that does not keep it.
    pub(crate) fn bytes<'a>(self) -> &'a [u8] {
        // SAFETY: there is no other processor, and nothing else has a reference.
        unsafe { std::slice::from_raw_parts(self.start, self.len()) }
    }

    /// Like `bytes`.
    pub(crate) fn bytes_mut<'a>(self) -> &'a mut [u8] {
        // SAFETY: like above.
        unsafe { std::slice::from_raw_parts_mut(self.start, self.len()) }
    }
}

/// What wasm2rs expects of a view: ranges of it. It only asks for these one at a time,
/// for a copy, before any other processor runs.
#[cfg(feature = "smp")]
pub(crate) struct Bytes<'a>(Memory<'a>);

#[cfg(feature = "smp")]
impl Bytes<'_> {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    #[allow(dead_code)] // `memory_copy` above is in its place.
    pub(crate) fn copy_within(&mut self, from: Range<usize>, to: usize) {
        self.0.memory_copy(to as u32, from.start as u32, from.len() as u32);
    }

    fn range(&self, range: &Range<usize>) -> *mut u8 {
        let start = range.end.checked_sub(range.start).ok_or(Fault);
        start.and_then(|len| self.0.range(range.start, len)).unwrap_or_else(|Fault| out_of_bounds())
    }
}

#[cfg(feature = "smp")]
impl Index<usize> for Bytes<'_> {
    type Output = u8;
    fn index(&self, at: usize) -> &u8 {
        &self[at..at.saturating_add(1)][0]
    }
}

#[cfg(feature = "smp")]
impl IndexMut<usize> for Bytes<'_> {
    fn index_mut(&mut self, at: usize) -> &mut u8 {
        &mut self[at..at.saturating_add(1)][0]
    }
}

#[cfg(feature = "smp")]
impl Index<Range<usize>> for Bytes<'_> {
    type Output = [u8];
    fn index(&self, range: Range<usize>) -> &[u8] {
        // SAFETY: `range` checks it. For races, see the type.
        unsafe { std::slice::from_raw_parts(self.range(&range), range.len()) }
    }
}

#[cfg(feature = "smp")]
impl IndexMut<Range<usize>> for Bytes<'_> {
    fn index_mut(&mut self, range: Range<usize>) -> &mut [u8] {
        // SAFETY: like above.
        unsafe { std::slice::from_raw_parts_mut(self.range(&range), range.len()) }
    }
}

/// Like the generated function of this kind, which is private.
#[cold]
#[inline(never)]
fn out_of_bounds() -> ! {
    std::panic::resume_unwind(Box::new(Trap::OutOfBoundsMemoryAccess))
}

#[cold]
#[inline(never)]
fn unaligned() -> ! {
    #[cfg(feature = "smp")]
    std::panic::resume_unwind(Box::new(Trap::UnalignedAtomicAccess));
    // This kernel has no atomic accesses.
    #[cfg(not(feature = "smp"))]
    unreachable!();
}
