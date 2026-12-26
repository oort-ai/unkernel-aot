//! Loads and stores of the generated functions.

use crate::{PAGE_SIZE, Trap};

/// Where the guest's memory is: what the instance knows as well, but the
/// generated functions can keep this in registers. `build.rs` makes them do so.
#[derive(Clone, Copy)]
pub struct Memory {
    start: *mut u8,
    size: u64,
}

macro_rules! accessors {
    ($($load:ident, $store:ident: $stored:ty as $t:ty;)*) => {$(
        #[inline(always)]
        pub fn $load(self, addr: i32, offset: u32) -> $t {
            // SAFETY: see `at`.
            unsafe { <$stored>::from_le_bytes(*self.at(addr, offset)) as $t }
        }
        accessors!(@store $store $stored as $t);
    )*};
    (@store _none $stored:ty as $t:ty) => {};
    (@store $store:ident $stored:ty as $t:ty) => {
        #[inline(always)]
        pub fn $store(self, addr: i32, offset: u32, value: $t) {
            // SAFETY: see `at`.
            unsafe { *self.at(addr, offset) = (value as $stored).to_le_bytes() }
        }
    };
}

#[allow(dead_code)]
impl Memory {
    /// The memory must not move or be resized while this is in use.
    pub fn new(memory: &mut [u8]) -> Self {
        assert!(memory.len() >= PAGE_SIZE);
        Self { start: memory.as_mut_ptr(), size: memory.len() as u64 }
    }

    /// The pointer is valid for reads and writes, until the `Kernel` is dropped:
    /// the memory is never resized, and only used by the thread that runs the
    /// kernel. An address beyond the end is a trap. Like the generated methods, it
    /// has no `unsafe` that depends on the guest behaving.
    #[inline(always)]
    fn at<const N: usize>(self, addr: i32, offset: u32) -> *mut [u8; N] {
        // `new` makes sure that this does not wrap.
        const { assert!(N <= PAGE_SIZE) };
        let at = u64::from(addr as u32) + u64::from(offset);
        if at > self.size - N as u64 {
            out_of_bounds();
        }
        // SAFETY: at + N <= size, which is the size of the allocation.
        unsafe { self.start.add(at as usize).cast() }
    }

    accessors! {
        r8u, w8: u8 as i32;
        r8s, _none: i8 as i32;
        r16u, w16: u16 as i32;
        r16s, _none: i16 as i32;
        r32, w32: i32 as i32;
        r8u64, w8_64: u8 as i64;
        r8s64, _none: i8 as i64;
        r16u64, w16_64: u16 as i64;
        r16s64, _none: i16 as i64;
        r32u64, w32_64: u32 as i64;
        r32s64, _none: i32 as i64;
        r64, w64: i64 as i64;
        rf32, wf32: f32 as f32;
        rf64, wf64: f64 as f64;
    }
}

/// Like the generated function of this kind, which is private.
#[cold]
#[inline(never)]
fn out_of_bounds() -> ! {
    std::panic::resume_unwind(Box::new(Trap::OutOfBoundsMemoryAccess))
}
