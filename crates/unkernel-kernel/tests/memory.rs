//! The bounds checks. They are private to the crate, whose own test build would
//! compile the kernel once more, so this includes the file.

use std::panic::{AssertUnwindSafe, catch_unwind};

use unkernel_kernel::{PAGE_SIZE, Trap};

#[path = "../src/memory.rs"]
mod memory;

use memory::Memory;

fn traps(access: impl FnOnce()) -> bool {
    match catch_unwind(AssertUnwindSafe(access)) {
        Ok(()) => false,
        Err(e) => matches!(e.downcast_ref(), Some(Trap::OutOfBoundsMemoryAccess)),
    }
}

#[test]
fn accesses_end_with_the_memory() {
    let mut bytes = vec![0; PAGE_SIZE];
    let mem = Memory::new(&mut bytes);
    let end = PAGE_SIZE as i32;

    mem.w64(end - 8, 0, 0x0123_4567_89ab_cdef);
    assert_eq!(mem.r64(end - 8, 0), 0x0123_4567_89ab_cdef);
    assert_eq!(mem.r32(end - 8, 4), 0x0123_4567);
    assert_eq!(mem.r16u(end - 2, 0), 0x0123);
    assert_eq!(mem.r8u(0, end as u32 - 1), 0x01);

    for past in [1, 4, 7, 8, 100] {
        assert!(traps(|| _ = mem.r64(end - 8 + past, 0)));
        assert!(traps(|| mem.w64(end - 8, past as u32, -1)));
    }
    assert!(traps(|| _ = mem.r32(end - 3, 0)));
    assert!(traps(|| _ = mem.r16u(end - 1, 0)));
    assert!(traps(|| mem.w8(end, 0, 1)));
    // Nothing of the stores that trapped was written.
    assert_eq!(mem.r64(end - 8, 0), 0x0123_4567_89ab_cdef);
}

#[test]
fn addresses_are_unsigned_and_do_not_wrap() {
    let mut bytes = vec![0; PAGE_SIZE];
    let mem = Memory::new(&mut bytes);
    assert!(traps(|| _ = mem.r8u(-1, 0)));
    assert!(traps(|| _ = mem.r8u(-1, 1)));
    assert!(traps(|| _ = mem.r64(-1, u32::MAX)));
    assert!(traps(|| mem.w64(-8, 8, 1)));
}

#[test]
fn narrow_loads_extend_and_narrow_stores_truncate() {
    let mut bytes = vec![0; PAGE_SIZE];
    let mem = Memory::new(&mut bytes);
    mem.w64(0, 0, -1);
    assert_eq!((mem.r8s(0, 0), mem.r8u(0, 0)), (-1, 0xff));
    assert_eq!((mem.r16s(0, 0), mem.r16u(0, 0)), (-1, 0xffff));
    assert_eq!((mem.r8s64(0, 0), mem.r8u64(0, 0)), (-1, 0xff));
    assert_eq!((mem.r16s64(0, 0), mem.r16u64(0, 0)), (-1, 0xffff));
    assert_eq!((mem.r32s64(0, 0), mem.r32u64(0, 0)), (-1, 0xffff_ffff));

    mem.w64(0, 0, 0);
    mem.w8(0, 0, 0x1ff);
    mem.w16_64(0, 2, 0x1_2345);
    mem.w32_64(0, 4, 0x1_2345_6789);
    assert_eq!(mem.r64(0, 0), 0x2345_6789_2345_00ff);

    mem.wf64(8, 0, 1.5);
    assert_eq!(mem.rf64(8, 0), 1.5);
}
