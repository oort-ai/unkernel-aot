//! The bounds checks. They are private to the crate, whose own test build would
//! compile the kernel once more, so this includes the file.

use std::panic::{AssertUnwindSafe, catch_unwind};

use unkernel_kernel::{PAGE_SIZE, Trap};

#[allow(dead_code)]
#[path = "../src/memory.rs"]
mod memory;
#[allow(dead_code)]
#[path = "../src/parking.rs"]
mod parking;

use memory::{Fault, SharedMemory};
use parking::Waited;

fn traps(access: impl FnOnce()) -> bool {
    match catch_unwind(AssertUnwindSafe(access)) {
        Ok(()) => false,
        Err(e) => matches!(e.downcast_ref(), Some(Trap::OutOfBoundsMemoryAccess)),
    }
}

#[test]
fn accesses_end_with_the_memory() {
    let memory = SharedMemory::new(1);
    let mem = memory.view();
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
    let memory = SharedMemory::new(1);
    let mem = memory.view();
    assert!(traps(|| _ = mem.r8u(-1, 0)));
    assert!(traps(|| _ = mem.r8u(-1, 1)));
    assert!(traps(|| _ = mem.r64(-1, u32::MAX)));
    assert!(traps(|| mem.w64(-8, 8, 1)));
}

#[test]
fn narrow_loads_extend_and_narrow_stores_truncate() {
    let memory = SharedMemory::new(1);
    let mem = memory.view();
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

#[test]
fn ranges_are_checked() {
    let memory = SharedMemory::new(1);
    let mem = memory.view();
    mem.write(PAGE_SIZE - 3, b"abc").unwrap();
    assert_eq!(mem.read_vec(PAGE_SIZE - 3, 3).unwrap(), b"abc");
    assert_eq!(mem.write(PAGE_SIZE - 2, b"abc"), Err(Fault));
    assert_eq!(mem.read_vec(usize::MAX, 2), Err(Fault));
    assert_eq!(mem.read_vec(0, usize::MAX), Err(Fault));
    assert_eq!(mem.fill(1, PAGE_SIZE, 0), Err(Fault));
    assert_eq!(mem.read_u32(PAGE_SIZE - 3), Err(Fault));
    // They may overlap, and nothing is copied if a part is outside.
    mem.memory_copy(PAGE_SIZE as u32 - 4, PAGE_SIZE as u32 - 3, 3);
    assert_eq!(mem.read_vec(PAGE_SIZE - 4, 4).unwrap(), b"abcc");
    assert!(traps(|| mem.memory_copy(PAGE_SIZE as u32 - 2, 0, 3)));
    assert!(traps(|| mem.memory_copy(0, u32::MAX, 1)));
    assert!(traps(|| mem.memory_fill(PAGE_SIZE as u32 - 2, 0, 3)));
    assert_eq!(mem.read_vec(PAGE_SIZE - 4, 4).unwrap(), b"abcc");
    assert_eq!(mem.fetch_or_u32(8, 5), Ok(0));
    assert_eq!(mem.fetch_or_u32(8, 2), Ok(5));
    assert_eq!(mem.fetch_or_u32(9, 2), Err(Fault));
    assert_eq!(mem.fetch_or_u32(PAGE_SIZE, 2), Err(Fault));
}

#[test]
fn atomics_wrap_at_their_size() {
    let memory = SharedMemory::new(1);
    let mem = memory.view();
    for width in [1, 2, 4, 8] {
        let ones = u64::MAX >> (64 - 8 * width);
        mem.atomic_store(16, width, u64::MAX);
        assert_eq!(mem.r64(16, 0) as u64, ones);
        // All are of what the one before left.
        for (operation, value, before) in
            [(0, 3, ones), (1, 5, 2), (2, 0xf, ones - 2), (3, 0x30, 0xd), (4, 1, 0x3d), (5, u64::MAX, 0x3c)]
        {
            assert_eq!(mem.atomic_rmw(16, width, operation, value), before, "{width} {operation}");
        }
        assert_eq!(mem.atomic_cmpxchg(16, width, 1, 7), ones);
        assert_eq!(mem.atomic_cmpxchg(16, width, ones, 7), ones);
        assert_eq!(mem.atomic_load(16, width), 7);
        assert_eq!(mem.r64(16, 0), 7);
        mem.w64(16, 0, 0);

        #[cfg(feature = "smp")]
        if width > 1 {
            let unaligned = catch_unwind(|| mem.atomic_store(17, width, 1)).unwrap_err();
            assert!(matches!(unaligned.downcast_ref(), Some(Trap::UnalignedAtomicAccess)));
        }
        assert!(traps(|| _ = mem.atomic_load(PAGE_SIZE as u64, width)));
        assert!(traps(|| _ = mem.atomic_load(u64::MAX - width as u64 + 1, width)));
    }
}

#[test]
fn threads_wait_for_each_other() {
    const TURNS: u32 = 5_000;
    let memory = SharedMemory::new(1);
    // They change a number in turns, one from even to odd and one back.
    let turns = |mine: u32| {
        for turn in (mine..2 * TURNS).step_by(2) {
            while memory.view().atomic_load(64, 4) != u64::from(turn) {
                memory.wait(64, u64::from(turn).wrapping_sub(1), 4, -1);
            }
            memory.view().atomic_store(64, 4, u64::from(turn) + 1);
            memory.notify(64, 1);
        }
    };
    std::thread::scope(|s| {
        s.spawn(|| turns(0));
        turns(1);
    });
    assert_eq!(memory.view().atomic_load(64, 4), u64::from(2 * TURNS));

    assert_eq!(memory.wait(64, 1, 4, -1), Waited::Different);
    assert_eq!(memory.wait(72, 0, 8, 1_000_000), Waited::TimedOut);
    assert_eq!(memory.notify(64, u32::MAX), 0);
}

#[test]
fn wakes_as_many_as_it_says() {
    let memory = SharedMemory::new(1);
    let wait = |addr| memory.wait(addr, 0, 4, 60_000_000_000);
    // Both addresses share what they sleep on.
    let other = 64 + 128 * 64;
    std::thread::scope(|s| {
        let waiting: Vec<_> = (0..3).map(|_| s.spawn(|| wait(64))).collect();
        let another = s.spawn(|| wait(other));
        let mut woken = 0;
        while woken < 2 {
            woken += memory.notify(64, 2 - woken);
        }
        while waiting.iter().filter(|w| w.is_finished()).count() < 2 {
            std::thread::yield_now();
        }
        assert!(!another.is_finished());
        memory.parking().close();
        let mut ends: Vec<_> = waiting.into_iter().map(|w| w.join().unwrap()).collect();
        ends.sort_by_key(|end| *end as u8);
        assert_eq!(ends, [Waited::Woken, Waited::Woken, Waited::Closed]);
        assert_eq!(another.join().unwrap(), Waited::Closed);
    });
    assert_eq!(wait(64), Waited::Closed);
}
