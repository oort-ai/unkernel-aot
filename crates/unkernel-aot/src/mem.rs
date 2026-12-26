//! Checked access to guest memory. The offsets come from the guest.

/// An access outside the guest's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault;

pub fn slice(mem: &[u8], at: usize, len: usize) -> Result<&[u8], Fault> {
    mem.get(at..at.checked_add(len).ok_or(Fault)?).ok_or(Fault)
}

pub fn slice_mut(mem: &mut [u8], at: usize, len: usize) -> Result<&mut [u8], Fault> {
    mem.get_mut(at..at.checked_add(len).ok_or(Fault)?).ok_or(Fault)
}

macro_rules! accessors {
    ($($ty:ident $read:ident $write:ident)*) => {$(
        #[allow(dead_code)]
        pub fn $read(mem: &[u8], at: usize) -> Result<$ty, Fault> {
            Ok($ty::from_le_bytes(slice(mem, at, size_of::<$ty>())?.try_into().unwrap()))
        }
        #[allow(dead_code)]
        pub fn $write(mem: &mut [u8], at: usize, value: $ty) -> Result<(), Fault> {
            slice_mut(mem, at, size_of::<$ty>())?.copy_from_slice(&value.to_le_bytes());
            Ok(())
        }
    )*};
}

accessors! {
    u8 read_u8 write_u8
    u16 read_u16 write_u16
    u32 read_u32 write_u32
    u64 read_u64 write_u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_out_of_bounds() {
        let mut mem = [0u8; 16];
        assert_eq!(read_u64(&mem, 9), Err(Fault));
        assert_eq!(write_u32(&mut mem, 13, 1), Err(Fault));
        assert_eq!(slice(&mem, usize::MAX, 2), Err(Fault));
        assert_eq!(slice(&mem, 16, 0), Ok(&[][..]));
    }

    #[test]
    fn little_endian() {
        let mut mem = [0u8; 8];
        write_u32(&mut mem, 2, 0x0102_0304).unwrap();
        assert_eq!(mem, [0, 0, 4, 3, 2, 1, 0, 0]);
        assert_eq!(read_u32(&mem, 2), Ok(0x0102_0304));
    }
}
