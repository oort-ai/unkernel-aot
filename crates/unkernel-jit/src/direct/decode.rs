//! AArch64 instructions, as far as `direct` compiles them. From the Arm Architecture
//! Reference Manual.

pub mod vector;

use vector::{Float, Vector};

/// Registers, by number: 0 to 30, and these two, which share the number 31 in
/// instructions.
pub type Reg = u8;
pub const SP: Reg = 31;
pub const ZR: Reg = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Left,
    RightUnsigned,
    RightSigned,
    RotateRight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Logic {
    And,
    Or,
    Xor,
}

/// How a register is made longer: from this many bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extend {
    pub bits: u8,
    pub signed: bool,
    /// Then it goes left by this.
    pub shift: u8,
}

/// The last operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand {
    Imm(u64),
    Shifted(Reg, Shift, u8),
    Extended(Reg, Extend),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unary {
    ReverseBits,
    /// Of the bytes in each part of this many bits.
    ReverseBytes(u8),
    LeadingZeros,
    LeadingSigns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    /// `base + offset`
    Offset(Reg, i64),
    /// `base + offset`, which is also the new base.
    Before(Reg, i64),
    /// `base`, which then goes up.
    After(Reg, i64),
    /// The same, by another register.
    AfterBy(Reg, Reg),
    Index(Reg, Reg, Extend),
    /// Of the literal.
    At(u64),
    /// Of the 64 bytes that it is in.
    Line(Reg),
}

/// What an instruction does with memory at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Atomic {
    Add,
    /// And not.
    Clear,
    Xor,
    Set,
    Max {
        signed: bool,
    },
    Min {
        signed: bool,
    },
    Swap,
    /// Replaces it if it is `rs`, where what was there goes.
    CompareSwap,
}

/// What a barrier keeps in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Barrier {
    All,
    /// Loads before it with everything after it.
    Loads,
    /// Stores before it with stores after it.
    Stores,
}

/// What an access does with a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Store,
    /// The rest is zero.
    Load,
    /// To 64 bits, or 32 if not.
    LoadSigned(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Test {
    /// One of the 16 conditions.
    Cond(u8),
    /// Whether it is zero, or not: `wide`, register, inverted.
    Zero(bool, Reg, bool),
    /// Whether the bit is clear, or not.
    Bit(u8, Reg, bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inst {
    Nop,
    /// `dmb`, `dsb`
    Barrier(Barrier),
    Const {
        rd: Reg,
        value: u64,
    },
    /// `movk`: 16 bits.
    Insert {
        wide: bool,
        rd: Reg,
        value: u16,
        at: u8,
    },
    /// With `flags`, it sets them. With `carry`, this is `adc` or `sbc`.
    Add {
        wide: bool,
        sub: bool,
        flags: bool,
        carry: bool,
        rd: Reg,
        rn: Reg,
        y: Operand,
    },
    /// `invert` is the second operand's.
    Logic {
        wide: bool,
        op: Logic,
        flags: bool,
        invert: bool,
        rd: Reg,
        rn: Reg,
        y: Operand,
    },
    /// `ccmp`, `ccmn`
    CompareIf {
        wide: bool,
        sub: bool,
        rn: Reg,
        y: Operand,
        flags: u8,
        cond: u8,
    },
    /// `cond ? rn : rm`, the latter inverted, then with 1 added.
    Select {
        wide: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        cond: u8,
        invert: bool,
        increment: bool,
    },
    /// `bfm` with `keep`, `sbfm` with `signed`, `ubfm`
    Field {
        wide: bool,
        signed: bool,
        keep: bool,
        rd: Reg,
        rn: Reg,
        rotate: u8,
        top: u8,
    },
    Extract {
        wide: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        lsb: u8,
    },
    ShiftBy {
        wide: bool,
        op: Shift,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Divide {
        wide: bool,
        signed: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    /// `ldadd` and its like, `swp` or `cas`: of memory and `rs`, with what was there to `rt`.
    Atomic {
        op: Atomic,
        bytes: u8,
        rs: Reg,
        rt: Reg,
        base: Reg,
    },
    /// `ldxr`, `ldaxr`
    LoadExclusive {
        bytes: u8,
        rt: Reg,
        base: Reg,
    },
    /// `stxr`, `stlxr`: whether it did not goes to `rs`.
    StoreExclusive {
        bytes: u8,
        rs: Reg,
        rt: Reg,
        base: Reg,
    },
    /// `clrex`
    ClearExclusive,
    /// `dc zva`
    ZeroLine {
        address: Reg,
    },
    /// `crc32b` and its like, or `crc32cb`.
    Checksum {
        castagnoli: bool,
        bytes: u8,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    /// `ra ± rn * rm`. `long` extends 32-bit factors, with or without a sign.
    MulAdd {
        wide: bool,
        sub: bool,
        long: Option<bool>,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        ra: Reg,
    },
    MulHigh {
        signed: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Unary {
        wide: bool,
        op: Unary,
        rd: Reg,
        rn: Reg,
    },
    /// `bytes` are a power of 2. `ordered` ones must be aligned.
    Access {
        bytes: u8,
        access: Access,
        rt: Reg,
        address: Address,
        ordered: bool,
    },
    Pair {
        bytes: u8,
        access: Access,
        rt: Reg,
        rt2: Reg,
        address: Address,
    },
    /// The same of vector registers.
    VectorAccess {
        bytes: u8,
        store: bool,
        rt: u8,
        rt2: Option<u8>,
        address: Address,
    },
    /// `fpcr`
    FloatMode {
        store: bool,
        rt: Reg,
    },
    /// `tpidr_el0`
    ThreadPointer {
        store: bool,
        rt: Reg,
    },
    Branch {
        target: u64,
        link: bool,
    },
    BranchIf {
        test: Test,
        target: u64,
    },
    BranchTo {
        rn: Reg,
        link: bool,
    },
    Syscall,
    /// Integers and the system, for the interpreter.
    Other,
    /// Floats.
    Floats(Float),
    Vectors(Vector),
    /// Floats and vectors that are not in the above. kwemu may have code for them.
    Unknown,
}

/// The value of an instruction's bits `lsb..lsb + n`.
fn bits(raw: u32, lsb: u32, n: u32) -> u32 {
    raw >> lsb & ((1 << n) - 1)
}

fn signed(value: u32, n: u32) -> i64 {
    i64::from((value << (32 - n)) as i32 >> (32 - n))
}

/// Of `and` and its like. `None` if it is not one.
fn bitmask(wide: bool, n: u32, rotate: u32, length: u32) -> Option<u64> {
    let kind = n << 6 | (!length & 0x3f);
    if kind < 2 || (!wide && n != 0) {
        return None;
    }
    let size = 1u32 << (31 - kind.leading_zeros());
    let (ones, rotate) = ((length & (size - 1)) + 1, rotate & (size - 1));
    if ones == size {
        return None;
    }
    let element = (1u64 << ones) - 1;
    let mask = if size == 64 { u64::MAX } else { (1 << size) - 1 };
    let element = if rotate == 0 { element } else { (element >> rotate | element << (size - rotate)) & mask };
    let mut value = 0;
    for at in (0..64).step_by(size as usize) {
        value |= element << at;
    }
    Some(if wide { value } else { value & 0xffff_ffff })
}

pub fn decode(raw: u32, pc: u64) -> Inst {
    let sp = |lsb| bits(raw, lsb, 5) as Reg;
    let zr = |lsb| if bits(raw, lsb, 5) == 31 { ZR } else { bits(raw, lsb, 5) as Reg };
    let wide = raw >> 31 != 0;
    let size = if wide { 64 } else { 32 };
    let bit = |n: u32| raw >> n & 1 != 0;
    let relative = |value: u32, n: u32| pc.wrapping_add_signed(signed(value, n) * 4);
    match bits(raw, 25, 4) {
        // Data processing with a constant.
        0b1000 | 0b1001 => match bits(raw, 23, 3) {
            0 | 1 => {
                let offset = signed(bits(raw, 5, 19) << 2 | bits(raw, 29, 2), 21);
                let value = if wide {
                    (pc & !0xfff).wrapping_add_signed(offset << 12)
                } else {
                    pc.wrapping_add_signed(offset)
                };
                Inst::Const { rd: zr(0), value }
            }
            2 => {
                let imm = u64::from(bits(raw, 10, 12)) << if bit(22) { 12 } else { 0 };
                let flags = bit(29);
                Inst::Add {
                    wide,
                    sub: bit(30),
                    flags,
                    carry: false,
                    rd: if flags { zr(0) } else { sp(0) },
                    rn: sp(5),
                    y: Operand::Imm(imm),
                }
            }
            4 => {
                let Some(imm) = bitmask(wide, bits(raw, 22, 1), bits(raw, 16, 6), bits(raw, 10, 6)) else {
                    return Inst::Other;
                };
                let (op, flags) = logic(raw);
                Inst::Logic {
                    wide,
                    op,
                    flags,
                    invert: false,
                    rd: if flags { zr(0) } else { sp(0) },
                    rn: zr(5),
                    y: Operand::Imm(imm),
                }
            }
            5 => {
                let at = bits(raw, 21, 2) as u8 * 16;
                let (value, rd) = (bits(raw, 5, 16), zr(0));
                if u32::from(at) >= size {
                    return Inst::Other;
                }
                match bits(raw, 29, 2) {
                    0 => {
                        let value = !(u64::from(value) << at);
                        Inst::Const { rd, value: if wide { value } else { value & 0xffff_ffff } }
                    }
                    2 => Inst::Const { rd, value: u64::from(value) << at },
                    3 => Inst::Insert { wide, rd, value: value as u16, at },
                    _ => Inst::Other,
                }
            }
            6 => {
                let (rotate, top) = (bits(raw, 16, 6), bits(raw, 10, 6));
                let kind = bits(raw, 29, 2);
                if bit(22) != wide || rotate >= size || top >= size || kind == 3 {
                    return Inst::Other;
                }
                Inst::Field {
                    wide,
                    signed: kind == 0,
                    keep: kind == 1,
                    rd: zr(0),
                    rn: zr(5),
                    rotate: rotate as u8,
                    top: top as u8,
                }
            }
            7 => {
                let lsb = bits(raw, 10, 6);
                if bits(raw, 29, 2) != 0 || bit(21) || bit(22) != wide || lsb >= size {
                    return Inst::Other;
                }
                Inst::Extract { wide, rd: zr(0), rn: zr(5), rm: zr(16), lsb: lsb as u8 }
            }
            _ => Inst::Other,
        },
        // Branches and the system.
        0b1010 | 0b1011 => branch(raw, relative, zr),
        // Loads and stores.
        0b0100 | 0b0110 | 0b1100 | 0b1110 => access(raw, relative, sp, zr),
        // Data processing with registers.
        0b0101 | 0b1101 => register(raw, wide, size, sp, zr),
        0b0111 | 0b1111 => vector::decode(raw).unwrap_or(Inst::Unknown),
        _ => Inst::Other,
    }
}

fn logic(raw: u32) -> (Logic, bool) {
    match bits(raw, 29, 2) {
        0 => (Logic::And, false),
        1 => (Logic::Or, false),
        2 => (Logic::Xor, false),
        _ => (Logic::And, true),
    }
}

fn extend(option: u32, shift: u8) -> Extend {
    Extend { bits: 8 << (option & 3), signed: option & 4 != 0, shift }
}

fn branch(raw: u32, relative: impl Fn(u32, u32) -> u64, zr: impl Fn(u32) -> Reg) -> Inst {
    let bit = |n: u32| raw >> n & 1 != 0;
    if bits(raw, 26, 5) == 0b00101 {
        return Inst::Branch { target: relative(bits(raw, 0, 26), 26), link: bit(31) };
    }
    if bits(raw, 24, 8) == 0x54 && !bit(4) {
        let test = Test::Cond(bits(raw, 0, 4) as u8);
        return Inst::BranchIf { test, target: relative(bits(raw, 5, 19), 19) };
    }
    if bits(raw, 25, 6) == 0b011010 {
        let test = Test::Zero(bit(31), zr(0), bit(24));
        return Inst::BranchIf { test, target: relative(bits(raw, 5, 19), 19) };
    }
    if bits(raw, 25, 6) == 0b011011 {
        let number = bits(raw, 31, 1) << 5 | bits(raw, 19, 5);
        let test = Test::Bit(number as u8, zr(0), bit(24));
        return Inst::BranchIf { test, target: relative(bits(raw, 5, 14), 14) };
    }
    match raw & 0xffff_fc1f {
        0xd61f_0000 | 0xd65f_0000 => return Inst::BranchTo { rn: zr(5), link: false },
        0xd63f_0000 => return Inst::BranchTo { rn: zr(5), link: true },
        _ => {}
    }
    if raw & 0xffe0_001f == 0xd400_0001 {
        return Inst::Syscall;
    }
    // Hints, but not the ones of pointer authentication that would do something, and
    // `isb`.
    if raw & 0xffff_f01f == 0xd503_201f || raw & 0xffff_f0ff == 0xd503_30df {
        return Inst::Nop;
    }
    if raw & 0xffff_f0df == 0xd503_309f {
        return Inst::Barrier(match bits(raw, 8, 2) {
            1 => Barrier::Loads,
            2 => Barrier::Stores,
            _ => Barrier::All,
        });
    }
    if raw & 0xffff_f0ff == 0xd503_305f {
        return Inst::ClearExclusive;
    }
    match raw & 0xffff_ffe0 {
        0xd50b_7420 => Inst::ZeroLine { address: zr(0) },
        // `dczid_el0`: that it has 64 bytes.
        0xd53b_00e0 => Inst::Const { rd: zr(0), value: 4 },
        0xd53b_4400 => Inst::FloatMode { store: false, rt: zr(0) },
        0xd51b_4400 => Inst::FloatMode { store: true, rt: zr(0) },
        0xd53b_d040 => Inst::ThreadPointer { store: false, rt: zr(0) },
        0xd51b_d040 => Inst::ThreadPointer { store: true, rt: zr(0) },
        _ => Inst::Other,
    }
}

fn register(raw: u32, wide: bool, size: u32, sp: impl Fn(u32) -> Reg, zr: impl Fn(u32) -> Reg) -> Inst {
    let bit = |n: u32| raw >> n & 1 != 0;
    let (rd, rn, rm) = (zr(0), zr(5), zr(16));
    let shift = match bits(raw, 22, 2) {
        0 => Shift::Left,
        1 => Shift::RightUnsigned,
        2 => Shift::RightSigned,
        _ => Shift::RotateRight,
    };
    let amount = bits(raw, 10, 6);
    let y = Operand::Shifted(rm, shift, amount as u8);
    let (sub, flags) = (bit(30), bit(29));
    if !bit(28) {
        if !bit(24) {
            if amount >= size {
                return Inst::Other;
            }
            let (op, flags) = logic(raw);
            return Inst::Logic { wide, op, flags, invert: bit(21), rd, rn, y };
        }
        if !bit(21) {
            if amount >= size || shift == Shift::RotateRight {
                return Inst::Other;
            }
            return Inst::Add { wide, sub, flags, carry: false, rd, rn, y };
        }
        let amount = bits(raw, 10, 3);
        if amount > 4 || bits(raw, 22, 2) != 0 {
            return Inst::Other;
        }
        let y = Operand::Extended(rm, extend(bits(raw, 13, 3), amount as u8));
        return Inst::Add {
            wide,
            sub,
            flags,
            carry: false,
            rd: if flags { rd } else { sp(0) },
            rn: sp(5),
            y,
        };
    }
    if bit(24) {
        // Three sources.
        let (ra, sub) = (zr(10), bit(15));
        return match (bits(raw, 29, 2), bits(raw, 21, 3)) {
            (0, 0) => Inst::MulAdd { wide, sub, long: None, rd, rn, rm, ra },
            (0, kind @ (1 | 5)) if wide => Inst::MulAdd { wide, sub, long: Some(kind == 1), rd, rn, rm, ra },
            (0, kind @ (2 | 6)) if wide && !sub => Inst::MulHigh { signed: kind == 2, rd, rn, rm },
            _ => Inst::Other,
        };
    }
    match bits(raw, 21, 3) {
        0 if amount == 0 => {
            Inst::Add { wide, sub, flags, carry: true, rd, rn, y: Operand::Shifted(rm, Shift::Left, 0) }
        }
        2 if flags && !bit(10) && !bit(4) => {
            let y = if bit(11) {
                Operand::Imm(bits(raw, 16, 5).into())
            } else {
                Operand::Shifted(rm, Shift::Left, 0)
            };
            Inst::CompareIf { wide, sub, rn, y, flags: bits(raw, 0, 4) as u8, cond: bits(raw, 12, 4) as u8 }
        }
        4 if !flags && !bit(11) => {
            let cond = bits(raw, 12, 4) as u8;
            Inst::Select { wide, rd, rn, rm, cond, invert: sub, increment: bit(10) }
        }
        6 if !flags && !sub => match amount {
            2 | 3 => Inst::Divide { wide, signed: amount == 3, rd, rn, rm },
            8..=11 => {
                let op = match amount {
                    8 => Shift::Left,
                    9 => Shift::RightUnsigned,
                    10 => Shift::RightSigned,
                    _ => Shift::RotateRight,
                };
                Inst::ShiftBy { wide, op, rd, rn, rm }
            }
            16..=23 if (amount & 3 == 3) == wide => {
                Inst::Checksum { castagnoli: amount & 4 != 0, bytes: 1 << (amount & 3), rd, rn, rm }
            }
            _ => Inst::Other,
        },
        6 if !flags && bits(raw, 16, 5) == 0 => {
            let op = match (amount, wide) {
                (0, _) => Unary::ReverseBits,
                (1, _) => Unary::ReverseBytes(16),
                (2, _) => Unary::ReverseBytes(32),
                (3, true) => Unary::ReverseBytes(64),
                (4, _) => Unary::LeadingZeros,
                (5, _) => Unary::LeadingSigns,
                _ => return Inst::Other,
            };
            Inst::Unary { wide, op, rd, rn }
        }
        _ => Inst::Other,
    }
}

/// What the two bits at 22 say of an access to an integer register.
fn access_kind(size: u32, opc: u32) -> Option<Access> {
    match (opc, size) {
        (0, _) => Some(Access::Store),
        (1, _) => Some(Access::Load),
        (2, 0..=2) => Some(Access::LoadSigned(true)),
        (3, 0..=1) => Some(Access::LoadSigned(false)),
        _ => None,
    }
}

fn access(
    raw: u32,
    relative: impl Fn(u32, u32) -> u64,
    sp: impl Fn(u32) -> Reg,
    zr: impl Fn(u32) -> Reg,
) -> Inst {
    let bit = |n: u32| raw >> n & 1 != 0;
    let (size, vector, opc) = (bits(raw, 30, 2), bit(26), bits(raw, 22, 2));
    let (base, rt, rt2) = (sp(5), zr(0), zr(10));
    let (vt, vt2) = (bits(raw, 0, 5) as u8, bits(raw, 10, 5) as u8);
    let other = if vector { Inst::Unknown } else { Inst::Other };
    match bits(raw, 27, 3) {
        // Literals.
        0b011 if !bit(24) => {
            let address = Address::At(relative(bits(raw, 5, 19), 19));
            let one = |bytes, access| Inst::Access { bytes, access, rt, address, ordered: false };
            match (vector, size) {
                (true, 0..=2) => {
                    Inst::VectorAccess { bytes: 4 << size, store: false, rt: vt, rt2: None, address }
                }
                (false, 0) => one(4, Access::Load),
                (false, 1) => one(8, Access::Load),
                (false, 2) => one(4, Access::LoadSigned(true)),
                (false, 3) => Inst::Nop, // `prfm`
                _ => other,
            }
        }
        // Pairs.
        0b101 => {
            let store = !bit(22);
            let (bytes, access) = match (vector, size) {
                (true, 0..=2) => (4 << size, Access::Load),
                (false, 0) => (4, Access::Load),
                (false, 1) if !store => (4, Access::LoadSigned(true)),
                (false, 2) => (8, Access::Load),
                _ => return other,
            };
            let offset = signed(bits(raw, 15, 7), 7) * i64::from(bytes);
            let address = match bits(raw, 23, 2) {
                1 => Address::After(base, offset),
                3 => Address::Before(base, offset),
                _ => Address::Offset(base, offset),
            };
            if vector {
                return Inst::VectorAccess { bytes, store, rt: vt, rt2: Some(vt2), address };
            }
            Inst::Pair { bytes, access: if store { Access::Store } else { access }, rt, rt2, address }
        }
        0b111 => {
            let bytes = if vector && bit(23) {
                if size != 0 {
                    return other;
                }
                16
            } else {
                1u8 << size
            };
            let scale = bytes.trailing_zeros() as u8;
            let address = if bit(24) {
                Address::Offset(base, i64::from(bits(raw, 10, 12)) << scale)
            } else if bit(21) {
                if !vector && bits(raw, 10, 2) == 0 {
                    return atomic(raw, base, zr(16), rt);
                }
                // Register offsets.
                let option = bits(raw, 13, 3);
                if bits(raw, 10, 2) != 2 || option & 2 == 0 {
                    return other;
                }
                Address::Index(base, zr(16), extend(option, if bit(12) { scale } else { 0 }))
            } else {
                let offset = signed(bits(raw, 12, 9), 9);
                match bits(raw, 10, 2) {
                    0 => Address::Offset(base, offset),
                    1 => Address::After(base, offset),
                    3 => Address::Before(base, offset),
                    // These are for a kernel that acts for a program.
                    _ => return other,
                }
            };
            if vector {
                return Inst::VectorAccess { bytes, store: !bit(22), rt: vt, rt2: None, address };
            }
            if size == 3 && opc == 2 {
                return if matches!(address, Address::After(..) | Address::Before(..)) {
                    other
                } else {
                    Inst::Nop
                };
            }
            match access_kind(size, opc) {
                Some(access) => Inst::Access { bytes, access, rt, address, ordered: false },
                None => other,
            }
        }
        0b001 if vector => vector::lanes(raw).map_or(other, Inst::Vectors),
        0b001 if raw & 0x3fa0_7c00 == 0x08a0_7c00 => {
            Inst::Atomic { op: Atomic::CompareSwap, bytes: 1 << size, rs: zr(16), rt, base }
        }
        0b001 if raw & 0x3fff_7c00 == 0x085f_7c00 => Inst::LoadExclusive { bytes: 1 << size, rt, base },
        0b001 if raw & 0x3fe0_7c00 == 0x0800_7c00 => {
            Inst::StoreExclusive { bytes: 1 << size, rs: zr(16), rt, base }
        }
        // `ldar`, `stlr`
        0b001 if raw & 0x3fbf_fc00 == 0x089f_fc00 => Inst::Access {
            bytes: 1 << size,
            access: if bit(22) { Access::Load } else { Access::Store },
            rt,
            address: Address::Offset(base, 0),
            ordered: true,
        },
        _ => other,
    }
}

fn atomic(raw: u32, base: Reg, rs: Reg, rt: Reg) -> Inst {
    let bytes = 1 << bits(raw, 30, 2);
    let op = match bits(raw, 12, 4) {
        0 => Atomic::Add,
        1 => Atomic::Clear,
        2 => Atomic::Xor,
        3 => Atomic::Set,
        op @ (4 | 6) => Atomic::Max { signed: op == 4 },
        op @ (5 | 7) => Atomic::Min { signed: op == 5 },
        8 => Atomic::Swap,
        // `ldapr`, for which `ldar` is good enough.
        12 if raw & 0x00ff_0000 == 0x00bf_0000 => {
            let address = Address::Offset(base, 0);
            return Inst::Access { bytes, access: Access::Load, rt, address, ordered: true };
        }
        _ => return Inst::Other,
    };
    Inst::Atomic { op, bytes, rs, rt, base }
}

impl Inst {
    /// Whether it uses the flags that others left.
    pub fn reads_flags(&self) -> bool {
        match self {
            Inst::Add { carry, .. } => *carry,
            Inst::CompareIf { .. } | Inst::Select { .. } | Inst::Other => true,
            Inst::Floats(Float::CompareIf { .. } | Float::Select { .. }) => true,
            Inst::BranchIf { test: Test::Cond(_), .. } => true,
            _ => false,
        }
    }

    /// Whether it replaces all of them.
    pub fn sets_flags(&self) -> bool {
        match self {
            Inst::Add { flags, .. } | Inst::Logic { flags, .. } => *flags,
            Inst::CompareIf { .. } => true,
            Inst::Floats(Float::Compare { .. } | Float::CompareIf { .. }) => true,
            _ => false,
        }
    }

    /// Whether the code can end here, so that others see the state.
    pub fn can_leave(&self) -> bool {
        use Inst::*;
        // kwemu does what the code cannot, but those on floats always succeed.
        matches!(
            self,
            Access { .. }
                | Atomic { .. }
                | LoadExclusive { .. }
                | StoreExclusive { .. }
                | ZeroLine { .. }
                | Pair { .. }
                | VectorAccess { .. }
                | Branch { .. }
                | BranchIf { .. }
                | BranchTo { .. }
                | Syscall
                | FloatMode { store: true, .. }
                | Other
                | Unknown
        ) || matches!(self, Vectors(v) if v.address().is_some())
    }

    /// Calls `f` for each register that it uses, and whether it is written.
    pub fn registers(&self, mut f: impl FnMut(Reg, bool)) {
        let operand = |y: &Operand, f: &mut dyn FnMut(Reg, bool)| match y {
            Operand::Imm(_) => {}
            Operand::Shifted(r, ..) | Operand::Extended(r, _) => f(*r, false),
        };
        let address = |address: &Address, f: &mut dyn FnMut(Reg, bool)| match address {
            Address::Offset(base, _) => f(*base, false),
            Address::Before(base, _) | Address::After(base, _) => {
                f(*base, false);
                f(*base, true);
            }
            Address::AfterBy(base, index) => {
                f(*base, false);
                f(*index, false);
                f(*base, true);
            }
            Address::Index(base, index, _) => {
                f(*base, false);
                f(*index, false);
            }
            Address::At(_) => {}
            Address::Line(base) => f(*base, false),
        };
        match self {
            Inst::Nop
            | Inst::Barrier(_)
            | Inst::ClearExclusive
            | Inst::Syscall
            | Inst::Other
            | Inst::Unknown => {}
            Inst::Atomic { op, rs, rt, base, .. } => {
                f(*base, false);
                f(*rs, false);
                if *op == Atomic::CompareSwap {
                    f(*rt, false);
                    f(*rs, true);
                } else {
                    f(*rt, true);
                }
            }
            Inst::LoadExclusive { rt, base, .. } => {
                f(*base, false);
                f(*rt, true);
            }
            Inst::StoreExclusive { rs, rt, base, .. } => {
                f(*base, false);
                f(*rt, false);
                f(*rs, true);
            }
            Inst::ZeroLine { address } => f(*address, false),
            Inst::Floats(float) => float.registers(&mut f),
            Inst::Vectors(vector) => {
                if let Some(a) = vector.address() {
                    address(&a, &mut f);
                }
                vector.registers(&mut f);
            }
            Inst::Const { rd, .. } => f(*rd, true),
            Inst::Insert { rd, .. } => {
                f(*rd, false);
                f(*rd, true);
            }
            Inst::Add { rd, rn, y, .. } | Inst::Logic { rd, rn, y, .. } => {
                f(*rn, false);
                operand(y, &mut f);
                f(*rd, true);
            }
            Inst::CompareIf { rn, y, .. } => {
                f(*rn, false);
                operand(y, &mut f);
            }
            Inst::Field { keep, rd, rn, .. } => {
                f(*rn, false);
                if *keep {
                    f(*rd, false);
                }
                f(*rd, true);
            }
            Inst::Unary { rd, rn, .. } => {
                f(*rn, false);
                f(*rd, true);
            }
            Inst::Select { rd, rn, rm, .. }
            | Inst::Extract { rd, rn, rm, .. }
            | Inst::ShiftBy { rd, rn, rm, .. }
            | Inst::Divide { rd, rn, rm, .. }
            | Inst::Checksum { rd, rn, rm, .. }
            | Inst::MulHigh { rd, rn, rm, .. } => {
                f(*rn, false);
                f(*rm, false);
                f(*rd, true);
            }
            Inst::MulAdd { rd, rn, rm, ra, .. } => {
                f(*rn, false);
                f(*rm, false);
                f(*ra, false);
                f(*rd, true);
            }
            Inst::Access { access, rt, address: a, .. } => {
                address(a, &mut f);
                f(*rt, *access != Access::Store);
            }
            Inst::Pair { access, rt, rt2, address: a, .. } => {
                address(a, &mut f);
                f(*rt, *access != Access::Store);
                f(*rt2, *access != Access::Store);
            }
            Inst::VectorAccess { address: a, .. } => address(a, &mut f),
            Inst::ThreadPointer { store, rt } | Inst::FloatMode { store, rt } => f(*rt, !store),
            Inst::Branch { link, .. } => {
                if *link {
                    f(30, true);
                }
            }
            Inst::BranchIf { test, .. } => match test {
                Test::Cond(_) => {}
                Test::Zero(_, r, _) | Test::Bit(_, r, _) => f(*r, false),
            },
            Inst::BranchTo { rn, link } => {
                f(*rn, false);
                if *link {
                    f(30, true);
                }
            }
        }
    }

    /// The same for vector registers.
    pub fn vectors(&self, mut f: impl FnMut(vector::V, bool)) {
        match self {
            Inst::VectorAccess { store, rt, rt2, .. } => {
                f(*rt, !store);
                if let Some(rt2) = rt2 {
                    f(*rt2, !store);
                }
            }
            Inst::Floats(float) => float.vectors(&mut f),
            Inst::Vectors(vector) => vector.vectors(&mut f),
            _ => {}
        }
    }

    /// Whether it uses vector registers, or floats.
    pub fn is_vector(&self) -> bool {
        matches!(self, Inst::VectorAccess { .. } | Inst::Floats(_) | Inst::Vectors(_))
    }

    /// Whether it does something with floats that can have exceptions.
    pub fn is_float(&self) -> bool {
        match self {
            Inst::Floats(_) => true,
            Inst::Vectors(vector) => vector.is_float(),
            _ => false,
        }
    }
}
