//! Floats and vectors.

use super::{Address, Inst, Reg, ZR, bits};
use crate::ops::Size::{self, B1, B2, B4, B8};

/// A vector register, by its number.
pub type V = u8;

/// How something that is no integer becomes one. The numbers are x86's, but for the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rounding {
    /// To an even one if it is halfway.
    Nearest = 0,
    Down = 1,
    Up = 2,
    Zero = 3,
    /// To the one further from 0 if it is halfway.
    Away,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatOp {
    Add,
    Sub,
    Mul,
    /// The product, negated.
    MulNeg,
    Div,
    /// These differ from `fmaxnm` and `fminnm` only for what is not a number.
    Max,
    Min,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatUnary {
    Move,
    Abs,
    Neg,
    Sqrt,
    /// `true` if it matters that the result is not exact.
    Round(Rounding, bool),
    /// To the other format.
    Convert,
}

/// An integer in a register of either kind. In a vector register, it is as large as the
/// float.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Int {
    Reg(Reg),
    Vector(V),
}

/// One float. `double` says which kind the operands are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Float {
    Unary {
        op: FloatUnary,
        double: bool,
        rd: V,
        rn: V,
    },
    Binary {
        op: FloatOp,
        double: bool,
        rd: V,
        rn: V,
        rm: V,
    },
    /// `ra + rn * rm`, with either of them negated.
    MulAdd {
        double: bool,
        negate_product: bool,
        negate_ra: bool,
        rd: V,
        rn: V,
        rm: V,
        ra: V,
    },
    /// To 0 if there is no `rm`. With `signal`, all that are not numbers are exceptions.
    Compare {
        double: bool,
        signal: bool,
        rn: V,
        rm: Option<V>,
    },
    CompareIf {
        double: bool,
        signal: bool,
        rn: V,
        rm: V,
        flags: u8,
        cond: u8,
    },
    Select {
        double: bool,
        rd: V,
        rn: V,
        rm: V,
        cond: u8,
    },
    FromInt {
        double: bool,
        wide: bool,
        signed: bool,
        rd: V,
        rn: Int,
    },
    ToInt {
        double: bool,
        wide: bool,
        signed: bool,
        rounding: Rounding,
        rd: Int,
        rn: V,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    Equal,
    /// Whether they have a bit in common.
    Test,
    Greater {
        signed: bool,
    },
    GreaterEqual {
        signed: bool,
    },
    Max {
        signed: bool,
    },
    Min {
        signed: bool,
    },
    /// Without a sign.
    Difference {
        signed: bool,
    },
    /// Rounded up, without a sign. Not of 4 or 8 bytes.
    Average,
    /// To the left by the lowest byte, or to the right if that is negative.
    ShiftBy {
        signed: bool,
    },
    And,
    AndNot,
    Or,
    OrNot,
    Xor,
    /// The bits of the first one where `rd` has 1, or where the second one has 1, or 0.
    Select,
    InsertIf,
    InsertUnless,
    Float(FloatOp),
    FloatDifference,
    /// Added to `rd`, or subtracted, and rounded once.
    FloatMulAdd {
        sub: bool,
    },
    FloatCompare {
        cond: Compare,
        abs: bool,
    },
}

/// Of floats, or with 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    Equal,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unary {
    Not,
    Neg,
    Abs,
    CountOnes,
    ReverseBits,
    /// The order of the lanes in each part of this many bytes.
    Reverse(u8),
    CompareZero(Compare),
    /// The sums of neighbours, in lanes of twice the size, maybe added to `rd`.
    AddPairs {
        signed: bool,
        accumulate: bool,
    },
    FloatAbs,
    FloatNeg,
    FloatSqrt,
    FloatRound(Rounding, bool),
    FloatCompareZero(Compare),
    FromInt {
        signed: bool,
    },
    ToInt {
        signed: bool,
        rounding: Rounding,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Left,
    Right {
        signed: bool,
    },
    /// The other bits are those of `rd`.
    LeftInsert,
    RightInsert,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Across {
    Add,
    /// The sum has twice the size. Only of bytes without a sign.
    AddLong,
    Max {
        signed: bool,
    },
    Min {
        signed: bool,
    },
    FloatMax,
    FloatMin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Long {
    Add,
    Sub,
    Mul,
    Difference,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permute {
    /// The lanes with even numbers of both, or with odd ones.
    Unzip,
    /// The lower halves of both, a lane of each at a time, or the upper ones.
    Zip,
    /// The even ones, a lane of each at a time, or the odd ones.
    Transpose,
}

/// The second operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Second {
    Vector(V),
    /// A lane of it, for all.
    Lane(V, u8),
}

/// What the first 60 rounds of SHA-1 do with three of the words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sha1 {
    Choose,
    Parity,
    Majority,
}

/// What is made for ciphers and hashes. Most hosts have the same, but each has divided
/// it into instructions in its own way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crypto {
    /// `aese`, `aesd`: the key first, and then the bytes. The columns are not mixed.
    AesRound {
        decrypt: bool,
    },
    /// `aesmc`, `aesimc`
    AesMix {
        decrypt: bool,
    },
    /// `sha1c`, `sha1p`, `sha1m`: four rounds
    Sha1Hash(Sha1),
    /// `sha1h`
    Sha1Rotate,
    /// `sha1su0`
    Sha1Schedule0,
    Sha1Schedule1,
    /// `sha256h`, `sha256h2`: one half of the state after four rounds, or the other
    Sha256Hash {
        second: bool,
    },
    Sha256Schedule0,
    Sha256Schedule1,
    /// `sha512h`, `sha512h2`: two rounds
    Sha512Hash {
        second: bool,
    },
    Sha512Schedule0,
    Sha512Schedule1,
    /// `pmull` of 64 bits
    CarrylessMul {
        high: bool,
    },
    /// `eor3`, with the last operand
    Xor3(V),
    /// `bcax`, with what is cleared
    ClearXor(V),
    /// `rax1`
    RotateXor,
    /// `xar`, with how far to the right
    XorRotate(u8),
}

/// Vectors: `full` ones have 16 bytes, others 8. Then the upper half of the result is 0.
///
/// `size` is that of a lane, and for those that change it, of the narrow ones. `high`
/// says that these are in the upper half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vector {
    Crypto {
        op: Crypto,
        rd: V,
        rn: V,
        /// Of those that have it.
        rm: V,
    },
    Const {
        rd: V,
        value: [u64; 2],
    },
    /// `orr`, or `bic` with `clear`.
    Bits {
        full: bool,
        clear: bool,
        rd: V,
        value: u64,
    },
    /// Of the lanes of both, or, with `pairs`, of the neighbours in each. The result is
    /// then added to `rd`, or subtracted from it.
    Binary {
        op: Binary,
        size: Size,
        full: bool,
        pairs: bool,
        accumulate: Option<bool>,
        rd: V,
        rn: V,
        y: Second,
    },
    Unary {
        op: Unary,
        size: Size,
        full: bool,
        rd: V,
        rn: V,
    },
    ShiftBy {
        op: Shift,
        size: Size,
        full: bool,
        count: u8,
        round: bool,
        accumulate: bool,
        rd: V,
        rn: V,
    },
    /// To lanes of half the size, after going right.
    Narrow {
        size: Size,
        count: u8,
        round: bool,
        high: bool,
        rd: V,
        rn: V,
    },
    /// The same, of a sum or a difference.
    NarrowSum {
        size: Size,
        sub: bool,
        round: bool,
        high: bool,
        rd: V,
        rn: V,
        rm: V,
    },
    Extend {
        size: Size,
        signed: bool,
        count: u8,
        high: bool,
        rd: V,
        rn: V,
    },
    /// With `wide`, `rn` has wide lanes already.
    Long {
        op: Long,
        size: Size,
        signed: bool,
        high: bool,
        wide: bool,
        accumulate: Option<bool>,
        rd: V,
        rn: V,
        y: Second,
    },
    /// Between lanes of `f32` and `f64`.
    FloatExtend {
        high: bool,
        rd: V,
        rn: V,
    },
    FloatNarrow {
        high: bool,
        rd: V,
        rn: V,
    },
    Across {
        op: Across,
        size: Size,
        full: bool,
        rd: V,
        rn: V,
    },
    /// Of the two lanes.
    AcrossPair {
        op: Binary,
        size: Size,
        rd: V,
        rn: V,
    },
    Permute {
        op: Permute,
        second: bool,
        size: Size,
        full: bool,
        rd: V,
        rn: V,
        rm: V,
    },
    /// From this byte of `rn` on, and then of `rm`.
    Extract {
        full: bool,
        at: u8,
        rd: V,
        rn: V,
        rm: V,
    },
    /// Bytes of `count` registers from `rn` on. The others are 0, or with `keep`, those of
    /// `rd`.
    Table {
        full: bool,
        count: u8,
        keep: bool,
        rd: V,
        rn: V,
        rm: V,
    },
    Repeat {
        size: Size,
        full: bool,
        rd: V,
        rn: V,
        lane: u8,
    },
    RepeatInt {
        size: Size,
        full: bool,
        rd: V,
        rn: Reg,
    },
    /// A lane, and 0.
    Lane {
        size: Size,
        rd: V,
        rn: V,
        lane: u8,
    },
    Insert {
        size: Size,
        rd: V,
        lane: u8,
        rn: V,
        from: u8,
    },
    InsertInt {
        size: Size,
        rd: V,
        lane: u8,
        rn: Reg,
    },
    /// An integer, and 0.
    FromInt {
        size: Size,
        rd: V,
        rn: Reg,
    },
    ToInt {
        size: Size,
        signed: bool,
        wide: bool,
        rd: Reg,
        rn: V,
        lane: u8,
    },
    /// Of `count` registers from `rt` on: one after the other, or if there is a size, the
    /// first lane of all, then the second, and so on.
    Many {
        turns: Option<Size>,
        store: bool,
        full: bool,
        count: u8,
        rt: V,
        address: Address,
    },
    /// One value for each of `count` registers, to all their lanes.
    LoadRepeat {
        size: Size,
        full: bool,
        count: u8,
        rt: V,
        address: Address,
    },
    /// The same lane of `count` registers.
    OneLane {
        store: bool,
        size: Size,
        count: u8,
        lane: u8,
        rt: V,
        address: Address,
    },
}

const SIZES: [Size; 4] = [B1, B2, B4, B8];

/// `fmov` of a constant.
fn constant(imm: u32, double: bool) -> u64 {
    let (sign, b, rest) = (u64::from(imm >> 7 & 1), u64::from(imm >> 6 & 1), u64::from(imm & 0x3f));
    if double {
        sign << 63 | (b ^ 1) << 62 | (b * 0xff) << 54 | rest << 48
    } else {
        sign << 31 | (b ^ 1) << 30 | (b * 0x1f) << 25 | rest << 19
    }
}

/// Those with the bits 28 to 25 at `x111`. `None` if it is not one of the above.
pub fn decode(raw: u32) -> Option<Inst> {
    let bit = |n: u32| raw >> n & 1 != 0;
    match (bit(28), bit(30)) {
        (true, false) => float(raw),
        _ if bit(31) => crypto(raw).map(Inst::Vectors),
        (true, true) => one_lane(raw).or_else(|| vector(raw).or_else(|| crypto(raw)).map(Inst::Vectors)),
        _ => vector(raw).or_else(|| crypto(raw)).map(Inst::Vectors),
    }
}

/// Those that are made for ciphers and hashes.
fn crypto(raw: u32) -> Option<Vector> {
    let decrypt = raw >> 12 & 1 != 0;
    let second = raw >> 10 & 1 != 0;
    let op = match raw {
        _ if raw & 0xffff_ec00 == 0x4e28_4800 => Crypto::AesRound { decrypt },
        _ if raw & 0xffff_ec00 == 0x4e28_6800 => Crypto::AesMix { decrypt },
        _ if raw & 0xffe0_8c00 == 0x5e00_0000 => match bits(raw, 12, 3) {
            0 => Crypto::Sha1Hash(Sha1::Choose),
            1 => Crypto::Sha1Hash(Sha1::Parity),
            2 => Crypto::Sha1Hash(Sha1::Majority),
            3 => Crypto::Sha1Schedule0,
            4 => Crypto::Sha256Hash { second: false },
            5 => Crypto::Sha256Hash { second: true },
            6 => Crypto::Sha256Schedule1,
            _ => return None,
        },
        _ if raw & 0xffff_fc00 == 0x5e28_0800 => Crypto::Sha1Rotate,
        _ if raw & 0xffff_fc00 == 0x5e28_1800 => Crypto::Sha1Schedule1,
        _ if raw & 0xffff_fc00 == 0x5e28_2800 => Crypto::Sha256Schedule0,
        _ if raw & 0xbfe0_fc00 == 0x0ee0_e000 => Crypto::CarrylessMul { high: raw >> 30 & 1 != 0 },
        _ if raw & 0xffe0_f800 == 0xce60_8000 => Crypto::Sha512Hash { second },
        _ if raw & 0xffe0_fc00 == 0xce60_8800 => Crypto::Sha512Schedule1,
        _ if raw & 0xffff_fc00 == 0xcec0_8000 => Crypto::Sha512Schedule0,
        _ if raw & 0xffe0_fc00 == 0xce60_8c00 => Crypto::RotateXor,
        _ if raw & 0xffe0_8000 == 0xce00_0000 => Crypto::Xor3(bits(raw, 10, 5) as V),
        _ if raw & 0xffe0_8000 == 0xce20_0000 => Crypto::ClearXor(bits(raw, 10, 5) as V),
        _ if raw & 0xffe0_0000 == 0xce80_0000 => Crypto::XorRotate(bits(raw, 10, 6) as u8),
        _ => return None,
    };
    let (rd, rn, rm) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V, bits(raw, 16, 5) as V);
    Some(Vector::Crypto { op, rd, rn, rm })
}

fn float(raw: u32) -> Option<Inst> {
    let bit = |n: u32| raw >> n & 1 != 0;
    let field = |lsb| bits(raw, lsb, 5) as u8;
    let int = |lsb| if field(lsb) == 31 { ZR } else { field(lsb) };
    let (wide, kind) = (bit(31), bits(raw, 22, 2));
    let (rd, rn, rm) = (field(0), field(5), field(16));
    if bit(29) {
        return None;
    }
    if bit(24) {
        if wide || kind > 1 {
            return None;
        }
        let (negate, minus) = (bit(21), bit(15));
        return Some(Inst::Floats(Float::MulAdd {
            double: kind == 1,
            // `fnmsub` is the product minus `ra`.
            negate_product: negate != minus,
            negate_ra: negate,
            rd,
            rn,
            rm,
            ra: field(10),
        }));
    }
    if !bit(21) {
        return None;
    }
    if bits(raw, 10, 6) == 0 {
        let (mode, op) = (bits(raw, 19, 2), bits(raw, 16, 3));
        match (op, mode, kind, wide) {
            (6, 0, 0, false) | (6, 0, 1, true) => {
                let size = if wide { B8 } else { B4 };
                let rd = int(0);
                return Some(Inst::Vectors(Vector::ToInt { size, signed: false, wide, rd, rn, lane: 0 }));
            }
            (7, 0, 0, false) | (7, 0, 1, true) => {
                let size = if wide { B8 } else { B4 };
                return Some(Inst::Vectors(Vector::FromInt { size, rd, rn: int(5) }));
            }
            (6, 1, 2, true) => {
                let rd = int(0);
                return Some(Inst::Vectors(Vector::ToInt { size: B8, signed: false, wide, rd, rn, lane: 1 }));
            }
            (7, 1, 2, true) => {
                return Some(Inst::Vectors(Vector::InsertInt { size: B8, rd, lane: 1, rn: int(5) }));
            }
            _ => {}
        }
        if kind > 1 {
            return None;
        }
        let double = kind == 1;
        return match op {
            0 | 1 => {
                let rounding = [Rounding::Nearest, Rounding::Up, Rounding::Down, Rounding::Zero];
                let rounding = rounding[mode as usize];
                let rd = Int::Reg(int(0));
                Some(Inst::Floats(Float::ToInt { double, wide, signed: op == 0, rounding, rd, rn }))
            }
            4 | 5 if mode == 0 => {
                let (rounding, rd) = (Rounding::Away, Int::Reg(int(0)));
                Some(Inst::Floats(Float::ToInt { double, wide, signed: op == 4, rounding, rd, rn }))
            }
            2 | 3 if mode == 0 => {
                let rn = Int::Reg(int(5));
                Some(Inst::Floats(Float::FromInt { double, wide, signed: op == 2, rd, rn }))
            }
            _ => None,
        };
    }
    if wide || kind > 1 {
        return None;
    }
    let double = kind == 1;
    let cond = bits(raw, 12, 4) as u8;
    Some(Inst::Floats(match bits(raw, 10, 2) {
        1 => Float::CompareIf { double, signal: bit(4), rn, rm, flags: bits(raw, 0, 4) as u8, cond },
        2 => {
            let op = match cond {
                0 => FloatOp::Mul,
                1 => FloatOp::Div,
                2 => FloatOp::Add,
                3 => FloatOp::Sub,
                4 | 6 => FloatOp::Max,
                5 | 7 => FloatOp::Min,
                8 => FloatOp::MulNeg,
                _ => return None,
            };
            Float::Binary { op, double, rd, rn, rm }
        }
        3 => Float::Select { double, rd, rn, rm, cond },
        _ if bits(raw, 10, 3) == 4 => {
            if rn != 0 {
                return None;
            }
            let value = [constant(bits(raw, 13, 8), double), 0];
            return Some(Inst::Vectors(Vector::Const { rd, value }));
        }
        _ if bits(raw, 10, 4) == 8 => {
            if bits(raw, 14, 2) != 0 || raw & 7 != 0 || (bit(3) && rm != 0) {
                return None;
            }
            Float::Compare { double, signal: bit(4), rn, rm: (!bit(3)).then_some(rm) }
        }
        _ if bits(raw, 10, 5) == 16 => {
            use FloatUnary::*;
            let op = match bits(raw, 15, 6) {
                0 => Move,
                1 => Abs,
                2 => Neg,
                3 => Sqrt,
                4 if double => Convert,
                5 if !double => Convert,
                8 => Round(Rounding::Nearest, false),
                9 => Round(Rounding::Up, false),
                10 => Round(Rounding::Down, false),
                11 => Round(Rounding::Zero, false),
                12 => Round(Rounding::Away, false),
                // The mode of the processor, which is always this one here.
                14 => Round(Rounding::Nearest, true),
                15 => Round(Rounding::Nearest, false),
                _ => return None,
            };
            Float::Unary { op, double, rd, rn }
        }
        _ => return None,
    }))
}

/// Conversions of the lowest lane.
fn one_lane(raw: u32) -> Option<Inst> {
    let (rd, rn) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V);
    let (signed, double) = (raw >> 29 & 1 == 0, raw >> 22 & 1 != 0);
    let rounding = match raw & 0x1fbf_fc00 {
        0x1e21_d800 => {
            let rn = Int::Vector(rn);
            return Some(Inst::Floats(Float::FromInt { double, wide: double, signed, rd, rn }));
        }
        0x1e21_a800 => Rounding::Nearest,
        0x1ea1_a800 => Rounding::Up,
        0x1e21_b800 => Rounding::Down,
        0x1ea1_b800 => Rounding::Zero,
        0x1e21_c800 => Rounding::Away,
        _ => return None,
    };
    let rd = Int::Vector(rd);
    Some(Inst::Floats(Float::ToInt { double, wide: double, signed, rounding, rd, rn }))
}

fn vector(raw: u32) -> Option<Vector> {
    let bit = |n: u32| raw >> n & 1 != 0;
    // Of a single lane, which is the lowest one, so that this is like half a vector.
    let scalar = bit(28);
    let full = bit(30) && !scalar;
    if bit(24) {
        return if !bit(10) {
            by_lane(raw, scalar, full)
        } else if bit(23) {
            None
        } else if bits(raw, 19, 4) == 0 {
            if scalar { None } else { modified_constant(raw, full) }
        } else {
            shift(raw, scalar, full)
        };
    }
    if bit(21) {
        return match (bit(10), bit(11)) {
            (true, _) => same(raw, scalar, full),
            (_, true) => match bits(raw, 17, 4) {
                0 => unary(raw, scalar, full),
                8 if scalar => across_pair(raw),
                8 => across(raw, full),
                _ => None,
            },
            _ if scalar => None,
            _ => different(raw),
        };
    }
    let (rd, rn, rm) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V, bits(raw, 16, 5) as V);
    if bit(15) {
        return None;
    }
    let size = SIZES[bits(raw, 22, 2) as usize];
    match (bit(29), bit(11), bit(10)) {
        (_, _, true) if size == B1 => copy(raw, scalar, full),
        _ if scalar => None,
        (false, false, false) if size == B1 => {
            Some(Vector::Table { full, count: bits(raw, 13, 2) as u8 + 1, keep: bit(12), rd, rn, rm })
        }
        (false, true, false) if size != B8 || full => {
            let op = match bits(raw, 12, 2) {
                1 => Permute::Unzip,
                2 => Permute::Transpose,
                3 => Permute::Zip,
                _ => return None,
            };
            Some(Vector::Permute { op, second: bit(14), size, full, rd, rn, rm })
        }
        (true, _, false) if size == B1 => {
            let at = bits(raw, 11, 4) as u8;
            (full || at < 8).then_some(Vector::Extract { full, at, rd, rn, rm })
        }
        _ => None,
    }
}

fn copy(raw: u32, scalar: bool, full: bool) -> Option<Vector> {
    let (rd, rn) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V);
    let int = |r: V| if r == 31 { ZR } else { r };
    let places = bits(raw, 16, 5);
    let size = *SIZES.get(places.trailing_zeros() as usize)?;
    let lane = (places >> (size as u32 + 1)) as u8;
    let op = bits(raw, 11, 4);
    if raw >> 29 & 1 != 0 {
        let from = (op >> size as u32) as u8;
        return (full && !scalar).then_some(Vector::Insert { size, rd, lane, rn, from });
    }
    if scalar {
        return (op == 0).then_some(Vector::Lane { size, rd, rn, lane });
    }
    match op {
        0 if size != B8 || full => Some(Vector::Repeat { size, full, rd, rn, lane }),
        1 if size != B8 || full => Some(Vector::RepeatInt { size, full, rd, rn: int(rn) }),
        3 if full => Some(Vector::InsertInt { size, rd, lane, rn: int(rn) }),
        5 if size < B4 || (size == B4 && full) => {
            Some(Vector::ToInt { size, signed: true, wide: full, rd: int(rd), rn, lane })
        }
        7 if full == (size == B8) => {
            Some(Vector::ToInt { size, signed: false, wide: full, rd: int(rd), rn, lane })
        }
        _ => None,
    }
}

fn modified_constant(raw: u32, full: bool) -> Option<Vector> {
    let rd = bits(raw, 0, 5) as V;
    let imm = bits(raw, 16, 3) << 5 | bits(raw, 5, 5);
    let (invert, mode) = (raw >> 29 & 1 != 0, bits(raw, 12, 4));
    if raw >> 11 & 1 != 0 {
        return None;
    }
    let word = |value: u32| u64::from(value) << 32 | u64::from(value);
    let half = |value: u32| word(value << 16 | value);
    let (value, logic) = match mode {
        0..=7 => (word(imm << (8 * (mode >> 1))), mode & 1 != 0),
        8..=11 => (half(imm << (8 * (mode >> 1 & 1))), mode & 1 != 0),
        12 => (word(imm << 8 | 0xff), false),
        13 => (word(imm << 16 | 0xffff), false),
        14 if !invert => (half(imm << 8 | imm), false),
        14 => {
            let bytes = std::array::from_fn(|i| if imm >> i & 1 != 0 { 0xff } else { 0 });
            // It is not inverted, after all.
            (!u64::from_le_bytes(bytes), false)
        }
        _ if !invert => (word(constant(imm, false) as u32), false),
        _ if full => (!constant(imm, true), false),
        _ => return None,
    };
    if logic {
        return Some(Vector::Bits { full, clear: invert, rd, value });
    }
    let value = if invert { !value } else { value };
    Some(Vector::Const { rd, value: [value, if full { value } else { 0 }] })
}

fn shift(raw: u32, scalar: bool, full: bool) -> Option<Vector> {
    let (rd, rn) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V);
    let unsigned = raw >> 29 & 1 != 0;
    let imm = bits(raw, 16, 7);
    let size = SIZES[(imm.leading_zeros() ^ 31) as usize - 3];
    let lane = 8 * size.bytes() as u32;
    let (left, right) = ((imm - lane) as u8, (2 * lane - imm) as u8);
    let op = bits(raw, 11, 5);
    if scalar && size != B8 {
        return None;
    }
    if matches!(op, 0b10000 | 0b10001 | 0b10100) {
        if size == B8 || scalar {
            return None;
        }
        return match (op, unsigned) {
            (0b10100, _) => Some(Vector::Extend { size, signed: !unsigned, count: left, high: full, rd, rn }),
            (_, false) => Some(Vector::Narrow { size, count: right, round: op & 1 != 0, high: full, rd, rn }),
            _ => None,
        };
    }
    if size == B8 && !full && !scalar {
        return None;
    }
    let to_right = Shift::Right { signed: !unsigned };
    let (op, count, round, accumulate) = match op {
        0b00000 => (to_right, right, false, false),
        0b00010 => (to_right, right, false, true),
        0b00100 => (to_right, right, true, false),
        0b00110 => (to_right, right, true, true),
        0b01000 if unsigned => (Shift::RightInsert, right, false, false),
        0b01010 => (if unsigned { Shift::LeftInsert } else { Shift::Left }, left, false, false),
        _ => return None,
    };
    Some(Vector::ShiftBy { op, size, full, count, round, accumulate, rd, rn })
}

fn by_lane(raw: u32, scalar: bool, full: bool) -> Option<Vector> {
    let bit = |n: u32| raw >> n & 1 != 0;
    let (rd, rn) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V);
    let size = SIZES[bits(raw, 22, 2) as usize];
    let (h, l, m) = (bits(raw, 11, 1), bits(raw, 21, 1), bits(raw, 20, 1));
    let rm = bits(raw, 16, 4);
    let (op, unsigned) = (bits(raw, 12, 4), bit(29));
    let y = match size {
        B2 => Second::Lane(rm as V, (h << 2 | l << 1 | m) as u8),
        B4 => Second::Lane((m << 4 | rm) as V, (h << 1 | l) as u8),
        B8 if l == 0 => Second::Lane((m << 4 | rm) as V, h as u8),
        _ => return None,
    };
    if scalar {
        return None;
    }
    let long = |op, accumulate| {
        (size < B8).then_some(Vector::Long {
            op,
            size,
            signed: !unsigned,
            high: full,
            wide: false,
            accumulate,
            rd,
            rn,
            y,
        })
    };
    let (op, accumulate) = match (op, unsigned) {
        (0b0010, _) => return long(Long::Mul, Some(false)),
        (0b0110, _) => return long(Long::Mul, Some(true)),
        (0b1010, _) => return long(Long::Mul, None),
        (0b1000, false) if size < B8 => (Binary::Mul, None),
        (0b0000, true) if size < B8 => (Binary::Mul, Some(false)),
        (0b0100, true) if size < B8 => (Binary::Mul, Some(true)),
        (0b0001 | 0b0101, false) if size == B4 || (size == B8 && full) => {
            (Binary::FloatMulAdd { sub: op == 0b0101 }, None)
        }
        (0b1001, false) if size == B4 || (size == B8 && full) => (Binary::Float(FloatOp::Mul), None),
        _ => return None,
    };
    Some(Vector::Binary { op, size, full, pairs: false, accumulate, rd, rn, y })
}

fn same(raw: u32, scalar: bool, full: bool) -> Option<Vector> {
    let (rd, rn, rm) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V, bits(raw, 16, 5) as V);
    let (unsigned, number) = (raw >> 29 & 1 != 0, bits(raw, 22, 2));
    let signed = !unsigned;
    let mut size = SIZES[number as usize];
    let op = bits(raw, 11, 5);
    let (mut pairs, mut accumulate) = (false, None);
    let op = if op >= 0b11000 {
        size = if number & 1 != 0 { B8 } else { B4 };
        if scalar || (size == B8 && !full) {
            return None;
        }
        let cond = |cond, abs| Binary::FloatCompare { cond, abs };
        match (op, unsigned, number >> 1 != 0) {
            (0b11000 | 0b11110, _, min) => {
                pairs = unsigned;
                Binary::Float(if min { FloatOp::Min } else { FloatOp::Max })
            }
            (0b11001, false, sub) => Binary::FloatMulAdd { sub },
            (0b11010, false, sub) => Binary::Float(if sub { FloatOp::Sub } else { FloatOp::Add }),
            (0b11010, true, false) => {
                pairs = true;
                Binary::Float(FloatOp::Add)
            }
            (0b11010, true, true) => Binary::FloatDifference,
            (0b11011, true, false) => Binary::Float(FloatOp::Mul),
            (0b11100, false, false) => cond(Compare::Equal, false),
            (0b11100, true, false) => cond(Compare::GreaterEqual, false),
            (0b11100, true, true) => cond(Compare::Greater, false),
            (0b11101, true, false) => cond(Compare::GreaterEqual, true),
            (0b11101, true, true) => cond(Compare::Greater, true),
            (0b11111, true, false) => Binary::Float(FloatOp::Div),
            _ => return None,
        }
    } else if op == 0b00011 {
        size = B8;
        if scalar {
            return None;
        }
        match (unsigned, number) {
            (false, 0) => Binary::And,
            (false, 1) => Binary::AndNot,
            (false, 2) => Binary::Or,
            (false, _) => Binary::OrNot,
            (true, 0) => Binary::Xor,
            (true, 1) => Binary::Select,
            (true, 2) => Binary::InsertIf,
            (true, _) => Binary::InsertUnless,
        }
    } else {
        if if scalar { size != B8 } else { size == B8 && !full } {
            return None;
        }
        match op {
            0b00110 => Binary::Greater { signed },
            0b00111 => Binary::GreaterEqual { signed },
            0b01000 if size == B4 || (size == B8 && unsigned) => Binary::ShiftBy { signed },
            0b10000 => {
                if unsigned {
                    Binary::Sub
                } else {
                    Binary::Add
                }
            }
            0b10001 => {
                if unsigned {
                    Binary::Equal
                } else {
                    Binary::Test
                }
            }
            0b10111 if signed && !scalar => {
                pairs = true;
                Binary::Add
            }
            // No others have lanes of 8 bytes.
            _ if size == B8 => return None,
            0b00010 if unsigned && size < B4 => Binary::Average,
            0b01100 | 0b10100 => {
                pairs = op == 0b10100;
                Binary::Max { signed }
            }
            0b01101 | 0b10101 => {
                pairs = op == 0b10101;
                Binary::Min { signed }
            }
            0b01110 | 0b01111 => {
                accumulate = (op == 0b01111).then_some(false);
                Binary::Difference { signed }
            }
            0b10010 => {
                accumulate = Some(unsigned);
                Binary::Mul
            }
            0b10011 if signed => Binary::Mul,
            _ => return None,
        }
    };
    Some(Vector::Binary { op, size, full, pairs, accumulate, rd, rn, y: Second::Vector(rm) })
}

fn unary(raw: u32, scalar: bool, full: bool) -> Option<Vector> {
    let (rd, rn) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V);
    let (unsigned, number) = (raw >> 29 & 1 != 0, bits(raw, 22, 2));
    let signed = !unsigned;
    let size = SIZES[number as usize];
    let float = if number & 1 != 0 { B8 } else { B4 };
    let op = bits(raw, 12, 5);
    let (upper, one_float) = (number >> 1 != 0, !scalar && (float == B4 || full));
    let round = |rounding, exact| (one_float, float, Unary::FloatRound(rounding, exact));
    let to_int = |rounding| (one_float, float, Unary::ToInt { signed, rounding });
    let zero = |cond| (one_float, float, Unary::FloatCompareZero(cond));
    // Whether it exists, too.
    let whole = if scalar { size == B8 } else { size != B8 || full };
    let small = !scalar && size != B8;
    let (exists, size, op) = match (op, unsigned) {
        (0b00000, false) => (small, size, Unary::Reverse(8)),
        (0b00000, true) => (small && size < B4, size, Unary::Reverse(4)),
        (0b00001, false) => (small && size == B1, size, Unary::Reverse(2)),
        (0b00010 | 0b00110, _) => (small, size, Unary::AddPairs { signed, accumulate: op == 0b00110 }),
        (0b00101, false) => (small && size == B1, size, Unary::CountOnes),
        (0b00101, true) if size == B2 => (small, B1, Unary::ReverseBits),
        (0b00101, true) => (small && size == B1, size, Unary::Not),
        (0b01000, false) => (whole, size, Unary::CompareZero(Compare::Greater)),
        (0b01000, true) => (whole, size, Unary::CompareZero(Compare::GreaterEqual)),
        (0b01001, false) => (whole, size, Unary::CompareZero(Compare::Equal)),
        (0b01001, true) => (whole, size, Unary::CompareZero(Compare::LessEqual)),
        (0b01010, false) => (whole, size, Unary::CompareZero(Compare::Less)),
        (0b01011, false) => (whole, size, Unary::Abs),
        (0b01011, true) => (whole, size, Unary::Neg),
        (0b10010, false) if small => {
            return Some(Vector::Narrow { size, count: 0, round: false, high: full, rd, rn });
        }
        (0b10011, true) if small => {
            let count = 8 * size.bytes() as u8;
            return Some(Vector::Extend { size, signed: false, count, high: full, rd, rn });
        }
        (0b10110, false) if number == 1 && !scalar => {
            return Some(Vector::FloatNarrow { high: full, rd, rn });
        }
        (0b10111, false) if number == 1 && !scalar => {
            return Some(Vector::FloatExtend { high: full, rd, rn });
        }
        (0b01100, false) if upper => zero(Compare::Greater),
        (0b01100, true) if upper => zero(Compare::GreaterEqual),
        (0b01101, false) if upper => zero(Compare::Equal),
        (0b01101, true) if upper => zero(Compare::LessEqual),
        (0b01110, false) if upper => zero(Compare::Less),
        (0b01111, false) if upper => (one_float, float, Unary::FloatAbs),
        (0b01111, true) if upper => (one_float, float, Unary::FloatNeg),
        (0b11111, true) if upper => (one_float, float, Unary::FloatSqrt),
        (0b11000, false) => round(if upper { Rounding::Up } else { Rounding::Nearest }, false),
        (0b11000, true) if !upper => round(Rounding::Away, false),
        (0b11100, _) if !upper => to_int(Rounding::Away),
        (0b11001, false) => round(if upper { Rounding::Zero } else { Rounding::Down }, false),
        (0b11001, true) => round(Rounding::Nearest, !upper),
        (0b11010, _) => to_int(if upper { Rounding::Up } else { Rounding::Nearest }),
        (0b11011, _) => to_int(if upper { Rounding::Zero } else { Rounding::Down }),
        (0b11101, _) if !upper => (one_float, float, Unary::FromInt { signed }),
        _ => return None,
    };
    // The processor has nothing for these.
    let hard = matches!(op, Unary::FromInt { signed: false } | Unary::ToInt { signed: false, .. });
    if hard && size == B8 {
        return None;
    }
    exists.then_some(Vector::Unary { op, size, full, rd, rn })
}

fn across(raw: u32, full: bool) -> Option<Vector> {
    let (rd, rn) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V);
    let (unsigned, number) = (raw >> 29 & 1 != 0, bits(raw, 22, 2));
    let signed = !unsigned;
    let size = SIZES[number as usize];
    let (size, op) = match (bits(raw, 12, 5), unsigned) {
        (0b01100 | 0b01111, true) if number & 1 == 0 && full => {
            (B4, if number == 0 { Across::FloatMax } else { Across::FloatMin })
        }
        _ if size == B8 || (size == B4 && !full) => return None,
        (0b00011, true) if size == B1 => (size, Across::AddLong),
        (0b01010, _) => (size, Across::Max { signed }),
        (0b11010, _) => (size, Across::Min { signed }),
        (0b11011, false) => (size, Across::Add),
        _ => return None,
    };
    Some(Vector::Across { op, size, full, rd, rn })
}

fn across_pair(raw: u32) -> Option<Vector> {
    let (rd, rn) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V);
    let number = bits(raw, 22, 2);
    let min = number >> 1 != 0;
    let size = if number & 1 != 0 { B8 } else { B4 };
    let op = match (bits(raw, 12, 5), raw >> 29 & 1 != 0) {
        (0b11011, false) if number == 3 => Binary::Add,
        (0b01101, true) if !min => Binary::Float(FloatOp::Add),
        (0b01100 | 0b01111, true) => Binary::Float(if min { FloatOp::Min } else { FloatOp::Max }),
        _ => return None,
    };
    Some(Vector::AcrossPair { op, size, rd, rn })
}

fn different(raw: u32) -> Option<Vector> {
    let (rd, rn, rm) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as V, bits(raw, 16, 5) as V);
    let (unsigned, high) = (raw >> 29 & 1 != 0, raw >> 30 & 1 != 0);
    let size = SIZES[bits(raw, 22, 2) as usize];
    if size == B8 {
        return None;
    }
    let (op, wide, accumulate) = match bits(raw, 12, 4) {
        kind @ 0..=3 => (if kind < 2 { Long::Add } else { Long::Sub }, kind & 1 != 0, None),
        kind @ (4 | 6) => {
            return Some(Vector::NarrowSum { size, sub: kind == 6, round: unsigned, high, rd, rn, rm });
        }
        5 => (Long::Difference, false, Some(false)),
        7 => (Long::Difference, false, None),
        8 => (Long::Mul, false, Some(false)),
        10 => (Long::Mul, false, Some(true)),
        12 => (Long::Mul, false, None),
        _ => return None,
    };
    let y = Second::Vector(rm);
    Some(Vector::Long { op, size, signed: !unsigned, high, wide, accumulate, rd, rn, y })
}

/// Loads and stores of lanes, and of more than two registers: the bits 29 to 24 are
/// `00110x`.
pub fn lanes(raw: u32) -> Option<Vector> {
    let bit = |n: u32| raw >> n & 1 != 0;
    let (rt, base, rm) = (bits(raw, 0, 5) as V, bits(raw, 5, 5) as Reg, bits(raw, 16, 5) as Reg);
    let (full, store) = (bit(30), !bit(22));
    if bit(31) {
        return None;
    }
    let address = |bytes: u8| match (bit(23), rm) {
        (false, 0) => Some(Address::Offset(base, 0)),
        (false, _) => None,
        (true, 31) => Some(Address::After(base, bytes.into())),
        (true, _) => Some(Address::AfterBy(base, rm)),
    };
    let number = bits(raw, 10, 2);
    if !bit(24) {
        let size = SIZES[number as usize];
        let (count, turns) = match bits(raw, 12, 4) {
            0b0111 => (1, None),
            0b1010 => (2, None),
            0b0110 => (3, None),
            0b0010 => (4, None),
            0b1000 => (2, Some(size)),
            0b0100 => (3, Some(size)),
            0b0000 => (4, Some(size)),
            _ => return None,
        };
        // One lane each has no turns.
        if bit(21) || (turns == Some(B8) && !full) {
            return None;
        }
        let bytes = count * if full { 16 } else { 8 };
        return Some(Vector::Many { turns, store, full, count, rt, address: address(bytes)? });
    }
    let count = 1 + (bits(raw, 13, 1) << 1 | bits(raw, 21, 1)) as u8;
    let place = u32::from(full) << 3 | bits(raw, 12, 1) << 2 | number;
    let (size, lane) = match bits(raw, 14, 2) {
        0 => (B1, place),
        1 if number & 1 == 0 => (B2, place >> 1),
        2 if number == 0 => (B4, place >> 2),
        2 if number == 1 && !bit(12) => (B8, place >> 3),
        3 if !store && !bit(12) => {
            let size = SIZES[number as usize];
            let address = address(size.bytes() as u8 * count)?;
            return Some(Vector::LoadRepeat { size, full, count, rt, address });
        }
        _ => return None,
    };
    let address = address(size.bytes() as u8 * count)?;
    Some(Vector::OneLane { store, size, count, lane: lane as u8, rt, address })
}

impl Float {
    /// Calls `f` for each vector register that it uses, and whether it is written.
    pub fn vectors(&self, f: &mut dyn FnMut(V, bool)) {
        match *self {
            Float::Unary { rd, rn, .. } => {
                f(rn, false);
                f(rd, true);
            }
            Float::Binary { rd, rn, rm, .. } | Float::Select { rd, rn, rm, .. } => {
                f(rn, false);
                f(rm, false);
                f(rd, true);
            }
            Float::MulAdd { rd, rn, rm, ra, .. } => {
                for r in [rn, rm, ra] {
                    f(r, false);
                }
                f(rd, true);
            }
            Float::Compare { rn, rm, .. } => {
                f(rn, false);
                if let Some(rm) = rm {
                    f(rm, false);
                }
            }
            Float::CompareIf { rn, rm, .. } => {
                f(rn, false);
                f(rm, false);
            }
            Float::FromInt { rd, rn, .. } => {
                if let Int::Vector(rn) = rn {
                    f(rn, false);
                }
                f(rd, true);
            }
            Float::ToInt { rd, rn, .. } => {
                f(rn, false);
                if let Int::Vector(rd) = rd {
                    f(rd, true);
                }
            }
        }
    }

    /// The same for the others.
    pub fn registers(&self, f: &mut dyn FnMut(Reg, bool)) {
        match *self {
            Float::FromInt { rn: Int::Reg(rn), .. } => f(rn, false),
            Float::ToInt { rd: Int::Reg(rd), .. } => f(rd, true),
            _ => {}
        }
    }
}

impl Vector {
    /// Whether it does something with floats that can have exceptions.
    pub fn is_float(&self) -> bool {
        match self {
            Vector::Binary { op, .. } | Vector::AcrossPair { op, .. } => matches!(
                op,
                Binary::Float(_)
                    | Binary::FloatDifference
                    | Binary::FloatMulAdd { .. }
                    | Binary::FloatCompare { .. }
            ),
            Vector::Unary { op, .. } => matches!(
                op,
                Unary::FloatSqrt
                    | Unary::FloatRound(..)
                    | Unary::FloatCompareZero(_)
                    | Unary::FromInt { .. }
                    | Unary::ToInt { .. }
            ),
            Vector::Across { op, .. } => matches!(op, Across::FloatMax | Across::FloatMin),
            Vector::FloatExtend { .. } | Vector::FloatNarrow { .. } => true,
            _ => false,
        }
    }

    /// Of those that access memory.
    pub fn address(&self) -> Option<Address> {
        match self {
            Vector::Many { address, .. }
            | Vector::LoadRepeat { address, .. }
            | Vector::OneLane { address, .. } => Some(*address),
            _ => None,
        }
    }

    pub fn vectors(&self, f: &mut dyn FnMut(V, bool)) {
        let second = |y: Second, f: &mut dyn FnMut(V, bool)| match y {
            Second::Vector(r) | Second::Lane(r, _) => f(r, false),
        };
        match *self {
            Vector::Crypto { op, rd, rn, rm } => {
                use Crypto::*;
                f(rn, false);
                let one = matches!(
                    op,
                    AesRound { .. }
                        | AesMix { .. }
                        | Sha1Rotate
                        | Sha1Schedule1
                        | Sha256Schedule0
                        | Sha512Schedule0
                );
                if !one {
                    f(rm, false);
                }
                match op {
                    Xor3(ra) | ClearXor(ra) => f(ra, false),
                    AesMix { .. } | Sha1Rotate | CarrylessMul { .. } | RotateXor | XorRotate(_) => {}
                    _ => f(rd, false),
                }
                f(rd, true);
            }
            Vector::Const { rd, .. } | Vector::RepeatInt { rd, .. } | Vector::FromInt { rd, .. } => {
                f(rd, true)
            }
            Vector::Bits { rd, .. } | Vector::InsertInt { rd, .. } => {
                f(rd, false);
                f(rd, true);
            }
            Vector::Binary { op, accumulate, rd, rn, y, .. } => {
                f(rn, false);
                second(y, f);
                let reads = matches!(
                    op,
                    Binary::Select | Binary::InsertIf | Binary::InsertUnless | Binary::FloatMulAdd { .. }
                );
                if reads || accumulate.is_some() {
                    f(rd, false);
                }
                f(rd, true);
            }
            Vector::Long { accumulate, rd, rn, y, .. } => {
                f(rn, false);
                second(y, f);
                if accumulate.is_some() {
                    f(rd, false);
                }
                f(rd, true);
            }
            Vector::Unary { rd, rn, .. }
            | Vector::ShiftBy { rd, rn, .. }
            | Vector::Narrow { rd, rn, .. }
            | Vector::Extend { rd, rn, .. }
            | Vector::FloatExtend { rd, rn, .. }
            | Vector::FloatNarrow { rd, rn, .. }
            | Vector::Across { rd, rn, .. }
            | Vector::AcrossPair { rd, rn, .. }
            | Vector::Repeat { rd, rn, .. }
            | Vector::Lane { rd, rn, .. }
            | Vector::Insert { rd, rn, .. } => {
                f(rn, false);
                f(rd, true);
            }
            Vector::NarrowSum { rd, rn, rm, .. }
            | Vector::Permute { rd, rn, rm, .. }
            | Vector::Extract { rd, rn, rm, .. } => {
                f(rn, false);
                f(rm, false);
                f(rd, true);
            }
            Vector::Table { count, rd, rn, rm, .. } => {
                for i in 0..count {
                    f((rn + i) % 32, false);
                }
                f(rm, false);
                f(rd, true);
            }
            Vector::ToInt { rn, .. } => f(rn, false),
            Vector::Many { store, count, rt, .. } => {
                for i in 0..count {
                    f((rt + i) % 32, !store);
                }
            }
            Vector::LoadRepeat { count, rt, .. } => {
                for i in 0..count {
                    f((rt + i) % 32, true);
                }
            }
            Vector::OneLane { store, count, rt, .. } => {
                for reg in (0..count).map(|i| (rt + i) % 32) {
                    f(reg, false);
                    if !store {
                        f(reg, true);
                    }
                }
            }
        }
    }

    /// Not those of the address.
    pub fn registers(&self, f: &mut dyn FnMut(Reg, bool)) {
        match *self {
            Vector::RepeatInt { rn, .. } | Vector::InsertInt { rn, .. } | Vector::FromInt { rn, .. } => {
                f(rn, false)
            }
            Vector::ToInt { rd, .. } => f(rd, true),
            _ => {}
        }
    }
}
