//! Vectors, with AVX2.
//!
//! All methods change their first vector, unless its name is `from`. The others have to
//! be in other registers.

use super::{
    Asm, Cond, FloatBinary, FloatCond, FloatReg, FloatUnary, NONE, Operand, Place, RAX, RCX, Reg, Shift,
    Size, W32, W64, Width, XMM0, XMM1,
};
use crate::ops::Operand::Imm;
use crate::ops::{Address, VectorBinary, VectorTernary, VectorUnary};
use crate::{Error, Features};
use Size::{B1, B2, B4, B8};

/// The last operand of an instruction.
#[derive(Clone, Copy)]
pub(super) enum Source {
    Float(FloatReg),
    Place(Place),
    /// A constant, that is put after the code.
    Const([u8; 16]),
}
use Source::{Const, Float};

/// An instruction: a byte that would come before it, the map that the opcode is in, and
/// the opcode.
#[derive(Clone, Copy)]
pub(super) struct Code(pub u8, pub u8, pub u8);

/// Of `0x0f`, `0x0f38` and `0x0f3a`, with the usual prefix.
pub(super) const fn a(opcode: u8) -> Code {
    Code(0x66, 1, opcode)
}
pub(super) const fn b(opcode: u8) -> Code {
    Code(0x66, 2, opcode)
}
pub(super) const fn c(opcode: u8) -> Code {
    Code(0x66, 3, opcode)
}

pub(super) const AND: Code = a(0xdb);
/// Of the second one, and what is not in the first one.
pub(super) const NOT_AND: Code = a(0xdf);
pub(super) const OR: Code = a(0xeb);
pub(super) const XOR: Code = a(0xef);
pub(super) const SHUFFLE: Code = b(0x00);
pub(super) const UNPACK_LOW: Code = a(0x60);
pub(super) const UNPACK_HIGH: Code = a(0x68);

/// The same in each lane.
pub(super) fn repeat<const N: usize>(lane: [u8; N]) -> Source {
    Const(std::array::from_fn(|i| lane[i % N]))
}

/// The one of these for a size.
fn of(size: Size, opcodes: [Code; 4]) -> Code {
    opcodes[size as usize]
}

pub(super) fn add(size: Size) -> Code {
    of(size, [a(0xfc), a(0xfd), a(0xfe), a(0xd4)])
}

pub(super) fn sub(size: Size) -> Code {
    of(size, [a(0xf8), a(0xf9), a(0xfa), a(0xfb)])
}

pub(super) fn equal(size: Size) -> Code {
    of(size, [a(0x74), a(0x75), a(0x76), b(0x29)])
}

pub(super) fn greater(size: Size) -> Code {
    of(size, [a(0x64), a(0x65), a(0x66), b(0x37)])
}

/// Not of 8 bytes.
pub(super) fn min(size: Size, signed: bool) -> Code {
    let codes = if signed { [b(0x38), a(0xea), b(0x39)] } else { [a(0xda), b(0x3a), b(0x3b)] };
    codes[size as usize]
}

pub(super) fn max(size: Size, signed: bool) -> Code {
    let codes = if signed { [b(0x3c), a(0xee), b(0x3d)] } else { [a(0xde), b(0x3e), b(0x3f)] };
    codes[size as usize]
}

/// To lanes of twice this size.
fn extend(from: Size, signed: bool) -> Code {
    b([0x20, 0x23, 0x25][from as usize] + if signed { 0 } else { 0x10 })
}

pub(super) fn float(opcode: u8, width: Width) -> Code {
    Code(if width == W64 { 0x66 } else { NONE }, 1, opcode)
}

/// The size of `f32` or `f64`.
pub(super) fn width_of(size: Size) -> Width {
    if size == B8 { W64 } else { W32 }
}

impl Asm {
    pub fn features(&self) -> Features {
        let super::Features { avx2, fma, .. } = self.features;
        Features { vectors: avx2, multiply_add: avx2 && fma }
    }

    // Encoding.

    /// `opcode reg, x, y`, with 128 bits. `after` is how many bytes of the instruction
    /// will follow.
    pub(super) fn vex(&mut self, code: Code, wide: bool, reg: u8, x: u8, y: Source, after: u8) {
        let Code(prefix, map, opcode) = code;
        let prefix = match prefix {
            NONE => 0,
            0x66 => 1,
            0xf3 => 2,
            _ => 3,
        };
        let (index, base) = match y {
            Float(y) => (0, y.0),
            Source::Place(Place::Reg(y)) => (0, y.0),
            Source::Place(Place::Mem { base, index, .. }) => (index.map_or(0, |i| i.0), base.0),
            Const(_) => (0, 0),
        };
        // All of these are inverted.
        let (reg_high, index_high, base_high) = (reg < 8, index < 8, base < 8);
        let rest = (!x & 15) << 3 | prefix;
        if map == 1 && !wide && index_high && base_high {
            self.code.extend([0xc5, u8::from(reg_high) << 7 | rest, opcode]);
        } else {
            let high = u8::from(reg_high) << 7 | u8::from(index_high) << 6 | u8::from(base_high) << 5;
            self.code.extend([0xc4, high | map, u8::from(wide) << 7 | rest, opcode]);
        }
        match y {
            Float(y) => self.place(reg, Place::Reg(Reg(y.0))),
            Source::Place(place) => self.place(reg, place),
            Const(bytes) => {
                // Relative to the end of the instruction.
                self.code.push((reg & 7) << 3 | 5);
                self.constants.push((self.code.len() as u32, after, bytes));
                self.i32(0);
            }
        }
    }

    /// `to = x op y`
    pub(super) fn vvv(&mut self, code: Code, to: FloatReg, x: FloatReg, y: Source) {
        self.vex(code, false, to.0, x.0, y, 0);
    }

    /// With a constant operand at the end.
    pub(super) fn vvi(&mut self, code: Code, to: FloatReg, x: FloatReg, y: Source, imm: u8) {
        self.vex(code, false, to.0, x.0, y, 1);
        self.code.push(imm);
    }

    /// `to = op y`
    pub(super) fn vv(&mut self, code: Code, to: FloatReg, y: Source) {
        self.vex(code, false, to.0, 0, y, 0);
    }

    pub(super) fn zero(&mut self, to: FloatReg) {
        self.vvv(XOR, to, to, Float(to));
    }

    fn invert(&mut self, x: FloatReg) {
        self.vvv(equal(B4), XMM0, XMM0, Float(XMM0));
        self.vvv(XOR, x, x, Float(XMM0));
    }

    /// Puts the constants after the code, for `finish`.
    pub(super) fn place_constants(&mut self) {
        let mut placed: Vec<([u8; 16], u32)> = Vec::new();
        for (at, after, bytes) in std::mem::take(&mut self.constants) {
            let place = placed.iter().rev().take(16).find(|(other, _)| *other == bytes);
            let place = place.map(|(_, place)| *place).unwrap_or_else(|| {
                self.code.resize(self.code.len().next_multiple_of(16), 0xcc);
                let place = self.code.len() as u32;
                self.code.extend(bytes);
                placed.push((bytes, place));
                place
            });
            let distance = place - (at + 4 + u32::from(after));
            self.code[at as usize..][..4].copy_from_slice(&distance.to_le_bytes());
        }
    }

    // Moves.

    pub fn vector_mov(&mut self, to: FloatReg, from: FloatReg) {
        self.float_mov(to, from);
    }

    /// `vmovdqu`
    pub fn vector_load(&mut self, to: FloatReg, from: Address<Reg>) {
        let from = self.guest(from);
        self.vv(Code(0xf3, 1, 0x6f), to, Source::Place(from));
    }

    pub fn vector_store(&mut self, from: FloatReg, to: Address<Reg>) {
        let to = self.guest(to);
        self.vv(Code(0xf3, 1, 0x7f), from, Source::Place(to));
    }

    pub fn vector_load_slot(&mut self, to: FloatReg, slot: u32) {
        self.vv(Code(0xf3, 1, 0x6f), to, Source::Place(Self::slot(slot)));
    }

    /// Does not change flags.
    pub fn vector_store_slot(&mut self, slot: u32, from: FloatReg) {
        self.vv(Code(0xf3, 1, 0x7f), from, Source::Place(Self::slot(slot)));
    }

    /// Does not change flags.
    pub fn vector_copy_slot(&mut self, to: u32, from: u32) {
        self.vector_load_slot(XMM0, from);
        self.vector_store_slot(to, XMM0);
    }

    pub fn vector_const(&mut self, to: FloatReg, bytes: [u8; 16]) {
        if bytes == [0; 16] {
            self.zero(to);
        } else {
            self.vv(Code(0xf3, 1, 0x6f), to, Const(bytes));
        }
    }

    /// `vpbroadcast`
    pub(super) fn broadcast(&mut self, size: Size, to: FloatReg, from: Source) {
        self.vv(of(size, [b(0x78), b(0x79), b(0x58), b(0x59)]), to, from);
    }

    pub fn splat(&mut self, size: Size, to: FloatReg, from: Operand) {
        self.float_from_bits(to, from);
        self.broadcast(size, to, Float(to));
    }

    pub fn splat_float(&mut self, size: Size, x: FloatReg) {
        self.broadcast(size, x, Float(x));
    }

    /// `vpextr`
    pub(super) fn extract_to(&mut self, size: Size, lane: u8, from: FloatReg, to: Place) {
        let code = of(size, [c(0x14), c(0x15), c(0x16), c(0x16)]);
        self.vex(code, size == B8, from.0, 0, Source::Place(to), 1);
        self.code.push(lane);
    }

    /// To 32 bits, or 64 if there are that many.
    pub fn extract(&mut self, size: Size, signed: bool, lane: u8, to: Reg, from: FloatReg) {
        if lane == 0 && size >= B4 {
            return self.float_to_bits(width_of(size), to, from);
        }
        self.extract_to(size, lane, from, Place::Reg(to));
        if signed {
            self.sign_extend(W32, 8 * size.bytes() as u32, to, Operand::Reg(to));
        }
    }

    pub fn extract_float(&mut self, size: Size, lane: u8, x: FloatReg) {
        match (size, lane) {
            (_, 0) => {}
            // `vpshufd`, which need not get the others right.
            (B8, _) => self.vex_shuffle(x, 0xee),
            (_, _) => self.vex_shuffle(x, lane),
        }
    }

    fn vex_shuffle(&mut self, x: FloatReg, places: u8) {
        self.vex(a(0x70), false, x.0, 0, Float(x), 1);
        self.code.push(places);
    }

    /// `vpinsr`
    pub(super) fn insert(&mut self, size: Size, lane: u8, x: FloatReg, from: Place) {
        let code = of(size, [c(0x20), a(0xc4), c(0x22), c(0x22)]);
        self.vex(code, size == B8, x.0, x.0, Source::Place(from), 1);
        self.code.push(lane);
    }

    pub fn replace(&mut self, size: Size, lane: u8, x: FloatReg, value: Operand) {
        let from = self.reg_or(value, RAX);
        self.insert(size, lane, x, Place::Reg(from));
    }

    pub fn replace_float(&mut self, size: Size, lane: u8, x: FloatReg, value: FloatReg) {
        match (size, lane) {
            // `vmovsd`, `vunpcklpd`, `vinsertps`
            (B8, 0) => self.vvv(Code(0xf2, 1, 0x10), x, x, Float(value)),
            (B8, _) => self.vvv(a(0x14), x, x, Float(value)),
            _ => self.vvi(c(0x21), x, x, Float(value), lane << 4),
        }
    }

    pub fn load_splat(&mut self, size: Size, to: FloatReg, from: Address<Reg>) {
        let from = self.guest(from);
        self.broadcast(size, to, Source::Place(from));
    }

    pub fn load_zero(&mut self, size: Size, to: FloatReg, from: Address<Reg>) {
        let from = self.guest(from);
        // `vmovq`, `vmovd`
        self.vv(if size == B8 { Code(0xf3, 1, 0x7e) } else { a(0x6e) }, to, Source::Place(from));
    }

    pub fn load_lane(&mut self, size: Size, lane: u8, x: FloatReg, from: Address<Reg>) {
        let from = self.guest(from);
        self.insert(size, lane, x, from);
    }

    pub fn store_lane(&mut self, size: Size, lane: u8, from: FloatReg, to: Address<Reg>) {
        let to = self.guest(to);
        self.extract_to(size, lane, from, to);
    }

    pub fn shuffle(&mut self, places: [u8; 16], x: FloatReg, y: FloatReg) {
        // Those of the other one are 0.
        let of_x = places.map(|place| if place < 16 { place } else { 0x80 });
        let of_y = places.map(|place| if place < 16 { 0x80 } else { place - 16 });
        if of_x == [0x80; 16] {
            return self.vvv(SHUFFLE, x, y, Const(of_y));
        }
        self.vvv(SHUFFLE, x, x, Const(of_x));
        if of_y != [0x80; 16] {
            self.vvv(SHUFFLE, XMM0, y, Const(of_y));
            self.vvv(OR, x, x, Float(XMM0));
        }
    }

    // Tests. The condition holds for the flags after them.

    pub fn any_true(&mut self, x: FloatReg) -> Cond {
        self.vv(b(0x17), x, Float(x));
        Cond::Ne
    }

    pub fn all_true(&mut self, size: Size, x: FloatReg) -> Cond {
        self.zero(XMM0);
        self.vvv(equal(size), XMM0, XMM0, Float(x));
        self.vv(b(0x17), XMM0, Float(XMM0));
        Cond::Eq
    }

    // Operations.

    pub fn vector_unary(&mut self, op: VectorUnary, x: FloatReg) {
        match op {
            VectorUnary::Abs(B8) => {
                self.zero(XMM0);
                self.vvv(sub(B8), XMM0, XMM0, Float(x));
                // `vblendvpd`, which takes what is negated where the sign is set.
                self.vvi(c(0x4b), x, x, Float(XMM0), x.0 << 4);
            }
            VectorUnary::Abs(size) => self.vv(of(size, [b(0x1c), b(0x1d), b(0x1e), b(0)]), x, Float(x)),
            VectorUnary::Neg(size) => {
                self.zero(XMM0);
                self.vvv(sub(size), x, XMM0, Float(x));
            }
            VectorUnary::Not => self.invert(x),
            VectorUnary::CountOnes => {
                // Looks up both halves of each byte.
                let ones = Const(std::array::from_fn(|i| i.count_ones() as u8));
                self.vvv(AND, XMM0, x, repeat([15]));
                self.shift_by(Shift::RightUnsigned, B2, x, x, 4);
                self.vvv(AND, x, x, repeat([15]));
                self.vv(Code(0xf3, 1, 0x6f), XMM1, ones);
                self.vvv(SHUFFLE, XMM0, XMM1, Float(XMM0));
                self.vvv(SHUFFLE, x, XMM1, Float(x));
                self.vvv(add(B1), x, x, Float(XMM0));
            }
            // `vpmaddubsw` multiplies bytes without a sign by some with one.
            VectorUnary::PairwiseAdd { from: B1, signed: false } => {
                self.vvv(b(0x04), x, x, repeat([1]));
            }
            VectorUnary::PairwiseAdd { from: B1, signed: true } => {
                self.vv(Code(0xf3, 1, 0x6f), XMM0, repeat([1]));
                self.vvv(b(0x04), x, XMM0, Float(x));
            }
            VectorUnary::PairwiseAdd { signed: true, .. } => self.vvv(a(0xf5), x, x, repeat([1, 0])),
            VectorUnary::PairwiseAdd { signed: false, .. } => {
                self.shift_by(Shift::RightUnsigned, B4, XMM0, x, 16);
                self.vvv(AND, x, x, repeat([0xff, 0xff, 0, 0]));
                self.vvv(add(B4), x, x, Float(XMM0));
            }
            VectorUnary::Extend { from, signed, high } => self.extend(from, signed, high, x, x),
            VectorUnary::Float(op, width) => {
                let rounding = match op {
                    FloatUnary::Sqrt => return self.vv(float(0x51, width), x, Float(x)),
                    FloatUnary::Abs | FloatUnary::Neg => {
                        // All bits but the sign, or only that.
                        self.vvv(equal(B4), XMM0, XMM0, Float(XMM0));
                        let size = if width == W64 { B8 } else { B4 };
                        let (shift, count, code) = match op {
                            FloatUnary::Abs => (Shift::RightUnsigned, 1, AND),
                            _ => (Shift::Left, width.bits() as u8 - 1, XOR),
                        };
                        self.shift_by(shift, size, XMM0, XMM0, count);
                        return self.vvv(code, x, x, Float(XMM0));
                    }
                    FloatUnary::Nearest => 0,
                    FloatUnary::Floor => 1,
                    FloatUnary::Ceil => 2,
                    FloatUnary::Trunc => 3,
                };
                let code = if width == W64 { c(0x09) } else { c(0x08) };
                self.vex(code, false, x.0, 0, Float(x), 1);
                self.code.push(8 | rounding);
            }
            // `vcvtdq2ps`
            VectorUnary::FromInt { signed: true } => self.vv(Code(NONE, 1, 0x5b), x, Float(x)),
            VectorUnary::FromInt { signed: false } => {
                // The lower halves of the lanes, and half of the rest. Only the sum is rounded.
                self.vvv(AND, XMM0, x, repeat([0xff, 0xff, 0, 0]));
                self.vvv(sub(B4), x, x, Float(XMM0));
                self.vv(Code(NONE, 1, 0x5b), XMM0, Float(XMM0));
                self.shift_by(Shift::RightUnsigned, B4, x, x, 1);
                self.vv(Code(NONE, 1, 0x5b), x, Float(x));
                self.vvv(float(0x58, W32), x, x, Float(x));
                self.vvv(float(0x58, W32), x, x, Float(XMM0));
            }
            VectorUnary::ToInt { signed } => self.float_to_int_lanes(signed, x),
            // `vcvtpd2ps`, `vcvtps2pd`
            VectorUnary::Demote => self.vv(a(0x5a), x, Float(x)),
            VectorUnary::Promote => self.vv(Code(NONE, 1, 0x5a), x, Float(x)),
        }
    }

    pub(super) fn extend(&mut self, from: Size, signed: bool, high: bool, to: FloatReg, x: FloatReg) {
        let mut x = x;
        if high {
            // `vpshufd`, the upper half to the lower one.
            self.vex(a(0x70), false, to.0, 0, Float(x), 1);
            self.code.push(0xee);
            x = to;
        }
        self.vv(extend(from, signed), to, Float(x));
    }

    /// `vcvttps2dq` makes `i32::MIN` of what does not fit.
    fn float_to_int_lanes(&mut self, signed: bool, x: FloatReg) {
        let convert = Code(0xf3, 1, 0x5b);
        let limit = repeat(2f32.powi(31).to_le_bytes());
        // `vcmpps`: at least that, or not a number.
        let too_large = |asm: &mut Self, to, x| asm.vvi(float(0xc2, W32), to, x, limit, 5);
        if signed {
            // What is not a number becomes 0.
            self.vvi(float(0xc2, W32), XMM0, x, Float(x), 0);
            self.vvv(AND, XMM1, XMM0, Float(x));
            too_large(self, XMM0, XMM1);
            self.vv(convert, x, Float(XMM1));
            // And the least one the largest one.
            self.vvv(XOR, x, x, Float(XMM0));
        } else {
            self.zero(XMM0);
            // `vmaxps`, which makes 0 of what is not a number.
            self.vvv(float(0x5f, W32), x, x, Float(XMM0));
            // What is above 2^31, or 0.
            self.vvv(float(0x5c, W32), XMM0, x, limit);
            too_large(self, XMM1, XMM0);
            self.vv(convert, XMM0, Float(XMM0));
            self.vvv(XOR, XMM0, XMM0, Float(XMM1));
            self.vvv(max(B4, true), XMM0, XMM0, Const([0; 16]));
            self.vv(convert, x, Float(x));
            self.vvv(add(B4), x, x, Float(XMM0));
        }
    }

    pub fn vector_binary(&mut self, op: VectorBinary, x: FloatReg, y: FloatReg) {
        let code = match op {
            VectorBinary::Add(size) => add(size),
            VectorBinary::Sub(size) => sub(size),
            VectorBinary::Mul(B2) => a(0xd5),
            VectorBinary::Mul(_) => b(0x40),
            VectorBinary::AddSaturated { size, signed } => a(if signed { 0xec } else { 0xdc } + size as u8),
            VectorBinary::SubSaturated { size, signed } => a(if signed { 0xe8 } else { 0xd8 } + size as u8),
            VectorBinary::Min { size, signed } => min(size, signed),
            VectorBinary::Max { size, signed } => max(size, signed),
            VectorBinary::Average(size) => {
                if size == B1 {
                    a(0xe0)
                } else {
                    a(0xe3)
                }
            }
            VectorBinary::Compare(cond, size) => return self.compare_lanes(cond, size, x, y),
            VectorBinary::MulHigh => {
                self.vvv(b(0x0b), x, x, Float(y));
                // Only the least integer times itself is too large.
                self.vvv(equal(B2), XMM0, x, repeat([0, 0x80]));
                self.vvv(XOR, x, x, Float(XMM0));
                return;
            }
            VectorBinary::Dot => a(0xf5),
            VectorBinary::Narrow { from: B2, signed } => {
                if signed {
                    a(0x63)
                } else {
                    a(0x67)
                }
            }
            VectorBinary::Narrow { signed, .. } => {
                if signed {
                    a(0x6b)
                } else {
                    b(0x2b)
                }
            }
            VectorBinary::MulWide { from, signed, high } => {
                self.extend(from, signed, high, XMM0, x);
                self.extend(from, signed, high, XMM1, y);
                let code = match (from, signed) {
                    (B1, _) => a(0xd5),
                    (B2, _) => b(0x40),
                    (_, true) => b(0x28),
                    (_, false) => a(0xf4),
                };
                return self.vvv(code, x, XMM0, Float(XMM1));
            }
            VectorBinary::Swizzle => {
                // The highest bit says that it is 0. This sets it for 16 and more.
                self.vvv(a(0xdc), XMM0, y, repeat([0x70]));
                return self.vvv(SHUFFLE, x, x, Float(XMM0));
            }
            VectorBinary::And => AND,
            VectorBinary::Or => OR,
            VectorBinary::Xor => XOR,
            VectorBinary::AndNot => return self.vvv(NOT_AND, x, y, Float(x)),
            VectorBinary::Float(op, width) => match op {
                FloatBinary::Add => float(0x58, width),
                FloatBinary::Mul => float(0x59, width),
                FloatBinary::Sub => float(0x5c, width),
                FloatBinary::Div => float(0x5e, width),
                FloatBinary::Min | FloatBinary::Max => return self.float_extremes(op, width, x, y),
                FloatBinary::CopySign => unreachable!("vectors have none"),
            },
            VectorBinary::FloatCompare(cond, width) => {
                let (x_, y_, predicate) = match cond {
                    FloatCond::Eq => (x, y, 0),
                    FloatCond::Lt => (x, y, 1),
                    FloatCond::Le => (x, y, 2),
                    FloatCond::Ne => (x, y, 4),
                    FloatCond::Gt => (y, x, 1),
                    FloatCond::Ge => (y, x, 2),
                };
                return self.vvi(float(0xc2, width), x, x_, Float(y_), predicate);
            }
        };
        self.vvv(code, x, x, Float(y));
    }

    fn compare_lanes(&mut self, cond: Cond, size: Size, x: FloatReg, y: FloatReg) {
        match cond {
            Cond::Eq | Cond::Ne => self.vvv(equal(size), x, x, Float(y)),
            Cond::GtS | Cond::LeS => self.vvv(greater(size), x, x, Float(y)),
            Cond::LtS | Cond::GeS => self.vvv(greater(size), x, y, Float(x)),
            // If it is the larger one.
            Cond::GeU | Cond::LtU => {
                self.vvv(max(size, false), XMM0, x, Float(y));
                self.vvv(equal(size), x, x, Float(XMM0));
            }
            Cond::LeU | Cond::GtU => {
                self.vvv(min(size, false), XMM0, x, Float(y));
                self.vvv(equal(size), x, x, Float(XMM0));
            }
        }
        if matches!(cond, Cond::Ne | Cond::LeS | Cond::GeS | Cond::LtU | Cond::GtU) {
            self.invert(x);
        }
    }

    /// `vminps` returns the second one if they are zeros, or not both numbers. So this
    /// does it in both orders.
    fn float_extremes(&mut self, op: FloatBinary, width: Width, x: FloatReg, y: FloatReg) {
        let (choose, or) =
            (float(if op == FloatBinary::Min { 0x5d } else { 0x5f }, width), float(0x56, width));
        self.vvv(choose, XMM0, x, Float(y));
        self.vvv(choose, x, y, Float(x));
        if op == FloatBinary::Min {
            // Negative if one is.
            self.vvv(or, XMM0, XMM0, Float(x));
        } else {
            // They only differ for two zeros, or if one is not a number. -0 minus what differs
            // is 0 then.
            self.vvv(float(0x57, width), x, x, Float(XMM0));
            self.vvv(or, XMM0, XMM0, Float(x));
            self.vvv(float(0x5c, width), XMM0, XMM0, Float(x));
        }
        // The usual one of those that are not numbers.
        self.vvi(float(0xc2, width), x, x, Float(XMM0), 3);
        self.vvv(or, XMM0, XMM0, Float(x));
        let (size, count) = if width == W64 { (B8, 13) } else { (B4, 10) };
        self.shift_by(Shift::RightUnsigned, size, x, x, count);
        self.vvv(NOT_AND, x, x, Float(XMM0));
    }

    pub fn vector_ternary(
        &mut self,
        op: VectorTernary,
        x: FloatReg,
        y: FloatReg,
        z: FloatReg,
    ) -> Result<(), Error> {
        let (opcode, width) = match op {
            VectorTernary::Select => {
                self.vvv(AND, x, x, Float(z));
                self.vvv(NOT_AND, XMM0, z, Float(y));
                self.vvv(OR, x, x, Float(XMM0));
                return Ok(());
            }
            // `vfmadd213`, `vfnmadd213`
            VectorTernary::MulAdd(width) => (0xa8, width),
            VectorTernary::MulSub(width) => (0xac, width),
        };
        if !self.features.fma {
            return Err(Error::Unsupported("multiplying and adding, on this processor".into()));
        }
        self.vex(b(opcode), width == W64, x.0, y.0, Float(z), 0);
        Ok(())
    }

    /// By less than the lanes have bits, and not of bytes. Not to the right with a sign, of
    /// 8 bytes.
    pub(super) fn shift_by(&mut self, op: Shift, size: Size, to: FloatReg, x: FloatReg, count: u8) {
        let number = match op {
            Shift::Left => 6,
            Shift::RightSigned => 4,
            _ => 2,
        };
        self.vex(a(0x70 + size as u8), false, number, to.0, Float(x), 1);
        self.code.push(count);
    }

    pub fn vector_shift(&mut self, op: Shift, size: Size, x: FloatReg, count: Operand) {
        let bits = 8 * size.bytes() as u32;
        let known = if let Imm(count) = count { Some(count as u32 & (bits - 1)) } else { None };
        if known == Some(0) {
            return;
        }
        if known.is_none() {
            self.mov_width(W32, RCX, count);
            self.with_imm(false, 4, Place::Reg(RCX), bits as i32 - 1);
        }
        let shift = |asm: &mut Self, size: Size, x: FloatReg| match known {
            Some(count) => asm.shift_by(op, size, x, x, count as u8),
            None => {
                let first = match op {
                    Shift::Left => 0xf0,
                    Shift::RightSigned => 0xe0,
                    _ => 0xd0,
                };
                asm.vvv(a(first + size as u8), x, x, Float(XMM1));
            }
        };
        let count = |asm: &mut Self| {
            if known.is_none() {
                asm.float_from_bits(XMM1, Operand::Reg(RCX));
            }
        };
        match (size, op) {
            (B1, Shift::RightSigned) => {
                // As the upper halves of twice as many bits.
                if known.is_none() {
                    self.with_imm(false, 0, Place::Reg(RCX), 8);
                }
                count(self);
                self.vvv(UNPACK_HIGH, XMM0, x, Float(x));
                self.vvv(UNPACK_LOW, x, x, Float(x));
                for half in [XMM0, x] {
                    match known {
                        Some(count) => self.shift_by(op, B2, half, half, count as u8 + 8),
                        None => shift(self, B2, half),
                    }
                }
                self.vvv(a(0x63), x, x, Float(XMM0));
            }
            (B1, _) => {
                // What comes from the next byte has to go.
                count(self);
                shift(self, B2, x);
                let mask = |count: u32| if op == Shift::Left { 0xff << count } else { 0xff >> count };
                match known {
                    Some(count) => self.vvv(AND, x, x, repeat([mask(count) as u8])),
                    None => {
                        self.mov(RAX, Imm(0xff));
                        self.shift(op, W32, RAX, Operand::Reg(RAX), Operand::Reg(RCX));
                        self.splat(B1, XMM0, Operand::Reg(RAX));
                        self.vvv(AND, x, x, Float(XMM0));
                    }
                }
            }
            (B8, Shift::RightSigned) => {
                // Without a sign, and then extends where that went.
                let sign = 1u64 << 63;
                let sign = match known {
                    Some(count) => {
                        self.shift_by(Shift::RightUnsigned, B8, x, x, count as u8);
                        repeat((sign >> count).to_le_bytes())
                    }
                    None => {
                        count(self);
                        self.vv(Code(0xf3, 1, 0x6f), XMM0, repeat(sign.to_le_bytes()));
                        for part in [XMM0, x] {
                            self.vvv(a(0xd3), part, part, Float(XMM1));
                        }
                        Float(XMM0)
                    }
                };
                self.vvv(XOR, x, x, sign);
                self.vvv(sub(B8), x, x, sign);
            }
            _ => {
                count(self);
                shift(self, size, x);
            }
        }
    }
}
