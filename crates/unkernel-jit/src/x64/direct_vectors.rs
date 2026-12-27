//! The guest's floats and vectors.
//!
//! `xmm0` and `xmm1` belong to the methods of `Asm`, and `xmm2` to `xmm4` to single
//! instructions. The guest's vector registers that are used the most have the others.
//!
//! **Exceptions** are flags in the guest's `fpsr` that stay. x86 has the same in
//! `mxcsr`: they are cleared on the way in, and added to the guest's on the way out.
//!
//! **Some results are not the same.** Which NaN it is can differ, and x86 looks at what
//! is rounded to decide whether it was too small for a normal number, so that this
//! differs if the result is the smallest one. (Not after a division: with as many bits as
//! both have, none is so close to a power of 2, but not one.) After each operation, the code tests for
//! these, and lets kwemu do it again. The code only runs while the guest rounds to the
//! nearest and does not flush small numbers to 0: that is tested on the way in.

use super::super::vector::{
    AND, Code, NOT_AND, OR, SHUFFLE, Source, UNPACK_HIGH, UNPACK_LOW, XOR, a, add, b, c, equal, greater, max,
    min, repeat, sub, width_of,
};
use super::super::{FloatReg, NONE, Operand, Place, RAX, RCX, RSP, Reg, W32, W64, XMM0, XMM1, cc};
use super::{Carry, Direct, frame, guest_reg, mem, sum};
use crate::direct::decode::vector::{
    Across, Binary, Compare, Crypto, Float, FloatOp, FloatUnary, Int, Long, Permute, Rounding, Second, Sha1,
    Shift, Unary, V, Vector,
};
use crate::direct::decode::{Inst, Test};
use crate::direct::layout;
use crate::ops::Size::{self, B1, B2, B4, B8};
use crate::ops::{self, VectorUnary};
use Source::{Const, Float as Xmm};

const XMM2: FloatReg = FloatReg(2);
const XMM3: FloatReg = FloatReg(3);
const XMM4: FloatReg = FloatReg(4);
pub(super) const GUEST: [FloatReg; 11] = {
    let mut all = [FloatReg(0); 11];
    let mut i = 0;
    while i < all.len() {
        all[i] = FloatReg(5 + i as u8);
        i += 1;
    }
    all
};

/// `vmovq` and `vmovdqu`
const LOW: Code = Code(0xf3, 1, 0x7e);
const LOAD: Code = Code(0xf3, 1, 0x6f);
const STORE: Code = Code(0xf3, 1, 0x7f);

/// `vpshufd`, `vshufps` and `vpclmulqdq`
const WORDS: Code = a(0x70);
const HALVES: Code = Code(NONE, 1, 0xc6);
const CARRYLESS_MUL: Code = c(0x44);

/// Of `vcmpps`. Without `quiet`, NaNs are exceptions.
mod predicate {
    pub const EQUAL: u8 = 0;
    pub const LESS: u8 = 1;
    pub const LESS_EQUAL: u8 = 2;
    pub const UNORDERED: u8 = 3;
    pub const EQUAL_OR_UNORDERED: u8 = 8;
    pub const GREATER_EQUAL: u8 = 13;
    pub const GREATER: u8 = 14;
    pub const QUIET_NOT_LESS: u8 = 0x15;
    pub const QUIET_NOT_GREATER: u8 = 0x1a;
}

/// The host's flags, after comparing floats: the instruction that did, and whether it
/// has the operands the other way around.
#[derive(Clone, Copy)]
pub(super) struct Compared {
    index: usize,
    swapped: bool,
}

/// What the flags are after `ucomisd`, by `ah` after `lahf`: what the frame has.
pub(super) fn flag_tables() -> Vec<u8> {
    let mut table = Vec::new();
    for swapped in [false, true] {
        for ah in 0..TABLE as u32 {
            // The overflow, and then N, Z and C.
            let frame: u16 = match (ah & 0x40 != 0, ah & 4 != 0, (ah & 1 != 0) != swapped) {
                (_, true, _) => 0x0101,
                (true, ..) => 0x4100,
                (_, _, true) => 0x8000,
                _ => 0x0100,
            };
            table.extend(frame.to_le_bytes());
        }
    }
    table
}
const TABLE: usize = 0x48;

/// How a condition follows from `ucomisd`: whether that has to have the operands the other
/// way around, and the host's condition. None says enough about being equal.
fn after_compare(cond: u8) -> Option<(bool, u8)> {
    Some(match cond {
        // Not less.
        2 | 5 => (true, cc::BE),
        3 | 4 => (true, cc::A),
        6 => (false, cc::P),
        7 => (false, cc::NP),
        8 => (true, cc::B),
        9 => (true, cc::AE),
        10 => (false, cc::AE),
        11 => (false, cc::B),
        12 => (false, cc::A),
        13 => (false, cc::BE),
        _ => return None,
    })
}

fn bytes_of(double: bool) -> u8 {
    if double { 8 } else { 4 }
}

fn wider(size: Size) -> Size {
    match size {
        B1 => B2,
        B2 => B4,
        _ => B8,
    }
}

/// A lane of this size with this value, for all.
fn lanes(size: Size, value: u64) -> Source {
    let bytes = value.to_le_bytes();
    Const(std::array::from_fn(|i| bytes[i % size.bytes() as usize]))
}

/// Only the lowest `bytes`.
fn lowest(bytes: usize) -> Source {
    Const(std::array::from_fn(|i| if i < bytes { 0xff } else { 0 }))
}

/// Of one float, or of vectors.
fn arithmetic(opcode: u8, double: bool, scalar: bool) -> Code {
    let prefix = match (double, scalar) {
        (false, false) => NONE,
        (true, false) => 0x66,
        (false, true) => 0xf3,
        (true, true) => 0xf2,
    };
    Code(prefix, 1, opcode)
}

fn sign(double: bool) -> u64 {
    if double { 1 << 63 } else { 1 << 31 }
}

fn smallest(double: bool) -> u64 {
    if double { f64::MIN_POSITIVE.to_bits() } else { f32::MIN_POSITIVE.to_bits().into() }
}

fn float_bits(double: bool, value: f64) -> u64 {
    if double { value.to_bits() } else { (value as f32).to_bits().into() }
}

/// What is `bytes` after it.
fn after(place: Place, bytes: i32) -> Place {
    let Place::Mem { base, index, scale, offset } = place else { unreachable!() };
    Place::Mem { base, index, scale, offset: offset + bytes }
}

impl Direct<'_> {
    // Registers.

    fn vector_mem(reg: V) -> Place {
        guest_reg(layout::regs::VECTORS + i32::from(reg) * 16)
    }

    fn vector_place(&self, reg: V) -> Source {
        match self.vectors[reg as usize & 31] {
            Some(host) => Xmm(host),
            None => Source::Place(Self::vector_mem(reg)),
        }
    }

    /// Puts it in `to`.
    fn move_vector(&mut self, to: FloatReg, from: Source) {
        match from {
            Xmm(from) => self.asm.float_mov(to, from),
            from => self.asm.vv(LOAD, to, from),
        }
    }

    /// The register that it is in, or `scratch`.
    fn vector(&mut self, reg: V, scratch: FloatReg) -> FloatReg {
        match self.vector_place(reg) {
            Xmm(host) => host,
            from => {
                self.asm.vv(LOAD, scratch, from);
                scratch
            }
        }
    }

    /// `to = from`, but 0 after 4 or 8 bytes.
    fn lower(&mut self, to: FloatReg, from: Source, bytes: u8) {
        match from {
            _ if bytes == 8 => self.asm.vv(LOW, to, from),
            // `vinsertps`, `vmovd`
            Xmm(x) => self.asm.vvi(c(0x21), to, x, from, 0x0e),
            _ => self.asm.vv(a(0x6e), to, from),
        }
    }

    /// The register that it is in, or `scratch`, with nothing after `bytes`.
    fn only(&mut self, reg: V, scratch: FloatReg, bytes: u8) -> FloatReg {
        match self.vector_place(reg) {
            Xmm(host) if self.known[reg as usize & 31] <= bytes => host,
            from if bytes == 16 => {
                self.asm.vv(LOAD, scratch, from);
                scratch
            }
            from => {
                self.lower(scratch, from, bytes);
                scratch
            }
        }
    }

    /// The same, but there may be something after it: then the second is `false`.
    fn scalar(&mut self, reg: V, scratch: FloatReg, double: bool) -> (FloatReg, bool) {
        let bytes = bytes_of(double);
        match self.vector_place(reg) {
            Xmm(host) => (host, self.known[reg as usize & 31] <= bytes),
            from => {
                self.lower(scratch, from, bytes);
                (scratch, true)
            }
        }
    }

    /// Where to compute what is for `rd`, if that takes one instruction.
    fn vector_to(&self, rd: V) -> FloatReg {
        self.vectors[rd as usize & 31].unwrap_or(XMM2)
    }

    /// The same if the operands may still be needed after it.
    fn vector_apart(&self, rd: V, operands: &[V]) -> FloatReg {
        if operands.contains(&rd) { XMM2 } else { self.vector_to(rd) }
    }

    /// Writes the lowest `bytes`, and 0 after them. `clean` says that `from` has that.
    fn write_vector(&mut self, rd: V, from: FloatReg, bytes: u8, clean: bool) {
        let clean = clean || bytes == 16;
        self.known[rd as usize & 31] = bytes;
        match (self.vectors[rd as usize & 31], clean) {
            (Some(host), true) => self.asm.float_mov(host, from),
            (Some(host), false) => self.lower(host, Xmm(from), bytes),
            (None, true) => self.asm.vv(STORE, from, Source::Place(Self::vector_mem(rd))),
            (None, false) => {
                self.lower(XMM0, Xmm(from), bytes);
                self.asm.vv(STORE, XMM0, Source::Place(Self::vector_mem(rd)));
            }
        }
    }

    fn write_lanes(&mut self, rd: V, from: FloatReg, full: bool) {
        self.write_vector(rd, from, if full { 16 } else { 8 }, false);
    }

    pub(super) fn load_vectors(&mut self) {
        for (reg, host) in self.vectors.into_iter().enumerate() {
            if let Some(host) = host {
                self.asm.vv(LOAD, host, Source::Place(Self::vector_mem(reg as V)));
            }
        }
        if self.floats {
            // `ldmxcsr`: no exceptions so far.
            self.asm.op(NONE, false, 0x0fae, 2, mem(RSP, frame::MXCSR + self.deeper), false);
        }
    }

    /// Changes `r8` and `r9`.
    pub(super) fn store_vectors(&mut self) {
        for (reg, host) in self.vectors.into_iter().enumerate() {
            if let Some(host) = host
                && self.vectors_written >> reg & 1 != 0
            {
                self.asm.vv(STORE, host, Source::Place(Self::vector_mem(reg as V)));
            }
        }
        if self.floats {
            // From IE, DE, ZE, OE, UE and PE to all of them but the second.
            let (r8, r9) = (Reg(8), Reg(9));
            let there = mem(RSP, frame::TEMP + self.deeper);
            self.asm.op(NONE, false, 0x0fae, 3, there, false); // stmxcsr
            self.asm.load32(r8, there);
            self.asm.lea(false, r9, Place::Mem { base: r8, index: None, scale: 1, offset: 0 });
            self.asm.shift_imm(false, 5, r9, 1);
            self.asm.with_imm(false, super::AND, Place::Reg(r8), 1);
            self.asm.with_imm(false, super::AND, Place::Reg(r9), 0x1e);
            self.asm.arith(false, super::OR, r8, Place::Reg(r9));
            // `or [...], r8d`
            self.asm.op(NONE, false, 0x09, r8.0, guest_reg(layout::regs::FPSR), false);
        }
    }

    // What x86 does in another way.

    /// If the condition holds, kwemu does the instruction.
    fn slow_if(&mut self, condition: u8) {
        let label = match self.slow {
            Some(label) => label,
            None => *self.slow.insert(self.asm.label()),
        };
        self.asm.jump_on(condition, label);
    }

    fn compare_scalars(&mut self, double: bool, signal: bool, x: FloatReg, y: Source) {
        let opcode = if signal { 0x2f } else { 0x2e };
        self.asm.vv(arithmetic(opcode, double, false), x, y);
    }

    /// Whether this float may be another one on Arm. `tiny` says that it can have been
    /// rounded to the smallest normal number.
    fn check(&mut self, double: bool, tiny: bool, x: FloatReg) {
        if tiny {
            let size = if double { B8 } else { B4 };
            self.asm.vvv(AND, XMM0, x, lanes(size, sign(double) - 1));
            self.compare_scalars(double, false, XMM0, lanes(size, smallest(double)));
            // Also if it is not a number.
            self.slow_if(cc::E);
        } else {
            self.compare_scalars(double, false, x, Xmm(x));
            self.slow_if(cc::P);
        }
    }

    /// Goes on if no lane of `xmm0` has its sign set.
    fn slow_if_any(&mut self, size: Size) {
        self.asm.vv(b(if size == B8 { 0x0f } else { 0x0e }), XMM0, Xmm(XMM0)); // vtestps
        self.slow_if(cc::NE);
    }

    fn check_lanes(&mut self, size: Size, tiny: bool, x: FloatReg) {
        let double = size == B8;
        let compare = arithmetic(0xc2, double, false);
        if tiny {
            self.asm.vvv(AND, XMM0, x, lanes(size, sign(double) - 1));
            let least = lanes(size, smallest(double));
            self.asm.vvi(compare, XMM0, XMM0, least, predicate::EQUAL_OR_UNORDERED);
        } else {
            self.asm.vvi(compare, XMM0, x, Xmm(x), predicate::UNORDERED);
        }
        self.slow_if_any(size);
    }

    // Floats.

    /// `to = x op y`, and checks it. `x` and `y` stay, unless `to` is one of them.
    fn float_op(&mut self, op: FloatOp, double: bool, to: FloatReg, x: FloatReg, y: Source) {
        let (opcode, tiny) = match op {
            FloatOp::Add => (0x58, false),
            FloatOp::Sub => (0x5c, false),
            FloatOp::Mul | FloatOp::MulNeg => (0x59, true),
            FloatOp::Div => (0x5e, false),
            FloatOp::Max | FloatOp::Min => {
                self.compare_scalars(double, false, x, y);
                self.slow_if(cc::P);
                let y = match y {
                    Xmm(y) => y,
                    y => {
                        self.lower(XMM4, y, bytes_of(double));
                        XMM4
                    }
                };
                return self.extremes(op, double, true, to, x, y);
            }
        };
        self.asm.vvv(arithmetic(opcode, double, true), to, x, y);
        self.check(double, tiny, to);
        if op == FloatOp::MulNeg {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&sign(double).to_le_bytes());
            self.asm.vvv(XOR, to, to, Const(bytes));
        }
    }

    /// x86 returns the second one if both are zeros, so this does it in both orders. They
    /// are all numbers.
    fn extremes(&mut self, op: FloatOp, double: bool, scalar: bool, to: FloatReg, x: FloatReg, y: FloatReg) {
        let (opcode, join) = if op == FloatOp::Min { (0x5d, OR) } else { (0x5f, AND) };
        let code = arithmetic(opcode, double, scalar);
        self.asm.vvv(code, XMM0, y, Xmm(x));
        self.asm.vvv(code, to, x, Xmm(y));
        self.asm.vvv(join, to, to, Xmm(XMM0));
    }

    pub(super) fn floats(&mut self, inst: Float) {
        match inst {
            Float::Unary { op, double, rd, rn } => self.float_unary(op, double, rd, rn),
            Float::Binary { op, double, rd, rn, rm } => {
                self.clobber();
                let (x, clean) = self.scalar(rn, XMM3, double);
                let y = self.vector_place(rm);
                let to = self.vector_apart(rd, &[rn, rm]);
                self.float_op(op, double, to, x, y);
                // What is after it comes from `x`, but these also use `y`.
                let clean = clean && !matches!(op, FloatOp::Max | FloatOp::Min);
                self.write_vector(rd, to, bytes_of(double), clean);
            }
            Float::MulAdd { double, negate_product, negate_ra, rd, rn, rm, ra } => {
                self.clobber();
                let (sum, clean) = self.scalar(ra, XMM2, double);
                self.asm.float_mov(XMM2, sum);
                let (x, _) = self.scalar(rn, XMM3, double);
                let y = self.vector_place(rm);
                // `vfmadd231sd` and its like
                let opcode = match (negate_product, negate_ra) {
                    (false, false) => 0xb9,
                    (false, true) => 0xbb,
                    (true, false) => 0xbd,
                    (true, true) => 0xbf,
                };
                self.asm.vex(b(opcode), double, XMM2.0, x.0, y, 0);
                self.check(double, true, XMM2);
                self.write_vector(rd, XMM2, bytes_of(double), clean);
            }
            Float::Compare { double, signal, rn, rm } => {
                let next = self.blocks[self.member].code.get(self.index + 1).map(|at| at.inst);
                let cond = match next {
                    Some(Inst::BranchIf { test: Test::Cond(cond), .. } | Inst::Select { cond, .. }) => cond,
                    Some(Inst::Floats(Float::Select { cond, .. })) => cond,
                    _ => 14,
                };
                let swapped = after_compare(cond).is_some_and(|(swapped, _)| swapped);
                self.compare_floats(double, signal, swapped, rn, rm);
                // Whether something else uses them.
                let block = &self.blocks[self.member];
                if cond >= 14
                    || after_compare(cond).is_none()
                    || next.is_some_and(|inst| inst.can_leave())
                    || block.needs_flags(self.index + 2)
                {
                    self.save_compared(swapped);
                }
                self.host = None;
                self.saved = true;
                self.compared = Some(Compared { index: self.index, swapped });
            }
            Float::CompareIf { double, signal, rn, rm, flags, cond } => {
                let [other, done] = [(); 2].map(|()| self.asm.label());
                if cond < 14 {
                    let code = self.condition(cond);
                    self.asm.jump_on(code ^ 1, other);
                }
                self.saved_carry = None;
                self.compare_floats(double, signal, false, rn, Some(rm));
                self.save_compared(false);
                if cond < 14 {
                    self.asm.jump(done);
                    self.asm.bind(other);
                    let high = (flags >> 2) << 6 | flags >> 1 & 1;
                    let value = i32::from(flags & 1) | i32::from(high) << 8;
                    self.asm.store_imm(false, mem(RSP, frame::FLAGS), value);
                    self.asm.bind(done);
                }
                self.host = None;
                self.saved = true;
            }
            Float::Select { double, rd, rn, rm, cond } => {
                if cond >= 14 {
                    let (x, clean) = self.scalar(rn, XMM2, double);
                    return self.write_vector(rd, x, bytes_of(double), clean);
                }
                let code = self.condition(cond);
                for (to, reg) in [(RAX, rm), (RCX, rn)] {
                    match self.vector_place(reg) {
                        Source::Place(place) => self.asm.copy(double, to, place),
                        Xmm(x) => self.asm.float_to_bits(if double { W64 } else { W32 }, to, x),
                        Const(_) => unreachable!(),
                    }
                }
                self.asm.op(NONE, true, 0x0f40 | u32::from(code), RAX.0, Place::Reg(RCX), false);
                self.asm.float_from_bits(XMM2, Operand::Reg(RAX));
                self.write_vector(rd, XMM2, bytes_of(double), true);
            }
            Float::FromInt { double, wide, signed, rd, rn } => {
                self.clobber();
                let from = match rn {
                    Int::Reg(rn) => self.read(rn, RAX),
                    Int::Vector(rn) => {
                        let (x, _) = self.scalar(rn, XMM2, wide);
                        self.asm.float_to_bits(if wide { W64 } else { W32 }, RAX, x);
                        RAX
                    }
                };
                let from = match (signed, wide) {
                    (true, _) => from,
                    (false, false) => {
                        self.asm.copy(false, RCX, Place::Reg(from));
                        RCX
                    }
                    (false, true) => {
                        self.asm.test(true, from);
                        self.slow_if(cc::S);
                        from
                    }
                };
                self.asm.zero(XMM0);
                let to = self.vector_to(rd);
                let from = Source::Place(Place::Reg(from));
                self.asm.vex(arithmetic(0x2a, double, true), wide || !signed, to.0, XMM0.0, from, 0);
                self.write_vector(rd, to, bytes_of(double), true);
            }
            Float::ToInt { double, wide, signed, rounding, rd, rn } => {
                self.clobber();
                self.float_to_int(double, wide, signed, rounding, rn);
                match rd {
                    Int::Reg(rd) => self.write(rd, RAX),
                    Int::Vector(rd) => {
                        self.asm.float_from_bits(XMM2, Operand::Reg(RAX));
                        self.write_vector(rd, XMM2, bytes_of(wide), true);
                    }
                }
            }
        }
    }

    fn float_unary(&mut self, op: FloatUnary, double: bool, rd: V, rn: V) {
        let bytes = bytes_of(double);
        if op == FloatUnary::Move {
            let (x, clean) = self.scalar(rn, XMM2, double);
            return self.write_vector(rd, x, bytes, clean);
        }
        if !matches!(op, FloatUnary::Abs | FloatUnary::Neg) {
            self.clobber();
        }
        let (x, clean) = self.scalar(rn, XMM3, double);
        let to = self.vector_apart(rd, &[rn]);
        let mut mask = [0; 16];
        mask[..8].copy_from_slice(&sign(double).to_le_bytes());
        match op {
            FloatUnary::Move => {}
            FloatUnary::Abs => {
                mask[..8].copy_from_slice(&(sign(double) - 1).to_le_bytes());
                self.asm.vvv(AND, to, x, Const(mask));
                return self.write_vector(rd, to, bytes, true);
            }
            FloatUnary::Neg => self.asm.vvv(XOR, to, x, Const(mask)),
            FloatUnary::Sqrt => {
                self.asm.vvv(arithmetic(0x51, double, true), to, x, Xmm(x));
                self.check(double, false, to);
            }
            FloatUnary::Round(rounding, exact) => {
                self.round_one(double, rounding, exact, to, x);
                self.check(double, false, to);
            }
            FloatUnary::Convert => {
                let code = arithmetic(0x5a, double, true);
                if double {
                    self.asm.zero(XMM0);
                    self.asm.vvv(code, to, XMM0, Xmm(x));
                } else {
                    self.asm.vvv(code, to, x, Xmm(x));
                }
                self.check(!double, double, to);
                return self.write_vector(rd, to, bytes_of(!double), clean || double);
            }
        }
        self.write_vector(rd, to, bytes, clean);
    }

    /// `vroundsd`. With `exact`, it is an exception if the result is not. `to` is not `x`.
    fn round_one(&mut self, double: bool, rounding: Rounding, exact: bool, to: FloatReg, x: FloatReg) {
        if rounding == Rounding::Away && !exact {
            return self.round_away(double, true, to, x);
        }
        let how = rounding as u8 & 3 | if exact { 0 } else { 8 };
        self.asm.vvi(c(if double { 0x0b } else { 0x0a }), to, x, Xmm(x), how);
    }

    /// To the nearest, and away from 0 if it is halfway. x86 has no such thing. Nothing
    /// here is an exception, as all of it is exact.
    fn round_away(&mut self, double: bool, scalar: bool, to: FloatReg, x: FloatReg) {
        let size = if double { B8 } else { B4 };
        let code = |opcode| arithmetic(opcode, double, scalar);
        let float = |value| lanes(size, float_bits(double, value));
        // Those that are so large are integers, or not even numbers.
        let large = float(if double { 2f64.powi(52) } else { 2f64.powi(23) });
        self.asm.vvv(AND, XMM0, x, lanes(size, sign(double) - 1));
        if scalar {
            self.compare_scalars(double, false, XMM0, large);
            self.slow_if(cc::AE);
            self.slow_if(cc::P);
            self.round_one(double, Rounding::Zero, false, to, x);
        } else {
            self.asm.vvi(code(0xc2), XMM0, XMM0, large, predicate::QUIET_NOT_LESS);
            self.slow_if_any(size);
            self.round(double, Rounding::Zero, false, to, x);
        }
        // 1 with the sign of `x` if at least a half is gone, and otherwise 0 with that.
        self.asm.vvv(code(0x5c), XMM0, x, Xmm(to));
        self.asm.vvv(AND, XMM0, XMM0, lanes(size, sign(double) - 1));
        self.asm.vvi(code(0xc2), XMM0, XMM0, float(0.5), predicate::GREATER_EQUAL);
        self.asm.vvv(AND, XMM0, XMM0, float(1.0));
        self.asm.vvv(AND, XMM1, x, lanes(size, sign(double)));
        self.asm.vvv(OR, XMM0, XMM0, Xmm(XMM1));
        self.asm.vvv(code(0x58), to, to, Xmm(XMM0));
    }

    /// To `rax`.
    fn float_to_int(&mut self, double: bool, wide: bool, signed: bool, rounding: Rounding, rn: V) {
        let (x, _) = self.scalar(rn, XMM3, double);
        let size = if double { B8 } else { B4 };
        let mut rounded = x;
        if rounding != Rounding::Zero {
            rounded = XMM2;
            self.round_one(double, rounding, false, XMM2, x);
        }
        if !signed {
            // One of these is an exception, but only one.
            let limit = if wide { 2f64.powi(63) } else { 2f64.powi(32) };
            self.asm.vv(LOAD, XMM0, lanes(size, float_bits(double, limit)));
            self.compare_scalars(double, false, XMM0, Xmm(rounded));
            self.slow_if(cc::BE);
            self.compare_scalars(double, false, rounded, lanes(size, float_bits(double, -1.0)));
            self.slow_if(cc::BE);
        }
        self.truncate(double, wide || !signed, RAX, rounded);
        if signed {
            // Only the least one minus 1 overflows. It is what does not fit.
            self.asm.with_imm(wide, super::CMP, Place::Reg(RAX), 1);
            self.slow_if(cc::O);
        }
        if rounding != Rounding::Zero {
            // For the exception.
            self.round_one(double, rounding, true, XMM0, x);
        }
    }

    /// `vcvttsd2si`
    fn truncate(&mut self, double: bool, wide: bool, to: Reg, x: FloatReg) {
        self.asm.vex(arithmetic(0x2c, double, true), wide, to.0, 0, Xmm(x), 0);
    }

    fn compare_floats(&mut self, double: bool, signal: bool, swapped: bool, rn: V, rm: Option<V>) {
        let (x, _) = self.scalar(rn, XMM3, double);
        let y = match rm {
            Some(rm) => self.vector_place(rm),
            None => {
                self.asm.zero(XMM0);
                Xmm(XMM0)
            }
        };
        if !swapped {
            return self.compare_scalars(double, signal, x, y);
        }
        let y = match y {
            Xmm(y) => y,
            y => {
                self.lower(XMM4, y, bytes_of(double));
                XMM4
            }
        };
        self.compare_scalars(double, signal, y, Xmm(x));
    }

    /// Saves the guest's flags after a comparison, and does not change the host's.
    fn save_compared(&mut self, swapped: bool) {
        self.asm.code.push(0x9f); // lahf
        self.asm.code.extend([0x0f, 0xb6, 0xc4]); // movzx eax, ah
        let table = self.shared.tables + if swapped { 2 * TABLE } else { 0 };
        self.asm.constant(RCX, table as u64);
        self.asm.op(NONE, false, 0x0fb7, RAX.0, sum(RCX, RAX, 2, 0), false);
        self.asm.op(0x66, false, 0x89, RAX.0, mem(RSP, frame::FLAGS), false);
        if self.saved_carry != Some(Carry::Same) {
            self.asm.op(NONE, false, 0xc6, 0, mem(RSP, frame::FLAGS + 2), false);
            self.asm.code.push(0);
        }
        self.saved_carry = Some(Carry::Same);
    }

    /// The host's condition for one of the guest's, if the instruction before compared
    /// floats, and that is enough.
    pub(super) fn compared_condition(&self, cond: u8) -> Option<u8> {
        let compared = self.compared.filter(|c| c.index + 1 == self.index)?;
        let (swapped, code) = after_compare(cond)?;
        (swapped == compared.swapped || cond >> 1 == 3).then_some(code)
    }

    /// Whether the flags are still those of comparing floats, for `eq` and `ne`.
    pub(super) fn compared_equal(&self, cond: u8) -> bool {
        cond < 2 && self.compared.is_some_and(|c| c.index + 1 == self.index)
    }

    // Vectors.

    /// The lane of `reg`, in all lanes of `to`.
    fn repeat_lane(&mut self, size: Size, to: FloatReg, reg: V, lane: u8) {
        if let Source::Place(Place::Mem { base, index, scale, offset }) = self.vector_place(reg) {
            let offset = offset + i32::from(lane) * size.bytes() as i32;
            return self.asm.broadcast(size, to, Source::Place(Place::Mem { base, index, scale, offset }));
        }
        let x = self.vector(reg, to);
        match (size, lane) {
            (_, 0) => self.asm.broadcast(size, to, Xmm(x)),
            (B8, _) => self.asm.vvv(a(0x6d), to, x, Xmm(x)),
            (B4, _) => self.shuffle_words(to, x, lane * 0x55),
            _ => {
                self.bytes_down(to, x, lane * size.bytes() as u8);
                self.asm.broadcast(size, to, Xmm(to));
            }
        }
    }

    /// `vpshufd`
    fn shuffle_words(&mut self, to: FloatReg, x: FloatReg, places: u8) {
        self.asm.vex(a(0x70), false, to.0, 0, Xmm(x), 1);
        self.asm.code.push(places);
    }

    /// `vpsrldq`
    fn bytes_down(&mut self, to: FloatReg, x: FloatReg, count: u8) {
        self.asm.vex(a(0x73), false, 3, to.0, Xmm(x), 1);
        self.asm.code.push(count);
    }

    fn shift_lanes(&mut self, op: ops::Shift, size: Size, to: FloatReg, x: FloatReg, count: u8) {
        if count == 0 {
            return self.asm.float_mov(to, x);
        }
        if size == B1 || (size == B8 && op == ops::Shift::RightSigned) {
            self.asm.float_mov(XMM2, x);
            self.asm.vector_shift(op, size, XMM2, Operand::Imm(count.into()));
            return self.asm.float_mov(to, XMM2);
        }
        self.asm.shift_by(op, size, to, x, count);
    }

    /// `to = !x`
    fn not(&mut self, to: FloatReg, x: FloatReg) {
        self.asm.vvv(XOR, to, x, repeat([0xff]));
    }

    /// The operand in a register.
    fn second(&mut self, size: Size, y: Second, scratch: FloatReg) -> FloatReg {
        match y {
            Second::Vector(r) => self.vector(r, scratch),
            Second::Lane(r, lane) => {
                self.repeat_lane(size, scratch, r, lane);
                scratch
            }
        }
    }

    /// Where the operand is.
    fn second_place(&mut self, size: Size, y: Second, scratch: FloatReg) -> Source {
        match y {
            Second::Vector(r) => self.vector_place(r),
            y => Xmm(self.second(size, y, scratch)),
        }
    }

    /// The lanes with even numbers of both in `xmm3`, and the odd ones in `xmm4`.
    fn split_pairs(&mut self, size: Size, full: bool, rn: V, rm: V) {
        let (mut x, mut y) = (self.vector(rn, XMM3), self.vector(rm, XMM4));
        if !full {
            self.asm.vvv(a(0x6c), XMM3, x, Xmm(y)); // vpunpcklqdq
            (x, y) = (XMM3, XMM3);
        }
        match size {
            B8 => {
                self.asm.vvv(a(0x6c), XMM2, x, Xmm(y));
                self.asm.vvv(a(0x6d), XMM4, x, Xmm(y));
            }
            B4 => {
                let shuffle = Code(NONE, 1, 0xc6);
                self.asm.vvi(shuffle, XMM2, x, Xmm(y), 0x88);
                self.asm.vvi(shuffle, XMM4, x, Xmm(y), 0xdd);
            }
            _ => {
                // Makes the others 0, so that these can be packed: `vpackuswb`, `vpackusdw`.
                let (mask, code) = if size == B1 {
                    (repeat([0xff, 0]), a(0x67))
                } else {
                    (repeat([0xff, 0xff, 0, 0]), b(0x2b))
                };
                self.asm.vvv(AND, XMM0, x, mask);
                self.asm.vvv(AND, XMM1, y, mask);
                self.asm.vvv(code, XMM2, XMM0, Xmm(XMM1));
                let bits = 8 * size.bytes() as u8;
                self.asm.shift_by(ops::Shift::RightUnsigned, wider(size), XMM0, x, bits);
                self.asm.shift_by(ops::Shift::RightUnsigned, wider(size), XMM1, y, bits);
                self.asm.vvv(code, XMM4, XMM0, Xmm(XMM1));
            }
        }
        self.asm.float_mov(XMM3, XMM2);
    }

    #[allow(clippy::too_many_arguments)]
    fn binary(
        &mut self,
        op: Binary,
        size: Size,
        full: bool,
        pairs: bool,
        accumulate: Option<bool>,
        rd: V,
        rn: V,
        y: Second,
    ) {
        if matches!(
            op,
            Binary::Float(_)
                | Binary::FloatDifference
                | Binary::FloatMulAdd { .. }
                | Binary::FloatCompare { .. }
        ) {
            return self.float_binary(op, size, full, pairs, rd, rn, y);
        }
        let (x, y) = if pairs {
            let Second::Vector(rm) = y else { unreachable!("pairs of a lane") };
            self.split_pairs(size, full, rn, rm);
            (XMM3, Xmm(XMM4))
        } else {
            let y = self.second_place(size, y, XMM4);
            (self.vector(rn, XMM3), y)
        };
        if let Some(subtract) = accumulate {
            self.lanes_op(op, size, XMM2, x, y, rd);
            let old = self.vector(rd, XMM3);
            let to = self.vector_to(rd);
            self.asm.vvv(if subtract { sub(size) } else { add(size) }, to, old, Xmm(XMM2));
            return self.write_lanes(rd, to, full);
        }
        // Most take one instruction. All others only write their result at the end, or
        // to `xmm2`.
        let to = self.vector_to(rd);
        self.lanes_op(op, size, to, x, y, rd);
        self.write_lanes(rd, to, full);
    }

    /// `to = x op y`. `to` can be one of them, or `rd`, and is only written when they are
    /// not needed any more.
    fn lanes_op(&mut self, op: Binary, size: Size, to: FloatReg, x: FloatReg, y: Source, rd: V) {
        // In a register, for those that need it there.
        let in_register = |this: &mut Self| match y {
            Xmm(y) => y,
            y => {
                this.asm.vv(LOAD, XMM4, y);
                XMM4
            }
        };
        let code = match op {
            Binary::Add => add(size),
            Binary::Sub => sub(size),
            Binary::Mul if size == B1 => {
                let y = in_register(self);
                // The bytes with odd numbers, and then the others.
                self.asm.shift_by(ops::Shift::RightUnsigned, B2, XMM0, x, 8);
                self.asm.shift_by(ops::Shift::RightUnsigned, B2, XMM1, y, 8);
                self.asm.vvv(a(0xd5), XMM0, XMM0, Xmm(XMM1));
                self.asm.shift_by(ops::Shift::Left, B2, XMM0, XMM0, 8);
                self.asm.vvv(a(0xd5), XMM1, x, Xmm(y));
                self.asm.vvv(AND, XMM1, XMM1, repeat([0xff, 0]));
                return self.asm.vvv(OR, to, XMM0, Xmm(XMM1));
            }
            Binary::Mul if size == B2 => a(0xd5),
            Binary::Mul => b(0x40),
            Binary::Equal => equal(size),
            Binary::Test => {
                self.asm.vvv(AND, XMM1, x, y);
                self.asm.zero(XMM0);
                self.asm.vvv(equal(size), XMM1, XMM1, Xmm(XMM0));
                return self.not(to, XMM1);
            }
            Binary::Greater { signed: true } => greater(size),
            Binary::GreaterEqual { signed: true } => {
                let y = in_register(self);
                self.asm.vvv(greater(size), XMM1, y, Xmm(x));
                return self.not(to, XMM1);
            }
            Binary::Greater { .. } | Binary::GreaterEqual { .. } => {
                let inclusive = matches!(op, Binary::GreaterEqual { .. });
                if size == B8 {
                    // With the sign inverted, they are in the order of those with one.
                    let flip = lanes(B8, 1 << 63);
                    self.asm.vv(LOAD, XMM1, flip);
                    self.asm.vvv(XOR, XMM0, XMM1, y);
                    self.asm.vvv(XOR, XMM1, XMM1, Xmm(x));
                    if inclusive {
                        self.asm.vvv(greater(B8), XMM1, XMM0, Xmm(XMM1));
                        return self.not(to, XMM1);
                    }
                    return self.asm.vvv(greater(B8), to, XMM1, Xmm(XMM0));
                }
                // If it is the larger one, or not the smaller one.
                let choose = if inclusive { max(size, false) } else { min(size, false) };
                self.asm.vvv(choose, XMM1, x, y);
                if inclusive {
                    return self.asm.vvv(equal(size), to, XMM1, Xmm(x));
                }
                self.asm.vvv(equal(size), XMM1, XMM1, Xmm(x));
                return self.not(to, XMM1);
            }
            Binary::Max { signed } => max(size, signed),
            Binary::Min { signed } => min(size, signed),
            Binary::Difference { signed } => {
                self.asm.vvv(max(size, signed), XMM0, x, y);
                self.asm.vvv(min(size, signed), XMM1, x, y);
                return self.asm.vvv(sub(size), to, XMM0, Xmm(XMM1));
            }
            Binary::Average => a(if size == B1 { 0xe0 } else { 0xe3 }),
            Binary::ShiftBy { signed } => return self.shift_by_lanes(size, signed, to, x, y),
            Binary::And => AND,
            Binary::Or => OR,
            Binary::Xor => XOR,
            Binary::AndNot => {
                let y = in_register(self);
                return self.asm.vvv(NOT_AND, to, y, Xmm(x));
            }
            Binary::OrNot => {
                let y = in_register(self);
                self.not(XMM1, y);
                return self.asm.vvv(OR, to, x, Xmm(XMM1));
            }
            Binary::Select | Binary::InsertIf | Binary::InsertUnless => {
                let y = in_register(self);
                let old = self.vector(rd, XMM2);
                // What decides, and what there is if that is 1, or 0.
                let (mask, one, zero) = match op {
                    Binary::Select => (old, x, y),
                    Binary::InsertIf => (y, x, old),
                    _ => (y, old, x),
                };
                self.asm.vvv(AND, XMM0, mask, Xmm(one));
                self.asm.vvv(NOT_AND, XMM1, mask, Xmm(zero));
                return self.asm.vvv(OR, to, XMM0, Xmm(XMM1));
            }
            Binary::Float(_)
            | Binary::FloatDifference
            | Binary::FloatMulAdd { .. }
            | Binary::FloatCompare { .. } => unreachable!("floats"),
        };
        self.asm.vvv(code, to, x, y);
    }

    /// `ushl`, `sshl`, of 4 bytes, or 8 without a sign.
    fn shift_by_lanes(&mut self, size: Size, signed: bool, to: FloatReg, x: FloatReg, y: Source) {
        let wide = size == B8;
        let byte = lanes(size, 0xff);
        // x86 makes 0 of too large counts, and a negative one is that.
        self.asm.zero(XMM0);
        self.asm.vvv(sub(size), XMM0, XMM0, y);
        self.asm.vvv(AND, XMM0, XMM0, byte);
        let right = if signed { 0x46 } else { 0x45 };
        self.asm.vex(b(right), wide, XMM0.0, x.0, Xmm(XMM0), 0);
        self.asm.vv(LOAD, XMM1, byte);
        self.asm.vvv(AND, XMM1, XMM1, y);
        self.asm.vex(b(0x47), wide, 1, x.0, Xmm(XMM1), 0);
        if !signed {
            return self.asm.vvv(OR, to, XMM0, Xmm(XMM1));
        }
        // But not with a sign: `vblendvps`.
        self.move_vector(XMM4, y);
        self.asm.shift_by(ops::Shift::Left, B4, XMM4, XMM4, 24);
        self.asm.vvi(c(0x4a), to, XMM1, Xmm(XMM0), XMM4.0 << 4);
    }

    #[allow(clippy::too_many_arguments)]
    fn float_binary(&mut self, op: Binary, size: Size, full: bool, pairs: bool, rd: V, rn: V, y: Second) {
        self.clobber();
        let double = size == B8;
        let bytes = if full { 16 } else { 8 };
        // Without something in the upper half that has exceptions.
        let (mut x, mut z) = if pairs {
            let Second::Vector(rm) = y else { unreachable!("pairs of a lane") };
            self.split_pairs(size, full, rn, rm);
            (XMM3, XMM4)
        } else {
            let z = match y {
                Second::Vector(rm) => self.only(rm, XMM4, bytes),
                y => {
                    let z = self.second(size, y, XMM4);
                    if !full {
                        self.asm.vv(LOW, XMM4, Xmm(z));
                    }
                    XMM4
                }
            };
            (self.only(rn, XMM3, bytes), z)
        };
        let code = |opcode| arithmetic(opcode, double, false);
        let (opcode, tiny) = match op {
            Binary::Float(FloatOp::Add) => (0x58, false),
            Binary::Float(FloatOp::Sub) | Binary::FloatDifference => (0x5c, false),
            Binary::Float(FloatOp::Mul | FloatOp::MulNeg) => (0x59, true),
            Binary::Float(FloatOp::Div) => {
                if !full && !pairs {
                    // 0 by 0 is an exception. `vmovddup`
                    for (from, to) in [(&mut x, XMM3), (&mut z, XMM4)] {
                        self.asm.vv(Code(0xf2, 1, 0x12), to, Xmm(*from));
                        *from = to;
                    }
                }
                (0x5e, false)
            }
            Binary::Float(op) => {
                self.asm.vvi(code(0xc2), XMM0, x, Xmm(z), predicate::UNORDERED);
                self.slow_if_any(size);
                self.extremes(op, double, false, XMM2, x, z);
                return self.write_lanes(rd, XMM2, full);
            }
            Binary::FloatMulAdd { sub } => {
                let old = self.only(rd, XMM2, bytes);
                self.asm.float_mov(XMM2, old);
                self.asm.vex(b(if sub { 0xbc } else { 0xb8 }), double, XMM2.0, x.0, Xmm(z), 0);
                self.check_lanes(size, true, XMM2);
                return self.write_lanes(rd, XMM2, full);
            }
            Binary::FloatCompare { cond, abs } => {
                if abs {
                    let mask = lanes(size, sign(double) - 1);
                    self.asm.vvv(AND, XMM3, x, mask);
                    self.asm.vvv(AND, XMM4, z, mask);
                    (x, z) = (XMM3, XMM4);
                }
                return self.float_compare(cond, size, full, rd, x, z);
            }
            _ => unreachable!("not of floats"),
        };
        self.asm.vvv(code(opcode), XMM2, x, Xmm(z));
        self.check_lanes(size, tiny, XMM2);
        if op == Binary::FloatDifference {
            self.asm.vvv(AND, XMM2, XMM2, lanes(size, sign(double) - 1));
        }
        self.write_lanes(rd, XMM2, full);
    }

    fn float_compare(&mut self, cond: Compare, size: Size, full: bool, rd: V, x: FloatReg, y: FloatReg) {
        let how = match cond {
            Compare::Equal => predicate::EQUAL,
            Compare::Greater => predicate::GREATER,
            Compare::GreaterEqual => predicate::GREATER_EQUAL,
            Compare::Less => predicate::LESS,
            Compare::LessEqual => predicate::LESS_EQUAL,
        };
        let to = self.vector_to(rd);
        self.asm.vvi(arithmetic(0xc2, size == B8, false), to, x, Xmm(y), how);
        self.write_lanes(rd, to, full);
    }

    fn unary_lanes(&mut self, op: Unary, size: Size, full: bool, rd: V, rn: V) {
        let double = size == B8;
        let to = self.vector_to(rd);
        let bytes = if full { 16 } else { 8 };
        match op {
            Unary::Not => {
                let x = self.vector(rn, XMM3);
                self.not(to, x);
            }
            Unary::Neg => {
                let x = self.vector_place(rn);
                self.asm.zero(XMM0);
                self.asm.vvv(sub(size), to, XMM0, x);
            }
            Unary::Abs | Unary::CountOnes => {
                let x = self.vector_place(rn);
                self.move_vector(XMM2, x);
                let op = if op == Unary::Abs { VectorUnary::Abs(size) } else { VectorUnary::CountOnes };
                self.asm.vector_unary(op, XMM2);
                return self.write_lanes(rd, XMM2, full);
            }
            Unary::ReverseBits => {
                // Looks up both halves of each byte.
                let x = self.vector(rn, XMM3);
                self.asm.shift_by(ops::Shift::RightUnsigned, B2, XMM4, x, 4);
                self.asm.vvv(AND, XMM4, XMM4, repeat([15]));
                self.asm.vvv(AND, XMM3, x, repeat([15]));
                let reversed = |i: usize| (i as u8).reverse_bits();
                self.asm.vv(LOAD, XMM0, Const(std::array::from_fn(reversed)));
                self.asm.vv(LOAD, XMM1, Const(std::array::from_fn(|i| reversed(i) >> 4)));
                self.asm.vvv(SHUFFLE, XMM0, XMM0, Xmm(XMM3));
                self.asm.vvv(SHUFFLE, XMM1, XMM1, Xmm(XMM4));
                self.asm.vvv(OR, to, XMM0, Xmm(XMM1));
            }
            Unary::Reverse(part) => {
                let x = self.vector(rn, XMM3);
                let (part, lane) = (part as usize, size.bytes() as usize);
                let places = std::array::from_fn(|i| {
                    let (start, at) = (i / part * part, i % part);
                    (start + part - lane - at / lane * lane + at % lane) as u8
                });
                self.asm.vvv(SHUFFLE, to, x, Const(places));
            }
            Unary::CompareZero(cond) => {
                let x = self.vector(rn, XMM3);
                self.asm.zero(XMM0);
                match cond {
                    Compare::Equal => self.asm.vvv(equal(size), to, x, Xmm(XMM0)),
                    Compare::Greater => self.asm.vvv(greater(size), to, x, Xmm(XMM0)),
                    Compare::Less => self.asm.vvv(greater(size), to, XMM0, Xmm(x)),
                    Compare::GreaterEqual => {
                        self.asm.vvv(greater(size), XMM0, XMM0, Xmm(x));
                        self.not(to, XMM0);
                    }
                    Compare::LessEqual => {
                        self.asm.vvv(greater(size), XMM0, x, Xmm(XMM0));
                        self.not(to, XMM0);
                    }
                }
            }
            Unary::AddPairs { signed, accumulate } => {
                if size == B4 {
                    let x = self.vector(rn, XMM3);
                    self.shuffle_words(XMM2, x, 0x08);
                    self.shuffle_words(XMM3, x, 0x0d);
                    for part in [XMM2, XMM3] {
                        self.asm.extend(B4, signed, false, part, part);
                    }
                    self.asm.vvv(add(B8), XMM2, XMM2, Xmm(XMM3));
                } else {
                    let x = self.vector_place(rn);
                    self.move_vector(XMM2, x);
                    self.asm.vector_unary(VectorUnary::PairwiseAdd { from: size, signed }, XMM2);
                }
                if accumulate {
                    let old = self.vector_place(rd);
                    self.asm.vvv(add(wider(size)), XMM2, XMM2, old);
                }
                return self.write_lanes(rd, XMM2, full);
            }
            Unary::FloatAbs => {
                let x = self.vector(rn, XMM3);
                self.asm.vvv(AND, to, x, lanes(size, sign(double) - 1));
            }
            Unary::FloatNeg => {
                let x = self.vector(rn, XMM3);
                self.asm.vvv(XOR, to, x, lanes(size, sign(double)));
            }
            Unary::FloatSqrt => {
                self.clobber();
                let x = self.only(rn, XMM3, bytes);
                self.asm.vv(arithmetic(0x51, double, false), XMM2, Xmm(x));
                self.check_lanes(size, false, XMM2);
                return self.write_lanes(rd, XMM2, full);
            }
            Unary::FloatRound(rounding, exact) => {
                self.clobber();
                let x = self.only(rn, XMM3, bytes);
                self.round(double, rounding, exact, XMM2, x);
                self.check_lanes(size, false, XMM2);
                return self.write_lanes(rd, XMM2, full);
            }
            Unary::FloatCompareZero(cond) => {
                let x = self.only(rn, XMM3, bytes);
                self.asm.zero(XMM0);
                return self.float_compare(cond, size, full, rd, x, XMM0);
            }
            Unary::FromInt { signed } => {
                let x = self.only(rn, XMM3, bytes);
                if double {
                    // One after the other.
                    self.asm.zero(XMM2);
                    for (to, lane) in [(XMM0, 0), (XMM1, 1)] {
                        self.asm.extract_to(B8, lane, x, Place::Reg(RAX));
                        let from = Source::Place(Place::Reg(RAX));
                        self.asm.vex(arithmetic(0x2a, true, true), true, to.0, XMM2.0, from, 0);
                    }
                    self.asm.vvv(a(0x6c), XMM2, XMM0, Xmm(XMM1));
                } else {
                    self.asm.float_mov(XMM2, x);
                    self.asm.vector_unary(VectorUnary::FromInt { signed }, XMM2);
                }
                return self.write_lanes(rd, XMM2, full);
            }
            Unary::ToInt { signed, rounding } => {
                self.clobber();
                let x = self.only(rn, XMM3, bytes);
                self.lanes_to_int(size, signed, rounding, x);
                return self.write_lanes(rd, XMM2, full);
            }
        }
        self.write_lanes(rd, to, full);
    }

    /// `vroundps`
    fn round(&mut self, double: bool, rounding: Rounding, exact: bool, to: FloatReg, x: FloatReg) {
        if rounding == Rounding::Away && !exact {
            return self.round_away(double, false, to, x);
        }
        self.asm.vex(c(if double { 0x09 } else { 0x08 }), false, to.0, 0, Xmm(x), 1);
        self.asm.code.push(rounding as u8 & 3 | if exact { 0 } else { 8 });
    }

    /// To `xmm2`.
    fn lanes_to_int(&mut self, size: Size, signed: bool, rounding: Rounding, x: FloatReg) {
        let double = size == B8;
        let mut rounded = x;
        if rounding != Rounding::Zero {
            rounded = XMM4;
            self.round(double, rounding, false, XMM4, x);
        }
        if double {
            self.asm.vvv(a(0x6d), XMM0, rounded, Xmm(rounded));
            for (to, lane) in [(RAX, rounded), (RCX, XMM0)] {
                self.truncate(true, true, to, lane);
                self.asm.with_imm(true, super::CMP, Place::Reg(to), 1);
                self.slow_if(cc::O);
            }
            self.asm.float_from_bits(XMM2, Operand::Reg(RAX));
            self.asm.insert(B8, 1, XMM2, Place::Reg(RCX));
        } else {
            let convert = Code(0xf3, 1, 0x5b);
            if signed {
                self.asm.vv(convert, XMM2, Xmm(rounded));
                self.asm.vvv(equal(B4), XMM0, XMM2, lanes(B4, 1 << 31));
            } else {
                // Those above the largest one with a sign are rare.
                let compare = arithmetic(0xc2, false, false);
                let limits =
                    [(2f64.powi(31), predicate::QUIET_NOT_LESS), (-1.0, predicate::QUIET_NOT_GREATER)];
                for (to, (limit, how)) in [XMM0, XMM1].into_iter().zip(limits) {
                    self.asm.vvi(compare, to, rounded, lanes(B4, float_bits(false, limit)), how);
                }
                self.asm.vvv(OR, XMM0, XMM0, Xmm(XMM1));
            }
            self.slow_if_any(B4);
            if !signed {
                self.asm.vv(convert, XMM2, Xmm(rounded));
            }
        }
        if rounding != Rounding::Zero {
            // For the exception.
            self.round(double, rounding, true, XMM0, x);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn shift(
        &mut self,
        op: Shift,
        size: Size,
        full: bool,
        count: u8,
        round: bool,
        accumulate: bool,
        rd: V,
        rn: V,
    ) {
        let bits = 8 * size.bytes() as u8;
        let ones = u64::MAX >> (64 - bits);
        let x = self.vector(rn, XMM3);
        match op {
            Shift::Left => {
                let to = self.vector_to(rd);
                self.shift_lanes(ops::Shift::Left, size, to, x, count);
                return self.write_lanes(rd, to, full);
            }
            Shift::LeftInsert => {
                self.shift_lanes(ops::Shift::Left, size, XMM2, x, count);
                let old = self.vector(rd, XMM3);
                self.asm.vvv(AND, XMM0, old, lanes(size, (1 << count) - 1));
                self.asm.vvv(OR, XMM2, XMM2, Xmm(XMM0));
            }
            Shift::RightInsert => {
                if count == bits {
                    let old = self.vector(rd, XMM2);
                    return self.write_lanes(rd, old, full);
                }
                self.shift_lanes(ops::Shift::RightUnsigned, size, XMM2, x, count);
                let old = self.vector(rd, XMM3);
                self.asm.vvv(AND, XMM0, old, lanes(size, ones & !(ones >> count)));
                self.asm.vvv(OR, XMM2, XMM2, Xmm(XMM0));
            }
            Shift::Right { signed } => {
                let right = if signed { ops::Shift::RightSigned } else { ops::Shift::RightUnsigned };
                if round {
                    // The last bit that goes.
                    self.shift_lanes(ops::Shift::RightUnsigned, size, XMM4, x, count - 1);
                    self.asm.vvv(AND, XMM4, XMM4, lanes(size, 1));
                }
                if count < bits {
                    self.shift_lanes(right, size, XMM2, x, count);
                } else if signed {
                    self.shift_lanes(right, size, XMM2, x, bits - 1);
                } else {
                    self.asm.zero(XMM2);
                }
                if round {
                    self.asm.vvv(add(size), XMM2, XMM2, Xmm(XMM4));
                }
                if accumulate {
                    let old = self.vector_place(rd);
                    self.asm.vvv(add(size), XMM2, XMM2, old);
                }
            }
        }
        self.write_lanes(rd, XMM2, full);
    }

    /// Puts half of each wide lane of `x`, after going right by `count`, in half of `rd`.
    fn narrow(&mut self, size: Size, x: FloatReg, count: u8, round: bool, high: bool, rd: V) {
        let wide = wider(size);
        let mut x = x;
        if round {
            self.asm.vvv(add(wide), XMM2, x, lanes(wide, 1 << (count - 1)));
            x = XMM2;
        }
        if count > 0 {
            self.asm.shift_by(ops::Shift::RightUnsigned, wide, XMM2, x, count);
            x = XMM2;
        }
        let lane = size.bytes() as usize;
        let places =
            std::array::from_fn(|i| if i < 8 { (i / lane * 2 * lane + i % lane) as u8 } else { 0x80 });
        self.asm.vvv(SHUFFLE, XMM2, x, Const(places));
        self.half(high, rd, XMM2);
    }

    /// Writes one half of `rd`: the upper one, or the lower one, and 0. `x` has nothing
    /// after that.
    fn half(&mut self, high: bool, rd: V, x: FloatReg) {
        if high {
            let old = self.vector(rd, XMM3);
            self.asm.vvv(a(0x6c), XMM2, old, Xmm(x));
            self.write_vector(rd, XMM2, 16, true);
        } else {
            self.write_vector(rd, x, 8, true);
        }
    }

    fn across(&mut self, op: Across, size: Size, full: bool, rd: V, rn: V) {
        let lane = size.bytes() as usize;
        let mut x = self.only(rn, XMM2, if full { 16 } else { 8 });
        match op {
            Across::Add | Across::AddLong if size == B1 => {
                // `vpsadbw`, of the halves.
                self.asm.zero(XMM0);
                self.asm.vvv(a(0xf6), XMM2, x, Xmm(XMM0));
                self.shuffle_words(XMM0, XMM2, 0x4e);
                self.asm.vvv(add(B4), XMM2, XMM2, Xmm(XMM0));
                let bytes = if op == Across::Add { 1 } else { 2 };
                self.asm.vvv(AND, XMM2, XMM2, lowest(bytes));
            }
            Across::Add | Across::AddLong => {
                // `vphaddw`, `vphaddd`: sums of neighbours.
                let steps = (if full { 16 } else { 8 } / lane).trailing_zeros();
                for _ in 0..steps {
                    self.asm.vvv(b(if size == B2 { 0x01 } else { 0x02 }), XMM2, x, Xmm(x));
                    x = XMM2;
                }
                self.asm.vvv(AND, XMM2, XMM2, lowest(lane));
            }
            Across::Max { signed } | Across::Min { signed } => {
                let code =
                    if matches!(op, Across::Max { .. }) { max(size, signed) } else { min(size, signed) };
                if full {
                    self.shuffle_words(XMM0, x, 0x4e);
                    self.asm.vvv(code, XMM2, x, Xmm(XMM0));
                    x = XMM2;
                }
                self.shuffle_words(XMM0, x, 0xb1);
                self.asm.vvv(code, XMM2, x, Xmm(XMM0));
                for (step, half) in [(B4, B2), (B2, B1)] {
                    if size <= half {
                        self.asm.shift_by(
                            ops::Shift::RightUnsigned,
                            step,
                            XMM0,
                            XMM2,
                            8 * half.bytes() as u8,
                        );
                        self.asm.vvv(code, XMM2, XMM2, Xmm(XMM0));
                    }
                }
                self.asm.vvv(AND, XMM2, XMM2, lowest(lane));
            }
            Across::FloatMax | Across::FloatMin => {
                self.clobber();
                self.check_lanes(size, false, x);
                let op = if op == Across::FloatMax { FloatOp::Max } else { FloatOp::Min };
                for places in [0x4e, 0xb1] {
                    self.shuffle_words(XMM3, x, places);
                    self.extremes(op, false, false, XMM2, x, XMM3);
                    x = XMM2;
                }
                self.asm.vvv(AND, XMM2, XMM2, lowest(lane));
            }
        }
        self.write_vector(rd, XMM2, 8, true);
    }

    #[allow(clippy::too_many_arguments)]
    fn permute(&mut self, op: Permute, second: bool, size: Size, full: bool, rd: V, rn: V, rm: V) {
        let (x, y) = (self.vector(rn, XMM3), self.vector(rm, XMM4));
        let to = self.vector_to(rd);
        let step = size as u8;
        match op {
            _ if size == B8 => {
                self.asm.vvv(if second { a(0x6d) } else { a(0x6c) }, to, x, Xmm(y));
            }
            Permute::Zip => {
                let Code(prefix, map, opcode) = if second && full { UNPACK_HIGH } else { UNPACK_LOW };
                self.asm.vvv(Code(prefix, map, opcode + step), to, x, Xmm(y));
                if second && !full {
                    self.shuffle_words(to, to, 0xee);
                }
            }
            Permute::Unzip if size == B4 && full => {
                self.asm.vvi(Code(NONE, 1, 0xc6), to, x, Xmm(y), if second { 0xdd } else { 0x88 });
            }
            _ => {
                let (bytes, lane) = (size.bytes() as usize, usize::from(second));
                let half = if full { 16 } else { 8 };
                let places = std::array::from_fn(|i| {
                    let i = i % half;
                    let (number, rest) = (i / bytes, i % bytes);
                    // In both, one after the other.
                    let from = if op == Permute::Unzip {
                        (2 * number + lane) * bytes
                    } else {
                        ((number & !1) + lane) * bytes + (number & 1) * half
                    };
                    let (from, is_second) = (from % half, from >= half);
                    (from + rest + if is_second { 16 } else { 0 }) as u8
                });
                self.asm.float_mov(XMM2, x);
                self.asm.shuffle(places, XMM2, y);
                return self.write_lanes(rd, XMM2, full);
            }
        }
        self.write_lanes(rd, to, full);
    }

    fn table(&mut self, full: bool, count: u8, keep: bool, rd: V, rn: V, rm: V) {
        let index = self.vector(rm, XMM4);
        self.asm.zero(XMM3);
        for i in 0..count {
            // The highest bit says that it is 0. This sets it for those below, and above.
            let mut places = Xmm(index);
            if i > 0 {
                self.asm.vvv(sub(B1), XMM0, index, repeat([16 * i]));
                places = Xmm(XMM0);
            }
            self.asm.vv(LOAD, XMM1, repeat([0x70]));
            self.asm.vvv(a(0xdc), XMM0, XMM1, places); // vpaddusb
            let from = self.vector((rn + i) % 32, XMM1);
            self.asm.vvv(SHUFFLE, XMM0, from, Xmm(XMM0));
            self.asm.vvv(OR, XMM3, XMM3, Xmm(XMM0));
        }
        if keep {
            // Where the index is as large as the first one that there is not, or larger.
            self.asm.vvv(max(B1, false), XMM0, index, repeat([16 * count]));
            self.asm.vvv(equal(B1), XMM0, XMM0, Xmm(index));
            let old = self.vector_place(rd);
            self.asm.vvv(AND, XMM0, XMM0, old);
            self.asm.vvv(OR, XMM3, XMM3, Xmm(XMM0));
        }
        self.write_lanes(rd, XMM3, full);
    }

    fn insert_lane(&mut self, size: Size, rd: V, lane: u8, rn: V, from: u8) {
        let (old, x) = (self.vector(rd, XMM3), self.vector(rn, XMM4));
        let to = self.vector_to(rd);
        let shuffle = a(0xc6);
        match (size, lane, from) {
            // `vmovsd`, `vpunpcklqdq`, and twice `vshufpd`
            (B8, 0, 0) => self.asm.vvv(Code(0xf2, 1, 0x10), to, old, Xmm(x)),
            (B8, _, 0) => self.asm.vvv(a(0x6c), to, old, Xmm(x)),
            (B8, 0, _) => self.asm.vvi(shuffle, to, x, Xmm(old), 3),
            (B8, ..) => self.asm.vvi(shuffle, to, old, Xmm(x), 2),
            (B4, ..) => self.asm.vvi(c(0x21), to, old, Xmm(x), from << 6 | lane << 4),
            _ => {
                self.asm.extract_to(size, from, x, Place::Reg(RAX));
                self.asm.float_mov(to, old);
                self.asm.insert(size, lane, to, Place::Reg(RAX));
            }
        }
        self.write_vector(rd, to, 16, true);
    }

    // Ciphers and hashes.

    /// See `Direct::checksum`. From `rax`, to `eax`.
    pub(super) fn multiply_checksum(&mut self, factors: [u64; 2]) {
        self.asm.vex(a(0x6e), true, XMM0.0, 0, Source::Place(Place::Reg(RAX)), 0); // vmovq
        for factor in factors {
            self.asm.vvi(CARRYLESS_MUL, XMM0, XMM0, lanes(B8, factor), 0);
        }
        self.asm.extract_to(B4, 2, XMM0, Place::Reg(RAX));
    }

    /// `to` is what x86 calls the first operand: it is also read.
    fn sha(&mut self, opcode: u8, to: FloatReg, y: FloatReg) {
        self.asm.op(NONE, false, 0x0f_3800 | u32::from(opcode), to.0, Place::Reg(Reg(y.0)), false);
    }

    /// `to`: of `x`, to the right by each of `right`, and to the left by each of `left`,
    /// xor. Changes `xmm1`.
    fn shifts(&mut self, to: FloatReg, x: FloatReg, right: &[u8], left: &[u8]) {
        let all = right.iter().map(|n| (ops::Shift::RightUnsigned, *n));
        for (i, (op, count)) in all.chain(left.iter().map(|n| (ops::Shift::Left, *n))).enumerate() {
            let part = if i == 0 { to } else { XMM1 };
            self.asm.shift_by(op, B8, part, x, count);
            if i > 0 {
                self.asm.vvv(XOR, to, to, Xmm(XMM1));
            }
        }
    }

    fn next_crypto(&self) -> Option<(Crypto, V, V, V)> {
        match self.blocks[self.member].code.get(self.index + 1)?.inst {
            Inst::Vectors(Vector::Crypto { op, rd, rn, rm }) => Some((op, rd, rn, rm)),
            _ => None,
        }
    }

    /// Whether `copy` has what `of` has, because it was copied just before.
    fn is_copy(&self, copy: V, of: V) -> bool {
        for at in self.blocks[self.member].code[..self.index].iter().rev().take(8) {
            if let Inst::Vectors(Vector::Binary { op: Binary::Or, full: true, rd, rn, y, .. }) = at.inst
                && (rd, rn, y) == (copy, of, Second::Vector(of))
            {
                return true;
            }
            let mut changed = false;
            at.inst.vectors(|reg, written| changed |= written && (reg == copy || reg == of));
            if changed {
                return false;
            }
        }
        false
    }

    fn crypto(&mut self, op: Crypto, rd: V, rn: V, rm: V) {
        let to = self.vector_to(rd);
        let d = self.vector_place(rd);
        let n = self.vector_place(rn);
        let m = self.vector_place(rm);
        match op {
            Crypto::AesRound { decrypt } => {
                // x86 has the key last, and also mixes, if it is not the last round.
                let x = self.vector(rn, XMM2);
                self.asm.vvv(XOR, XMM2, x, d);
                self.asm.zero(XMM0);
                self.done = self.next_crypto().is_some_and(|(next, to, from, _)| {
                    next == Crypto::AesMix { decrypt } && (to, from) == (rd, rd)
                });
                let opcode = 0xdc | u8::from(decrypt) << 1 | u8::from(!self.done);
                self.asm.vvv(b(opcode), to, XMM2, Xmm(XMM0));
            }
            Crypto::AesMix { decrypt: false } => {
                // Undoes the rest first.
                let x = self.vector(rn, XMM2);
                self.asm.zero(XMM0);
                self.asm.vvv(b(0xdf), XMM2, x, Xmm(XMM0)); // vaesdeclast
                self.asm.vvv(b(0xdc), to, XMM2, Xmm(XMM0)); // vaesenc
            }
            Crypto::AesMix { decrypt: true } => self.asm.vv(b(0xdb), to, n), // vaesimc
            Crypto::CarrylessMul { high } => {
                let x = self.vector(rn, XMM2);
                self.asm.vvi(CARRYLESS_MUL, to, x, m, if high { 0x11 } else { 0 });
            }
            Crypto::Sha1Hash(function) => {
                // The words are the other way around, and x86 adds the constant itself.
                let (number, constant) = match function {
                    Sha1::Choose => (0, 0x5a82_7999),
                    Sha1::Parity => (1, 0x6ed9_eba1),
                    Sha1::Majority => (2, 0x8f1b_bcdc),
                };
                self.asm.vv(LOAD, XMM3, m);
                self.asm.vvv(sub(B4), XMM3, XMM3, lanes(B4, constant | constant << 32));
                let e = self.vector(rn, XMM1);
                self.lower(XMM0, Xmm(e), 4);
                self.asm.vvv(add(B4), XMM3, XMM3, Xmm(XMM0));
                self.asm.vvi(WORDS, XMM3, XMM0, Xmm(XMM3), 0x1b);
                self.asm.vvi(WORDS, XMM2, XMM0, d, 0x1b);
                // `sha1rnds4`
                self.asm.op(NONE, false, 0x0f_3acc, XMM2.0, Place::Reg(Reg(XMM3.0)), false);
                self.asm.code.push(number);
                self.asm.vvi(WORDS, to, XMM0, Xmm(XMM2), 0x1b);
            }
            Crypto::Sha1Rotate => {
                let x = self.only(rn, XMM2, 4);
                self.asm.shift_by(ops::Shift::Left, B4, XMM1, x, 30);
                self.asm.shift_by(ops::Shift::RightUnsigned, B4, XMM2, x, 2);
                self.asm.vvv(OR, to, XMM1, Xmm(XMM2));
                return self.write_vector(rd, to, 4, true);
            }
            Crypto::Sha1Schedule0 => {
                let x = self.vector(rd, XMM3);
                self.asm.vvi(a(0xc6), XMM2, x, n, 1); // vshufpd
                self.asm.vvv(XOR, XMM2, XMM2, Xmm(x));
                self.asm.vvv(XOR, to, XMM2, m);
            }
            Crypto::Sha1Schedule1 => {
                let x = self.vector(rn, XMM2);
                self.shift_bytes(false, XMM2, x, 4);
                self.asm.vvv(XOR, XMM2, XMM2, d);
                let rotate = |this: &mut Self, to, x| {
                    this.asm.shift_by(ops::Shift::RightUnsigned, B4, XMM1, x, 31);
                    this.asm.vvv(add(B4), to, x, Xmm(x));
                    this.asm.vvv(OR, to, to, Xmm(XMM1));
                };
                rotate(self, XMM2, XMM2);
                // The last word needs the first one.
                self.shift_bytes(true, XMM3, XMM2, 12);
                rotate(self, XMM3, XMM3);
                self.asm.vvv(XOR, to, XMM2, Xmm(XMM3));
            }
            Crypto::Sha256Hash { second } => {
                // x86 does two rounds, of all of the state: a, b, e, f, and the rest.
                let (abcd, efgh) = if second { (n, rd) } else { (d, rn) };
                let efgh = self.vector(efgh, XMM3);
                self.asm.vvi(HALVES, XMM2, efgh, abcd, 0x11);
                self.asm.vvi(HALVES, XMM3, efgh, abcd, 0xbb);
                self.asm.vv(LOAD, XMM0, m);
                self.sha(0xcb, XMM3, XMM2);
                self.asm.vvi(WORDS, XMM0, XMM0, Xmm(XMM0), 0x0e);
                self.sha(0xcb, XMM2, XMM3);
                // Usually what comes next is the other half, of the same.
                let other = Crypto::Sha256Hash { second: true };
                if !second
                    && rd != rn
                    && rm != rd
                    && let Some((next, to, copy, words)) = self.next_crypto()
                    && (next, to, words) == (other, rn, rm)
                    && copy != rd
                    && self.is_copy(copy, rd)
                {
                    self.done = true;
                    let to = self.vectors[rn as usize & 31].unwrap_or(XMM1);
                    self.asm.vvi(HALVES, to, XMM2, Xmm(XMM3), 0x11);
                    self.write_vector(rn, to, 16, true);
                }
                self.asm.vvi(HALVES, to, XMM2, Xmm(XMM3), if second { 0x11 } else { 0xbb });
            }
            Crypto::Sha256Schedule0 => {
                let y = self.vector(rn, XMM3);
                self.move_vector(XMM2, d);
                self.sha(0xcc, XMM2, y);
                self.asm.float_mov(to, XMM2);
            }
            Crypto::Sha256Schedule1 => {
                let y = self.vector(rm, XMM3);
                self.asm.vvi(c(0x0f), XMM2, y, n, 4); // vpalignr
                self.asm.vvv(add(B4), XMM2, XMM2, d);
                self.sha(0xcd, XMM2, y);
                self.asm.float_mov(to, XMM2);
            }
            Crypto::Sha512Hash { second: false } => {
                // What chooses is in `xmm2`, between `xmm4` and that xor `xmm0`.
                let round = |this: &mut Self| {
                    this.asm.vvv(AND, XMM0, XMM0, Xmm(XMM2));
                    this.asm.vvv(XOR, XMM0, XMM0, Xmm(XMM4));
                    this.shifts(XMM4, XMM2, &[14, 18, 41], &[50, 46, 23]);
                    this.asm.vvv(add(B8), XMM0, XMM0, Xmm(XMM4));
                };
                self.asm.vvi(WORDS, XMM2, XMM0, m, 0xee);
                self.asm.vvi(WORDS, XMM4, XMM0, n, 0xee);
                self.asm.vvv(XOR, XMM0, XMM4, n);
                round(self);
                self.asm.vvi(WORDS, XMM1, XMM0, d, 0xee);
                self.asm.vvv(add(B8), XMM0, XMM0, Xmm(XMM1));
                // The result has it in the upper half.
                self.asm.vvv(add(B8), XMM2, XMM0, m);
                self.shift_bytes(true, XMM3, XMM0, 8);
                self.asm.vv(LOAD, XMM4, n);
                self.asm.vvi(WORDS, XMM0, XMM0, m, 0xee);
                self.asm.vvv(XOR, XMM0, XMM0, Xmm(XMM4));
                round(self);
                self.asm.vvv(add(B8), XMM0, XMM0, d);
                self.asm.vv(LOW, XMM0, Xmm(XMM0));
                self.asm.vvv(OR, to, XMM0, Xmm(XMM3));
            }
            Crypto::Sha512Hash { second: true } => {
                // The two halves of `m`, and `xmm2`: of each bit, what most of them have.
                let round = |this: &mut Self, x: FloatReg| {
                    this.asm.vvi(WORDS, XMM0, XMM0, m, 0xee);
                    this.asm.vvv(XOR, XMM0, XMM0, m);
                    this.asm.vvv(XOR, XMM1, x, m);
                    this.asm.vvv(AND, XMM0, XMM0, Xmm(XMM1));
                    this.asm.vvv(XOR, XMM0, XMM0, m);
                };
                let sums = |this: &mut Self, x: FloatReg| {
                    this.shifts(XMM3, x, &[28, 34, 39], &[36, 30, 25]);
                    this.asm.vvv(add(B8), XMM0, XMM0, Xmm(XMM3));
                };
                self.move_vector(XMM2, n);
                round(self, XMM2);
                self.move_vector(XMM4, m);
                sums(self, XMM4);
                self.asm.vvi(WORDS, XMM1, XMM0, d, 0xee);
                self.asm.vvv(add(B8), XMM4, XMM0, Xmm(XMM1));
                round(self, XMM4);
                sums(self, XMM4);
                self.asm.vvv(add(B8), XMM0, XMM0, d);
                self.asm.vvv(a(0x6c), to, XMM0, Xmm(XMM4)); // vpunpcklqdq
            }
            Crypto::Sha512Schedule0 => {
                let x = self.vector(rd, XMM2);
                self.asm.vvi(a(0xc6), XMM3, x, n, 1); // vshufpd
                self.shifts(XMM4, XMM3, &[1, 8, 7], &[63, 56]);
                self.asm.vvv(add(B8), to, XMM4, Xmm(x));
            }
            Crypto::Sha512Schedule1 => {
                let x = self.vector(rn, XMM2);
                self.shifts(XMM4, x, &[19, 61, 6], &[45, 3]);
                self.asm.vvv(add(B8), XMM4, XMM4, d);
                self.asm.vvv(add(B8), to, XMM4, m);
            }
            Crypto::Xor3(ra) => {
                let ra = self.vector_place(ra);
                let x = self.vector(rn, XMM2);
                self.asm.vvv(XOR, XMM2, x, m);
                self.asm.vvv(XOR, to, XMM2, ra);
            }
            Crypto::ClearXor(ra) => {
                let clear = self.vector(ra, XMM2);
                self.asm.vvv(NOT_AND, XMM2, clear, m);
                self.asm.vvv(XOR, to, XMM2, n);
            }
            Crypto::RotateXor => {
                let y = self.vector(rm, XMM3);
                self.shifts(XMM2, y, &[63], &[1]);
                self.asm.vvv(XOR, to, XMM2, n);
            }
            Crypto::XorRotate(count) => {
                let x = self.vector(rn, XMM2);
                self.asm.vvv(XOR, XMM2, x, m);
                if count == 0 {
                    return self.write_vector(rd, XMM2, 16, true);
                }
                self.shifts(XMM3, XMM2, &[count], &[64 - count]);
                self.asm.float_mov(to, XMM3);
            }
        }
        self.write_vector(rd, to, 16, true);
    }

    /// `vpslldq`, `vpsrldq`
    fn shift_bytes(&mut self, left: bool, to: FloatReg, x: FloatReg, count: u8) {
        self.asm.vex(a(0x73), false, if left { 7 } else { 3 }, to.0, Xmm(x), 1);
        self.asm.code.push(count);
    }

    pub(super) fn vector_instruction(&mut self, inst: Vector) {
        if std::mem::take(&mut self.done) {
            return;
        }
        match inst {
            Vector::Crypto { op, rd, rn, rm } => self.crypto(op, rd, rn, rm),
            Vector::Const { rd, value } => {
                let to = self.vector_to(rd);
                let mut bytes = [0; 16];
                bytes[..8].copy_from_slice(&value[0].to_le_bytes());
                bytes[8..].copy_from_slice(&value[1].to_le_bytes());
                self.asm.vector_const(to, bytes);
                self.write_vector(rd, to, if value[1] == 0 { 8 } else { 16 }, true);
                if value[1] == 0 && value[0] >> 32 == 0 {
                    self.known[rd as usize & 31] = 4;
                }
            }
            Vector::Bits { full, clear, rd, value } => {
                let old = self.vector(rd, XMM3);
                let to = self.vector_to(rd);
                let (code, value) = if clear { (AND, !value) } else { (OR, value) };
                self.asm.vvv(code, to, old, lanes(B8, value));
                self.write_lanes(rd, to, full);
            }
            Vector::Binary { op, size, full, pairs, accumulate, rd, rn, y } => {
                // `mov`
                if op == Binary::Or && y == Second::Vector(rn) {
                    let x = self.vector(rn, XMM2);
                    return self.write_lanes(rd, x, full);
                }
                self.binary(op, size, full, pairs, accumulate, rd, rn, y);
            }
            Vector::Unary { op, size, full, rd, rn } => self.unary_lanes(op, size, full, rd, rn),
            Vector::ShiftBy { op, size, full, count, round, accumulate, rd, rn } => {
                self.shift(op, size, full, count, round, accumulate, rd, rn)
            }
            Vector::Narrow { size, count, round, high, rd, rn } => {
                let x = self.vector(rn, XMM3);
                self.narrow(size, x, count, round, high, rd);
            }
            Vector::NarrowSum { size, sub: subtract, round, high, rd, rn, rm } => {
                let wide = wider(size);
                let x = self.vector(rn, XMM3);
                let y = self.vector_place(rm);
                self.asm.vvv(if subtract { sub(wide) } else { add(wide) }, XMM2, x, y);
                self.narrow(size, XMM2, 8 * size.bytes() as u8, round, high, rd);
            }
            Vector::Extend { size, signed, count, high, rd, rn } => {
                let x = self.vector(rn, XMM3);
                self.asm.extend(size, signed, high, XMM2, x);
                self.shift_lanes(ops::Shift::Left, wider(size), XMM2, XMM2, count);
                self.write_vector(rd, XMM2, 16, true);
            }
            Vector::Long { op, size, signed, high, wide, accumulate, rd, rn, y } => {
                self.long(op, size, signed, high, wide, accumulate, rd, rn, y)
            }
            Vector::FloatExtend { high, rd, rn } => {
                self.clobber();
                let mut x = self.vector(rn, XMM3);
                if high {
                    self.shuffle_words(XMM3, x, 0xee);
                    x = XMM3;
                }
                self.asm.vv(arithmetic(0x5a, false, false), XMM2, Xmm(x));
                self.check_lanes(B8, false, XMM2);
                self.write_vector(rd, XMM2, 16, true);
            }
            Vector::FloatNarrow { high, rd, rn } => {
                self.clobber();
                let x = self.vector(rn, XMM3);
                self.asm.vv(arithmetic(0x5a, true, false), XMM2, Xmm(x));
                self.check_lanes(B4, true, XMM2);
                self.half(high, rd, XMM2);
            }
            Vector::Across { op, size, full, rd, rn } => self.across(op, size, full, rd, rn),
            Vector::AcrossPair { op, size, rd, rn } => {
                let x = self.vector(rn, XMM3);
                self.shuffle_words(XMM4, x, if size == B8 { 0xee } else { 0x55 });
                match op {
                    Binary::Float(op) => {
                        self.clobber();
                        self.float_op(op, size == B8, XMM2, x, Xmm(XMM4));
                    }
                    _ => self.asm.vvv(add(B8), XMM2, x, Xmm(XMM4)),
                }
                self.write_vector(rd, XMM2, size.bytes() as u8, false);
            }
            Vector::Permute { op, second, size, full, rd, rn, rm } => {
                self.permute(op, second, size, full, rd, rn, rm)
            }
            Vector::Extract { full, at, rd, rn, rm } => {
                let (x, y) = (self.vector(rn, XMM3), self.vector_place(rm));
                if full {
                    let to = self.vector_to(rd);
                    // `vpalignr`, with the upper one first.
                    let y = match y {
                        Xmm(y) => y,
                        y => {
                            self.asm.vv(LOAD, XMM4, y);
                            XMM4
                        }
                    };
                    self.asm.vvi(c(0x0f), to, y, Xmm(x), at);
                    return self.write_vector(rd, to, 16, true);
                }
                self.asm.vvv(a(0x6c), XMM2, x, y);
                self.bytes_down(XMM2, XMM2, at);
                self.write_vector(rd, XMM2, 8, false);
            }
            Vector::Table { full, count, keep, rd, rn, rm } => self.table(full, count, keep, rd, rn, rm),
            Vector::Repeat { size, full, rd, rn, lane } => {
                let to = self.vector_to(rd);
                self.repeat_lane(size, to, rn, lane);
                self.write_lanes(rd, to, full);
            }
            Vector::RepeatInt { size, full, rd, rn } => {
                let from = self.read(rn, RAX);
                let to = self.vector_to(rd);
                self.asm.float_from_bits(to, Operand::Reg(from));
                self.asm.broadcast(size, to, Xmm(to));
                self.write_lanes(rd, to, full);
            }
            Vector::Lane { size, rd, rn, lane } => {
                let x = self.vector(rn, XMM3);
                if size < B4 {
                    self.asm.extract_to(size, lane, x, Place::Reg(RAX));
                    self.asm.float_from_bits(XMM2, Operand::Reg(RAX));
                    return self.write_vector(rd, XMM2, 4, true);
                }
                let places = if size == B8 { 0x44 + 0xaa * lane } else { lane * 0x55 };
                let mut from = x;
                if lane != 0 {
                    self.shuffle_words(XMM2, x, places);
                    from = XMM2;
                }
                self.write_vector(rd, from, size.bytes() as u8, false);
            }
            Vector::Insert { size, rd, lane, rn, from } => self.insert_lane(size, rd, lane, rn, from),
            Vector::InsertInt { size, rd, lane, rn } => {
                let old = self.vector_place(rd);
                let to = self.vector_to(rd);
                self.move_vector(to, old);
                let from = self.read(rn, RAX);
                self.asm.insert(size, lane, to, Place::Reg(from));
                self.write_vector(rd, to, 16, true);
            }
            Vector::FromInt { size, rd, rn } => {
                let from = self.read(rn, RAX);
                let to = self.vector_to(rd);
                // `vmovd`, `vmovq`
                let from = Source::Place(Place::Reg(from));
                self.asm.vex(a(0x6e), size == B8, to.0, 0, from, 0);
                self.write_vector(rd, to, size.bytes() as u8, true);
            }
            Vector::ToInt { size, signed, wide, rd, rn, lane } => {
                let to = self.destination(rd);
                if let Source::Place(Place::Mem { base, index, scale, offset }) = self.vector_place(rn) {
                    let offset = offset + i32::from(lane) * size.bytes() as i32;
                    let from = Place::Mem { base, index, scale, offset };
                    let access = if signed {
                        crate::direct::decode::Access::LoadSigned(wide)
                    } else {
                        crate::direct::decode::Access::Load
                    };
                    self.load(size.bytes() as u8, access, to, from);
                    return self.write(rd, to);
                }
                let x = self.vector(rn, XMM3);
                if lane == 0 && size >= B4 {
                    self.asm.float_to_bits(width_of(size), to, x);
                } else {
                    self.asm.extract_to(size, lane, x, Place::Reg(to));
                }
                if signed {
                    let bits = 8 * size.bytes() as u32;
                    self.asm.sign_extend(if wide { W64 } else { W32 }, bits, to, Operand::Reg(to));
                }
                self.write(rd, to);
            }
            Vector::Many { turns, store, full, count, rt, address } => {
                let bytes = if full { 16 } else { 8 };
                let place = self.translate(address, i32::from(bytes * count), store, false);
                match turns {
                    None => self.transfer(bytes, store, (0..count).map(|i| (rt + i) % 32), place),
                    Some(size) => self.take_turns(size, store, bytes, count, rt, place),
                }
                self.write_back(address);
            }
            Vector::LoadRepeat { size, full, count, rt, address } => {
                let bytes = size.bytes() as i32;
                let place = self.translate(address, bytes * i32::from(count), false, false);
                for i in 0..count {
                    let reg = (rt + i) % 32;
                    let to = self.vector_to(reg);
                    self.asm.broadcast(size, to, Source::Place(after(place, bytes * i32::from(i))));
                    self.write_lanes(reg, to, full);
                }
                self.write_back(address);
            }
            Vector::OneLane { store, size, count, lane, rt, address } => {
                let bytes = size.bytes() as i32;
                let place = self.translate(address, bytes * i32::from(count), store, false);
                for i in 0..count {
                    let (reg, place) = ((rt + i) % 32, after(place, bytes * i32::from(i)));
                    if store {
                        let from = self.vector(reg, XMM2);
                        self.asm.extract_to(size, lane, from, place);
                    } else {
                        let old = self.vector_place(reg);
                        let to = self.vector_to(reg);
                        self.move_vector(to, old);
                        self.asm.insert(size, lane, to, place);
                        self.write_vector(reg, to, 16, true);
                    }
                }
                self.write_back(address);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn long(
        &mut self,
        op: Long,
        size: Size,
        signed: bool,
        high: bool,
        wide: bool,
        accumulate: Option<bool>,
        rd: V,
        rn: V,
        y: Second,
    ) {
        let big = wider(size);
        let y = self.second(size, y, XMM4);
        self.asm.extend(size, signed, high, XMM4, y);
        let x = self.vector(rn, XMM3);
        let x = if wide {
            x
        } else {
            self.asm.extend(size, signed, high, XMM3, x);
            XMM3
        };
        let code = match (op, size) {
            (Long::Add, _) => add(big),
            (Long::Sub | Long::Difference, _) => sub(big),
            (Long::Mul, B1) => a(0xd5),
            (Long::Mul, B2) => b(0x40),
            (Long::Mul, _) if signed => b(0x28),
            (Long::Mul, _) => a(0xf4),
        };
        self.asm.vvv(code, XMM2, x, Xmm(XMM4));
        if op == Long::Difference {
            self.asm.vector_unary(VectorUnary::Abs(big), XMM2);
        }
        if let Some(subtract) = accumulate {
            let old = self.vector(rd, XMM3);
            self.asm.vvv(if subtract { sub(big) } else { add(big) }, XMM2, old, Xmm(XMM2));
        }
        self.write_vector(rd, XMM2, 16, true);
    }

    // Memory.

    /// Between registers and what is at `place`, one after the other.
    pub(super) fn transfer(&mut self, bytes: u8, store: bool, regs: impl Iterator<Item = V>, place: Place) {
        for (i, reg) in regs.enumerate() {
            let there = after(place, i as i32 * i32::from(bytes));
            if store {
                let from = self.vector(reg, XMM2);
                match bytes {
                    16 => self.asm.vv(STORE, from, Source::Place(there)),
                    8 => self.asm.vv(a(0xd6), from, Source::Place(there)),
                    4 => self.asm.vv(a(0x7e), from, Source::Place(there)),
                    2 => self.asm.extract_to(B2, 0, from, there),
                    _ => self.asm.extract_to(B1, 0, from, there),
                }
                continue;
            }
            let to = self.vector_to(reg);
            match bytes {
                16 => self.asm.vv(LOAD, to, Source::Place(there)),
                8 => self.asm.vv(LOW, to, Source::Place(there)),
                4 => self.asm.vv(a(0x6e), to, Source::Place(there)),
                _ => {
                    self.asm.op(NONE, false, if bytes == 2 { 0x0fb7 } else { 0x0fb6 }, RCX.0, there, false);
                    self.asm.vv(a(0x6e), to, Source::Place(Place::Reg(RCX)));
                }
            }
            self.write_vector(reg, to, bytes.max(4), true);
        }
    }

    /// The same if the first lane of all registers comes first, then the second, and so on.
    fn take_turns(&mut self, size: Size, store: bool, bytes: u8, count: u8, rt: V, place: Place) {
        let (size, bytes, count) = (size.bytes() as usize, usize::from(bytes), usize::from(count));
        let registers = |i: usize| (rt + i as u8) % 32;
        // The memory is `parts` of 16 bytes, and the last may be 8.
        let parts = (bytes * count).div_ceil(16);
        let whole = |part: usize| 16 * (part + 1) <= bytes * count;
        let there = |part: usize| Source::Place(after(place, 16 * part as i32));
        // Where a byte of a register is in memory.
        let find = |register: usize, byte: usize| (byte / size * count + register) * size + byte % size;
        // Each part of the result has bytes of several others. A shuffle puts 0 where they
        // are not from that one.
        const NONE: u8 = 0x80;
        for result in 0..if store { parts } else { count } {
            let mut first = true;
            for from in 0..if store { count } else { parts } {
                let mut places = [NONE; 16];
                let (register, part) = if store { (from, result) } else { (result, from) };
                for byte in 0..bytes {
                    let at = find(register, byte);
                    if at / 16 == part {
                        let (to, value) = if store { (at % 16, byte) } else { (byte, at % 16) };
                        places[to] = value as u8;
                    }
                }
                if places == [NONE; 16] {
                    continue;
                }
                let x = if store {
                    self.vector(registers(register), XMM4)
                } else {
                    self.asm.vv(if whole(part) { LOAD } else { LOW }, XMM4, there(part));
                    XMM4
                };
                let to = if first { XMM3 } else { XMM4 };
                self.asm.vvv(SHUFFLE, to, x, Const(places));
                if !first {
                    self.asm.vvv(OR, XMM3, XMM3, Xmm(XMM4));
                }
                first = false;
            }
            if store {
                self.asm.vv(if whole(result) { STORE } else { a(0xd6) }, XMM3, there(result));
            } else {
                self.write_vector(registers(result), XMM3, bytes as u8, true);
            }
        }
    }
}
