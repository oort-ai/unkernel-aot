//! Vectors.
//!
//! All methods change their first vector, unless its name is `from`. The others have to
//! be in other registers.

use super::{
    Asm, Cond, F0, F1, FloatBinary, FloatCond, FloatReg, FloatUnary, Jump, Operand, Reg, SP, Shift, Size, T0,
    W32, W64, Width, ZERO,
};
use crate::ops::Operand::Imm;
use crate::ops::{Address, Alu, VectorBinary, VectorTernary, VectorUnary};
use crate::{Error, Features};
use Size::{B2, B4, B8, B16};

/// Makes the instruction one without a sign, or the other one of a pair.
const U: u32 = 1 << 29;

/// Uses the upper half.
const HIGH: u32 = 1 << 30;

const ADD: u32 = 0x4e20_8400;
const ADD_PAIRS: u32 = 0x4e20_bc00;
const EQUAL: u32 = 0x6e20_8c00;
const EQUAL_ZERO: u32 = 0x4e20_9800;
const GREATER: u32 = 0x4e20_3400;
const GREATER_EQUAL: u32 = 0x4e20_3c00;
const MAX_PAIRS: u32 = 0x6e20_a400;
const MULTIPLY_WIDE: u32 = 0x0e20_c000;
const NOT: u32 = 0x6e20_5800;
const SHIFT_LEFT: u32 = 0x4f00_5400;
const SHIFT_RIGHT: u32 = 0x4f00_0400;

/// The size of the lanes, in most instructions.
fn lanes(size: Size) -> u32 {
    (size as u32) << 22
}

/// Of `f32` or `f64`.
fn double(width: Width) -> u32 {
    u32::from(width == W64) << 22
}

fn unsigned(signed: bool) -> u32 {
    if signed { 0 } else { U }
}

fn high(high: bool) -> u32 {
    if high { HIGH } else { 0 }
}

/// Which lane, for the instructions that take one.
fn lane(size: Size, lane: u8) -> u32 {
    (u32::from(lane) << 1 | 1) << (size as u32) << 16
}

impl Asm {
    /// Every processor has them.
    pub fn features(&self) -> Features {
        Features { vectors: true, multiply_add: true }
    }

    fn vv(&mut self, opcode: u32, to: FloatReg, x: FloatReg) {
        self.fff(opcode, to, x, FloatReg(0));
    }

    /// Puts the constants after the code, for `finish`.
    pub(super) fn place_constants(&mut self) {
        for (label, bytes) in std::mem::take(&mut self.constants) {
            self.bind(label);
            let words = bytes.as_chunks().0.iter().map(|word| u32::from_le_bytes(*word));
            self.code.extend(words);
        }
    }

    // Moves.

    pub fn vector_mov(&mut self, to: FloatReg, from: FloatReg) {
        if to != from {
            self.fff(0x4ea0_1c00, to, from, from);
        }
    }

    pub fn vector_load(&mut self, to: FloatReg, from: Address<Reg>) {
        self.guest(0x3dc0_0000, B16, to.0, from);
    }

    pub fn vector_store(&mut self, from: FloatReg, to: Address<Reg>) {
        self.guest(0x3d80_0000, B16, from.0, to);
    }

    /// The offset is counted in 16 bytes.
    fn vector_slot(&mut self, opcode: u32, reg: FloatReg, slot: u32) {
        debug_assert!(slot.is_multiple_of(2));
        // A function with a slot beyond these is refused, but only at its end.
        self.rr(opcode | (slot / 2 % 4096) << 10, Reg(reg.0), SP);
    }

    pub fn vector_load_slot(&mut self, to: FloatReg, slot: u32) {
        self.vector_slot(0x3dc0_0000, to, slot);
    }

    /// Does not change flags.
    pub fn vector_store_slot(&mut self, slot: u32, from: FloatReg) {
        self.vector_slot(0x3d80_0000, from, slot);
    }

    /// Does not change flags.
    pub fn vector_copy_slot(&mut self, to: u32, from: u32) {
        self.vector_load_slot(F0, from);
        self.vector_store_slot(to, F0);
    }

    pub fn vector_const(&mut self, to: FloatReg, bytes: [u8; 16]) {
        if bytes == [bytes[0]; 16] {
            // `movi`
            let byte = u32::from(bytes[0]);
            return self.put(0x4f00_e400 | (byte >> 5) << 16 | (byte & 31) << 5 | u32::from(to.0));
        }
        let label = self.label();
        self.constants.push((label, bytes));
        // `ldr`
        self.jumps.push((self.code.len() as u32, Jump::Address, label));
        self.put(0x9c00_0000 | u32::from(to.0));
    }

    /// `dup`
    pub fn splat(&mut self, size: Size, to: FloatReg, from: Operand) {
        let from = self.reg_or(from, T0);
        self.rr(0x4e00_0c00 | lane(size, 0), Reg(to.0), from);
    }

    pub fn splat_float(&mut self, size: Size, x: FloatReg) {
        self.splat_lane(size, 0, x, x);
    }

    fn splat_lane(&mut self, size: Size, number: u8, to: FloatReg, x: FloatReg) {
        self.vv(0x4e00_0400 | lane(size, number), to, x);
    }

    /// To 32 bits, or 64 if there are that many.
    pub fn extract(&mut self, size: Size, signed: bool, number: u8, to: Reg, from: FloatReg) {
        // `smov`, `umov`
        let opcode = if signed { 0x0e00_2c00 } else { 0x0e00_3c00 | high(size == B8) };
        self.rr(opcode | lane(size, number), to, Reg(from.0));
    }

    pub fn extract_float(&mut self, size: Size, number: u8, x: FloatReg) {
        if number != 0 {
            self.splat_lane(size, number, x, x);
        }
    }

    /// `ins`
    pub fn replace(&mut self, size: Size, number: u8, x: FloatReg, value: Operand) {
        let from = self.reg_or(value, T0);
        self.rr(0x4e00_1c00 | lane(size, number), Reg(x.0), from);
    }

    /// From the first lane of the other one.
    pub fn replace_float(&mut self, size: Size, number: u8, x: FloatReg, value: FloatReg) {
        self.vv(0x6e00_0400 | lane(size, number), x, value);
    }

    pub fn load_splat(&mut self, size: Size, to: FloatReg, from: Address<Reg>) {
        self.load_zero(size, to, from);
        self.splat_float(size, to);
    }

    pub fn load_zero(&mut self, size: Size, to: FloatReg, from: Address<Reg>) {
        self.guest(0x3d40_0000 | (size as u32) << 30, size, to.0, from);
    }

    pub fn load_lane(&mut self, size: Size, number: u8, x: FloatReg, from: Address<Reg>) {
        self.load_zero(size, F0, from);
        self.replace_float(size, number, x, F0);
    }

    pub fn store_lane(&mut self, size: Size, number: u8, from: FloatReg, to: Address<Reg>) {
        let mut from = from;
        if number != 0 {
            self.splat_lane(size, number, F0, from);
            from = F0;
        }
        self.guest(0x3d00_0000 | (size as u32) << 30, size, from.0, to);
    }

    pub fn shuffle(&mut self, places: [u8; 16], x: FloatReg, y: FloatReg) {
        // `tbl`, of two registers that follow each other, the second of which is `F1`.
        self.vector_mov(F0, x);
        self.vector_mov(F1, y);
        self.vector_const(x, places);
        self.fff(0x4e00_2000, x, F0, x);
    }

    // Tests. The condition holds for the flags after them.

    /// Compares what remains with 0, after making pairs smaller.
    fn test(&mut self, x: FloatReg) {
        self.fff(MAX_PAIRS | lanes(B4), F0, x, x);
        self.float_to_bits(W64, T0, F0);
        self.compare(W64, Operand::Reg(T0), Imm(0));
    }

    pub fn any_true(&mut self, x: FloatReg) -> Cond {
        self.test(x);
        Cond::Ne
    }

    pub fn all_true(&mut self, size: Size, x: FloatReg) -> Cond {
        self.vv(EQUAL_ZERO | lanes(size), F0, x);
        self.test(F0);
        Cond::Eq
    }

    // Operations.

    pub fn vector_unary(&mut self, op: VectorUnary, x: FloatReg) {
        let opcode = match op {
            VectorUnary::Abs(size) => 0x4e20_b800 | lanes(size),
            VectorUnary::Neg(size) => 0x6e20_b800 | lanes(size),
            VectorUnary::Not => NOT,
            VectorUnary::CountOnes => 0x4e20_5800,
            VectorUnary::PairwiseAdd { from, signed } => 0x4e20_2800 | lanes(from) | unsigned(signed),
            // `sshll`, by 0
            VectorUnary::Extend { from, signed, high: upper } => {
                0x0f00_a400 | 8 << (from as u32) << 16 | unsigned(signed) | high(upper)
            }
            VectorUnary::Float(op, width) => {
                let opcode = match op {
                    FloatUnary::Abs => 0x4ea0_f800,
                    FloatUnary::Neg => 0x6ea0_f800,
                    FloatUnary::Sqrt => 0x6ea1_f800,
                    FloatUnary::Nearest => 0x4e21_8800,
                    FloatUnary::Ceil => 0x4ea1_8800,
                    FloatUnary::Floor => 0x4e21_9800,
                    FloatUnary::Trunc => 0x4ea1_9800,
                };
                opcode | double(width)
            }
            VectorUnary::FromInt { signed } => 0x4e21_d800 | unsigned(signed),
            VectorUnary::ToInt { signed } => 0x4ea1_b800 | unsigned(signed),
            // `fcvtn`, `fcvtl`
            VectorUnary::Demote => 0x0e61_6800,
            VectorUnary::Promote => 0x0e61_7800,
        };
        self.vv(opcode, x, x);
    }

    pub fn vector_binary(&mut self, op: VectorBinary, x: FloatReg, y: FloatReg) {
        let opcode = match op {
            VectorBinary::Add(size) => ADD | lanes(size),
            VectorBinary::Sub(size) => ADD | U | lanes(size),
            VectorBinary::Mul(size) => 0x4e20_9c00 | lanes(size),
            VectorBinary::AddSaturated { size, signed } => 0x4e20_0c00 | lanes(size) | unsigned(signed),
            VectorBinary::SubSaturated { size, signed } => 0x4e20_2c00 | lanes(size) | unsigned(signed),
            VectorBinary::Max { size, signed } => 0x4e20_6400 | lanes(size) | unsigned(signed),
            VectorBinary::Min { size, signed } => 0x4e20_6c00 | lanes(size) | unsigned(signed),
            VectorBinary::Average(size) => 0x6e20_1400 | lanes(size),
            VectorBinary::Compare(cond, size) => {
                let (opcode, swapped) = match cond {
                    Cond::Eq => (EQUAL, false),
                    Cond::Ne => {
                        self.fff(EQUAL | lanes(size), x, x, y);
                        return self.vv(NOT, x, x);
                    }
                    Cond::GtS => (GREATER, false),
                    Cond::GtU => (GREATER | U, false),
                    Cond::GeS => (GREATER_EQUAL, false),
                    Cond::GeU => (GREATER_EQUAL | U, false),
                    Cond::LtS => (GREATER, true),
                    Cond::LtU => (GREATER | U, true),
                    Cond::LeS => (GREATER_EQUAL, true),
                    Cond::LeU => (GREATER_EQUAL | U, true),
                };
                let (first, second) = if swapped { (y, x) } else { (x, y) };
                return self.fff(opcode | lanes(size), x, first, second);
            }
            // `sqrdmulh`
            VectorBinary::MulHigh => 0x6e60_b400,
            VectorBinary::Dot => {
                self.fff(MULTIPLY_WIDE | lanes(B2), F0, x, y);
                self.fff(MULTIPLY_WIDE | lanes(B2) | HIGH, F1, x, y);
                return self.fff(ADD_PAIRS | lanes(B4), x, F0, F1);
            }
            VectorBinary::Narrow { from, signed } => {
                // `sqxtn`, `sqxtun`
                let opcode = if signed { 0x0e21_4800 } else { 0x2e21_2800 };
                let opcode = opcode | (from as u32 - 1) << 22;
                self.vv(opcode, x, x);
                return self.vv(opcode | HIGH, x, y);
            }
            VectorBinary::MulWide { from, signed, high: upper } => {
                MULTIPLY_WIDE | lanes(from) | unsigned(signed) | high(upper)
            }
            // `tbl`
            VectorBinary::Swizzle => 0x4e00_0000,
            VectorBinary::And => 0x4e20_1c00,
            VectorBinary::AndNot => 0x4e60_1c00,
            VectorBinary::Or => 0x4ea0_1c00,
            VectorBinary::Xor => 0x6e20_1c00,
            VectorBinary::Float(op, width) => {
                let opcode = match op {
                    FloatBinary::Add => 0x4e20_d400,
                    FloatBinary::Sub => 0x4ea0_d400,
                    FloatBinary::Mul => 0x6e20_dc00,
                    FloatBinary::Div => 0x6e20_fc00,
                    FloatBinary::Max => 0x4e20_f400,
                    FloatBinary::Min => 0x4ea0_f400,
                    FloatBinary::CopySign => unreachable!("vectors have none"),
                };
                opcode | double(width)
            }
            VectorBinary::FloatCompare(cond, width) => {
                let (opcode, swapped) = match cond {
                    FloatCond::Eq | FloatCond::Ne => (0x4e20_e400, false),
                    FloatCond::Ge => (0x6e20_e400, false),
                    FloatCond::Gt => (0x6ea0_e400, false),
                    FloatCond::Le => (0x6e20_e400, true),
                    FloatCond::Lt => (0x6ea0_e400, true),
                };
                let (first, second) = if swapped { (y, x) } else { (x, y) };
                self.fff(opcode | double(width), x, first, second);
                if cond == FloatCond::Ne {
                    self.vv(NOT, x, x);
                }
                return;
            }
        };
        self.fff(opcode, x, x, y);
    }

    pub fn vector_ternary(
        &mut self,
        op: VectorTernary,
        x: FloatReg,
        y: FloatReg,
        z: FloatReg,
    ) -> Result<(), Error> {
        let opcode = match op {
            // `bif`, which copies the bits of `y` where `z` has a 0.
            VectorTernary::Select => {
                self.fff(0x6ee0_1c00, x, y, z);
                return Ok(());
            }
            // `fmla`, `fmls`
            VectorTernary::MulAdd(width) => 0x4e20_cc00 | double(width),
            VectorTernary::MulSub(width) => 0x4ea0_cc00 | double(width),
        };
        self.fff(opcode, z, x, y);
        self.vector_mov(x, z);
        Ok(())
    }

    pub fn vector_shift(&mut self, op: Shift, size: Size, x: FloatReg, count: Operand) {
        let bits = 8 * size.bytes() as u32;
        let sign = unsigned(op == Shift::RightSigned);
        if let Imm(count) = count {
            let count = count as u32 & (bits - 1);
            return match op {
                _ if count == 0 => {}
                Shift::Left => self.vv(SHIFT_LEFT | (bits + count) << 16, x, x),
                _ => self.vv(SHIFT_RIGHT | sign | (2 * bits - count) << 16, x, x),
            };
        }
        self.alu(Alu::And, W32, T0, count, Imm(i64::from(bits) - 1));
        if op != Shift::Left {
            // `neg`: by less than 0 is to the right.
            self.rrr(0x4b00_0000, T0, ZERO, T0);
        }
        self.splat(size, F0, Operand::Reg(T0));
        // `sshl`, `ushl`, which only use the lowest byte of each lane.
        self.fff(0x4e20_4400 | sign | lanes(size), x, x, F0);
    }
}
