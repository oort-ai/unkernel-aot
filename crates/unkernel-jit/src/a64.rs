//! Machine code for AArch64.
//!
//! `x16`, `x17`, `x15`, `d16` and `d17` are for the assembler: any method may change
//! them. All others can have the same register as source and destination. `x18` is
//! never used, as some systems have it for themselves.

#[cfg(all(feature = "direct", not(windows)))]
#[path = "a64/direct.rs"]
pub mod direct;
#[path = "a64/vector.rs"]
mod vector;

#[cfg(all(feature = "direct", not(windows)))]
use crate::direct::decode::{
    Inst,
    vector::{Crypto, Vector},
};
use crate::ops::Operand::{Imm, Slot};
use crate::ops::{
    Address, Alu, AtomicOp, Cond, FloatBinary, FloatCond, FloatUnary, Frame, Label, Shift, Size,
    Width::{self, W32, W64},
};
use crate::{Error, Links, Trap};

pub type Operand = crate::ops::Operand<Reg>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg(pub u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloatReg(pub u8);

const fn x(number: u8) -> Reg {
    Reg(number)
}

const X0: Reg = x(0);
/// For the assembler.
const T0: Reg = x(16);
const T1: Reg = x(17);
/// The same, for what is too far away for an instruction.
const FAR: Reg = x(15);
/// The address of the guest's memory.
const MEMORY: Reg = x(28);
const FP: Reg = x(29);
const LR: Reg = x(30);
/// Depending on the instruction, 31 is one of these.
const SP: Reg = x(31);
const ZERO: Reg = x(31);

const F0: FloatReg = FloatReg(16);
const F1: FloatReg = FloatReg(17);

/// For the operand stack. The first one takes the result of a block. Calls change them.
pub const TEMPS: [Reg; 6] = [x(9), x(10), x(11), x(12), x(13), x(14)];
/// What `Asm::find_code` finds: one of them, as they are not in use by then.
const CODE: Reg = TEMPS[5];
pub const FLOAT_TEMPS: [FloatReg; 4] = [FloatReg(18), FloatReg(19), FloatReg(20), FloatReg(21)];
/// For locals.
pub const LOCALS: [Reg; 17] = [
    x(19),
    x(20),
    x(21),
    x(22),
    x(23),
    x(24),
    x(25),
    x(26),
    x(27),
    x(1),
    x(2),
    x(3),
    x(4),
    x(5),
    x(6),
    x(7),
    x(8),
];

/// All arguments of what is called are in registers.
pub const CALL_SLOTS: u32 = 0;

/// Whether a called function can change it.
pub fn is_volatile(reg: Reg) -> bool {
    reg.0 <= 18
}

/// Conditions, as they are encoded.
mod cc {
    pub const EQ: u32 = 0;
    pub const NE: u32 = 1;
    pub const HS: u32 = 2;
    pub const LO: u32 = 3;
    pub const MI: u32 = 4;
    pub const VS: u32 = 6;
    pub const HI: u32 = 8;
    pub const LS: u32 = 9;
    pub const GE: u32 = 10;
    pub const LT: u32 = 11;
    pub const GT: u32 = 12;
    pub const LE: u32 = 13;
}

fn code(cond: Cond) -> u32 {
    match cond {
        Cond::Eq => cc::EQ,
        Cond::Ne => cc::NE,
        Cond::LtS => cc::LT,
        Cond::GeS => cc::GE,
        Cond::LtU => cc::LO,
        Cond::GeU => cc::HS,
        Cond::GtS => cc::GT,
        Cond::LeS => cc::LE,
        Cond::GtU => cc::HI,
        Cond::LeU => cc::LS,
    }
}

/// Every AArch64 has all instructions that this uses.
#[derive(Clone, Copy, Debug)]
pub struct Features;

impl Features {
    pub fn detect() -> Self {
        Self
    }

    /// Whether the code of `direct` can have this instruction.
    #[cfg(all(feature = "direct", not(windows)))]
    pub fn has(self, inst: &Inst) -> bool {
        use Crypto::*;
        use std::arch::is_aarch64_feature_detected as has;
        match inst {
            Inst::Checksum { .. } => has!("crc"),
            Inst::Atomic { .. } => has!("lse"),
            Inst::Vectors(Vector::Crypto { op, .. }) => match op {
                AesRound { .. } | AesMix { .. } | CarrylessMul { .. } => has!("aes"),
                Sha1Hash(_) | Sha1Rotate | Sha1Schedule0 | Sha1Schedule1 => has!("sha2"),
                Sha256Hash { .. } | Sha256Schedule0 | Sha256Schedule1 => has!("sha2"),
                Sha512Hash { .. } | Sha512Schedule0 | Sha512Schedule1 => has!("sha3"),
                Xor3(_) | ClearXor(_) | RotateXor | XorRotate(_) => has!("sha3"),
            },
            _ => true,
        }
    }

    /// Whether it has all that `direct` uses.
    #[cfg(all(feature = "direct", not(windows)))]
    pub fn direct(self) -> bool {
        true
    }

    #[cfg(test)]
    pub fn least() -> Self {
        Self
    }
}

/// How an instruction has its distance to a label.
#[derive(Clone, Copy)]
enum Jump {
    /// `b`
    Always,
    /// `b.cond`
    If,
    /// `adr`. It counts bytes, the lowest two bits of which are elsewhere, and 0. Also
    /// `ldr`, which counts words.
    Address,
    /// `tbz`
    #[cfg(all(feature = "direct", not(windows)))]
    Bit,
}

const UNBOUND: u32 = u32::MAX;

pub struct Asm {
    code: Vec<u32>,
    /// Their places in the code.
    labels: Vec<u32>,
    jumps: Vec<(u32, Jump, Label)>,
    /// Each starts at a label, and has distances from there.
    tables: Vec<(Label, Vec<Label>)>,
    /// Those of vectors.
    constants: Vec<(Label, [u8; 16])>,
    bytes: Vec<u8>,
}

fn wide(width: Width) -> u32 {
    u32::from(width == W64) << 31
}

/// The type of a float, in many instructions.
fn double(width: Width) -> u32 {
    u32::from(width == W64) << 22
}

/// The constant of a logical instruction: `n`, `immr` and `imms`. It has to be a run
/// of ones, rotated, in 2, 4, 8, 16, 32 or 64 bits that repeat.
fn logical(value: u64, width: Width) -> Option<u32> {
    let value = if width == W32 { value & 0xffff_ffff | value << 32 } else { value };
    if value == 0 || value == u64::MAX {
        return None;
    }
    let mut size = 64;
    while size > 2 {
        let half = size / 2;
        let mask = (1u64 << half) - 1;
        if value & mask != value >> half & mask {
            break;
        }
        size = half;
    }
    let mask = u64::MAX >> (64 - size);
    let element = value & mask;
    let ones = element.count_ones();
    // Turns the run to the lowest bits. If it wraps around, the zeros do not.
    let start = if element & 1 != 0 && element >> (size - 1) & 1 != 0 {
        size - (!element & mask).leading_zeros().wrapping_sub(64 - size)
    } else {
        element.trailing_zeros()
    } % size;
    let turned = if start == 0 { element } else { (element >> start | element << (size - start)) & mask };
    if turned != u64::MAX >> (64 - ones) {
        return None;
    }
    let immr = (size - start) % size;
    let imms = (!(2 * size - 1) & 0x3f) | (ones - 1);
    Some(u32::from(size == 64) << 22 | immr << 16 | imms << 10)
}

impl Asm {
    pub fn new(_: Features) -> Self {
        Self {
            code: Vec::new(),
            labels: Vec::new(),
            jumps: Vec::new(),
            tables: Vec::new(),
            constants: Vec::new(),
            bytes: Vec::new(),
        }
    }

    /// Forgets everything but the memory it uses.
    pub fn clear(&mut self) {
        self.code.clear();
        self.labels.clear();
        self.jumps.clear();
        self.tables.clear();
        self.constants.clear();
        self.bytes.clear();
    }

    pub fn len(&self) -> usize {
        self.code.len() * 4
    }

    pub fn label(&mut self) -> Label {
        self.labels.push(UNBOUND);
        Label(self.labels.len() as u32 - 1)
    }

    pub fn bind(&mut self, label: Label) {
        self.labels[label.0 as usize] = self.code.len() as u32;
    }

    /// Fills in all distances, and returns the code.
    pub fn finish(&mut self) -> Result<&[u8], Error> {
        for (start, targets) in std::mem::take(&mut self.tables) {
            self.bind(start);
            let start = self.code.len() as u32;
            for target in targets {
                self.code.push(self.labels[target.0 as usize].wrapping_sub(start).wrapping_mul(4));
            }
        }
        self.place_constants();
        for (at, jump, label) in &self.jumps {
            let target = self.labels[label.0 as usize];
            debug_assert_ne!(target, UNBOUND);
            let distance = target.wrapping_sub(*at) as i32;
            let (bits, shift) = match jump {
                Jump::Always => (26, 0),
                Jump::If | Jump::Address => (19, 5),
                #[cfg(all(feature = "direct", not(windows)))]
                Jump::Bit => (14, 5),
            };
            // 1 MiB for most. kwemu's functions have 40 KiB of code.
            if distance >= 1 << (bits - 1) || distance < -1 << (bits - 1) {
                return Err(Error::Unsupported("a function this long".into()));
            }
            self.code[*at as usize] |= (distance as u32 & ((1 << bits) - 1)) << shift;
        }
        self.bytes.extend(self.code.iter().flat_map(|word| word.to_le_bytes()));
        Ok(&self.bytes)
    }

    // Encoding.

    #[inline]
    fn put(&mut self, word: u32) {
        self.code.push(word);
    }

    /// The usual places of three registers.
    #[inline]
    fn rrr(&mut self, opcode: u32, to: Reg, x: Reg, y: Reg) {
        self.put(opcode | u32::from(y.0) << 16 | u32::from(x.0) << 5 | u32::from(to.0));
    }

    #[inline]
    fn rr(&mut self, opcode: u32, to: Reg, from: Reg) {
        self.rrr(opcode, to, from, X0);
    }

    fn fff(&mut self, opcode: u32, to: FloatReg, x: FloatReg, y: FloatReg) {
        self.rrr(opcode, Reg(to.0), Reg(x.0), Reg(y.0));
    }

    /// The register it is in, or `scratch`. 0 is in one, for instructions where 31 is
    /// not the stack pointer.
    #[inline]
    fn reg_or(&mut self, x: Operand, scratch: Reg) -> Reg {
        match x {
            Operand::Reg(r) => r,
            Imm(0) => ZERO,
            _ => {
                self.mov(scratch, x);
                scratch
            }
        }
    }

    /// An access to a slot of the frame, by an instruction whose offset is counted in
    /// 8 bytes.
    fn slot(&mut self, opcode: u32, reg: u8, slot: u32) {
        if slot < 4096 {
            self.put(opcode | slot << 10 | u32::from(SP.0) << 5 | u32::from(reg));
        } else {
            // `add far, sp, #slot * 8 / 4096, lsl #12`
            let (high, low) = (slot >> 9, slot & 511);
            debug_assert!(high < 4096);
            self.put(0x9140_0000 | high << 10 | u32::from(SP.0) << 5 | u32::from(FAR.0));
            self.put(opcode | low << 10 | u32::from(FAR.0) << 5 | u32::from(reg));
        }
    }

    // Integers.

    /// All 64 bits. Does not change flags.
    pub fn mov(&mut self, to: Reg, from: Operand) {
        match from {
            Operand::Reg(r) if r == to => {}
            // `orr to, xzr, r`
            Operand::Reg(r) => self.rrr(0xaa00_0000, to, ZERO, r),
            Slot(slot) => self.slot(0xf940_0000, to.0, slot),
            Imm(value) => self.constant(to, value as u64),
        }
    }

    fn constant(&mut self, to: Reg, value: u64) {
        let reg = u32::from(to.0);
        if let Some(imm) = logical(value, W64) {
            // `orr to, xzr, #value`, unless one move does it.
            if value > 0xffff && !value > 0xffff {
                return self.put(0xb200_0000 | imm | u32::from(ZERO.0) << 5 | reg);
            }
        }
        let halves = [0, 1, 2, 3].map(|i| (value >> (16 * i)) as u16);
        let count = |of: u16| halves.iter().filter(|half| **half == of).count();
        // `movn` starts with all ones, `movz` with zeros. `movk` changes a part.
        let (rest, first, invert) =
            if count(0xffff) > count(0) { (0xffff, 0x9280_0000, 0xffff) } else { (0, 0xd280_0000, 0) };
        let mut opcode: u32 = first;
        let mut change = invert;
        for (i, half) in halves.into_iter().enumerate() {
            if half != rest {
                self.put(opcode | (i as u32) << 21 | u32::from(half ^ change) << 5 | reg);
                (opcode, change) = (0xf280_0000, 0);
            }
        }
        if opcode == first {
            self.put(first | reg);
        }
    }

    /// Does not change flags.
    pub fn store_slot(&mut self, slot: u32, from: Operand) {
        let from = self.reg_or(from, T0);
        self.slot(0xf900_0000, from.0, slot);
    }

    pub fn zero_extend(&mut self, to: Reg, from: Operand) {
        match from {
            Imm(value) => self.constant(to, u64::from(value as u32)),
            _ => {
                let from = self.reg_or(from, to);
                self.rrr(0x2a00_0000, to, ZERO, from);
            }
        }
    }

    /// Of the lowest bits: 8, 16, or 32.
    pub fn sign_extend(&mut self, width: Width, bits: u32, to: Reg, from: Operand) {
        let from = self.reg_or(from, T0);
        // `sbfm to, from, #0, #bits - 1`
        self.rr(0x1300_0000 | wide(width) | wide(width) >> 9 | (bits - 1) << 10, to, from);
    }

    pub fn alu(&mut self, op: Alu, width: Width, to: Reg, mut x: Operand, mut y: Operand) {
        if op != Alu::Sub && matches!(x, Imm(_)) {
            std::mem::swap(&mut x, &mut y);
        }
        let a = self.reg_or(x, T0);
        if let Imm(value) = y {
            let value = if width == W32 { u64::from(value as u32) } else { value as u64 };
            let done = match op {
                Alu::Add | Alu::Sub if a == ZERO => false,
                Alu::Add => self.add_constant(width, to, a, value),
                Alu::Sub => self.add_constant(width, to, a, value.wrapping_neg()),
                Alu::And => self.logical_constant(0x1200_0000, width, to, a, value),
                Alu::Or => self.logical_constant(0x3200_0000, width, to, a, value),
                Alu::Xor => self.logical_constant(0x5200_0000, width, to, a, value),
                Alu::Mul => false,
            };
            if done {
                return;
            }
        }
        let b = self.reg_or(y, T1);
        let opcode = match op {
            Alu::Add => 0x0b00_0000,
            Alu::Sub => 0x4b00_0000,
            Alu::And => 0x0a00_0000,
            Alu::Or => 0x2a00_0000,
            Alu::Xor => 0x4a00_0000,
            // `madd`, with zero.
            Alu::Mul => 0x1b00_7c00,
        };
        self.rrr(opcode | wide(width), to, a, b);
    }

    /// Whether there was an instruction for it, or two. Here, 31 is the stack pointer.
    fn add_constant(&mut self, width: Width, to: Reg, x: Reg, value: u64) -> bool {
        let negative =
            if width == W32 { u64::from((value as u32).wrapping_neg()) } else { value.wrapping_neg() };
        let (opcode, value) = if value < 1 << 24 { (0x1100_0000, value) } else { (0x5100_0000, negative) };
        if value >= 1 << 24 {
            return false;
        }
        let (low, high) = (value as u32 & 0xfff, value as u32 >> 12);
        let mut from = x;
        if high != 0 {
            self.rr(opcode | wide(width) | 1 << 22 | high << 10, to, from);
            from = to;
        }
        if low != 0 || high == 0 {
            self.rr(opcode | wide(width) | low << 10, to, from);
        }
        true
    }

    fn logical_constant(&mut self, opcode: u32, width: Width, to: Reg, x: Reg, value: u64) -> bool {
        let Some(imm) = logical(value, width) else { return false };
        self.rr(opcode | wide(width) | imm, to, x);
        true
    }

    pub fn shift(&mut self, op: Shift, width: Width, to: Reg, x: Operand, count: Operand) {
        let bits = width.bits();
        // Also one more bit in some instructions.
        let wide = wide(width);
        let n = wide >> 9;
        if let Imm(count) = count {
            let count = count as u32 & (bits - 1);
            let from = self.reg_or(x, T0);
            let left = (bits - count) & (bits - 1);
            return match op {
                Shift::Left => {
                    self.rr(0x5300_0000 | wide | n | left << 16 | (bits - 1 - count) << 10, to, from);
                }
                Shift::RightUnsigned => {
                    self.rr(0x5300_0000 | wide | n | count << 16 | (bits - 1) << 10, to, from);
                }
                Shift::RightSigned => {
                    self.rr(0x1300_0000 | wide | n | count << 16 | (bits - 1) << 10, to, from);
                }
                // `extr`, of the same register twice.
                Shift::RotateLeft => self.rrr(0x1380_0000 | wide | n | left << 10, to, from, from),
                Shift::RotateRight => self.rrr(0x1380_0000 | wide | n | count << 10, to, from, from),
            };
        }
        let mut count = self.reg_or(count, T1);
        let from = self.reg_or(x, T0);
        let opcode = match op {
            Shift::Left => 0x1ac0_2000,
            Shift::RightUnsigned => 0x1ac0_2400,
            Shift::RightSigned => 0x1ac0_2800,
            Shift::RotateRight => 0x1ac0_2c00,
            Shift::RotateLeft => {
                // `neg`
                self.rrr(0x4b00_0000, T1, ZERO, count);
                count = T1;
                0x1ac0_2c00
            }
        };
        self.rrr(opcode | wide, to, from, count);
    }

    /// Jumps to `zero` or `overflow` where the processor would make up a result.
    #[allow(clippy::too_many_arguments)]
    pub fn divide(
        &mut self,
        width: Width,
        signed: bool,
        remainder: bool,
        to: Reg,
        x: Operand,
        y: Operand,
        zero: Label,
        overflow: Label,
    ) {
        let y = self.reg_or(y, T1);
        let x = self.reg_or(x, T0);
        self.compare(width, Operand::Reg(y), Imm(0));
        self.jump_on(cc::EQ, zero);
        if signed && !remainder {
            // `cmn y, #1`, then `ccmp x, #1, #0, eq`, which only overflows for the least
            // integer. If `y` is not -1, it clears the flag.
            self.rr(0x3100_0400 | wide(width), ZERO, y);
            self.put(0x7a40_0800 | wide(width) | 1 << 16 | cc::EQ << 12 | u32::from(x.0) << 5);
            self.jump_on(cc::VS, overflow);
        }
        let opcode = if signed { 0x1ac0_0c00 } else { 0x1ac0_0800 };
        if remainder {
            self.rrr(opcode | wide(width), FAR, x, y);
            // `msub`: x - quotient * y
            self.rrr(0x1b00_8000 | wide(width) | u32::from(x.0) << 10, to, FAR, y);
        } else {
            self.rrr(opcode | wide(width), to, x, y);
        }
    }

    pub fn leading_zeros(&mut self, width: Width, to: Reg, x: Operand) {
        let x = self.reg_or(x, T0);
        self.rr(0x5ac0_1000 | wide(width), to, x);
    }

    pub fn trailing_zeros(&mut self, width: Width, to: Reg, x: Operand) {
        let x = self.reg_or(x, T0);
        // `rbit`
        self.rr(0x5ac0_0000 | wide(width), T0, x);
        self.rr(0x5ac0_1000 | wide(width), to, T0);
    }

    pub fn count_ones(&mut self, width: Width, to: Reg, x: Operand) -> Result<(), Error> {
        let x = self.reg_or(x, T0);
        // `fmov`, which clears the rest, `cnt v.8b`, `addv b, v.8b`, `fmov`
        self.float_from_reg(width, F0, x);
        self.fff(0x0e20_5800, F0, F0, FloatReg(0));
        self.fff(0x0e31_b800, F0, F0, FloatReg(0));
        self.float_to_bits(W32, to, F0);
        Ok(())
    }

    // Flags and jumps.

    /// Sets the flags for `set`, `select` and `jump_if`.
    pub fn compare(&mut self, width: Width, x: Operand, y: Operand) {
        let x = self.reg_or(x, T0);
        if let Imm(value) = y
            && x != ZERO
        {
            let value = if width == W32 { i64::from(value as i32) } else { value };
            // `subs`, or `adds` of its negative.
            for (opcode, value) in [(0x7100_0000, value), (0x3100_0000, value.wrapping_neg())] {
                let shift = u32::from(value & 0xfff == 0 && value != 0);
                let value = value >> (12 * shift);
                // Adding 0 does not set the carry like subtracting it.
                if (0..4096).contains(&value) && (value != 0 || opcode == 0x7100_0000) {
                    return self.rr(opcode | wide(width) | shift << 22 | (value as u32) << 10, ZERO, x);
                }
            }
        }
        let y = self.reg_or(y, T1);
        self.rrr(0x6b00_0000 | wide(width), ZERO, x, y);
    }

    pub fn set(&mut self, cond: Cond, to: Reg) {
        self.set_on(code(cond), to);
    }

    fn set_on(&mut self, code: u32, to: Reg) {
        // `csinc to, wzr, wzr, !cond`
        self.rrr(0x1a80_0400 | (code ^ 1) << 12, to, ZERO, ZERO);
    }

    /// All 64 bits of `x` if the condition holds, or of `y`.
    pub fn select(&mut self, cond: Cond, to: Reg, x: Operand, y: Operand) {
        let x = self.reg_or(x, T0);
        let y = self.reg_or(y, T1);
        self.rrr(0x9a80_0000 | code(cond) << 12, to, x, y);
    }

    pub fn jump(&mut self, label: Label) {
        self.jumps.push((self.code.len() as u32, Jump::Always, label));
        self.put(0x1400_0000);
    }

    pub fn jump_if(&mut self, cond: Cond, label: Label) {
        self.jump_on(code(cond), label);
    }

    fn jump_on(&mut self, code: u32, label: Label) {
        self.jumps.push((self.code.len() as u32, Jump::If, label));
        self.put(0x5400_0000 | code);
    }

    /// Of 32 bits is `index`.
    pub fn jump_table(&mut self, index: Operand, targets: Vec<Label>, default: Label) {
        self.zero_extend(T0, index);
        self.compare(W64, Operand::Reg(T0), Imm(targets.len() as i64));
        self.jump_on(cc::HS, default);
        let table = self.label();
        self.jumps.push((self.code.len() as u32, Jump::Address, table));
        self.put(0x1000_0000 | u32::from(FAR.0));
        // `ldrsw t1, [far, t0, lsl #2]`
        self.rrr(0xb8a0_7800, T1, FAR, T0);
        self.rrr(0x8b00_0000, T1, FAR, T1);
        self.put(0xd61f_0000 | u32::from(T1.0) << 5);
        self.tables.push((table, targets));
    }

    // Memory.

    /// An access to the guest's memory. `opcode` is the form with a constant offset,
    /// counted in the size of the access.
    fn guest(&mut self, opcode: u32, size: Size, reg: u8, address: Address<Reg>) {
        let Address { base, offset } = address;
        let (base, offset) = match base {
            None => (MEMORY, offset),
            Some(base) if offset == 0 => {
                // The form with a register as the offset, all 64 bits of which count.
                return self.rrr(opcode & !(1 << 24) | 0x0020_6800, Reg(reg), MEMORY, base);
            }
            Some(base) => {
                self.rrr(0x8b00_0000, FAR, MEMORY, base);
                (FAR, offset)
            }
        };
        let scaled = offset / size.bytes();
        if offset % size.bytes() == 0 && scaled < 4096 {
            return self.put(opcode | (scaled as u32) << 10 | u32::from(base.0) << 5 | u32::from(reg));
        }
        // The value to store can be in the other one, which is `T0`.
        self.constant(T1, offset);
        self.rrr(opcode & !(1 << 24) | 0x0020_6800, Reg(reg), base, T1);
    }

    pub fn load(&mut self, size: Size, signed: bool, width: Width, to: Reg, from: Address<Reg>) {
        let kind = match (signed && size != Size::B8 && !(size == Size::B4 && width == W32), width) {
            (false, _) => 1,
            (true, W64) => 2,
            (true, W32) => 3,
        };
        self.guest(0x3900_0000 | (size as u32) << 30 | kind << 22, size, to.0, from);
    }

    pub fn store(&mut self, size: Size, from: Operand, to: Address<Reg>) {
        let from = self.reg_or(from, T0);
        self.guest(0x3900_0000 | (size as u32) << 30, size, from.0, to);
    }

    /// Jumps if the address is not a multiple of the size.
    pub fn jump_if_unaligned(&mut self, size: Size, address: Address<Reg>, label: Label) {
        let mask = size.bytes() - 1;
        let low = match address.base {
            Some(base) if address.offset & mask == 0 => base,
            Some(base) => {
                self.alu(Alu::Add, W64, T0, Operand::Reg(base), Imm(address.offset as i64));
                T0
            }
            None => {
                self.constant(T0, address.offset);
                T0
            }
        };
        // `tst`
        self.logical_constant(0x7200_0000, W64, ZERO, low, mask);
        self.jump_on(cc::NE, label);
    }

    /// The address, for instructions that take no offset.
    fn whole_address(&mut self, address: Address<Reg>) {
        let base = match address.base {
            Some(base) => {
                self.rrr(0x8b00_0000, FAR, MEMORY, base);
                FAR
            }
            None => MEMORY,
        };
        self.alu(Alu::Add, W64, FAR, Operand::Reg(base), Imm(address.offset as i64));
    }

    pub fn atomic_load(&mut self, size: Size, to: Reg, from: Address<Reg>) {
        self.whole_address(from);
        // `ldar`
        self.rr(0x08df_fc00 | (size as u32) << 30, to, FAR);
    }

    pub fn atomic_store(&mut self, size: Size, from: Operand, to: Address<Reg>) {
        // Uses `T1`, perhaps.
        self.whole_address(to);
        let from = self.reg_or(from, T0);
        // `stlr`
        self.rr(0x089f_fc00 | (size as u32) << 30, from, FAR);
    }

    /// Stores `T1` or another one, if nobody else has since `ldaxr`, and otherwise jumps.
    fn store_exclusive(&mut self, size: Size, from: Reg, scratch: Reg, again: Label) {
        // `stlxr`
        self.rrr(0x0800_fc00 | (size as u32) << 30, from, FAR, scratch);
        self.compare(W32, Operand::Reg(scratch), Imm(0));
        self.jump_on(cc::NE, again);
    }

    /// Puts what was there in `to`.
    pub fn atomic_change(
        &mut self,
        op: AtomicOp,
        size: Size,
        to: Reg,
        operand: Reg,
        address: Address<Reg>,
        scratch: Reg,
    ) {
        self.whole_address(address);
        let again = self.label();
        self.bind(again);
        // `ldaxr`
        self.rr(0x085f_fc00 | (size as u32) << 30, T0, FAR);
        let new = match op {
            AtomicOp::Swap => operand,
            AtomicOp::Alu(op) => {
                self.alu(op, W64, T1, Operand::Reg(T0), Operand::Reg(operand));
                T1
            }
        };
        self.store_exclusive(size, new, scratch, again);
        self.mov(to, Operand::Reg(T0));
    }

    /// Puts what was there in `to`, and stores `new` if that is `expected`, all of whose
    /// bits count.
    pub fn atomic_exchange(
        &mut self,
        size: Size,
        to: Reg,
        [expected, new]: [Reg; 2],
        address: Address<Reg>,
        scratch: Reg,
    ) {
        self.whole_address(address);
        let (again, done) = (self.label(), self.label());
        self.bind(again);
        self.rr(0x085f_fc00 | (size as u32) << 30, T0, FAR);
        self.compare(W64, Operand::Reg(T0), Operand::Reg(expected));
        self.jump_on(cc::NE, done);
        self.store_exclusive(size, new, scratch, again);
        self.bind(done);
        self.mov(to, Operand::Reg(T0));
    }

    pub fn fence(&mut self) {
        // `dmb ish`
        self.put(0xd503_3bbf);
    }

    // Floats.

    pub fn float_mov(&mut self, to: FloatReg, from: FloatReg) {
        if to != from {
            self.fff(0x1e60_4000, to, from, FloatReg(0));
        }
    }

    pub fn float_load(&mut self, width: Width, to: FloatReg, from: Address<Reg>) {
        let size = if width == W64 { Size::B8 } else { Size::B4 };
        self.guest(0x3d40_0000 | (size as u32) << 30, size, to.0, from);
    }

    pub fn float_store(&mut self, width: Width, from: FloatReg, to: Address<Reg>) {
        let size = if width == W64 { Size::B8 } else { Size::B4 };
        self.guest(0x3d00_0000 | (size as u32) << 30, size, from.0, to);
    }

    pub fn float_load_slot(&mut self, to: FloatReg, slot: u32) {
        self.slot(0xfd40_0000, to.0, slot);
    }

    pub fn float_store_slot(&mut self, slot: u32, from: FloatReg) {
        self.slot(0xfd00_0000, from.0, slot);
    }

    /// Copies the bits.
    pub fn float_from_bits(&mut self, to: FloatReg, from: Operand) {
        let from = self.reg_or(from, T0);
        self.float_from_reg(W64, to, from);
    }

    fn float_from_reg(&mut self, width: Width, to: FloatReg, from: Reg) {
        self.rr(0x1e27_0000 | wide(width) | double(width), Reg(to.0), from);
    }

    pub fn float_to_bits(&mut self, width: Width, to: Reg, from: FloatReg) {
        self.rr(0x1e26_0000 | wide(width) | double(width), to, Reg(from.0));
    }

    pub fn float_binary(&mut self, op: FloatBinary, width: Width, to: FloatReg, x: FloatReg, y: FloatReg) {
        let opcode = match op {
            FloatBinary::Mul => 0x1e20_0800,
            FloatBinary::Div => 0x1e20_1800,
            FloatBinary::Add => 0x1e20_2800,
            FloatBinary::Sub => 0x1e20_3800,
            FloatBinary::Max => 0x1e20_4800,
            FloatBinary::Min => 0x1e20_5800,
            FloatBinary::CopySign => {
                // `movi d, #0`, `fneg`: only the sign. Then `bit`, which copies the bits of
                // `y` that are set there.
                self.fff(0x2f00_e400, F1, FloatReg(0), FloatReg(0));
                self.fff(0x1e21_4000 | double(width), F1, F1, FloatReg(0));
                self.float_mov(F0, x);
                self.fff(0x2ea0_1c00, F0, y, F1);
                return self.float_mov(to, F0);
            }
        };
        self.fff(opcode | double(width), to, x, y);
    }

    pub fn float_unary(
        &mut self,
        op: FloatUnary,
        width: Width,
        to: FloatReg,
        x: FloatReg,
    ) -> Result<(), Error> {
        let opcode = match op {
            FloatUnary::Abs => 0x1e20_c000,
            FloatUnary::Neg => 0x1e21_4000,
            FloatUnary::Sqrt => 0x1e21_c000,
            FloatUnary::Nearest => 0x1e24_4000,
            FloatUnary::Ceil => 0x1e24_c000,
            FloatUnary::Floor => 0x1e25_4000,
            FloatUnary::Trunc => 0x1e25_c000,
        };
        self.fff(opcode | double(width), to, x, FloatReg(0));
        Ok(())
    }

    pub fn float_compare(&mut self, cond: FloatCond, width: Width, to: Reg, x: FloatReg, y: FloatReg) {
        self.fff(0x1e20_2000 | double(width), FloatReg(0), x, y);
        // None but `NE` holds if one is not a number.
        let code = match cond {
            FloatCond::Eq => cc::EQ,
            FloatCond::Ne => cc::NE,
            FloatCond::Lt => cc::MI,
            FloatCond::Le => cc::LS,
            FloatCond::Gt => cc::GT,
            FloatCond::Ge => cc::GE,
        };
        self.set_on(code, to);
    }

    /// To `width`, from the other one.
    pub fn float_convert(&mut self, width: Width, to: FloatReg, x: FloatReg) {
        let opcode = if width == W64 { 0x1e22_c000 } else { 0x1e62_4000 };
        self.fff(opcode, to, x, FloatReg(0));
    }

    pub fn float_from_int(&mut self, width: Width, to: FloatReg, int: Width, signed: bool, from: Operand) {
        let from = self.reg_or(from, T0);
        let opcode = if signed { 0x1e22_0000 } else { 0x1e23_0000 };
        self.rr(opcode | wide(int) | double(width), Reg(to.0), from);
    }

    /// The nearest integer towards zero that there is, or 0 for what is not a number.
    pub fn float_to_int(&mut self, width: Width, x: FloatReg, int: Width, signed: bool, to: Reg) {
        let opcode = if signed { 0x1e38_0000 } else { 0x1e39_0000 };
        self.rr(opcode | wide(int) | double(width), to, Reg(x.0));
    }

    // The function.

    /// Calls `callee` with the context and `args`, none of which is in a register that
    /// a call can change. Jumps to `leave` if it trapped. The result is where
    /// `call_result` says.
    pub fn call(&mut self, callee: usize, context: u32, args: [Operand; 5], leave: Label) {
        for (i, arg) in args.into_iter().enumerate() {
            self.mov(x(i as u8 + 1), arg);
        }
        self.mov(X0, Slot(context));
        self.constant(T0, callee as u64);
        // `blr`
        self.put(0xd63f_0000 | u32::from(T0.0) << 5);
        self.mov(T0, Slot(context));
        // `ldr w17, [x16]`
        self.rr(0xb940_0000, T1, T0);
        self.compare(W32, Operand::Reg(T1), Imm(0));
        self.jump_on(cc::NE, leave);
    }

    /// Finds the code of the function at `index`, for `jump_to_code`. Jumps to `other` if
    /// it is not compiled.
    pub fn find_code(&mut self, index: Operand, links: Links, other: Label) {
        self.alu(Alu::Sub, W32, CODE, index, Imm(links.first.into()));
        self.compare(W32, Operand::Reg(CODE), Imm(links.count.into()));
        self.jump_on(cc::HS, other);
        self.constant(T0, links.code as u64);
        // `ldr code, [x16, code, uxtw #3]`
        self.rrr(0xf860_5800, CODE, T0, CODE);
        self.compare(W64, Operand::Reg(CODE), Imm(0));
        self.jump_on(cc::EQ, other);
    }

    /// After `find_code`, puts `args` where `jump_to_code` expects them. None is in a
    /// register that a call can change. `TEMPS` are not in use any more.
    pub fn pass(&mut self, args: [Operand; 4]) {
        for (i, arg) in args.into_iter().enumerate() {
            self.mov(x(i as u8 + 1), arg);
        }
    }

    /// Ends the function by going on in the code that `find_code` found.
    pub fn jump_to_code(&mut self, frame: &Frame<Reg>) {
        self.mov(X0, Slot(frame.context));
        // `str code, [x0, #8]`
        self.rr(0xf900_0400, CODE, X0);
        self.restore(frame);
        // `ldr x16, [code]`, `br x16`
        self.rr(0xf940_0000, T0, CODE);
        self.put(0xd61f_0000 | u32::from(T0.0) << 5);
    }

    /// Until something else is done, other than loading from slots.
    pub fn call_result(&self) -> Reg {
        X0
    }

    /// Tells the caller of the trap.
    pub fn trap(&mut self, trap: Trap, context: u32) {
        self.mov(T0, Slot(context));
        self.constant(T1, trap as u64);
        // `str w17, [x16]`
        self.rr(0xb900_0000, T1, T0);
    }

    /// What has to be written to the stack: the caller's registers, in pairs.
    fn pairs(frame: &Frame<Reg>) -> Vec<[Reg; 2]> {
        let mut pairs = vec![[FP, LR]];
        let mut saved = frame.saved.iter().copied().chain([MEMORY]);
        while let Some(first) = saved.next() {
            pairs.push([first, saved.next().unwrap_or(ZERO)]);
        }
        pairs
    }

    /// What the stack pointer goes down by, after the registers are saved.
    fn frame_size(frame: &Frame<Reg>) -> u32 {
        frame.slots.next_multiple_of(2) * 8
    }

    /// `stp a, b, [sp, #-16]!`, or `ldp a, b, [sp], #16`
    fn pair(&mut self, opcode: u32, [a, b]: [Reg; 2]) {
        self.put(opcode | u32::from(b.0) << 10 | u32::from(SP.0) << 5 | u32::from(a.0));
    }

    /// Returns the first of `TEMPS`.
    pub fn leave(&mut self, frame: &Frame<Reg>) {
        self.mov(X0, Operand::Reg(TEMPS[0]));
        self.restore(frame);
        self.put(0xd65f_03c0);
    }

    /// Gives the caller its registers and its stack.
    fn restore(&mut self, frame: &Frame<Reg>) {
        self.add_constant(W64, SP, SP, Self::frame_size(frame).into());
        for pair in Self::pairs(frame).into_iter().rev() {
            self.pair(0xa8c1_0000, pair);
        }
    }

    /// The start of the function, which goes on at `body`.
    pub fn enter(&mut self, frame: &Frame<Reg>, body: Label) {
        let interpret = self.label();
        for (i, limit) in frame.limits.into_iter().enumerate() {
            if let Some(limit) = limit {
                self.compare(W64, Operand::Reg(x(i as u8 + 1)), Imm(limit as i64));
                self.jump_on(cc::HI, interpret);
            }
        }
        for pair in Self::pairs(frame) {
            self.pair(0xa9bf_0000, pair);
        }
        // The page after the stack must not be skipped.
        let size = Self::frame_size(frame);
        for page in 1..=size / 4096 {
            // `sub far, sp, #page, lsl #12`, `ldr xzr, [far]`
            self.rr(0xd140_0000 | page << 10, FAR, SP);
            self.rr(0xf940_0000, ZERO, FAR);
        }
        self.add_constant(W64, SP, SP, u64::from(size).wrapping_neg());
        self.store_slot(frame.context, Operand::Reg(X0));
        // They can be on their way to places that others are in.
        let from = [TEMPS[0], TEMPS[1], TEMPS[2], TEMPS[3]];
        for (i, from) in from.into_iter().enumerate() {
            if matches!(frame.params[i], Some(Operand::Reg(_))) {
                self.mov(from, Operand::Reg(x(i as u8 + 1)));
            }
        }
        for (i, to) in frame.params.into_iter().enumerate() {
            if let Some(Slot(to)) = to {
                self.store_slot(to, Operand::Reg(x(i as u8 + 1)));
            }
        }
        for (from, to) in from.into_iter().zip(frame.params) {
            if let Some(Operand::Reg(to)) = to {
                self.mov(to, Operand::Reg(from));
            }
        }
        for place in &frame.zero {
            match place {
                Operand::Reg(to) => self.constant(*to, 0),
                Slot(to) => self.store_slot(*to, Imm(0)),
                Imm(_) => {}
            }
        }
        self.constant(MEMORY, frame.memory as u64);
        self.jump(body);
        // Returns the last argument times 256.
        self.bind(interpret);
        self.shift(Shift::Left, W64, X0, Operand::Reg(x(4)), Imm(8));
        self.put(0xd65f_03c0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the processor makes of `n`, `immr` and `imms`, for 64 bits.
    fn decode(imm: u32) -> u64 {
        let (n, immr, imms) = (imm >> 22 & 1, imm >> 16 & 63, imm >> 10 & 63);
        let size = 1u32 << (31 - (n << 6 | !imms & 63).leading_zeros());
        let ones = (imms & (size - 1)) + 1;
        let run = u64::MAX >> (64 - ones);
        let turn = immr & (size - 1);
        let mask = u64::MAX >> (64 - size);
        let element = if turn == 0 { run } else { (run >> turn | run << (size - turn)) & mask };
        (0..64 / size).fold(0, |value, i| value | element << (i * size))
    }

    #[test]
    fn logical_constants() {
        let mut all = 0;
        for size in [2, 4, 8, 16, 32, 64] {
            for ones in 1..size {
                for turn in 0..size {
                    let run = u64::MAX >> (64 - ones);
                    let mask = u64::MAX >> (64 - size);
                    let element = if turn == 0 { run } else { (run >> turn | run << (size - turn)) & mask };
                    let value = (0..64 / size).fold(0, |value, i| value | element << (i * size));
                    assert_eq!(logical(value, W64).map(decode), Some(value), "{value:x}");
                    all += 1;
                }
            }
        }
        assert_eq!(all, 5334);
        for value in [0, u64::MAX, 5, 0x1234_5678, 0x8000_0000_0000_0005, 0xff00_ff00_ff00_ff01] {
            assert_eq!(logical(value, W64), None, "{value:x}");
        }
        assert_eq!(logical(0xffff_ffff, W32), None);
        assert_eq!(logical(0x8000_0001, W32).map(decode), Some(0x8000_0001_8000_0001));
    }
}
