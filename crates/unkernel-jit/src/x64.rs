//! Machine code for x86-64.
//!
//! `rax`, `rcx`, `rdx`, `xmm0` and `xmm1` are for the assembler: any method may
//! change them. All others can have the same register as source and destination.

#[cfg(all(feature = "direct", not(windows)))]
#[path = "x64/direct.rs"]
pub mod direct;
#[path = "x64/vector.rs"]
mod vector;

use std::arch::is_x86_feature_detected;

#[cfg(all(feature = "direct", not(windows)))]
use crate::direct::decode::{
    Inst,
    vector::{Crypto, Vector},
};
use crate::ops::{
    Address, Alu, AtomicOp, Cond, FloatBinary, FloatCond, FloatUnary, Frame, Label, Shift, Size,
    Width::{self, W32, W64},
};
use crate::{Error, Links, Trap};

pub type Operand = crate::ops::Operand<Reg>;
use crate::ops::Operand::{Imm, Slot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg(pub u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloatReg(pub u8);

const RAX: Reg = Reg(0);
const RCX: Reg = Reg(1);
const RDX: Reg = Reg(2);
const RBX: Reg = Reg(3);
const RSP: Reg = Reg(4);
const RBP: Reg = Reg(5);
const RSI: Reg = Reg(6);
const RDI: Reg = Reg(7);
const R8: Reg = Reg(8);
const R9: Reg = Reg(9);
const R10: Reg = Reg(10);
const R11: Reg = Reg(11);
const R12: Reg = Reg(12);
const R13: Reg = Reg(13);
const R14: Reg = Reg(14);
/// The address of the guest's memory.
const MEMORY: Reg = Reg(15);

const XMM0: FloatReg = FloatReg(0);
const XMM1: FloatReg = FloatReg(1);

/// For the operand stack. The first one takes the result of a block. Calls change them.
pub const TEMPS: [Reg; 4] = [R8, R9, R10, R11];
pub const FLOAT_TEMPS: [FloatReg; 4] = [FloatReg(2), FloatReg(3), FloatReg(4), FloatReg(5)];
/// For locals.
pub const LOCALS: [Reg; 7] = [RBX, RBP, RSI, RDI, R12, R13, R14];

const WINDOWS: bool = cfg!(windows);

/// Slots at the start of the frame that belong to functions that are called: on
/// Windows, a place for the four arguments in registers, and those that are not.
pub const CALL_SLOTS: u32 = if WINDOWS { 6 } else { 0 };

/// Whether a called function can change it.
pub fn is_volatile(reg: Reg) -> bool {
    matches!(reg, RSI | RDI) && !WINDOWS
}

/// Conditions, as they are encoded.
mod cc {
    pub const O: u8 = 0;
    pub const NO: u8 = 1;
    pub const B: u8 = 2;
    pub const AE: u8 = 3;
    pub const E: u8 = 4;
    pub const NE: u8 = 5;
    pub const BE: u8 = 6;
    pub const A: u8 = 7;
    pub const S: u8 = 8;
    pub const NS: u8 = 9;
    pub const P: u8 = 10;
    pub const NP: u8 = 11;
    pub const L: u8 = 12;
    pub const GE: u8 = 13;
    pub const LE: u8 = 14;
    pub const G: u8 = 15;
}

fn code(cond: Cond) -> u8 {
    match cond {
        Cond::Eq => cc::E,
        Cond::Ne => cc::NE,
        Cond::LtS => cc::L,
        Cond::GeS => cc::GE,
        Cond::LtU => cc::B,
        Cond::GeU => cc::AE,
        Cond::GtS => cc::G,
        Cond::LeS => cc::LE,
        Cond::GtU => cc::A,
        Cond::LeU => cc::BE,
    }
}

/// Instructions that not every x86-64 has.
#[derive(Clone, Copy, Debug, Default)]
pub struct Features {
    pub bmi1: bool,
    pub bmi2: bool,
    pub lzcnt: bool,
    pub popcnt: bool,
    pub sse41: bool,
    pub avx2: bool,
    pub fma: bool,
    #[cfg(all(feature = "direct", not(windows)))]
    pub sse42: bool,
    #[cfg(all(feature = "direct", not(windows)))]
    pub aes: bool,
    #[cfg(all(feature = "direct", not(windows)))]
    pub pclmul: bool,
    #[cfg(all(feature = "direct", not(windows)))]
    pub sha: bool,
}

impl Features {
    pub fn detect() -> Self {
        Self {
            bmi1: is_x86_feature_detected!("bmi1"),
            bmi2: is_x86_feature_detected!("bmi2"),
            lzcnt: is_x86_feature_detected!("lzcnt"),
            popcnt: is_x86_feature_detected!("popcnt"),
            sse41: is_x86_feature_detected!("sse4.1"),
            avx2: is_x86_feature_detected!("avx2"),
            fma: is_x86_feature_detected!("fma"),
            #[cfg(all(feature = "direct", not(windows)))]
            sse42: is_x86_feature_detected!("sse4.2"),
            #[cfg(all(feature = "direct", not(windows)))]
            aes: is_x86_feature_detected!("aes"),
            #[cfg(all(feature = "direct", not(windows)))]
            pclmul: is_x86_feature_detected!("pclmulqdq"),
            #[cfg(all(feature = "direct", not(windows)))]
            sha: is_x86_feature_detected!("sha"),
        }
    }

    /// Whether the code of `direct` can have this instruction.
    #[cfg(all(feature = "direct", not(windows)))]
    pub fn has(self, inst: &Inst) -> bool {
        use Crypto::*;
        match inst {
            Inst::Checksum { castagnoli: true, .. } => self.sse42,
            Inst::Checksum { .. } => self.pclmul && self.avx2,
            Inst::Vectors(Vector::Crypto { op, .. }) => match op {
                AesRound { .. } | AesMix { .. } => self.aes,
                CarrylessMul { .. } => self.pclmul,
                Sha1Hash(_) | Sha256Hash { .. } | Sha256Schedule0 | Sha256Schedule1 => self.sha,
                _ => true,
            },
            _ => true,
        }
    }

    /// Whether it has all that `direct` uses.
    #[cfg(all(feature = "direct", not(windows)))]
    pub fn direct(self) -> bool {
        self.bmi1 && self.bmi2 && self.lzcnt
    }

    #[cfg(test)]
    pub fn least() -> Self {
        Self::default()
    }
}

/// The second operand of an instruction: `r/m`.
#[derive(Clone, Copy)]
enum Place {
    Reg(Reg),
    /// `base + index * scale + offset`
    Mem {
        base: Reg,
        index: Option<Reg>,
        scale: u8,
        offset: i32,
    },
}

/// What comes before the opcode: nothing, or one of the bytes that make it another
/// instruction.
const NONE: u8 = 0;

const UNBOUND: u32 = u32::MAX;

pub struct Asm {
    code: Vec<u8>,
    features: Features,
    /// Their places in the code.
    labels: Vec<u32>,
    /// The places of 32-bit distances to labels, relative to their own ends.
    jumps: Vec<(u32, Label)>,
    /// Each starts at a label, and has distances from there.
    tables: Vec<(Label, Vec<Label>)>,
    /// Those of vectors, with the places of 32-bit distances to them. The bytes that
    /// follow these belong to the instruction, too.
    constants: Vec<(u32, u8, [u8; 16])>,
}

impl Asm {
    pub fn new(features: Features) -> Self {
        Self {
            code: Vec::new(),
            features,
            labels: Vec::new(),
            jumps: Vec::new(),
            tables: Vec::new(),
            constants: Vec::new(),
        }
    }

    /// Forgets everything but the memory it uses.
    pub fn clear(&mut self) {
        self.code.clear();
        self.labels.clear();
        self.jumps.clear();
        self.tables.clear();
        self.constants.clear();
    }

    pub fn len(&self) -> usize {
        self.code.len()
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
            self.code.resize(self.code.len().next_multiple_of(4), 0xcc);
            self.bind(start);
            let start = self.code.len() as u32;
            for target in targets {
                self.i32(self.labels[target.0 as usize].wrapping_sub(start) as i32);
            }
        }
        self.place_constants();
        for (at, label) in &self.jumps {
            let target = self.labels[label.0 as usize];
            debug_assert_ne!(target, UNBOUND);
            let distance = target.wrapping_sub(at + 4);
            self.code[*at as usize..][..4].copy_from_slice(&distance.to_le_bytes());
        }
        Ok(&self.code)
    }

    // Encoding.

    fn i32(&mut self, value: i32) {
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    /// `opcode` is one byte, or two that start with 0x0f, or three. `byte` says that a
    /// register in `place`, or `reg`, is one of 8 bits. `reg` can also be a part of the
    /// opcode.
    #[inline]
    fn op(&mut self, prefix: u8, wide: bool, opcode: u32, reg: u8, place: Place, byte: bool) {
        if prefix != NONE {
            self.code.push(prefix);
        }
        let (index, base) = match place {
            Place::Reg(r) => (0, r.0),
            Place::Mem { base, index, .. } => (index.map_or(0, |i| i.0), base.0),
        };
        let rex = u8::from(wide) << 3 | (reg >> 3) << 2 | (index >> 3) << 1 | base >> 3;
        // Without it, 4 to 7 are not the low bytes of these registers.
        let low_byte = byte && (reg >= 4 || matches!(place, Place::Reg(r) if r.0 >= 4));
        if rex != 0 || low_byte {
            self.code.push(0x40 | rex);
        }
        if opcode > 0xffff {
            self.code.push((opcode >> 16) as u8);
        }
        if opcode > 0xff {
            self.code.push((opcode >> 8) as u8);
        }
        self.code.push(opcode as u8);
        self.place(reg, place);
    }

    #[inline]
    fn place(&mut self, reg: u8, place: Place) {
        let reg = (reg & 7) << 3;
        match place {
            Place::Reg(r) => self.code.push(0xc0 | reg | r.0 & 7),
            Place::Mem { base, index, scale, offset } => {
                // Without an offset, `rbp` and `r13` would mean something else.
                let (mode, short) = match offset {
                    0 if base.0 & 7 != 5 => (0, false),
                    -128..=127 => (0x40, true),
                    _ => (0x80, false),
                };
                match index {
                    // As an index, `rsp` means that there is none.
                    None if base.0 & 7 == 4 => self.code.extend([mode | reg | 4, 0x24]),
                    None => self.code.push(mode | reg | base.0 & 7),
                    Some(index) => {
                        debug_assert_ne!(index, RSP);
                        let scale = scale.trailing_zeros() as u8;
                        self.code.extend([mode | reg | 4, scale << 6 | (index.0 & 7) << 3 | base.0 & 7]);
                    }
                }
                if short {
                    self.code.push(offset as u8);
                } else if mode != 0 {
                    self.i32(offset);
                }
            }
        }
    }

    fn slot(slot: u32) -> Place {
        Place::Mem { base: RSP, index: None, scale: 1, offset: slot as i32 * 8 }
    }

    /// Where it is, if it is not a constant.
    fn place_of(x: Operand) -> Option<Place> {
        match x {
            Operand::Reg(r) => Some(Place::Reg(r)),
            Slot(slot) => Some(Self::slot(slot)),
            Imm(_) => None,
        }
    }

    /// Where it is, or a constant in `scratch`.
    fn place_or(&mut self, x: Operand, scratch: Reg) -> Place {
        Self::place_of(x).unwrap_or_else(|| {
            self.mov(scratch, x);
            Place::Reg(scratch)
        })
    }

    /// The register it is in, or `scratch`.
    fn reg_or(&mut self, x: Operand, scratch: Reg) -> Reg {
        match x {
            Operand::Reg(r) => r,
            _ => {
                self.mov(scratch, x);
                scratch
            }
        }
    }

    /// An access to the guest's memory. May use `rcx`.
    fn guest(&mut self, address: Address<Reg>) -> Place {
        let Address { base, offset } = address;
        if let Ok(offset) = i32::try_from(offset) {
            return match base {
                Some(index) => Place::Mem { base: MEMORY, index: Some(index), scale: 1, offset },
                None => Place::Mem { base: MEMORY, index: None, scale: 1, offset },
            };
        }
        self.mov(RCX, Imm(offset as i64));
        if let Some(base) = base {
            self.op(NONE, true, 0x03, RCX.0, Place::Reg(base), false);
        }
        Place::Mem { base: MEMORY, index: Some(RCX), scale: 1, offset: 0 }
    }

    // Integers.

    /// All 64 bits. Does not change flags.
    pub fn mov(&mut self, to: Reg, from: Operand) {
        match from {
            Operand::Reg(r) if r == to => {}
            Imm(value) => {
                if let Ok(value) = u32::try_from(value) {
                    if to.0 >= 8 {
                        self.code.push(0x41);
                    }
                    self.code.push(0xb8 | to.0 & 7);
                    self.i32(value as i32);
                } else if let Ok(value) = i32::try_from(value) {
                    self.op(NONE, true, 0xc7, 0, Place::Reg(to), false);
                    self.i32(value);
                } else {
                    self.code.extend([0x48 | to.0 >> 3, 0xb8 | to.0 & 7]);
                    self.code.extend_from_slice(&value.to_le_bytes());
                }
            }
            _ => {
                let from = Self::place_of(from).unwrap();
                self.op(NONE, true, 0x8b, to.0, from, false);
            }
        }
    }

    /// Does not change flags.
    pub fn store_slot(&mut self, slot: u32, from: Operand) {
        match from {
            Imm(value) if i32::try_from(value).is_ok() => {
                self.op(NONE, true, 0xc7, 0, Self::slot(slot), false);
                self.i32(value as i32);
            }
            _ => {
                let from = self.reg_or(from, RAX);
                self.op(NONE, true, 0x89, from.0, Self::slot(slot), false);
            }
        }
    }

    pub fn zero_extend(&mut self, to: Reg, from: Operand) {
        match from {
            Imm(value) => self.mov(to, Imm(i64::from(value as u32))),
            _ => {
                let from = Self::place_of(from).unwrap();
                self.op(NONE, false, 0x8b, to.0, from, false);
            }
        }
    }

    /// Of the lowest bits: 8, 16, or 32.
    pub fn sign_extend(&mut self, width: Width, bits: u32, to: Reg, from: Operand) {
        let from = self.place_or(from, RAX);
        let opcode = match bits {
            8 => 0x0fbe,
            16 => 0x0fbf,
            _ => 0x63,
        };
        self.op(NONE, width == W64, opcode, to.0, from, bits == 8);
    }

    pub fn alu(&mut self, op: Alu, width: Width, to: Reg, mut x: Operand, mut y: Operand) {
        let commutes = op != Alu::Sub;
        let here = Operand::Reg(to);
        if commutes && x != here && (y == here || matches!(x, Imm(_))) {
            std::mem::swap(&mut x, &mut y);
        }
        if x != here && y == here {
            if commutes {
                // `x` is a constant, and stays where it is.
                std::mem::swap(&mut x, &mut y);
            } else {
                self.mov(RAX, x);
                self.alu(op, width, RAX, Operand::Reg(RAX), y);
                return self.mov(to, Operand::Reg(RAX));
            }
        }
        let mut wide = width == W64;
        let imm = match y {
            Imm(value) if !wide => Some(value as i32),
            Imm(value) if op == Alu::And && u32::try_from(value).is_ok() => {
                wide = false;
                Some(value as i32)
            }
            Imm(value) => i32::try_from(value).ok(),
            _ => None,
        };
        if op == Alu::And && !wide && imm == Some(-1) {
            return self.zero_extend(to, x);
        }
        if op == Alu::Mul {
            if let Some(imm) = imm {
                let x = self.place_or(x, RAX);
                self.op(NONE, wide, 0x69, to.0, x, false);
                return self.i32(imm);
            }
        } else if let Operand::Reg(base) = x
            && base != to
        {
            let sum = match (op, y, imm) {
                (Alu::Add, _, Some(offset)) => Some((None, offset)),
                (Alu::Sub, _, Some(offset)) if offset != i32::MIN => Some((None, -offset)),
                (Alu::Add, Operand::Reg(index), _) => Some((Some(index), 0)),
                _ => None,
            };
            if let Some((index, offset)) = sum {
                // `lea`
                let sum = Place::Mem { base, index, scale: 1, offset };
                return self.op(NONE, wide, 0x8d, to.0, sum, false);
            }
        }
        if wide {
            self.mov(to, x);
        } else if x != here {
            self.zero_extend(to, x);
        }
        let number = match op {
            Alu::Add => 0,
            Alu::Or => 1,
            Alu::And => 4,
            Alu::Sub => 5,
            Alu::Xor => 6,
            Alu::Mul => {
                let y = self.place_or(y, RAX);
                return self.op(NONE, wide, 0x0faf, to.0, y, false);
            }
        };
        match imm {
            Some(imm) => self.with_imm(wide, number, Place::Reg(to), imm),
            None => {
                let y = self.place_or(y, RAX);
                self.op(NONE, wide, number << 3 | 3, to.0, y, false);
            }
        }
    }

    /// One of the eight operations that take a constant.
    fn with_imm(&mut self, wide: bool, number: u32, place: Place, imm: i32) {
        if let Ok(imm) = i8::try_from(imm) {
            self.op(NONE, wide, 0x83, number as u8, place, false);
            self.code.push(imm as u8);
        } else {
            self.op(NONE, wide, 0x81, number as u8, place, false);
            self.i32(imm);
        }
    }

    fn mov_width(&mut self, width: Width, to: Reg, from: Operand) {
        if width == W64 { self.mov(to, from) } else { self.zero_extend(to, from) }
    }

    pub fn shift(&mut self, op: Shift, width: Width, to: Reg, x: Operand, count: Operand) {
        let wide = width == W64;
        let number = match op {
            Shift::RotateLeft => 0,
            Shift::RotateRight => 1,
            Shift::Left => 4,
            Shift::RightUnsigned => 5,
            Shift::RightSigned => 7,
        };
        if let Imm(count) = count {
            let count = count as u8 & (width.bits() - 1) as u8;
            self.mov_width(width, to, x);
            if count != 0 {
                self.op(NONE, wide, 0xc1, number, Place::Reg(to), false);
                self.code.push(count);
            }
            return;
        }
        let prefix = match op {
            Shift::Left => 1,
            Shift::RightSigned => 2,
            Shift::RightUnsigned => 3,
            _ => 0,
        };
        if self.features.bmi2 && prefix != 0 {
            // `shlx` and its like, which take the count from any register.
            let count = self.reg_or(count, RCX);
            let x = self.place_or(x, RAX);
            let base = match x {
                Place::Reg(r) => r.0,
                Place::Mem { base, .. } => base.0,
            };
            let not = |bit: u8| u8::from(bit < 8) << 7;
            self.code.extend([
                0xc4,
                not(to.0) | 0x40 | not(base) >> 2 | 2,
                u8::from(wide) << 7 | (!count.0 & 15) << 3 | prefix,
                0xf7,
            ]);
            return self.place(to.0, x);
        }
        self.mov(RCX, count);
        self.mov_width(width, to, x);
        self.op(NONE, wide, 0xd3, number, Place::Reg(to), false);
    }

    /// Jumps to `zero` or `overflow` instead of making the processor trap.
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
        let wide = width == W64;
        self.mov(RCX, y);
        self.mov(RAX, x);
        self.op(NONE, wide, 0x85, RCX.0, Place::Reg(RCX), false);
        self.jump_on(cc::E, zero);
        let done = self.label();
        if signed {
            let divide = self.label();
            self.with_imm(wide, 7, Place::Reg(RCX), -1);
            self.jump_on(cc::NE, divide);
            if remainder {
                self.mov(RDX, Imm(0));
            } else {
                self.op(NONE, wide, 0xf7, 3, Place::Reg(RAX), false);
                self.jump_on(cc::O, overflow);
            }
            self.jump(done);
            self.bind(divide);
            // Extends `rax` to `rdx`.
            if wide {
                self.code.push(0x48);
            }
            self.code.push(0x99);
            self.op(NONE, wide, 0xf7, 7, Place::Reg(RCX), false);
        } else {
            self.mov(RDX, Imm(0));
            self.op(NONE, wide, 0xf7, 6, Place::Reg(RCX), false);
        }
        self.bind(done);
        self.mov(to, Operand::Reg(if remainder { RDX } else { RAX }));
    }

    pub fn leading_zeros(&mut self, width: Width, to: Reg, x: Operand) {
        let x = self.place_or(x, RAX);
        let wide = width == W64;
        if self.features.lzcnt {
            return self.op(0xf3, wide, 0x0fbd, to.0, x, false);
        }
        // The highest bit, or something that leads to `bits` if there is none.
        self.op(NONE, wide, 0x0fbd, RAX.0, x, false);
        self.mov(RCX, Imm(i64::from(2 * width.bits() - 1)));
        self.op(NONE, wide, 0x0f40 | u32::from(cc::E), RAX.0, Place::Reg(RCX), false);
        self.alu(Alu::Xor, W32, to, Operand::Reg(RAX), Imm(i64::from(width.bits() - 1)));
    }

    pub fn trailing_zeros(&mut self, width: Width, to: Reg, x: Operand) {
        let x = self.place_or(x, RAX);
        let wide = width == W64;
        if self.features.bmi1 {
            return self.op(0xf3, wide, 0x0fbc, to.0, x, false);
        }
        self.op(NONE, wide, 0x0fbc, RAX.0, x, false);
        self.mov(RCX, Imm(width.bits().into()));
        self.op(NONE, wide, 0x0f40 | u32::from(cc::E), RAX.0, Place::Reg(RCX), false);
        self.mov(to, Operand::Reg(RAX));
    }

    pub fn count_ones(&mut self, width: Width, to: Reg, x: Operand) -> Result<(), Error> {
        if !self.features.popcnt {
            return Err(Error::Unsupported("counting bits, on this processor".into()));
        }
        let x = self.place_or(x, RAX);
        self.op(0xf3, width == W64, 0x0fb8, to.0, x, false);
        Ok(())
    }

    // Flags and jumps.

    /// Sets the flags for `set`, `select` and `jump_if`.
    pub fn compare(&mut self, width: Width, x: Operand, y: Operand) {
        let wide = width == W64;
        let x = self.place_or(x, RAX);
        let imm = match y {
            Imm(value) if !wide => Some(value as i32),
            Imm(value) => i32::try_from(value).ok(),
            _ => None,
        };
        match (x, imm) {
            (Place::Reg(r), Some(0)) => self.op(NONE, wide, 0x85, r.0, x, false),
            (_, Some(imm)) => self.with_imm(wide, 7, x, imm),
            (Place::Reg(r), None) => {
                let y = self.place_or(y, RCX);
                self.op(NONE, wide, 0x3b, r.0, y, false);
            }
            (_, None) => {
                let y = self.reg_or(y, RCX);
                self.op(NONE, wide, 0x39, y.0, x, false);
            }
        }
    }

    pub fn set(&mut self, cond: Cond, to: Reg) {
        self.set_byte(code(cond), RAX);
        self.op(NONE, false, 0x0fb6, to.0, Place::Reg(RAX), false);
    }

    fn set_byte(&mut self, code: u8, to: Reg) {
        self.op(NONE, false, 0x0f90 | u32::from(code), 0, Place::Reg(to), false);
    }

    /// All 64 bits of `x` if the condition holds, or of `y`.
    pub fn select(&mut self, cond: Cond, to: Reg, x: Operand, y: Operand) {
        let (code, other) = if x == Operand::Reg(to) {
            // The lowest bit negates.
            (code(cond) ^ 1, y)
        } else {
            self.mov(to, y);
            (code(cond), x)
        };
        let other = self.place_or(other, RAX);
        self.op(NONE, true, 0x0f40 | u32::from(code), to.0, other, false);
    }

    fn distance(&mut self, label: Label) {
        self.jumps.push((self.code.len() as u32, label));
        self.i32(0);
    }

    pub fn jump(&mut self, label: Label) {
        self.code.push(0xe9);
        self.distance(label);
    }

    pub fn jump_if(&mut self, cond: Cond, label: Label) {
        self.jump_on(code(cond), label);
    }

    fn jump_on(&mut self, code: u8, label: Label) {
        self.code.extend([0x0f, 0x80 | code]);
        self.distance(label);
    }

    /// Of 32 bits is `index`.
    pub fn jump_table(&mut self, index: Operand, targets: Vec<Label>, default: Label) {
        self.zero_extend(RAX, index);
        self.compare(W64, Operand::Reg(RAX), Imm(targets.len() as i64));
        self.jump_on(cc::AE, default);
        let table = self.label();
        // `lea rcx, [rip + table]`
        self.code.extend([0x48, 0x8d, 0x0d]);
        self.distance(table);
        let entry = Place::Mem { base: RCX, index: Some(RAX), scale: 4, offset: 0 };
        self.op(NONE, true, 0x63, RAX.0, entry, false);
        self.alu(Alu::Add, W64, RAX, Operand::Reg(RAX), Operand::Reg(RCX));
        self.op(NONE, false, 0xff, 4, Place::Reg(RAX), false);
        self.tables.push((table, targets));
    }

    // Memory.

    pub fn load(&mut self, size: Size, signed: bool, width: Width, to: Reg, from: Address<Reg>) {
        let from = self.guest(from);
        let (opcode, wide) = match (size, signed) {
            (Size::B1, false) => (0x0fb6, false),
            (Size::B2, false) => (0x0fb7, false),
            (Size::B1, true) => (0x0fbe, width == W64),
            (Size::B2, true) => (0x0fbf, width == W64),
            (Size::B4, true) if width == W64 => (0x63, true),
            (Size::B4, _) => (0x8b, false),
            (Size::B8, _) => (0x8b, true),
            (Size::B16, _) => unreachable!("a vector"),
        };
        self.op(NONE, wide, opcode, to.0, from, false);
    }

    pub fn store(&mut self, size: Size, from: Operand, to: Address<Reg>) {
        let to = self.guest(to);
        if let Imm(value) = from
            && (size != Size::B8 || i32::try_from(value).is_ok())
        {
            let prefix = if size == Size::B2 { 0x66 } else { NONE };
            let opcode = if size == Size::B1 { 0xc6 } else { 0xc7 };
            self.op(prefix, size == Size::B8, opcode, 0, to, false);
            let bytes = &value.to_le_bytes()[..size.bytes().min(4) as usize];
            return self.code.extend_from_slice(bytes);
        }
        let from = self.reg_or(from, RAX);
        match size {
            Size::B1 => self.op(NONE, false, 0x88, from.0, to, true),
            Size::B2 => self.op(0x66, false, 0x89, from.0, to, false),
            Size::B4 => self.op(NONE, false, 0x89, from.0, to, false),
            Size::B8 => self.op(NONE, true, 0x89, from.0, to, false),
            Size::B16 => unreachable!("a vector"),
        }
    }

    /// Jumps if the address is not a multiple of the size.
    pub fn jump_if_unaligned(&mut self, size: Size, address: Address<Reg>, label: Label) {
        let mask = size.bytes() - 1;
        let low = match address.base {
            Some(base) if address.offset & mask == 0 => base,
            _ => {
                self.mov(RCX, Imm(address.offset as i64));
                if let Some(base) = address.base {
                    self.op(NONE, true, 0x03, RCX.0, Place::Reg(base), false);
                }
                RCX
            }
        };
        // `test low, mask`, of 8 bits
        self.op(NONE, false, 0xf6, 0, Place::Reg(low), true);
        self.code.push(mask as u8);
        self.jump_on(cc::NE, label);
    }

    /// Every load is atomic, and none comes before an `xchg` or a `lock`.
    pub fn atomic_load(&mut self, size: Size, to: Reg, from: Address<Reg>) {
        self.load(size, false, W64, to, from);
    }

    pub fn atomic_store(&mut self, size: Size, from: Operand, to: Address<Reg>) {
        self.mov(RAX, from);
        let to = self.guest(to);
        self.sized(NONE, 0x86, size, RAX, to);
    }

    /// An instruction whose opcode is this for 1 byte, and one more for others. `lock` is
    /// what comes before it.
    fn sized(&mut self, lock: u8, opcode: u32, size: Size, reg: Reg, place: Place) {
        if lock != NONE {
            self.code.push(lock);
        }
        let prefix = if size == Size::B2 { 0x66 } else { NONE };
        let opcode = if size == Size::B1 { opcode } else { opcode + 1 };
        self.op(prefix, size == Size::B8, opcode, reg.0, place, size == Size::B1);
    }

    /// What is in the lower bytes of `rax`, with zeros above.
    fn extend_rax(&mut self, size: Size, to: Reg) {
        let from = Place::Reg(RAX);
        match size {
            Size::B1 => self.op(NONE, false, 0x0fb6, to.0, from, false),
            Size::B2 => self.op(NONE, false, 0x0fb7, to.0, from, false),
            Size::B4 => self.op(NONE, false, 0x8b, to.0, from, false),
            _ => self.mov(to, Operand::Reg(RAX)),
        }
    }

    /// Puts what was there in `to`.
    pub fn atomic_change(
        &mut self,
        op: AtomicOp,
        size: Size,
        to: Reg,
        operand: Reg,
        address: Address<Reg>,
        _scratch: Reg,
    ) {
        const LOCK: u8 = 0xf0;
        let at = self.guest(address);
        match op {
            AtomicOp::Swap => {
                self.mov(RAX, Operand::Reg(operand));
                self.sized(NONE, 0x86, size, RAX, at);
            }
            AtomicOp::Alu(Alu::Add | Alu::Sub) => {
                self.mov(RAX, Operand::Reg(operand));
                if op == AtomicOp::Alu(Alu::Sub) {
                    self.op(NONE, true, 0xf7, 3, Place::Reg(RAX), false);
                }
                self.sized(LOCK, 0x0fc0, size, RAX, at);
            }
            AtomicOp::Alu(op) => {
                self.sized(NONE, 0x8a, size, RAX, at);
                let again = self.label();
                self.bind(again);
                self.alu(op, W64, RDX, Operand::Reg(RAX), Operand::Reg(operand));
                // Puts what is there in `rax`, if that is something else.
                self.sized(LOCK, 0x0fb0, size, RDX, at);
                self.jump_on(cc::NE, again);
            }
        }
        self.extend_rax(size, to);
    }

    /// Puts what was there in `to`, and stores `new` if that is `expected`, all of whose
    /// bits count.
    pub fn atomic_exchange(
        &mut self,
        size: Size,
        to: Reg,
        [expected, new]: [Reg; 2],
        address: Address<Reg>,
        _scratch: Reg,
    ) {
        const LOCK: u8 = 0xf0;
        let at = self.guest(address);
        let done = self.label();
        if size != Size::B8 {
            // The instruction only looks at the lower ones.
            let equal = self.label();
            self.mov(RAX, Operand::Reg(expected));
            self.extend_rax(size, RDX);
            self.op(NONE, true, 0x3b, RDX.0, Place::Reg(expected), false);
            self.jump_on(cc::E, equal);
            self.sized(NONE, 0x8a, size, RAX, at);
            self.jump(done);
            self.bind(equal);
        }
        self.mov(RAX, Operand::Reg(expected));
        self.sized(LOCK, 0x0fb0, size, new, at);
        self.bind(done);
        self.extend_rax(size, to);
    }

    pub fn fence(&mut self) {
        // `mfence`
        self.code.extend([0x0f, 0xae, 0xf0]);
    }

    // Floats.

    /// For 32 or 64 bits.
    fn scalar(width: Width) -> u8 {
        if width == W64 { 0xf2 } else { 0xf3 }
    }

    fn float(&mut self, prefix: u8, opcode: u32, to: FloatReg, from: FloatReg) {
        self.op(prefix, false, opcode, to.0, Place::Reg(Reg(from.0)), false);
    }

    pub fn float_mov(&mut self, to: FloatReg, from: FloatReg) {
        if to != from {
            self.float(NONE, 0x0f28, to, from);
        }
    }

    pub fn float_load(&mut self, width: Width, to: FloatReg, from: Address<Reg>) {
        let from = self.guest(from);
        self.op(Self::scalar(width), false, 0x0f10, to.0, from, false);
    }

    pub fn float_store(&mut self, width: Width, from: FloatReg, to: Address<Reg>) {
        let to = self.guest(to);
        self.op(Self::scalar(width), false, 0x0f11, from.0, to, false);
    }

    pub fn float_load_slot(&mut self, to: FloatReg, slot: u32) {
        self.op(0xf2, false, 0x0f10, to.0, Self::slot(slot), false);
    }

    pub fn float_store_slot(&mut self, slot: u32, from: FloatReg) {
        self.op(0xf2, false, 0x0f11, from.0, Self::slot(slot), false);
    }

    /// Copies the bits.
    pub fn float_from_bits(&mut self, to: FloatReg, from: Operand) {
        let from = self.reg_or(from, RAX);
        self.op(0x66, true, 0x0f6e, to.0, Place::Reg(from), false);
    }

    pub fn float_to_bits(&mut self, width: Width, to: Reg, from: FloatReg) {
        self.op(0x66, width == W64, 0x0f7e, from.0, Place::Reg(to), false);
    }

    pub fn float_binary(&mut self, op: FloatBinary, width: Width, to: FloatReg, x: FloatReg, y: FloatReg) {
        let scalar = Self::scalar(width);
        let opcode = match op {
            FloatBinary::Add => 0x0f58,
            FloatBinary::Mul => 0x0f59,
            FloatBinary::Sub => 0x0f5c,
            FloatBinary::Div => 0x0f5e,
            FloatBinary::Min | FloatBinary::Max => {
                let (choose, zeros) =
                    if op == FloatBinary::Min { (0x0f5d, 0x0f56) } else { (0x0f5f, 0x0f54) };
                let [differ, number, done] = [(); 3].map(|()| self.label());
                self.float_mov(XMM0, x);
                self.float_compare_flags(width, XMM0, y);
                self.jump_on(cc::NE, differ);
                self.jump_on(cc::NP, number);
                // One is not a number, and so is the sum.
                self.float(scalar, 0x0f58, XMM0, y);
                self.jump(done);
                // They are the same, or zeros of different signs.
                self.bind(number);
                self.float(NONE, zeros, XMM0, y);
                self.jump(done);
                self.bind(differ);
                self.float(scalar, choose, XMM0, y);
                self.bind(done);
                return self.float_mov(to, XMM0);
            }
            FloatBinary::CopySign => {
                let sign = width.bits() as i64 - 1;
                self.float_to_bits(width, RAX, x);
                self.float_to_bits(width, RCX, y);
                let (rax, rcx) = (Operand::Reg(RAX), Operand::Reg(RCX));
                self.shift(Shift::Left, width, RAX, rax, Imm(1));
                self.shift(Shift::RightUnsigned, width, RAX, rax, Imm(1));
                self.shift(Shift::RightUnsigned, width, RCX, rcx, Imm(sign));
                self.shift(Shift::Left, width, RCX, rcx, Imm(sign));
                self.alu(Alu::Or, width, RAX, rax, rcx);
                return self.float_from_bits(to, rax);
            }
        };
        if to == x {
            return self.float(scalar, opcode, to, y);
        }
        self.float_mov(XMM0, x);
        self.float(scalar, opcode, XMM0, y);
        self.float_mov(to, XMM0);
    }

    pub fn float_unary(
        &mut self,
        op: FloatUnary,
        width: Width,
        to: FloatReg,
        x: FloatReg,
    ) -> Result<(), Error> {
        let rounding = match op {
            FloatUnary::Sqrt => {
                self.float(Self::scalar(width), 0x0f51, to, x);
                return Ok(());
            }
            FloatUnary::Abs | FloatUnary::Neg => {
                self.float_to_bits(width, RAX, x);
                // Clears a bit, or inverts it.
                let number = if op == FloatUnary::Abs { 6 } else { 7 };
                self.op(NONE, width == W64, 0x0fba, number, Place::Reg(RAX), false);
                self.code.push(width.bits() as u8 - 1);
                self.float_from_bits(to, Operand::Reg(RAX));
                return Ok(());
            }
            FloatUnary::Nearest => 0,
            FloatUnary::Floor => 1,
            FloatUnary::Ceil => 2,
            FloatUnary::Trunc => 3,
        };
        if !self.features.sse41 {
            return Err(Error::Unsupported("rounding, on this processor".into()));
        }
        self.float(0x66, if width == W64 { 0x0f3a0b } else { 0x0f3a0a }, to, x);
        // Without an exception if it is not exact.
        self.code.push(8 | rounding);
        Ok(())
    }

    /// Equal is `E` and `NP`, less is `B`, and unordered is all of these but `NP`.
    fn float_compare_flags(&mut self, width: Width, x: FloatReg, y: FloatReg) {
        self.float(if width == W64 { 0x66 } else { NONE }, 0x0f2e, x, y);
    }

    pub fn float_compare(&mut self, cond: FloatCond, width: Width, to: Reg, x: FloatReg, y: FloatReg) {
        match cond {
            FloatCond::Eq | FloatCond::Ne => {
                self.float_compare_flags(width, x, y);
                let (parity, zero, join) = match cond {
                    FloatCond::Eq => (cc::NP, cc::E, Alu::And),
                    _ => (cc::P, cc::NE, Alu::Or),
                };
                self.set_byte(parity, RAX);
                self.set_byte(zero, RCX);
                self.alu(join, W32, RAX, Operand::Reg(RAX), Operand::Reg(RCX));
            }
            FloatCond::Lt | FloatCond::Le => self.float_compare_flags(width, y, x),
            FloatCond::Gt | FloatCond::Ge => self.float_compare_flags(width, x, y),
        }
        match cond {
            FloatCond::Lt | FloatCond::Gt => self.set_byte(cc::A, RAX),
            FloatCond::Le | FloatCond::Ge => self.set_byte(cc::AE, RAX),
            _ => {}
        }
        self.op(NONE, false, 0x0fb6, to.0, Place::Reg(RAX), false);
    }

    /// To `width`, from the other one.
    pub fn float_convert(&mut self, width: Width, to: FloatReg, x: FloatReg) {
        let from = if width == W64 { W32 } else { W64 };
        self.float(Self::scalar(from), 0x0f5a, to, x);
    }

    /// A signed one of 64 bits, or of `width`.
    fn convert_signed(&mut self, width: Width, to: FloatReg, int: Width, from: Reg) {
        self.op(Self::scalar(width), int == W64, 0x0f2a, to.0, Place::Reg(from), false);
    }

    pub fn float_from_int(&mut self, width: Width, to: FloatReg, int: Width, signed: bool, from: Operand) {
        self.mov_width(int, RAX, from);
        // Only a part of it is written, so it would have to wait for the old value.
        self.float(NONE, 0x0f57, to, to);
        if signed || int == W32 {
            return self.convert_signed(width, to, if signed { int } else { W64 }, RAX);
        }
        let [large, done] = [(); 2].map(|()| self.label());
        let (rax, rcx) = (Operand::Reg(RAX), Operand::Reg(RCX));
        self.compare(W64, rax, Imm(0));
        self.jump_on(cc::S, large);
        self.convert_signed(width, to, W64, RAX);
        self.jump(done);
        // Half of it, but the bit that gets lost still counts for rounding.
        self.bind(large);
        self.mov(RCX, rax);
        self.shift(Shift::RightUnsigned, W64, RAX, rax, Imm(1));
        self.alu(Alu::And, W32, RCX, rcx, Imm(1));
        self.alu(Alu::Or, W64, RAX, rax, rcx);
        self.convert_signed(width, to, W64, RAX);
        self.float(Self::scalar(width), 0x0f58, to, to);
        self.bind(done);
    }

    /// The nearest integer towards zero that there is, or 0 for what is not a number.
    pub fn float_to_int(&mut self, width: Width, x: FloatReg, int: Width, signed: bool, to: Reg) {
        let rax = Operand::Reg(RAX);
        let truncate = |asm: &mut Self, int: Width, x: FloatReg| {
            asm.op(Self::scalar(width), int == W64, 0x0f2c, RAX.0, Place::Reg(Reg(x.0)), false);
        };
        let done = self.label();
        self.float(NONE, 0x0f57, XMM0, XMM0);
        if signed {
            truncate(self, int, x);
            // It is the least integer if there is none that fits. Only for that one,
            // subtracting 1 overflows.
            self.with_imm(int == W64, 7, Place::Reg(RAX), 1);
            self.jump_on(cc::NO, done);
            self.float_compare_flags(width, x, XMM0);
            let number = self.label();
            self.jump_on(cc::NP, number);
            self.mov(RAX, Imm(0));
            self.jump(done);
            self.bind(number);
            self.jump_on(cc::B, done);
            self.mov(RAX, Imm(if int == W64 { i64::MAX } else { i32::MAX.into() }));
        } else {
            let positive = self.label();
            self.float_compare_flags(width, x, XMM0);
            self.jump_on(cc::A, positive);
            self.mov(RAX, Imm(0));
            self.jump(done);
            self.bind(positive);
            truncate(self, W64, x);
            if int == W32 {
                self.mov(RCX, Imm(u32::MAX.into()));
                self.compare(W64, rax, Operand::Reg(RCX));
                self.op(NONE, true, 0x0f40 | u32::from(cc::A), RAX.0, Place::Reg(RCX), false);
            } else {
                self.compare(W64, rax, Imm(0));
                self.jump_on(cc::NS, done);
                // What is above the largest signed integer.
                let half = if width == W64 { 0x43e0_0000_0000_0000 } else { 0x5f00_0000 };
                self.float_from_bits(XMM0, Imm(half));
                self.float_mov(XMM1, x);
                self.float(Self::scalar(width), 0x0f5c, XMM1, XMM0);
                truncate(self, W64, XMM1);
                self.mov(RCX, Imm(i64::MIN));
                self.alu(Alu::Xor, W64, RCX, Operand::Reg(RCX), rax);
                self.compare(W64, rax, Imm(0));
                self.mov(RAX, Imm(-1));
                self.op(NONE, true, 0x0f40 | u32::from(cc::NS), RAX.0, Place::Reg(RCX), false);
            }
        }
        self.bind(done);
        self.mov_width(int, to, rax);
    }

    // The function.

    /// Calls `callee` with the context and `args`, none of which is in a register that
    /// a call can change. Jumps to `leave` if it trapped. The result is where
    /// `call_result` says.
    pub fn call(&mut self, callee: usize, context: u32, args: [Operand; 5], leave: Label) {
        let registers: &[Reg] = if WINDOWS { &[RDX, R8, R9] } else { &[RSI, RDX, RCX, R8, R9] };
        for (i, arg) in args.into_iter().enumerate() {
            match registers.get(i) {
                Some(to) => self.mov(*to, arg),
                // After the places of the ones in registers.
                None => self.store_slot(i as u32 + 1, arg),
            }
        }
        self.mov(if WINDOWS { RCX } else { RDI }, Slot(context));
        self.mov(RAX, Imm(callee as i64));
        self.op(NONE, false, 0xff, 2, Place::Reg(RAX), false);
        self.mov(RCX, Slot(context));
        let trap = Place::Mem { base: RCX, index: None, scale: 1, offset: 0 };
        self.with_imm(false, 7, trap, 0);
        self.jump_on(cc::NE, leave);
    }

    /// Finds the code of the function at `index`, for `jump_to_code`. Jumps to `other` if
    /// it is not compiled.
    pub fn find_code(&mut self, index: Operand, links: Links, other: Label) {
        self.mov_width(W32, RAX, index);
        self.with_imm(false, 5, Place::Reg(RAX), links.first as i32);
        self.with_imm(false, 7, Place::Reg(RAX), links.count as i32);
        self.jump_on(cc::AE, other);
        self.mov(RCX, Imm(links.code as i64));
        let code = Place::Mem { base: RCX, index: Some(RAX), scale: 8, offset: 0 };
        self.op(NONE, true, 0x8b, RAX.0, code, false);
        self.op(NONE, true, 0x85, RAX.0, Place::Reg(RAX), false);
        self.jump_on(cc::E, other);
    }

    /// After `find_code`, puts `args` where `jump_to_code` expects them. None is in a
    /// register that a call can change. `TEMPS` are not in use any more.
    pub fn pass(&mut self, args: [Operand; 4]) {
        // On Windows, the last one goes to the stack, but not yet.
        let registers = if WINDOWS { [RDX, R8, R9, R10] } else { [RSI, RDX, RCX, R8] };
        for (to, arg) in registers.into_iter().zip(args) {
            self.mov(to, arg);
        }
    }

    /// Ends the function by going on in the code that `find_code` found.
    pub fn jump_to_code(&mut self, frame: &Frame<Reg>) {
        let context = if WINDOWS { RCX } else { RDI };
        self.mov(context, Slot(frame.context));
        let running = Place::Mem { base: context, index: None, scale: 1, offset: 8 };
        self.op(NONE, true, 0x89, RAX.0, running, false);
        if WINDOWS {
            self.store_slot(Self::last_param(frame), Operand::Reg(R10));
        }
        self.restore(frame);
        self.op(NONE, false, 0xff, 4, Place::Mem { base: RAX, index: None, scale: 1, offset: 0 }, false);
    }

    /// Until something else is done, other than loading from slots.
    pub fn call_result(&self) -> Reg {
        RAX
    }

    /// Tells the caller of the trap.
    pub fn trap(&mut self, trap: Trap, context: u32) {
        self.mov(RCX, Slot(context));
        self.op(NONE, false, 0xc7, 0, Place::Mem { base: RCX, index: None, scale: 1, offset: 0 }, false);
        self.i32(trap as i32);
    }

    /// What the stack pointer goes down by, after the registers are saved. It is a
    /// multiple of 16 afterwards, and was before the call.
    fn frame_size(frame: &Frame<Reg>) -> i32 {
        let saved = frame.saved.len() as i32 + 2;
        let size = frame.slots as i32 + saved;
        (size + size % 2 - saved) * 8
    }

    /// Returns the first of `TEMPS`.
    pub fn leave(&mut self, frame: &Frame<Reg>) {
        self.mov(RAX, Operand::Reg(TEMPS[0]));
        self.restore(frame);
        self.code.push(0xc3);
    }

    /// Gives the caller its registers and its stack.
    fn restore(&mut self, frame: &Frame<Reg>) {
        self.with_imm(true, 0, Place::Reg(RSP), Self::frame_size(frame));
        self.push_pop(0x58, MEMORY);
        for reg in frame.saved.iter().rev() {
            self.push_pop(0x58, *reg);
        }
    }

    /// On Windows: the slot of the last parameter. It is above the frame, what was saved,
    /// the address to return to, and the places of the four arguments in registers.
    fn last_param(frame: &Frame<Reg>) -> u32 {
        (Self::frame_size(frame) / 8) as u32 + frame.saved.len() as u32 + 1 + 5
    }

    fn push_pop(&mut self, opcode: u8, reg: Reg) {
        if reg.0 >= 8 {
            self.code.push(0x41);
        }
        self.code.push(opcode | reg.0 & 7);
    }

    /// The start of the function, which goes on at `body`.
    pub fn enter(&mut self, frame: &Frame<Reg>, body: Label) {
        let [context, a, b, c, d] = if WINDOWS { [RCX, RDX, R8, R9, RAX] } else { [RDI, RSI, RDX, RCX, R8] };
        let interpret = self.label();
        for (param, limit) in [a, b].into_iter().zip(frame.limits) {
            if let Some(limit) = limit {
                self.mov(R11, Imm(limit as i64));
                self.compare(W64, Operand::Reg(param), Operand::Reg(R11));
                self.jump_on(cc::A, interpret);
            }
        }
        for reg in &frame.saved {
            self.push_pop(0x50, *reg);
        }
        self.push_pop(0x50, MEMORY);
        let size = Self::frame_size(frame);
        // The page after the stack must not be skipped.
        for page in 1..=size / 4096 {
            let probe = Place::Mem { base: RSP, index: None, scale: 1, offset: -page * 4096 };
            self.op(NONE, false, 0x85, RAX.0, probe, false);
        }
        self.with_imm(true, 5, Place::Reg(RSP), size);
        self.store_slot(frame.context, Operand::Reg(context));
        if WINDOWS {
            self.mov(RAX, Slot(Self::last_param(frame)));
        }
        // The first can be on its way to a place that another one is in.
        let first = if WINDOWS { a } else { R11 };
        self.mov(first, Operand::Reg(a));
        for (from, to) in [first, b, c, d].into_iter().zip(frame.params) {
            match to {
                Some(Operand::Reg(to)) => self.mov(to, Operand::Reg(from)),
                Some(Slot(to)) => self.store_slot(to, Operand::Reg(from)),
                _ => {}
            }
        }
        for place in &frame.zero {
            match place {
                Operand::Reg(to) => self.mov(*to, Imm(0)),
                Slot(to) => self.store_slot(*to, Imm(0)),
                Imm(_) => {}
            }
        }
        self.mov(MEMORY, Imm(frame.memory as i64));
        self.jump(body);
        // Returns the last argument times 256.
        self.bind(interpret);
        if WINDOWS {
            self.mov(RAX, Slot(5));
        } else {
            self.mov(RAX, Operand::Reg(d));
        }
        self.shift(Shift::Left, W64, RAX, Operand::Reg(RAX), Imm(8));
        self.code.push(0xc3);
    }
}
