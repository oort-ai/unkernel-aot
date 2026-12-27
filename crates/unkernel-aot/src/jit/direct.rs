//! Compares the guest's instructions, compiled without kwemu's help, to what kwemu does
//! when it interprets them.

use std::sync::atomic::Ordering;
use std::time::Duration;

use unkernel_jit::direct::decode::{Inst, decode};

use crate::Command;

/// Where the program is, and its data.
const CODE: u64 = 0x40_0000;
const DATA: u64 = 0x80_0000;
const DATA_SIZE: u64 = 0x2000;
/// So often that kwemu compiles it, and then some.
const TURNS: u32 = 8000;

/// xorshift
struct Random(u64);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as u32
    }

    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
}

/// The bits that say which instruction it is, and their values. All others are random.
const PLAIN: &[(u32, u32)] = &[
    (0x1f80_0000, 0x1100_0000), // add, sub with a constant
    (0x1f80_0000, 0x1200_0000), // and, orr, eor, ands with a constant
    (0x1f80_0000, 0x1280_0000), // movn, movz, movk
    (0x1f80_0000, 0x1300_0000), // sbfm, bfm, ubfm
    (0x1fa0_0000, 0x1380_0000), // extr
    (0x1f00_0000, 0x0a00_0000), // and and its like, with shifts
    (0x1f20_0000, 0x0b00_0000), // add, sub, with shifts
    (0x1fe0_0000, 0x0b20_0000), // add, sub, extended
    (0x1fe0_fc00, 0x1a00_0000), // adc, sbc
    (0x3fe0_0410, 0x3a40_0000), // ccmn, ccmp
    (0x3fe0_0800, 0x1a80_0000), // csel and its like
    (0x7fe0_f800, 0x1ac0_0800), // udiv, sdiv
    (0x7fe0_f000, 0x1ac0_2000), // lslv and its like
    (0x7fff_e000, 0x5ac0_0000), // rbit, rev, clz, cls
    (0x7f00_0000, 0x1b00_0000), // madd and its like
    (0xff60_fc00, 0x9b40_7c00), // smulh, umulh
    (0x1f00_0000, 0x1000_0000), // adr, adrp
    (0xffff_f0df, 0xd503_309f), // dsb, dmb
];

/// Floats and vectors.
const VECTORS: &[(u32, u32)] = &[
    (0xff20_0c00, 0x1e20_0800), // fadd and its like
    (0xff20_0c00, 0x1e20_0c00), // fcsel
    (0xff20_0c00, 0x1e20_0400), // fccmp
    (0xff20_7c00, 0x1e20_4000), // fabs, fcvt, frintm
    (0xff20_fc07, 0x1e20_2000), // fcmp
    (0xff20_1fe0, 0x1e20_1000), // fmov with a constant
    (0x7f20_fc00, 0x1e20_0000), // from and to integers
    (0xff00_0000, 0x1f00_0000), // fmadd and its like
    (0x9f20_0400, 0x0e20_0400), // two operands
    (0x9f20_0400, 0x0e20_0400),
    (0x9f20_8400, 0x0e20_0400),
    (0x9f20_c400, 0x0e20_c400), // of floats
    (0x9f20_0c00, 0x0e20_0000), // longer, narrower
    (0x9f3e_0c00, 0x0e20_0800), // one operand
    (0x9f3e_0c00, 0x0e30_0800), // across
    (0x9f80_0400, 0x0f00_0400), // shifts
    (0x9ff8_0c00, 0x0f00_0400), // constants
    (0x9f00_0400, 0x0f00_0000), // by a lane
    (0x9fe0_8400, 0x0e00_0400), // dup, ins, umov, smov
    (0xbf20_8c00, 0x0e00_0800), // zip, uzp, trn
    (0xbfe0_8400, 0x2e00_0000), // ext
    (0xbfe0_8c00, 0x0e00_0000), // tbl, tbx
    // One lane.
    (0xdf20_0400, 0x5e20_0400),
    (0xdf3e_0c00, 0x5e20_0800),
    (0xdf3e_0c00, 0x5e30_0800),
    (0xdf80_0400, 0x5f00_0400),
    (0xdf00_0400, 0x5f00_0000),
    (0xffe0_fc00, 0x5e00_0400),
];

/// Ciphers and hashes. Not every host has them.
const CRYPTO: &[(u32, u32)] = &[
    (0xffff_cc00, 0x4e28_4800), // aese, aesd, aesmc, aesimc
    (0xffe0_8c00, 0x5e00_0000), // sha1c and its like, sha256h
    (0xffff_cc00, 0x5e28_0800), // sha1h, sha1su1, sha256su0
    (0xbfe0_fc00, 0x0ee0_e000), // pmull
    (0xffe0_f000, 0xce60_8000), // sha512h and its like, rax1
    (0xffff_fc00, 0xcec0_8000), // sha512su0
    (0xffc0_8000, 0xce00_0000), // eor3, bcax
    (0xffe0_0000, 0xce80_0000), // xar
];
const CHECKSUMS: &[(u32, u32)] = &[(0x7fe0_e000, 0x1ac0_4000)];

/// Values where something is special.
const FLOATS: &[u64] = &[
    0,
    1 << 63,
    0x7ff0_0000_0000_0000,
    0xfff0_0000_0000_0000,
    0x7ff8_0000_0000_1234,
    0x7ff0_0000_0000_0001,
    0x0010_0000_0000_0000,
    0x001f_ffff_ffff_ffff,
    0x000f_ffff_ffff_ffff,
    0x7fef_ffff_ffff_ffff,
    0x380f_ffff_ffff_ffff, // just less than a normal `f32`
    0x43e0_0000_0000_0000, // 2^63
    0x41ef_ffff_ffff_ffff,
    0xc1e0_0000_0010_0000,
    0x3fdf_ffff_ffff_ffff,
    0xbfe8_0000_0000_0000,
    0x4330_0000_0000_0001,
    // Two of `f32`.
    0x7f80_0000_ff80_0000,
    0x7fc0_4321_ffa0_0001,
    0x0080_0000_807f_ffff,
    0x7f7f_ffff_8000_0000,
    // Half of these is rounded to the smallest normal number.
    0x00ff_ffff_4000_0000,
    0x4000_0000_00ff_ffff,
    0x3f00_0000_3f00_0000,
    0x4000_0000_0000_0000,
    0x3fe0_0000_0000_0000,
    0xfff8_0000_0000_0000,
    0x4f00_0000_cf00_0001,
    0x4f80_0000_3f00_0000,
    0x4b00_0001_bf00_0000,
];

/// The base is `x21`, and an index `x22`.
const MEMORY: &[(u32, u32)] = &[
    (0x3f20_0400, 0x3800_0400), // before, after
    (0x3f20_0c00, 0x3800_0000), // near
    (0x3f3c_0000, 0x3900_0000), // offsets
    (0x3f20_0c00, 0x3820_0800), // an index
    (0x3b80_0000, 0x2880_0000), // pairs, before or after
    (0x3b80_0000, 0x2900_0000), // pairs
    (0x3fbf_fc00, 0x089f_fc00), // stlr, ldar
    (0xffe0_fc00, 0x4820_7c00), // casp: this one kwemu does
    // Vectors.
    (0x3f20_0c00, 0x3c00_0000),
    (0x3f3c_0000, 0x3d00_0000),
    (0x3f20_0c00, 0x3c20_0800),
    (0x3b80_0000, 0x2d00_0000),
    (0xbfff_0000, 0x0c40_0000), // ld1 to ld4
    (0xbfff_0000, 0x0c00_0000), // st1 to st4
    (0xbfa0_0000, 0x0c80_0000), // and then the base goes on
    (0xbf9f_0000, 0x0d00_0000), // of a lane, or the same to all
    (0xbf80_0000, 0x0d80_0000),
];

/// The last ones of these, which `Kind::Lanes` is about.
const LANES: usize = 5;

struct Program {
    random: Random,
    code: Vec<u32>,
    /// Whether it has floats and vectors.
    vectors: bool,
    /// If so, whether each has two or three special values, and nothing hides what it does.
    alone: bool,
    /// Whether it has ciphers and hashes, too.
    crypto: bool,
    /// Whether it accesses memory with several registers, or lanes, most of the time.
    lanes: bool,
    /// Whether each loop has a part at the start of a page.
    pages: bool,
    /// How many tests kwemu does without us.
    unusual: usize,
}

impl Program {
    fn pc(&self) -> u64 {
        CODE + 4 * self.code.len() as u64
    }

    /// `x0` to `x17`, or 31.
    fn register(&mut self) -> u32 {
        let r = self.random.below(19);
        if r == 18 { 31 } else { r }
    }

    /// One of these that `unkernel-jit` knows, or does nothing about.
    fn instruction(&mut self, kinds: &[(u32, u32)]) -> u32 {
        loop {
            let (mask, value) = kinds[self.random.below(kinds.len() as u32) as usize];
            let mut raw = self.random.next() & !mask | value;
            for at in [0, 5, 10, 16] {
                // Only where it is a register of all of these.
                let is_field = at != 10
                    || value & 0x7f00_0000 == 0x1b00_0000
                    || value >> 24 & 0x3b == 0x28
                    || value >> 24 & 0x3b == 0x29;
                let is_field = is_field
                    && (at != 16 || mask >> 21 & 1 != 0 || value >> 24 == 0x1b || value >> 24 == 0x0a);
                if is_field && mask >> at & 31 == 0 {
                    let register = self.register();
                    raw = raw & !(31 << at) | register << at;
                }
            }
            let inst = decode(raw, self.pc());
            // The stack pointer would have to be aligned, in some.
            let mut stack = false;
            inst.registers(|r, _| stack |= r == 31);
            if !matches!(inst, Inst::Other | Inst::Unknown) && !stack {
                return raw;
            }
        }
    }

    /// One with floats or vectors. Most are of `v0` to `v7`.
    fn vector(&mut self, kinds: &[(u32, u32)]) -> u32 {
        loop {
            let (mask, value) = kinds[self.random.below(kinds.len() as u32) as usize];
            let mut raw = self.random.next() & !mask | value;
            for at in [0, 5, 16] {
                if mask >> at & 31 == 0 && self.random.below(8) != 0 {
                    raw &= !(24 << at);
                }
            }
            if self.alone {
                for (at, from, count) in [(0, 3, 5), (5, 0, 3), (16, 0, 3)] {
                    if mask >> at & 31 == 0 {
                        raw = raw & !(31 << at) | (from + self.random.below(count)) << at;
                    }
                }
                if value == 0x1f00_0000 {
                    raw = raw & !(31 << 10) | self.random.below(3) << 10;
                }
            }
            if mask & 0x0f80_0400 == 0x0f80_0400 && mask >> 16 & 15 == 0 && self.random.below(6) == 0 {
                // By as many bits as there are, or none.
                raw = raw & !(0x7f << 16) | 8 << self.random.below(4) << 16;
            }
            let inst = decode(raw, self.pc());
            let mut other = false;
            inst.registers(|r, _| other |= (18..32).contains(&r));
            if matches!(inst, Inst::Floats(_) | Inst::Vectors(_)) && !other {
                return raw;
            }
        }
    }

    /// `fcmp`, and then something that uses it. They are often equal.
    fn comparison(&mut self) {
        let (rn, rm) = (self.random.below(3), self.random.below(3));
        let kind = self.random.next() & 0x0040_0018;
        // With 0, there is no other register.
        let rm = if kind & 8 != 0 { 0 } else { rm };
        self.code.push(0x1e20_2000 | kind | rm << 16 | rn << 5);
        let cond = if self.random.below(3) == 0 { self.random.below(2) } else { self.random.below(14) };
        let (rd, rn, rm) = (self.random.below(18), self.random.below(18), self.random.below(18));
        match self.random.below(5) {
            // b.cond over one, or two
            0 => {
                self.code.push(0x5400_0040 | cond);
                self.code.push(0x9100_0400 | rn << 5 | rd); // add ..., #1
            }
            1 => {
                self.code.push(0x5400_0060 | cond);
                self.code.push(0x9100_0400 | rn << 5 | rd);
                self.code.push(0x1400_0002);
                self.code.push(0xd100_0400 | rm << 5 | rd); // sub ..., #1
            }
            2 => {
                // ccmp
                let flags = self.random.below(16);
                self.code.push(0xfa40_0000 | rm << 16 | cond << 12 | rn << 5 | flags);
            }
            3 => self.code.push(0x9a80_0400 | cond << 12 | rm << 16 | rn << 5 | rd), // csinc
            _ => {
                let registers = (rm & 7) << 16 | (rn & 7) << 5 | rd & 7;
                self.code.push(0x1e20_0c00 | kind & 1 << 22 | cond << 12 | registers); // fcsel
            }
        }
        if self.random.below(2) == 0 {
            // And once more: `cset x23, ...; eor x28, x23, x28, ror #7`
            let cond = self.random.below(14);
            self.code.extend([0x9a9f_07f7 | cond << 12, 0xcadc_1efc]);
        }
    }

    /// Adds the exceptions so far to the result, and forgets them.
    fn exceptions(&mut self) {
        // `mrs x23, fpsr; eor x28, x23, x28, ror #7; msr fpsr, xzr`
        self.code.extend([0xd53b_4437, 0xcadc_1efc, 0xd51b_443f]);
        // And the mode: `mrs x23, fpcr; eor x28, x23, x28, ror #7`
        self.code.extend([0xd53b_4417, 0xcadc_1efc]);
    }

    fn memory(&mut self) {
        let (raw, aligned) = loop {
            let table = if self.lanes { &MEMORY[MEMORY.len() - LANES..] } else { MEMORY };
            let (mask, value) = table[self.random.below(table.len() as u32) as usize];
            let mut raw = self.random.next() & !mask | value;
            raw = raw & !(31 << 5) | 21 << 5;
            if mask >> 21 & 1 != 0 && value & 1 << 21 != 0 {
                raw = raw & !(31 << 16) | 22 << 16;
            }
            let (rt, rt2) = (self.register(), self.register());
            raw = raw & !31 | rt;
            if value & 0xbe80_0000 == 0x0c80_0000 {
                let index = if self.random.below(2) == 0 { 31 } else { 22 };
                raw = raw & !(31 << 16) | index << 16;
            }
            let is_pair = value & 0x3a00_0000 == 0x2800_0000;
            if is_pair {
                raw = raw & !(31 << 10) | rt2 << 10;
            }
            let atomic = value == 0x4820_7c00;
            if atomic {
                // Pairs start with an even one.
                raw = raw & !(31 << 16 | 31) | self.random.below(8) << 17 | self.random.below(8) << 1;
            }
            let known = !matches!(decode(raw, 0), Inst::Other | Inst::Unknown);
            // Both parts of a pair in the same register: nothing says what that does.
            if (known || atomic) && !(is_pair && rt == rt2) {
                break (raw, atomic || value == 0x089f_fc00);
            }
        };
        // `add x21, x19, #...`. Sometimes there is a page's end.
        let mut offset = self.random.below(16) * 16 + [0, 0x700, 0xf00][self.random.below(3) as usize];
        if !aligned && self.random.below(2) == 0 {
            offset += self.random.below(16);
        }
        self.code.push(0x9100_0000 | offset << 10 | 19 << 5 | 21);
        // `ubfx x22, ..., #0, #7`
        let from = self.random.below(18);
        self.code.push(0xd340_1800 | from << 5 | 22);
        if raw & 0x3b20_0c00 == 0x3820_0800 {
            match raw >> 13 & 7 {
                2 => self.code.push(0xb260_7ed6), // uxtw: orr x22, x22, #0xffff_ffff_0000_0000
                6 => self.code.push(0x4b16_03f6), // sxtw: neg w22, w22
                7 => self.code.push(0xcb16_03f6), // sxtx: neg x22, x22
                _ => {}
            }
        }
        self.code.push(raw);
        // What it did with the base: `sub x23, x21, x19; eor x0, x0, x23`
        self.code.extend([0xcb13_02b7, 0xca17_0000]);
    }

    /// Instructions that read and write memory at once, or do so together.
    fn atomics(&mut self) {
        let size = self.random.below(4);
        let offset = (self.random.below(8) * 16 + self.random.below(16) + self.random.below(2) * 0xf80) & !7;
        self.code.push(0x9100_0000 | offset << 10 | 19 << 5 | 21); // add x21, x19, #...
        let [rs, rt] = std::array::from_fn(|_| self.register());
        let (size, base) = (size << 30, 21 << 5);
        let order = self.random.next();
        match self.random.below(5) {
            0 | 1 => {
                // `ldadd` to `ldumin`, and `swp`
                let op = self.random.below(9);
                self.code.push(0x3820_0000 | size | order & 3 << 22 | rs << 16 | op << 12 | base | rt);
            }
            2 => {
                if rs != 31 && self.random.below(3) != 0 {
                    // So that it is the same: `ldr..., [x21]`, and perhaps more bits.
                    self.code.push(0x3940_0000 | size | base | rs);
                    if size < 3 << 30 && self.random.below(2) == 0 {
                        self.code.push(0xb260_7c00 | rs << 5 | rs); // orr ..., #0xffff_ffff_0000_0000
                    }
                }
                self.code.push(0x08a0_7c00 | size | order & (1 << 22 | 1 << 15) | rs << 16 | base | rt);
            }
            3 => {
                // The address is not that of a line, and does not have to be.
                self.code.push(0xd50b_7420 | 21); // dc zva
                self.code.push(0xd53b_00e0 | rt); // mrs ..., dczid_el0
            }
            _ => {
                // `ldxr` to `x23`, `add x26, x23, ...`, `stxr` with the result in `x23`
                let start = self.code.len();
                self.code.push(0x085f_7c00 | size | order & 1 << 15 | base | 23);
                self.code.push(0x8b00_02fa | self.random.below(18) << 16);
                let store = 0x0800_7c00 | size | order >> 1 & 1 << 15 | 23 << 16 | base | 26;
                // One that fails, or that does not always, as an interrupt can come in
                // between. After that, it does.
                let last = match self.random.below(6) {
                    0 => {
                        self.code.push(0xd503_3f5f); // clrex
                        store
                    }
                    1 => store ^ 1 << 30, // as large as another
                    2 => {
                        self.code.push(0x9100_42b5); // add x21, x21, #16
                        store
                    }
                    _ => {
                        // `cbnz w23, start`
                        self.code.push(store);
                        let back = (start as i32 - self.code.len() as i32) as u32 & 0x7ffff;
                        self.code.push(0x3500_0000 | back << 5 | 23);
                        store
                    }
                };
                self.code.push(last);
                if rt != 31 {
                    self.code.push(0x8b1a_0000 | rt << 5 | rt); // add rt, rt, x26
                }
                self.code.push(0xcb17_0000 | 5 << 5 | 5); // sub x5, x5, x23
            }
        }
    }

    /// What programs have in a row, and hosts may do together. With a chance, something is
    /// different.
    fn in_a_row(&mut self) {
        let [a, b, c, d] = std::array::from_fn(|_| self.random.below(8));
        let other = if self.random.below(4) == 0 { self.random.below(8) } else { a };
        if self.random.below(2) == 0 {
            let decrypt = self.random.below(2) << 12;
            self.code.push(0x4e28_4800 | decrypt | b << 5 | a);
            self.code.push(0x4e28_6800 | decrypt | a << 5 | other);
            return;
        }
        self.code.push(0x4ea0_1c00 | other << 16 | other << 5 | c); // mov
        if self.random.below(2) == 0 {
            let raw = self.vector(VECTORS);
            self.code.push(raw);
        }
        self.code.push(0x5e00_4000 | d << 16 | b << 5 | a); // sha256h
        let d = if self.random.below(8) == 0 { self.random.below(8) } else { d };
        self.code.push(0x5e00_5000 | d << 16 | c << 5 | b); // sha256h2
    }

    fn some(&mut self) {
        if self.crypto && self.random.below(2) == 0 {
            match self.random.below(4) {
                0 => {
                    let raw = self.instruction(CHECKSUMS);
                    self.code.push(raw);
                }
                1 => self.in_a_row(),
                _ => {
                    let raw = self.vector(CRYPTO);
                    self.code.push(raw);
                }
            }
            return;
        }
        if self.vectors && self.random.below(4) != 0 {
            if self.random.below(12) == 0 {
                return self.exceptions();
            }
            if self.random.below(8) == 0 {
                return self.comparison();
            }
            let raw = self.vector(VECTORS);
            return self.code.push(raw);
        }
        match self.random.below(if self.lanes { 6 } else { 16 }) {
            0..=3 => self.memory(),
            4 => self.atomics(),
            _ => {
                let raw = self.instruction(PLAIN);
                self.code.push(raw);
            }
        }
    }

    /// A jump over some instructions, or a call of them.
    fn jump(&mut self) {
        let at = self.code.len();
        let kind = self.random.below(8);
        if kind == 0 {
            // `bl` over a jump that goes to the end, and then `ret`.
            self.code.push(0x9400_0002);
            self.code.push(0);
            self.some();
            if self.random.below(2) == 0 {
                // The top byte does not count: orr x30, x30, #0xff00_0000_0000_0000
                self.code.push(0xb248_1fde);
            }
            self.code.push(0xd65f_03c0);
            let distance = (self.code.len() - at - 1) as u32;
            self.code[at + 1] = 0x1400_0000 | distance;
            return;
        }
        self.code.push(0);
        for _ in 0..1 + self.random.below(4) {
            self.some();
        }
        let distance = (self.code.len() - at) as u32;
        let register = self.random.below(18);
        self.code[at] = match kind {
            1..=4 => 0x5400_0000 | distance << 5 | self.random.below(16),
            5 | 6 => self.random.next() & 0x8100_0000 | 0x3400_0000 | distance << 5 | register,
            _ => self.random.next() & 0x81f8_0000 | 0x3600_0000 | distance << 5 | register,
        };
    }

    fn constant(&mut self, register: u32, value: u64) {
        self.code.push(0xd280_0000 | (value as u32 & 0xffff) << 5 | register);
        for i in 1..4 {
            let part = (value >> (16 * i)) as u32 & 0xffff;
            self.code.push(0xf280_0000 | i << 21 | part << 5 | register);
        }
    }

    fn go_to(&mut self, target: usize, call: bool) {
        let distance = (target as i32 - self.code.len() as i32) as u32 & 0x3ff_ffff;
        self.code.push(u32::from(call) << 31 | 0x1400_0000 | distance);
    }

    /// Some instructions at the start of a page. The loop is to begin after them, and
    /// to call them, or to jump there and back. kwemu does not go on over there, but
    /// ends the block after the jump.
    fn page(&mut self) -> (usize, usize, bool) {
        let page = (self.code.len() + 1).next_multiple_of(0x400);
        let call = self.random.below(2) == 0;
        let skip = self.code.len();
        self.code.resize(page, 0);
        for _ in 0..1 + self.random.below(8) {
            self.some();
        }
        let back = self.code.len();
        self.code.push(0xd65f_03c0); // ret
        self.code[skip] = 0x1400_0000 | (self.code.len() - skip) as u32;
        (page, back, call)
    }

    /// A loop of random instructions. Then it writes the registers to `x24`, which
    /// goes on.
    fn test(&mut self, length: usize) {
        for register in 0..18 {
            let value = u64::from(self.random.next()) << 32 | u64::from(self.random.next());
            let shift = self.random.below(64);
            self.constant(register, value >> shift);
        }
        self.constant(20, TURNS.into());
        self.constant(28, 0);
        // How it rounds, and what it does with small numbers and NaNs.
        let mode = match self.random.below(16) {
            _ if !self.vectors => 0,
            0 => 1 << 24,
            1 => (1 + self.random.below(3)) << 22,
            2 => 1 << 25,
            _ => 0,
        };
        self.unusual += usize::from(mode & (1 << 24 | 3 << 22) != 0);
        self.constant(27, mode.into());
        let on_the_way = mode != 0 && self.random.below(2) == 0;
        // `msr fpcr, x27`, or `xzr`, and `msr fpsr, xzr`
        self.code.extend([if on_the_way { 0xd51b_441f } else { 0xd51b_441b }, 0xd51b_443f]);
        let page = self.pages.then(|| self.page());
        let start = self.code.len();
        if let Some((page, back, call)) = page {
            for _ in 0..self.random.below(8) {
                self.some();
            }
            self.go_to(page, call);
            if !call {
                self.code.push(0xd420_0000); // brk #0
                self.code[back] = 0x1400_0000 | (self.code.len() - back) as u32;
            }
        }
        if self.vectors {
            // Other values each time: `ubfiz x26, x20, #4, #6; add x26, x26, x25`
            self.code.extend([0xd37c_169a, 0x8b19_035a]);
            for register in if self.alone { 3..8 } else { 0..8 } {
                // `ldr q..., [x26, #...]`
                let at = self.random.below(64);
                self.code.push(0x3dc0_0000 | at << 10 | 26 << 5 | register);
            }
            if self.alone {
                self.code.push(0x9120_033a); // add x26, x25, #2048
                for (register, from) in [(0, 0), (1, 6), (2, 3)] {
                    // `ubfx x23, x20, ..., #6; ldr q..., [x26, x23, lsl #4]`, or `d...`, `lsl #3`
                    self.code.push(0xd340_0297 | from << 16 | (from + 5) << 10);
                    let load = if register == 2 { 0xfc77_7b40 } else { 0x3cf7_7b40 };
                    self.code.push(load | register);
                }
            }
            if on_the_way {
                for fpcr in [0xd51b_441b, 0xd51b_441f] {
                    for _ in 0..4 {
                        let raw = self.vector(VECTORS);
                        self.code.push(raw);
                    }
                    // `cbz xzr, ...`, to the next one, which starts another block.
                    self.code.extend([0xb400_003f, fpcr]);
                }
            }
        }
        while self.alone && self.code.len() < start + length {
            if self.random.below(6) == 0 {
                self.comparison();
                continue;
            }
            self.exceptions();
            let raw = self.vector(VECTORS);
            self.code.push(raw);
        }
        while self.code.len() < start + length {
            if self.random.below(6) == 0 { self.jump() } else { self.some() }
        }
        // `cset x23, ...` of the four flags, `add x0, x0, x23, lsl #...`
        for (i, cond) in [5, 1, 3, 7].into_iter().enumerate() {
            self.code.push(0x9a9f_07f7 | cond << 12);
            self.code.push(0x8b17_0000 | (i as u32) << 10);
        }
        if self.vectors {
            self.exceptions();
            for register in 0..8 {
                // `umov x23, v....d[...]; eor x28, x23, x28, ror #7`
                for lane in [0x4e08_3c17, 0x4e18_3c17] {
                    self.code.extend([lane | register << 5, 0xcadc_1efc]);
                }
            }
        }
        // `sub x20, x20, #1; cbnz x20, start`
        self.code.push(0xd100_0694);
        let back = (start as i32 - self.code.len() as i32) as u32 & 0x7ffff;
        self.code.push(0xb500_0000 | back << 5 | 20);
        for register in 0..18 {
            self.code.push(0xf800_8700 | register); // str ..., [x24], #8
        }
        self.code.push(0xf800_871c); // x28, and an empty one
        self.code.push(0xf800_871f);
        for register in (0..32).step_by(2) {
            // `stp q..., q..., [x24], #32`
            self.code.push(0xac81_0300 | (register + 1) << 10 | register);
        }
    }
}

/// An executable file: `code`, and an empty segment for data.
fn elf(code: &[u32]) -> Vec<u8> {
    let mut file = b"\x7fELF\x02\x01\x01".to_vec();
    file.resize(16, 0);
    let size = 4 * code.len() as u64;
    for value in [2u16, 183] {
        file.extend(value.to_le_bytes());
    }
    file.extend(1u32.to_le_bytes());
    for value in [CODE, 64, 0] {
        file.extend(value.to_le_bytes());
    }
    file.extend(0u32.to_le_bytes());
    for value in [64u16, 56, 2, 64, 0, 0] {
        file.extend(value.to_le_bytes());
    }
    for (flags, offset, address, size, memory) in
        [(5u32, 0x1000u64, CODE, size, size), (6, 0, DATA, 0, 2 * DATA_SIZE + 0x2_0000)]
    {
        file.extend(1u32.to_le_bytes());
        file.extend(flags.to_le_bytes());
        for value in [offset, address, address, size, memory, 0x1000] {
            file.extend(value.to_le_bytes());
        }
    }
    file.resize(0x1000, 0);
    file.extend(code.iter().flat_map(|c| c.to_le_bytes()));
    file
}

/// How many registers a test writes, of 8 bytes.
const REGISTERS: usize = 20 + 64;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Integers,
    Vectors,
    /// See `Program::alone`.
    Alone,
    /// See `Program::lanes`.
    Lanes,
    /// See `Program::pages`.
    Pages,
    /// See `Program::crypto`.
    Crypto,
}

/// Whether this host has all that is in `CRYPTO`.
fn has_crypto() -> bool {
    #[cfg(target_arch = "x86_64")]
    return is_x86_feature_detected!("sha")
        && is_x86_feature_detected!("aes")
        && is_x86_feature_detected!("pclmulqdq");
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("sha2")
        && std::arch::is_aarch64_feature_detected!("sha3")
        && std::arch::is_aarch64_feature_detected!("crc");
}

fn compare(seed: u64, tests: usize, length: usize, kind: Kind) {
    let mut program = Program {
        random: Random(seed),
        code: Vec::new(),
        vectors: matches!(kind, Kind::Vectors | Kind::Alone | Kind::Lanes | Kind::Crypto),
        crypto: kind == Kind::Crypto,
        lanes: kind == Kind::Lanes,
        alone: kind == Kind::Alone,
        pages: kind == Kind::Pages,
        unusual: 0,
    };
    // What the vectors start with, after a jump: 128 of them, and
    // then 64 that are all special.
    program.code.push(0x1400_0000 | (1 + 4 * 192));
    for i in 0..2 * 128 {
        let random = &mut program.random;
        let float = f64::from(random.next() as i32) / f64::from(1 << random.below(32));
        let any = u64::from(random.next()) << 32 | u64::from(random.next());
        let value = match random.below(if i % 128 < 64 { 6 } else { 4 }) {
            0 | 1 => float.to_bits(),
            2 => u64::from((float as f32).to_bits()) << 32 | u64::from(((float * 0.37) as f32).to_bits()),
            3 => any,
            _ => FLOATS[random.below(FLOATS.len() as u32) as usize],
        };
        program.code.extend([value as u32, (value >> 32) as u32]);
    }
    for i in 0..2 * 64 {
        let value = FLOATS[if i % 2 == 0 { i / 2 } else { i / 2 * 7 + 1 } % FLOATS.len()];
        program.code.extend([value as u32, (value >> 32) as u32]);
    }
    program.constant(25, CODE + 4);
    program.constant(19, DATA + DATA_SIZE / 2);
    program.constant(24, DATA + 2 * DATA_SIZE);
    // Uses the pages in this order, so that they are not in a row for the kernel, either.
    for page in [2, 0, 3, 1] {
        program.constant(0, DATA + page * 0x1000);
        program.code.push(0xf900_001f); // str xzr, [x0]
    }
    for _ in 0..tests {
        program.test(length);
    }
    // `write(1, DATA, x24 - DATA); exit(0)`
    for (register, value) in [(0, 1), (1, DATA), (8, 64)] {
        program.constant(register, value);
    }
    program.code.extend([0xcb01_0302, 0xd400_0001, 0xd280_0000, 0xd280_0bc8, 0xd400_0001]);
    let file = elf(&program.code);
    let run = |jit: bool| {
        let command = Command::new("/tmp/program")
            .file("/tmp/program", 0o755, &file[..])
            .timeout(Duration::from_secs(300))
            .jit(jit);
        let child = command.spawn().unwrap();
        let counts = child.machine.shared.jit.clone();
        let output = child.wait_with_output().unwrap();
        assert!(output.success(), "{output:?}");
        assert_eq!(output.stdout.len() as u64, 2 * DATA_SIZE + (REGISTERS * 8 * tests) as u64);
        (output.stdout, counts.direct.load(Ordering::Relaxed))
    };
    let (expected, none) = run(false);
    let (found, direct) = run(true);
    assert_eq!(none, 0);
    if !program.crypto || has_crypto() {
        assert!(direct >= tests - program.unusual, "only {direct} blocks");
    }
    let registers = |all: &[u8]| -> Vec<[u64; REGISTERS]> {
        let words: Vec<u64> =
            all[2 * DATA_SIZE as usize..].as_chunks().0.iter().map(|b| u64::from_le_bytes(*b)).collect();
        words.as_chunks().0.to_vec()
    };
    for (i, (expected, found)) in registers(&expected).iter().zip(registers(&found)).enumerate() {
        assert_eq!(*expected, found, "test {i} of seed {seed}");
    }
    assert!(expected == found, "the memory, of seed {seed}");
}

#[test]
fn short_blocks() {
    compare(1, 60, 12, Kind::Integers);
}

#[test]
fn long_blocks() {
    compare(2, 40, 60, Kind::Integers);
}

#[test]
fn many_blocks() {
    compare(3, 20, 250, Kind::Integers);
}

#[test]
fn starts_of_pages() {
    compare(7, 60, 12, Kind::Pages);
}

#[test]
fn short_blocks_of_floats() {
    compare(4, 100, 12, Kind::Vectors);
}

#[test]
fn long_blocks_of_floats() {
    compare(5, 60, 60, Kind::Vectors);
}

#[test]
fn special_floats() {
    compare(6, 100, 80, Kind::Alone);
}

#[test]
fn short_blocks_of_crypto() {
    compare(8, 100, 12, Kind::Crypto);
}

#[test]
fn long_blocks_of_crypto() {
    compare(9, 80, 60, Kind::Crypto);
}

#[test]
fn registers_in_turns() {
    compare(10, 60, 40, Kind::Lanes);
}

/// Runs 32 pages of code at `x22` in turns, and writes what they made of `x19`. Each has
///
///     add x19, x19, #...
///     eor x19, x19, x19, ror #7
///     b (the next page), or ret
///
/// They are more than what kwemu compiles as one. Between the turns, another number goes to
/// one of them: in its place, in a new page, or only in that of a new process.
#[rustfmt::skip]
const CHANGES: [u32; 85] = [
    0xd2aa_0016, // mov x22, #0x50000000
    0xaa16_03e0, // mov x0, x22
    0xd2a0_0041, // mov x1, #0x20000
    0x9400_0037, // bl map
    0xd280_0017, // mov x23, #0
    0x9100_06f9, // fill: add x25, x23, #1
    0x9400_003b, // bl put
    0x9100_06f7, // add x23, x23, #1
    0xf100_82ff, // cmp x23, #32
    0x54ff_ff81, // b.ne fill
    0xd280_0033, // mov x19, #1
    0xd280_1915, // mov x21, #200
    0xd280_fa14, // round: mov x20, #2000
    0x9400_0021, // bl run
    0x9240_12b7, // and x23, x21, #31
    0xd37d_f2b9, // lsl x25, x21, #3
    0x3708_0075, // tbnz w21, #1, other
    0x9400_0030, // bl put
    0x1400_0017, // b next
    0x3700_00d5, // other: tbnz w21, #0, child
    0x8b17_32c0, // add x0, x22, x23, lsl #12
    0xd282_0001, // mov x1, #0x1000
    0x9400_0024, // bl map
    0x9400_002a, // bl put
    0x1400_0011, // b next
    0xd280_0220, // child: mov x0, #17
    0xd280_0001, // mov x1, #0
    0xd280_1b88, // mov x8, #220
    0xd400_0001, // svc #0
    0xb500_00e0, // cbnz x0, wait
    0x9400_0023, // bl put
    0xd280_3e94, // mov x20, #500
    0x9400_000e, // bl run
    0xd280_0000, // mov x0, #0
    0xd280_0ba8, // mov x8, #93
    0xd400_0001, // svc #0
    0xd280_0001, // wait: mov x1, #0
    0xd280_0002, // mov x2, #0
    0xd280_0003, // mov x3, #0
    0xd280_2088, // mov x8, #260
    0xd400_0001, // svc #0
    0xf100_06b5, // next: subs x21, x21, #1
    0x54ff_fc41, // b.ne round
    0xd280_0000, // mov x0, #0
    0xd280_0ba8, // mov x8, #93
    0xd400_0001, // svc #0
    0xaa1e_03f8, // run: mov x24, x30
    0xd63f_02c0, // again: blr x22
    0xf100_0694, // subs x20, x20, #1
    0x54ff_ffc1, // b.ne again
    0xf81f_0ff3, // str x19, [sp, #-16]!
    0xd280_0020, // mov x0, #1
    0x9100_03e1, // mov x1, sp
    0xd280_0102, // mov x2, #8
    0xd280_0808, // mov x8, #64
    0xd400_0001, // svc #0
    0x9100_43ff, // add sp, sp, #16
    0xd65f_0300, // ret x24
    0xd280_00e2, // map: mov x2, #7
    0xd280_0643, // mov x3, #0x32
    0x9280_0004, // mov x4, #-1
    0xd280_0005, // mov x5, #0
    0xd280_1bc8, // mov x8, #222
    0xd400_0001, // svc #0
    0xd65f_03c0, // ret
    0x8b17_32c9, // put: add x9, x22, x23, lsl #12
    0x5280_4e6a, // mov w10, #0x0273
    0x72b2_200a, // movk w10, #0x9100, lsl #16
    0x0b19_294a, // add w10, w10, w25, lsl #10
    0x5283_ce6b, // mov w11, #0x1e73
    0x72b9_5a6b, // movk w11, #0xcad3, lsl #16
    0x5280_7fcc, // mov w12, #0x03fe
    0x72a2_800c, // movk w12, #0x1400, lsl #16
    0x5280_780d, // mov w13, #0x03c0
    0x72ba_cbed, // movk w13, #0xd65f, lsl #16
    0xf100_7eff, // cmp x23, #31
    0x1a8c_01ac, // csel w12, w13, w12, eq
    0x2900_2d2a, // stp w10, w11, [x9]
    0xb900_092c, // str w12, [x9, #8]
    0xd50b_7b29, // dc cvau, x9
    0xd503_3b9f, // dsb ish
    0xd50b_7529, // ic ivau, x9
    0xd503_3b9f, // dsb ish
    0xd503_3fdf, // isb
    0xd65f_03c0, // ret
];

/// Code goes on in other code only as long as that is what is there.
#[test]
fn changed_code() {
    let file = elf(&CHANGES);
    let run = |jit: bool| {
        let command = Command::new("/tmp/program")
            .file("/tmp/program", 0o755, &file[..])
            .timeout(Duration::from_secs(300))
            .jit(jit);
        let child = command.spawn().unwrap();
        let counts = child.machine.shared.jit.clone();
        let output = child.wait_with_output().unwrap();
        assert!(output.success(), "{output:?}");
        (output.stdout.as_chunks::<8>().0.to_vec(), counts.direct.load(Ordering::Relaxed))
    };
    let (expected, _) = run(false);
    let (found, direct) = run(true);
    assert!(direct >= 32, "only {direct} blocks");
    assert_eq!(expected.len(), 250);
    for (i, (expected, found)) in expected.iter().zip(&found).enumerate() {
        assert_eq!(expected, found, "turn {i}");
    }
    assert_eq!(expected.len(), found.len());
}
