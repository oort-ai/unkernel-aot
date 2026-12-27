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
    (0xffe0_fc00, 0xb820_0000), // ldadd: this one kwemu does
    // Vectors.
    (0x3f20_0c00, 0x3c00_0000),
    (0x3f3c_0000, 0x3d00_0000),
    (0x3f20_0c00, 0x3c20_0800),
    (0x3b80_0000, 0x2d00_0000),
];

struct Program {
    random: Random,
    code: Vec<u32>,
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
            if !matches!(inst, Inst::Other | Inst::Vector) && !stack {
                return raw;
            }
        }
    }

    fn memory(&mut self) {
        // `add x21, x19, #...`, a multiple of 16 for those that must be aligned, and
        // `ubfx x22, ..., #0, #7`. Sometimes there is a page's end.
        let offset = self.random.below(16) * 16 + [0, 0x700, 0xf00][self.random.below(3) as usize];
        self.code.push(0x9100_0000 | offset << 10 | 19 << 5 | 21);
        let from = self.random.below(18);
        self.code.push(0xd340_1800 | from << 5 | 22);
        let raw = loop {
            let (mask, value) = MEMORY[self.random.below(MEMORY.len() as u32) as usize];
            let mut raw = self.random.next() & !mask | value;
            raw = raw & !(31 << 5) | 21 << 5;
            if mask >> 21 & 1 != 0 && value & 1 << 21 != 0 {
                raw = raw & !(31 << 16) | 22 << 16;
            }
            let (rt, rt2) = (self.register(), self.register());
            raw = raw & !31 | rt;
            let is_pair = value & 0x3a00_0000 == 0x2800_0000;
            if is_pair {
                raw = raw & !(31 << 10) | rt2 << 10;
            }
            let atomic = value == 0xb820_0000;
            let known = !matches!(decode(raw, 0), Inst::Other | Inst::Vector);
            // Both parts of a pair in the same register: nothing says what that does.
            if (known || atomic) && !(is_pair && rt == rt2) {
                break raw;
            }
        };
        self.code.push(raw);
        // What it did with the base: `sub x23, x21, x19; eor x0, x0, x23`
        self.code.extend([0xcb13_02b7, 0xca17_0000]);
    }

    fn some(&mut self) {
        match self.random.below(4) {
            0 => self.memory(),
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

    /// A loop of random instructions. Then it writes the registers to `x24`, which
    /// goes on.
    fn test(&mut self, length: usize) {
        for register in 0..18 {
            let value = u64::from(self.random.next()) << 32 | u64::from(self.random.next());
            let shift = self.random.below(64);
            self.constant(register, value >> shift);
        }
        self.constant(20, TURNS.into());
        let start = self.code.len();
        while self.code.len() < start + length {
            if self.random.below(6) == 0 { self.jump() } else { self.some() }
        }
        // `cset x23, ...` of the four flags, `add x0, x0, x23, lsl #...`
        for (i, cond) in [5, 1, 3, 7].into_iter().enumerate() {
            self.code.push(0x9a9f_07f7 | cond << 12);
            self.code.push(0x8b17_0000 | (i as u32) << 10);
        }
        // `sub x20, x20, #1; cbnz x20, start`
        self.code.push(0xd100_0694);
        let back = (start as i32 - self.code.len() as i32) as u32 & 0x7ffff;
        self.code.push(0xb500_0000 | back << 5 | 20);
        for register in 0..18 {
            self.code.push(0xf800_8700 | register); // str ..., [x24], #8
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
        [(5u32, 0x1000u64, CODE, size, size), (6, 0, DATA, 0, 2 * DATA_SIZE + 0x1_0000)]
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

fn compare(seed: u64, tests: usize, length: usize) {
    let mut program = Program { random: Random(seed), code: Vec::new() };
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
        assert_eq!(output.stdout.len() as u64, 2 * DATA_SIZE + 18 * 8 * tests as u64);
        (output.stdout, counts.direct.load(Ordering::Relaxed))
    };
    let (expected, none) = run(false);
    let (found, direct) = run(true);
    assert_eq!(none, 0);
    assert!(direct >= tests, "only {direct} blocks");
    let registers = |all: &[u8]| -> Vec<[u64; 18]> {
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
    compare(1, 60, 12);
}

#[test]
fn long_blocks() {
    compare(2, 40, 60);
}

#[test]
fn many_blocks() {
    compare(3, 20, 250);
}
