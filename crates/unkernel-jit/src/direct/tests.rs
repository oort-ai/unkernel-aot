//! What a hostile guest can ask for. That the code is right is tested where there is a
//! kernel, in `unkernel-aot`.

use super::decode::{Atomic, Inst, ZR, decode};
use super::*;
use crate::arch::Features;
use crate::{Compiler, Env, Links};

const CPU: u32 = 0x1_0000;
const REGION: u32 = 0x100;
const SIZE: usize = 24 << 20;

unsafe extern "C" fn call(_: *mut u32, _: u32, _: i64, _: i64, _: i64, _: i64) -> i64 {
    unreachable!()
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn reader(memory: &[u8]) -> impl Fn(u64, &mut [u8]) -> bool {
    |at, out| match memory.get(at as usize..).and_then(|m| m.get(..out.len())) {
        Some(bytes) => {
            out.copy_from_slice(bytes);
            true
        }
        None => false,
    }
}

fn put(memory: &mut [u8], at: u32, bytes: &[u8]) {
    memory[at as usize..][..bytes.len()].copy_from_slice(bytes);
}

/// A guest's memory with a region of `members`, each of `length` instructions.
fn guest(random: &mut Random, members: u32, length: u16, code: impl Fn(&mut Random) -> u32) -> Vec<u8> {
    let mut memory = vec![0; SIZE];
    put(&mut memory, CPU + layout::cpu::IRQ_PENDING, &0x800u64.to_le_bytes());
    put(&mut memory, REGION + layout::region::LENGTH, &u64::from(members).to_le_bytes());
    for i in 0..members {
        let index = random.next() as u32 % (2 * layout::cpu::BLOCK_SETS);
        put(&mut memory, REGION + layout::region::MEMBERS + 4 * i, &index.to_le_bytes());
        let block = CPU + layout::cpu::BLOCKS + index * layout::block::SIZE;
        let pc = random.next() & 0xffff_ffff_fffc;
        let ops = length + (random.next() & 1) as u16;
        let op = i * 256;
        put(&mut memory, block + layout::block::PC, &pc.to_le_bytes());
        put(&mut memory, block + layout::block::OP, &op.to_le_bytes());
        put(&mut memory, block + layout::block::OPS, &ops.to_le_bytes());
        put(&mut memory, block + layout::block::LENGTH, &length.to_le_bytes());
        for k in 0..u32::from(length) {
            let raw = code(random);
            let at = CPU + layout::cpu::OPS + (op + u32::from(ops)) * 16 + 4 * k;
            put(&mut memory, at, &raw.to_le_bytes());
        }
    }
    // What comes before the state, so that this is not a kept one.
    put(&mut memory, CPU + layout::cpu::FIRST_KEPT, &u64::MAX.to_le_bytes());
    memory
}

fn compile(memory: &[u8], region: u32) -> Result<usize, Refusal> {
    let links = Links { code: 0x1000, first: 0, count: 1024 };
    let env =
        Env { memory: memory.as_ptr() as usize, size: memory.len() as u64, threads: false, call, links };
    let first = read32(&reader(memory), REGION + layout::region::MEMBERS).unwrap();
    let block = CPU + layout::cpu::BLOCKS + first % 32768 * layout::block::SIZE;
    let request = Request { cpu: CPU, block, region, interpret: 1, regs: 0 };
    Compiler::new(env).unwrap().compile_direct(&reader(memory), &request).map(|(_, _, length)| length)
}

/// Every instruction that is decoded has code, if the host has the like, whatever its operands are.
#[test]
fn any_instructions_compile() {
    let mut random = Random(1);
    let host = Features::detect();
    for _ in 0..300 {
        let members = 1 + random.next() as u32 % 16;
        let length = 1 + random.next() as u16 % 64;
        let memory = guest(&mut random, members, length, |random| {
            loop {
                let raw = random.next() as u32;
                let inst = decode(raw, 0);
                if inst != Inst::Unknown && host.has(&inst) {
                    return raw;
                }
            }
        });
        match compile(&memory, REGION) {
            Ok(n) => assert_eq!(n, members as usize * usize::from(length)),
            Err(Refusal::Host) => return,
            Err(e) => panic!("{e:?}"),
        }
        assert!(matches!(compile(&memory, 0), Ok(n) if n == usize::from(length)));
    }
}

#[test]
fn unknown_vectors_are_refused() {
    let memory = guest(&mut Random(1), 1, 3, |_| 0x0e20_e020);
    assert!(matches!(compile(&memory, REGION), Err(Refusal::Instruction(0x0e20_e020))));
}

/// Nothing in the guest's memory makes this fail in other ways.
#[test]
fn garbage_is_refused() {
    let mut random = Random(2);
    let good = guest(&mut random, 3, 9, |_| 0xd503_201f);
    if matches!(compile(&good, REGION), Err(Refusal::Host)) {
        return;
    }
    assert!(compile(&good, REGION).is_ok());
    let first = read32(&reader(&good), REGION + layout::region::MEMBERS).unwrap();
    let block = CPU + layout::cpu::BLOCKS + first * layout::block::SIZE;
    let fields = [
        CPU + layout::cpu::IRQ_PENDING,
        CPU + layout::cpu::FIRST_KEPT,
        CPU + layout::cpu::KEPT_MASK,
        REGION + layout::region::LENGTH,
        REGION + layout::region::MEMBERS,
        block + layout::block::PC,
        block + layout::block::OP,
        block + layout::block::OPS,
    ];
    for field in fields {
        for value in [0, 1, u64::from(u32::MAX), i64::MAX as u64, u64::MAX, random.next()] {
            let mut memory = good.clone();
            put(&mut memory, field, &value.to_le_bytes());
            let _ = compile(&memory, REGION);
        }
    }
    for region in [1, SIZE as u32 - 8, u32::MAX] {
        assert!(matches!(compile(&good, region), Err(Refusal::Request)));
    }
}

#[test]
fn atomics_are_known() {
    let get = |raw| decode(raw, 0);
    // ldaddal w1, w2, [sp]
    let inst = Inst::Atomic { op: Atomic::Add, bytes: 4, rs: 1, rt: 2, base: 31 };
    assert_eq!(get(0xb8e1_03e2), inst);
    // cas x3, xzr, [x4]
    let inst = Inst::Atomic { op: Atomic::CompareSwap, bytes: 8, rs: 3, rt: ZR, base: 4 };
    assert_eq!(get(0xc8a3_7c9f), inst);
    // ldaxrb w3, [x4]; stxrh w5, w3, [x4]
    assert_eq!(get(0x085f_fc83), Inst::LoadExclusive { bytes: 1, rt: 3, base: 4 });
    assert_eq!(get(0x4805_7c83), Inst::StoreExclusive { bytes: 2, rs: 5, rt: 3, base: 4 });
    assert_eq!(get(0xd503_3f5f), Inst::ClearExclusive);
    assert_eq!(get(0xd50b_7429), Inst::ZeroLine { address: 9 });
    // kwemu does pairs: ldxp x1, x2, [x3]; casp x2, x3, x4, x5, [x6]
    assert_eq!([0xc87f_0861, 0x4822_7cc4].map(get), [Inst::Other; 2]);
}

#[test]
fn registers_in_turns_are_known() {
    use super::decode::Address;
    use super::decode::vector::Vector;
    use crate::ops::Size::{B1, B2, B4};
    let get = |raw| decode(raw, 0);
    let at = Address::Offset(1, 0);
    // ld3 {v31.16b, v0.16b, v1.16b}, [x1], #48
    let (store, full, address) = (false, true, Address::After(1, 48));
    let inst = Vector::Many { turns: Some(B1), store, full, count: 3, rt: 31, address };
    assert_eq!(get(0x4cdf_403f), Inst::Vectors(inst));
    // st4 {v2.4h-v5.4h}, [x1]
    let inst = Vector::Many { turns: Some(B2), store: true, full: false, count: 4, rt: 2, address: at };
    assert_eq!(get(0x0c00_0422), Inst::Vectors(inst));
    // ld2 of two lanes of 8 bytes, but only one in each
    assert_eq!(get(0x0c40_8c22), Inst::Unknown);
    // ld4r {v2.4s-v5.4s}, [x1]
    let inst = Vector::LoadRepeat { size: B4, full: true, count: 4, rt: 2, address: at };
    assert_eq!(get(0x4d60_e822), Inst::Vectors(inst));
    // st3 {v2.b-v4.b}[9], [x1]
    let inst = Vector::OneLane { store: true, size: B1, count: 3, lane: 9, rt: 2, address: at };
    assert_eq!(get(0x4d00_2422), Inst::Vectors(inst));
}
