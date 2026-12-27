//! From AArch64 to x86-64: see `crate::direct`.
//!
//! `rbx` is 128 bytes after the guest's registers, and `r13` at kwemu's state. `rax`,
//! `rcx` and `rdx` are for single instructions. The guest's registers that are used the
//! most have the others, and the rest stays in memory.
//!
//! The guest's flags are in the host's as long as nothing changes these. Before that,
//! they are saved in the frame, if they matter, the way that `lahf` and `seto` put
//! them. Those from comparing floats are in the frame as well, unless only the next
//! instruction needs them.

#[path = "direct_vectors.rs"]
mod vectors;

use super::{
    Asm, FloatReg, NONE, Place, R8, R9, R10, R11, R12, R13, R14, RAX, RBP, RBX, RCX, RDI, RDX, RSI, RSP, Reg,
    WINDOWS, cc,
};
use crate::direct::decode::{
    self, Access, Address, Atomic, Barrier, Extend, Inst, Logic, Operand as Y, Shift, Test, Unary, ZR,
};
use crate::direct::{At, Block, code, layout, links};
use crate::ops::Label;
use crate::{Env, Error};

const REGS: Reg = RBX;
const CPU: Reg = R13;
const R15: Reg = Reg(15);
const GUEST: [Reg; 10] = [RSI, RDI, RBP, R8, R9, R10, R11, R12, R14, R15];
/// Those that belong to the caller. On Windows, `xmm6` to `xmm15` do as well.
const SAVED: &[Reg] =
    if WINDOWS { &[RBX, RBP, R12, R13, R14, R15, RSI, RDI] } else { &[RBX, RBP, R12, R13, R14, R15] };
/// The first one, and how many.
const SAVED_VECTORS: (u32, i32) = (6, if WINDOWS { 10 } else { 0 });

/// In the frame, from `rsp`.
mod frame {
    pub const CONTEXT: i32 = 0;
    /// How many more instructions may run.
    pub const BUDGET: i32 = 8;
    /// Where code goes at its end.
    pub const LEAVE: i32 = 16;
    /// The overflow, the other flags, and whether the carry is inverted: a byte each.
    pub const FLAGS: i32 = 24;
    /// A bit for each member that is known to be valid.
    pub const CHECKED: i32 = 28;
    /// What `mxcsr` usually is, and a place for it.
    pub const MXCSR: i32 = 32;
    pub const TEMP: i32 = 36;
    /// [`links::LIMIT`] of the region that runs, or 0 if it was not entered with a link.
    pub const LIMIT: i32 = 40;
    pub const VECTORS: i32 = 56;
    pub const SIZE: i32 = VECTORS + 16 * super::SAVED_VECTORS.1;
}

/// On Windows, the fifth argument, after everything that is saved. Before that are the return
/// address, and room for the others.
const FIFTH: i32 = frame::SIZE + 8 * SAVED.len() as i32 + 40;

/// What a function that is called on Windows finds on the stack: room for four arguments,
/// and two more.
const CALL_ROOM: i32 = if WINDOWS { 48 } else { 0 };

/// What the host's carry flag is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Carry {
    /// The guest's, too.
    Same,
    /// The opposite: x86 borrows.
    Inverted,
}

/// What all code of a machine has in common. The addresses are the host's.
#[derive(Clone, Copy)]
pub struct Shared {
    /// The only one that code cannot get from its frame.
    enter: usize,
    /// What the flags are after comparing floats.
    tables: usize,
    pub cpu: u32,
    pub irq: u32,
}

impl Shared {
    /// After its code went to this address.
    pub fn at(self, start: usize) -> Self {
        Self { enter: start + self.enter, tables: start + self.tables, ..self }
    }
}

/// Code is only right for the usual mode.
pub const ANY_FLOAT_MODE: bool = false;

/// What is emitted after the code that is likely to run.
struct Stub {
    label: Label,
    refund: usize,
    to: Exit,
}

#[derive(Clone, Copy)]
enum Exit {
    Member(usize),
    /// `pc`, one of `code`, the member that it comes from.
    Leave(u64, u32, usize),
}

/// An instruction that kwemu may have to do after all.
struct Slow {
    label: Label,
    /// Where it goes on after that.
    done: Label,
    at: At,
    member: usize,
    index: usize,
}

/// Makes code of blocks.
pub struct Direct<'a> {
    asm: &'a mut Asm,
    env: &'a Env,
    shared: Shared,
    blocks: &'a [Block],
    /// Those of the guest's registers.
    places: [Option<Reg>; 32],
    written: u32,
    vectors: [Option<FloatReg>; 32],
    vectors_written: u32,
    /// Whether there may be exceptions of floats.
    floats: bool,
    entries: Vec<Label>,
    again: Vec<Label>,
    leave: Label,
    stubs: Vec<Stub>,
    slows: Vec<Slow>,
    /// How far the frame is from `rsp`.
    deeper: i32,

    /// The member, and the instruction.
    member: usize,
    index: usize,
    /// The guest's flags are in the host's.
    host: Option<Carry>,
    /// They are in the frame, too.
    saved: bool,
    /// What is in the frame, if that is known.
    saved_carry: Option<Carry>,
    compared: Option<vectors::Compared>,
    /// How many bytes of the vector registers may not be 0.
    known: [u8; 32],
    /// If this instruction has such a case.
    slow: Option<Label>,
    /// Whether the last instruction also did what the next one does.
    done: bool,
}

fn mem(base: Reg, offset: i32) -> Place {
    Place::Mem { base, index: None, scale: 1, offset }
}

fn sum(base: Reg, index: Reg, scale: u8, offset: i32) -> Place {
    Place::Mem { base, index: Some(index), scale, offset }
}

fn guest_reg(offset: i32) -> Place {
    mem(REGS, offset - 128)
}

fn cpu(offset: u32) -> Place {
    mem(CPU, offset as i32)
}

const ADD: u32 = 0;
const OR: u32 = 1;
const ADC: u32 = 2;
const SBB: u32 = 3;
const AND: u32 = 4;
const SUB: u32 = 5;
const XOR: u32 = 6;
const CMP: u32 = 7;

impl Asm {
    fn load64(&mut self, to: Reg, from: Place) {
        self.op(NONE, true, 0x8b, to.0, from, false);
    }
    fn load32(&mut self, to: Reg, from: Place) {
        self.op(NONE, false, 0x8b, to.0, from, false);
    }
    fn copy(&mut self, wide: bool, to: Reg, from: Place) {
        if !(wide && matches!(from, Place::Reg(r) if r == to)) {
            self.op(NONE, wide, 0x8b, to.0, from, false);
        }
    }
    fn store64(&mut self, to: Place, from: Reg) {
        self.op(NONE, true, 0x89, from.0, to, false);
    }
    fn store32(&mut self, to: Place, from: Reg) {
        self.op(NONE, false, 0x89, from.0, to, false);
    }
    fn store_imm(&mut self, wide: bool, to: Place, value: i32) {
        self.op(NONE, wide, 0xc7, 0, to, false);
        self.i32(value);
    }
    fn constant(&mut self, to: Reg, value: u64) {
        self.mov(to, super::Imm(value as i64));
    }
    fn lea(&mut self, wide: bool, to: Reg, from: Place) {
        self.op(NONE, wide, 0x8d, to.0, from, false);
    }
    fn arith(&mut self, wide: bool, number: u32, to: Reg, from: Place) {
        self.op(NONE, wide, number << 3 | 3, to.0, from, false);
    }
    fn test(&mut self, wide: bool, x: Reg) {
        self.op(NONE, wide, 0x85, x.0, Place::Reg(x), false);
    }
    /// `rol` 0, `ror` 1, `shl` 4, `shr` 5, `sar` 7.
    fn shift_imm(&mut self, wide: bool, number: u8, to: Reg, count: u32) {
        if count != 0 {
            self.op(NONE, wide, 0xc1, number, Place::Reg(to), false);
            self.code.push(count as u8);
        }
    }
    /// `opcode` in the map 2 (`0f38`) or 3 (`0f3a`), with a prefix and a third operand.
    #[allow(clippy::too_many_arguments)]
    fn three_operands(
        &mut self,
        map: u8,
        prefix: u8,
        wide: bool,
        opcode: u8,
        to: Reg,
        second: Reg,
        place: Place,
    ) {
        let (index, base) = match place {
            Place::Reg(r) => (0, r.0),
            Place::Mem { base, index, .. } => (index.map_or(0, |i| i.0), base.0),
        };
        let not = |r: u8| u8::from(r < 8);
        self.code.extend([
            0xc4,
            not(to.0) << 7 | not(index) << 6 | not(base) << 5 | map,
            u8::from(wide) << 7 | (!second.0 & 15) << 3 | prefix,
            opcode,
        ]);
        self.place(to.0, place);
    }
    /// Does not change flags.
    fn rotate(&mut self, wide: bool, to: Reg, from: Place, count: u32) {
        self.three_operands(3, 3, wide, 0xf0, to, Reg(0), from);
        self.code.push(count as u8);
    }
    fn call_or_jump(&mut self, number: u8, place: Place) {
        self.op(NONE, false, 0xff, number, place, false);
    }
}

/// The code that all others share: how to enter them, and how to go on from one to the
/// next.
pub fn shared(asm: &mut Asm, env: &Env, cpu_at: u32, irq: u32, links_at: usize) -> Shared {
    use layout::{block, cpu as c, regs};
    let slot = |offset: u32| mem(RDI, (c::BLOCKS + offset) as i32);
    asm.clear();

    // `Entry`, with the address of the code in `rax`.
    let bail = asm.label();
    let (regs_param, cpu_param, irq_param) = if WINDOWS { (RDX, R8, R9) } else { (RSI, RDX, RCX) };
    for (param, value) in [(cpu_param, cpu_at), (irq_param, irq)] {
        asm.with_imm(true, CMP, Place::Reg(param), value as i32);
        asm.jump_on(cc::NE, bail);
    }
    asm.constant(R11, env.size - u64::from(regs::END));
    asm.arith(true, CMP, regs_param, Place::Reg(R11));
    asm.jump_on(cc::A, bail);
    for reg in SAVED {
        asm.push_pop(0x50, *reg);
    }
    asm.with_imm(true, SUB, Place::Reg(RSP), frame::SIZE);
    if WINDOWS {
        // From here on, they are where they are elsewhere.
        saved_vectors(asm, true);
        asm.copy(true, RDI, Place::Reg(RCX));
        asm.copy(true, RSI, Place::Reg(RDX));
        asm.copy(true, RDX, Place::Reg(R8));
        asm.load64(R8, mem(RSP, FIFTH));
    }
    asm.store64(mem(RSP, frame::CONTEXT), RDI);
    asm.store64(mem(RSP, frame::BUDGET), R8);
    asm.store_imm(false, mem(RSP, frame::MXCSR), 0x1f80);
    asm.store_imm(false, mem(RSP, frame::LIMIT), 0);
    asm.constant(R11, env.memory as u64);
    asm.lea(true, REGS, sum(R11, RSI, 1, 128));
    asm.lea(true, CPU, sum(R11, RDX, 1, 0));
    // Did kwemu drop blocks? If it then compiled none, nothing else says so.
    let same = asm.label();
    asm.constant(R10, (links_at + links::NONE) as u64);
    asm.load64(RCX, cpu(c::DROPPED));
    asm.arith(true, CMP, RCX, mem(R10, 0));
    asm.jump_on(cc::E, same);
    asm.store64(mem(R10, 0), RCX);
    asm.constant(R10, env.links.epoch as u64);
    asm.with_imm(true, ADD, mem(R10, 0), 1);
    asm.bind(same);
    // The guest's flags.
    asm.load32(RCX, guest_reg(regs::FLAGS));
    asm.copy(false, RDX, Place::Reg(RCX));
    asm.shift_imm(false, 5, RDX, 28);
    asm.with_imm(false, AND, Place::Reg(RDX), 1);
    asm.copy(false, R8, Place::Reg(RCX));
    asm.shift_imm(false, 5, R8, 16);
    asm.with_imm(false, AND, Place::Reg(R8), 0xc000);
    asm.arith(false, OR, RDX, Place::Reg(R8));
    asm.shift_imm(false, 5, RCX, 21);
    asm.with_imm(false, AND, Place::Reg(RCX), 0x100);
    asm.arith(false, OR, RDX, Place::Reg(RCX));
    asm.store32(mem(RSP, frame::FLAGS), RDX);
    // The state of the block.
    asm.load32(RCX, cpu(c::CURRENT));
    asm.with_imm(false, CMP, Place::Reg(RCX), (env.size - 64) as i32);
    let outside = asm.label();
    asm.jump_on(cc::A, outside);
    asm.load32(RCX, sum(R11, RCX, 1, block::STATE as i32));
    asm.bind(outside);
    asm.constant(RDX, (links_at + links::NONE) as u64);
    let leave = asm.label();
    asm.code.extend([0x4c, 0x8d, 0x1d]); // lea r11, [rip + leave]
    asm.distance(leave);
    asm.store64(mem(RSP, frame::LEAVE), R11);
    asm.call_or_jump(4, Place::Reg(RAX));
    asm.bind(bail);
    asm.copy(true, RAX, if WINDOWS { mem(RSP, 40) } else { Place::Reg(R8) });
    asm.shift_imm(true, 4, RAX, 8);
    asm.code.push(0xc3);

    // From the end of any code, with the next `pc` in `rax`, and the reason in `edx`.
    asm.code.resize(asm.len().next_multiple_of(64), 0xcc);
    asm.bind(leave);
    let finish = asm.label();
    asm.lea(false, R8, mem(RDX, -(code::DONE as i32)));
    asm.with_imm(false, CMP, Place::Reg(R8), (code::SYSCALL - code::DONE) as i32);
    asm.jump_on(cc::AE, finish);
    let unknown = asm.label();
    go_on(asm, env, cpu_at, irq.wrapping_sub(cpu_at) as i32, links_at, unknown);
    asm.bind(unknown);
    // Finds the block. This is `Cpu.lookupIn`.
    asm.copy(true, RSI, Place::Reg(RAX));
    asm.shift_imm(true, 5, RSI, 12);
    asm.with_imm(false, AND, Place::Reg(RSI), c::TLB_CODE_SETS as i32 - 1);
    asm.shift_imm(false, 4, RSI, c::TLB_CODE_SET.trailing_zeros());
    asm.arith(true, ADD, RSI, Place::Reg(CPU));
    asm.copy(true, RDI, Place::Reg(RAX));
    asm.shift_imm(true, 5, RDI, 1);
    asm.copy(true, RCX, Place::Reg(RAX));
    asm.shift_imm(true, 5, RCX, 15);
    asm.arith(false, XOR, RDI, Place::Reg(RCX));
    asm.with_imm(false, AND, Place::Reg(RDI), c::BLOCK_SETS as i32 - 1);
    asm.op(NONE, true, 0x69, RDI.0, Place::Reg(RDI), false);
    asm.i32(2 * block::SIZE as i32);
    asm.arith(true, ADD, RDI, Place::Reg(CPU));
    let found = asm.label();
    for way in 0..2 {
        let next = asm.label();
        if way == 1 {
            asm.with_imm(true, ADD, Place::Reg(RDI), block::SIZE as i32);
        }
        asm.arith(true, CMP, RAX, slot(block::PC));
        asm.jump_on(cc::NE, next);
        asm.load64(R8, slot(block::GENERATION));
        for entry in 0..2 {
            asm.arith(true, CMP, R8, mem(RSI, (c::TLB_CODE + entry * c::TLB_CODE_ENTRY) as i32));
            asm.jump_on(cc::E, found);
        }
        asm.bind(next);
    }
    asm.jump(finish);
    asm.bind(found);
    // It is compiled?
    asm.load32(RCX, slot(block::STATE));
    asm.test(false, RCX);
    asm.jump_on(cc::NS, finish);
    asm.op(NONE, false, 0x0fb7, R8.0, Place::Reg(RCX), false);
    // If it belongs to another region that this one goes to often, they should be one.
    let near = asm.label();
    asm.op(NONE, false, 0x0fb7, R9.0, cpu(c::CURRENT_SLOT), false);
    asm.arith(false, CMP, R8, Place::Reg(R9));
    asm.jump_on(cc::E, near);
    asm.with_imm(true, CMP, sum(CPU, R9, 8, c::PAGES as i32), 0);
    asm.jump_on(cc::L, near);
    asm.load32(R10, slot(block::HITS));
    asm.with_imm(true, ADD, Place::Reg(R10), 1);
    asm.op(NONE, false, 0x0fb7, R11.0, sum(CPU, R9, 2, c::SIZES as i32), false);
    asm.constant(R9, 1);
    asm.shift_imm(false, 5, R11, 10);
    asm.op(NONE, false, 0x0f40 | u32::from(cc::E), R11.0, Place::Reg(R9), false);
    asm.load32(R9, cpu(c::GROW_THRESHOLD));
    asm.op(NONE, true, 0x0faf, R11.0, Place::Reg(R9), false);
    asm.arith(true, CMP, R10, Place::Reg(R11));
    asm.jump_on(cc::AE, finish);
    asm.store32(slot(block::HITS), R10);
    asm.bind(near);
    // May it run?
    asm.op(NONE, false, 0x0fb7, R9.0, slot(block::LENGTH), false);
    asm.load64(R10, mem(RSP, frame::BUDGET));
    asm.arith(true, SUB, R10, Place::Reg(R9));
    asm.jump_on(cc::B, finish);
    asm.with_imm(false, CMP, mem(CPU, irq.wrapping_sub(cpu_at) as i32), 0);
    asm.jump_on(cc::NE, finish);
    asm.op(NONE, false, 0x0fb7, R9.0, sum(CPU, R8, 2, c::SLOT_OFFSETS as i32), false);
    asm.arith(false, ADD, R9, cpu(c::SLOT_BASE));
    asm.with_imm(false, SUB, Place::Reg(R9), env.links.first as i32);
    asm.with_imm(false, CMP, Place::Reg(R9), env.links.count as i32);
    asm.jump_on(cc::AE, finish);
    asm.constant(R11, env.links.code as u64);
    asm.load64(R11, sum(R11, R9, 8, 0));
    asm.test(true, R11);
    asm.jump_on(cc::E, finish);
    // It does.
    asm.store64(mem(RSP, frame::BUDGET), R10);
    asm.copy(false, R10, Place::Reg(RCX));
    asm.with_imm(false, OR, Place::Reg(R10), 1 << 30);
    asm.store32(slot(block::STATE), R10);
    asm.arith(true, SUB, RDI, Place::Reg(CPU));
    asm.with_imm(true, ADD, Place::Reg(RDI), (cpu_at + c::BLOCKS) as i32);
    asm.store64(cpu(c::CURRENT), RDI);
    asm.store32(cpu(c::CURRENT_SLOT), R8);
    asm.load64(RDI, mem(RSP, frame::CONTEXT));
    asm.store64(mem(RDI, 8), R11);
    asm.load64(R9, mem(R11, 8));
    asm.test(true, R9);
    let module = asm.label();
    asm.jump_on(cc::E, module);
    // For the next time. The code that goes there adds where that is.
    find_link(asm, links_at);
    let link = |offset: u32| mem(RDX, offset as i32);
    asm.store64(link(links::PC), RAX);
    asm.store64(link(links::CODE), R11);
    asm.store32(link(links::SLOT), R8);
    asm.load32(RDI, cpu(c::CURRENT));
    asm.store32(link(links::ADDRESS), RDI);
    asm.constant(R10, env.links.epoch as u64);
    asm.load64(R10, mem(R10, 0));
    asm.store64(link(links::EPOCH), R10);
    asm.copy(false, RCX, Place::Reg(RDI));
    asm.shift_imm(false, 5, RCX, links::BLOCK_SHIFT);
    asm.with_imm(false, AND, Place::Reg(RCX), (1 << links::BLOCKS_SHIFT) - 1);
    asm.constant(R11, env.links.linked as u64);
    asm.store64(sum(R11, RCX, 8, 0), R10);
    let block = |offset: u32| sum(CPU, RDI, 1, offset.wrapping_sub(cpu_at) as i32);
    asm.op(NONE, false, 0x0fb7, R10.0, block(block::LENGTH), false);
    asm.store32(link(links::LENGTH), R10);
    // Which one of the two it is.
    asm.load64(R10, block(block::GENERATION));
    asm.store64(link(links::GENERATION), R10);
    asm.with_imm(true, ADD, Place::Reg(RSI), c::TLB_CODE as i32);
    asm.lea(true, R11, mem(RSI, c::TLB_CODE_ENTRY as i32));
    asm.arith(true, CMP, R10, mem(RSI, 0));
    asm.op(NONE, true, 0x0f40 | u32::from(cc::NE), RSI.0, Place::Reg(R11), false);
    asm.store64(link(links::PAGE), RSI);
    // When its region has to grow.
    let closed = asm.label();
    asm.constant(R10, links::NEVER as u32 as u64);
    asm.with_imm(true, CMP, sum(CPU, R8, 8, c::PAGES as i32), 0);
    asm.jump_on(cc::L, closed);
    asm.op(NONE, false, 0x0fb7, R10.0, sum(CPU, R8, 2, c::SIZES as i32), false);
    asm.constant(R11, 1);
    asm.shift_imm(false, 5, R10, 10);
    asm.op(NONE, false, 0x0f40 | u32::from(cc::E), R10.0, Place::Reg(R11), false);
    asm.op(NONE, false, 0x0faf, R10.0, cpu(c::GROW_THRESHOLD), false);
    asm.bind(closed);
    asm.store32(link(links::LIMIT), R10);
    asm.store32(mem(RSP, frame::LIMIT), R10);
    asm.load32(RCX, block(block::STATE));
    asm.call_or_jump(4, Place::Reg(R9));
    // Code that was a module.
    asm.bind(module);
    asm.store64(guest_reg(regs::PC), RAX);
    save_flags(asm);
    asm.constant(RCX, env.memory as u64);
    asm.lea(true, regs_param, mem(REGS, -128));
    asm.arith(true, SUB, regs_param, Place::Reg(RCX));
    asm.load64(R8, mem(RSP, frame::BUDGET));
    if WINDOWS {
        asm.store64(mem(RSP, FIFTH), R8);
        asm.copy(true, RCX, Place::Reg(RDI));
    }
    asm.constant(cpu_param, cpu_at.into());
    asm.constant(irq_param, irq.into());
    restore(asm);
    asm.call_or_jump(4, mem(R11, 0));
    asm.bind(finish);
    asm.store64(guest_reg(regs::PC), RAX);
    save_flags(asm);
    asm.load64(RAX, mem(RSP, frame::BUDGET));
    asm.shift_imm(true, 4, RAX, 8);
    asm.arith(true, OR, RAX, Place::Reg(RDX));
    restore(asm);
    asm.code.push(0xc3);
    asm.code.resize(asm.len().next_multiple_of(16), 0xcc);
    let tables = asm.len();
    asm.code.extend(vectors::flag_tables());
    Shared { enter: 0, tables, cpu: cpu_at, irq }
}

/// The place of the link for the `pc` in `rax`, to `rdx`. Changes `r10`.
fn find_link(asm: &mut Asm, links_at: usize) {
    asm.copy(false, RDX, Place::Reg(RAX));
    asm.shift_imm(false, 5, RDX, links::PC_SHIFT);
    asm.arith(false, XOR, RDX, Place::Reg(RAX));
    asm.shift_imm(false, 4, RDX, links::SHIFT - 2);
    asm.with_imm(false, AND, Place::Reg(RDX), ((1 << links::COUNT_SHIFT) - 1) << links::SHIFT);
    asm.constant(R10, links_at as u64);
    asm.arith(true, ADD, RDX, Place::Reg(R10));
}

/// Goes on in the block at the `pc` in `rax`, if there is a link to it, and else at
/// `unknown`. There, only `rcx` and what is not in use between blocks has changed.
fn go_on(asm: &mut Asm, env: &Env, cpu_at: u32, irq: i32, links_at: usize, unknown: Label) {
    use layout::{block, cpu as c};
    let not = asm.label();
    asm.copy(false, RCX, Place::Reg(RDX));
    find_link(asm, links_at);
    let link = |offset: u32| mem(RDX, offset as i32);
    asm.arith(true, CMP, RAX, link(links::PC));
    asm.jump_on(cc::NE, not);
    asm.constant(R10, env.links.epoch as u64);
    asm.load64(R10, mem(R10, 0));
    asm.arith(true, CMP, R10, link(links::EPOCH));
    asm.jump_on(cc::NE, not);
    asm.load64(R10, link(links::PAGE));
    asm.load64(R10, mem(R10, 0));
    asm.arith(true, CMP, R10, link(links::GENERATION));
    asm.jump_on(cc::NE, not);
    // May it run?
    asm.load32(R9, link(links::LENGTH));
    asm.load64(R10, mem(RSP, frame::BUDGET));
    asm.arith(true, SUB, R10, Place::Reg(R9));
    asm.jump_on(cc::B, not);
    asm.with_imm(false, CMP, mem(CPU, irq), 0);
    asm.jump_on(cc::NE, not);
    // Is it in another region? The host has to know which code runs.
    let near = asm.label();
    asm.load32(RDI, link(links::ADDRESS));
    asm.load64(R8, link(links::CODE));
    asm.load64(R11, mem(RSP, frame::CONTEXT));
    asm.arith(true, CMP, R8, mem(R11, 8));
    asm.jump_on(cc::E, near);
    // kwemu counts that, if this one can grow.
    let closed = asm.label();
    asm.load32(R9, mem(RSP, frame::LIMIT));
    asm.with_imm(false, CMP, Place::Reg(R9), links::NEVER);
    asm.jump_on(cc::E, closed);
    let hits = sum(CPU, RDI, 1, block::HITS.wrapping_sub(cpu_at) as i32);
    asm.load32(RSI, hits);
    asm.with_imm(false, ADD, Place::Reg(RSI), 1);
    asm.arith(false, CMP, RSI, Place::Reg(R9));
    asm.jump_on(cc::AE, not);
    asm.store32(hits, RSI);
    asm.bind(closed);
    asm.store64(mem(R11, 8), R8);
    asm.load32(R9, link(links::SLOT));
    asm.store32(cpu(c::CURRENT_SLOT), R9);
    asm.load32(R9, link(links::LIMIT));
    asm.store32(mem(RSP, frame::LIMIT), R9);
    asm.bind(near);
    // It does.
    asm.store64(mem(RSP, frame::BUDGET), R10);
    asm.store64(cpu(c::CURRENT), RDI);
    asm.call_or_jump(4, link(links::ENTRY));
    asm.bind(not);
    asm.copy(false, RDX, Place::Reg(RCX));
    asm.jump(unknown);
}

/// From the frame to the guest's registers. Only changes `r8`, `r9` and `r10`.
fn save_flags(asm: &mut Asm) {
    asm.op(NONE, false, 0x0fb6, R8.0, mem(RSP, frame::FLAGS), false);
    asm.op(NONE, false, 0x0fb6, R9.0, mem(RSP, frame::FLAGS + 1), false);
    asm.op(NONE, false, 0x32, R9.0, mem(RSP, frame::FLAGS + 2), true);
    asm.shift_imm(false, 4, R8, 28);
    asm.copy(false, R10, Place::Reg(R9));
    asm.with_imm(false, AND, Place::Reg(R10), 0xc0);
    asm.shift_imm(false, 4, R10, 24);
    asm.arith(false, OR, R8, Place::Reg(R10));
    asm.with_imm(false, AND, Place::Reg(R9), 1);
    asm.shift_imm(false, 4, R9, 29);
    asm.arith(false, OR, R8, Place::Reg(R9));
    asm.store32(guest_reg(layout::regs::FLAGS), R8);
}

/// Between the frame and the vector registers that belong to the caller. Not with
/// instructions of AVX, which the host may not have.
fn saved_vectors(asm: &mut Asm, store: bool) {
    let (first, count) = SAVED_VECTORS;
    for i in 0..count {
        let there = mem(RSP, frame::VECTORS + 16 * i);
        asm.op(NONE, false, if store { 0x0f11 } else { 0x0f10 }, first as u8 + i as u8, there, false); // movups
    }
}

fn restore(asm: &mut Asm) {
    saved_vectors(asm, false);
    asm.with_imm(true, ADD, Place::Reg(RSP), frame::SIZE);
    for reg in SAVED.iter().rev() {
        asm.push_pop(0x58, *reg);
    }
}

/// `Request::interpret`
type Interpret = u32;

impl<'a> Direct<'a> {
    /// Compiles the blocks. Returns where to enter them from code of the same kind.
    pub fn compile(
        asm: &'a mut Asm,
        env: &'a Env,
        shared: Shared,
        blocks: &'a [Block],
        interpret: Interpret,
    ) -> Result<usize, Error> {
        asm.clear();
        let labels = |asm: &mut Asm| blocks.iter().map(|_| asm.label()).collect::<Vec<_>>();
        let (entries, again, bodies) = (labels(asm), labels(asm), labels(asm));
        let leave = asm.label();
        let mut this = Self {
            asm,
            env,
            shared,
            blocks,
            places: [None; 32],
            written: 0,
            vectors: [None; 32],
            vectors_written: 0,
            floats: blocks.iter().flat_map(|b| &b.code).any(|at| at.inst.is_float()),
            entries,
            again,
            leave,
            stubs: Vec::new(),
            slows: Vec::new(),
            deeper: 0,
            member: 0,
            index: 0,
            host: None,
            saved: true,
            saved_carry: None,
            compared: None,
            known: [16; 32],
            slow: None,
            done: false,
        };
        this.place_registers();
        let fast = this.enter(&bodies);
        for (i, body) in bodies.iter().enumerate() {
            this.block(i, *body, interpret);
        }
        this.finish(interpret);
        Ok(fast)
    }

    /// Gives host registers to those that are used the most.
    fn place_registers(&mut self) {
        let mut weights = [0u32; 32];
        let mut vectors = [0u32; 32];
        for block in self.blocks {
            let weight = if block.is_loop() { 8 } else { 1 };
            for at in &block.code {
                at.inst.registers(|reg, written| {
                    if reg != ZR {
                        weights[reg as usize] += weight;
                        self.written |= u32::from(written) << reg;
                    }
                });
                at.inst.vectors(|reg, written| {
                    vectors[reg as usize & 31] += weight;
                    self.vectors_written |= u32::from(written) << (reg & 31);
                });
            }
        }
        let mut order: Vec<usize> = (0..32).filter(|r| weights[*r] > 0).collect();
        order.sort_by_key(|r| std::cmp::Reverse(weights[*r]));
        for (reg, host) in order.into_iter().zip(GUEST) {
            self.places[reg] = Some(host);
        }
        // Those that are used once gain nothing.
        let mut order: Vec<usize> = (0..32).filter(|r| vectors[*r] > 1).collect();
        order.sort_by_key(|r| std::cmp::Reverse(vectors[*r]));
        for (reg, host) in order.into_iter().zip(vectors::GUEST) {
            self.vectors[reg] = Some(host);
        }
    }

    /// Both ways in. The code for the fast one is after the other.
    fn enter(&mut self, bodies: &[Label]) -> usize {
        let fast = self.asm.label();
        self.asm.code.extend([0x48, 0x8d, 0x05]); // lea rax, [rip + fast]
        self.asm.distance(fast);
        self.asm.constant(R11, self.shared.enter as u64);
        self.asm.call_or_jump(4, Place::Reg(R11));
        self.asm.code.resize(self.asm.len().next_multiple_of(32), 0xcc);
        self.asm.bind(fast);
        let start = self.asm.len();
        // The block's state is in `ecx`. The member's number comes from the guest's memory.
        // Each has its own way in, which goes to the link in `rdx`.
        let members: Vec<Label> = self.blocks.iter().map(|_| self.asm.label()).collect();
        if self.blocks.len() > 1 {
            self.asm.shift_imm(false, 5, RCX, 16);
            self.asm.with_imm(false, AND, Place::Reg(RCX), 0xff);
            self.asm.constant(RAX, 0);
            self.asm.with_imm(false, CMP, Place::Reg(RCX), self.blocks.len() as i32);
            self.asm.op(NONE, false, 0x0f40 | u32::from(cc::AE), RCX.0, Place::Reg(RAX), false);
            let table = self.asm.label();
            self.asm.code.extend([0x48, 0x8d, 0x05]); // lea rax, [rip + table]
            self.asm.distance(table);
            self.asm.op(NONE, true, 0x63, RCX.0, sum(RAX, RCX, 4, 0), false);
            self.asm.arith(true, ADD, RCX, Place::Reg(RAX));
            self.asm.store64(mem(RDX, links::ENTRY as i32), RCX);
            self.asm.call_or_jump(4, Place::Reg(RCX));
            self.asm.tables.push((table, members.clone()));
        } else {
            self.asm.code.extend([0x48, 0x8d, 0x0d]); // lea rcx, [rip + member]
            self.asm.distance(members[0]);
            self.asm.store64(mem(RDX, links::ENTRY as i32), RCX);
        }
        for (i, member) in members.into_iter().enumerate() {
            self.asm.bind(member);
            self.asm.store_imm(false, mem(RSP, frame::CHECKED), 1i32 << i);
            self.load_registers();
            if self.floats {
                // The interpreter does all of it. This is a `test`.
                self.asm.op(NONE, false, 0xf7, 0, guest_reg(layout::regs::FPCR), false);
                self.asm.i32(layout::regs::FPCR_UNUSUAL as i32);
                let unusual = self.stub(0, Exit::Leave(self.blocks[i].pc, 0, i));
                self.asm.jump_on(cc::NE, unusual);
            }
            self.asm.jump(bodies[i]);
        }
        start
    }

    fn load_registers(&mut self) {
        for (reg, place) in self.places.into_iter().enumerate() {
            if let Some(place) = place {
                self.asm.load64(place, guest_reg(reg as i32 * 8));
            }
        }
        self.load_vectors();
    }

    /// Changes `r8` and `r9`.
    fn store_registers(&mut self) {
        for (reg, place) in self.places.into_iter().enumerate() {
            if let Some(place) = place
                && self.written >> reg & 1 != 0
            {
                self.asm.store64(guest_reg(reg as i32 * 8), place);
            }
        }
        self.store_vectors();
    }

    /// The instructions that kwemu does after all.
    fn finish_slow(&mut self, function: Interpret) {
        let call = self.asm.label();
        let slows = std::mem::take(&mut self.slows);
        if slows.is_empty() {
            return;
        }
        for Slow { label, done, at, member, index } in slows {
            self.asm.bind(label);
            self.asm.constant(RCX, at.raw.into());
            self.asm.constant(RAX, at.pc);
            self.asm.code.push(0xe8); // call
            self.asm.distance(call);
            self.asm.test(false, RAX);
            self.asm.jump_on(cc::E, done);
            // It did not, or is not to go on: neither is what floats do.
            let refund = self.blocks[member].code.len() - index - 1;
            let changed = self.stub(refund, Exit::Leave(at.pc.wrapping_add(4), code::DONE_SIDE, member));
            let back = self.stub(0, Exit::Leave(at.pc, index as u32, member));
            self.asm.with_imm(false, CMP, Place::Reg(RAX), 1);
            self.asm.jump_on(cc::A, changed);
            self.asm.jump(back);
        }
        // With the instruction in `ecx`, and where it is in `rax`.
        self.asm.bind(call);
        self.asm.with_imm(true, SUB, Place::Reg(RSP), 8);
        self.deeper = 16;
        self.store_registers();
        self.asm.copy(false, R8, Place::Reg(RCX));
        self.asm.copy(true, R9, Place::Reg(RAX));
        self.call_interpreter(function);
        self.asm.with_imm(true, ADD, Place::Reg(RSP), 8);
        self.deeper = 0;
        self.asm.code.push(0xc3);
    }

    /// Calls it with the instruction in `r8`, and where that is in `r9`. All of the
    /// guest's registers are where it looks for them, and then loaded again.
    fn call_interpreter(&mut self, function: Interpret) {
        let (context, index, regs, cpu) = if WINDOWS { (RCX, RDX, R8, R9) } else { (RDI, RSI, RDX, RCX) };
        if WINDOWS {
            self.asm.with_imm(true, SUB, Place::Reg(RSP), CALL_ROOM);
            self.asm.store64(mem(RSP, 32), R8);
            self.asm.store64(mem(RSP, 40), R9);
        }
        self.asm.lea(true, regs, mem(REGS, -128));
        self.asm.constant(RAX, self.env.memory as u64);
        self.asm.arith(true, SUB, regs, Place::Reg(RAX));
        self.asm.constant(cpu, self.shared.cpu.into());
        self.asm.constant(index, function.into());
        self.asm.load64(context, mem(RSP, frame::CONTEXT + self.deeper + CALL_ROOM));
        self.asm.constant(RAX, self.env.call as usize as u64);
        self.asm.call_or_jump(2, Place::Reg(RAX));
        if WINDOWS {
            self.asm.with_imm(true, ADD, Place::Reg(RSP), CALL_ROOM);
        }
        // A trap ends it all.
        self.asm.load64(RCX, mem(RSP, frame::CONTEXT + self.deeper));
        self.asm.with_imm(false, CMP, mem(RCX, 0), 0);
        let alive = self.asm.label();
        self.asm.jump_on(cc::E, alive);
        if self.deeper != 0 {
            self.asm.with_imm(true, ADD, Place::Reg(RSP), self.deeper);
        }
        restore(self.asm);
        self.asm.code.push(0xc3);
        self.asm.bind(alive);
        self.load_registers();
    }

    fn finish(&mut self, interpret: Interpret) {
        self.finish_slow(interpret);
        for stub in std::mem::take(&mut self.stubs) {
            self.asm.bind(stub.label);
            if stub.refund != 0 {
                self.asm.with_imm(true, ADD, mem(RSP, frame::BUDGET), stub.refund as i32);
            }
            match stub.to {
                Exit::Member(member) => self.asm.jump(self.entries[member]),
                Exit::Leave(pc, code, member) => {
                    self.asm.constant(RAX, pc);
                    self.leave_with(code, member);
                }
            }
        }
        self.asm.bind(self.leave);
        self.store_registers();
        self.asm.call_or_jump(4, mem(RSP, frame::LEAVE));
    }

    /// Leaves with the next `pc` in `rax`.
    fn leave_with(&mut self, code: u32, member: usize) {
        self.asm.constant(RDX, code.into());
        self.asm.store_imm(true, cpu(layout::cpu::CURRENT), self.blocks[member].address as i32);
        self.asm.jump(self.leave);
    }

    fn stub(&mut self, refund: usize, to: Exit) -> Label {
        let label = self.asm.label();
        self.stubs.push(Stub { label, refund, to });
        label
    }

    /// Before the current instruction: the interpreter is to do it.
    fn hand_back(&mut self) -> Label {
        let pc = self.blocks[self.member].code[self.index].pc;
        self.stub(0, Exit::Leave(pc, self.index as u32, self.member))
    }

    /// Where to go on at `pc`, `refund` instructions before the end of the block.
    fn target(&mut self, pc: u64, refund: usize) -> Label {
        let member = self.blocks.iter().position(|b| b.pc == pc);
        match member {
            Some(member) if refund != 0 => self.stub(refund, Exit::Member(member)),
            Some(member) if member == self.member => self.again[member],
            Some(member) => self.entries[member],
            None => {
                let code = if refund != 0 { code::DONE_SIDE } else { code::DONE };
                self.stub(refund, Exit::Leave(pc, code, self.member))
            }
        }
    }

    fn block(&mut self, member: usize, body: Label, interpret: Interpret) {
        use layout::{block as b, cpu as c};
        let block = &self.blocks[member];
        self.member = member;
        self.host = None;
        self.saved = true;
        self.saved_carry = None;
        self.compared = None;
        self.known = [16; 32];
        let length = block.code.len() as i32;

        // From other members. The first time, it may not be valid any more.
        let bit = 1i32 << member;
        let check = self.asm.label();
        self.asm.bind(self.entries[member]);
        if self.blocks.len() > 1 {
            self.asm.op(NONE, false, 0xf7, 0, mem(RSP, frame::CHECKED), false);
            self.asm.i32(bit);
            self.asm.jump_on(cc::E, check);
        }
        self.asm.bind(self.again[member]);
        let stop = self.stub(length as usize, Exit::Leave(block.pc, code::DONE_STOP, member));
        let interrupted = self.stub(0, Exit::Leave(block.pc, code::DONE_STOP, member));
        let irq = mem(CPU, self.shared.irq.wrapping_sub(self.shared.cpu) as i32);
        self.asm.with_imm(false, CMP, irq, 0);
        self.asm.jump_on(cc::NE, interrupted);
        self.asm.with_imm(true, SUB, mem(RSP, frame::BUDGET), length);
        self.asm.jump_on(cc::B, stop);
        self.asm.bind(body);

        for (i, at) in block.code.iter().enumerate() {
            self.index = i;
            let last = i + 1 == block.code.len();
            self.instruction(at, last && block.ends, block.code.len() - i - 1, interpret);
        }
        let jumps =
            |at: &At| matches!(at.inst, Inst::Branch { .. } | Inst::BranchIf { .. } | Inst::BranchTo { .. });
        if !(block.ends && block.code.last().is_some_and(jumps)) {
            self.index = block.code.len();
            self.go_to(block.end);
        }

        if self.blocks.len() > 1 {
            self.asm.bind(check);
            let valid = self.asm.label();
            let at = |offset| cpu(block.address - self.shared.cpu + offset);
            self.asm.op(NONE, false, 0x81, CMP as u8, at(b::OP), false);
            self.asm.i32(block.op as i32);
            self.asm.jump_on(cc::NE, interrupted);
            self.asm.load64(RAX, at(b::GENERATION));
            let set = c::TLB_CODE + (block.pc >> 12 & (c::TLB_CODE_SETS - 1)) as u32 * c::TLB_CODE_SET;
            self.asm.arith(true, CMP, RAX, cpu(set));
            self.asm.jump_on(cc::E, valid);
            self.asm.arith(true, CMP, RAX, cpu(set + c::TLB_CODE_ENTRY));
            self.asm.jump_on(cc::NE, interrupted);
            self.asm.bind(valid);
            self.asm.op(NONE, false, 0x81, OR as u8, mem(RSP, frame::CHECKED), false);
            self.asm.i32(bit);
            self.asm.jump(self.again[member]);
        }
    }

    /// The end of a block.
    fn go_to(&mut self, pc: u64) {
        self.preserve(self.index);
        let target = self.target(pc, 0);
        self.asm.jump(target);
    }

    // Flags.

    /// Saves the host's flags, and does not change them.
    fn save(&mut self, carry: Carry, all: bool) {
        self.asm.code.push(0x9f); // lahf
        self.asm.set_byte(cc::O, RAX);
        self.asm.op(0x66, false, 0x89, RAX.0, mem(RSP, frame::FLAGS), false);
        if all || self.saved_carry != Some(carry) {
            self.asm.op(NONE, false, 0xc6, 0, mem(RSP, frame::FLAGS + 2), false);
            self.asm.code.push(u8::from(carry == Carry::Inverted));
        }
    }

    /// Makes sure that the flags are in the frame, if they matter from the instruction
    /// `next` on. May change `rax`.
    fn preserve(&mut self, next: usize) {
        if let Some(carry) = self.host
            && !self.saved
            && self.blocks[self.member].needs_flags(next)
        {
            self.save(carry, false);
            self.saved = true;
            self.saved_carry = Some(carry);
        }
    }

    /// Before something that changes the host's flags.
    fn clobber(&mut self) {
        self.preserve(self.index);
        self.host = None;
    }

    /// After an instruction that set the guest's flags.
    fn flags_are(&mut self, carry: Carry) {
        self.host = Some(carry);
        self.saved = false;
    }

    /// Puts the guest's flags in the host's. May change `rax`.
    fn load_flags(&mut self) -> Carry {
        if let Some(carry) = self.host {
            return carry;
        }
        self.asm.op(NONE, false, 0x0fb7, RAX.0, mem(RSP, frame::FLAGS), false);
        let carry = self.saved_carry.unwrap_or_else(|| {
            // `xor ah, [rsp + ...]`
            self.asm.op(
                NONE,
                false,
                0x32,
                4,
                Place::Mem { base: RSP, index: None, scale: 1, offset: frame::FLAGS + 2 },
                false,
            );
            Carry::Same
        });
        self.asm.code.extend([0x04, 0x7f, 0x9e]); // add al, 0x7f; sahf
        self.host = Some(carry);
        carry
    }

    /// The host's condition for one of the guest's. May change `rax`.
    fn condition(&mut self, cond: u8) -> u8 {
        if let Some(code) = self.compared_condition(cond) {
            return code;
        }
        let mut carry = self.load_flags();
        if cond >> 1 == 4 && carry == Carry::Same {
            // Higher, or not: there is only one for the other kind of carry.
            self.invert_carry();
            carry = Carry::Inverted;
        }
        let code = match (cond >> 1, carry) {
            (0, _) => cc::E,
            (1, Carry::Same) => cc::B,
            (1, Carry::Inverted) => cc::AE,
            (2, _) => cc::S,
            (3, _) => cc::O,
            (4, _) => cc::A,
            (5, _) => cc::GE,
            _ => cc::G,
        };
        code ^ (cond & 1)
    }

    fn invert_carry(&mut self) {
        self.asm.code.push(0xf5); // cmc
        self.host = self.host.map(|carry| match carry {
            Carry::Same => Carry::Inverted,
            Carry::Inverted => Carry::Same,
        });
    }

    // Registers.

    fn place(&self, reg: decode::Reg) -> Place {
        debug_assert_ne!(reg, ZR);
        match self.places[reg as usize & 31] {
            Some(host) => Place::Reg(host),
            None => guest_reg(i32::from(reg) * 8),
        }
    }

    /// The register that it is in, or `scratch`.
    fn read(&mut self, reg: decode::Reg, scratch: Reg) -> Reg {
        if reg == ZR {
            self.asm.constant(scratch, 0);
            return scratch;
        }
        match self.place(reg) {
            Place::Reg(host) => host,
            place => {
                self.asm.load64(scratch, place);
                scratch
            }
        }
    }

    /// Its place, or `scratch`, which is 0.
    fn read_place(&mut self, reg: decode::Reg, scratch: Reg) -> Place {
        if reg == ZR {
            self.asm.constant(scratch, 0);
            return Place::Reg(scratch);
        }
        self.place(reg)
    }

    fn read_to(&mut self, wide: bool, to: Reg, reg: decode::Reg) {
        if reg == ZR {
            self.asm.constant(to, 0);
        } else {
            let place = self.place(reg);
            self.asm.copy(wide, to, place);
        }
    }

    /// Where to compute what is for `reg`: then comes `write`.
    fn destination(&self, reg: decode::Reg) -> Reg {
        if reg == ZR {
            return RAX;
        }
        self.places[reg as usize & 31].unwrap_or(RAX)
    }

    fn write(&mut self, reg: decode::Reg, from: Reg) {
        if reg == ZR {
            return;
        }
        match self.place(reg) {
            Place::Reg(host) => self.asm.copy(true, host, Place::Reg(from)),
            place => self.asm.store64(place, from),
        }
    }

    // Instructions.

    fn shift_by(&mut self, wide: bool, op: Shift, to: Reg, from: Place, count: u8) {
        if count == 0 {
            return self.asm.copy(wide, to, from);
        }
        if op == Shift::RotateRight {
            return self.asm.rotate(wide, to, from, count.into());
        }
        self.asm.copy(wide, to, from);
        let number = match op {
            Shift::Left => 4,
            Shift::RightUnsigned => 5,
            _ => 7,
        };
        self.asm.shift_imm(wide, number, to, count.into());
    }

    /// The register, made longer, in `rcx`, or where it is. It still has to go left.
    fn extended(&mut self, reg: decode::Reg, extend: Extend) -> Reg {
        if extend.bits == 64 {
            return self.read(reg, RCX);
        }
        let from = self.read_place(reg, RCX);
        let byte = extend.bits == 8;
        match (extend.bits, extend.signed) {
            (32, false) => self.asm.copy(false, RCX, from),
            (32, true) => self.asm.op(NONE, true, 0x63, RCX.0, from, false),
            (_, false) => self.asm.op(NONE, false, if byte { 0x0fb6 } else { 0x0fb7 }, RCX.0, from, byte),
            (_, true) => self.asm.op(NONE, true, if byte { 0x0fbe } else { 0x0fbf }, RCX.0, from, byte),
        }
        RCX
    }

    /// The second operand, in `rcx`, or where it is. The flags do not matter.
    fn operand(&mut self, wide: bool, y: Y) -> Place {
        match y {
            Y::Imm(value) => {
                self.asm.constant(RCX, value);
                Place::Reg(RCX)
            }
            Y::Shifted(reg, _, 0) => self.read_place(reg, RCX),
            Y::Shifted(reg, op, count) => {
                let from = self.read_place(reg, RCX);
                self.shift_by(wide, op, RCX, from, count);
                Place::Reg(RCX)
            }
            Y::Extended(reg, extend) => {
                let from = self.extended(reg, extend);
                if extend.shift == 0 {
                    return Place::Reg(from);
                }
                self.shift_by(true, Shift::Left, RCX, Place::Reg(from), extend.shift);
                Place::Reg(RCX)
            }
        }
    }

    fn add(&mut self, wide: bool, sub: bool, rd: decode::Reg, rn: decode::Reg, y: Y) {
        let to = self.destination(rd);
        // Without changing flags, if possible.
        let sum = match y {
            Y::Imm(0) => {
                self.read_to(wide, to, rn);
                return self.write(rd, to);
            }
            Y::Imm(value) => {
                let base = self.read(rn, RAX);
                let value = value as i32;
                Some(mem(base, if sub { -value } else { value }))
            }
            Y::Shifted(reg, Shift::Left, shift @ 0..=3) if !sub && reg != ZR && rn != ZR => {
                let base = self.read(rn, RAX);
                let index = self.read(reg, RCX);
                Some(sum(base, index, 1 << shift, 0))
            }
            Y::Extended(reg, extend) if !sub && extend.shift <= 3 => {
                let index = self.extended(reg, extend);
                let base = self.read(rn, RAX);
                Some(sum(base, index, 1 << extend.shift, 0))
            }
            _ => None,
        };
        if let Some(sum) = sum {
            self.asm.lea(wide, to, sum);
            return self.write(rd, to);
        }
        self.clobber();
        let y = self.operand(wide, y);
        if sub && rn == ZR {
            self.asm.copy(wide, to, y);
            self.asm.op(NONE, wide, 0xf7, 3, Place::Reg(to), false);
            return self.write(rd, to);
        }
        self.compute(wide, if sub { SUB } else { ADD }, to, rn, y);
        self.write(rd, to);
    }

    /// `to = rn op y`. `y` may be in `rcx`, or in `to`.
    fn compute(&mut self, wide: bool, number: u32, to: Reg, rn: decode::Reg, y: Place) {
        let same = matches!(y, Place::Reg(r) if r == to);
        if !same {
            self.read_to(wide, to, rn);
            return self.asm.arith(wide, number, to, y);
        }
        if matches!(number, ADD | AND | OR | XOR) {
            let x = self.read_place(rn, RAX);
            return self.asm.arith(wide, number, to, x);
        }
        self.read_to(wide, RAX, rn);
        self.asm.arith(wide, number, RAX, y);
        self.asm.copy(true, to, Place::Reg(RAX));
    }

    fn add_flags(&mut self, wide: bool, sub: bool, rd: decode::Reg, rn: decode::Reg, y: Y) {
        self.clobber();
        let carry = if sub { Carry::Inverted } else { Carry::Same };
        if let Y::Imm(value) = y {
            let value = value as i32;
            if rd == ZR && sub {
                match self.read_place(rn, RAX) {
                    Place::Reg(x) if value == 0 => self.asm.test(wide, x),
                    x => self.asm.with_imm(wide, CMP, x, value),
                }
            } else {
                let to = self.destination(rd);
                self.read_to(wide, to, rn);
                self.asm.with_imm(wide, if sub { SUB } else { ADD }, Place::Reg(to), value);
                self.write(rd, to);
            }
            return self.flags_are(carry);
        }
        let y = self.operand(wide, y);
        if rd == ZR && sub {
            let x = self.read(rn, RAX);
            self.asm.arith(wide, CMP, x, y);
        } else {
            let to = self.destination(rd);
            self.compute(wide, if sub { SUB } else { ADD }, to, rn, y);
            self.write(rd, to);
        }
        self.flags_are(carry);
    }

    fn add_carry(&mut self, wide: bool, sub: bool, flags: bool, rd: decode::Reg, rn: decode::Reg, y: Y) {
        let carry = self.load_flags();
        if !flags {
            self.preserve(self.index + 1);
        }
        let wanted = if sub { Carry::Inverted } else { Carry::Same };
        if carry != wanted {
            self.invert_carry();
        }
        // This does not shift, and so does not change flags.
        let y = self.operand(wide, y);
        self.read_to(wide, RAX, rn);
        self.asm.arith(wide, if sub { SBB } else { ADC }, RAX, y);
        self.write(rd, RAX);
        self.host = None;
        if flags {
            self.flags_are(wanted);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn logic(
        &mut self,
        wide: bool,
        op: Logic,
        flags: bool,
        invert: bool,
        rd: decode::Reg,
        rn: decode::Reg,
        y: Y,
    ) {
        let to = self.destination(rd);
        if rn == ZR && op == Logic::Or && !flags {
            // `mov`, `mvn`
            if let Y::Shifted(_, op, 1..) = y
                && op != Shift::RotateRight
            {
                self.clobber();
            }
            match y {
                Y::Imm(value) => self.asm.constant(to, value),
                Y::Shifted(reg, op, count) => {
                    let from = self.read_place(reg, RCX);
                    self.shift_by(wide, op, to, from, count);
                }
                Y::Extended(..) => unreachable!("not in this instruction"),
            }
            if invert {
                self.asm.op(NONE, wide, 0xf7, 2, Place::Reg(to), false);
            }
            return self.write(rd, to);
        }
        self.clobber();
        let number = match op {
            Logic::And => AND,
            Logic::Or => OR,
            Logic::Xor => XOR,
        };
        // Constants that the instruction can have.
        let short = match y {
            Y::Imm(value) if !wide => Some((false, value as i32)),
            Y::Imm(value) if op == Logic::And && !flags && value >> 32 == 0 => Some((false, value as i32)),
            Y::Imm(value) => i32::try_from(value as i64).ok().map(|value| (true, value)),
            _ => None,
        };
        if let Some((wide, value)) = short {
            if flags && rd == ZR {
                let x = self.read_place(rn, RAX);
                self.asm.op(NONE, wide, 0xf7, 0, x, false);
                self.asm.i32(value);
            } else {
                self.read_to(wide, to, rn);
                self.asm.with_imm(wide, number, Place::Reg(to), value);
                self.write(rd, to);
            }
        } else {
            let mut y = self.operand(wide, y);
            if invert && op == Logic::And && !flags {
                // `andn`
                if let Place::Mem { .. } = y {
                    self.asm.copy(wide, RCX, y);
                    y = Place::Reg(RCX);
                }
                let Place::Reg(y) = y else { unreachable!() };
                let x = self.read_place(rn, RAX);
                self.asm.three_operands(2, 0, wide, 0xf2, to, y, x);
                return self.write(rd, to);
            }
            if invert {
                self.asm.copy(wide, RCX, y);
                self.asm.op(NONE, wide, 0xf7, 2, Place::Reg(RCX), false);
                y = Place::Reg(RCX);
            }
            if flags && rd == ZR {
                let x = self.read(rn, RAX);
                self.asm.op(NONE, wide, 0x85, x.0, y, false);
            } else {
                self.compute(wide, number, to, rn, y);
                self.write(rd, to);
            }
        }
        if flags {
            // Both the carry and the overflow are 0.
            self.flags_are(Carry::Same);
        }
    }

    fn compare_if(&mut self, wide: bool, sub: bool, rn: decode::Reg, y: Y, flags: u8, cond: u8) {
        let carry = if sub { Carry::Inverted } else { Carry::Same };
        let [other, done] = [(); 2].map(|()| self.asm.label());
        if cond < 14 {
            let code = self.condition(cond);
            self.asm.jump_on(code ^ 1, other);
        }
        // These are the old ones no more.
        self.saved = true;
        self.host = None;
        self.saved_carry = None;
        self.add_flags(wide, sub, ZR, rn, y);
        self.save(carry, true);
        if cond < 14 {
            self.asm.jump(done);
            self.asm.bind(other);
            let carry_bit = flags >> 1 & 1 ^ u8::from(sub);
            let high = (flags >> 2) << 6 | carry_bit;
            let value = i32::from(flags & 1) | i32::from(high) << 8 | i32::from(sub) << 16;
            self.asm.store_imm(false, mem(RSP, frame::FLAGS), value);
            self.asm.bind(done);
        }
        self.host = None;
        self.saved = true;
        self.saved_carry = Some(carry);
    }

    #[allow(clippy::too_many_arguments)]
    fn select(
        &mut self,
        wide: bool,
        rd: decode::Reg,
        rn: decode::Reg,
        rm: decode::Reg,
        cond: u8,
        invert: bool,
        increment: bool,
    ) {
        if cond >= 14 {
            let to = self.destination(rd);
            self.read_to(wide, to, rn);
            return self.write(rd, to);
        }
        let code = self.condition(cond);
        if rn == ZR && rm == ZR {
            // `cset`, `csetm`
            self.asm.set_byte(code ^ 1, RAX);
            self.asm.op(NONE, false, 0x0fb6, RAX.0, Place::Reg(RAX), false);
            match (invert, increment) {
                (false, true) => {}
                (true, false) => {
                    // 1 to -1.
                    self.asm.op(NONE, wide, 0xf7, 2, Place::Reg(RAX), false);
                    self.asm.lea(wide, RAX, mem(RAX, 1));
                }
                _ => self.asm.constant(RAX, 0),
            }
            return self.write(rd, RAX);
        }
        self.read_to(wide, RAX, rm);
        if invert {
            self.asm.op(NONE, wide, 0xf7, 2, Place::Reg(RAX), false);
        }
        if increment {
            self.asm.lea(wide, RAX, mem(RAX, 1));
        }
        let x = self.read_place(rn, RCX);
        self.asm.op(NONE, wide, 0x0f40 | u32::from(code), RAX.0, x, false);
        self.write(rd, RAX);
    }

    #[allow(clippy::too_many_arguments)]
    fn field(
        &mut self,
        wide: bool,
        signed: bool,
        keep: bool,
        rd: decode::Reg,
        rn: decode::Reg,
        rotate: u8,
        top: u8,
    ) {
        let bits: u8 = if wide { 64 } else { 32 };
        let from = self.read_place(rn, RCX);
        if keep {
            self.clobber();
            // The width of the field, and where it goes.
            let (width, at) = if top >= rotate { (top - rotate + 1, 0) } else { (top + 1, bits - rotate) };
            let to = if at == 0 { rotate } else { 0 };
            let ones = if width == 64 { u64::MAX } else { (1 << width) - 1 };
            self.asm.copy(wide, RAX, from);
            self.asm.shift_imm(wide, 5, RAX, to.into());
            let limit = if wide { u64::MAX } else { u32::MAX.into() };
            if ones <= i32::MAX as u64 {
                self.asm.with_imm(false, AND, Place::Reg(RAX), ones as i32);
            } else {
                self.asm.shift_imm(wide, 4, RAX, (bits - width).into());
                self.asm.shift_imm(wide, 5, RAX, (bits - width).into());
            }
            self.asm.shift_imm(wide, 4, RAX, at.into());
            let mask = !(ones << at) & limit;
            self.asm.constant(RCX, mask);
            let old = self.read_place(rd, RDX);
            self.asm.arith(wide, AND, RCX, old);
            self.asm.arith(wide, OR, RAX, Place::Reg(RCX));
            return self.write(rd, RAX);
        }
        let to = self.destination(rd);
        if rotate == 0 && matches!(top, 7 | 15 | 31) {
            let byte = top == 7;
            match (top, signed) {
                (31, false) => self.asm.copy(false, to, from),
                (31, true) if wide => self.asm.op(NONE, true, 0x63, to.0, from, false),
                (31, true) => self.asm.copy(false, to, from),
                (_, false) => self.asm.op(NONE, false, if byte { 0x0fb6 } else { 0x0fb7 }, to.0, from, byte),
                (_, true) => self.asm.op(NONE, wide, if byte { 0x0fbe } else { 0x0fbf }, to.0, from, byte),
            }
            return self.write(rd, to);
        }
        self.clobber();
        let right = if signed { Shift::RightSigned } else { Shift::RightUnsigned };
        let up = bits - 1 - top;
        if top >= rotate {
            let width = top - rotate + 1;
            if up == 0 {
                self.shift_by(wide, right, to, from, rotate);
            } else if !signed && width < 32 {
                self.shift_by(wide, right, to, from, rotate);
                self.asm.with_imm(false, AND, Place::Reg(to), ((1u32 << width) - 1) as i32);
            } else {
                self.shift_by(wide, Shift::Left, to, from, up);
                self.shift_by(wide, right, to, Place::Reg(to), up + rotate);
            }
        } else {
            self.shift_by(wide, Shift::Left, to, from, up);
            self.shift_by(wide, right, to, Place::Reg(to), rotate - top - 1);
        }
        self.write(rd, to);
    }

    fn divide(&mut self, wide: bool, signed: bool, rn: decode::Reg, rm: decode::Reg) {
        self.clobber();
        let [special, done] = [(); 2].map(|()| self.asm.label());
        self.read_to(wide, RCX, rm);
        self.read_to(wide, RAX, rn);
        if signed {
            // By 0 or -1.
            self.asm.lea(wide, RDX, mem(RCX, 1));
            self.asm.with_imm(wide, CMP, Place::Reg(RDX), 1);
            self.asm.jump_on(cc::BE, special);
            if wide {
                self.asm.code.push(0x48);
            }
            self.asm.code.push(0x99);
            self.asm.op(NONE, wide, 0xf7, 7, Place::Reg(RCX), false);
            self.asm.jump(done);
            self.asm.bind(special);
            // `-x`, or 0.
            self.asm.op(NONE, wide, 0x0faf, RAX.0, Place::Reg(RCX), false);
        } else {
            self.asm.test(wide, RCX);
            self.asm.jump_on(cc::E, special);
            self.asm.constant(RDX, 0);
            self.asm.op(NONE, wide, 0xf7, 6, Place::Reg(RCX), false);
            self.asm.jump(done);
            self.asm.bind(special);
            self.asm.constant(RAX, 0);
        }
        self.asm.bind(done);
    }

    /// The bits of a checksum are the other way around: `rn ^ rm` is a polynomial with the
    /// highest power in the lowest bit.
    fn checksum(&mut self, castagnoli: bool, bytes: u8, rd: decode::Reg, rn: decode::Reg, rm: decode::Reg) {
        // The polynomial, and what to multiply something with so that 64 bits of the
        // product with the polynomial are that again. The others are the remainder.
        const POLYNOMIAL: u64 = 0x1_db71_0641;
        const INVERSE: u64 = {
            let (mut inverse, mut product, mut i) = (0, 0, 0);
            while i < 64 {
                if (product ^ (i == 0) as u64) >> i & 1 != 0 {
                    inverse |= 1 << i;
                    product ^= POLYNOMIAL << i;
                }
                i += 1;
            }
            inverse
        };
        self.clobber();
        self.read_to(false, RAX, rn);
        let y = self.read(rm, RCX);
        if castagnoli {
            // `crc32`
            if bytes == 2 {
                self.asm.code.push(0x66);
            }
            let opcode = if bytes == 1 { 0x0f38f0 } else { 0x0f38f1 };
            self.asm.op(0xf2, bytes == 8, opcode, RAX.0, Place::Reg(y), bytes == 1);
            return self.write(rd, RAX);
        }
        let bits = 8 * u32::from(bytes);
        if bytes < 4 {
            self.asm.copy(false, RDX, Place::Reg(RAX));
        }
        self.asm.arith(true, XOR, RAX, Place::Reg(y));
        if bytes < 8 {
            self.asm.shift_imm(true, 4, RAX, 64 - bits);
        }
        self.multiply_checksum([INVERSE, POLYNOMIAL]);
        if bytes < 4 {
            self.asm.shift_imm(false, 5, RDX, bits);
            self.asm.arith(false, XOR, RAX, Place::Reg(RDX));
        }
        self.write(rd, RAX);
    }

    fn unary(&mut self, wide: bool, op: Unary, rd: decode::Reg, rn: decode::Reg) {
        self.clobber();
        let to = self.destination(rd);
        let from = self.read_place(rn, RCX);
        // Swaps parts of this many bits.
        let swap = |asm: &mut Asm, bits: u32, mask: u64| {
            let mask = if wide { mask } else { mask & 0xffff_ffff };
            asm.constant(RDX, mask);
            asm.copy(wide, RCX, Place::Reg(RAX));
            asm.shift_imm(wide, 5, RCX, bits);
            asm.arith(wide, AND, RAX, Place::Reg(RDX));
            asm.arith(wide, AND, RCX, Place::Reg(RDX));
            asm.shift_imm(wide, 4, RAX, bits);
            asm.arith(wide, OR, RAX, Place::Reg(RCX));
        };
        let reverse = |asm: &mut Asm| {
            if wide {
                asm.code.push(0x48);
            }
            asm.code.extend([0x0f, 0xc8]); // bswap
        };
        match op {
            Unary::LeadingZeros => {
                self.asm.op(0xf3, wide, 0x0fbd, to.0, from, false);
                return self.write(rd, to);
            }
            Unary::LeadingSigns => {
                self.asm.copy(wide, RAX, from);
                self.asm.copy(wide, RCX, Place::Reg(RAX));
                self.asm.shift_imm(wide, 7, RCX, 1);
                self.asm.arith(wide, XOR, RAX, Place::Reg(RCX));
                self.asm.op(0xf3, wide, 0x0fbd, RAX.0, Place::Reg(RAX), false);
                self.asm.with_imm(false, SUB, Place::Reg(RAX), 1);
            }
            Unary::ReverseBytes(bits) => {
                self.asm.copy(wide, RAX, from);
                match bits {
                    16 => swap(self.asm, 8, 0x00ff_00ff_00ff_00ff),
                    32 if wide => {
                        reverse(self.asm);
                        self.asm.rotate(true, RAX, Place::Reg(RAX), 32);
                    }
                    _ => reverse(self.asm),
                }
            }
            Unary::ReverseBits => {
                self.asm.copy(wide, RAX, from);
                reverse(self.asm);
                swap(self.asm, 4, 0x0f0f_0f0f_0f0f_0f0f);
                swap(self.asm, 2, 0x3333_3333_3333_3333);
                swap(self.asm, 1, 0x5555_5555_5555_5555);
            }
        }
        self.write(rd, RAX);
    }

    #[allow(clippy::too_many_arguments)]
    fn multiply(
        &mut self,
        wide: bool,
        sub: bool,
        long: Option<bool>,
        rd: decode::Reg,
        rn: decode::Reg,
        rm: decode::Reg,
        ra: decode::Reg,
    ) {
        self.clobber();
        match long {
            None => {
                self.read_to(wide, RAX, rn);
                let y = self.read_place(rm, RCX);
                self.asm.op(NONE, wide, 0x0faf, RAX.0, y, false);
            }
            Some(signed) => {
                let opcode = if signed { 0x63 } else { 0x8b };
                for (to, reg) in [(RAX, rn), (RCX, rm)] {
                    let from = self.read_place(reg, to);
                    self.asm.op(NONE, signed, opcode, to.0, from, false);
                }
                self.asm.op(NONE, true, 0x0faf, RAX.0, Place::Reg(RCX), false);
            }
        }
        match (ra, sub) {
            (ZR, false) => {}
            (ZR, true) => self.asm.op(NONE, wide, 0xf7, 3, Place::Reg(RAX), false),
            (_, false) => {
                let x = self.place(ra);
                self.asm.arith(wide, ADD, RAX, x);
            }
            (_, true) => {
                self.read_to(wide, RCX, ra);
                self.asm.arith(wide, SUB, RCX, Place::Reg(RAX));
                return self.write(rd, RCX);
            }
        }
        self.write(rd, RAX);
    }

    // Memory.

    /// The guest's address, in `rax`.
    fn address(&mut self, address: Address) {
        match address {
            Address::Offset(base, offset) | Address::Before(base, offset) => {
                if offset == 0 {
                    self.read_to(true, RAX, base);
                } else {
                    let base = self.read(base, RAX);
                    self.asm.lea(true, RAX, mem(base, offset as i32));
                }
            }
            Address::After(base, _) => self.read_to(true, RAX, base),
            Address::Index(base, index, extend) => {
                let index = self.extended(index, extend);
                let base = self.read(base, RAX);
                if extend.shift <= 3 {
                    self.asm.lea(true, RAX, sum(base, index, 1 << extend.shift, 0));
                } else {
                    self.asm.copy(true, RCX, Place::Reg(index));
                    self.asm.shift_imm(true, 4, RCX, extend.shift.into());
                    self.asm.lea(true, RAX, sum(base, RCX, 1, 0));
                }
            }
            Address::AfterBy(base, _) => self.read_to(true, RAX, base),
            Address::At(pc) => self.asm.constant(RAX, pc),
            Address::Line(base) => {
                self.read_to(true, RAX, base);
                self.asm.with_imm(true, AND, Place::Reg(RAX), -64);
            }
        }
    }

    /// Finds `bytes` of the guest's memory at `address`, or lets the interpreter do
    /// that. The result may use `rax`, and nothing else of the scratch registers.
    fn translate(&mut self, address: Address, bytes: i32, write: bool, aligned: bool) -> Place {
        self.clobber();
        let miss = self.hand_back();
        self.address(address);
        if aligned && bytes > 1 {
            self.asm.code.extend([0xa8, bytes as u8 - 1]); // test al, ...
            self.asm.jump_on(cc::NE, miss);
        }
        let tlb = if write { layout::cpu::TLB_WRITE } else { layout::cpu::TLB_READ } as i32;
        self.asm.copy(false, RCX, Place::Reg(RAX));
        self.asm.shift_imm(false, 5, RCX, 8);
        self.asm.with_imm(false, AND, Place::Reg(RCX), layout::cpu::TLB_MASK as i32);
        // If the last byte is on another page, this does not match.
        if bytes == 1 {
            self.asm.copy(true, RDX, Place::Reg(RAX));
        } else {
            self.asm.lea(true, RDX, mem(RAX, bytes - 1));
        }
        self.asm.shift_imm(true, 5, RDX, 12);
        self.asm.arith(true, CMP, RDX, sum(CPU, RCX, 1, tlb));
        self.asm.jump_on(cc::NE, miss);
        self.asm.arith(false, ADD, RAX, sum(CPU, RCX, 1, tlb + 8));
        self.asm.with_imm(false, CMP, Place::Reg(RAX), (self.env.size - 64) as i32);
        self.asm.jump_on(cc::A, miss);
        sum(CPU, RAX, 1, (self.shared.cpu as i32).wrapping_neg())
    }

    fn write_back(&mut self, address: Address) {
        if let Address::AfterBy(base, index) = address {
            let index = self.read(index, RCX);
            let from = self.read(base, RAX);
            let to = self.destination(base);
            self.asm.lea(true, to, sum(from, index, 1, 0));
            return self.write(base, to);
        }
        let (Address::Before(base, offset) | Address::After(base, offset)) = address else { return };
        let to = self.destination(base);
        let from = self.read(base, RAX);
        self.asm.lea(true, to, mem(from, offset as i32));
        self.write(base, to);
    }

    fn load(&mut self, bytes: u8, access: Access, to: Reg, from: Place) {
        let (wide, opcode) = match (bytes, access) {
            (1, Access::LoadSigned(wide)) => (wide, 0x0fbe),
            (2, Access::LoadSigned(wide)) => (wide, 0x0fbf),
            (4, Access::LoadSigned(_)) => (true, 0x63),
            (1, _) => (false, 0x0fb6),
            (2, _) => (false, 0x0fb7),
            (4, _) => (false, 0x8b),
            _ => (true, 0x8b),
        };
        self.asm.op(NONE, wide, opcode, to.0, from, false);
    }

    fn store(&mut self, bytes: u8, rt: decode::Reg, to: Place) {
        if rt == ZR {
            let prefix = if bytes == 2 { 0x66 } else { NONE };
            self.asm.op(prefix, bytes == 8, if bytes == 1 { 0xc6 } else { 0xc7 }, 0, to, false);
            return self.asm.code.extend_from_slice(&[0; 4][..bytes.min(4) as usize]);
        }
        let from = self.read(rt, RCX);
        match bytes {
            1 => self.asm.op(NONE, false, 0x88, from.0, to, true),
            2 => self.asm.op(0x66, false, 0x89, from.0, to, false),
            _ => self.asm.op(NONE, bytes == 8, 0x89, from.0, to, false),
        }
    }

    fn access(
        &mut self,
        bytes: u8,
        access: Access,
        rt: [Option<decode::Reg>; 2],
        address: Address,
        ordered: bool,
    ) {
        let count = rt.iter().flatten().count() as i32;
        let is_store = access == Access::Store;
        let place = self.translate(address, i32::from(bytes) * count, is_store, ordered);
        let Place::Mem { base, index, scale, offset } = place else { unreachable!() };
        let second = Place::Mem { base, index, scale, offset: offset + i32::from(bytes) };
        let second = [place, second];
        for (rt, place) in rt.into_iter().flatten().zip(second) {
            if is_store && ordered && self.env.threads {
                // No `ldar` after it may come before it. `xchg`
                let from = self.read(rt, RCX);
                self.asm.op(NONE, true, 0x8b, RCX.0, Place::Reg(from), false);
                let (prefix, opcode) = (if bytes == 2 { 0x66 } else { NONE }, 0x86 | u32::from(bytes > 1));
                self.asm.op(prefix, bytes == 8, opcode, RCX.0, place, bytes == 1);
            } else if is_store {
                self.store(bytes, rt, place);
            } else if rt == ZR {
                self.load(bytes, access, RCX, place);
            } else {
                let to = self.places[rt as usize & 31].unwrap_or(RCX);
                self.load(bytes, access, to, place);
                self.write(rt, to);
            }
        }
        self.write_back(address);
    }

    /// An instruction that both reads and writes memory, with a register. `lock` says that it
    /// takes a prefix for others not to come in between.
    fn exchange(&mut self, lock: bool, opcode: u32, bytes: u8, reg: Reg, place: Place) {
        if lock && self.env.threads {
            self.asm.code.push(0xf0);
        }
        // Those of bytes come before the others.
        let opcode = opcode - u32::from(bytes == 1);
        let prefix = if bytes == 2 { 0x66 } else { NONE };
        self.asm.op(prefix, bytes == 8, opcode, reg.0, place, bytes == 1);
    }

    /// The lowest `bytes` of a register to another.
    fn zero_extend(&mut self, bytes: u8, to: Reg, from: Reg) {
        self.load(bytes, Access::Load, to, Place::Reg(from));
    }

    fn atomic(&mut self, op: Atomic, bytes: u8, [rs, rt, base]: [decode::Reg; 3]) {
        const XADD: u32 = 0x0fc1;
        const XCHG: u32 = 0x87;
        const CMPXCHG: u32 = 0x0fb1;
        let place = self.translate(Address::Offset(base, 0), bytes.into(), true, true);
        let wide = bytes == 8;
        // Arithmetic without a result.
        let simple = match op {
            Atomic::Add => Some(ADD),
            Atomic::Xor => Some(XOR),
            Atomic::Set => Some(OR),
            _ => None,
        };
        match (op, simple) {
            (_, Some(number)) if rt == ZR => {
                let from = self.read(rs, RCX);
                self.asm.op(NONE, true, 0x8b, RCX.0, Place::Reg(from), false);
                return self.exchange(true, number << 3 | 1, bytes, RCX, place);
            }
            (Atomic::Add, _) => {
                self.read_to(wide, RCX, rs);
                self.exchange(true, XADD, bytes, RCX, place);
                self.zero_extend(bytes, RCX, RCX);
                return self.write(rt, RCX);
            }
            (Atomic::Swap, _) => {
                self.read_to(wide, RCX, rs);
                if self.env.threads {
                    self.exchange(false, XCHG, bytes, RCX, place);
                    self.zero_extend(bytes, RCX, RCX);
                    return self.write(rt, RCX);
                }
                self.load(bytes, Access::Load, RDX, place);
                self.exchange(false, 0x89, bytes, RCX, place);
                return self.write(rt, RDX);
            }
            _ => {}
        }
        // `cmpxchg` has what was there in `rax`.
        self.asm.lea(true, RCX, place);
        let place = mem(RCX, 0);
        if op == Atomic::CompareSwap {
            self.read_to(wide, RDX, rt);
            self.read_to(wide, RAX, rs);
            self.exchange(true, CMPXCHG, bytes, RDX, place);
            self.zero_extend(bytes, RAX, RAX);
            return self.write(rs, RAX);
        }
        self.load(bytes, Access::Load, RAX, place);
        let again = self.asm.label();
        self.asm.bind(again);
        match op {
            Atomic::Max { signed } | Atomic::Min { signed } => {
                let access = if signed { Access::LoadSigned(wide) } else { Access::Load };
                self.read_to(wide, RDX, rs);
                if bytes < 4 {
                    self.load(bytes, access, RDX, Place::Reg(RDX));
                    self.load(bytes, access, RAX, Place::Reg(RAX));
                }
                self.asm.arith(wide, CMP, RDX, Place::Reg(RAX));
                let old_is_it = match (op, signed) {
                    (Atomic::Max { .. }, true) => cc::L,
                    (Atomic::Max { .. }, false) => cc::B,
                    (_, true) => cc::G,
                    (_, false) => cc::A,
                };
                // `cmov`
                self.asm.op(NONE, wide, 0x0f40 | u32::from(old_is_it), RDX.0, Place::Reg(RAX), false);
            }
            Atomic::Clear => {
                self.read_to(wide, RDX, rs);
                self.asm.op(NONE, wide, 0xf7, 2, Place::Reg(RDX), false); // not
                self.asm.arith(wide, AND, RDX, Place::Reg(RAX));
            }
            _ => {
                self.read_to(wide, RDX, rs);
                self.asm.arith(wide, simple.unwrap(), RDX, Place::Reg(RAX));
            }
        }
        self.exchange(true, CMPXCHG, bytes, RDX, place);
        if self.env.threads {
            self.asm.jump_on(cc::NE, again);
        }
        self.zero_extend(bytes, RAX, RAX);
        self.write(rt, RAX);
    }

    fn load_exclusive(&mut self, bytes: u8, rt: decode::Reg, base: decode::Reg) {
        use layout::cpu as c;
        let place = self.translate(Address::Offset(base, 0), bytes.into(), false, true);
        self.load(bytes, Access::Load, RAX, place);
        let base = self.read(base, RCX);
        self.asm.store64(cpu(c::EXCLUSIVE), base);
        self.asm.store64(cpu(c::EXCLUSIVE_VALUE), RAX);
        self.asm.store_imm(false, cpu(c::EXCLUSIVE_SIZE), bytes.into());
        self.asm.store_imm(true, cpu(c::EXCLUSIVE_SECOND), 0);
        self.write(rt, RAX);
    }

    fn store_exclusive(&mut self, bytes: u8, [rs, rt, base]: [decode::Reg; 3]) {
        use layout::cpu as c;
        let place = self.translate(Address::Offset(base, 0), bytes.into(), true, true);
        let [fail, done] = [(); 2].map(|()| self.asm.label());
        let base = self.read(base, RCX);
        self.asm.arith(true, CMP, base, cpu(c::EXCLUSIVE));
        self.asm.jump_on(cc::NE, fail);
        self.asm.with_imm(false, CMP, cpu(c::EXCLUSIVE_SIZE), bytes.into());
        self.asm.jump_on(cc::NE, fail);
        if self.env.threads {
            // It also has to have the same value.
            self.asm.lea(true, RCX, place);
            self.read_to(true, RDX, rt);
            self.asm.load64(RAX, cpu(c::EXCLUSIVE_VALUE));
            self.exchange(true, 0x0fb1, bytes, RDX, mem(RCX, 0));
            self.asm.jump_on(cc::NE, fail);
        } else {
            self.store(bytes, rt, place);
        }
        self.asm.constant(RDX, 0);
        self.asm.jump(done);
        self.asm.bind(fail);
        self.asm.constant(RDX, 1);
        self.asm.bind(done);
        self.asm.store_imm(true, cpu(c::EXCLUSIVE), -1);
        self.write(rs, RDX);
    }

    fn vector_access(&mut self, bytes: u8, store: bool, rt: u8, rt2: Option<u8>, address: Address) {
        let count = 1 + i32::from(rt2.is_some());
        let place = self.translate(address, i32::from(bytes) * count, store, false);
        self.transfer(bytes, store, [Some(rt), rt2].into_iter().flatten(), place);
        self.write_back(address);
    }

    /// Lets kwemu interpret one instruction.
    fn interpret(&mut self, at: &At, refund: usize, function: Interpret) {
        self.clobber();
        let back = self.hand_back();
        // It can use the guest's flags, and they are not where it looks for them.
        if at.raw & 0xffdf_ffe0 == 0xd51b_4200 {
            return self.asm.jump(back);
        }
        self.store_registers();
        self.asm.constant(R8, at.raw.into());
        self.asm.constant(R9, at.pc);
        self.call_interpreter(function);
        self.known = [16; 32];
        // 1: not done. 2: done, but the code may have changed.
        let changed = self.stub(refund, Exit::Leave(at.pc.wrapping_add(4), code::DONE_SIDE, self.member));
        self.asm.with_imm(false, CMP, Place::Reg(RAX), 1);
        self.asm.jump_on(cc::E, back);
        self.asm.jump_on(cc::A, changed);
    }

    // Jumps.

    fn branch_if(&mut self, test: Test, target: u64, ends: bool, end: u64, refund: usize) {
        let code = match test {
            Test::Cond(_) if test.is_always() => {
                self.preserve(self.index);
                let target = self.target(target, refund);
                return self.asm.jump(target);
            }
            Test::Cond(cond) if self.compared_equal(cond) => {
                // Not if one is not a number: that sets this flag, too.
                let (target, end) = (self.target(target, refund), self.target(end, 0));
                let unequal = if cond == 0 { end } else { target };
                if cond == 0 && !ends {
                    let next = self.asm.label();
                    self.asm.jump_on(cc::P, next);
                    self.asm.jump_on(cc::E, target);
                    return self.asm.bind(next);
                }
                self.asm.jump_on(cc::P, unequal);
                self.asm.jump_on(if cond == 0 { cc::E } else { cc::NE }, target);
                if ends {
                    self.asm.jump(end);
                }
                return;
            }
            Test::Cond(cond) => {
                // Saving comes first, as the condition can change the carry.
                self.preserve(self.index);
                self.condition(cond)
            }
            Test::Zero(wide, reg, invert) => {
                self.clobber();
                match self.read_place(reg, RAX) {
                    Place::Reg(x) => self.asm.test(wide, x),
                    x => self.asm.with_imm(wide, CMP, x, 0),
                }
                cc::E ^ u8::from(invert)
            }
            Test::Bit(bit, reg, invert) => {
                self.clobber();
                let x = self.read_place(reg, RAX);
                if bit < 32 {
                    self.asm.op(NONE, false, 0xf7, 0, x, false);
                    self.asm.i32((1u32 << bit) as i32);
                    cc::E ^ u8::from(invert)
                } else {
                    self.asm.op(NONE, true, 0x0fba, 4, x, false);
                    self.asm.code.push(bit);
                    cc::AE ^ u8::from(invert)
                }
            }
        };
        let target = self.target(target, refund);
        self.asm.jump_on(code, target);
        if ends {
            let end = self.target(end, 0);
            self.asm.jump(end);
        }
    }

    fn branch_to(&mut self, rn: decode::Reg, link: Option<u64>) {
        self.clobber();
        self.read_to(true, RAX, rn);
        // The top byte does not count. It becomes that of the canonical address.
        self.asm.copy(true, RCX, Place::Reg(RAX));
        self.asm.shift_imm(true, 4, RCX, 8);
        self.asm.shift_imm(true, 7, RCX, 8);
        self.asm.arith(true, AND, RAX, Place::Reg(RCX));
        if let Some(link) = link {
            self.set_link(link);
        }
        let first = self.blocks[0].pc;
        self.asm.constant(RCX, first.wrapping_neg());
        self.asm.arith(true, ADD, RCX, Place::Reg(RAX));
        for (i, block) in self.blocks.iter().enumerate() {
            if let Ok(distance) = i32::try_from(block.pc.wrapping_sub(first) as i64) {
                self.asm.with_imm(true, CMP, Place::Reg(RCX), distance);
                let entry = if i == self.member { self.again[i] } else { self.entries[i] };
                self.asm.jump_on(cc::E, entry);
            }
        }
        self.leave_with(code::DONE, self.member);
    }

    /// Does not change `rax`.
    fn set_link(&mut self, pc: u64) {
        let to = self.places[30].unwrap_or(RCX);
        self.asm.constant(to, pc);
        self.write(30, to);
    }

    /// `ends` says whether it is the end of the block, `refund` how many instructions
    /// come after it.
    fn instruction(&mut self, at: &At, ends: bool, refund: usize, interpret: Interpret) {
        let next = at.pc.wrapping_add(4);
        match at.inst {
            Inst::Nop => {}
            // The processor keeps all other pairs in order: only loads can come before
            // stores to elsewhere.
            Inst::Barrier(Barrier::All) if self.env.threads => self.asm.fence(),
            Inst::Barrier(_) => {}
            Inst::Const { rd, value } => {
                let to = self.destination(rd);
                self.asm.constant(to, value);
                self.write(rd, to);
            }
            Inst::Insert { wide, rd, value, at } => {
                if rd == ZR {
                    return;
                }
                self.clobber();
                let to = self.destination(rd);
                self.read_to(wide, to, rd);
                if at == 0 {
                    // `mov` of 16 bits
                    self.asm.op(0x66, false, 0xc7, 0, Place::Reg(to), false);
                    self.asm.code.extend_from_slice(&value.to_le_bytes());
                } else {
                    self.asm.constant(RCX, !(0xffff << at));
                    self.asm.arith(wide, AND, to, Place::Reg(RCX));
                    self.asm.constant(RCX, u64::from(value) << at);
                    self.asm.arith(wide, OR, to, Place::Reg(RCX));
                }
                self.write(rd, to);
            }
            Inst::Add { wide, sub, flags, carry: true, rd, rn, y } => {
                self.add_carry(wide, sub, flags, rd, rn, y)
            }
            Inst::Add { wide, sub, flags: true, rd, rn, y, .. } => self.add_flags(wide, sub, rd, rn, y),
            Inst::Add { wide, sub, rd, rn, y, .. } => self.add(wide, sub, rd, rn, y),
            Inst::Logic { wide, op, flags, invert, rd, rn, y } => {
                self.logic(wide, op, flags, invert, rd, rn, y)
            }
            Inst::CompareIf { wide, sub, rn, y, flags, cond } => {
                self.compare_if(wide, sub, rn, y, flags, cond)
            }
            Inst::Select { wide, rd, rn, rm, cond, invert, increment } => {
                self.select(wide, rd, rn, rm, cond, invert, increment)
            }
            Inst::Field { wide, signed, keep, rd, rn, rotate, top } => {
                self.field(wide, signed, keep, rd, rn, rotate, top)
            }
            Inst::Extract { wide, rd, rn, rm, lsb } => {
                if rn == rm && rn != ZR {
                    let (to, from) = (self.destination(rd), self.place(rn));
                    self.asm.rotate(wide, to, from, lsb.into());
                    return self.write(rd, to);
                }
                self.clobber();
                self.read_to(wide, RAX, rm);
                if lsb != 0 {
                    let high = self.read(rn, RCX);
                    self.asm.op(NONE, wide, 0x0fac, high.0, Place::Reg(RAX), false); // shrd
                    self.asm.code.push(lsb);
                }
                self.write(rd, RAX);
            }
            Inst::ShiftBy { wide, op, rd, rn, rm } => {
                let to = self.destination(rd);
                let prefix = match op {
                    Shift::Left => 1,
                    Shift::RightSigned => 2,
                    Shift::RightUnsigned => 3,
                    Shift::RotateRight => {
                        self.clobber();
                        self.read_to(false, RCX, rm);
                        self.read_to(wide, RAX, rn);
                        self.asm.op(NONE, wide, 0xd3, 1, Place::Reg(RAX), false);
                        return self.write(rd, RAX);
                    }
                };
                let count = self.read(rm, RCX);
                let from = self.read_place(rn, RAX);
                self.asm.three_operands(2, prefix, wide, 0xf7, to, count, from);
                self.write(rd, to);
            }
            Inst::Checksum { castagnoli, bytes, rd, rn, rm } => self.checksum(castagnoli, bytes, rd, rn, rm),
            Inst::Divide { wide, signed, rd, rn, rm } => {
                self.divide(wide, signed, rn, rm);
                self.write(rd, RAX);
            }
            Inst::MulAdd { wide, sub, long, rd, rn, rm, ra } => {
                self.multiply(wide, sub, long, rd, rn, rm, ra)
            }
            Inst::MulHigh { signed, rd, rn, rm } => {
                self.clobber();
                self.read_to(true, RAX, rn);
                let y = self.read_place(rm, RCX);
                self.asm.op(NONE, true, 0xf7, if signed { 5 } else { 4 }, y, false);
                self.write(rd, RDX);
            }
            Inst::Unary { wide, op, rd, rn } => self.unary(wide, op, rd, rn),
            Inst::Access { bytes, access, rt, address, ordered } => {
                if let Address::Before(base, _) | Address::After(base, _) = address
                    && base == rt
                {
                    return self.interpret(at, refund, interpret);
                }
                self.access(bytes, access, [Some(rt), None], address, ordered)
            }
            Inst::Pair { bytes, access, rt, rt2, address } => {
                if let Address::Before(base, _) | Address::After(base, _) = address
                    && (base == rt || base == rt2)
                {
                    return self.interpret(at, refund, interpret);
                }
                self.access(bytes, access, [Some(rt), Some(rt2)], address, false)
            }
            Inst::VectorAccess { bytes, store, rt, rt2, address } => {
                self.vector_access(bytes, store, rt, rt2, address)
            }
            Inst::FloatMode { store: false, rt } => {
                let to = self.destination(rt);
                self.asm.load32(to, guest_reg(layout::regs::FPCR));
                self.write(rt, to);
            }
            Inst::FloatMode { store: true, rt } => {
                self.clobber();
                // Mostly, it is what there was, or 0. kwemu does the others, as this code may
                // not be right after that.
                let there = guest_reg(layout::regs::FPCR);
                let from = self.read(rt, RAX);
                let [done, zero] = [(); 2].map(|()| self.asm.label());
                self.asm.arith(false, CMP, from, there);
                self.asm.jump_on(cc::E, done);
                self.asm.test(false, from);
                self.asm.jump_on(cc::E, zero);
                let back = self.hand_back();
                self.asm.jump(back);
                self.asm.bind(zero);
                self.asm.store_imm(false, there, 0);
                self.asm.bind(done);
            }
            Inst::Atomic { op, bytes, rs, rt, base } => self.atomic(op, bytes, [rs, rt, base]),
            Inst::LoadExclusive { bytes, rt, base } => self.load_exclusive(bytes, rt, base),
            Inst::StoreExclusive { bytes, rs, rt, base } => self.store_exclusive(bytes, [rs, rt, base]),
            Inst::ClearExclusive => self.asm.store_imm(true, cpu(layout::cpu::EXCLUSIVE), -1),
            Inst::ZeroLine { address } => {
                let place = self.translate(Address::Line(address), 64, true, false);
                let Place::Mem { base, index, scale, offset } = place else { unreachable!() };
                for i in 0..8 {
                    let part = Place::Mem { base, index, scale, offset: offset + 8 * i };
                    self.asm.store_imm(true, part, 0);
                }
            }
            Inst::ThreadPointer { store, rt } => {
                let there = guest_reg(layout::regs::THREAD);
                if store {
                    let from = self.read(rt, RCX);
                    self.asm.store64(there, from);
                } else {
                    let to = self.destination(rt);
                    self.asm.load64(to, there);
                    self.write(rt, to);
                }
            }
            Inst::Branch { target, link } => {
                if link {
                    self.set_link(next);
                }
                if ends {
                    self.go_to(target);
                }
            }
            Inst::BranchIf { test, target } => self.branch_if(test, target, ends, next, refund),
            Inst::BranchTo { rn, link } => self.branch_to(rn, link.then_some(next)),
            Inst::Syscall => {
                self.clobber();
                self.asm.constant(RAX, next);
                self.leave_with(code::SYSCALL, self.member);
            }
            Inst::Floats(float) => self.floats(float),
            Inst::Vectors(vector) => self.vector_instruction(vector),
            Inst::Other | Inst::Unknown => self.interpret(at, refund, interpret),
        }
        if let Some(label) = self.slow.take() {
            let done = self.asm.label();
            self.asm.bind(done);
            self.slows.push(Slow { label, done, at: *at, member: self.member, index: self.index });
        }
    }
}
