//! From AArch64 to AArch64: see `crate::direct`.
//!
//! Most instructions stay what they are, with other numbers for the registers. `x24` to
//! `x28` have what all code needs, and `x14` to `x17` are for single instructions. The
//! guest's registers that are used the most have the others, but for `x18` and `x29`,
//! which some systems have for themselves. The rest stays in memory. Vector registers
//! have the same numbers as the guest's.
//!
//! The guest's flags are the host's, all the time. What is added here does not change them:
//! it has no comparisons, but jumps if something is 0, or by a single bit.

use super::{Asm, Jump, Reg, W32, W64, ZERO, x};
use crate::direct::decode::vector::{Float, Int, Vector};
use crate::direct::decode::{self, Access, Address, Atomic, Inst, Operand as Y, Test, ZR};
use crate::direct::{At, Block, code, layout, links};
use crate::ops::Label;
use crate::{Env, Error};

/// The host's address of the guest's registers.
const REGS: Reg = x(28);
/// That of `tlb_read` in kwemu's state.
const TLB: Reg = x(27);
/// How many more instructions may run. Negative if that was not enough.
const BUDGET: Reg = x(26);
const MEMORY: Reg = x(25);
/// The last offset in the memory that an access can start at.
const LIMIT: Reg = x(24);

const T0: Reg = x(16);
const T1: Reg = x(17);
const T2: Reg = x(15);
const T3: Reg = x(14);

/// Where code leaves the next `pc`, one of `code`, and the address of the block that it
/// comes from.
const PC: Reg = T0;
const CODE: Reg = T1;
const FROM: Reg = T2;
/// Where code that is entered finds the state of its block.
const STATE: Reg = T1;
/// And the link to it.
const LINK: Reg = x(9);

const GUEST: [Reg; 20] = [
    x(0),
    x(1),
    x(2),
    x(3),
    x(4),
    x(5),
    x(6),
    x(7),
    x(8),
    x(9),
    x(10),
    x(11),
    x(12),
    x(13),
    x(19),
    x(20),
    x(21),
    x(22),
    x(23),
    x(30),
];

const SP: Reg = super::SP;

/// In the frame, from `sp`. After these, there are the registers of the caller.
mod frame {
    pub const CONTEXT: u32 = 0;
    /// Where code goes at its end.
    pub const LEAVE: u32 = 8;
    /// The host's address of the word that is not 0 if there is an interrupt.
    pub const IRQ: u32 = 16;
    /// A bit for each member that is known to be valid.
    pub const CHECKED: u32 = 24;
    /// [`links::LIMIT`] of the region that runs, or 0 if it was not entered with a link.
    pub const LIMIT: u32 = 28;
    pub const SAVED: u32 = 32;
    pub const SIZE: u32 = SAVED + 12 * 8 + 8 * 8;
}

/// What code can handle of `fpcr`: how to round, small numbers, and what is no number.
pub const ANY_FLOAT_MODE: bool = true;
const FPCR_MASK: u64 = 0xf << 22;
const FPSR_MASK: u64 = 0x0800_009f;

/// What all code of a machine has in common.
#[derive(Clone, Copy)]
pub struct Shared {
    /// The host's address.
    enter: usize,
    pub cpu: u32,
    pub irq: u32,
}

impl Shared {
    /// After its code went to this address.
    pub fn at(self, start: usize) -> Self {
        Self { enter: start + self.enter, ..self }
    }
}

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

/// Makes code of blocks.
pub struct Direct<'a> {
    asm: &'a mut Asm,
    env: &'a Env,
    shared: Shared,
    blocks: &'a [Block],
    /// Those of the guest's registers.
    places: [Option<Reg>; 32],
    /// A bit for each.
    written: u32,
    vectors: u32,
    vectors_written: u32,
    /// Whether there may be exceptions of floats.
    floats: bool,
    entries: Vec<Label>,
    again: Vec<Label>,
    leave: Label,
    trapped: Label,
    stubs: Vec<Stub>,
    /// The member, and the instruction.
    member: usize,
    index: usize,
}

/// Which registers of the guest an instruction uses, where their numbers are in it, and
/// whether they are read and written.
type Field = (decode::Reg, u32, bool, bool);

const LDR_X: u32 = 0xf940_0000;
const STR_X: u32 = 0xf900_0000;
const LDR_W: u32 = 0xb940_0000;
const STR_W: u32 = 0xb900_0000;
const LDRH: u32 = 0x7940_0000;
/// Pairs of 8 bytes, of vectors of that, and of 16.
const STP_X: u32 = 0xa900_0000;
const STP_D: u32 = 0x6d00_0000;
const STP_Q: u32 = 0xad00_0000;
const LDP: u32 = 1 << 22;
const ADD: u32 = 0x8b00_0000;
const SUB: u32 = 0xcb00_0000;
const ORR: u32 = 0xaa00_0000;
const EOR: u32 = 0xca00_0000;
/// For the last register, in those.
const LSR: u32 = 1 << 22;
const MSR_NZCV: u32 = 0xd51b_4200;
const MSR_FPCR: u32 = 0xd51b_4400;
const MSR_FPSR: u32 = 0xd51b_4420;
/// From a system register, instead of to one.
const MRS: u32 = 1 << 21;
const RET: u32 = 0xd65f_03c0;

impl Asm {
    /// A load or store at a constant distance, which has to be a multiple of its size.
    fn at(&mut self, opcode: u32, reg: Reg, base: Reg, offset: u32) {
        let scale = if opcode & 1 << 26 != 0 { 4 } else { opcode >> 30 };
        debug_assert!(offset.is_multiple_of(1 << scale) && offset >> scale < 4096);
        self.rr(opcode | offset >> scale << 10, reg, base);
    }

    fn pair_at(&mut self, opcode: u32, [a, b]: [Reg; 2], base: Reg, offset: u32) {
        let scale = if opcode & 1 << 26 != 0 { 2 + (opcode >> 30) } else { 3 };
        debug_assert!(offset.is_multiple_of(1 << scale) && offset >> scale < 64);
        self.rr(opcode | offset >> scale << 15 | u32::from(b.0) << 10, a, base);
    }

    /// `to = x + y << shift`, and the like.
    fn shifted(&mut self, opcode: u32, to: Reg, x: Reg, y: Reg, shift: u32) {
        self.rrr(opcode | shift << 10, to, x, y);
    }

    /// `count` bits of `from`.
    fn bits(&mut self, to: Reg, from: Reg, lsb: u32, count: u32) {
        self.rr(0xd340_0000 | lsb << 16 | (lsb + count - 1) << 10, to, from);
    }

    /// To a register that is not `x`, unless the constant is short. `x` is not `sp`.
    fn add_far(&mut self, to: Reg, x: Reg, value: u32) {
        if !self.add_constant(W64, to, x, value.into()) {
            debug_assert_ne!(to, x);
            self.constant(to, value.into());
            self.rrr(ADD, to, x, to);
        }
    }

    /// If all 64 bits are 0, or if not.
    fn jump_zero(&mut self, reg: Reg, zero: bool, label: Label) {
        self.jump_zero_of(true, reg, zero, label);
    }

    fn jump_zero_of(&mut self, wide: bool, reg: Reg, zero: bool, label: Label) {
        self.jumps.push((self.code.len() as u32, Jump::If, label));
        self.put(0x3400_0000 | u32::from(wide) << 31 | u32::from(!zero) << 24 | u32::from(reg.0));
    }

    /// If this bit is as `set` says. The label must be near.
    fn jump_bit(&mut self, reg: Reg, bit: u32, set: bool, label: Label) {
        self.jumps.push((self.code.len() as u32, Jump::Bit, label));
        self.put(0x3600_0000 | bit >> 5 << 31 | u32::from(set) << 24 | (bit & 31) << 19 | u32::from(reg.0));
    }

    /// `adr`
    fn address_of(&mut self, to: Reg, label: Label) {
        self.jumps.push((self.code.len() as u32, Jump::Address, label));
        self.put(0x1000_0000 | u32::from(to.0));
    }

    /// `br`
    fn jump_to(&mut self, reg: Reg) {
        self.put(0xd61f_0000 | u32::from(reg.0) << 5);
    }

    /// With one of `MSR_...`
    fn system(&mut self, opcode: u32, reg: Reg) {
        self.put(opcode | u32::from(reg.0));
    }
}

/// Everything that a function has to leave as it was, or uses.
fn saved(asm: &mut Asm, load: bool) {
    let load = if load { LDP } else { 0 };
    let mut at = frame::SAVED;
    for first in [19, 21, 23, 25, 27, 29] {
        asm.pair_at(STP_X | load, [x(first), x(first + 1)], SP, at);
        at += 16;
    }
    for first in [8, 10, 12, 14] {
        asm.pair_at(STP_D | load, [x(first), x(first + 1)], SP, at);
        at += 16;
    }
}

fn restore(asm: &mut Asm) {
    saved(asm, true);
    asm.add_constant(W64, SP, SP, frame::SIZE.into());
}

/// The code that all others share: how to enter them, and how to go on from one to the
/// next.
pub fn shared(asm: &mut Asm, env: &Env, cpu: u32, irq: u32, links_at: usize) -> Shared {
    use layout::{block as b, cpu as c, regs};
    asm.clear();
    let from_tlb = |offset: u32| offset - c::TLB_READ;

    // `Entry`, with the address of the code in `x16`.
    let bail = asm.label();
    for (param, value) in [(x(2), cpu), (x(3), irq)] {
        asm.constant(x(9), value.into());
        asm.rrr(EOR, x(9), x(9), param);
        asm.jump_zero(x(9), false, bail);
    }
    asm.constant(x(9), env.size - u64::from(regs::END));
    // `cmp`, before the guest's flags are there.
    asm.rrr(0xeb00_0000, ZERO, x(1), x(9));
    asm.jump_on(super::cc::HI, bail);
    asm.add_constant(W64, SP, SP, u64::from(frame::SIZE).wrapping_neg());
    saved(asm, false);
    asm.at(STR_X, x(0), SP, frame::CONTEXT);
    asm.rrr(ORR, BUDGET, ZERO, x(4));
    asm.constant(MEMORY, env.memory as u64);
    asm.rrr(ADD, REGS, MEMORY, x(1));
    asm.constant(TLB, env.memory as u64 + u64::from(cpu + c::TLB_READ));
    asm.constant(LIMIT, env.size - 64);
    asm.rrr(ADD, x(9), MEMORY, x(3));
    asm.at(STR_X, x(9), SP, frame::IRQ);
    let leave = asm.label();
    asm.address_of(x(9), leave);
    asm.at(STR_X, x(9), SP, frame::LEAVE);
    asm.at(STR_W, ZERO, SP, frame::LIMIT);
    // Did kwemu drop blocks? If it then compiled none, nothing else says so.
    let same = asm.label();
    asm.constant(x(9), env.memory as u64 + u64::from(cpu + c::DROPPED));
    asm.at(LDR_X, x(9), x(9), 0);
    asm.constant(x(10), (links_at + links::NONE) as u64);
    asm.at(LDR_X, x(11), x(10), 0);
    asm.rrr(EOR, x(11), x(11), x(9));
    asm.jump_zero(x(11), true, same);
    asm.at(STR_X, x(9), x(10), 0);
    asm.constant(x(10), env.links.epoch as u64);
    asm.at(LDR_X, x(9), x(10), 0);
    asm.add_constant(W64, x(9), x(9), 1);
    asm.at(STR_X, x(9), x(10), 0);
    asm.bind(same);
    // The state of the block. It is wherever the guest's memory says.
    asm.add_far(x(10), TLB, from_tlb(c::CURRENT));
    asm.at(LDR_W, x(9), x(10), 0);
    asm.constant(STATE, 0);
    asm.rrr(SUB, x(10), LIMIT, x(9));
    let outside = asm.label();
    asm.jump_bit(x(10), 63, true, outside);
    asm.rrr(ADD, x(10), MEMORY, x(9));
    asm.at(LDR_W, STATE, x(10), b::STATE);
    asm.bind(outside);
    asm.at(LDR_W, x(9), REGS, regs::FLAGS as u32);
    asm.system(MSR_NZCV, x(9));
    asm.constant(LINK, (links_at + links::NONE) as u64);
    asm.jump_to(T0);
    asm.bind(bail);
    // `lsl x0, x4, #8`
    asm.rr(0xd378_dc00, x(0), x(4));
    asm.put(RET);

    // From the end of any code. Its registers are not in use any more.
    asm.bind(leave);
    let finish = asm.label();
    // Near most of what comes last in the state.
    let last = x(7);
    const LAST: u32 = c::GROW_THRESHOLD - 4;
    asm.at(STR_X, PC, REGS, regs::PC as u32);
    asm.add_far(last, TLB, from_tlb(LAST));
    asm.at(STR_X, FROM, last, c::CURRENT - LAST);
    asm.add_constant(W64, x(8), CODE, u64::from(code::DONE).wrapping_neg());
    asm.constant(x(9), u64::from(code::SYSCALL) - 1);
    asm.rrr(SUB, x(9), x(9), CODE);
    asm.rrr(ORR, x(8), x(8), x(9));
    asm.jump_bit(x(8), 63, true, finish);
    let unknown = asm.label();
    go_on(asm, env, last, LAST, links_at, unknown);
    asm.bind(unknown);
    // Finds the block. This is `Cpu.lookupIn`.
    let (entries, block) = (x(10), x(11));
    asm.add_far(x(9), TLB, from_tlb(c::TLB_CODE));
    asm.bits(entries, PC, 12, c::TLB_CODE_SETS.trailing_zeros());
    asm.shifted(ADD, entries, x(9), entries, c::TLB_CODE_SET.trailing_zeros());
    asm.bits(block, PC, 1, 63);
    asm.shifted(EOR | LSR, block, block, PC, 15);
    asm.bits(block, block, 0, c::BLOCK_SETS.trailing_zeros());
    asm.constant(x(9), u64::from(2 * b::SIZE));
    asm.add_far(x(12), TLB, from_tlb(c::BLOCKS));
    // `madd`
    asm.rrr(0x9b00_0000 | u32::from(x(12).0) << 10, block, block, x(9));
    let found = asm.label();
    for way in 0..2 {
        let next = asm.label();
        if way == 1 {
            asm.add_constant(W64, block, block, b::SIZE.into());
        }
        asm.at(LDR_X, x(9), block, b::PC);
        asm.rrr(EOR, x(9), x(9), PC);
        asm.jump_zero(x(9), false, next);
        asm.at(LDR_X, x(9), block, b::GENERATION);
        for entry in 0..2 {
            asm.at(LDR_X, x(8), entries, entry * c::TLB_CODE_ENTRY);
            asm.rrr(EOR, x(8), x(8), x(9));
            asm.jump_zero(x(8), true, found);
        }
        asm.bind(next);
    }
    asm.jump(finish);
    asm.bind(found);
    // It is compiled?
    let (state, slot) = (x(12), x(13));
    asm.at(LDR_W, state, block, b::STATE);
    asm.jump_bit(state, 31, false, finish);
    asm.bits(slot, state, 0, 16);
    // If it belongs to another region that this one goes to often, they should be one.
    let near = asm.label();
    asm.at(LDRH, x(9), last, c::CURRENT_SLOT - LAST);
    asm.rrr(EOR, x(8), x(9), slot);
    asm.jump_zero(x(8), true, near);
    asm.add_far(x(8), TLB, from_tlb(c::PAGES));
    asm.rrr(0xf860_7800, x(8), x(8), x(9)); // ldr x8, [x8, x9, lsl #3]
    asm.jump_bit(x(8), 63, true, near);
    asm.at(LDR_W, x(5), block, b::HITS);
    asm.add_constant(W64, x(5), x(5), 1);
    asm.add_far(x(8), TLB, from_tlb(c::SIZES));
    asm.rrr(0x7860_7800, x(8), x(8), x(9)); // ldrh w8, [x8, x9, lsl #1]
    asm.bits(x(8), x(8), 10, 6);
    let large = asm.label();
    asm.jump_zero(x(8), false, large);
    asm.constant(x(8), 1);
    asm.bind(large);
    asm.at(LDR_W, x(9), last, c::GROW_THRESHOLD - LAST);
    asm.rrr(0x9b00_7c00, x(8), x(8), x(9)); // mul
    asm.rrr(SUB, x(8), x(5), x(8));
    asm.jump_bit(x(8), 63, false, finish);
    asm.at(STR_W, x(5), block, b::HITS);
    asm.bind(near);
    // May it run?
    let budget = x(6);
    asm.at(LDRH, x(9), block, b::LENGTH);
    asm.rrr(SUB, budget, BUDGET, x(9));
    asm.jump_bit(budget, 63, true, finish);
    asm.at(LDR_X, x(8), SP, frame::IRQ);
    asm.at(LDR_W, x(8), x(8), 0);
    asm.jump_zero(x(8), false, finish);
    asm.shifted(ADD, x(8), last, slot, 1);
    asm.at(LDRH, x(9), x(8), c::SLOT_OFFSETS - LAST);
    asm.at(LDR_W, x(8), last, c::SLOT_BASE - LAST);
    asm.rrr(0x0b00_0000, x(9), x(9), x(8));
    asm.constant(x(8), env.links.first.into());
    asm.rrr(0x4b00_0000, x(9), x(9), x(8));
    asm.constant(x(8), env.links.count.into());
    asm.rrr(SUB, x(8), x(9), x(8));
    asm.jump_bit(x(8), 63, false, finish);
    asm.constant(x(8), env.links.code as u64);
    asm.rrr(0xf860_7800, x(8), x(8), x(9));
    asm.jump_zero(x(8), true, finish);
    // It does.
    asm.rrr(ORR, BUDGET, ZERO, budget);
    asm.logical_constant(0x3200_0000, W32, x(9), state, 1 << 30);
    asm.at(STR_W, x(9), block, b::STATE);
    asm.rrr(SUB, x(9), block, MEMORY);
    asm.at(STR_X, x(9), last, c::CURRENT - LAST);
    asm.at(STR_W, slot, last, c::CURRENT_SLOT - LAST);
    asm.at(LDR_X, x(0), SP, frame::CONTEXT);
    asm.at(STR_X, x(8), x(0), 8);
    asm.at(LDR_X, x(9), x(8), 8);
    let module = asm.label();
    asm.jump_zero(x(9), true, module);
    // For the next time. The code that goes there adds where that is.
    let code = x(4);
    asm.rrr(ORR, x(5), ZERO, x(9));
    asm.rrr(ORR, code, ZERO, x(8));
    find_link(asm, links_at);
    asm.at(STR_X, PC, LINK, links::PC);
    asm.at(STR_X, code, LINK, links::CODE);
    asm.at(STR_W, slot, LINK, links::SLOT);
    asm.rrr(SUB, x(8), block, MEMORY);
    asm.at(STR_W, x(8), LINK, links::ADDRESS);
    asm.constant(x(6), env.links.epoch as u64);
    asm.at(LDR_X, x(6), x(6), 0);
    asm.at(STR_X, x(6), LINK, links::EPOCH);
    asm.bits(x(8), x(8), links::BLOCK_SHIFT, links::BLOCKS_SHIFT);
    asm.constant(x(4), env.links.linked as u64);
    asm.shifted(ADD, x(8), x(4), x(8), 3);
    asm.at(STR_X, x(6), x(8), 0);
    asm.at(LDRH, x(8), block, b::LENGTH);
    asm.at(STR_W, x(8), LINK, links::LENGTH);
    // Which one of the two it is.
    let (first, large, closed) = (asm.label(), asm.label(), asm.label());
    asm.at(LDR_X, x(8), block, b::GENERATION);
    asm.at(STR_X, x(8), LINK, links::GENERATION);
    asm.at(LDR_X, x(6), entries, 0);
    asm.rrr(EOR, x(8), x(8), x(6));
    asm.jump_zero(x(8), true, first);
    asm.add_constant(W64, entries, entries, c::TLB_CODE_ENTRY.into());
    asm.bind(first);
    asm.at(STR_X, entries, LINK, links::PAGE);
    // When its region has to grow.
    asm.add_far(x(8), TLB, from_tlb(c::PAGES));
    asm.rrr(0xf860_7800, x(6), x(8), slot);
    asm.constant(x(8), links::NEVER as u32 as u64);
    asm.jump_bit(x(6), 63, true, closed);
    asm.add_far(x(8), TLB, from_tlb(c::SIZES));
    asm.rrr(0x7860_7800, x(8), x(8), slot);
    asm.bits(x(8), x(8), 10, 6);
    asm.jump_zero(x(8), false, large);
    asm.constant(x(8), 1);
    asm.bind(large);
    asm.at(LDR_W, x(6), last, c::GROW_THRESHOLD - LAST);
    asm.rrr(0x9b00_7c00, x(8), x(8), x(6)); // mul
    asm.bind(closed);
    asm.at(STR_W, x(8), LINK, links::LIMIT);
    asm.at(STR_W, x(8), SP, frame::LIMIT);
    asm.rrr(ORR, STATE, ZERO, state);
    asm.jump_to(x(5));
    // Code that was a module.
    asm.bind(module);
    save_flags(asm);
    asm.rrr(SUB, x(1), REGS, MEMORY);
    asm.constant(x(2), cpu.into());
    asm.constant(x(3), irq.into());
    asm.rrr(ORR, x(4), ZERO, BUDGET);
    asm.at(LDR_X, T0, x(8), 0);
    restore(asm);
    asm.jump_to(T0);
    asm.bind(finish);
    save_flags(asm);
    // `orr x0, x17, x26, lsl #8`
    asm.shifted(ORR, x(0), CODE, BUDGET, 8);
    restore(asm);
    asm.put(RET);
    Shared { enter: 0, cpu, irq }
}

/// The place of the link for `PC`. Changes `x8`.
fn find_link(asm: &mut Asm, links_at: usize) {
    asm.shifted(EOR | LSR, LINK, PC, PC, links::PC_SHIFT);
    asm.bits(LINK, LINK, 2, links::COUNT_SHIFT);
    asm.constant(x(8), links_at as u64);
    asm.shifted(ADD, LINK, x(8), LINK, links::SHIFT);
}

/// Goes on in the block at `PC`, if there is a link to it, and else at `unknown`. There,
/// `CODE` and `last` have not changed. That one is `offset` from the start of kwemu's state.
fn go_on(asm: &mut Asm, env: &Env, last: Reg, offset: u32, links_at: usize, unknown: Label) {
    use layout::{block, cpu as c};
    let (value, other) = (x(8), x(10));
    find_link(asm, links_at);
    let is = |asm: &mut Asm, value: Reg, what: u32| {
        asm.at(LDR_X, x(11), LINK, what);
        asm.rrr(EOR, x(11), x(11), value);
        asm.jump_zero(x(11), false, unknown);
    };
    is(asm, PC, links::PC);
    asm.constant(value, env.links.epoch as u64);
    asm.at(LDR_X, value, value, 0);
    is(asm, value, links::EPOCH);
    asm.at(LDR_X, value, LINK, links::PAGE);
    asm.at(LDR_X, value, value, 0);
    is(asm, value, links::GENERATION);
    // May it run?
    let budget = x(6);
    asm.at(LDR_W, value, LINK, links::LENGTH);
    asm.rrr(SUB, budget, BUDGET, value);
    asm.jump_bit(budget, 63, true, unknown);
    asm.at(LDR_X, value, SP, frame::IRQ);
    asm.at(LDR_W, value, value, 0);
    asm.jump_zero(value, false, unknown);
    // Is it in another region? The host has to know which code runs.
    let near = asm.label();
    let (address, code, context) = (x(5), x(12), x(13));
    asm.at(LDR_W, address, LINK, links::ADDRESS);
    asm.at(LDR_X, code, LINK, links::CODE);
    asm.at(LDR_X, context, SP, frame::CONTEXT);
    asm.at(LDR_X, value, context, 8);
    asm.rrr(EOR, value, value, code);
    asm.jump_zero(value, true, near);
    // kwemu counts that, if this one can grow.
    let closed = asm.label();
    asm.at(LDR_W, other, SP, frame::LIMIT);
    asm.jump_bit(other, 31, true, closed);
    asm.rrr(ADD, x(4), MEMORY, address);
    asm.at(LDR_W, value, x(4), block::HITS);
    asm.add_constant(W64, value, value, 1);
    asm.rrr(SUB, other, value, other);
    asm.jump_bit(other, 63, false, unknown);
    asm.at(STR_W, value, x(4), block::HITS);
    asm.bind(closed);
    asm.at(STR_X, code, context, 8);
    asm.at(LDR_W, value, LINK, links::SLOT);
    asm.at(STR_W, value, last, c::CURRENT_SLOT - offset);
    asm.at(LDR_W, value, LINK, links::LIMIT);
    asm.at(STR_W, value, SP, frame::LIMIT);
    asm.bind(near);
    // It does.
    asm.rrr(ORR, BUDGET, ZERO, budget);
    asm.at(STR_X, address, last, c::CURRENT - offset);
    asm.at(LDR_X, value, LINK, links::ENTRY);
    asm.jump_to(value);
}

/// Changes `x9`.
fn save_flags(asm: &mut Asm) {
    asm.system(MSR_NZCV | MRS, x(9));
    asm.at(STR_W, x(9), REGS, layout::regs::FLAGS as u32);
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
        let (leave, trapped) = (asm.label(), asm.label());
        let mut this = Self {
            asm,
            env,
            shared,
            blocks,
            places: [None; 32],
            written: 0,
            vectors: 0,
            vectors_written: 0,
            floats: blocks.iter().flat_map(|b| &b.code).any(|at| at.inst.is_float()),
            entries,
            again,
            leave,
            trapped,
            stubs: Vec::new(),
            member: 0,
            index: 0,
        };
        this.place_registers();
        let fast = this.enter(&bodies);
        for (i, body) in bodies.iter().enumerate() {
            this.block(i, *body, interpret);
        }
        this.finish();
        Ok(fast)
    }

    /// Gives host registers to those that are used the most.
    fn place_registers(&mut self) {
        let mut weights = [0u32; 32];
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
                    self.vectors |= 1 << (reg & 31);
                    self.vectors_written |= u32::from(written) << (reg & 31);
                });
            }
        }
        let mut order: Vec<usize> = (0..32).filter(|r| weights[*r] > 0).collect();
        order.sort_by_key(|r| std::cmp::Reverse(weights[*r]));
        for (reg, host) in order.into_iter().zip(GUEST) {
            self.places[reg] = Some(host);
        }
    }

    /// Both ways in. The code for the fast one is after the other.
    fn enter(&mut self, bodies: &[Label]) -> usize {
        let fast = self.asm.label();
        self.asm.address_of(T0, fast);
        self.asm.constant(T1, self.shared.enter as u64);
        self.asm.jump_to(T1);
        self.asm.bind(fast);
        let start = self.asm.len();
        // The member's number comes from the guest's memory. There is code for all that are
        // left here. Each has its own way in, which goes to the link.
        let members: Vec<Label> = self.blocks.iter().map(|_| self.asm.label()).collect();
        let count = members.len().next_power_of_two();
        if count > 1 {
            let table = self.asm.label();
            self.asm.bits(T1, STATE, 16, count.trailing_zeros());
            self.asm.address_of(T0, table);
            self.asm.rrr(0xb8a0_7800, T1, T0, T1); // ldrsw t1, [t0, t1, lsl #2]
            self.asm.rrr(ADD, T1, T0, T1);
            let targets = (0..count).map(|i| *members.get(i).unwrap_or(&members[0])).collect();
            self.asm.tables.push((table, targets));
        } else {
            self.asm.address_of(T1, members[0]);
        }
        self.asm.at(STR_X, T1, LINK, links::ENTRY);
        self.asm.jump_to(T1);
        for (i, (member, body)) in members.into_iter().zip(bodies).enumerate() {
            self.asm.bind(member);
            self.asm.constant(T0, 1 << i);
            self.asm.at(STR_W, T0, SP, frame::CHECKED);
            self.load_registers();
            self.asm.jump(*body);
        }
        start
    }

    /// Calls `f` with one or two at a time, of 8 bytes, or of vectors.
    fn each(asm: &mut Asm, all: u32, places: impl Fn(usize) -> Reg, vectors: bool, load: bool) {
        let (pair, one, start, size) = match vectors {
            false => (STP_X, STR_X, 0, 8),
            true => (STP_Q, 0x3d80_0000, layout::regs::VECTORS as u32, 16),
        };
        let (pair, one) = if load { (pair | LDP, one | 1 << 22) } else { (pair, one) };
        let mut reg = 0;
        while reg < 32 {
            let offset = start + reg as u32 * size;
            match all >> reg & 3 {
                3 => {
                    asm.pair_at(pair, [places(reg), places(reg + 1)], REGS, offset);
                    reg += 1;
                }
                1 => asm.at(one, places(reg), REGS, offset),
                _ => {}
            }
            reg += 1;
        }
    }

    fn placed(&self) -> u32 {
        (0..32).filter(|r| self.places[*r].is_some()).fold(0, |all, r| all | 1 << r)
    }

    /// Also what the floats need. Only changes `t2` and `t3` of the others.
    fn load_registers(&mut self) {
        if self.floats {
            let usual = self.asm.label();
            self.asm.at(LDR_W, T2, REGS, layout::regs::FPCR as u32);
            self.asm.logical_constant(0x1200_0000, W64, T2, T2, FPCR_MASK);
            self.asm.jump_zero(T2, true, usual);
            self.asm.system(MSR_FPCR, T2);
            self.asm.bind(usual);
            // No exceptions so far.
            self.asm.system(MSR_FPSR, ZERO);
        }
        let places = self.places;
        Self::each(self.asm, self.placed(), |r| places[r].unwrap(), false, true);
        Self::each(self.asm, self.vectors, |r| x(r as u8), true, true);
    }

    /// After this, all registers may have changed but `t0`, `t1`, and `t2`.
    fn store_registers(&mut self) {
        let places = self.places;
        Self::each(self.asm, self.placed() & self.written, |r| places[r].unwrap(), false, false);
        Self::each(self.asm, self.vectors_written, |r| x(r as u8), true, false);
        if self.floats {
            let (a, b) = (x(0), x(1));
            let usual = self.asm.label();
            self.asm.at(LDR_W, a, REGS, layout::regs::FPCR as u32);
            self.asm.jump_zero(a, true, usual);
            self.asm.system(MSR_FPCR, ZERO);
            self.asm.bind(usual);
            self.asm.system(MSR_FPSR | MRS, a);
            self.asm.constant(b, FPSR_MASK);
            self.asm.rrr(0x8a00_0000, a, a, b); // and
            self.asm.at(LDR_W, b, REGS, layout::regs::FPSR as u32);
            self.asm.rrr(ORR, a, a, b);
            self.asm.at(STR_W, a, REGS, layout::regs::FPSR as u32);
        }
    }

    fn finish(&mut self) {
        for stub in std::mem::take(&mut self.stubs) {
            self.asm.bind(stub.label);
            if stub.refund != 0 {
                self.asm.add_constant(W64, BUDGET, BUDGET, stub.refund as u64);
            }
            match stub.to {
                Exit::Member(member) => self.asm.jump(self.entries[member]),
                Exit::Leave(pc, code, member) => {
                    self.asm.constant(PC, pc);
                    self.leave_with(code, member);
                }
            }
        }
        self.asm.bind(self.leave);
        self.store_registers();
        self.asm.at(LDR_X, x(0), SP, frame::LEAVE);
        self.asm.jump_to(x(0));
        self.asm.bind(self.trapped);
        restore(self.asm);
        self.asm.put(RET);
    }

    /// Leaves with the next `pc` in `PC`.
    fn leave_with(&mut self, code: u32, member: usize) {
        self.asm.constant(CODE, code.into());
        self.asm.constant(FROM, self.blocks[member].address.into());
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
        let length = block.code.len();

        // From other members. The first time, it may not be valid any more.
        let check = self.asm.label();
        self.asm.bind(self.entries[member]);
        if self.blocks.len() > 1 {
            self.asm.at(LDR_W, T0, SP, frame::CHECKED);
            self.asm.jump_bit(T0, member as u32, false, check);
        }
        self.asm.bind(self.again[member]);
        // An interrupt, or not enough of the budget.
        let stop = self.stub(length, Exit::Leave(block.pc, code::DONE_STOP, member));
        self.asm.at(LDR_X, T0, SP, frame::IRQ);
        self.asm.at(LDR_W, T0, T0, 0);
        self.asm.add_constant(W64, BUDGET, BUDGET, (length as u64).wrapping_neg());
        self.asm.shifted(ORR | LSR, T0, T0, BUDGET, 63);
        self.asm.jump_zero(T0, false, stop);
        self.asm.bind(body);

        for (i, at) in block.code.iter().enumerate() {
            self.index = i;
            let last = i + 1 == length;
            self.instruction(at, last && block.ends, length - i - 1, interpret);
        }
        let jumps =
            |at: &At| matches!(at.inst, Inst::Branch { .. } | Inst::BranchIf { .. } | Inst::BranchTo { .. });
        if !(block.ends && block.code.last().is_some_and(jumps)) {
            let target = self.target(block.end, 0);
            self.asm.jump(target);
        }

        if self.blocks.len() > 1 {
            self.asm.bind(check);
            let invalid = self.stub(0, Exit::Leave(block.pc, code::DONE_STOP, member));
            let valid = self.asm.label();
            self.asm.constant(T0, block.address.into());
            self.asm.rrr(ADD, T0, MEMORY, T0);
            self.asm.at(LDR_W, T1, T0, b::OP);
            self.asm.constant(T2, block.op.into());
            self.asm.rrr(EOR, T1, T1, T2);
            self.asm.jump_zero(T1, false, invalid);
            self.asm.at(LDR_X, T1, T0, b::GENERATION);
            let set = c::TLB_CODE + (block.pc >> 12 & (c::TLB_CODE_SETS - 1)) as u32 * c::TLB_CODE_SET;
            self.asm.add_far(T0, TLB, set - c::TLB_READ);
            self.asm.at(LDR_X, T2, T0, 0);
            self.asm.rrr(EOR, T2, T2, T1);
            self.asm.jump_zero(T2, true, valid);
            self.asm.at(LDR_X, T2, T0, c::TLB_CODE_ENTRY);
            self.asm.rrr(EOR, T2, T2, T1);
            self.asm.jump_zero(T2, false, invalid);
            self.asm.bind(valid);
            self.asm.at(LDR_W, T0, SP, frame::CHECKED);
            self.asm.logical_constant(0x3200_0000, W32, T0, T0, 1 << member);
            self.asm.at(STR_W, T0, SP, frame::CHECKED);
            self.asm.jump(self.again[member]);
        }
    }

    // Registers.

    /// Where it is, or `scratch`, with a copy.
    fn read(&mut self, reg: decode::Reg, scratch: Reg) -> Reg {
        if reg == ZR {
            return ZERO;
        }
        self.places[reg as usize].unwrap_or_else(|| {
            self.asm.at(LDR_X, scratch, REGS, u32::from(reg) * 8);
            scratch
        })
    }

    /// Where to put it, before `write`.
    fn destination(&self, reg: decode::Reg, scratch: Reg) -> Reg {
        if reg == ZR { ZERO } else { self.places[reg as usize].unwrap_or(scratch) }
    }

    fn write(&mut self, reg: decode::Reg, from: Reg) {
        if reg != ZR && self.places[reg as usize].is_none() {
            self.asm.at(STR_X, from, REGS, u32::from(reg) * 8);
        }
    }

    fn set(&mut self, reg: decode::Reg, value: u64) {
        if reg != ZR {
            let to = self.destination(reg, T1);
            self.asm.constant(to, value);
            self.write(reg, to);
        }
    }

    /// The same instruction, with the host's registers.
    fn same(&mut self, mut raw: u32, fields: &[Field]) {
        let mut hosts = [ZERO; 4];
        for (i, &(reg, lsb, read, _)) in fields.iter().enumerate() {
            // `[t0, t1, t2, t3]`. If it is there twice, so is the value.
            let scratch = [T0, T1, T2, T3][i];
            hosts[i] = if read { self.read(reg, scratch) } else { self.destination(reg, scratch) };
            raw = raw & !(31 << lsb) | u32::from(hosts[i].0) << lsb;
        }
        self.asm.put(raw);
        for (&(reg, _, _, written), host) in fields.iter().zip(hosts) {
            if written {
                self.write(reg, host);
            }
        }
    }

    // Memory.

    /// The guest's address, in `t0`, or where it is anyway.
    fn address(&mut self, address: Address) -> Reg {
        match address {
            Address::Offset(base, 0) | Address::After(base, _) | Address::AfterBy(base, _) => {
                self.read(base, T0)
            }
            Address::Offset(base, offset) | Address::Before(base, offset) => {
                let base = self.read(base, T0);
                self.asm.add_constant(W64, T0, base, offset as u64);
                T0
            }
            Address::Index(base, index, extend) => {
                let base = self.read(base, T0);
                let index = self.read(index, T1);
                let option = (u32::from(extend.bits) / 8).trailing_zeros() | u32::from(extend.signed) << 2;
                // `add`, with an extended register
                self.asm.rrr(0x8b20_0000 | option << 13 | u32::from(extend.shift) << 10, T0, base, index);
                T0
            }
            Address::At(pc) => {
                self.asm.constant(T0, pc);
                T0
            }
            Address::Line(base) => {
                let base = self.read(base, T0);
                self.asm.logical_constant(0x1200_0000, W64, T0, base, !63);
                T0
            }
        }
    }

    /// Finds `bytes` of the guest's memory at `address`, or lets the interpreter do
    /// that. The offset in the memory is in `t3` then, and the others are free.
    fn translate(&mut self, address: Address, bytes: u32, write: bool, aligned: bool) {
        let miss = self.hand_back();
        let at = self.address(address);
        if aligned && bytes > 1 {
            self.asm.logical_constant(0x1200_0000, W64, T1, at, u64::from(bytes) - 1);
            self.asm.jump_zero(T1, false, miss);
        }
        let index = layout::cpu::TLB_MASK >> 4;
        self.asm.bits(T1, at, 12, index.count_ones());
        self.asm.shifted(ADD, T1, TLB, T1, 4);
        if write {
            let distance = layout::cpu::TLB_WRITE - layout::cpu::TLB_READ;
            self.asm.add_constant(W64, T1, T1, distance.into());
        }
        self.asm.pair_at(STP_X | LDP, [T2, T3], T1, 0);
        // If the last byte is on another page, this does not match.
        let last = if bytes == 1 {
            at
        } else {
            self.asm.add_constant(W64, T1, at, u64::from(bytes) - 1);
            T1
        };
        self.asm.shifted(EOR | LSR, T2, T2, last, 12);
        self.asm.rrr(0x0b00_0000, T3, T3, at); // add, of 32 bits
        // The other table is not trusted.
        self.asm.rrr(SUB, T1, LIMIT, T3);
        self.asm.shifted(ORR | LSR, T2, T2, T1, 63);
        self.asm.jump_zero(T2, false, miss);
    }

    fn write_back(&mut self, address: Address) {
        let (base, offset) = match address {
            Address::AfterBy(base, index) => {
                let (from, index) = (self.read(base, T0), self.read(index, T1));
                let to = self.destination(base, T0);
                self.asm.rrr(ADD, to, from, index);
                return self.write(base, to);
            }
            Address::Before(base, offset) | Address::After(base, offset) => (base, offset),
            _ => return,
        };
        let from = self.read(base, T0);
        let to = self.destination(base, T0);
        self.asm.add_constant(W64, to, from, offset as u64);
        self.write(base, to);
    }

    /// kwemu's state, in `t1`.
    fn state(&mut self) {
        self.asm.constant(T1, self.shared.cpu.into());
        self.asm.rrr(ADD, T1, MEMORY, T1);
    }

    fn atomic(&mut self, raw: u32, op: Atomic, bytes: u8, [rs, rt, base]: [decode::Reg; 3]) {
        self.translate(Address::Offset(base, 0), bytes.into(), true, true);
        self.asm.rrr(ADD, T3, MEMORY, T3);
        let raw = raw & !(31 << 16 | 31 << 5 | 31) | u32::from(T3.0) << 5;
        if op == Atomic::CompareSwap {
            let from = self.read(rs, T0);
            self.asm.rrr(ORR, T0, ZERO, from);
            let new = self.read(rt, T1);
            self.asm.put(raw | u32::from(T0.0) << 16 | u32::from(new.0));
            if rs != ZR {
                let to = self.destination(rs, T0);
                self.asm.rrr(ORR, to, ZERO, T0);
                self.write(rs, to);
            }
        } else {
            let from = self.read(rs, T0);
            let to = self.destination(rt, T1);
            self.asm.put(raw | u32::from(from.0) << 16 | u32::from(to.0));
            self.write(rt, to);
        }
    }

    /// Like kwemu, this does not use the host's own exclusive accesses for it: these may not
    /// have others in between, which kwemu's state needs.
    fn load_exclusive(&mut self, bytes: u8, rt: decode::Reg, base: decode::Reg) {
        use layout::cpu as c;
        self.translate(Address::Offset(base, 0), bytes.into(), false, true);
        self.asm.rrr(ADD, T3, MEMORY, T3);
        self.asm.rr(0x08df_fc00 | bytes.trailing_zeros() << 30, T2, T3); // ldar
        self.state();
        let base = self.read(base, T0);
        self.asm.at(STR_X, base, T1, c::EXCLUSIVE);
        self.asm.at(STR_X, T2, T1, c::EXCLUSIVE_VALUE);
        self.asm.add_far(T0, T1, c::EXCLUSIVE_SIZE);
        self.asm.constant(T1, bytes.into());
        self.asm.at(STR_W, T1, T0, 0);
        self.asm.at(STR_X, ZERO, T0, c::EXCLUSIVE_SECOND - c::EXCLUSIVE_SIZE);
        if rt != ZR {
            let to = self.destination(rt, T2);
            self.asm.rrr(ORR, to, ZERO, T2);
            self.write(rt, to);
        }
    }

    fn store_exclusive(&mut self, bytes: u8, [rs, rt, base]: [decode::Reg; 3]) {
        use layout::cpu as c;
        self.translate(Address::Offset(base, 0), bytes.into(), true, true);
        self.asm.rrr(ADD, T3, MEMORY, T3);
        self.state();
        let [fail, done] = [(); 2].map(|()| self.asm.label());
        // `t2` is 0 if it is the same address and size.
        let base = self.read(base, T0);
        self.asm.at(LDR_X, T2, T1, c::EXCLUSIVE);
        self.asm.rrr(EOR, T2, T2, base);
        self.asm.add_far(T0, T1, c::EXCLUSIVE_SIZE);
        self.asm.at(LDR_W, T0, T0, 0);
        self.asm.logical_constant(0x5200_0000, W64, T0, T0, bytes.into());
        self.asm.rrr(ORR, T2, T2, T0);
        self.asm.constant(T0, u64::MAX);
        self.asm.at(STR_X, T0, T1, c::EXCLUSIVE);
        self.asm.jump_zero(T2, false, fail);
        let size = bytes.trailing_zeros() << 30;
        let from = self.read(rt, T0);
        if self.env.threads {
            // It also has to have the same value.
            self.asm.at(LDR_X, T1, T1, c::EXCLUSIVE_VALUE);
            let again = self.asm.label();
            self.asm.bind(again);
            self.asm.rr(0x085f_fc00 | size, T2, T3); // ldaxr
            self.asm.rrr(EOR, T2, T2, T1);
            self.asm.jump_zero(T2, false, fail);
            self.asm
                .put(0x0800_fc00 | size | u32::from(T2.0) << 16 | u32::from(T3.0) << 5 | u32::from(from.0));
            self.asm.jump_zero_of(false, T2, false, again);
        } else {
            self.asm.rr(0x3900_0000 | size, from, T3);
        }
        let to = if rs == ZR { T0 } else { self.destination(rs, T0) };
        self.asm.constant(to, 0);
        self.asm.jump(done);
        self.asm.bind(fail);
        self.asm.constant(to, 1);
        self.asm.bind(done);
        self.write(rs, to);
    }

    fn access(&mut self, bytes: u8, access: Access, rt: decode::Reg, address: Address, ordered: bool) {
        let store = access == Access::Store;
        self.translate(address, bytes.into(), store, ordered);
        let reg = if store { self.read(rt, T0) } else { self.destination(rt, T0) };
        if ordered {
            // `ldar`, `stlr`
            self.asm.rrr(ADD, T3, MEMORY, T3);
            let opcode = if store { 0x089f_fc00 } else { 0x08df_fc00 };
            self.asm.rr(opcode | bytes.trailing_zeros() << 30, reg, T3);
        } else {
            let kind = match access {
                Access::Store => 0,
                Access::Load => 1,
                Access::LoadSigned(true) => 2,
                Access::LoadSigned(false) => 3,
            };
            // With the offset in a register.
            self.asm.rrr(0x3820_6800 | bytes.trailing_zeros() << 30 | kind << 22, reg, MEMORY, T3);
        }
        if !store {
            self.write(rt, reg);
        }
        self.write_back(address);
    }

    fn pair(&mut self, bytes: u8, access: Access, rt: [decode::Reg; 2], address: Address) {
        let store = access == Access::Store;
        self.translate(address, 2 * u32::from(bytes), store, false);
        let [a, b] = if store {
            [self.read(rt[0], T0), self.read(rt[1], T1)]
        } else {
            [self.destination(rt[0], T0), self.destination(rt[1], T1)]
        };
        let kind = match (bytes, access) {
            (8, _) => 2,
            (_, Access::LoadSigned(_)) => 1,
            _ => 0,
        };
        self.asm.rrr(ADD, T3, MEMORY, T3);
        self.asm.pair_at(0x2900_0000 | kind << 30 | if store { 0 } else { LDP }, [a, b], T3, 0);
        if !store {
            self.write(rt[0], a);
            self.write(rt[1], b);
        }
        self.write_back(address);
    }

    fn vector_access(&mut self, bytes: u8, store: bool, rt: u8, rt2: Option<u8>, address: Address) {
        let count = 1 + u32::from(rt2.is_some());
        self.translate(address, u32::from(bytes) * count, store, false);
        let size = bytes.trailing_zeros();
        let load = u32::from(!store) << 22;
        if let Some(rt2) = rt2 {
            self.asm.rrr(ADD, T3, MEMORY, T3);
            self.asm.pair_at(0x2d00_0000 | (size - 2) << 30 | load, [x(rt), x(rt2)], T3, 0);
        } else {
            // Those of 16 bytes are 0, and another bit.
            let size = if size == 4 { 1 << 23 } else { size << 30 };
            self.asm.rrr(0x3c20_6800 | size | load, x(rt), MEMORY, T3);
        }
        self.write_back(address);
    }

    /// Several registers, or a lane.
    fn structure(&mut self, raw: u32, vector: Vector) {
        let (bytes, store) = match vector {
            Vector::Many { store, full, count, .. } => (u32::from(count) * if full { 16 } else { 8 }, store),
            Vector::LoadRepeat { size, count, .. } => (u32::from(count) * size.bytes() as u32, false),
            Vector::OneLane { store, size, count, .. } => (u32::from(count) * size.bytes() as u32, store),
            _ => unreachable!(),
        };
        let address = vector.address().unwrap();
        self.translate(address, bytes, store, false);
        self.asm.rrr(ADD, T3, MEMORY, T3);
        // Without what comes after it.
        self.asm.put(raw & !(1 << 23 | 31 << 16 | 31 << 5) | u32::from(T3.0) << 5);
        self.write_back(address);
    }

    /// Lets kwemu interpret one instruction.
    fn interpret(&mut self, at: &At, refund: usize, function: Interpret) {
        let back = self.hand_back();
        self.store_registers();
        save_flags(self.asm);
        self.asm.at(LDR_X, x(0), SP, frame::CONTEXT);
        self.asm.constant(x(1), function.into());
        self.asm.rrr(SUB, x(2), REGS, MEMORY);
        self.asm.constant(x(3), self.shared.cpu.into());
        self.asm.constant(x(4), at.raw.into());
        self.asm.constant(x(5), at.pc);
        self.asm.constant(T0, self.env.call as usize as u64);
        self.asm.put(0xd63f_0000 | u32::from(T0.0) << 5); // blr
        // A trap ends it all.
        self.asm.at(LDR_X, x(9), SP, frame::CONTEXT);
        self.asm.at(LDR_W, x(9), x(9), 0);
        self.asm.jump_zero(x(9), false, self.trapped);
        self.asm.rrr(0x2a00_0000, T1, ZERO, x(0));
        self.asm.at(LDR_W, x(9), REGS, layout::regs::FLAGS as u32);
        self.asm.system(MSR_NZCV, x(9));
        self.load_registers();
        // 1: not done. 2: done, but the code may have changed.
        let done = self.asm.label();
        let changed = self.stub(refund, Exit::Leave(at.pc.wrapping_add(4), code::DONE_SIDE, self.member));
        self.asm.jump_zero(T1, true, done);
        self.asm.add_constant(W64, T1, T1, 1u64.wrapping_neg());
        self.asm.jump_zero(T1, true, back);
        self.asm.jump(changed);
        self.asm.bind(done);
    }

    // Jumps.

    fn branch_if(&mut self, test: Test, target: u64, ends: bool, end: u64, refund: usize) {
        let target = self.target(target, refund);
        match test {
            Test::Cond(_) if test.is_always() => return self.asm.jump(target),
            Test::Cond(cond) => self.asm.jump_on(cond.into(), target),
            Test::Zero(wide, reg, invert) => {
                let reg = self.read(reg, T0);
                self.asm.jump_zero_of(wide, reg, !invert, target);
            }
            Test::Bit(bit, reg, invert) => {
                // The target may be too far away for `tbz`.
                let reg = self.read(reg, T0);
                self.asm.bits(T0, reg, bit.into(), 1);
                self.asm.jump_zero(T0, !invert, target);
            }
        }
        if ends {
            let end = self.target(end, 0);
            self.asm.jump(end);
        }
    }

    fn branch_to(&mut self, rn: decode::Reg, link: Option<u64>) {
        let from = self.read(rn, PC);
        // The top byte does not count. It becomes that of the canonical address.
        self.asm.rr(0x9340_dc00, T1, from); // sbfx t1, from, #0, #56
        self.asm.rrr(0x8a00_0000, PC, from, T1);
        if let Some(link) = link {
            self.set(30, link);
        }
        let first = self.blocks[0].pc;
        self.asm.constant(T1, first);
        self.asm.rrr(SUB, T1, PC, T1);
        for (i, block) in self.blocks.iter().enumerate() {
            let distance = block.pc.wrapping_sub(first);
            if self.asm.add_constant(W64, T2, T1, distance.wrapping_neg()) {
                let entry = if i == self.member { self.again[i] } else { self.entries[i] };
                self.asm.jump_zero(T2, true, entry);
            }
        }
        self.leave_with(code::DONE, self.member);
    }

    /// `ends` says whether it is the end of the block, `refund` how many instructions
    /// come after it.
    fn instruction(&mut self, at: &At, ends: bool, refund: usize, interpret: Interpret) {
        let next = at.pc.wrapping_add(4);
        let raw = at.raw;
        let (read, write) = (|reg, lsb| (reg, lsb, true, false), |reg, lsb| (reg, lsb, false, true));
        match at.inst {
            Inst::Nop => {}
            Inst::Barrier(_) => {
                if self.env.threads {
                    self.asm.put(raw);
                }
            }
            Inst::Const { rd, value } => self.set(rd, value),
            Inst::Insert { rd, .. } => self.same(raw, &[(rd, 0, true, true)]),
            Inst::Add { rd, rn, y, .. } | Inst::Logic { rd, rn, y, .. } => match y {
                Y::Imm(_) => self.same(raw, &[write(rd, 0), read(rn, 5)]),
                Y::Shifted(rm, ..) | Y::Extended(rm, _) => {
                    self.same(raw, &[write(rd, 0), read(rn, 5), read(rm, 16)])
                }
            },
            Inst::CompareIf { rn, y, .. } => match y {
                Y::Shifted(rm, ..) => self.same(raw, &[read(rn, 5), read(rm, 16)]),
                _ => self.same(raw, &[read(rn, 5)]),
            },
            Inst::Field { keep, rd, rn, .. } => self.same(raw, &[(rd, 0, keep, true), read(rn, 5)]),
            Inst::Unary { rd, rn, .. } => self.same(raw, &[write(rd, 0), read(rn, 5)]),
            Inst::Select { rd, rn, rm, .. }
            | Inst::Extract { rd, rn, rm, .. }
            | Inst::ShiftBy { rd, rn, rm, .. }
            | Inst::Divide { rd, rn, rm, .. }
            | Inst::Checksum { rd, rn, rm, .. } => self.same(raw, &[write(rd, 0), read(rn, 5), read(rm, 16)]),
            // Some bits of it should be 1.
            Inst::MulHigh { rd, rn, rm, .. } => {
                self.same(raw | 31 << 10, &[write(rd, 0), read(rn, 5), read(rm, 16)])
            }
            Inst::MulAdd { rd, rn, rm, ra, .. } => {
                self.same(raw, &[write(rd, 0), read(rn, 5), read(rm, 16), read(ra, 10)])
            }
            Inst::Access { bytes, access, rt, address, ordered } => {
                if let Address::Before(base, _) | Address::After(base, _) = address
                    && base == rt
                {
                    return self.interpret(at, refund, interpret);
                }
                self.access(bytes, access, rt, address, ordered)
            }
            Inst::Pair { bytes, access, rt, rt2, address } => {
                // Processors do not agree on what the first ones do.
                let twice = access != Access::Store && rt == rt2;
                let changes = match address {
                    Address::Before(base, _) | Address::After(base, _) => base == rt || base == rt2,
                    _ => false,
                };
                if twice || changes {
                    return self.interpret(at, refund, interpret);
                }
                self.pair(bytes, access, [rt, rt2], address)
            }
            Inst::VectorAccess { bytes, store, rt, rt2, address } => {
                if !store && rt2 == Some(rt) {
                    return self.interpret(at, refund, interpret);
                }
                self.vector_access(bytes, store, rt, rt2, address)
            }
            Inst::FloatMode { store: false, rt } => {
                let to = self.destination(rt, T0);
                self.asm.at(LDR_W, to, REGS, layout::regs::FPCR as u32);
                self.write(rt, to);
            }
            Inst::FloatMode { store: true, rt } => {
                // Mostly, it is what there was, or 0. kwemu does the others.
                let back = self.hand_back();
                let done = self.asm.label();
                let from = self.read(rt, T0);
                self.asm.at(LDR_W, T1, REGS, layout::regs::FPCR as u32);
                self.asm.rrr(0x4a00_0000, T1, T1, from); // eor, of 32 bits
                self.asm.jump_zero(T1, true, done);
                self.asm.jump_zero_of(false, from, false, back);
                self.asm.at(STR_W, ZERO, REGS, layout::regs::FPCR as u32);
                if self.floats {
                    self.asm.system(MSR_FPCR, ZERO);
                }
                self.asm.bind(done);
            }
            Inst::Atomic { op, bytes, rs, rt, base } => self.atomic(raw, op, bytes, [rs, rt, base]),
            Inst::LoadExclusive { bytes, rt, base } => self.load_exclusive(bytes, rt, base),
            Inst::StoreExclusive { bytes, rs, rt, base } => self.store_exclusive(bytes, [rs, rt, base]),
            Inst::ClearExclusive => {
                self.state();
                self.asm.constant(T0, u64::MAX);
                self.asm.at(STR_X, T0, T1, layout::cpu::EXCLUSIVE);
            }
            Inst::ZeroLine { address } => {
                self.translate(Address::Line(address), 64, true, false);
                self.asm.rrr(ADD, T3, MEMORY, T3);
                for i in 0..4 {
                    self.asm.pair_at(STP_X, [ZERO; 2], T3, 16 * i);
                }
            }
            Inst::ThreadPointer { store, rt } => {
                let there = layout::regs::THREAD as u32;
                if store {
                    let from = self.read(rt, T0);
                    self.asm.at(STR_X, from, REGS, there);
                } else {
                    let to = self.destination(rt, T0);
                    self.asm.at(LDR_X, to, REGS, there);
                    self.write(rt, to);
                }
            }
            Inst::Branch { target, link } => {
                if link {
                    self.set(30, next);
                }
                if ends {
                    let target = self.target(target, 0);
                    self.asm.jump(target);
                }
            }
            Inst::BranchIf { test, target } => self.branch_if(test, target, ends, next, refund),
            Inst::BranchTo { rn, link } => self.branch_to(rn, link.then_some(next)),
            Inst::Syscall => {
                self.asm.constant(PC, next);
                self.leave_with(code::SYSCALL, self.member);
            }
            Inst::Floats(Float::FromInt { rn: Int::Reg(rn), .. }) => self.same(raw, &[read(rn, 5)]),
            Inst::Floats(Float::ToInt { rd: Int::Reg(rd), .. }) => self.same(raw, &[write(rd, 0)]),
            Inst::Floats(_) => self.same(raw, &[]),
            Inst::Vectors(vector) => match vector {
                Vector::RepeatInt { rn, .. } | Vector::InsertInt { rn, .. } | Vector::FromInt { rn, .. } => {
                    self.same(raw, &[read(rn, 5)])
                }
                Vector::ToInt { rd, .. } => self.same(raw, &[write(rd, 0)]),
                _ if vector.address().is_some() => self.structure(raw, vector),
                _ => self.same(raw, &[]),
            },
            Inst::Other | Inst::Unknown => self.interpret(at, refund, interpret),
        }
    }
}
