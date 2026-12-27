//! Compiles AArch64 instructions themselves, instead of the WebAssembly that kwemu
//! makes of them.
//!
//! kwemu still finds the code that runs often, and decides what to compile together,
//! when to stop running it, and when it is not valid any more. When it is about to emit
//! a module, it can ask here first. The code from here does exactly what that of the
//! module would do to the guest's registers, memory, and kwemu's own state: this has
//! to know where these are ([`layout`]), and follows the same protocol.
//!
//! Like modules, all that this reads is in the guest's memory, and **not trusted**.

pub mod decode;

use decode::{Inst, Test};

/// Where things are in the guest's memory. It holds for the one kernel that
/// `cargo xtask fetch` gets.
pub mod layout {
    /// Offsets in kwemu's state of a processor.
    pub mod cpu {
        pub const IRQ_PENDING: u32 = 16;
        /// What the last exclusive load was of, or all ones, and the value that it had.
        pub const EXCLUSIVE: u32 = 72;
        pub const EXCLUSIVE_VALUE: u32 = 96;
        /// Operations are numbered. From this one on, the numbers go on when the place for
        /// them starts again, which is as large as the mask says.
        pub const FIRST_KEPT: u32 = 144;
        /// Changes when kwemu has dropped blocks to make room for others.
        pub const DROPPED: u32 = 160;
        pub const KEPT_MASK: u32 = 168;
        /// Pairs of a tag and what to add to a guest's address. The next one is for
        /// writing.
        pub const TLB_READ: u32 = 1800;
        pub const TLB_WRITE: u32 = TLB_READ + (1 << 18);
        /// The index of a page, times 16.
        pub const TLB_MASK: u32 = 0x3fff0;
        /// The generations of the two entries of a set for pages with code.
        pub const TLB_CODE: u32 = 592_160;
        pub const TLB_CODE_SETS: u64 = 256;
        pub const TLB_CODE_SET: u32 = 64;
        pub const TLB_CODE_ENTRY: u32 = 32;
        pub const BLOCKS: u32 = 674_064;
        pub const BLOCK_SETS: u32 = 1 << 14;
        pub const OPS: u32 = 2_525_456;
        pub const GROW_THRESHOLD: u32 = 9_292_140;
        pub const SLOT_BASE: u32 = 9_292_144;
        pub const CURRENT_SLOT: u32 = 9_292_148;
        pub const SLOT_OFFSETS: u32 = 9_292_154;
        pub const CURRENT: u32 = 9_294_208;
        pub const PAGES: u32 = 9_363_936;
        pub const SIZES: u32 = 9_372_128;
        /// How many bytes that was, and what a pair had in the second half.
        pub const EXCLUSIVE_SIZE: u32 = 9_427_944;
        pub const EXCLUSIVE_SECOND: u32 = 9_427_952;
        /// All of the above is before this.
        pub const END: u32 = 10 << 20;
    }
    pub mod block {
        pub const SIZE: u32 = 56;
        pub const PC: u32 = 0;
        pub const GENERATION: u32 = 8;
        pub const OP: u32 = 32;
        /// How many operations, and how many instructions, both of 16 bits.
        pub const OPS: u32 = 36;
        pub const LENGTH: u32 = 38;
        /// Compiled, referenced, 8 bits of the member at 16, and the slot.
        pub const STATE: u32 = 48;
        pub const HITS: u32 = 52;
    }
    /// The registers: 31 of 64 bits, `sp`, and this.
    pub mod regs {
        pub const PC: i32 = 256;
        pub const FLAGS: i32 = 264;
        pub const FPCR: i32 = 268;
        /// Rounding other than to the nearest, and to 0 what is too small.
        pub const FPCR_UNUSUAL: u32 = 1 << 24 | 3 << 22;
        pub const FPSR: i32 = 272;
        pub const THREAD: i32 = 280;
        pub const VECTORS: i32 = 288;
        pub const END: u32 = 288 + 32 * 16;
    }
    pub mod region {
        pub const LENGTH: u32 = 8;
        pub const MEMBERS: u32 = 24;
    }
}

/// What code of `direct` keeps of the blocks that it went on in, to do it faster the next
/// time.
///
/// Where a block is in kwemu's state takes a hash and a search, and where its code is, a few
/// more tables. A link has the results for one `pc`, without a look at the block. That is
/// right as long as
///
/// - the block's page has the generation that it had: kwemu gives it another one when it is
///   mapped anew, flushed or written to,
/// - the epoch is the same, which is that no compiled code came or went, and that no block
///   that has a link was replaced. See [`Links::epoch`](crate::Links::epoch).
///
/// So nothing has to find the links to a block that goes away. All of this is in the host's
/// memory, as it has addresses of code.
///
/// The place of a link comes from the `pc`, and all code uses the same ones. The other way is
/// to have one at each branch, with a copy of the code that checks it. This is what is often
/// done, and was slower: there are many more branches than blocks that they go to.
pub mod links {
    use std::cell::UnsafeCell;

    const COUNT: usize = 1 << COUNT_SHIFT;
    pub const COUNT_SHIFT: u32 = 12;
    pub const SIZE: usize = 1 << SHIFT;
    pub const SHIFT: u32 = 6;
    /// How far to shift a `pc` before the exclusive or with itself, so that the same place in
    /// two pages is not the same one here. Of the result, this drops the bits that are
    /// always 0, and takes those of [`COUNT_SHIFT`].
    pub const PC_SHIFT: u32 = 11;

    // What is at which offset. The first three are never 0 in one that is used.
    pub const PC: u32 = 0;
    pub const EPOCH: u32 = 8;
    /// The generation of the block's page, and the host's address of that.
    pub const GENERATION: u32 = 16;
    pub const PAGE: u32 = 24;
    /// Where to enter the code, and the pointer that has it.
    pub const ENTRY: u32 = 32;
    pub const CODE: u32 = 40;
    pub const SLOT: u32 = 48;
    /// kwemu counts how often a region goes on in others, until it is to grow. This is how
    /// often the block's region may, or [`NEVER`].
    pub const LIMIT: u32 = 52;
    /// Where the kernel sees the block.
    pub const ADDRESS: u32 = 56;
    /// How many instructions it has.
    pub const LENGTH: u32 = 60;

    pub const NEVER: i32 = -1;

    /// After the links, there is one that is never used, for code that is entered without
    /// one. It starts with the value of `DROPPED` that was seen last.
    pub const NONE: usize = COUNT * SIZE;

    /// How many there are in [`Links::linked`](crate::Links::linked), and how far to shift a
    /// block's address for them.
    pub const BLOCKS_SHIFT: u32 = 15;
    pub const BLOCK_SHIFT: u32 = 3;

    /// Only compiled code uses what is in it.
    #[repr(C, align(64))]
    pub struct Link(UnsafeCell<[u8; SIZE]>);

    pub fn table() -> Box<[Link]> {
        (0..=COUNT).map(|_| Link(UnsafeCell::new([0; SIZE]))).collect()
    }
}

/// kwemu's.
const MAX_MEMBERS: usize = 16;
const MAX_LENGTH: usize = 64;

/// What compiled code returns in the lowest 8 bits. Less than these is the operation
/// that it stopped before.
pub mod code {
    pub const DONE: u32 = 64;
    pub const DONE_SIDE: u32 = 65;
    pub const DONE_STOP: u32 = 66;
    pub const SYSCALL: u32 = 67;
}

/// What to compile. These are addresses in the guest's memory.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub cpu: u32,
    pub block: u32,
    /// The region that it is the first member of, or 0.
    pub region: u32,
    /// The index in the kernel's table of a function that interprets an instruction.
    pub interpret: u32,
    /// Of the program that ran last, or 0: this only decides whether it is worth it.
    pub regs: u32,
}

/// An instruction and where it is.
#[derive(Clone, Copy, Debug)]
pub struct At {
    pub inst: Inst,
    pub raw: u32,
    pub pc: u64,
}

/// A block of the guest's code.
#[derive(Default, Debug)]
pub struct Block {
    pub address: u32,
    pub pc: u64,
    pub op: u32,
    pub code: Vec<At>,
    /// Whether the last instruction is what ends it. If not, it goes on at `end`.
    pub ends: bool,
    pub end: u64,
}

/// Why something was not compiled.
#[derive(Clone, Copy, Debug)]
pub enum Refusal {
    /// It is not what kwemu would ask for.
    Request,
    Instruction(u32),
    Host,
}

/// Copies some of the guest's memory, which others can change meanwhile. Returns whether
/// that is there.
pub type Read<'a> = &'a dyn Fn(u64, &mut [u8]) -> bool;

fn read<const N: usize>(memory: Read, at: u64) -> Result<[u8; N], Refusal> {
    let mut bytes = [0; N];
    if memory(at, &mut bytes) { Ok(bytes) } else { Err(Refusal::Request) }
}

fn read32(memory: Read, at: u32) -> Result<u32, Refusal> {
    read(memory, at.into()).map(u32::from_le_bytes)
}

fn read64(memory: Read, at: u32) -> Result<u64, Refusal> {
    read(memory, at.into()).map(u64::from_le_bytes)
}

/// Reads a block's instructions, in the order that they run in: kwemu follows jumps
/// within a page. It has a copy of them, which it compares to the memory before it uses
/// a block again: that is what counts, and not what the memory has now.
fn read_block(memory: Read, cpu: u32, address: u32) -> Result<Block, Refusal> {
    use layout::block::*;
    let field = |offset| address.checked_add(offset).ok_or(Refusal::Request);
    let start = read64(memory, field(PC)?)?;
    let lengths = read32(memory, field(OPS)?)?;
    let (ops, length) = (lengths as usize & 0xffff, lengths as usize >> 16);
    if length == 0 || length > MAX_LENGTH || !(ops == length || ops == length + 1) {
        return Err(Refusal::Request);
    }
    let op = read32(memory, field(OP)?)?;
    let state = |offset| cpu.checked_add(offset).ok_or(Refusal::Request);
    let first_kept = read64(memory, state(layout::cpu::FIRST_KEPT)?)?;
    let index = match u64::from(op).checked_sub(first_kept) {
        Some(kept) => first_kept.wrapping_add(kept & read64(memory, state(layout::cpu::KEPT_MASK)?)?),
        None => op.into(),
    };
    // Each operation has 16 bytes. The instructions come after those of the block.
    let index = index.checked_add(ops as u64).filter(|i| *i < 1 << 28).ok_or(Refusal::Request)?;
    let copy = u64::from(state(layout::cpu::OPS)?) + index * 16;
    let mut code = Vec::with_capacity(length);
    let mut pc = start;
    for i in 0..length {
        let raw = u32::from_le_bytes(read(memory, copy + 4 * i as u64)?);
        let inst = decode::decode(raw, pc);
        if inst == Inst::Unknown {
            return Err(Refusal::Instruction(raw));
        }
        code.push(At { inst, raw, pc });
        // A block goes on after a jump, unless that is what it ends with. It can be the
        // last instruction even so: a block also stops before the start of a page.
        pc = match inst {
            Inst::Branch { target, .. } => target,
            _ => pc.wrapping_add(4),
        };
    }
    Ok(Block { address, pc: start, op, code, ends: ops == length, end: pc })
}

/// Reads all blocks that belong together.
pub fn read_blocks(memory: Read, request: &Request) -> Result<Vec<Block>, Refusal> {
    if request.region == 0 {
        return Ok(vec![read_block(memory, request.cpu, request.block)?]);
    }
    let field = |offset| request.region.checked_add(offset).ok_or(Refusal::Request);
    let length = read64(memory, field(layout::region::LENGTH)?)?;
    if !(1..=MAX_MEMBERS as u64).contains(&length) {
        return Err(Refusal::Request);
    }
    (0..length as u32)
        .map(|i| {
            let index = read32(memory, field(layout::region::MEMBERS + 4 * i)?)?;
            if index >= 2 * layout::cpu::BLOCK_SETS {
                return Err(Refusal::Request);
            }
            let address = request.cpu.checked_add(layout::cpu::BLOCKS + index * layout::block::SIZE);
            read_block(memory, request.cpu, address.ok_or(Refusal::Request)?)
        })
        .collect()
}

/// The address in the guest's memory of the word that is not 0 if there is an
/// interrupt.
pub fn irq_pending(memory: Read, cpu: u32) -> Result<u32, Refusal> {
    let pointer = read64(memory, cpu.checked_add(layout::cpu::IRQ_PENDING).ok_or(Refusal::Request)?)?;
    u32::try_from(pointer).ok().filter(|p| *p != 0).ok_or(Refusal::Request)
}

/// Whether the program with these registers has floats that behave in another way than
/// the code here expects.
pub fn is_unusual(memory: Read, regs: u32) -> bool {
    let fpcr = regs.checked_add(layout::regs::FPCR as u32).map(|at| read32(memory, at));
    regs != 0 && matches!(fpcr, Some(Ok(fpcr)) if fpcr & layout::regs::FPCR_UNUSUAL != 0)
}

impl Block {
    /// Whether what the flags are before the `i`th instruction matters.
    pub fn needs_flags(&self, i: usize) -> bool {
        for at in &self.code[i..] {
            if at.inst.reads_flags() || at.inst.can_leave() {
                return true;
            }
            if at.inst.sets_flags() {
                return false;
            }
        }
        true
    }

    /// Whether its last instruction can jump to its first.
    pub fn is_loop(&self) -> bool {
        match self.code.last().map(|at| at.inst) {
            Some(Inst::Branch { target, .. } | Inst::BranchIf { target, .. }) => {
                self.ends && target == self.pc
            }
            _ => false,
        }
    }
}

impl Test {
    /// Whether it always succeeds.
    pub fn is_always(self) -> bool {
        matches!(self, Test::Cond(14 | 15))
    }
}

#[cfg(test)]
mod tests;
