//! From the instructions of a validated function to machine code, in one pass.
//!
//! Every instruction becomes code at once. What makes that code decent is that the
//! operand stack mostly exists here only: an entry can be a constant, a local, or in
//! a register, and is written to its slot in the frame when registers run out, and
//! where paths meet. The locals that are used the most have registers of their own,
//! for the whole function.
//!
//! Validation is what makes the many `pop`s here succeed and the types match.

use crate::arch::{
    Asm, CALL_SLOTS, FLOAT_TEMPS, Features, FloatReg, LOCALS, Operand, Reg, TEMPS, is_volatile,
};
use crate::ops::{
    Address, Alu, AtomicOp, Cond, Count, FloatBinary, FloatCond, FloatUnary, Frame, Label, Op, Shift, Size,
    Type::{self, I32, I64, V128},
    VectorBinary, VectorTernary, VectorUnary,
    Width::{W32, W64},
};
use crate::{Env, Error, Links, Trap};

/// How many slots a frame may have. kwemu's have less than 100, and the stack that
/// the code runs on is not that large.
const MAX_SLOTS: usize = 8192;

/// Bounds what takes longer than the module is long: the largest of kwemu's needs a
/// thousandth of it.
const MAX_WORK: usize = 1 << 24;

const PARAMS: usize = 4;

/// How many of the first parameters of `f` the bounds checks know about: kwemu
/// passes the addresses of the guest's registers and of its own state.
const BASES: usize = 2;

const U32_MAX: u64 = u32::MAX as u64;

/// What a look at the whole function, while it is validated, says of a local.
#[derive(Clone, Copy)]
struct Use {
    ty: Type,
    /// Counts more in loops.
    weight: u32,
    read: bool,
    /// The last instruction that assigns to it, counted from 1, if any does.
    assigned: u32,
    /// Whether all paths to where the scan is assign to it.
    is_defined: bool,
    /// Whether something may read it before anything assigns to it.
    needs_zero: bool,
}

const NEVER: u32 = 0;

/// A function, after validation.
#[derive(Default)]
pub struct Scan {
    ops: Vec<Op>,
    /// Of all [`Op::BrTable`].
    pub targets: Vec<u32>,
    locals: Vec<Use>,
    /// Of `Op::VectorConst` and `Op::Shuffle`.
    vectors: Vec<[u8; 16]>,
    /// As locals, or only on the stack.
    pub has_vectors: bool,
    frames: Vec<Scope>,
    /// What each instruction with a local added to its weight, while the frame that it
    /// is in is open.
    weights: Vec<(u32, u32)>,
    /// Locals that are assigned to on all paths to here, since they were not at the
    /// start of a frame that is open.
    defined: Vec<u32>,
}

/// A frame that is open.
struct Scope {
    is_loop: bool,
    is_if: bool,
    /// How deep in loops.
    depth: u8,
    /// Whether anything jumps to its end.
    reached: bool,
    /// Where `Scan::weights` and `Scan::defined` were at the start.
    weights: usize,
    defined: usize,
}

impl Scan {
    pub fn clear(&mut self) {
        self.ops.clear();
        self.targets.clear();
        self.locals.clear();
        self.frames.clear();
        self.weights.clear();
        self.defined.clear();
        self.vectors.clear();
        self.has_vectors = false;
        self.open(false, false);
        self.declare(PARAMS as u32, I64);
    }

    pub fn declare(&mut self, count: u32, ty: Type) {
        self.has_vectors |= ty == V128;
        let local = Use { ty, weight: 0, read: false, assigned: NEVER, is_defined: false, needs_zero: false };
        self.locals.resize(self.locals.len() + count as usize, local);
    }

    /// An index for a constant.
    pub fn vector(&mut self, bytes: [u8; 16]) -> u32 {
        self.vectors.push(bytes);
        self.vectors.len() as u32 - 1
    }

    /// The next instruction.
    #[inline(always)]
    pub fn op(&mut self, op: Op) {
        match op {
            Op::LocalGet(local) => {
                self.count(local);
                let local = &mut self.locals[local as usize];
                local.read = true;
                local.needs_zero |= !local.is_defined;
            }
            Op::LocalSet(index) | Op::LocalTee(index) => {
                self.count(index);
                let local = &mut self.locals[index as usize];
                local.assigned = self.ops.len() as u32 + 1;
                if !local.is_defined {
                    local.is_defined = true;
                    self.defined.push(index);
                }
            }
            Op::Block(_) => self.open(false, false),
            Op::Loop(_) => self.open(true, false),
            Op::If(_) => self.open(false, true),
            Op::Else => {
                let frame = self.frames.last_mut().unwrap();
                frame.reached = true;
                let start = frame.defined;
                self.undefine(start);
            }
            Op::End => self.end(),
            Op::Br(depth) | Op::BrIf(depth) => self.reach(depth),
            Op::BrTable { first, count } => {
                for i in first..=first + count {
                    self.reach(self.targets[i as usize]);
                }
            }
            _ => {}
        }
        self.ops.push(op);
    }

    fn count(&mut self, local: u32) {
        let depth = self.frames.last().map_or(0, |frame| frame.depth);
        let weight = 1 << (3 * depth.min(4));
        self.weights.push((local, weight));
        let local = &mut self.locals[local as usize];
        local.weight = local.weight.saturating_add(weight);
    }

    fn open(&mut self, is_loop: bool, is_if: bool) {
        let depth = self.frames.last().map_or(0, |frame| frame.depth).saturating_add(is_loop.into());
        let (weights, defined) = (self.weights.len(), self.defined.len());
        self.frames.push(Scope { is_loop, is_if, depth, reached: false, weights, defined });
    }

    fn end(&mut self) {
        let frame = self.frames.pop().unwrap();
        // The start of a loop is not a place where paths leave it.
        let merges = frame.is_if || frame.reached && !frame.is_loop;
        if merges {
            self.undefine(frame.defined);
        }
        let leaves = matches!(self.ops.last(), Some(Op::Br(_) | Op::Return | Op::Unreachable));
        if frame.is_if && leaves && !frame.reached {
            // Mostly the way out of the block, if something is not as it was expected. What
            // that uses should not take registers from the rest.
            for (local, weight) in self.weights.drain(frame.weights..) {
                let local = &mut self.locals[local as usize];
                local.weight = local.weight.saturating_sub(weight - 1);
            }
        }
    }

    fn undefine(&mut self, since: usize) {
        for local in self.defined.drain(since..) {
            self.locals[local as usize].is_defined = false;
        }
    }

    fn reach(&mut self, depth: u32) {
        let index = self.frames.len() - 1 - depth as usize;
        self.frames[index].reached = true;
    }
}

/// An entry of the operand stack.
#[derive(Clone, Copy, Debug)]
struct Value {
    place: Place,
    ty: Type,
    /// The upper half of this `i32` is not 0, but undefined.
    dirty: bool,
    range: Range,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Place {
    /// Of floats, the bits.
    Imm(i64),
    /// As that is now.
    Local(u32),
    Reg(Reg),
    Float(FloatReg),
    Slot(u32),
    /// The processor just did a comparison, which the next instruction uses.
    Flags(Cond),
}

/// What is known of a value. For a dirty `i32`, it is of all 64 bits.
#[derive(Clone, Copy, Debug)]
enum Range {
    AtMost(u64),
    /// A parameter, as it was at the start, plus at most this.
    From(usize, u64),
}

const ANY: Range = Range::AtMost(u64::MAX);

impl Range {
    fn max(self) -> u64 {
        match self {
            Range::AtMost(max) => max,
            Range::From(..) => u64::MAX,
        }
    }
}

/// What is known of a local.
#[derive(Clone, Copy)]
struct Known {
    range: Range,
    /// Its lower half plus this is in the guest's memory.
    checked: u64,
}

const NOTHING: Known = Known { range: ANY, checked: 0 };

/// Locals whose homes are in the frame, but that these registers of [`TEMPS`] have
/// too. A register that is in use for something else has none.
type Cache = [Option<u32>; TEMPS.len()];

const EMPTY: Cache = [None; TEMPS.len()];

/// How `Compiler::known` changed.
#[derive(Clone, Copy)]
enum Change {
    Assigned(u32),
    /// With what was there before.
    Checked(u32, u64),
}

/// A `block`, `loop` or `if` that is open, or the function.
struct Open {
    kind: Kind,
    /// Where code goes on after it.
    end: Label,
    result: Option<Type>,
    /// Of the operand stack, at the start.
    height: usize,
    /// Whether anything jumps to `end`.
    reached: bool,
    /// The length of `Compiler::changes`, at the start.
    changes: usize,
}

#[derive(Clone, Copy)]
enum Kind {
    Block,
    /// With its start.
    Loop(Label),
    /// With the start of `else`, until that is seen, and what was in registers when
    /// the code might have gone there.
    If(Option<(Label, Cache)>),
}

/// Keeps its memory between functions.
pub struct Compiler {
    asm: Asm,
    pub scan: Scan,
    /// Where each local is. `None` if nothing reads it.
    homes: Vec<Option<Operand>>,
    /// Where those in registers that calls change are meanwhile.
    saved: Vec<(Reg, u32)>,
    known: Vec<Known>,
    /// How many entries of `stack` are this local.
    copies: Vec<u32>,
    changes: Vec<Change>,
    stack: Vec<Value>,
    /// How many entries of `stack`, from the bottom, are where they can stay while
    /// code branches: constants, and slots.
    settled: usize,
    /// The slot of the first entry.
    stack_slot: u32,
    /// How many slots each entry has: enough for a vector if there are any.
    stride: u32,
    /// How many slots there are.
    slots: u32,
    context: u32,
    free: [bool; TEMPS.len()],
    cache: Cache,
    free_floats: [bool; FLOAT_TEMPS.len()],
    frames: Vec<Open>,
    /// Code that stores a [`Trap`] and returns.
    traps: [Option<Label>; Trap::ALL.len()],
    /// Returns, after a call that trapped.
    leave: Option<Label>,
    /// Goes on in other code, after `Asm::pass`.
    jump: Option<Label>,
    /// How far beyond each base there are accesses that the start checks.
    reach: [u64; BASES],
    memory: u64,
    callee: usize,
    links: Links,
    work: usize,
}

impl Compiler {
    pub fn new(features: Features) -> Self {
        Self {
            asm: Asm::new(features),
            scan: Scan::default(),
            homes: Vec::new(),
            saved: Vec::new(),
            known: Vec::new(),
            copies: Vec::new(),
            changes: Vec::new(),
            stack: Vec::new(),
            settled: 0,
            stack_slot: 0,
            stride: 1,
            slots: 0,
            context: 0,
            free: [true; TEMPS.len()],
            cache: EMPTY,
            free_floats: [true; FLOAT_TEMPS.len()],
            frames: Vec::new(),
            traps: [None; Trap::ALL.len()],
            leave: None,
            jump: None,
            reach: [0; BASES],
            memory: 0,
            callee: 0,
            links: Links { code: 0, first: 0, count: 0, epoch: 0, linked: 0 },
            work: 0,
        }
    }

    pub fn features(&self) -> crate::Features {
        self.asm.features()
    }

    /// Compiles what `scan` saw. Returns the code, and where it starts.
    pub fn compile(&mut self, env: &Env) -> Result<(&[u8], usize), Error> {
        self.asm.clear();
        self.changes.clear();
        self.stack.clear();
        self.frames.clear();
        self.settled = 0;
        self.free = [true; TEMPS.len()];
        self.cache = EMPTY;
        self.free_floats = [true; FLOAT_TEMPS.len()];
        self.traps = [None; Trap::ALL.len()];
        self.leave = None;
        self.jump = None;
        self.reach = [0; BASES];
        self.memory = env.size;
        self.callee = env.call as usize;
        self.links = env.links;
        self.work = 0;
        if self.scan.has_vectors && !self.features().vectors {
            return Err(Error::Unsupported("vectors, on this processor".into()));
        }
        let mut frame = self.place_locals()?;

        let start = self.asm.label();
        self.asm.bind(start);
        self.instructions()?;
        if self.slots as usize > MAX_SLOTS {
            return Err(Error::Unsupported("a function with this many values".into()));
        }
        frame.slots = self.slots;
        frame.memory = env.memory;
        // `access` keeps `reach` within the size.
        frame.limits = self.reach.map(|reach| (reach > 0).then(|| env.size - reach));
        self.finish(&frame);
        let entry = self.asm.len();
        self.asm.enter(&frame, start);
        Ok((self.asm.finish()?, entry))
    }

    /// Gives the locals registers or slots.
    fn place_locals(&mut self) -> Result<Frame<Reg>, Error> {
        let locals = &self.scan.locals;
        // The best of them first.
        let mut best: Vec<(u32, usize)> = Vec::with_capacity(LOCALS.len() + 1);
        for (i, local) in locals.iter().enumerate() {
            let least = if best.len() == LOCALS.len() { best[best.len() - 1].0 } else { 0 };
            if !local.read || local.ty.is_float() || local.weight <= least {
                continue;
            }
            let at = best.partition_point(|(weight, _)| *weight >= local.weight);
            best.insert(at, (local.weight, i));
            best.truncate(LOCALS.len());
        }
        self.context = CALL_SLOTS;
        self.slots = CALL_SLOTS + 1;
        self.homes.clear();
        self.homes.resize(locals.len(), None);
        self.saved.clear();
        let mut frame = Frame {
            slots: 0,
            saved: Vec::new(),
            context: self.context,
            params: [None; PARAMS],
            zero: Vec::new(),
            limits: [None; BASES],
            memory: 0,
        };
        for (reg, (_, local)) in LOCALS.into_iter().zip(&best) {
            self.homes[*local] = Some(Operand::Reg(reg));
            if is_volatile(reg) {
                self.saved.push((reg, self.slots));
                self.slots += 1;
            } else {
                frame.saved.push(reg);
            }
        }
        for (i, local) in locals.iter().enumerate() {
            let home = &mut self.homes[i];
            if local.read && home.is_none() {
                let size = if local.ty == V128 { 2 } else { 1 };
                self.slots = self.slots.next_multiple_of(size);
                *home = Some(Operand::Slot(self.slots));
                self.slots += size;
            }
            let Some(home) = home else { continue };
            if i < PARAMS {
                frame.params[i] = Some(*home);
            } else if local.needs_zero {
                frame.zero.push(*home);
                if let (V128, Operand::Slot(slot)) = (local.ty, *home) {
                    frame.zero.push(Operand::Slot(slot + 1));
                }
            }
        }
        if self.slots as usize > MAX_SLOTS {
            return Err(Error::Unsupported("a function with this many locals".into()));
        }
        self.stride = if self.scan.has_vectors { 2 } else { 1 };
        self.stack_slot = self.slots.next_multiple_of(self.stride);
        self.known.clear();
        self.known.resize(locals.len(), NOTHING);
        for (i, known) in self.known[..BASES].iter_mut().enumerate() {
            known.range = Range::From(i, 0);
        }
        self.copies.clear();
        self.copies.resize(locals.len(), 0);
        Ok(frame)
    }

    fn instructions(&mut self) -> Result<(), Error> {
        self.open(Kind::Block, Some(I64));
        // Code after a jump is skipped, up to the end of its frame.
        let mut live = true;
        let mut skipped = 0u32;
        for i in 0..self.scan.ops.len() {
            let op = self.scan.ops[i];
            if live {
                live = self.instruction(op, self.scan.ops.get(i + 1).copied(), i as u32 + 1)?;
                if self.work > MAX_WORK {
                    return Err(Error::Unsupported("a function this complex".into()));
                }
                continue;
            }
            match op {
                Op::Block(_) | Op::Loop(_) | Op::If(_) => skipped += 1,
                Op::End if skipped > 0 => skipped -= 1,
                Op::End => live = self.end(false),
                Op::Else if skipped == 0 => live = self.otherwise(false),
                _ => {}
            }
        }
        Ok(())
    }

    /// The code at the end of the function, and after that.
    fn finish(&mut self, frame: &Frame<Reg>) {
        self.asm.leave(frame);
        if let Some(jump) = self.jump {
            self.asm.bind(jump);
            self.asm.jump_to_code(frame);
        }
        let leave = match self.leave {
            Some(leave) => leave,
            None if self.traps.iter().any(Option::is_some) => self.asm.label(),
            None => return,
        };
        for (trap, label) in Trap::ALL.into_iter().zip(self.traps) {
            let Some(label) = label else { continue };
            self.asm.bind(label);
            self.asm.trap(trap, self.context);
            self.asm.jump(leave);
        }
        self.asm.bind(leave);
        self.asm.mov(TEMPS[0], Operand::Imm(0));
        self.asm.leave(frame);
    }

    // The stack.

    fn push(&mut self, value: Value) {
        if let Place::Local(local) = value.place {
            self.copies[local as usize] += 1;
        }
        self.stack.push(value);
    }

    fn push_reg(&mut self, to: Target, ty: Type, dirty: bool, range: Range) {
        let place = match to.local {
            Some(local) => Place::Local(local),
            None => Place::Reg(to.reg),
        };
        self.push(Value { place, ty, dirty, range });
    }

    /// The value's register stays in use until `release`.
    fn pop(&mut self) -> Value {
        let value = self.stack.pop().unwrap();
        self.settled = self.settled.min(self.stack.len());
        if let Place::Local(local) = value.place {
            self.copies[local as usize] -= 1;
        }
        value
    }

    fn pop2(&mut self) -> (Value, Value) {
        let y = self.pop();
        (self.pop(), y)
    }

    fn release(&mut self, value: &Value) {
        match value.place {
            Place::Reg(reg) => self.free[temp(reg)] = true,
            Place::Float(reg) => self.release_float(reg),
            _ => {}
        }
    }

    fn truncate(&mut self, height: usize) {
        while self.stack.len() > height {
            let value = self.pop();
            self.release(&value);
        }
    }

    fn operand(&self, value: &Value) -> Operand {
        match value.place {
            Place::Imm(imm) => Operand::Imm(imm),
            Place::Local(local) => match self.cache.iter().position(|cached| *cached == Some(local)) {
                Some(i) => Operand::Reg(TEMPS[i]),
                // Nothing was pushed that could not be read.
                None => self.homes[local as usize].unwrap(),
            },
            Place::Reg(reg) => Operand::Reg(reg),
            Place::Slot(slot) => Operand::Slot(slot),
            Place::Float(_) | Place::Flags(_) => unreachable!("not an integer"),
        }
    }

    /// Writes this entry of the stack to its slot. Does not change flags.
    fn spill(&mut self, index: usize) {
        let value = self.stack[index];
        let slot = self.stack_slot + index as u32 * self.stride;
        self.slots = self.slots.max(slot + self.stride);
        match value.place {
            Place::Float(reg) => self.store_float(value.ty, slot, reg),
            Place::Local(local) => {
                self.copies[local as usize] -= 1;
                match self.operand(&value) {
                    Operand::Slot(from) if value.ty == V128 => self.asm.vector_copy_slot(slot, from),
                    from => self.asm.store_slot(slot, from),
                }
            }
            _ => self.asm.store_slot(slot, self.operand(&value)),
        }
        self.release(&value);
        self.stack[index].place = Place::Slot(slot);
    }

    /// Writes all to slots that code after a branch could find somewhere else. Does
    /// not change flags.
    fn settle(&mut self) {
        for i in self.settled..self.stack.len() {
            match self.stack[i].place {
                Place::Imm(_) | Place::Slot(_) => {}
                Place::Local(local) if self.scan.locals[local as usize].assigned == NEVER => {}
                _ => self.spill(i),
            }
        }
        self.settled = self.stack.len();
    }

    /// Before an assignment to the local. Does not change flags.
    fn preserve(&mut self, local: u32) {
        let mut i = self.stack.len();
        while self.copies[local as usize] > 0 {
            i -= 1;
            self.work += 1;
            if self.stack[i].place == Place::Local(local) {
                self.spill(i);
            }
        }
    }

    /// A free register. Does not change flags.
    fn alloc(&mut self) -> Reg {
        let empty = (0..TEMPS.len()).find(|i| self.free[*i] && self.cache[*i].is_none());
        let i = match empty.or_else(|| self.free.iter().position(|free| *free)) {
            Some(i) => i,
            None => {
                let used = |v: &Value| matches!(v.place, Place::Reg(_));
                self.work += self.stack.len() - self.settled;
                let first = self.settled + self.stack[self.settled..].iter().position(used).unwrap();
                self.spill(first);
                self.free.iter().position(|free| *free).unwrap()
            }
        };
        self.free[i] = false;
        self.cache[i] = None;
        TEMPS[i]
    }

    /// From now on, the register has what is in the home of this local.
    fn remember(&mut self, reg: Reg, local: u32) {
        self.cache[temp(reg)] = Some(local);
    }

    fn forget_register(&mut self, local: u32) {
        for cached in &mut self.cache {
            if *cached == Some(local) {
                *cached = None;
            }
        }
    }

    fn alloc_float(&mut self) -> FloatReg {
        let i = match self.free_floats.iter().position(|free| *free) {
            Some(i) => i,
            None => {
                let used = |v: &Value| matches!(v.place, Place::Float(_));
                self.work += self.stack.len() - self.settled;
                let first = self.settled + self.stack[self.settled..].iter().position(used).unwrap();
                self.spill(first);
                self.free_floats.iter().position(|free| *free).unwrap()
            }
        };
        self.free_floats[i] = false;
        FLOAT_TEMPS[i]
    }

    /// Where to put the result of an instruction with these operands, which are not
    /// used after that. If the next one assigns it to a local, that is the place.
    /// Does not change flags.
    fn target(&mut self, operands: &[Value], next: Option<Op>) -> Target {
        for value in operands {
            self.release(value);
        }
        if let Some(Op::LocalSet(local) | Op::LocalTee(local)) = next
            && let Some(Operand::Reg(reg)) = self.homes[local as usize]
        {
            self.preserve(local);
            return Target { reg, local: Some(local) };
        }
        for value in operands {
            // Unless it is a copy of a local, which may be of use again.
            if let Place::Reg(reg) = value.place
                && self.cache[temp(reg)].is_none()
            {
                self.free[temp(reg)] = false;
                return Target { reg, local: None };
            }
        }
        Target { reg: self.alloc(), local: None }
    }

    /// Puts the value in a register, if it is not in one. The register must not be
    /// changed, and the value has to be released after its use. Does not change flags.
    fn in_reg(&mut self, value: &mut Value) -> Reg {
        let reg = match self.operand(value) {
            Operand::Reg(reg) => reg,
            operand => {
                let reg = self.alloc();
                self.asm.mov(reg, operand);
                if let Place::Local(local) = value.place {
                    self.remember(reg, local);
                }
                reg
            }
        };
        if let Some(i) = TEMPS.iter().position(|r| *r == reg) {
            self.free[i] = false;
            value.place = Place::Reg(reg);
        }
        reg
    }

    /// The same for a float. It has to be released.
    fn in_float(&mut self, value: &Value) -> FloatReg {
        if let Place::Float(reg) = value.place {
            return reg;
        }
        let reg = self.alloc_float();
        match self.operand(value) {
            Operand::Slot(slot) => self.load_float(value.ty, reg, slot),
            operand => self.asm.float_from_bits(reg, operand),
        }
        self.release(value);
        reg
    }

    /// From a slot.
    fn load_float(&mut self, ty: Type, to: FloatReg, slot: u32) {
        match ty {
            V128 => self.asm.vector_load_slot(to, slot),
            _ => self.asm.float_load_slot(to, slot),
        }
    }

    fn store_float(&mut self, ty: Type, slot: u32, from: FloatReg) {
        match ty {
            V128 => self.asm.vector_store_slot(slot, from),
            _ => self.asm.float_store_slot(slot, from),
        }
    }

    fn move_float(&mut self, ty: Type, to: FloatReg, from: FloatReg) {
        match ty {
            V128 => self.asm.vector_mov(to, from),
            _ => self.asm.float_mov(to, from),
        }
    }

    fn release_float(&mut self, reg: FloatReg) {
        self.free_floats[FLOAT_TEMPS.iter().position(|r| *r == reg).unwrap()] = true;
    }

    fn push_float(&mut self, reg: FloatReg, ty: Type) {
        self.push(Value { place: Place::Float(reg), ty, dirty: false, range: ANY });
    }

    // Locals.

    /// Paths meet, all of which went through the point where `changes` had this
    /// length: only what was known there, and did not change, is known still.
    fn forget(&mut self, since: usize) {
        for change in self.changes.drain(since..) {
            match change {
                Change::Assigned(local) => self.known[local as usize] = NOTHING,
                // Of several, the least was the first, unless there is less by now.
                Change::Checked(local, before) => {
                    let checked = &mut self.known[local as usize].checked;
                    *checked = before.min(*checked);
                }
            }
        }
    }

    /// At the start of a loop, forgets what is not true for all of its turns.
    fn forget_assigned_after(&mut self, index: u32) {
        self.work += self.changes.len();
        for i in 0..self.changes.len() + BASES {
            let local = match self.changes.get(i) {
                Some(Change::Assigned(local) | Change::Checked(local, _)) => *local as usize,
                None => i - self.changes.len(),
            };
            if self.scan.locals[local].assigned > index {
                self.known[local] = NOTHING;
            }
        }
    }

    fn set_local(&mut self, local: u32, tee: bool) {
        let mut value = self.pop();
        let i = local as usize;
        self.preserve(local);
        let ty = self.scan.locals[i].ty;
        value.ty = ty;
        let Some(home) = self.homes[i] else {
            if tee {
                self.push(value);
            } else {
                self.release(&value);
            }
            return;
        };
        if value.dirty {
            value.dirty = false;
            value.range = Range::AtMost(U32_MAX);
            let from = self.operand(&value);
            let to = match (home, value.place) {
                (Operand::Reg(to), _) => {
                    self.release(&value);
                    value.place = Place::Local(local);
                    to
                }
                (_, Place::Reg(to)) => to,
                _ => {
                    let to = self.alloc();
                    value.place = Place::Reg(to);
                    to
                }
            };
            self.asm.zero_extend(to, from);
        }
        if ty == V128 && value.place != Place::Local(local) {
            value.place = Place::Float(self.in_float(&value));
        }
        match (home, value.place) {
            (_, Place::Local(from)) if from == local => {}
            (Operand::Slot(slot), Place::Float(reg)) => {
                self.forget_register(local);
                self.store_float(ty, slot, reg);
            }
            (Operand::Slot(slot), Place::Imm(_)) => {
                self.forget_register(local);
                self.asm.store_slot(slot, self.operand(&value));
            }
            (Operand::Slot(slot), _) => {
                let reg = self.in_reg(&mut value);
                self.forget_register(local);
                self.asm.store_slot(slot, Operand::Reg(reg));
                if TEMPS.contains(&reg) {
                    self.remember(reg, local);
                    if tee {
                        self.release(&value);
                        value.place = Place::Local(local);
                    }
                }
            }
            (Operand::Reg(to), Place::Float(from)) => self.asm.float_to_bits(ty.width(), to, from),
            (Operand::Reg(to), _) => self.asm.mov(to, self.operand(&value)),
            (Operand::Imm(_), _) => unreachable!("not a home"),
        }
        self.changes.push(Change::Assigned(local));
        self.known[i] = Known { range: value.range, checked: 0 };
        if !tee {
            return self.release(&value);
        }
        if matches!(home, Operand::Reg(_)) {
            self.release(&value);
            value.place = Place::Local(local);
        }
        self.push(value);
    }

    // Control flow.

    fn open(&mut self, kind: Kind, result: Option<Type>) {
        let end = self.asm.label();
        self.frames.push(Open {
            kind,
            end,
            result,
            height: self.stack.len(),
            reached: false,
            changes: self.changes.len(),
        });
    }

    /// Puts the value where a block has its result. Does not change flags.
    fn move_result(&mut self, value: &Value) {
        if value.ty.is_float() {
            match value.place {
                Place::Float(reg) => self.move_float(value.ty, FLOAT_TEMPS[0], reg),
                _ => match self.operand(value) {
                    Operand::Slot(slot) => self.load_float(value.ty, FLOAT_TEMPS[0], slot),
                    operand => self.asm.float_from_bits(FLOAT_TEMPS[0], operand),
                },
            }
        } else if value.dirty {
            self.asm.zero_extend(TEMPS[0], self.operand(value));
        } else {
            self.asm.mov(TEMPS[0], self.operand(value));
        }
    }

    fn fall_to_end(&mut self) {
        if self.frames.last().unwrap().result.is_some() {
            let value = self.pop();
            self.move_result(&value);
            self.release(&value);
        }
    }

    /// `else`. Returns whether the code that follows can be reached, like the other
    /// methods for control flow.
    fn otherwise(&mut self, live: bool) -> bool {
        let end = self.frames.last().unwrap().end;
        if live {
            self.fall_to_end();
            self.asm.jump(end);
        }
        let frame = self.frames.last_mut().unwrap();
        frame.reached |= live;
        let (height, changes) = (frame.height, frame.changes);
        let Kind::If(otherwise) = &mut frame.kind else { unreachable!("`else` without `if`") };
        let (otherwise, cache) = otherwise.take().unwrap();
        self.truncate(height);
        self.forget(changes);
        self.cache = cache;
        self.asm.bind(otherwise);
        true
    }

    fn end(&mut self, live: bool) -> bool {
        let frame = self.frames.last().unwrap();
        let is_function = self.frames.len() == 1;
        let merges = frame.reached || is_function || matches!(frame.kind, Kind::If(_));
        if live && merges {
            self.fall_to_end();
        }
        let frame = self.frames.pop().unwrap();
        if !merges {
            // The result stays where it is.
            if !live {
                self.truncate(frame.height);
            }
            return live;
        }
        self.truncate(frame.height);
        self.forget(frame.changes);
        let entered = live || frame.reached;
        self.cache = EMPTY;
        let otherwise = if let Kind::If(Some((otherwise, cache))) = frame.kind {
            self.asm.bind(otherwise);
            if !entered {
                // All that gets here comes from the start.
                self.cache = cache;
            }
            true
        } else {
            false
        };
        self.asm.bind(frame.end);
        let live = entered || otherwise;
        if live
            && !is_function
            && let Some(ty) = frame.result
        {
            // All registers are free: what is below is in slots.
            if ty.is_float() {
                self.free_floats[0] = false;
                self.push_float(FLOAT_TEMPS[0], ty);
            } else {
                self.free[0] = false;
                let max = if ty == I32 { U32_MAX } else { u64::MAX };
                self.push_reg(Target { reg: TEMPS[0], local: None }, ty, false, Range::AtMost(max));
            }
        }
        live
    }

    /// Of `br` and its like, and the type of what it takes.
    fn branch_target(&mut self, depth: u32) -> (Label, Option<Type>) {
        let index = self.frames.len() - 1 - depth as usize;
        let frame = &mut self.frames[index];
        if let Kind::Loop(start) = frame.kind {
            return (start, None);
        }
        frame.reached = true;
        (frame.end, frame.result)
    }

    /// `br`.
    fn branch(&mut self, depth: u32) {
        let (target, result) = self.branch_target(depth);
        if result.is_some() {
            let value = self.pop();
            self.move_result(&value);
            self.release(&value);
        }
        self.asm.jump(target);
    }

    fn branch_table(&mut self, first: usize, count: usize) {
        let mut labels = Vec::with_capacity(count);
        for i in first..first + count {
            labels.push(self.branch_target(self.scan.targets[i]).0);
        }
        let (default, result) = self.branch_target(self.scan.targets[first + count]);
        if result.is_some() {
            // So that the index is not where the result goes.
            self.settle();
            self.cache = EMPTY;
        }
        let index = self.pop();
        if result.is_some() {
            let value = self.pop();
            self.move_result(&value);
            self.release(&value);
        }
        self.release(&index);
        self.asm.jump_table(self.operand(&index), labels, default);
    }

    fn trap(&mut self, trap: Trap) -> Label {
        *self.traps[trap as usize - 1].get_or_insert_with(|| self.asm.label())
    }

    /// Pops an `i32`, and sets the flags so that this condition holds if it is not 0.
    fn condition(&mut self) -> Cond {
        let value = self.pop();
        if let Place::Flags(cond) = value.place {
            return cond;
        }
        self.release(&value);
        self.asm.compare(W32, self.operand(&value), Operand::Imm(0));
        Cond::Ne
    }

    /// The flags have an `i32`.
    fn push_flags(&mut self, cond: Cond, next: Option<Op>) {
        let range = Range::AtMost(1);
        match next {
            Some(Op::If(_) | Op::BrIf(_) | Op::IsZero(I32) | Op::Select) => {
                self.push(Value { place: Place::Flags(cond), ty: I32, dirty: false, range });
            }
            _ => {
                let to = self.target(&[], next);
                self.asm.set(cond, to.reg);
                self.push_reg(to, I32, false, range);
            }
        }
    }

    fn call(&mut self) {
        // The index is on top, as an operand of its own.
        self.settle();
        self.cache = EMPTY;
        for (reg, slot) in &self.saved {
            self.asm.store_slot(*slot, Operand::Reg(*reg));
        }
        let first = self.stack.len() - 1 - PARAMS;
        let args = [PARAMS, 0, 1, 2, 3].map(|i| self.saved_operand(first + i));
        let leave = *self.leave.get_or_insert_with(|| self.asm.label());
        self.asm.call(self.callee, self.context, args, leave);
        for (reg, slot) in &self.saved {
            self.asm.mov(*reg, Operand::Slot(*slot));
        }
        self.truncate(first);
        let to = self.alloc();
        self.asm.mov(to, Operand::Reg(self.asm.call_result()));
        self.push_reg(Target { reg: to, local: None }, I64, false, ANY);
    }

    /// The operand on the settled stack, where it is after `saved` was saved.
    fn saved_operand(&self, index: usize) -> Operand {
        let operand = self.operand(&self.stack[index]);
        let saved = self.saved.iter().find(|(reg, _)| operand == Operand::Reg(*reg));
        saved.map_or(operand, |(_, slot)| Operand::Slot(*slot))
    }

    /// Goes on in other compiled code, without coming back, or calls the function if it
    /// is something else. So a chain of blocks takes no more of the stack than one.
    fn tail_call(&mut self) {
        self.settle();
        self.cache = EMPTY;
        let index = self.stack.len() - 1;
        let call = self.asm.label();
        self.asm.find_code(self.operand(&self.stack[index]), self.links, call);
        for (reg, slot) in &self.saved {
            if self.stack[index - PARAMS..index].iter().any(|v| self.operand(v) == Operand::Reg(*reg)) {
                self.asm.store_slot(*slot, Operand::Reg(*reg));
            }
        }
        let args = [0, 1, 2, 3].map(|i| self.saved_operand(index - PARAMS + i));
        let jump = *self.jump.get_or_insert_with(|| self.asm.label());
        self.asm.pass(args);
        self.asm.jump(jump);
        self.asm.bind(call);
        self.call();
        self.branch(self.frames.len() as u32 - 1);
    }

    // Memory.

    /// Pops the address of an `n` byte access, checks it, and puts it in a register.
    /// The value, if it has one, has to be released after the access.
    fn access(&mut self, offset: u32, n: u64) -> (Address<Reg>, Value) {
        let mut address = self.pop();
        let offset = u64::from(offset);
        // Both are below 4 GiB.
        let beyond = offset + n;
        let known = match address.place {
            Place::Local(local) => self.known[local as usize].checked,
            _ => 0,
        };
        if let Range::From(base, distance) = address.range
            && let Some(reach) = distance.checked_add(beyond)
            && reach <= self.memory
        {
            // The start checks that base + reach <= size. So all 64 bits are below 4 GiB,
            // and wrapping did not change them.
            self.reach[base] = self.reach[base].max(reach);
            address.dirty = false;
            address.range = Range::AtMost(U32_MAX);
        } else {
            let max = address.range.max().min(U32_MAX);
            let place = address.place;
            if address.dirty {
                let from = self.operand(&address);
                self.release(&address);
                let to = match address.place {
                    Place::Reg(_) => self.target(&[address], None).reg,
                    _ => self.alloc(),
                };
                self.asm.zero_extend(to, from);
                address = Value { place: Place::Reg(to), ty: I64, dirty: false, range: Range::AtMost(max) };
            }
            let Some(last) = self.memory.checked_sub(beyond) else {
                let trap = self.trap(Trap::OutOfBounds);
                self.asm.jump(trap);
                // What follows does not run.
                return (Address { base: None, offset: 0 }, address);
            };
            if max > last && known < beyond {
                let reg = self.in_reg(&mut address);
                self.asm.compare(W64, Operand::Reg(reg), Operand::Imm(last as i64));
                let trap = self.trap(Trap::OutOfBounds);
                self.asm.jump_if(Cond::GtU, trap);
                if let Place::Local(local) = place {
                    self.changes.push(Change::Checked(local, known));
                    self.known[local as usize].checked = beyond;
                }
            }
        }
        if let Place::Imm(imm) = address.place {
            // Otherwise the check put it in a register.
            return (Address { base: None, offset: offset + imm as u64 }, address);
        }
        let reg = self.in_reg(&mut address);
        (Address { base: Some(reg), offset }, address)
    }

    fn load(&mut self, offset: u32, size: Size, signed: bool, ty: Type, next: Option<Op>) {
        let (from, address) = self.access(offset, size.bytes());
        if ty.is_float() {
            self.release(&address);
            let to = self.alloc_float();
            match ty {
                V128 => self.asm.vector_load(to, from),
                _ => self.asm.float_load(ty.width(), to, from),
            }
            return self.push_float(to, ty);
        }
        let to = self.target(&[address], next);
        self.asm.load(size, signed, ty.width(), to.reg, from);
        let max = match (size, signed, ty) {
            (Size::B1, false, _) => 0xff,
            (Size::B2, false, _) => 0xffff,
            (Size::B4, false, _) | (_, _, I32) => U32_MAX,
            _ => u64::MAX,
        };
        self.push_reg(to, ty, false, Range::AtMost(max));
    }

    fn store(&mut self, offset: u32, size: Size) {
        let mut value = self.pop();
        // It is not on the stack any more, so nothing would write it to a slot.
        if value.ty.is_float() && !matches!(value.place, Place::Float(_)) {
            value.place = Place::Float(self.in_float(&value));
        }
        let (to, address) = self.access(offset, size.bytes());
        match value.place {
            Place::Float(from) if value.ty == V128 => self.asm.vector_store(from, to),
            Place::Float(from) => self.asm.float_store(value.ty.width(), from, to),
            _ => self.asm.store(size, self.operand(&value), to),
        }
        self.release(&address);
        self.release(&value);
    }

    /// Like `access`, for atomic ones. They have to be aligned: otherwise some processors
    /// would trap for us.
    fn atomic_access(&mut self, offset: u32, size: Size) -> (Address<Reg>, Value) {
        let (address, value) = self.access(offset, size.bytes());
        if size != Size::B1 {
            let trap = self.trap(Trap::OutOfBounds);
            self.asm.jump_if_unaligned(size, address, trap);
        }
        (address, value)
    }

    fn atomic_load(&mut self, offset: u32, size: Size, ty: Type, next: Option<Op>) {
        let (from, address) = self.atomic_access(offset, size);
        let to = self.target(&[address], next);
        self.asm.atomic_load(size, to.reg, from);
        self.push_reg(to, ty, false, Self::range_of(size));
    }

    fn atomic_store(&mut self, offset: u32, size: Size) {
        let value = self.pop();
        let (to, address) = self.atomic_access(offset, size);
        self.asm.atomic_store(size, self.operand(&value), to);
        self.release(&address);
        self.release(&value);
    }

    fn atomic_change(&mut self, op: AtomicOp, offset: u32, size: Size, ty: Type, next: Option<Op>) {
        let mut operand = self.pop();
        self.in_reg(&mut operand);
        let (at, address) = self.atomic_access(offset, size);
        let scratch = self.alloc();
        self.free[temp(scratch)] = true;
        let to = self.target(&[address, operand], next);
        let Operand::Reg(operand) = self.operand(&operand) else { unreachable!("it was in one") };
        self.asm.atomic_change(op, size, to.reg, operand, at, scratch);
        self.push_reg(to, ty, false, Self::range_of(size));
    }

    fn atomic_exchange(&mut self, offset: u32, size: Size, ty: Type, next: Option<Op>) {
        let (mut expected, mut new) = self.pop2();
        if expected.dirty {
            let from = self.operand(&expected);
            self.release(&expected);
            let to = self.alloc();
            self.asm.zero_extend(to, from);
            expected = Value { place: Place::Reg(to), dirty: false, ..expected };
        }
        self.in_reg(&mut expected);
        self.in_reg(&mut new);
        let (at, address) = self.atomic_access(offset, size);
        let scratch = self.alloc();
        self.free[temp(scratch)] = true;
        let to = self.target(&[address, expected, new], next);
        let [expected, new] = [expected, new].map(|value| match self.operand(&value) {
            Operand::Reg(reg) => reg,
            _ => unreachable!("it was in one"),
        });
        self.asm.atomic_exchange(size, to.reg, [expected, new], at, scratch);
        self.push_reg(to, ty, false, Self::range_of(size));
    }

    /// Of an integer of this size, without a sign.
    fn range_of(size: Size) -> Range {
        Range::AtMost(u64::MAX >> (64 - 8 * size.bytes()))
    }

    // Integers.

    fn max_of(ty: Type) -> u64 {
        if ty == I32 { U32_MAX } else { u64::MAX }
    }

    fn alu(&mut self, op: Alu, ty: Type, next: Option<Op>) {
        let (x, y) = self.pop2();
        let range = match (op, x.range, y.range) {
            (Alu::Add, Range::From(base, distance), Range::AtMost(max))
            | (Alu::Add, Range::AtMost(max), Range::From(base, distance))
                if ty == I64 =>
            {
                distance.checked_add(max).map_or(ANY, |distance| Range::From(base, distance))
            }
            (Alu::Add, Range::AtMost(a), Range::AtMost(b)) => Range::AtMost(a.saturating_add(b)),
            // Also if one is dirty: the other one is smaller then.
            (Alu::And, x, y) => Range::AtMost(x.max().min(y.max())),
            _ => ANY,
        };
        let range = match range {
            Range::AtMost(max) if max > Self::max_of(ty) => Range::AtMost(Self::max_of(ty)),
            range => range,
        };
        let to = self.target(&[x, y], next);
        self.asm.alu(op, ty.width(), to.reg, self.operand(&x), self.operand(&y));
        self.push_reg(to, ty, false, range);
    }

    fn shift(&mut self, op: Shift, ty: Type, next: Option<Op>) {
        let (x, count) = self.pop2();
        let max = match (op, count.place) {
            (Shift::RightUnsigned, Place::Imm(count)) => {
                Self::max_of(ty) >> (count as u32 & (ty.width().bits() - 1))
            }
            _ => Self::max_of(ty),
        };
        let to = self.target(&[x, count], next);
        self.asm.shift(op, ty.width(), to.reg, self.operand(&x), self.operand(&count));
        self.push_reg(to, ty, false, Range::AtMost(max));
    }

    fn divide(&mut self, ty: Type, signed: bool, remainder: bool, next: Option<Op>) {
        let (x, y) = self.pop2();
        let zero = self.trap(Trap::DivideByZero);
        let overflow = if signed && !remainder { self.trap(Trap::Overflow) } else { zero };
        let to = self.target(&[x, y], next);
        let (x, y) = (self.operand(&x), self.operand(&y));
        self.asm.divide(ty.width(), signed, remainder, to.reg, x, y, zero, overflow);
        self.push_reg(to, ty, false, Range::AtMost(Self::max_of(ty)));
    }

    fn compare(&mut self, cond: Cond, ty: Type, next: Option<Op>) {
        let (x, y) = self.pop2();
        self.release(&x);
        self.release(&y);
        self.asm.compare(ty.width(), self.operand(&x), self.operand(&y));
        self.push_flags(cond, next);
    }

    fn is_zero(&mut self, ty: Type, next: Option<Op>) {
        let cond = if ty == I32 {
            self.condition().negate()
        } else {
            let x = self.pop();
            self.release(&x);
            self.asm.compare(W64, self.operand(&x), Operand::Imm(0));
            Cond::Eq
        };
        self.push_flags(cond, next);
    }

    fn count(&mut self, what: Count, ty: Type, next: Option<Op>) -> Result<(), Error> {
        let x = self.pop();
        let to = self.target(&[x], next);
        let from = self.operand(&x);
        match what {
            Count::Leading => self.asm.leading_zeros(ty.width(), to.reg, from),
            Count::Trailing => self.asm.trailing_zeros(ty.width(), to.reg, from),
            Count::Ones => self.asm.count_ones(ty.width(), to.reg, from)?,
        }
        self.push_reg(to, ty, false, Range::AtMost(64));
        Ok(())
    }

    fn sign_extend(&mut self, bits: u32, ty: Type, next: Option<Op>) {
        let x = self.pop();
        let to = self.target(&[x], next);
        self.asm.sign_extend(ty.width(), bits, to.reg, self.operand(&x));
        self.push_reg(to, ty, false, Range::AtMost(Self::max_of(ty)));
    }

    fn wrap(&mut self) {
        let mut x = self.pop();
        x.ty = I32;
        match &mut x.place {
            Place::Imm(imm) => {
                *imm = i64::from(*imm as u32);
                x.range = Range::AtMost(*imm as u64);
            }
            // The next instruction decides whether the upper half matters.
            _ => x.dirty = x.range.max() > U32_MAX,
        }
        self.push(x);
    }

    fn zero_extend(&mut self, next: Option<Op>) {
        let mut x = self.pop();
        if x.dirty {
            let to = self.target(&[x], next);
            self.asm.zero_extend(to.reg, self.operand(&x));
            return self.push_reg(to, I64, false, Range::AtMost(U32_MAX));
        }
        x.ty = I64;
        self.push(x);
    }

    fn select(&mut self, next: Option<Op>) {
        let condition = self.pop();
        let (x, y) = self.pop2();
        if x.ty.is_float() {
            let (to, other) = (self.in_float(&x), self.in_float(&y));
            self.push(condition);
            let cond = self.condition();
            let done = self.asm.label();
            self.asm.jump_if(cond, done);
            self.move_float(x.ty, to, other);
            self.asm.bind(done);
            self.release_float(other);
            return self.push_float(to, x.ty);
        }
        self.push(condition);
        let cond = self.condition();
        let to = self.target(&[x, y], next);
        self.asm.select(cond, to.reg, self.operand(&x), self.operand(&y));
        let max = x.range.max().max(y.range.max());
        self.push_reg(to, x.ty, x.dirty || y.dirty, Range::AtMost(max));
    }

    // Floats.

    fn float_binary(&mut self, op: FloatBinary, ty: Type) {
        let (x, y) = self.pop2();
        let (x, y) = (self.in_float(&x), self.in_float(&y));
        self.asm.float_binary(op, ty.width(), x, x, y);
        self.release_float(y);
        self.push_float(x, ty);
    }

    fn float_unary(&mut self, op: FloatUnary, ty: Type) -> Result<(), Error> {
        let x = self.pop();
        let x = self.in_float(&x);
        self.asm.float_unary(op, ty.width(), x, x)?;
        self.push_float(x, ty);
        Ok(())
    }

    fn float_compare(&mut self, cond: FloatCond, ty: Type, next: Option<Op>) {
        let (x, y) = self.pop2();
        let (x, y) = (self.in_float(&x), self.in_float(&y));
        let to = self.target(&[], next);
        self.asm.float_compare(cond, ty.width(), to.reg, x, y);
        self.release_float(x);
        self.release_float(y);
        self.push_reg(to, I32, false, Range::AtMost(1));
    }

    fn float_convert(&mut self, ty: Type) {
        let x = self.pop();
        let x = self.in_float(&x);
        self.asm.float_convert(ty.width(), x, x);
        self.push_float(x, ty);
    }

    fn float_from_int(&mut self, ty: Type, int: Type, signed: bool) {
        let x = self.pop();
        let to = self.alloc_float();
        self.asm.float_from_int(ty.width(), to, int.width(), signed, self.operand(&x));
        self.release(&x);
        self.push_float(to, ty);
    }

    /// Traps if the value on top does not fit in the type of integers.
    fn check_float(&mut self, ty: Type, int: Type, signed: bool) {
        let mut value = self.pop();
        let x = self.in_float(&value);
        let bits = int.width().bits() as i32;
        let (least, end) =
            if signed { (-(2f64.powi(bits - 1)), 2f64.powi(bits - 1)) } else { (0.0, 2f64.powi(bits)) };
        // What is closer to the least integer than to the next one is cut off, too. If the
        // type cannot tell that one apart, there is nothing in between.
        let below = least - 1.0;
        let is_exact = below != least && (ty == Type::F64 || f64::from(below as f32) == below);
        let lower = if is_exact { (FloatCond::Gt, below) } else { (FloatCond::Ge, least) };
        let trap = self.trap(Trap::Overflow);
        let (bound, flag) = (self.alloc_float(), self.alloc());
        // Neither holds for what is not a number.
        for (cond, limit) in [lower, (FloatCond::Lt, end)] {
            let limit =
                if ty == Type::F64 { limit.to_bits() as i64 } else { (limit as f32).to_bits().into() };
            self.asm.float_from_bits(bound, Operand::Imm(limit));
            self.asm.float_compare(cond, ty.width(), flag, x, bound);
            self.asm.compare(W32, Operand::Reg(flag), Operand::Imm(0));
            self.asm.jump_if(Cond::Eq, trap);
        }
        self.release_float(bound);
        self.free[temp(flag)] = true;
        value.place = Place::Float(x);
        self.push(value);
    }

    fn float_to_int(&mut self, ty: Type, int: Type, signed: bool, next: Option<Op>) {
        let x = self.pop();
        let x = self.in_float(&x);
        let to = self.target(&[], next);
        self.asm.float_to_int(ty.width(), x, int.width(), signed, to.reg);
        self.release_float(x);
        self.push_reg(to, int, false, Range::AtMost(Self::max_of(int)));
    }

    /// The same bits as another type.
    fn reinterpret(&mut self, ty: Type, next: Option<Op>) {
        let mut x = self.pop();
        if let Place::Float(from) = x.place {
            let to = self.target(&[], next);
            self.asm.float_to_bits(ty.width(), to.reg, from);
            self.release_float(from);
            return self.push_reg(to, ty, false, Range::AtMost(Self::max_of(ty)));
        }
        x.ty = ty;
        // Of a float in a slot, the upper half is not 0.
        x.dirty = ty == I32 && !matches!(x.place, Place::Imm(_));
        x.range = match x.place {
            Place::Imm(imm) => Range::AtMost(imm as u64),
            _ => ANY,
        };
        self.push(x);
    }

    // Vectors.

    /// Goes to the register of the first operand, which the assembler changes.
    fn vector_unary(&mut self, op: VectorUnary) {
        let x = self.pop();
        let x = self.in_float(&x);
        self.asm.vector_unary(op, x);
        self.push_float(x, V128);
    }

    fn vector_binary(&mut self, op: VectorBinary) {
        let (x, y) = self.pop2();
        let (x, y) = (self.in_float(&x), self.in_float(&y));
        self.asm.vector_binary(op, x, y);
        self.release_float(y);
        self.push_float(x, V128);
    }

    fn vector_ternary(&mut self, op: VectorTernary) -> Result<(), Error> {
        let z = self.pop();
        let (x, y) = self.pop2();
        let [x, y, z] = [x, y, z].map(|value| self.in_float(&value));
        self.asm.vector_ternary(op, x, y, z)?;
        self.release_float(y);
        self.release_float(z);
        self.push_float(x, V128);
        Ok(())
    }

    fn shuffle(&mut self, places: [u8; 16]) {
        let (x, y) = self.pop2();
        let (x, y) = (self.in_float(&x), self.in_float(&y));
        self.asm.shuffle(places, x, y);
        self.release_float(y);
        self.push_float(x, V128);
    }

    fn vector_shift(&mut self, op: Shift, size: Size) {
        let (x, count) = self.pop2();
        let x = self.in_float(&x);
        self.asm.vector_shift(op, size, x, self.operand(&count));
        self.release(&count);
        self.push_float(x, V128);
    }

    fn vector_test(&mut self, op: Op, next: Option<Op>) {
        let x = self.pop();
        let x = self.in_float(&x);
        let cond = match op {
            Op::AllTrue(size) => self.asm.all_true(size, x),
            _ => self.asm.any_true(x),
        };
        self.release_float(x);
        self.push_flags(cond, next);
    }

    fn splat(&mut self, ty: Type, size: Size) {
        let x = self.pop();
        let to = if ty.is_float() {
            let x = self.in_float(&x);
            self.asm.splat_float(size, x);
            x
        } else {
            let to = self.alloc_float();
            self.asm.splat(size, to, self.operand(&x));
            self.release(&x);
            to
        };
        self.push_float(to, V128);
    }

    fn extract(&mut self, ty: Type, size: Size, signed: bool, lane: u8, next: Option<Op>) {
        let x = self.pop();
        let x = self.in_float(&x);
        if ty.is_float() {
            self.asm.extract_float(size, lane, x);
            return self.push_float(x, ty);
        }
        let to = self.target(&[], next);
        self.asm.extract(size, signed, lane, to.reg, x);
        self.release_float(x);
        let max = match size {
            Size::B1 if !signed => 0xff,
            Size::B2 if !signed => 0xffff,
            _ => Self::max_of(ty),
        };
        self.push_reg(to, ty, false, Range::AtMost(max));
    }

    fn replace(&mut self, ty: Type, size: Size, lane: u8) {
        let (x, value) = self.pop2();
        let x = self.in_float(&x);
        if ty.is_float() {
            let value = self.in_float(&value);
            self.asm.replace_float(size, lane, x, value);
            self.release_float(value);
        } else {
            self.asm.replace(size, lane, x, self.operand(&value));
            self.release(&value);
        }
        self.push_float(x, V128);
    }

    /// `Op::LoadSplat` or `Op::LoadZero`.
    fn load_to_vector(&mut self, op: Op, offset: u32, size: Size) {
        let (from, address) = self.access(offset, size.bytes());
        self.release(&address);
        let to = self.alloc_float();
        match op {
            Op::LoadSplat { .. } => self.asm.load_splat(size, to, from),
            _ => self.asm.load_zero(size, to, from),
        }
        self.push_float(to, V128);
    }

    fn load_lane(&mut self, offset: u32, size: Size, lane: u8) {
        let x = self.pop();
        let x = self.in_float(&x);
        let (from, address) = self.access(offset, size.bytes());
        self.asm.load_lane(size, lane, x, from);
        self.release(&address);
        self.push_float(x, V128);
    }

    fn store_lane(&mut self, offset: u32, size: Size, lane: u8) {
        let x = self.pop();
        let x = self.in_float(&x);
        let (to, address) = self.access(offset, size.bytes());
        self.asm.store_lane(size, lane, x, to);
        self.release(&address);
        self.release_float(x);
    }

    /// Returns whether the next instruction can be reached.
    fn instruction(&mut self, op: Op, next: Option<Op>, index: u32) -> Result<bool, Error> {
        match op {
            Op::Nop => {}
            Op::Unreachable => {
                let trap = self.trap(Trap::Unreachable);
                self.asm.jump(trap);
                return Ok(false);
            }
            Op::Block(result) => {
                self.settle();
                self.open(Kind::Block, result);
            }
            Op::Loop(result) => {
                self.settle();
                self.cache = EMPTY;
                self.forget_assigned_after(index);
                let start = self.asm.label();
                self.asm.bind(start);
                self.open(Kind::Loop(start), result);
            }
            Op::If(result) => {
                let cond = self.condition();
                self.settle();
                let otherwise = self.asm.label();
                self.asm.jump_if(cond.negate(), otherwise);
                self.open(Kind::If(Some((otherwise, self.cache))), result);
            }
            Op::Else => return Ok(self.otherwise(true)),
            Op::End => return Ok(self.end(true)),
            Op::Br(depth) => {
                self.branch(depth);
                return Ok(false);
            }
            Op::Return => {
                self.branch(self.frames.len() as u32 - 1);
                return Ok(false);
            }
            Op::BrIf(depth) => {
                let cond = self.condition();
                let (target, result) = self.branch_target(depth);
                if result.is_some() {
                    let skip = self.asm.label();
                    self.asm.jump_if(cond.negate(), skip);
                    let value = self.pop();
                    self.move_result(&value);
                    self.push(value);
                    self.asm.jump(target);
                    self.asm.bind(skip);
                } else {
                    self.asm.jump_if(cond, target);
                }
            }
            Op::BrTable { first, count } => {
                self.branch_table(first as usize, count as usize);
                return Ok(false);
            }
            Op::Call => self.call(),
            Op::TailCall => {
                self.tail_call();
                return Ok(false);
            }
            Op::Drop => {
                let value = self.pop();
                self.release(&value);
            }
            Op::Select => self.select(next),
            Op::LocalGet(local) => {
                let ty = self.scan.locals[local as usize].ty;
                let range = self.known[local as usize].range;
                self.push(Value { place: Place::Local(local), ty, dirty: false, range });
            }
            Op::LocalSet(local) => self.set_local(local, false),
            Op::LocalTee(local) => self.set_local(local, true),
            Op::Const(ty, value) => {
                let range = Range::AtMost(value as u64);
                self.push(Value { place: Place::Imm(value), ty, dirty: false, range });
            }
            Op::Load { size, signed, ty, offset } => self.load(offset, size, signed, ty, next),
            Op::Store { size, offset } => self.store(offset, size),
            Op::AtomicLoad { size, ty, offset } => self.atomic_load(offset, size, ty, next),
            Op::AtomicStore { size, offset } => self.atomic_store(offset, size),
            Op::AtomicChange { op, size, ty, offset } => self.atomic_change(op, offset, size, ty, next),
            Op::AtomicExchange { size, ty, offset } => self.atomic_exchange(offset, size, ty, next),
            Op::Fence => self.asm.fence(),
            Op::IsZero(ty) => self.is_zero(ty, next),
            Op::Compare(cond, ty) => self.compare(cond, ty, next),
            Op::FloatCompare(cond, ty) => self.float_compare(cond, ty, next),
            Op::Alu(op, ty) => self.alu(op, ty, next),
            Op::Shift(op, ty) => self.shift(op, ty, next),
            Op::Divide { ty, signed, remainder } => self.divide(ty, signed, remainder, next),
            Op::Count(what, ty) => self.count(what, ty, next)?,
            Op::Wrap => self.wrap(),
            Op::ZeroExtend => self.zero_extend(next),
            Op::SignExtend(bits, ty) => self.sign_extend(bits.into(), ty, next),
            Op::FloatBinary(op, ty) => self.float_binary(op, ty),
            Op::FloatUnary(op, ty) => self.float_unary(op, ty)?,
            Op::FloatConvert(ty) => self.float_convert(ty),
            Op::FloatFromInt { ty, int, signed } => self.float_from_int(ty, int, signed),
            Op::FloatToInt { ty, int, signed, traps } => {
                if traps {
                    self.check_float(ty, int, signed);
                }
                self.float_to_int(ty, int, signed, next);
            }
            Op::Reinterpret(ty) => self.reinterpret(ty, next),
            Op::VectorConst(index) => {
                let to = self.alloc_float();
                self.asm.vector_const(to, self.scan.vectors[index as usize]);
                self.push_float(to, V128);
            }
            Op::Shuffle(index) => self.shuffle(self.scan.vectors[index as usize]),
            Op::VectorUnary(op) => self.vector_unary(op),
            Op::VectorBinary(op) => self.vector_binary(op),
            Op::VectorTernary(op) => self.vector_ternary(op)?,
            Op::VectorShift(op, size) => self.vector_shift(op, size),
            Op::AnyTrue | Op::AllTrue(_) => self.vector_test(op, next),
            Op::Splat(ty, size) => self.splat(ty, size),
            Op::Extract { ty, size, signed, lane } => self.extract(ty, size, signed, lane, next),
            Op::Replace { ty, size, lane } => self.replace(ty, size, lane),
            Op::LoadSplat { size, offset } | Op::LoadZero { size, offset } => {
                self.load_to_vector(op, offset, size);
            }
            Op::LoadLane { size, lane, offset } => self.load_lane(offset, size, lane),
            Op::StoreLane { size, lane, offset } => self.store_lane(offset, size, lane),
        }
        Ok(true)
    }
}

/// The index in [`TEMPS`].
fn temp(reg: Reg) -> usize {
    TEMPS.iter().position(|r| *r == reg).unwrap()
}

/// Where the result of an instruction goes.
#[derive(Clone, Copy)]
struct Target {
    reg: Reg,
    /// Whose register that is.
    local: Option<u32>,
}
