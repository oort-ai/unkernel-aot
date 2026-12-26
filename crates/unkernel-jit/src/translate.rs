//! From the instructions of a validated function to Cranelift's.
//!
//! Validation is what makes the many `pop`s here succeed and the types match.

use std::collections::{HashMap, HashSet};

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::immediates::{Ieee32, Ieee64};
use cranelift_codegen::ir::types::{F32, F64, I8, I16, I32, I64};
use cranelift_codegen::ir::{
    AbiParam, Block, BlockArg, Function, Inst, InstBuilder, InstructionData, JumpTableData, MemFlagsData,
    Opcode, SigRef, Signature, Type, Value, ValueDef,
};
use cranelift_codegen::isa::TargetIsa;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use wasmparser::{BinaryReaderError, BlockType, FunctionBody, MemArg, Operator, ValType};

use crate::{Env, Error, Trap};

/// How much a function may take to compile. Every block, and every jump, may have to
/// deal with every value that is alive, so that a small module could take minutes
/// and gigabytes. The largest that we saw of kwemu's has 90,000. This many take
/// about a second.
const MAX_WORK: usize = 1 << 19;

/// The first of these many parameters are the context, and those of `f`.
const PARAMS: usize = 5;

pub fn translate(
    function: &mut Function,
    context: &mut FunctionBuilderContext,
    isa: &dyn TargetIsa,
    env: &Env,
    body: &FunctionBody,
) -> Result<(), Error> {
    let mut signature = Signature::new(isa.default_call_conv());
    signature.params.extend([AbiParam::new(I64); PARAMS]);
    signature.returns.push(AbiParam::new(I64));
    let mut call = signature.clone();
    call.params.insert(1, AbiParam::new(I32));
    function.signature = signature;

    let mut b = FunctionBuilder::new(function, context);
    let call = b.import_signature(call);
    let entry = b.create_block();
    b.append_block_params_for_function_params(entry);
    b.switch_to_block(entry);
    b.seal_block(entry);
    let params: [Value; PARAMS] = b.block_params(entry).try_into().unwrap();

    let mut t = Translator {
        b,
        env,
        call,
        context: params[0],
        locals: Vec::new(),
        assigned: 0,
        work: 0,
        constant: [None; PARAMS - 1],
        stack: Vec::new(),
        frames: Vec::new(),
        traps: [None; Trap::ALL.len()],
        leave: None,
        ranges: HashMap::new(),
        reach: [0; BASES],
    };
    let limits = t.enter(&params);
    t.declare_locals(&params, body)?;
    t.instructions(body)?;
    t.finish(limits);
    t.b.finalize(isa.frontend_config());
    Ok(())
}

/// A `block`, `loop` or `if` that is open.
struct Frame {
    kind: Kind,
    /// Where code goes on after it. It takes the frame's result.
    end: Block,
    results: usize,
    /// Of the operand stack, at the start.
    height: usize,
    /// Whether anything jumps to `end`.
    reached: bool,
}

#[derive(Clone, Copy)]
enum Kind {
    Block,
    /// With its start.
    Loop(Block),
    /// With the start of `else`, until that is seen.
    If(Option<Block>),
}

/// How many of the first parameters of `f` the bounds checks know about: kwemu
/// passes the addresses of the guest's registers and of its own state.
const BASES: usize = 2;

/// What is known of a value.
#[derive(Clone, Copy)]
enum Range {
    AtMost(u64),
    /// A parameter, plus at most this.
    From(usize, u64),
}

struct Translator<'a> {
    b: FunctionBuilder<'a>,
    env: &'a Env,
    call: SigRef,
    context: Value,
    locals: Vec<Variable>,
    /// How many of them are assigned to.
    assigned: usize,
    /// See `MAX_WORK`.
    work: usize,
    /// The parameters of `f` that it never assigns to.
    constant: [Option<Value>; PARAMS - 1],
    stack: Vec<Value>,
    frames: Vec<Frame>,
    /// Blocks that store a [`Trap`] and return.
    traps: [Option<Block>; Trap::ALL.len()],
    /// Returns, after a call that trapped.
    leave: Option<Block>,
    ranges: HashMap<Value, Range>,
    /// How far beyond each base there are accesses that `enter` checks.
    reach: [u64; BASES],
}

fn invalid(e: BinaryReaderError) -> Error {
    Error::Module(e.to_string())
}

fn scalar(ty: ValType) -> Result<Type, Error> {
    match ty {
        ValType::I32 => Ok(I32),
        ValType::I64 => Ok(I64),
        ValType::F32 => Ok(F32),
        ValType::F64 => Ok(F64),
        _ => Err(Error::Unsupported(format!("the type {ty}"))),
    }
}

impl Translator<'_> {
    /// Checks the bases once, instead of each access that is at a bounded distance
    /// from one. How far these go is only known at the end, which fills in the
    /// constants that this returns.
    fn enter(&mut self, params: &[Value; PARAMS]) -> [Inst; BASES] {
        let interpret = self.block();
        let limits = std::array::from_fn(|i| {
            let base = params[1 + i];
            let limit = self.b.ins().iconst(I64, 0);
            let bad = self.b.ins().icmp(IntCC::UnsignedGreaterThan, base, limit);
            self.branch_away(bad, interpret);
            self.ranges.insert(base, Range::From(i, 0));
            self.b.func.dfg.value_def(limit).unwrap_inst()
        });
        let start = self.b.current_block().unwrap();
        self.b.seal_block(interpret);
        self.b.set_cold_block(interpret);
        self.b.switch_to_block(interpret);
        let result = self.b.ins().ishl_imm_u(params[4], 8);
        self.b.ins().return_(&[result]);
        self.b.switch_to_block(start);
        limits
    }

    fn declare_locals(&mut self, params: &[Value; PARAMS], body: &FunctionBody) -> Result<(), Error> {
        for (i, param) in params[1..].iter().enumerate() {
            let local = self.b.declare_var(I64);
            self.b.def_var(local, *param);
            self.locals.push(local);
            self.constant[i] = Some(*param);
        }
        let mut assigned = HashSet::new();
        for op in body.get_operators_reader().map_err(invalid)? {
            if let Operator::LocalSet { local_index } | Operator::LocalTee { local_index } =
                op.map_err(invalid)?
            {
                assigned.insert(local_index);
                if let Some(param) = self.constant.get_mut(local_index as usize) {
                    *param = None;
                }
            }
        }
        self.assigned = assigned.len();
        for group in body.get_locals_reader().map_err(invalid)? {
            let (count, ty) = group.map_err(invalid)?;
            let ty = scalar(ty)?;
            let zero = match ty {
                F32 => self.b.ins().f32const(0.0),
                F64 => self.b.ins().f64const(0.0),
                _ => self.b.ins().iconst(ty, 0),
            };
            for _ in 0..count {
                let local = self.b.declare_var(ty);
                self.b.def_var(local, zero);
                self.locals.push(local);
            }
        }
        Ok(())
    }

    fn instructions(&mut self, body: &FunctionBody) -> Result<(), Error> {
        let end = self.block();
        self.b.append_block_param(end, I64);
        self.frames.push(Frame { kind: Kind::Block, end, results: 1, height: 0, reached: false });
        // Code after a jump is skipped, up to the end of its frame.
        let mut live = true;
        let mut skipped = 0u32;
        for op in body.get_operators_reader().map_err(invalid)? {
            let op = op.map_err(invalid)?;
            if !live {
                match op {
                    Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => skipped += 1,
                    Operator::End if skipped > 0 => skipped -= 1,
                    Operator::End => live = self.end(false),
                    Operator::Else if skipped == 0 => live = self.otherwise(false),
                    _ => {}
                }
                continue;
            }
            live = self.instruction(op)?;
            if self.work > MAX_WORK {
                return Err(Error::Unsupported("a function this complex".into()));
            }
        }
        if live {
            let result = self.pop();
            self.b.ins().return_(&[result]);
        }
        Ok(())
    }

    fn finish(&mut self, limits: [Inst; BASES]) {
        for (limit, reach) in limits.into_iter().zip(self.reach) {
            // `access` keeps `reach` within the size.
            let imm = if reach == 0 { -1 } else { (self.env.size - reach) as i64 };
            self.b.func.dfg.insts[limit] =
                InstructionData::UnaryImm { opcode: Opcode::Iconst, imm: imm.into() };
        }
        for (trap, block) in Trap::ALL.into_iter().zip(self.traps) {
            let Some(block) = block else { continue };
            self.b.switch_to_block(block);
            let code = self.b.ins().iconst(I32, i64::from(trap as u32));
            self.b.ins().store(MemFlagsData::trusted(), code, self.context, 0);
            self.return_zero(block);
        }
        if let Some(block) = self.leave {
            self.b.switch_to_block(block);
            self.return_zero(block);
        }
    }

    fn return_zero(&mut self, block: Block) {
        self.b.seal_block(block);
        self.b.set_cold_block(block);
        let zero = self.b.ins().iconst(I64, 0);
        self.b.ins().return_(&[zero]);
    }

    fn count_work(&mut self) {
        self.work += 1 + self.assigned + self.stack.len();
    }

    fn block(&mut self) -> Block {
        self.count_work();
        self.b.create_block()
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap()
    }

    fn pop2(&mut self) -> (Value, Value) {
        let y = self.pop();
        (self.pop(), y)
    }

    fn top(&self, count: usize) -> Vec<BlockArg> {
        self.stack[self.stack.len() - count..].iter().map(|v| BlockArg::Value(*v)).collect()
    }

    /// Goes on in a new block, which only this one leads to.
    fn branch_away(&mut self, condition: Value, target: Block) {
        let next = self.block();
        self.b.ins().brif(condition, target, &[], next, &[]);
        self.b.switch_to_block(next);
        self.b.seal_block(next);
    }

    fn trap(&mut self, trap: Trap) -> Block {
        *self.traps[trap as usize - 1].get_or_insert_with(|| self.b.create_block())
    }

    fn trap_if(&mut self, condition: Value, trap: Trap) {
        let target = self.trap(trap);
        self.branch_away(condition, target);
    }

    fn push_frame(&mut self, kind: Kind, ty: BlockType) -> Result<(), Error> {
        let end = self.block();
        let results = match ty {
            BlockType::Empty => 0,
            BlockType::Type(ty) => {
                self.b.append_block_param(end, scalar(ty)?);
                1
            }
            BlockType::FuncType(_) => return Err(Error::Unsupported("blocks with parameters".into())),
        };
        self.frames.push(Frame { kind, end, results, height: self.stack.len(), reached: false });
        Ok(())
    }

    /// `else`. Returns whether the code that follows can be reached, like the other
    /// methods for control flow.
    fn otherwise(&mut self, live: bool) -> bool {
        self.fall_to_end(live);
        let frame = self.frames.last_mut().unwrap();
        let Kind::If(otherwise) = &mut frame.kind else { unreachable!("`else` without `if`") };
        self.stack.truncate(frame.height);
        self.b.switch_to_block(otherwise.take().unwrap());
        true
    }

    fn end(&mut self, live: bool) -> bool {
        self.fall_to_end(live);
        let mut frame = self.frames.pop().unwrap();
        match frame.kind {
            Kind::Block | Kind::If(None) => {}
            // No more jumps to its start.
            Kind::Loop(start) => self.b.seal_block(start),
            Kind::If(Some(otherwise)) => {
                self.b.switch_to_block(otherwise);
                self.b.ins().jump(frame.end, &[]);
                frame.reached = true;
            }
        }
        self.stack.truncate(frame.height);
        self.b.seal_block(frame.end);
        if frame.reached {
            self.b.switch_to_block(frame.end);
            self.stack.extend(self.b.block_params(frame.end));
        }
        frame.reached
    }

    fn fall_to_end(&mut self, live: bool) {
        if live {
            let (end, results) = self.jump_target(0);
            self.b.ins().jump(end, &results);
        }
    }

    /// `depth` 0 is the end of the innermost frame, also if that is a loop.
    fn jump_target(&mut self, depth: usize) -> (Block, Vec<BlockArg>) {
        let index = self.frames.len() - 1 - depth;
        self.frames[index].reached = true;
        (self.frames[index].end, self.top(self.frames[index].results))
    }

    /// Of `br` and its like.
    fn branch_target(&mut self, depth: u32) -> (Block, Vec<BlockArg>) {
        self.count_work();
        let index = self.frames.len() - 1 - depth as usize;
        match self.frames[index].kind {
            Kind::Loop(start) => (start, Vec::new()),
            _ => self.jump_target(depth as usize),
        }
    }

    /// Of an `n` byte access: the host's address, which is in the guest's memory.
    fn access(&mut self, address: Value, arg: MemArg, n: u64) -> Value {
        let size = self.env.size;
        let start = self.env.memory as i64;
        // Addresses are mostly `i32.wrap_i64` of something with a known range.
        if let Some(inst) = self.b.func.dfg.value_def(address).inst()
            && let InstructionData::Unary { opcode: Opcode::Ireduce, arg: wide } = self.b.func.dfg.insts[inst]
            && let Some(&Range::From(base, distance)) = self.ranges.get(&wide)
            && let Some(reach) = distance.checked_add(arg.offset + n)
            && reach <= size
        {
            // `enter` checks that base + reach <= size. So `wide` is below 4 GiB,
            // and wrapping does not change it.
            self.reach[base] = self.reach[base].max(reach);
            let offset = self.b.ins().iconst(I64, start.wrapping_add(arg.offset as i64));
            return self.b.ins().iadd(wide, offset);
        }
        let wide = self.b.ins().uextend(I64, address);
        // Both are below 4 GiB, so that does not wrap.
        let at = if arg.offset == 0 { wide } else { self.b.ins().iadd_imm_u(wide, arg.offset as i64) };
        let Some(last) = size.checked_sub(n) else {
            let always = self.b.ins().iconst(I8, 1);
            self.trap_if(always, Trap::OutOfBounds);
            return at;
        };
        let last = self.b.ins().iconst(I64, last as i64);
        let bad = self.b.ins().icmp(IntCC::UnsignedGreaterThan, at, last);
        self.trap_if(bad, Trap::OutOfBounds);
        let start = self.b.ins().iconst(I64, start);
        self.b.ins().iadd(at, start)
    }

    fn load(&mut self, arg: MemArg, stored: Type, ty: Type, signed: bool) {
        let address = self.pop();
        let at = self.access(address, arg, stored.bytes().into());
        let mut value = self.b.ins().load(stored, guest_memory(), at, 0);
        if stored != ty {
            value = if signed { self.b.ins().sextend(ty, value) } else { self.b.ins().uextend(ty, value) };
        }
        self.stack.push(value);
    }

    fn store(&mut self, arg: MemArg, stored: Type) {
        let (address, mut value) = self.pop2();
        let at = self.access(address, arg, stored.bytes().into());
        if self.b.func.dfg.value_type(value) != stored {
            value = self.b.ins().ireduce(stored, value);
        }
        self.b.ins().store(guest_memory(), value, at, 0);
    }

    fn call_indirect(&mut self) {
        let index = self.pop();
        let f_args = self.stack.split_off(self.stack.len() - (PARAMS - 1));
        let callee = self.b.ins().iconst(I64, self.env.call as usize as i64);
        let args = [&[self.context, index], &f_args[..]].concat();
        let call = self.b.ins().call_indirect(self.call, callee, &args);
        let result = self.b.inst_results(call)[0];
        let trapped = self.b.ins().load(I32, MemFlagsData::trusted(), self.context, 0);
        let leave = *self.leave.get_or_insert_with(|| self.b.create_block());
        self.branch_away(trapped, leave);
        self.stack.push(result);
    }

    fn push_bool(&mut self, value: Value) {
        let value = self.b.ins().uextend(I32, value);
        self.stack.push(value);
    }

    /// Pops an `i32` that is only compared to 0: if a comparison made it, that has
    /// the answer already.
    fn condition(&mut self) -> Value {
        let value = self.pop();
        let dfg = &self.b.func.dfg;
        if let ValueDef::Result(inst, _) = dfg.value_def(value)
            && let InstructionData::Unary { opcode: Opcode::Uextend, arg } = dfg.insts[inst]
            && dfg.value_type(arg) == I8
        {
            return arg;
        }
        value
    }

    fn compare(&mut self, condition: IntCC) {
        let (x, y) = self.pop2();
        let result = self.b.ins().icmp(condition, x, y);
        self.push_bool(result);
    }

    fn compare_floats(&mut self, condition: FloatCC) {
        let (x, y) = self.pop2();
        let result = self.b.ins().fcmp(condition, x, y);
        self.push_bool(result);
    }

    fn divide(&mut self, signed: bool, remainder: bool) {
        let (x, y) = self.pop2();
        let ty = self.b.func.dfg.value_type(x);
        let zero = self.b.ins().icmp_imm_s(IntCC::Equal, y, 0);
        self.trap_if(zero, Trap::DivideByZero);
        let result = match (signed, remainder) {
            (false, false) => self.b.ins().udiv(x, y),
            (false, true) => self.b.ins().urem(x, y),
            (true, false) => {
                let min = if ty == I32 { i32::MIN.into() } else { i64::MIN };
                let min = self.b.ins().icmp_imm_s(IntCC::Equal, x, min);
                let minus_one = self.b.ins().icmp_imm_s(IntCC::Equal, y, -1);
                let both = self.b.ins().band(min, minus_one);
                self.trap_if(both, Trap::Overflow);
                self.b.ins().sdiv(x, y)
            }
            (true, true) => self.b.ins().srem(x, y),
        };
        self.stack.push(result);
    }

    /// `i64.add` and `i64.and`, which compute addresses: also keeps their range.
    fn add(&mut self) {
        let (x, y) = self.pop2();
        let sum = self.b.ins().iadd(x, y);
        let range = |v| self.ranges.get(&v).copied();
        if let (Some(Range::From(base, distance)), Some(Range::AtMost(max)))
        | (Some(Range::AtMost(max)), Some(Range::From(base, distance))) = (range(x), range(y))
            && let Some(distance) = distance.checked_add(max)
        {
            self.ranges.insert(sum, Range::From(base, distance));
        }
        self.stack.push(sum);
    }

    fn and(&mut self) {
        let (x, y) = self.pop2();
        let result = self.b.ins().band(x, y);
        for operand in [x, y] {
            if let Some(&Range::AtMost(max)) = self.ranges.get(&operand) {
                self.ranges.insert(result, Range::AtMost(max));
            }
        }
        self.stack.push(result);
    }

    /// Returns whether the next instruction can be reached.
    fn instruction(&mut self, op: Operator) -> Result<bool, Error> {
        use Operator::*;
        macro_rules! unary {
            ($op:ident) => {{
                let x = self.pop();
                let result = self.b.ins().$op(x);
                self.stack.push(result);
            }};
        }
        macro_rules! binary {
            ($op:ident) => {{
                let (x, y) = self.pop2();
                let result = self.b.ins().$op(x, y);
                self.stack.push(result);
            }};
        }
        macro_rules! convert {
            ($op:ident, $ty:ident) => {{
                let x = self.pop();
                let result = self.b.ins().$op($ty, x);
                self.stack.push(result);
            }};
        }
        macro_rules! reinterpret {
            ($ty:ident) => {{
                let x = self.pop();
                let result = self.b.ins().bitcast($ty, MemFlagsData::new(), x);
                self.stack.push(result);
            }};
        }
        macro_rules! extend_low {
            ($low:ident, $ty:ident) => {{
                let x = self.pop();
                let low = self.b.ins().ireduce($low, x);
                let result = self.b.ins().sextend($ty, low);
                self.stack.push(result);
            }};
        }
        match op {
            Nop => {}
            Unreachable => {
                let trap = self.trap(Trap::Unreachable);
                self.b.ins().jump(trap, &[]);
                return Ok(false);
            }
            Block { blockty } => self.push_frame(Kind::Block, blockty)?,
            Loop { blockty } => {
                let start = self.block();
                self.b.ins().jump(start, &[]);
                self.b.switch_to_block(start);
                self.push_frame(Kind::Loop(start), blockty)?;
            }
            If { blockty } => {
                let condition = self.condition();
                let otherwise = self.block();
                self.push_frame(Kind::If(Some(otherwise)), blockty)?;
                let then = self.block();
                self.b.ins().brif(condition, then, &[], otherwise, &[]);
                self.b.seal_block(then);
                self.b.seal_block(otherwise);
                self.b.switch_to_block(then);
            }
            Else => return Ok(self.otherwise(true)),
            End => return Ok(self.end(true)),
            Br { relative_depth } => {
                let (target, args) = self.branch_target(relative_depth);
                self.b.ins().jump(target, &args);
                return Ok(false);
            }
            BrIf { relative_depth } => {
                let condition = self.condition();
                let (target, args) = self.branch_target(relative_depth);
                let next = self.block();
                self.b.ins().brif(condition, target, &args, next, &[]);
                self.b.switch_to_block(next);
                self.b.seal_block(next);
            }
            BrTable { targets } => {
                let index = self.pop();
                let mut calls = Vec::new();
                for depth in targets.targets().chain([Ok(targets.default())]) {
                    let (target, args) = self.branch_target(depth.map_err(invalid)?);
                    calls.push(self.b.func.dfg.block_call(target, &args));
                }
                let default = calls.pop().unwrap();
                let table = self.b.create_jump_table(JumpTableData::new(default, &calls));
                self.b.ins().br_table(index, table);
                return Ok(false);
            }
            Return => {
                let result = self.pop();
                self.b.ins().return_(&[result]);
                return Ok(false);
            }
            CallIndirect { type_index: 0, table_index: 0 } => self.call_indirect(),
            Drop => {
                self.pop();
            }
            Select => {
                let condition = self.condition();
                let (x, y) = self.pop2();
                let result = self.b.ins().select(condition, x, y);
                self.stack.push(result);
            }

            LocalGet { local_index } => {
                let index = local_index as usize;
                let value = match self.constant.get(index) {
                    Some(Some(param)) => *param,
                    _ => self.b.use_var(self.locals[index]),
                };
                self.stack.push(value);
            }
            LocalSet { local_index } => {
                let value = self.pop();
                self.b.def_var(self.locals[local_index as usize], value);
            }
            LocalTee { local_index } => {
                let value = *self.stack.last().unwrap();
                self.b.def_var(self.locals[local_index as usize], value);
            }

            I32Const { value } => {
                let value = self.b.ins().iconst(I32, i64::from(value as u32));
                self.stack.push(value);
            }
            I64Const { value } => {
                let constant = self.b.ins().iconst(I64, value);
                if let Ok(value) = value.try_into() {
                    self.ranges.insert(constant, Range::AtMost(value));
                }
                self.stack.push(constant);
            }
            F32Const { value } => {
                let value = self.b.ins().f32const(Ieee32::with_bits(value.bits()));
                self.stack.push(value);
            }
            F64Const { value } => {
                let value = self.b.ins().f64const(Ieee64::with_bits(value.bits()));
                self.stack.push(value);
            }

            I32Load { memarg } => self.load(memarg, I32, I32, false),
            I64Load { memarg } => self.load(memarg, I64, I64, false),
            F32Load { memarg } => self.load(memarg, F32, F32, false),
            F64Load { memarg } => self.load(memarg, F64, F64, false),
            I32Load8S { memarg } => self.load(memarg, I8, I32, true),
            I32Load8U { memarg } => self.load(memarg, I8, I32, false),
            I32Load16S { memarg } => self.load(memarg, I16, I32, true),
            I32Load16U { memarg } => self.load(memarg, I16, I32, false),
            I64Load8S { memarg } => self.load(memarg, I8, I64, true),
            I64Load8U { memarg } => self.load(memarg, I8, I64, false),
            I64Load16S { memarg } => self.load(memarg, I16, I64, true),
            I64Load16U { memarg } => self.load(memarg, I16, I64, false),
            I64Load32S { memarg } => self.load(memarg, I32, I64, true),
            I64Load32U { memarg } => self.load(memarg, I32, I64, false),
            I32Store { memarg } | I64Store32 { memarg } => self.store(memarg, I32),
            I64Store { memarg } => self.store(memarg, I64),
            F32Store { memarg } => self.store(memarg, F32),
            F64Store { memarg } => self.store(memarg, F64),
            I32Store8 { memarg } | I64Store8 { memarg } => self.store(memarg, I8),
            I32Store16 { memarg } | I64Store16 { memarg } => self.store(memarg, I16),

            I32Eqz | I64Eqz => {
                let x = self.pop();
                let result = self.b.ins().icmp_imm_s(IntCC::Equal, x, 0);
                self.push_bool(result);
            }
            I32Eq | I64Eq => self.compare(IntCC::Equal),
            I32Ne | I64Ne => self.compare(IntCC::NotEqual),
            I32LtS | I64LtS => self.compare(IntCC::SignedLessThan),
            I32LtU | I64LtU => self.compare(IntCC::UnsignedLessThan),
            I32GtS | I64GtS => self.compare(IntCC::SignedGreaterThan),
            I32GtU | I64GtU => self.compare(IntCC::UnsignedGreaterThan),
            I32LeS | I64LeS => self.compare(IntCC::SignedLessThanOrEqual),
            I32LeU | I64LeU => self.compare(IntCC::UnsignedLessThanOrEqual),
            I32GeS | I64GeS => self.compare(IntCC::SignedGreaterThanOrEqual),
            I32GeU | I64GeU => self.compare(IntCC::UnsignedGreaterThanOrEqual),
            F32Eq | F64Eq => self.compare_floats(FloatCC::Equal),
            F32Ne | F64Ne => self.compare_floats(FloatCC::NotEqual),
            F32Lt | F64Lt => self.compare_floats(FloatCC::LessThan),
            F32Gt | F64Gt => self.compare_floats(FloatCC::GreaterThan),
            F32Le | F64Le => self.compare_floats(FloatCC::LessThanOrEqual),
            F32Ge | F64Ge => self.compare_floats(FloatCC::GreaterThanOrEqual),

            I64Add => self.add(),
            I64And => self.and(),
            I32Add => binary!(iadd),
            I32And => binary!(band),
            I32Sub | I64Sub => binary!(isub),
            I32Mul | I64Mul => binary!(imul),
            I32Or | I64Or => binary!(bor),
            I32Xor | I64Xor => binary!(bxor),
            I32Shl | I64Shl => binary!(ishl),
            I32ShrS | I64ShrS => binary!(sshr),
            I32ShrU | I64ShrU => binary!(ushr),
            I32Rotl | I64Rotl => binary!(rotl),
            I32Rotr | I64Rotr => binary!(rotr),
            I32DivS | I64DivS => self.divide(true, false),
            I32DivU | I64DivU => self.divide(false, false),
            I32RemS | I64RemS => self.divide(true, true),
            I32RemU | I64RemU => self.divide(false, true),
            I32Clz | I64Clz => unary!(clz),
            I32Ctz | I64Ctz => unary!(ctz),
            I32Popcnt | I64Popcnt => unary!(popcnt),
            I32WrapI64 => convert!(ireduce, I32),
            I64ExtendI32S => convert!(sextend, I64),
            I64ExtendI32U => convert!(uextend, I64),
            I32Extend8S => extend_low!(I8, I32),
            I32Extend16S => extend_low!(I16, I32),
            I64Extend8S => extend_low!(I8, I64),
            I64Extend16S => extend_low!(I16, I64),
            I64Extend32S => extend_low!(I32, I64),

            F32Add | F64Add => binary!(fadd),
            F32Sub | F64Sub => binary!(fsub),
            F32Mul | F64Mul => binary!(fmul),
            F32Div | F64Div => binary!(fdiv),
            F32Min | F64Min => binary!(fmin),
            F32Max | F64Max => binary!(fmax),
            F32Copysign | F64Copysign => binary!(fcopysign),
            F32Abs | F64Abs => unary!(fabs),
            F32Neg | F64Neg => unary!(fneg),
            F32Sqrt | F64Sqrt => unary!(sqrt),
            F32Ceil | F64Ceil => unary!(ceil),
            F32Floor | F64Floor => unary!(floor),
            F32Trunc | F64Trunc => unary!(trunc),
            F32Nearest | F64Nearest => unary!(nearest),
            F32DemoteF64 => convert!(fdemote, F32),
            F64PromoteF32 => convert!(fpromote, F64),
            F32ConvertI32S | F32ConvertI64S => convert!(fcvt_from_sint, F32),
            F32ConvertI32U | F32ConvertI64U => convert!(fcvt_from_uint, F32),
            F64ConvertI32S | F64ConvertI64S => convert!(fcvt_from_sint, F64),
            F64ConvertI32U | F64ConvertI64U => convert!(fcvt_from_uint, F64),
            I32TruncSatF32S | I32TruncSatF64S => convert!(fcvt_to_sint_sat, I32),
            I32TruncSatF32U | I32TruncSatF64U => convert!(fcvt_to_uint_sat, I32),
            I64TruncSatF32S | I64TruncSatF64S => convert!(fcvt_to_sint_sat, I64),
            I64TruncSatF32U | I64TruncSatF64U => convert!(fcvt_to_uint_sat, I64),
            I32ReinterpretF32 => reinterpret!(I32),
            I64ReinterpretF64 => reinterpret!(I64),
            F32ReinterpretI32 => reinterpret!(F32),
            F64ReinterpretI64 => reinterpret!(F64),

            // Among them the conversions of floats that trap: kwemu saturates.
            op => return Err(Error::Unsupported(format!("{op:?}"))),
        }
        Ok(true)
    }
}

/// Accesses that were checked. They may be unaligned.
fn guest_memory() -> MemFlagsData {
    MemFlagsData::new().with_notrap()
}
