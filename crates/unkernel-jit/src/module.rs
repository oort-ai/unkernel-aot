//! What a module has to look like, and what its function does.

use wasmparser::{
    BinaryReaderError, BlockType, FuncToValidate, FuncType, FuncValidator, FuncValidatorAllocations,
    FunctionBody, Operator, Parser, Payload, TypeRef, ValType, ValidPayload, Validator, ValidatorResources,
    VisitOperator, VisitSimdOperator, WasmFeatures, WasmModuleResources,
};

use crate::compile::Scan;
use crate::ops::{
    Alu, AtomicOp, Cond, Count, FloatBinary, FloatCond, FloatUnary, Op, Shift, Size,
    Type::{self, F32, F64, I32, I64, V128},
    VectorBinary, VectorTernary, VectorUnary,
    Width::{W32, W64},
};
use crate::{Error, MAX_MODULE};

/// Integers, floats, and what [`supported`] knows beyond WebAssembly 1.0.
const FEATURES: WasmFeatures = WasmFeatures::WASM1
    .union(WasmFeatures::SIGN_EXTENSION)
    .union(WasmFeatures::SATURATING_FLOAT_TO_INT)
    .union(WasmFeatures::TAIL_CALL)
    .union(WasmFeatures::SIMD)
    .union(WasmFeatures::RELAXED_SIMD)
    .union(WasmFeatures::THREADS);

/// Validates modules.
#[derive(Default)]
pub struct Reader {
    /// The memory that the last one took.
    allocations: FuncValidatorAllocations,
}

impl Reader {
    /// Validates the module, and gives `scan` its function.
    pub fn read(&mut self, module: &[u8], scan: &mut Scan) -> Result<(), Error> {
        if module.len() > MAX_MODULE {
            return Err(shape("it is too large"));
        }
        let mut validator = Validator::new_with_features(FEATURES);
        let (mut memory, mut table, mut exported, mut function) = (false, false, false, false);
        for payload in Parser::new(0).parse_all(module) {
            let payload = payload.map_err(invalid)?;
            if let ValidPayload::Func(function, body) = validator.payload(&payload).map_err(invalid)? {
                self.read_function(function, &body, scan)?;
            }
            match payload {
                Payload::Version { .. }
                | Payload::CodeSectionStart { .. }
                | Payload::CustomSection(_)
                | Payload::End(_) => {}
                // Type 0 is that of `f`. There may be others.
                Payload::TypeSection(types) => {
                    let first = types.into_iter_err_on_gc_types().next();
                    if !matches!(first, Some(Ok(ty)) if is_entry(&ty)) {
                        return Err(shape("its first type is not that of `f`"));
                    }
                }
                Payload::FunctionSection(functions) => {
                    if !functions.into_iter().map(Result::ok).eq([Some(0)]) {
                        return Err(shape("it does not have one function, of the type of `f`"));
                    }
                }
                Payload::ImportSection(imports) => {
                    for import in imports.into_imports() {
                        let import = import.map_err(invalid)?;
                        match (import.module, import.name, import.ty) {
                            ("env", "memory", TypeRef::Memory(ty)) if ty.initial == 0 => memory = true,
                            ("env", "table", TypeRef::Table(ty)) if ty.initial == 0 => table = true,
                            (module, name, _) => {
                                return Err(shape(&format!("it imports {module}.{name}")));
                            }
                        }
                    }
                }
                Payload::ExportSection(exports) => {
                    for export in exports {
                        let export = export.map_err(invalid)?;
                        exported |= export.name == "f" && export.index == 0;
                    }
                }
                Payload::CodeSectionEntry(_) => function = true,
                _ => return Err(shape("it has a section that no module of kwemu has")),
            }
        }
        if function && memory && table && exported {
            Ok(())
        } else {
            Err(shape("it lacks an import, or the function `f`"))
        }
    }

    fn read_function(
        &mut self,
        function: FuncToValidate<ValidatorResources>,
        body: &FunctionBody,
        scan: &mut Scan,
    ) -> Result<(), Error> {
        scan.clear();
        let mut validator = function.into_validator(std::mem::take(&mut self.allocations));
        let mut locals = body.get_locals_reader().map_err(invalid)?;
        for _ in 0..locals.get_count() {
            let offset = locals.original_position();
            let (count, ty) = locals.read().map_err(invalid)?;
            validator.define_locals(offset, count, ty).map_err(invalid)?;
            scan.declare(count, scalar(ty)?);
        }
        let mut ops = body.get_operators_reader().map_err(invalid)?;
        let mut visitor = Visitor { validator, scan, offset: 0, error: None };
        while !ops.eof() {
            visitor.offset = ops.original_position();
            if !ops.visit_operator(&mut visitor).map_err(invalid)? {
                break;
            }
        }
        if let Some(e) = visitor.error {
            return Err(e);
        }
        ops.finish().map_err(invalid)?;
        self.allocations = visitor.validator.into_allocations();
        Ok(())
    }
}

fn is_entry(ty: &FuncType) -> bool {
    ty.params() == [ValType::I64; 4] && ty.results() == [ValType::I64]
}

fn shape(why: &str) -> Error {
    Error::Module(why.to_string())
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
        ValType::V128 => Ok(V128),
        _ => Err(Error::Unsupported(format!("the type {ty}"))),
    }
}

/// Validates every instruction before it gets to the scan.
struct Visitor<'s, R: WasmModuleResources> {
    validator: FuncValidator<R>,
    scan: &'s mut Scan,
    /// Of the instruction, in the module.
    offset: u64,
    error: Option<Error>,
}

impl<R: WasmModuleResources> Visitor<'_, R> {
    #[cold]
    fn fail(&mut self, e: Error) -> bool {
        self.error = Some(e);
        false
    }
}

macro_rules! visit {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $ty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        $(
            #[inline]
            fn $visit(&mut self $($(, $arg: $ty)*)?) -> Self::Output {
                let valid = self.validator.visitor(self.offset).$visit($($($arg.clone()),*)?);
                if let Err(e) = valid {
                    return self.fail(invalid(e));
                }
                // Which one it is, is known here, so little is left of this.
                match supported(&Operator::$op $({ $($arg),* })?, self.scan) {
                    Ok(op) => self.scan.op(op),
                    Err(e) => return self.fail(e),
                }
                true
            }
        )*
    };
}

#[allow(clippy::clone_on_copy)]
impl<'a, R: WasmModuleResources> VisitOperator<'a> for Visitor<'_, R> {
    /// `false` if there is an error now. As the result, it made this much slower.
    type Output = bool;

    fn simd_visitor(&mut self) -> Option<&mut dyn VisitSimdOperator<'a, Output = bool>> {
        Some(self)
    }

    wasmparser::for_each_visit_operator!(visit);
}

macro_rules! visit_vector {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $ty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        $(
            fn $visit(&mut self $($(, $arg: $ty)*)?) -> Self::Output {
                let valid = self.validator.simd_visitor(self.offset).$visit($($($arg.clone()),*)?);
                if let Err(e) = valid {
                    return self.fail(invalid(e));
                }
                self.scan.has_vectors = true;
                match supported_vector(&Operator::$op $({ $($arg),* })?, self.scan) {
                    Ok(op) => self.scan.op(op),
                    Err(e) => return self.fail(e),
                }
                true
            }
        )*
    };
}

#[allow(clippy::clone_on_copy)]
impl<'a, R: WasmModuleResources> VisitSimdOperator<'a> for Visitor<'_, R> {
    wasmparser::for_each_visit_simd_operator!(visit_vector);
}

/// From a type that has all instructions there are.
#[inline(always)]
fn supported(op: &Operator, scan: &mut Scan) -> Result<Op, Error> {
    use Operator::*;
    let block = |ty: BlockType| match ty {
        BlockType::Empty => Ok(None),
        BlockType::Type(ty) => scalar(ty).map(Some),
        BlockType::FuncType(_) => Err(Error::Unsupported("blocks with parameters".into())),
    };
    // Validation keeps offsets below 4 GiB.
    macro_rules! load {
        ($size:ident, $signed:literal, $ty:ident, $arg:ident) => {
            Op::Load { size: Size::$size, signed: $signed, ty: $ty, offset: $arg.offset as u32 }
        };
    }
    macro_rules! store {
        ($size:ident, $arg:ident) => {
            Op::Store { size: Size::$size, offset: $arg.offset as u32 }
        };
    }
    macro_rules! atomic {
        ($op:ident, $size:ident, $ty:ident, $arg:ident $(, op: $change:expr)?) => {
            Op::$op { size: Size::$size, ty: $ty, offset: $arg.offset as u32 $(, op: $change)? }
        };
    }
    macro_rules! divide {
        ($ty:ident, $signed:literal, $remainder:literal) => {
            Op::Divide { ty: $ty, signed: $signed, remainder: $remainder }
        };
    }
    macro_rules! from_int {
        ($ty:ident, $int:ident, $signed:literal) => {
            Op::FloatFromInt { ty: $ty, int: $int, signed: $signed }
        };
    }
    macro_rules! to_int {
        ($ty:ident, $int:ident, $signed:literal, $traps:literal) => {
            Op::FloatToInt { ty: $ty, int: $int, signed: $signed, traps: $traps }
        };
    }
    Ok(match op {
        Nop => Op::Nop,
        Unreachable => Op::Unreachable,
        Block { blockty } => Op::Block(block(*blockty)?),
        Loop { blockty } => Op::Loop(block(*blockty)?),
        If { blockty } => Op::If(block(*blockty)?),
        Else => Op::Else,
        End => Op::End,
        Br { relative_depth } => Op::Br(*relative_depth),
        BrIf { relative_depth } => Op::BrIf(*relative_depth),
        BrTable { targets } => {
            let first = scan.targets.len() as u32;
            for target in targets.targets() {
                scan.targets.push(target.map_err(invalid)?);
            }
            scan.targets.push(targets.default());
            Op::BrTable { first, count: targets.len() }
        }
        Return => Op::Return,
        CallIndirect { type_index: 0, table_index: 0 } => Op::Call,
        ReturnCallIndirect { type_index: 0, table_index: 0 } => Op::TailCall,
        Drop => Op::Drop,
        Select => Op::Select,
        LocalGet { local_index } => Op::LocalGet(*local_index),
        LocalSet { local_index } => Op::LocalSet(*local_index),
        LocalTee { local_index } => Op::LocalTee(*local_index),

        I32Const { value } => Op::Const(I32, i64::from(*value as u32)),
        I64Const { value } => Op::Const(I64, *value),
        F32Const { value } => Op::Const(F32, i64::from(value.bits())),
        F64Const { value } => Op::Const(F64, value.bits() as i64),

        I32Load { memarg } => load!(B4, false, I32, memarg),
        I64Load { memarg } => load!(B8, false, I64, memarg),
        F32Load { memarg } => load!(B4, false, F32, memarg),
        F64Load { memarg } => load!(B8, false, F64, memarg),
        I32Load8S { memarg } => load!(B1, true, I32, memarg),
        I32Load8U { memarg } => load!(B1, false, I32, memarg),
        I32Load16S { memarg } => load!(B2, true, I32, memarg),
        I32Load16U { memarg } => load!(B2, false, I32, memarg),
        I64Load8S { memarg } => load!(B1, true, I64, memarg),
        I64Load8U { memarg } => load!(B1, false, I64, memarg),
        I64Load16S { memarg } => load!(B2, true, I64, memarg),
        I64Load16U { memarg } => load!(B2, false, I64, memarg),
        I64Load32S { memarg } => load!(B4, true, I64, memarg),
        I64Load32U { memarg } => load!(B4, false, I64, memarg),
        I32Store8 { memarg } | I64Store8 { memarg } => store!(B1, memarg),
        I32Store16 { memarg } | I64Store16 { memarg } => store!(B2, memarg),
        I32Store { memarg } | I64Store32 { memarg } | F32Store { memarg } => store!(B4, memarg),
        I64Store { memarg } | F64Store { memarg } => store!(B8, memarg),

        I32AtomicLoad { memarg } => atomic!(AtomicLoad, B4, I32, memarg),
        I64AtomicLoad { memarg } => atomic!(AtomicLoad, B8, I64, memarg),
        I32AtomicLoad8U { memarg } => atomic!(AtomicLoad, B1, I32, memarg),
        I32AtomicLoad16U { memarg } => atomic!(AtomicLoad, B2, I32, memarg),
        I64AtomicLoad8U { memarg } => atomic!(AtomicLoad, B1, I64, memarg),
        I64AtomicLoad16U { memarg } => atomic!(AtomicLoad, B2, I64, memarg),
        I64AtomicLoad32U { memarg } => atomic!(AtomicLoad, B4, I64, memarg),
        I32AtomicStore { memarg } => Op::AtomicStore { size: Size::B4, offset: memarg.offset as u32 },
        I64AtomicStore { memarg } => Op::AtomicStore { size: Size::B8, offset: memarg.offset as u32 },
        I32AtomicStore8 { memarg } => Op::AtomicStore { size: Size::B1, offset: memarg.offset as u32 },
        I32AtomicStore16 { memarg } => Op::AtomicStore { size: Size::B2, offset: memarg.offset as u32 },
        I64AtomicStore8 { memarg } => Op::AtomicStore { size: Size::B1, offset: memarg.offset as u32 },
        I64AtomicStore16 { memarg } => Op::AtomicStore { size: Size::B2, offset: memarg.offset as u32 },
        I64AtomicStore32 { memarg } => Op::AtomicStore { size: Size::B4, offset: memarg.offset as u32 },
        I32AtomicRmwAdd { memarg } => atomic!(AtomicChange, B4, I32, memarg, op: AtomicOp::Alu(Alu::Add)),
        I32AtomicRmwSub { memarg } => atomic!(AtomicChange, B4, I32, memarg, op: AtomicOp::Alu(Alu::Sub)),
        I32AtomicRmwAnd { memarg } => atomic!(AtomicChange, B4, I32, memarg, op: AtomicOp::Alu(Alu::And)),
        I32AtomicRmwOr { memarg } => atomic!(AtomicChange, B4, I32, memarg, op: AtomicOp::Alu(Alu::Or)),
        I32AtomicRmwXor { memarg } => atomic!(AtomicChange, B4, I32, memarg, op: AtomicOp::Alu(Alu::Xor)),
        I32AtomicRmwXchg { memarg } => atomic!(AtomicChange, B4, I32, memarg, op: AtomicOp::Swap),
        I32AtomicRmwCmpxchg { memarg } => atomic!(AtomicExchange, B4, I32, memarg),
        I64AtomicRmwAdd { memarg } => atomic!(AtomicChange, B8, I64, memarg, op: AtomicOp::Alu(Alu::Add)),
        I64AtomicRmwSub { memarg } => atomic!(AtomicChange, B8, I64, memarg, op: AtomicOp::Alu(Alu::Sub)),
        I64AtomicRmwAnd { memarg } => atomic!(AtomicChange, B8, I64, memarg, op: AtomicOp::Alu(Alu::And)),
        I64AtomicRmwOr { memarg } => atomic!(AtomicChange, B8, I64, memarg, op: AtomicOp::Alu(Alu::Or)),
        I64AtomicRmwXor { memarg } => atomic!(AtomicChange, B8, I64, memarg, op: AtomicOp::Alu(Alu::Xor)),
        I64AtomicRmwXchg { memarg } => atomic!(AtomicChange, B8, I64, memarg, op: AtomicOp::Swap),
        I64AtomicRmwCmpxchg { memarg } => atomic!(AtomicExchange, B8, I64, memarg),
        I32AtomicRmw8AddU { memarg } => atomic!(AtomicChange, B1, I32, memarg, op: AtomicOp::Alu(Alu::Add)),
        I32AtomicRmw8SubU { memarg } => atomic!(AtomicChange, B1, I32, memarg, op: AtomicOp::Alu(Alu::Sub)),
        I32AtomicRmw8AndU { memarg } => atomic!(AtomicChange, B1, I32, memarg, op: AtomicOp::Alu(Alu::And)),
        I32AtomicRmw8OrU { memarg } => atomic!(AtomicChange, B1, I32, memarg, op: AtomicOp::Alu(Alu::Or)),
        I32AtomicRmw8XorU { memarg } => atomic!(AtomicChange, B1, I32, memarg, op: AtomicOp::Alu(Alu::Xor)),
        I32AtomicRmw8XchgU { memarg } => atomic!(AtomicChange, B1, I32, memarg, op: AtomicOp::Swap),
        I32AtomicRmw8CmpxchgU { memarg } => atomic!(AtomicExchange, B1, I32, memarg),
        I32AtomicRmw16AddU { memarg } => atomic!(AtomicChange, B2, I32, memarg, op: AtomicOp::Alu(Alu::Add)),
        I32AtomicRmw16SubU { memarg } => atomic!(AtomicChange, B2, I32, memarg, op: AtomicOp::Alu(Alu::Sub)),
        I32AtomicRmw16AndU { memarg } => atomic!(AtomicChange, B2, I32, memarg, op: AtomicOp::Alu(Alu::And)),
        I32AtomicRmw16OrU { memarg } => atomic!(AtomicChange, B2, I32, memarg, op: AtomicOp::Alu(Alu::Or)),
        I32AtomicRmw16XorU { memarg } => atomic!(AtomicChange, B2, I32, memarg, op: AtomicOp::Alu(Alu::Xor)),
        I32AtomicRmw16XchgU { memarg } => atomic!(AtomicChange, B2, I32, memarg, op: AtomicOp::Swap),
        I32AtomicRmw16CmpxchgU { memarg } => atomic!(AtomicExchange, B2, I32, memarg),
        I64AtomicRmw8AddU { memarg } => atomic!(AtomicChange, B1, I64, memarg, op: AtomicOp::Alu(Alu::Add)),
        I64AtomicRmw8SubU { memarg } => atomic!(AtomicChange, B1, I64, memarg, op: AtomicOp::Alu(Alu::Sub)),
        I64AtomicRmw8AndU { memarg } => atomic!(AtomicChange, B1, I64, memarg, op: AtomicOp::Alu(Alu::And)),
        I64AtomicRmw8OrU { memarg } => atomic!(AtomicChange, B1, I64, memarg, op: AtomicOp::Alu(Alu::Or)),
        I64AtomicRmw8XorU { memarg } => atomic!(AtomicChange, B1, I64, memarg, op: AtomicOp::Alu(Alu::Xor)),
        I64AtomicRmw8XchgU { memarg } => atomic!(AtomicChange, B1, I64, memarg, op: AtomicOp::Swap),
        I64AtomicRmw8CmpxchgU { memarg } => atomic!(AtomicExchange, B1, I64, memarg),
        I64AtomicRmw16AddU { memarg } => atomic!(AtomicChange, B2, I64, memarg, op: AtomicOp::Alu(Alu::Add)),
        I64AtomicRmw16SubU { memarg } => atomic!(AtomicChange, B2, I64, memarg, op: AtomicOp::Alu(Alu::Sub)),
        I64AtomicRmw16AndU { memarg } => atomic!(AtomicChange, B2, I64, memarg, op: AtomicOp::Alu(Alu::And)),
        I64AtomicRmw16OrU { memarg } => atomic!(AtomicChange, B2, I64, memarg, op: AtomicOp::Alu(Alu::Or)),
        I64AtomicRmw16XorU { memarg } => atomic!(AtomicChange, B2, I64, memarg, op: AtomicOp::Alu(Alu::Xor)),
        I64AtomicRmw16XchgU { memarg } => atomic!(AtomicChange, B2, I64, memarg, op: AtomicOp::Swap),
        I64AtomicRmw16CmpxchgU { memarg } => atomic!(AtomicExchange, B2, I64, memarg),
        I64AtomicRmw32AddU { memarg } => atomic!(AtomicChange, B4, I64, memarg, op: AtomicOp::Alu(Alu::Add)),
        I64AtomicRmw32SubU { memarg } => atomic!(AtomicChange, B4, I64, memarg, op: AtomicOp::Alu(Alu::Sub)),
        I64AtomicRmw32AndU { memarg } => atomic!(AtomicChange, B4, I64, memarg, op: AtomicOp::Alu(Alu::And)),
        I64AtomicRmw32OrU { memarg } => atomic!(AtomicChange, B4, I64, memarg, op: AtomicOp::Alu(Alu::Or)),
        I64AtomicRmw32XorU { memarg } => atomic!(AtomicChange, B4, I64, memarg, op: AtomicOp::Alu(Alu::Xor)),
        I64AtomicRmw32XchgU { memarg } => atomic!(AtomicChange, B4, I64, memarg, op: AtomicOp::Swap),
        I64AtomicRmw32CmpxchgU { memarg } => atomic!(AtomicExchange, B4, I64, memarg),
        AtomicFence { .. } => Op::Fence,

        I32Eqz => Op::IsZero(I32),
        I64Eqz => Op::IsZero(I64),
        I32Eq => Op::Compare(Cond::Eq, I32),
        I32Ne => Op::Compare(Cond::Ne, I32),
        I32LtS => Op::Compare(Cond::LtS, I32),
        I32LtU => Op::Compare(Cond::LtU, I32),
        I32GtS => Op::Compare(Cond::GtS, I32),
        I32GtU => Op::Compare(Cond::GtU, I32),
        I32LeS => Op::Compare(Cond::LeS, I32),
        I32LeU => Op::Compare(Cond::LeU, I32),
        I32GeS => Op::Compare(Cond::GeS, I32),
        I32GeU => Op::Compare(Cond::GeU, I32),
        I64Eq => Op::Compare(Cond::Eq, I64),
        I64Ne => Op::Compare(Cond::Ne, I64),
        I64LtS => Op::Compare(Cond::LtS, I64),
        I64LtU => Op::Compare(Cond::LtU, I64),
        I64GtS => Op::Compare(Cond::GtS, I64),
        I64GtU => Op::Compare(Cond::GtU, I64),
        I64LeS => Op::Compare(Cond::LeS, I64),
        I64LeU => Op::Compare(Cond::LeU, I64),
        I64GeS => Op::Compare(Cond::GeS, I64),
        I64GeU => Op::Compare(Cond::GeU, I64),
        F32Eq => Op::FloatCompare(FloatCond::Eq, F32),
        F32Ne => Op::FloatCompare(FloatCond::Ne, F32),
        F32Lt => Op::FloatCompare(FloatCond::Lt, F32),
        F32Gt => Op::FloatCompare(FloatCond::Gt, F32),
        F32Le => Op::FloatCompare(FloatCond::Le, F32),
        F32Ge => Op::FloatCompare(FloatCond::Ge, F32),
        F64Eq => Op::FloatCompare(FloatCond::Eq, F64),
        F64Ne => Op::FloatCompare(FloatCond::Ne, F64),
        F64Lt => Op::FloatCompare(FloatCond::Lt, F64),
        F64Gt => Op::FloatCompare(FloatCond::Gt, F64),
        F64Le => Op::FloatCompare(FloatCond::Le, F64),
        F64Ge => Op::FloatCompare(FloatCond::Ge, F64),

        I32Add => Op::Alu(Alu::Add, I32),
        I32Sub => Op::Alu(Alu::Sub, I32),
        I32Mul => Op::Alu(Alu::Mul, I32),
        I32And => Op::Alu(Alu::And, I32),
        I32Or => Op::Alu(Alu::Or, I32),
        I32Xor => Op::Alu(Alu::Xor, I32),
        I64Add => Op::Alu(Alu::Add, I64),
        I64Sub => Op::Alu(Alu::Sub, I64),
        I64Mul => Op::Alu(Alu::Mul, I64),
        I64And => Op::Alu(Alu::And, I64),
        I64Or => Op::Alu(Alu::Or, I64),
        I64Xor => Op::Alu(Alu::Xor, I64),
        I32Shl => Op::Shift(Shift::Left, I32),
        I32ShrS => Op::Shift(Shift::RightSigned, I32),
        I32ShrU => Op::Shift(Shift::RightUnsigned, I32),
        I32Rotl => Op::Shift(Shift::RotateLeft, I32),
        I32Rotr => Op::Shift(Shift::RotateRight, I32),
        I64Shl => Op::Shift(Shift::Left, I64),
        I64ShrS => Op::Shift(Shift::RightSigned, I64),
        I64ShrU => Op::Shift(Shift::RightUnsigned, I64),
        I64Rotl => Op::Shift(Shift::RotateLeft, I64),
        I64Rotr => Op::Shift(Shift::RotateRight, I64),
        I32DivS => divide!(I32, true, false),
        I32DivU => divide!(I32, false, false),
        I32RemS => divide!(I32, true, true),
        I32RemU => divide!(I32, false, true),
        I64DivS => divide!(I64, true, false),
        I64DivU => divide!(I64, false, false),
        I64RemS => divide!(I64, true, true),
        I64RemU => divide!(I64, false, true),
        I32Clz => Op::Count(Count::Leading, I32),
        I32Ctz => Op::Count(Count::Trailing, I32),
        I32Popcnt => Op::Count(Count::Ones, I32),
        I64Clz => Op::Count(Count::Leading, I64),
        I64Ctz => Op::Count(Count::Trailing, I64),
        I64Popcnt => Op::Count(Count::Ones, I64),
        I32WrapI64 => Op::Wrap,
        I64ExtendI32U => Op::ZeroExtend,
        I64ExtendI32S | I64Extend32S => Op::SignExtend(32, I64),
        I32Extend8S => Op::SignExtend(8, I32),
        I32Extend16S => Op::SignExtend(16, I32),
        I64Extend8S => Op::SignExtend(8, I64),
        I64Extend16S => Op::SignExtend(16, I64),

        F32Add => Op::FloatBinary(FloatBinary::Add, F32),
        F32Sub => Op::FloatBinary(FloatBinary::Sub, F32),
        F32Mul => Op::FloatBinary(FloatBinary::Mul, F32),
        F32Div => Op::FloatBinary(FloatBinary::Div, F32),
        F32Min => Op::FloatBinary(FloatBinary::Min, F32),
        F32Max => Op::FloatBinary(FloatBinary::Max, F32),
        F32Copysign => Op::FloatBinary(FloatBinary::CopySign, F32),
        F64Add => Op::FloatBinary(FloatBinary::Add, F64),
        F64Sub => Op::FloatBinary(FloatBinary::Sub, F64),
        F64Mul => Op::FloatBinary(FloatBinary::Mul, F64),
        F64Div => Op::FloatBinary(FloatBinary::Div, F64),
        F64Min => Op::FloatBinary(FloatBinary::Min, F64),
        F64Max => Op::FloatBinary(FloatBinary::Max, F64),
        F64Copysign => Op::FloatBinary(FloatBinary::CopySign, F64),
        F32Abs => Op::FloatUnary(FloatUnary::Abs, F32),
        F32Neg => Op::FloatUnary(FloatUnary::Neg, F32),
        F32Sqrt => Op::FloatUnary(FloatUnary::Sqrt, F32),
        F32Ceil => Op::FloatUnary(FloatUnary::Ceil, F32),
        F32Floor => Op::FloatUnary(FloatUnary::Floor, F32),
        F32Trunc => Op::FloatUnary(FloatUnary::Trunc, F32),
        F32Nearest => Op::FloatUnary(FloatUnary::Nearest, F32),
        F64Abs => Op::FloatUnary(FloatUnary::Abs, F64),
        F64Neg => Op::FloatUnary(FloatUnary::Neg, F64),
        F64Sqrt => Op::FloatUnary(FloatUnary::Sqrt, F64),
        F64Ceil => Op::FloatUnary(FloatUnary::Ceil, F64),
        F64Floor => Op::FloatUnary(FloatUnary::Floor, F64),
        F64Trunc => Op::FloatUnary(FloatUnary::Trunc, F64),
        F64Nearest => Op::FloatUnary(FloatUnary::Nearest, F64),
        F32DemoteF64 => Op::FloatConvert(F32),
        F64PromoteF32 => Op::FloatConvert(F64),
        F32ConvertI32S => from_int!(F32, I32, true),
        F32ConvertI32U => from_int!(F32, I32, false),
        F32ConvertI64S => from_int!(F32, I64, true),
        F32ConvertI64U => from_int!(F32, I64, false),
        F64ConvertI32S => from_int!(F64, I32, true),
        F64ConvertI32U => from_int!(F64, I32, false),
        F64ConvertI64S => from_int!(F64, I64, true),
        F64ConvertI64U => from_int!(F64, I64, false),
        I32TruncSatF32S => to_int!(F32, I32, true, false),
        I32TruncF32S => to_int!(F32, I32, true, true),
        I32TruncSatF32U => to_int!(F32, I32, false, false),
        I32TruncF32U => to_int!(F32, I32, false, true),
        I32TruncSatF64S => to_int!(F64, I32, true, false),
        I32TruncF64S => to_int!(F64, I32, true, true),
        I32TruncSatF64U => to_int!(F64, I32, false, false),
        I32TruncF64U => to_int!(F64, I32, false, true),
        I64TruncSatF32S => to_int!(F32, I64, true, false),
        I64TruncF32S => to_int!(F32, I64, true, true),
        I64TruncSatF32U => to_int!(F32, I64, false, false),
        I64TruncF32U => to_int!(F32, I64, false, true),
        I64TruncSatF64S => to_int!(F64, I64, true, false),
        I64TruncF64S => to_int!(F64, I64, true, true),
        I64TruncSatF64U => to_int!(F64, I64, false, false),
        I64TruncF64U => to_int!(F64, I64, false, true),
        I32ReinterpretF32 => Op::Reinterpret(I32),
        I64ReinterpretF64 => Op::Reinterpret(I64),
        F32ReinterpretI32 => Op::Reinterpret(F32),
        F64ReinterpretI64 => Op::Reinterpret(F64),

        op => return Err(Error::Unsupported(format!("{op:?}"))),
    })
}

/// The same for vectors: those that kwemu uses. These are the ones that AArch64 has
/// instructions for, more or less.
#[inline(always)]
fn supported_vector(op: &Operator, scan: &mut Scan) -> Result<Op, Error> {
    use Operator::*;
    use Size::*;
    Ok(match op {
        V128Const { value } => Op::VectorConst(scan.vector(*value.bytes())),
        I8x16Shuffle { lanes } => Op::Shuffle(scan.vector(*lanes)),
        V128Load { memarg } => Op::Load { size: B16, signed: false, ty: V128, offset: memarg.offset as u32 },
        V128Store { memarg } => Op::Store { size: B16, offset: memarg.offset as u32 },
        V128Load8Splat { memarg } => Op::LoadSplat { size: B1, offset: memarg.offset as u32 },
        V128Load8Lane { memarg, lane } => {
            Op::LoadLane { size: B1, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Store8Lane { memarg, lane } => {
            Op::StoreLane { size: B1, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Load16Splat { memarg } => Op::LoadSplat { size: B2, offset: memarg.offset as u32 },
        V128Load16Lane { memarg, lane } => {
            Op::LoadLane { size: B2, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Store16Lane { memarg, lane } => {
            Op::StoreLane { size: B2, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Load32Splat { memarg } => Op::LoadSplat { size: B4, offset: memarg.offset as u32 },
        V128Load32Lane { memarg, lane } => {
            Op::LoadLane { size: B4, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Store32Lane { memarg, lane } => {
            Op::StoreLane { size: B4, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Load64Splat { memarg } => Op::LoadSplat { size: B8, offset: memarg.offset as u32 },
        V128Load64Lane { memarg, lane } => {
            Op::LoadLane { size: B8, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Store64Lane { memarg, lane } => {
            Op::StoreLane { size: B8, lane: *lane, offset: memarg.offset as u32 }
        }
        V128Load32Zero { memarg } => Op::LoadZero { size: B4, offset: memarg.offset as u32 },
        V128Load64Zero { memarg } => Op::LoadZero { size: B8, offset: memarg.offset as u32 },

        V128Not => Op::VectorUnary(VectorUnary::Not),
        V128And => Op::VectorBinary(VectorBinary::And),
        V128Or => Op::VectorBinary(VectorBinary::Or),
        V128Xor => Op::VectorBinary(VectorBinary::Xor),
        V128AndNot => Op::VectorBinary(VectorBinary::AndNot),
        V128Bitselect => Op::VectorTernary(VectorTernary::Select),
        V128AnyTrue => Op::AnyTrue,

        I8x16Splat => Op::Splat(I32, B1),
        I8x16ExtractLaneS { lane } => Op::Extract { ty: I32, size: B1, signed: true, lane: *lane },
        I8x16ExtractLaneU { lane } => Op::Extract { ty: I32, size: B1, signed: false, lane: *lane },
        I8x16ReplaceLane { lane } => Op::Replace { ty: I32, size: B1, lane: *lane },
        I16x8Splat => Op::Splat(I32, B2),
        I16x8ExtractLaneS { lane } => Op::Extract { ty: I32, size: B2, signed: true, lane: *lane },
        I16x8ExtractLaneU { lane } => Op::Extract { ty: I32, size: B2, signed: false, lane: *lane },
        I16x8ReplaceLane { lane } => Op::Replace { ty: I32, size: B2, lane: *lane },
        I32x4Splat => Op::Splat(I32, B4),
        I32x4ExtractLane { lane } => Op::Extract { ty: I32, size: B4, signed: false, lane: *lane },
        I32x4ReplaceLane { lane } => Op::Replace { ty: I32, size: B4, lane: *lane },
        I64x2Splat => Op::Splat(I64, B8),
        I64x2ExtractLane { lane } => Op::Extract { ty: I64, size: B8, signed: false, lane: *lane },
        I64x2ReplaceLane { lane } => Op::Replace { ty: I64, size: B8, lane: *lane },
        F32x4Splat => Op::Splat(F32, B4),
        F32x4ExtractLane { lane } => Op::Extract { ty: F32, size: B4, signed: false, lane: *lane },
        F32x4ReplaceLane { lane } => Op::Replace { ty: F32, size: B4, lane: *lane },
        F64x2Splat => Op::Splat(F64, B8),
        F64x2ExtractLane { lane } => Op::Extract { ty: F64, size: B8, signed: false, lane: *lane },
        F64x2ReplaceLane { lane } => Op::Replace { ty: F64, size: B8, lane: *lane },

        I8x16AllTrue => Op::AllTrue(B1),
        I8x16Abs => Op::VectorUnary(VectorUnary::Abs(B1)),
        I8x16Neg => Op::VectorUnary(VectorUnary::Neg(B1)),
        I8x16Shl => Op::VectorShift(Shift::Left, B1),
        I8x16ShrS => Op::VectorShift(Shift::RightSigned, B1),
        I8x16ShrU => Op::VectorShift(Shift::RightUnsigned, B1),
        I8x16Add => Op::VectorBinary(VectorBinary::Add(B1)),
        I8x16Sub => Op::VectorBinary(VectorBinary::Sub(B1)),
        I8x16Eq => Op::VectorBinary(VectorBinary::Compare(Cond::Eq, B1)),
        I8x16Ne => Op::VectorBinary(VectorBinary::Compare(Cond::Ne, B1)),
        I8x16LtS => Op::VectorBinary(VectorBinary::Compare(Cond::LtS, B1)),
        I8x16LtU => Op::VectorBinary(VectorBinary::Compare(Cond::LtU, B1)),
        I8x16GtS => Op::VectorBinary(VectorBinary::Compare(Cond::GtS, B1)),
        I8x16GtU => Op::VectorBinary(VectorBinary::Compare(Cond::GtU, B1)),
        I8x16LeS => Op::VectorBinary(VectorBinary::Compare(Cond::LeS, B1)),
        I8x16LeU => Op::VectorBinary(VectorBinary::Compare(Cond::LeU, B1)),
        I8x16GeS => Op::VectorBinary(VectorBinary::Compare(Cond::GeS, B1)),
        I8x16GeU => Op::VectorBinary(VectorBinary::Compare(Cond::GeU, B1)),
        I8x16AddSatS => Op::VectorBinary(VectorBinary::AddSaturated { size: B1, signed: true }),
        I8x16SubSatS => Op::VectorBinary(VectorBinary::SubSaturated { size: B1, signed: true }),
        I8x16MinS => Op::VectorBinary(VectorBinary::Min { size: B1, signed: true }),
        I8x16MaxS => Op::VectorBinary(VectorBinary::Max { size: B1, signed: true }),
        I8x16AddSatU => Op::VectorBinary(VectorBinary::AddSaturated { size: B1, signed: false }),
        I8x16SubSatU => Op::VectorBinary(VectorBinary::SubSaturated { size: B1, signed: false }),
        I8x16MinU => Op::VectorBinary(VectorBinary::Min { size: B1, signed: false }),
        I8x16MaxU => Op::VectorBinary(VectorBinary::Max { size: B1, signed: false }),
        I8x16AvgrU => Op::VectorBinary(VectorBinary::Average(B1)),
        I16x8AllTrue => Op::AllTrue(B2),
        I16x8Abs => Op::VectorUnary(VectorUnary::Abs(B2)),
        I16x8Neg => Op::VectorUnary(VectorUnary::Neg(B2)),
        I16x8Shl => Op::VectorShift(Shift::Left, B2),
        I16x8ShrS => Op::VectorShift(Shift::RightSigned, B2),
        I16x8ShrU => Op::VectorShift(Shift::RightUnsigned, B2),
        I16x8Add => Op::VectorBinary(VectorBinary::Add(B2)),
        I16x8Sub => Op::VectorBinary(VectorBinary::Sub(B2)),
        I16x8Mul => Op::VectorBinary(VectorBinary::Mul(B2)),
        I16x8Eq => Op::VectorBinary(VectorBinary::Compare(Cond::Eq, B2)),
        I16x8Ne => Op::VectorBinary(VectorBinary::Compare(Cond::Ne, B2)),
        I16x8LtS => Op::VectorBinary(VectorBinary::Compare(Cond::LtS, B2)),
        I16x8LtU => Op::VectorBinary(VectorBinary::Compare(Cond::LtU, B2)),
        I16x8GtS => Op::VectorBinary(VectorBinary::Compare(Cond::GtS, B2)),
        I16x8GtU => Op::VectorBinary(VectorBinary::Compare(Cond::GtU, B2)),
        I16x8LeS => Op::VectorBinary(VectorBinary::Compare(Cond::LeS, B2)),
        I16x8LeU => Op::VectorBinary(VectorBinary::Compare(Cond::LeU, B2)),
        I16x8GeS => Op::VectorBinary(VectorBinary::Compare(Cond::GeS, B2)),
        I16x8GeU => Op::VectorBinary(VectorBinary::Compare(Cond::GeU, B2)),
        I16x8AddSatS => Op::VectorBinary(VectorBinary::AddSaturated { size: B2, signed: true }),
        I16x8SubSatS => Op::VectorBinary(VectorBinary::SubSaturated { size: B2, signed: true }),
        I16x8MinS => Op::VectorBinary(VectorBinary::Min { size: B2, signed: true }),
        I16x8MaxS => Op::VectorBinary(VectorBinary::Max { size: B2, signed: true }),
        I16x8AddSatU => Op::VectorBinary(VectorBinary::AddSaturated { size: B2, signed: false }),
        I16x8SubSatU => Op::VectorBinary(VectorBinary::SubSaturated { size: B2, signed: false }),
        I16x8MinU => Op::VectorBinary(VectorBinary::Min { size: B2, signed: false }),
        I16x8MaxU => Op::VectorBinary(VectorBinary::Max { size: B2, signed: false }),
        I16x8AvgrU => Op::VectorBinary(VectorBinary::Average(B2)),
        I32x4AllTrue => Op::AllTrue(B4),
        I32x4Abs => Op::VectorUnary(VectorUnary::Abs(B4)),
        I32x4Neg => Op::VectorUnary(VectorUnary::Neg(B4)),
        I32x4Shl => Op::VectorShift(Shift::Left, B4),
        I32x4ShrS => Op::VectorShift(Shift::RightSigned, B4),
        I32x4ShrU => Op::VectorShift(Shift::RightUnsigned, B4),
        I32x4Add => Op::VectorBinary(VectorBinary::Add(B4)),
        I32x4Sub => Op::VectorBinary(VectorBinary::Sub(B4)),
        I32x4Mul => Op::VectorBinary(VectorBinary::Mul(B4)),
        I32x4Eq => Op::VectorBinary(VectorBinary::Compare(Cond::Eq, B4)),
        I32x4Ne => Op::VectorBinary(VectorBinary::Compare(Cond::Ne, B4)),
        I32x4LtS => Op::VectorBinary(VectorBinary::Compare(Cond::LtS, B4)),
        I32x4LtU => Op::VectorBinary(VectorBinary::Compare(Cond::LtU, B4)),
        I32x4GtS => Op::VectorBinary(VectorBinary::Compare(Cond::GtS, B4)),
        I32x4GtU => Op::VectorBinary(VectorBinary::Compare(Cond::GtU, B4)),
        I32x4LeS => Op::VectorBinary(VectorBinary::Compare(Cond::LeS, B4)),
        I32x4LeU => Op::VectorBinary(VectorBinary::Compare(Cond::LeU, B4)),
        I32x4GeS => Op::VectorBinary(VectorBinary::Compare(Cond::GeS, B4)),
        I32x4GeU => Op::VectorBinary(VectorBinary::Compare(Cond::GeU, B4)),
        I32x4MinS => Op::VectorBinary(VectorBinary::Min { size: B4, signed: true }),
        I32x4MaxS => Op::VectorBinary(VectorBinary::Max { size: B4, signed: true }),
        I32x4MinU => Op::VectorBinary(VectorBinary::Min { size: B4, signed: false }),
        I32x4MaxU => Op::VectorBinary(VectorBinary::Max { size: B4, signed: false }),
        I64x2AllTrue => Op::AllTrue(B8),
        I64x2Abs => Op::VectorUnary(VectorUnary::Abs(B8)),
        I64x2Neg => Op::VectorUnary(VectorUnary::Neg(B8)),
        I64x2Shl => Op::VectorShift(Shift::Left, B8),
        I64x2ShrS => Op::VectorShift(Shift::RightSigned, B8),
        I64x2ShrU => Op::VectorShift(Shift::RightUnsigned, B8),
        I64x2Add => Op::VectorBinary(VectorBinary::Add(B8)),
        I64x2Sub => Op::VectorBinary(VectorBinary::Sub(B8)),
        I64x2Eq => Op::VectorBinary(VectorBinary::Compare(Cond::Eq, B8)),
        I64x2Ne => Op::VectorBinary(VectorBinary::Compare(Cond::Ne, B8)),
        I64x2LtS => Op::VectorBinary(VectorBinary::Compare(Cond::LtS, B8)),
        I64x2GtS => Op::VectorBinary(VectorBinary::Compare(Cond::GtS, B8)),
        I64x2LeS => Op::VectorBinary(VectorBinary::Compare(Cond::LeS, B8)),
        I64x2GeS => Op::VectorBinary(VectorBinary::Compare(Cond::GeS, B8)),

        I8x16Popcnt => Op::VectorUnary(VectorUnary::CountOnes),
        I8x16Swizzle => Op::VectorBinary(VectorBinary::Swizzle),
        I16x8Q15MulrSatS => Op::VectorBinary(VectorBinary::MulHigh),
        I32x4DotI16x8S => Op::VectorBinary(VectorBinary::Dot),
        I16x8ExtAddPairwiseI8x16S => Op::VectorUnary(VectorUnary::PairwiseAdd { from: B1, signed: true }),
        I8x16NarrowI16x8S => Op::VectorBinary(VectorBinary::Narrow { from: B2, signed: true }),
        I16x8ExtendLowI8x16S => Op::VectorUnary(VectorUnary::Extend { from: B1, signed: true, high: false }),
        I16x8ExtMulLowI8x16S => {
            Op::VectorBinary(VectorBinary::MulWide { from: B1, signed: true, high: false })
        }
        I16x8ExtendHighI8x16S => Op::VectorUnary(VectorUnary::Extend { from: B1, signed: true, high: true }),
        I16x8ExtMulHighI8x16S => {
            Op::VectorBinary(VectorBinary::MulWide { from: B1, signed: true, high: true })
        }
        I16x8ExtAddPairwiseI8x16U => Op::VectorUnary(VectorUnary::PairwiseAdd { from: B1, signed: false }),
        I8x16NarrowI16x8U => Op::VectorBinary(VectorBinary::Narrow { from: B2, signed: false }),
        I16x8ExtendLowI8x16U => Op::VectorUnary(VectorUnary::Extend { from: B1, signed: false, high: false }),
        I16x8ExtMulLowI8x16U => {
            Op::VectorBinary(VectorBinary::MulWide { from: B1, signed: false, high: false })
        }
        I16x8ExtendHighI8x16U => Op::VectorUnary(VectorUnary::Extend { from: B1, signed: false, high: true }),
        I16x8ExtMulHighI8x16U => {
            Op::VectorBinary(VectorBinary::MulWide { from: B1, signed: false, high: true })
        }
        I32x4ExtAddPairwiseI16x8S => Op::VectorUnary(VectorUnary::PairwiseAdd { from: B2, signed: true }),
        I16x8NarrowI32x4S => Op::VectorBinary(VectorBinary::Narrow { from: B4, signed: true }),
        I32x4ExtendLowI16x8S => Op::VectorUnary(VectorUnary::Extend { from: B2, signed: true, high: false }),
        I32x4ExtMulLowI16x8S => {
            Op::VectorBinary(VectorBinary::MulWide { from: B2, signed: true, high: false })
        }
        I32x4ExtendHighI16x8S => Op::VectorUnary(VectorUnary::Extend { from: B2, signed: true, high: true }),
        I32x4ExtMulHighI16x8S => {
            Op::VectorBinary(VectorBinary::MulWide { from: B2, signed: true, high: true })
        }
        I32x4ExtAddPairwiseI16x8U => Op::VectorUnary(VectorUnary::PairwiseAdd { from: B2, signed: false }),
        I16x8NarrowI32x4U => Op::VectorBinary(VectorBinary::Narrow { from: B4, signed: false }),
        I32x4ExtendLowI16x8U => Op::VectorUnary(VectorUnary::Extend { from: B2, signed: false, high: false }),
        I32x4ExtMulLowI16x8U => {
            Op::VectorBinary(VectorBinary::MulWide { from: B2, signed: false, high: false })
        }
        I32x4ExtendHighI16x8U => Op::VectorUnary(VectorUnary::Extend { from: B2, signed: false, high: true }),
        I32x4ExtMulHighI16x8U => {
            Op::VectorBinary(VectorBinary::MulWide { from: B2, signed: false, high: true })
        }
        I64x2ExtendLowI32x4S => Op::VectorUnary(VectorUnary::Extend { from: B4, signed: true, high: false }),
        I64x2ExtMulLowI32x4S => {
            Op::VectorBinary(VectorBinary::MulWide { from: B4, signed: true, high: false })
        }
        I64x2ExtendHighI32x4S => Op::VectorUnary(VectorUnary::Extend { from: B4, signed: true, high: true }),
        I64x2ExtMulHighI32x4S => {
            Op::VectorBinary(VectorBinary::MulWide { from: B4, signed: true, high: true })
        }
        I64x2ExtendLowI32x4U => Op::VectorUnary(VectorUnary::Extend { from: B4, signed: false, high: false }),
        I64x2ExtMulLowI32x4U => {
            Op::VectorBinary(VectorBinary::MulWide { from: B4, signed: false, high: false })
        }
        I64x2ExtendHighI32x4U => Op::VectorUnary(VectorUnary::Extend { from: B4, signed: false, high: true }),
        I64x2ExtMulHighI32x4U => {
            Op::VectorBinary(VectorBinary::MulWide { from: B4, signed: false, high: true })
        }

        F32x4Abs => Op::VectorUnary(VectorUnary::Float(FloatUnary::Abs, W32)),
        F32x4Neg => Op::VectorUnary(VectorUnary::Float(FloatUnary::Neg, W32)),
        F32x4Sqrt => Op::VectorUnary(VectorUnary::Float(FloatUnary::Sqrt, W32)),
        F32x4Ceil => Op::VectorUnary(VectorUnary::Float(FloatUnary::Ceil, W32)),
        F32x4Floor => Op::VectorUnary(VectorUnary::Float(FloatUnary::Floor, W32)),
        F32x4Trunc => Op::VectorUnary(VectorUnary::Float(FloatUnary::Trunc, W32)),
        F32x4Nearest => Op::VectorUnary(VectorUnary::Float(FloatUnary::Nearest, W32)),
        F32x4Add => Op::VectorBinary(VectorBinary::Float(FloatBinary::Add, W32)),
        F32x4Sub => Op::VectorBinary(VectorBinary::Float(FloatBinary::Sub, W32)),
        F32x4Mul => Op::VectorBinary(VectorBinary::Float(FloatBinary::Mul, W32)),
        F32x4Div => Op::VectorBinary(VectorBinary::Float(FloatBinary::Div, W32)),
        F32x4Min => Op::VectorBinary(VectorBinary::Float(FloatBinary::Min, W32)),
        F32x4Max => Op::VectorBinary(VectorBinary::Float(FloatBinary::Max, W32)),
        F32x4Eq => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Eq, W32)),
        F32x4Ne => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Ne, W32)),
        F32x4Lt => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Lt, W32)),
        F32x4Gt => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Gt, W32)),
        F32x4Le => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Le, W32)),
        F32x4Ge => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Ge, W32)),
        F32x4RelaxedMadd => Op::VectorTernary(VectorTernary::MulAdd(W32)),
        F32x4RelaxedNmadd => Op::VectorTernary(VectorTernary::MulSub(W32)),
        F64x2Abs => Op::VectorUnary(VectorUnary::Float(FloatUnary::Abs, W64)),
        F64x2Neg => Op::VectorUnary(VectorUnary::Float(FloatUnary::Neg, W64)),
        F64x2Sqrt => Op::VectorUnary(VectorUnary::Float(FloatUnary::Sqrt, W64)),
        F64x2Ceil => Op::VectorUnary(VectorUnary::Float(FloatUnary::Ceil, W64)),
        F64x2Floor => Op::VectorUnary(VectorUnary::Float(FloatUnary::Floor, W64)),
        F64x2Trunc => Op::VectorUnary(VectorUnary::Float(FloatUnary::Trunc, W64)),
        F64x2Nearest => Op::VectorUnary(VectorUnary::Float(FloatUnary::Nearest, W64)),
        F64x2Add => Op::VectorBinary(VectorBinary::Float(FloatBinary::Add, W64)),
        F64x2Sub => Op::VectorBinary(VectorBinary::Float(FloatBinary::Sub, W64)),
        F64x2Mul => Op::VectorBinary(VectorBinary::Float(FloatBinary::Mul, W64)),
        F64x2Div => Op::VectorBinary(VectorBinary::Float(FloatBinary::Div, W64)),
        F64x2Min => Op::VectorBinary(VectorBinary::Float(FloatBinary::Min, W64)),
        F64x2Max => Op::VectorBinary(VectorBinary::Float(FloatBinary::Max, W64)),
        F64x2Eq => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Eq, W64)),
        F64x2Ne => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Ne, W64)),
        F64x2Lt => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Lt, W64)),
        F64x2Gt => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Gt, W64)),
        F64x2Le => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Le, W64)),
        F64x2Ge => Op::VectorBinary(VectorBinary::FloatCompare(FloatCond::Ge, W64)),
        F64x2RelaxedMadd => Op::VectorTernary(VectorTernary::MulAdd(W64)),
        F64x2RelaxedNmadd => Op::VectorTernary(VectorTernary::MulSub(W64)),
        F32x4ConvertI32x4S => Op::VectorUnary(VectorUnary::FromInt { signed: true }),
        I32x4TruncSatF32x4S => Op::VectorUnary(VectorUnary::ToInt { signed: true }),
        F32x4ConvertI32x4U => Op::VectorUnary(VectorUnary::FromInt { signed: false }),
        I32x4TruncSatF32x4U => Op::VectorUnary(VectorUnary::ToInt { signed: false }),
        F32x4DemoteF64x2Zero => Op::VectorUnary(VectorUnary::Demote),
        F64x2PromoteLowF32x4 => Op::VectorUnary(VectorUnary::Promote),

        op => return Err(Error::Unsupported(format!("{op:?}"))),
    })
}
