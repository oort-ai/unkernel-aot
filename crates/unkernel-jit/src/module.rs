//! What a module has to look like, and what its function does.

use wasmparser::{
    BinaryReaderError, BlockType, FuncToValidate, FuncType, FuncValidator, FuncValidatorAllocations,
    FunctionBody, Operator, Parser, Payload, TypeRef, ValType, ValidPayload, Validator, ValidatorResources,
    VisitOperator, WasmFeatures, WasmModuleResources,
};

use crate::compile::Scan;
use crate::ops::{
    Alu, Cond, Count, FloatBinary, FloatCond, FloatUnary, Op, Shift, Size,
    Type::{self, F32, F64, I32, I64},
};
use crate::{Error, MAX_MODULE};

/// Integers, floats, and what [`supported`] knows beyond WebAssembly 1.0.
const FEATURES: WasmFeatures = WasmFeatures::WASM1
    .union(WasmFeatures::SIGN_EXTENSION)
    .union(WasmFeatures::SATURATING_FLOAT_TO_INT)
    .union(WasmFeatures::TAIL_CALL);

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

    wasmparser::for_each_visit_operator!(visit);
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
