//! What the compiler asks of a processor's assembler.

/// How much of a register an operation is about. What it leaves in the upper half,
/// if that is `W32`, is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    W32,
    W64,
}

impl Width {
    pub fn bits(self) -> u32 {
        match self {
            Width::W32 => 32,
            Width::W64 => 64,
        }
    }
}

/// Where an integer comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand<R> {
    Reg(R),
    /// Of which 32-bit operations use the lower half.
    Imm(i64),
    /// In the frame, counted in 8 bytes.
    Slot(u32),
}

/// In the guest's memory. The sum was checked.
#[derive(Clone, Copy, Debug)]
pub struct Address<R> {
    /// All of its 64 bits count.
    pub base: Option<R>,
    pub offset: u64,
}

/// Of an access, or of the lanes of a vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Size {
    B1,
    B2,
    B4,
    B8,
    /// Only of vectors.
    B16,
}

impl Size {
    pub fn bytes(self) -> u64 {
        1 << self as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Mul,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Left,
    RightSigned,
    RightUnsigned,
    RotateLeft,
    RotateRight,
}

/// Of integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq,
    Ne,
    LtS,
    GeS,
    LtU,
    GeU,
    GtS,
    LeS,
    GtU,
    LeU,
}

impl Cond {
    pub fn negate(self) -> Self {
        use Cond::*;
        match self {
            Eq => Ne,
            Ne => Eq,
            LtS => GeS,
            GeS => LtS,
            LtU => GeU,
            GeU => LtU,
            GtS => LeS,
            LeS => GtS,
            GtU => LeU,
            LeU => GtU,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatCond {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatBinary {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
    CopySign,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatUnary {
    Abs,
    Neg,
    Sqrt,
    Ceil,
    Floor,
    Trunc,
    Nearest,
}

/// A place in the code, which may be known later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(pub u32);

/// What an assembler needs to know for the start and the end of the function.
pub struct Frame<R> {
    /// How many slots it has.
    pub slots: u32,
    /// Registers that belong to the caller.
    pub saved: Vec<R>,
    pub context: u32,
    /// Where the function's parameters go, if anywhere: `Reg` or `Slot`.
    pub params: [Option<Operand<R>>; 4],
    /// What has to be 0 at the start, in the same form.
    pub zero: Vec<Operand<R>>,
    /// The largest values that the first two parameters may have, if that matters.
    pub limits: [Option<u64>; 2],
    /// The address of the guest's memory.
    pub memory: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    I32,
    I64,
    F32,
    F64,
    /// 16 bytes, in little endian order.
    V128,
}

impl Type {
    /// Not of vectors.
    pub fn width(self) -> Width {
        debug_assert_ne!(self, Type::V128);
        if matches!(self, Type::I32 | Type::F32) { Width::W32 } else { Width::W64 }
    }

    /// Whether it goes to the registers for floats.
    pub fn is_float(self) -> bool {
        matches!(self, Type::F32 | Type::F64 | Type::V128)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    Leading,
    Trailing,
    Ones,
}

/// What changes a vector. A [`Size`] is that of the lanes, which are integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorUnary {
    Abs(Size),
    Neg(Size),
    Not,
    /// In each byte.
    CountOnes,
    /// Of neighbours, to lanes of twice the size.
    PairwiseAdd {
        from: Size,
        signed: bool,
    },
    /// Half of the lanes, to twice their size.
    Extend {
        from: Size,
        signed: bool,
        high: bool,
    },
    Float(FloatUnary, Width),
    /// From `i32` to `f32`, and back to the nearest one towards zero.
    FromInt {
        signed: bool,
    },
    ToInt {
        signed: bool,
    },
    /// From two `f64` to `f32`, and 0. The other way, from the lower half.
    Demote,
    Promote,
}

/// What makes one vector of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorBinary {
    Add(Size),
    Sub(Size),
    /// Not of 1 or 8 bytes.
    Mul(Size),
    /// These two stop at the least and the largest integer, and are not of 4 or 8 bytes.
    AddSaturated {
        size: Size,
        signed: bool,
    },
    SubSaturated {
        size: Size,
        signed: bool,
    },
    /// Not of 8 bytes.
    Min {
        size: Size,
        signed: bool,
    },
    Max {
        size: Size,
        signed: bool,
    },
    /// Rounded up, of 1 or 2 bytes without a sign.
    Average(Size),
    /// All ones if it holds. Of 8 bytes, only with a sign.
    Compare(Cond, Size),
    /// The rounded upper half of twice the product, of 2 bytes.
    MulHigh,
    /// Products of 2 bytes, and the sum of neighbours.
    Dot,
    /// Both, to the nearest integers of half the size.
    Narrow {
        from: Size,
        signed: bool,
    },
    /// Products of twice the size.
    MulWide {
        from: Size,
        signed: bool,
        high: bool,
    },
    /// The bytes of the first one that the second one names, or 0.
    Swizzle,
    And,
    Or,
    Xor,
    AndNot,
    /// Not `CopySign`.
    Float(FloatBinary, Width),
    FloatCompare(FloatCond, Width),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorTernary {
    /// The bits of the first one where the third one has a 1, and of the second one
    /// elsewhere.
    Select,
    /// The third one, plus the product of the others, or minus that. It is rounded once.
    MulAdd(Width),
    MulSub(Width),
}

/// What an atomic instruction does to the memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOp {
    Alu(Alu),
    /// Only stores the operand.
    Swap,
}

/// An instruction of WebAssembly that is supported. `wasmparser` has a type for this,
/// but moving its 56 bytes around took longer than all the rest.
///
/// A [`Type`] is that of the result, unless it says something else.
#[derive(Clone, Copy, Debug)]
pub enum Op {
    Nop,
    Unreachable,
    Block(Option<Type>),
    Loop(Option<Type>),
    If(Option<Type>),
    Else,
    End,
    Br(u32),
    BrIf(u32),
    /// Its targets are these in a list, and the one after them is the default.
    BrTable {
        first: u32,
        count: u32,
    },
    Return,
    /// `call_indirect` of a function like `f`.
    Call,
    /// The same, and returns its result.
    TailCall,
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    /// Of floats, the bits. Of an `i32`, the upper half is 0.
    Const(Type, i64),
    Load {
        size: Size,
        signed: bool,
        ty: Type,
        offset: u32,
    },
    Store {
        size: Size,
        offset: u32,
    },
    /// The next ones are atomic: all threads see them in one order. What they load is
    /// extended with zeros.
    AtomicLoad {
        size: Size,
        ty: Type,
        offset: u32,
    },
    AtomicStore {
        size: Size,
        offset: u32,
    },
    /// Leaves what was there before, like the next one.
    AtomicChange {
        op: AtomicOp,
        size: Size,
        ty: Type,
        offset: u32,
    },
    /// `cmpxchg`
    AtomicExchange {
        size: Size,
        ty: Type,
        offset: u32,
    },
    /// Comes between what is before and after it, atomic or not.
    Fence,
    /// Of an operand of this type, like the next two.
    IsZero(Type),
    Compare(Cond, Type),
    FloatCompare(FloatCond, Type),
    Alu(Alu, Type),
    Shift(Shift, Type),
    Divide {
        ty: Type,
        signed: bool,
        remainder: bool,
    },
    Count(Count, Type),
    Wrap,
    /// From `i32` to `i64`.
    ZeroExtend,
    /// Of this many of the lowest bits.
    SignExtend(u8, Type),
    FloatBinary(FloatBinary, Type),
    FloatUnary(FloatUnary, Type),
    /// From the other type of floats.
    FloatConvert(Type),
    FloatFromInt {
        ty: Type,
        int: Type,
        signed: bool,
    },
    FloatToInt {
        /// Of the operand.
        ty: Type,
        int: Type,
        signed: bool,
        /// Instead of taking the nearest integer there is.
        traps: bool,
    },
    Reinterpret(Type),
    /// Its index in a list.
    VectorConst(u32),
    /// The bytes at these places of both operands: an index in the same list.
    Shuffle(u32),
    VectorUnary(VectorUnary),
    VectorBinary(VectorBinary),
    VectorTernary(VectorTernary),
    VectorShift(Shift, Size),
    /// Whether any bit is 1, or no lane is 0.
    AnyTrue,
    AllTrue(Size),
    /// Lanes of this type, or integers of less.
    Splat(Type, Size),
    Extract {
        ty: Type,
        size: Size,
        signed: bool,
        lane: u8,
    },
    Replace {
        ty: Type,
        size: Size,
        lane: u8,
    },
    /// The same for all lanes, or for one, or for the first one, with 0 in the others.
    LoadSplat {
        size: Size,
        offset: u32,
    },
    LoadLane {
        size: Size,
        lane: u8,
        offset: u32,
    },
    LoadZero {
        size: Size,
        offset: u32,
    },
    StoreLane {
        size: Size,
        lane: u8,
        offset: u32,
    },
}
