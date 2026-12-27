//! Compares compiled code with what an interpreter, wasmi, makes of the module.

use std::fmt::Write as _;

use super::*;

mod vectors;

const PAGE: usize = 65536;

const NO_LINKS: Links = Links { code: 0, first: 0, count: 0, epoch: 0, linked: 0 };

/// What `call` finds at the context's address.
#[repr(C)]
struct Context {
    trap: u32,
    running: *const Entry,
    calls: Vec<(u32, [i64; 4])>,
}

/// The size of the table.
const FUNCTIONS: u32 = 11;

/// The indices of `LINKED` in it.
const FIRST_LINKED: u32 = 8;

/// Functions in the table that are compiled, and go on in each other. The third
/// parameter is how often, and the fourth decides where. The second one has values in
/// all registers.
const LINKED: [&str; 2] = [
    "(if (i32.or (i64.eqz (local.get 2)) (i64.gt_u (local.get 2) (i64.const 2000000)))
        (then (return (i64.sub (local.get 0) (local.get 1)))))
     (i64.store (i32.wrap_i64 (i64.and (local.get 1) (i64.const 0x7fff))) (local.get 0))
     (return_call_indirect (type 0) (i64.add (local.get 1) (local.get 3)) (local.get 0)
        (i64.sub (local.get 2) (i64.const 1)) (i64.rotr (local.get 3) (i64.const 1)) (i32.const 9))",
    "(local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
     (local.set 4 (i64.load (i32.wrap_i64 (i64.and (local.get 3) (i64.const 0x100ff)))))
     (local.set 5 (i64.mul (local.get 0) (i64.const 31)))
     (local.set 6 (i64.xor (local.get 1) (local.get 5)))
     (local.set 7 (i64.add (local.get 6) (local.get 4)))
     (local.set 8 (i64.add (local.get 7) (i64.const 5)))
     (local.set 9 (i64.xor (local.get 8) (local.get 6)))
     (local.set 10 (i64.add (local.get 9) (local.get 5)))
     (if (i64.eqz (local.get 2)) (then (return (local.get 10))))
     (return_call_indirect (type 0) (local.get 7) (local.get 10) (i64.sub (local.get 2) (i64.const 1))
        (i64.add (local.get 3) (i64.const 0x1000000000)) (i32.add (i32.const 8)
            (select (i32.wrap_i64 (i64.and (local.get 3) (i64.const 7))) (i32.const 0)
                (i64.eqz (i64.and (local.get 3) (i64.const 0x3f000000000))))))",
];

/// What of `LINKED` the module could go on in. Most tests have no use for them, and they
/// take time.
fn linked(module: &[u8]) -> &'static [&'static str] {
    // The opcode of `return_call_indirect`, or something else.
    if module.contains(&0x13) { &LINKED } else { &[] }
}

/// Function 0 of the table traps, and the others compute something.
unsafe extern "C" fn call(context: *mut u32, index: u32, a: i64, b: i64, c: i64, d: i64) -> i64 {
    // SAFETY: `run` passes a `Context`.
    let context = unsafe { &mut *context.cast::<Context>() };
    if index >= FUNCTIONS {
        context.trap = OUTSIDE;
        return 0;
    }
    context.calls.push((index, [a, b, c, d]));
    if index == 0 {
        context.trap = 99;
    }
    callee(index, [a, b, c, d])
}

/// The trap for an index that is not in the table.
const OUTSIDE: u32 = 98;

fn callee(index: u32, args: [i64; 4]) -> i64 {
    args.iter().fold(i64::from(index), |sum, arg| sum.wrapping_mul(31).wrapping_add(*arg))
}

#[derive(Debug, PartialEq)]
struct Outcome {
    /// Or the context's `u32`.
    result: Result<i64, u32>,
    calls: Vec<(u32, [i64; 4])>,
}

fn try_compile(module: &[u8], memory: &mut [u8]) -> Result<Code, Error> {
    let env = Env {
        memory: memory.as_mut_ptr() as usize,
        size: memory.len() as u64,
        threads: false,
        call,
        links: NO_LINKS,
    };
    Compiler::new(env).unwrap().compile(module)
}

/// Code that finds `LINKED`, and one function that is not compiled after them.
struct Linked {
    code: Code,
    others: Vec<(Code, Box<Entry>)>,
    _links: Box<[*const Entry; 3]>,
}

fn compile_linked(module: &[u8], memory: &mut [u8], features: arch::Features) -> Result<Linked, Error> {
    let mut links = Box::new([std::ptr::null(); 3]);
    let env = Env {
        memory: memory.as_mut_ptr() as usize,
        size: memory.len() as u64,
        threads: false,
        call,
        links: Links {
            code: links.as_ptr() as usize,
            count: links.len() as u32,
            first: FIRST_LINKED,
            epoch: 0,
            linked: 0,
        },
    };
    let mut compiler = Compiler::new(env).unwrap();
    compiler.compiler = compile::Compiler::new(features);
    let code = compiler.compile(module)?;
    let compile = |body: &&str| {
        let code = compiler.compile(&self::module(body)).unwrap();
        let entry = Box::new(code.entry());
        (code, entry)
    };
    let others: Vec<_> = linked(module).iter().map(compile).collect();
    for (link, (_, entry)) in links.iter_mut().zip(&others) {
        *link = &raw const **entry;
    }
    Ok(Linked { code, others, _links: links })
}

/// For this processor, and for the oldest one of its kind, which cannot do all.
fn compile_twice(module: &[u8], memory: &mut [u8]) -> Result<Vec<Linked>, Error> {
    let mut codes = vec![compile_linked(module, memory, arch::Features::detect())?];
    match compile_linked(module, memory, arch::Features::least()) {
        Ok(code) => codes.push(code),
        Err(Error::Unsupported(what)) => assert!(what.contains("this processor"), "{what}"),
        Err(e) => return Err(e),
    }
    Ok(codes)
}

fn run(code: &Code, args: [i64; 4]) -> Outcome {
    run_in(&mut Context { trap: 0, running: std::ptr::null(), calls: Vec::new() }, code, args)
}

fn run_in(context: &mut Context, code: &Code, args: [i64; 4]) -> Outcome {
    let [a, b, c, d] = args;
    // SAFETY: the memory is that of the caller, who has it borrowed.
    let result = unsafe { code.entry()((&raw mut *context).cast(), a, b, c, d) };
    let calls = std::mem::take(&mut context.calls);
    Outcome { result: if context.trap == 0 { Ok(result) } else { Err(context.trap) }, calls }
}

fn interpret(module: &[u8], memory: &mut [u8], args: [i64; 4]) -> Outcome {
    interpret_for(module, memory, args, None).unwrap()
}

/// Only for as long as there is `fuel`, and only if wasmi knows all of the module.
fn interpret_for(
    module: &[u8],
    memory: &mut [u8],
    args: [i64; 4],
    fuel: Option<u64>,
) -> Result<Outcome, wasmi::Error> {
    type Calls = Vec<(u32, [i64; 4])>;
    let mut config = wasmi::Config::default();
    config.consume_fuel(fuel.is_some());
    let engine = wasmi::Engine::new(&config);
    let linked = linked(module);
    let module = wasmi::Module::new(&engine, module)?;
    let mut store = wasmi::Store::new(&engine, Calls::new());
    if let Some(fuel) = fuel {
        store.set_fuel(fuel)?;
    }
    let pages = (memory.len() / PAGE) as u32;
    let wasm_memory = wasmi::Memory::new(&mut store, wasmi::MemoryType::new(pages, Some(pages))).unwrap();
    wasm_memory.data_mut(&mut store).copy_from_slice(memory);
    let ty = wasmi::TableType::new(wasmi::RefType::Func, FUNCTIONS, None);
    let table = wasmi::Table::new(&mut store, ty, wasmi::Ref::Func(wasmi::Nullable::Null)).unwrap();
    for index in 0..FUNCTIONS {
        let f = move |mut caller: wasmi::Caller<'_, Calls>, a: i64, b: i64, c: i64, d: i64| {
            caller.data_mut().push((index, [a, b, c, d]));
            if index == 0 { Err(wasmi::Error::new("called 0")) } else { Ok(callee(index, [a, b, c, d])) }
        };
        let f = wasmi::Func::wrap(&mut store, f);
        table.set(&mut store, index.into(), wasmi::Ref::Func(f.into())).unwrap();
    }
    let mut linker = wasmi::Linker::new(&engine);
    linker.define("env", "memory", wasm_memory).unwrap().define("env", "table", table).unwrap();
    for (index, body) in (FIRST_LINKED..).zip(linked) {
        let module = wasmi::Module::new(&engine, self::module(body)).unwrap();
        let instance = linker.instantiate_and_start(&mut store, &module).unwrap();
        let f = instance.get_func(&store, "f").unwrap();
        table.set(&mut store, index.into(), wasmi::Ref::Func(f.into())).unwrap();
    }
    let instance = linker.instantiate_and_start(&mut store, &module).unwrap();
    let f = instance.get_typed_func::<(i64, i64, i64, i64), i64>(&store, "f").unwrap();
    let result = f.call(&mut store, args.into());
    if let Err(e) = &result
        && e.as_trap_code() == Some(wasmi::TrapCode::OutOfFuel)
    {
        return Err(result.unwrap_err());
    }
    let result = result.map_err(|e| match e.as_trap_code() {
        Some(wasmi::TrapCode::UnreachableCodeReached) => Trap::Unreachable as u32,
        Some(wasmi::TrapCode::MemoryOutOfBounds) => Trap::OutOfBounds as u32,
        Some(wasmi::TrapCode::IntegerDivisionByZero) => Trap::DivideByZero as u32,
        Some(wasmi::TrapCode::IntegerOverflow | wasmi::TrapCode::BadConversionToInteger) => {
            Trap::Overflow as u32
        }
        Some(wasmi::TrapCode::TableOutOfBounds) => OUTSIDE,
        None => 99,
        other => panic!("{other:?}"),
    });
    memory.copy_from_slice(wasm_memory.data(&store));
    Ok(Outcome { result, calls: store.into_data() })
}

fn module(body: &str) -> Vec<u8> {
    let text = format!(
        "(module (type (func (param i64 i64 i64 i64) (result i64)))
         (import \"env\" \"memory\" (memory 0)) (import \"env\" \"table\" (table 0 funcref))
         (func (export \"f\") (type 0) {body}))"
    );
    wat::parse_str(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

/// Runs both, on memory with something in it.
fn check(body: &str, args: [i64; 4]) -> Outcome {
    check_as(body, body, args)
}

/// The same, but the interpreter runs another function.
fn check_as(body: &str, interpreted: &str, args: [i64; 4]) -> Outcome {
    let mut memory: Vec<u8> = (0..PAGE as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let before = memory.clone();
    let mut expected_memory = memory.clone();
    let expected = interpret(&module(interpreted), &mut expected_memory, args);
    let codes = compile_twice(&module(body), &mut memory).unwrap_or_else(|e| panic!("{e}\n{body}"));
    for code in codes {
        memory.copy_from_slice(&before);
        let outcome = run(&code.code, args);
        assert_eq!(outcome, expected, "{args:?}\n{body}");
        assert!(memory == expected_memory, "memory differs: {args:?}\n{body}");
    }
    expected
}

const INTS: [i64; 14] = [
    0,
    1,
    -1,
    2,
    7,
    -7,
    63,
    255,
    0x8000,
    i32::MAX as i64,
    i32::MIN as i64,
    i64::MAX,
    i64::MIN,
    0x0123_4567_89ab_cdef,
];

const FLOATS: [f64; 25] = [
    0.0,
    -0.0,
    1.0,
    -1.5,
    2.5,
    0.1,
    1e10,
    -1e19,
    1e300,
    f64::MIN_POSITIVE,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::NAN,
    // What is just inside and outside of integers.
    -0.9,
    -1.0,
    2147483647.5,
    2147483648.0,
    -2147483648.9,
    -2147483649.0,
    4294967295.9,
    4294967296.0,
    9223372036854774784.0,
    9223372036854775808.0,
    -9223372036854775808.0,
    18446744073709551616.0,
];

#[test]
fn integer_operations() {
    let binary = ["add", "sub", "mul", "div_s", "div_u", "rem_s", "rem_u", "and", "or", "xor"];
    let binary = binary.into_iter().chain(["shl", "shr_s", "shr_u", "rotl", "rotr"]);
    let compare = ["eq", "ne", "lt_s", "lt_u", "gt_s", "gt_u", "le_s", "le_u", "ge_s", "ge_u"];
    let mut functions = Vec::new();
    for op in binary {
        functions.push(format!("(i64.{op} (local.get 0) (local.get 1))"));
        functions.push(format!(
            "(i64.extend_i32_s (i32.{op} (i32.wrap_i64 (local.get 0)) (i32.wrap_i64 (local.get 1))))"
        ));
    }
    for op in compare {
        functions.push(format!("(i64.extend_i32_u (i64.{op} (local.get 0) (local.get 1)))"));
        let compare = format!("(i32.{op} (i32.wrap_i64 (local.get 0)) (i32.wrap_i64 (local.get 1)))");
        functions.push(format!("(select (local.get 0) (i64.const 5) {compare})"));
        functions.push(format!("(if (result i64) {compare} (then (i64.const 1)) (else (i64.const 2)))"));
    }
    for op in ["clz", "ctz", "popcnt", "extend8_s", "extend16_s"] {
        functions.push(format!("(i64.{op} (local.get 0))"));
        functions.push(format!("(i64.extend_i32_u (i32.{op} (i32.wrap_i64 (local.get 0))))"));
    }
    functions.push("(i64.extend32_s (local.get 0))".into());
    functions.push("(i64.extend_i32_u (i64.eqz (local.get 0)))".into());
    functions.push("(i64.extend_i32_u (i32.eqz (i32.wrap_i64 (local.get 0))))".into());
    check_all(&functions, &INTS);
}

/// `functions` of the first two arguments, on all pairs of `values`.
fn check_all(functions: &[String], values: &[i64]) {
    for body in functions {
        let module = module(body);
        let codes = compile_twice(&module, &mut []).unwrap_or_else(|e| panic!("{e}\n{body}"));
        for a in values {
            for b in values {
                let args = [*a, *b, 0, 0];
                let expected = interpret(&module, &mut [], args);
                for code in &codes {
                    assert_eq!(run(&code.code, args), expected, "{args:x?}\n{body}");
                }
            }
        }
    }
}

/// The compiler treats an operand by where it is: a constant, a local, a register, or
/// the frame. This has all pairs, with the result in a local and on the stack.
#[test]
fn operands_in_every_place() {
    // Opening a block writes the stack to the frame.
    let place = |local: u32, value: i64, kind: u32| match kind {
        0 => format!("i64.const {value}"),
        1 => format!("local.get {local}"),
        2 => format!("local.get {local} i64.const 1 i64.rotl i64.const 1 i64.rotr"),
        _ => format!("local.get {local} i64.const 1 i64.rotl i64.const 1 i64.rotr block end"),
    };
    let wrap = "i32.wrap_i64";
    let mut binary = Vec::new();
    for op in ["add", "sub", "mul", "and", "or", "xor", "shl", "shr_s", "shr_u", "rotl", "rotr"] {
        binary.push((op, false));
    }
    for op in ["div_s", "div_u", "rem_s", "rem_u"] {
        binary.push((op, false));
    }
    for op in ["eq", "lt_s", "gt_u", "le_s", "ge_u"] {
        binary.push((op, true));
    }
    for (a, b) in [(-7, 3), (0x1234_5678_9abc_def0, -1), (5, 0x8000_0000), (1 << 40 | 9, 1 << 33 | 7)] {
        for kinds in 0..16 {
            let (x, y) = (place(0, a, kinds / 4), place(1, b, kinds % 4));
            for (op, compares) in &binary {
                let wide = if *compares { "i64.extend_i32_u" } else { "" };
                let results = [
                    format!("{x} {y} i64.{op} {wide}"),
                    format!("{x} {wrap} {y} {wrap} i32.{op} i64.extend_i32_u"),
                ];
                for result in results {
                    let body = format!(
                        "(local i64) {result} {result} local.set 4 local.get 4 i64.const 77 i64.mul i64.add
                         {result} local.set 0 local.get 0 i64.xor"
                    );
                    check(&body, [a, b, 0, 0]);
                }
            }
            let select = format!("{x} {y} local.get 2 {wrap} select {x} {y} {y} {x} i64.lt_u select i64.sub");
            check(&select, [a, b, 1, 0]);
            check(&select, [a, b, 0, 0]);
        }
    }
}

/// Locals that are used more than all others, so that these are in the frame. `first`
/// is the index of the first one.
fn crowd(first: u32) -> (String, String) {
    let uses: String = (first..first + 20).map(|i| format!("local.get {i} drop ")).collect();
    (" i64".repeat(20), format!("loop loop loop loop {uses} end end end end "))
}

/// Registers that have a copy of a local for a while.
#[test]
fn copies_of_locals() {
    let (locals, uses) = crowd(5);
    let load = "local.get 2 i32.wrap_i64 i64.load";
    for body in [
        // The result goes to a register that could have the index.
        "local.get 1 i32.wrap_i64 i64.load drop block (result i64) block (result i64) i64.const 5
             local.get 1 i32.wrap_i64 br_table 0 1 0 end i64.const 100 i64.add end"
            .to_string(),
        // Changed on one path, or by itself.
        format!("{load} drop local.get 0 i64.eqz if i64.const 16 local.set 2 end {load}"),
        format!(
            "{load} drop local.get 0 i64.eqz if i64.const 16 local.set 2 else i64.const 24 local.set 2 end
                 {load}"
        ),
        format!("{load} drop local.get 0 i64.eqz if {load} return end local.get 2 {load} i64.add"),
        format!("{load} drop block local.get 0 i64.eqz br_if 0 {load} local.set 2 end local.get 2"),
        format!(
            "{load} local.get 2 i64.const 8 i64.add local.tee 2 local.get 2 i64.mul i64.add {load} i64.add"
        ),
        format!("{load} drop local.get 2 local.set 4 i64.const 8 local.set 2 {load} local.get 4 i64.sub"),
        format!(
            "loop {load} drop local.get 2 i64.const 8 i64.add local.tee 2 i64.const 80 i64.lt_u br_if 0 end
                 {load}"
        ),
        format!(
            "{load} drop local.get 0 local.get 1 local.get 2 local.get 2 i32.const 2
                 call_indirect (type 0) {load} i64.add"
        ),
    ] {
        for index in [0, 1, 2] {
            for a in [0, 1] {
                check(&format!("(local i64{locals}) {uses} {body}"), [a, index, index, 0]);
            }
        }
    }
}

/// More values than there are registers, and locals that change while they are on the
/// stack.
#[test]
fn full_registers() {
    let all = (0..12).map(|i| format!("local.get 0 i64.const {i} i64.mul ")).collect::<String>();
    check(&format!("{all} {}", "i64.sub ".repeat(11)), [12345, 0, 0, 0]);
    let calls = format!(
        "{all} local.get 0 local.get 1 local.get 0 local.get 1 i32.const 3 call_indirect (type 0) {}",
        "i64.sub ".repeat(12)
    );
    check(&calls, [12345, 678, 0, 0]);
    let changes = (0..12)
        .map(|i| {
            format!("local.get 0 local.get 0 i64.const {i} i64.add local.set 0 local.get 1 local.tee 2 ")
        })
        .collect::<String>();
    check(&format!("{changes} {}", "i64.sub ".repeat(23)), [5, 7, 0, 0]);
    let floats =
        (0..12).map(|i| format!("local.get 0 f64.convert_i64_s f64.const {i} f64.mul ")).collect::<String>();
    check(&format!("{floats} {} i64.reinterpret_f64", "f64.sub ".repeat(11)), [12345, 0, 0, 0]);
}

/// Floats in memory, locals, results of blocks and calls, and what only looks at them.
#[test]
fn floats_go_everywhere() {
    for (ty, int, wide) in [("f64", "i64", ""), ("f32", "i32", "i64.extend_i32_u")] {
        let at = "i32.const 40000";
        for body in [
            format!("{at} {ty}.load offset=3 {int}.reinterpret_{ty} {wide}"),
            format!("{at} i32.const 16 {ty}.load {ty}.store offset=1 i64.const 0"),
            format!(
                "(local {ty}) local.get 2 i32.wrap_i64 {ty}.load local.tee 4 {ty}.abs local.set 4 {at}
                     local.get 4 {ty}.store local.get 4 {int}.reinterpret_{ty} {wide}"
            ),
            format!(
                "(local {ty} {ty}) i32.const 8 {ty}.load local.set 4 local.get 4 local.get 5
                     local.get 0 i32.wrap_i64 select {int}.reinterpret_{ty} {wide}"
            ),
            format!(
                "local.get 0 i32.wrap_i64 if (result {ty}) {ty}.const 1.5 else i32.const 8 {ty}.load end
                     {int}.reinterpret_{ty} {wide}"
            ),
            format!(
                "block (result {ty}) {ty}.const -3 local.get 0 i32.wrap_i64 br_if 0 {ty}.neg end
                     {int}.reinterpret_{ty} {wide}"
            ),
            format!(
                "i32.const 8 {ty}.load local.get 0 local.get 0 local.get 0 local.get 0 i32.const 2
                     call_indirect (type 0) drop {int}.reinterpret_{ty} {wide}"
            ),
            format!(
                "{int}.const 0x3fc00000 {ty}.reinterpret_{int} i32.const 8 {ty}.load {ty}.copysign
                     {int}.reinterpret_{ty} {wide}"
            ),
        ] {
            check(&body, [0, 0, 24, 0]);
            check(&body, [1, 0, 24, 0]);
        }
    }
}

/// The bits of a float, or of one NaN: which one an operation makes is not defined.
fn bits(ty: &str, value: &str) -> String {
    let int = if ty == "f32" { "i32" } else { "i64" };
    let bits = format!(
        "({int}.reinterpret_{ty} (select (local.tee ${ty} {value}) ({ty}.const 7777)
         ({ty}.eq (local.get ${ty}) (local.get ${ty}))))"
    );
    if ty == "f32" { format!("(i64.extend_i32_u {bits})") } else { bits }
}

#[test]
fn float_operations() {
    let mut functions = Vec::new();
    let locals = "(local $f32 f32) (local $f64 f64)";
    for (ty, other) in [("f32", "f64"), ("f64", "f32")] {
        let arg = |i: u32| {
            let value = format!("(f64.reinterpret_i64 (local.get {i}))");
            if ty == "f32" { format!("(f32.demote_f64 {value})") } else { value }
        };
        let (a, b) = (arg(0), arg(1));
        let mut float = |ty: &str, value: String| functions.push(format!("{locals} {}", bits(ty, &value)));
        for op in ["add", "sub", "mul", "div", "min", "max"] {
            float(ty, format!("({ty}.{op} {a} {b})"));
        }
        for op in ["abs", "neg", "sqrt", "ceil", "floor", "trunc", "nearest"] {
            float(ty, format!("({ty}.{op} {a})"));
        }
        for (int, value) in [("i64", "(local.get 0)"), ("i32", "(i32.wrap_i64 (local.get 0))")] {
            for sign in ["s", "u"] {
                float(ty, format!("({ty}.convert_{int}_{sign} {value})"));
            }
        }
        let between = if ty == "f32" { "f64.promote_f32" } else { "f32.demote_f64" };
        float(other, format!("({between} {a})"));
        for op in ["eq", "ne", "lt", "gt", "le", "ge"] {
            functions.push(format!("(i64.extend_i32_u ({ty}.{op} {a} {b}))"));
        }
        for sign in ["s", "u"] {
            functions.push(format!("(i64.trunc_{ty}_{sign} {a})"));
            functions.push(format!("(i64.extend_i32_u (i32.trunc_{ty}_{sign} {a}))"));
            functions.push(format!("(i64.trunc_sat_{ty}_{sign} {a})"));
            functions.push(format!("(i64.extend_i32_u (i32.trunc_sat_{ty}_{sign} {a}))"));
        }
    }
    functions.push(
        "(i64.reinterpret_f64 (f64.copysign (f64.const 3) (f64.reinterpret_i64 (local.get 0))))".into(),
    );
    check_all(&functions, &FLOATS.map(|f| f.to_bits() as i64));
}

#[test]
fn memory() {
    let end = PAGE as i64;
    for (load, n) in
        [("i32.load", 4), ("i32.load8_s", 1), ("i32.load8_u", 1), ("i32.load16_s", 2), ("i32.load16_u", 2)]
    {
        for at in [0, 1, end - n, end - n + 1, end, -1, i64::from(u32::MAX) + 9] {
            check(&format!("(i64.extend_i32_s ({load} (i32.wrap_i64 (local.get 2))))"), [0, 0, at, 0]);
            check(
                &format!("(i64.extend_i32_s ({load} offset=9 (i32.wrap_i64 (local.get 2))))"),
                [0, 0, at - 9, 0],
            );
        }
    }
    for (load, n) in
        [("i64.load", 8), ("i64.load8_s", 1), ("i64.load16_u", 2), ("i64.load32_s", 4), ("i64.load32_u", 4)]
    {
        for at in [3, end - n, end - n + 1] {
            check(&format!("({load} offset=1 (i32.wrap_i64 (local.get 2)))"), [0, 0, at - 1, 0]);
        }
    }
    for (store, n) in [("i64.store", 8), ("i64.store8", 1), ("i64.store16", 2), ("i64.store32", 4)] {
        for at in [3, end - n, end - n + 1] {
            let body = format!("({store} (i32.wrap_i64 (local.get 2)) (local.get 3)) (local.get 3)");
            check(&body, [0, 0, at, 0x0123_4567_89ab_cdef]);
        }
    }
    // Offsets go beyond 4 GiB, and do not wrap.
    let far = check("(i64.load offset=0xffffffff (i32.const -1))", [0; 4]);
    assert_eq!(far.result, Err(Trap::OutOfBounds as u32));
}

/// With a memory that ends at a page that cannot be accessed, so that a missing
/// check is a crash.
#[test]
fn nothing_beyond_the_end() {
    let body =
        "(i64.add (i64.load (i32.wrap_i64 (i64.add (local.get 1) (i64.and (local.get 2) (i64.const 0xff0)))))
                         (i64.load offset=24 (i32.wrap_i64 (local.get 0))))";
    let mut memory = vec![1u8; PAGE];
    let code = try_compile(&module(body), &mut memory).unwrap();
    let end = PAGE as i64;
    let one = 0x0101_0101_0101_0101i64;
    assert_eq!(run(&code, [0, 0, -1, 77]).result, Ok(one * 2));
    // The furthest that the accesses could go, whatever the third argument is.
    assert_eq!(run(&code, [end - 32, end - 0xff8, 0xff0, 77]).result, Ok(one * 2));
    // From there on it leaves the block to the interpreter.
    let interpret = Ok(77 << 8);
    for (a, b) in [(end - 31, 0), (0, end - 0xff7), (-1, 0), (0, -1), (i64::MIN, 0), (1 << 32, 0), (0, end)] {
        assert_eq!(run(&code, [a, b, 0, 77]).result, interpret, "{a} {b}");
    }
    // Only for what it uses.
    let code = try_compile(&module("(i64.load (i32.wrap_i64 (local.get 0)))"), &mut memory).unwrap();
    assert_eq!(run(&code, [0, -1, 0, 77]).result, Ok(one));
    // A distance that never fits is checked where it happens.
    let far = "(i64.load offset=65536 (i32.wrap_i64 (local.get 0)))";
    let code = try_compile(&module(far), &mut memory).unwrap();
    assert_eq!(run(&code, [0, 0, 0, 77]).result, Err(Trap::OutOfBounds as u32));
    // As if there were no memory at all.
    let code = try_compile(&module(far), &mut []).unwrap();
    assert_eq!(run(&code, [0, 0, 0, 77]).result, Err(Trap::OutOfBounds as u32));
}

/// The bases are only known while nobody assigns to them.
#[test]
fn assigned_parameters() {
    let body = "(local.set 0 (i64.add (local.get 0) (local.get 2)))
                (i64.load (i32.wrap_i64 (local.get 0)))";
    assert_eq!(check(body, [8, 0, PAGE as i64, 0]).result, Err(Trap::OutOfBounds as u32));
    check(body, [8, 0, -8, 0]);
    let body = "(loop (local.set 1 (i64.add (local.get 1) (i64.const 4096)))
                  (local.set 3 (i64.xor (local.get 3) (i64.load offset=8 (i32.wrap_i64 (local.get 1)))))
                  (br_if 0 (i64.lt_u (local.get 1) (local.get 2))))
                (local.get 3)";
    check(body, [0, 0, 50_000, 5]);
    assert_eq!(check(body, [0, 0, 70_000, 5]).result, Err(Trap::OutOfBounds as u32));
}

#[test]
fn control_flow() {
    let sum = "(local i64) (loop $l (local.set 4 (i64.add (local.get 4) (local.get 0)))
               (br_if $l (i64.ne (local.tee 0 (i64.sub (local.get 0) (i64.const 1))) (i64.const 0)))) (local.get 4)";
    assert_eq!(check(sum, [10, 0, 0, 0]).result, Ok(55));
    let table = "(block $c (block $b (block $a (br_table $a $b $c $a (i32.wrap_i64 (local.get 0))))
                 (return (i64.const 10))) (return (i64.const 20))) (i64.const 30)";
    for index in [0, 1, 2, 3, 4, -1] {
        check(table, [index, 0, 0, 0]);
    }
    let valued = "(block $b (result i64) (drop (br_if $b (i64.const 1) (i32.wrap_i64 (local.get 0))))
                  (br_table $b $b (i64.const 2) (i32.const 0)))";
    check(valued, [0; 4]);
    check(valued, [1; 4]);
    // Code that cannot be reached, in each kind of frame.
    for body in [
        "(block (br 0) (drop (i32.add (i32.const 1) (i32.const 2))) (block (loop (br 1)))) (local.get 0)",
        "(if (i32.wrap_i64 (local.get 0)) (then (return (i64.const 1)) (if (i32.const 1) (then) (else)))
          (else (return (i64.const 2)))) (unreachable)",
        "(block (result i64) (loop (br 0 (br_if 1 (i64.const 3) (i32.const 1)))) (unreachable))",
        "(loop (result i64) (return (local.get 0)) (i64.const 1))",
        "(return (i64.const 4)) (block (br 0))",
        "(if (result i64) (i64.eqz (local.get 0)) (then (unreachable)) (else (i64.const 6)))",
    ] {
        check(body, [0; 4]);
        check(body, [1; 4]);
    }
}

#[test]
fn calls() {
    let body = "(i64.store (i32.const 0) (i64.const 1))
                (local.set 0 (call_indirect (type 0) (local.get 0) (local.get 1) (i64.const 3) (i64.const 4)
                               (i32.wrap_i64 (local.get 2))))
                (i64.store (i32.const 0) (i64.const 2))
                (local.get 0)";
    let outcome = check(body, [1, 2, 7, 0]);
    assert_eq!(outcome.calls, [(7, [1, 2, 3, 4])]);
    // The second store does not happen: `check` compares the memory.
    assert_eq!(check(body, [1, 2, 0, 0]).result, Err(99));
}

/// Code that goes on in other code.
#[test]
fn tail_calls() {
    // To what is compiled, not compiled, not there, and traps.
    let body = "(i64.store (i32.const 8) (local.get 3))
                (return_call_indirect (type 0) (local.get 1) (local.get 0) (i64.const 5) (local.get 2)
                    (i32.wrap_i64 (local.get 3)))";
    for index in [0, 1, 7, 8, 9, 10, 11, 1000, -1, i64::MIN | 8] {
        for d in [0, 1, 2, 0x100ff] {
            check(body, [11, 22, d, index]);
        }
    }
    let results = [8, 0, 11].map(|index| check(body, [11, 22, 0, index]).result);
    assert!(results[0].is_ok());
    assert_eq!(results[1..], [Err(99), Err(OUTSIDE)]);
    // From within blocks, with values on the stack, and with arguments in places where
    // others go. A value of all registers has to survive in the caller, `run`.
    for order in ["0 1 2 3", "3 2 1 0", "1 2 3 0", "2 2 0 1", "4 5 6 7"] {
        let gets: String = order.split(' ').map(|i| format!("local.get {i} ")).collect();
        for (locals, uses) in [crowd(8), Default::default()] {
            let body = format!(
                "(local i64 i64 i64 i64) (local{locals}) {uses}
                 local.get 0 i64.const 3 i64.mul local.set 4 local.get 1 local.set 5
                 i64.const 7 local.set 6 local.get 3 local.set 7
                 local.get 1 local.get 2 i64.add
                 block local.get 3 i32.wrap_i64 br_if 0
                     i64.const 9 {gets} i32.const 9 return_call_indirect (type 0) end
                 {gets} local.get 3 i32.wrap_i64 return_call_indirect (type 0)"
            );
            for d in 0..11 {
                check(&body, [100, 200, 30, d]);
            }
        }
    }
}

/// Going on in other code does not take more of the stack each time, and leaves behind
/// what is running.
#[test]
fn long_chains() {
    let start = "(return_call_indirect (type 0) (local.get 0) (local.get 1) (local.get 2) (local.get 3)
                    (i32.const 8))";
    // Traps, returns in the first and the second one, or in one that is not compiled.
    for d in [0x100ff, 0, 0x2000000000] {
        for turns in [3, 4, 1_000_000] {
            check(start, [1, 2, turns, d]);
        }
    }
    let mut memory = vec![0; PAGE];
    let linked = compile_linked(&module(start), &mut memory, arch::Features::detect()).unwrap();
    for turns in [0, 1, 2, 3] {
        let mut context = Context { trap: 0, running: std::ptr::null(), calls: Vec::new() };
        assert!(run_in(&mut context, &linked.code, [1, 2, turns, 0]).result.is_ok());
        assert_eq!(context.running, &raw const *linked.others[turns as usize % 2].1);
    }
}

/// Hundreds of values, so that the frame is larger than a page.
#[test]
fn large_frames() {
    let mut body = String::from("(local");
    (0..600).for_each(|_| body += " i64");
    body += ")";
    for i in 0..600 {
        write!(body, "(local.set {} (i64.load offset={} (i32.const 0)))", i + 4, i * 8).unwrap();
    }
    body += "(drop (call_indirect (type 0) (local.get 0) (local.get 0) (local.get 0) (local.get 0) (i32.const 1)))";
    body += "(i64.const 0)";
    for i in 0..600 {
        write!(body, "(i64.xor (i64.rotl (i64.const 1)) (local.get {}))", i + 4).unwrap();
    }
    check(&body, [0; 4]);
}

#[test]
fn refuses_other_modules() {
    let refused = |text: &str| {
        let module = wat::parse_str(text).unwrap();
        assert!(matches!(try_compile(&module, &mut []), Err(Error::Module(_))), "{text}");
    };
    let ty = "(type (func (param i64 i64 i64 i64) (result i64)))";
    let memory = "(import \"env\" \"memory\" (memory 0))";
    let table = "(import \"env\" \"table\" (table 0 funcref))";
    let f = "(func (export \"f\") (type 0) (i64.const 0))";
    refused("(module)");
    refused(&format!("(module {ty} {f})"));
    refused(&format!("(module {ty} {memory} {f})"));
    refused(&format!("(module {ty} {memory} {table} (func (type 0) (i64.const 0)))"));
    refused(&format!("(module {ty} {memory} {table} {f} (func))"));
    refused(&format!("(module {ty} {memory} {table} {f} (global i32 (i32.const 0)))"));
    refused(&format!("(module {ty} {memory} {table} {f} (data (i32.const 0) \"x\"))"));
    refused(&format!("(module {ty} {memory} {table} (import \"env\" \"g\" (func)) {f})"));
    refused(&format!("(module {ty} {memory} (import \"env\" \"table\" (table 1 funcref)) {f})"));
    refused(&format!("(module {ty} (import \"env\" \"memory\" (memory i64 0)) {table} {f})"));
    refused(&format!(
        "(module (type (func (result i64))) {memory} {table} (func (export \"f\") (type 0) (i64.const 0)))"
    ));

    // What they are made of.
    for body in ["(memory.grow (i32.const 1)) (drop) (i64.const 0)", "(i64.extend_i32_u (memory.size))"] {
        let result = try_compile(&module(body), &mut []);
        assert!(matches!(result, Err(Error::Unsupported(_))), "{body}: {:?}", result.err());
    }
    // Calls of another type than `f`'s.
    for call in ["call_indirect", "return_call_indirect"] {
        let other = format!(
            "(module {ty} (type $t (func (result i64))) {memory} {table}
             (func (export \"f\") (type 0) ({call} (type $t) (i32.const 1))))"
        );
        assert!(matches!(try_compile(&wat::parse_str(other).unwrap(), &mut []), Err(Error::Unsupported(_))));
    }

    let valid = module("(local.get 0)");
    assert!(try_compile(&valid, &mut []).is_ok());
    // Types that do not match, and what is cut off.
    let text = "(local.get 0)";
    let at = valid.len() - 3;
    assert_eq!(valid[at..], [0x20, 0, 0x0b], "{text}");
    let mut bad = valid.clone();
    bad[at] = 0x41;
    assert!(matches!(try_compile(&bad, &mut []), Err(Error::Module(_))));
    for len in 0..valid.len() {
        assert!(try_compile(&valid[..len], &mut []).is_err());
    }
    assert!(matches!(try_compile(&vec![0; MAX_MODULE + 1], &mut []), Err(Error::Module(_))));
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }

    fn of<'a>(&mut self, options: &[&'a str]) -> &'a str {
        options[self.below(options.len() as u64) as usize]
    }

    /// An address that is mostly in bounds, in one of the ways that kwemu makes them.
    fn address(&mut self, depth: u32) -> String {
        let index = self.int(depth);
        match self.below(8) {
            0..=2 => format!("(i32.wrap_i64 (local.get {}))", self.below(2)),
            3 | 4 => format!(
                "(i32.wrap_i64 (local.tee 5 (i64.add (local.get 1) (i64.and {index} (i64.const {})))))",
                self.below(3000)
            ),
            5 => "(i32.wrap_i64 (local.get 5))".into(),
            6 => format!("(i32.wrap_i64 (i64.and {index} (i64.const 32767)))"),
            _ => format!("(i32.wrap_i64 (i64.shr_u {index} (i64.const 47)))"),
        }
    }

    fn int(&mut self, depth: u32) -> String {
        if depth == 0 {
            return match self.below(4) {
                0 => format!("(i64.const {})", INTS[self.below(14) as usize]),
                1 => format!("(i64.const {})", self.below(5000)),
                _ => format!("(local.get {})", self.below(7)),
            };
        }
        let depth = depth - 1;
        match self.below(13) {
            0..=4 => {
                let op = self.of(&[
                    "add", "add", "and", "and", "sub", "mul", "or", "xor", "shl", "shr_u", "shr_s", "rotr",
                ]);
                format!("(i64.{op} {} {})", self.int(depth), self.int(depth))
            }
            5 => {
                let op = self.of(&["div_s", "div_u", "rem_s", "rem_u"]);
                format!("(i64.{op} {} (i64.or {} (i64.const 1)))", self.int(depth), self.int(depth))
            }
            6 => format!("(select {} {} {})", self.int(depth), self.int(depth), self.condition(depth)),
            7 => format!(
                "(if (result i64) {} (then {}) (else {}))",
                self.condition(depth),
                self.int(depth),
                self.int(depth)
            ),
            8 => {
                let op = self.of(&["clz", "ctz", "popcnt", "extend32_s"]);
                format!("(i64.{op} {})", self.int(depth))
            }
            9 => {
                let op = self.of(&["add", "sub", "mul", "div", "min"]);
                let (a, b) = (self.int(depth), self.int(depth));
                let value = format!("(f64.{op} (f64.convert_i64_s {a}) (f64.reinterpret_i64 {b}))");
                bits("f64", &value)
            }
            10 => {
                let vector = self.vector(depth);
                match self.below(4) {
                    0 => format!("(i64.extend_i32_u (i8x16.extract_lane_s {} {vector}))", self.below(16)),
                    1 => format!("(i64.extend_i32_u (v128.any_true {vector}))"),
                    _ => format!("(i64x2.extract_lane {} {vector})", self.below(2)),
                }
            }
            _ => {
                let op = self.of(&["load", "load32_u", "load32_s", "load16_u", "load8_u", "load8_s"]);
                format!("(i64.{op} offset={} {})", self.below(600), self.address(depth))
            }
        }
    }

    fn vector(&mut self, depth: u32) -> String {
        if depth == 0 {
            return match self.below(4) {
                0 => format!("(v128.const i64x2 {} {})", self.below(1 << 30), self.below(3)),
                _ => format!("(local.get $v{})", self.below(3)),
            };
        }
        let depth = depth - 1;
        match self.below(9) {
            0..=3 => {
                let op = self.of(&[
                    "v128.xor",
                    "v128.andnot",
                    "i8x16.add",
                    "i16x8.sub",
                    "i32x4.mul",
                    "i64x2.gt_s",
                    "i8x16.min_u",
                    "i16x8.narrow_i32x4_s",
                    "i64x2.extmul_high_i32x4_s",
                    "i8x16.swizzle",
                    "f64x2.gt",
                    "i8x16.shuffle 0 17 2 19 4 21 6 23 31 9 30 11 0 0 14 15",
                ]);
                format!("({op} {} {})", self.vector(depth), self.vector(depth))
            }
            4 => {
                let op = self.of(&["v128.not", "i32x4.abs", "i8x16.popcnt", "i32x4.extend_low_i16x8_s"]);
                format!("({op} {})", self.vector(depth))
            }
            5 => {
                let op = self.of(&["i8x16.shl", "i16x8.shr_s", "i32x4.shr_u", "i64x2.shr_s"]);
                format!("({op} {} (i32.wrap_i64 {}))", self.vector(depth), self.int(depth))
            }
            6 => match self.below(3) {
                0 => format!("(i64x2.splat {})", self.int(depth)),
                1 => format!("(i64x2.replace_lane 1 {} {})", self.vector(depth), self.int(depth)),
                _ => format!(
                    "(i16x8.replace_lane 5 {} (i32.wrap_i64 {}))",
                    self.vector(depth),
                    self.int(depth)
                ),
            },
            7 => format!("(select {} {} {})", self.vector(depth), self.vector(depth), self.condition(depth)),
            _ => {
                let op = self.of(&["load", "load", "load64_zero", "load8_splat", "load16_lane"]);
                let (offset, address) = (self.below(600), self.address(depth));
                match op {
                    "load16_lane" => {
                        format!("(v128.{op} offset={offset} 3 {address} {})", self.vector(depth))
                    }
                    _ => format!("(v128.{op} offset={offset} {address})"),
                }
            }
        }
    }

    fn condition(&mut self, depth: u32) -> String {
        let op = self.of(&["eq", "ne", "lt_u", "lt_s", "ge_u", "gt_s"]);
        match self.below(4) {
            0 => format!("(i32.wrap_i64 {})", self.int(depth)),
            1 => format!("(i64.eqz {})", self.int(depth)),
            _ => format!("(i64.{op} {} {})", self.int(depth), self.int(depth)),
        }
    }

    /// `assignable` are the locals from this one on.
    fn statements(&mut self, depth: u32, assignable: u64) -> String {
        let mut out = String::new();
        for _ in 0..1 + self.below(4) {
            match self.below(if depth == 0 { 6 } else { 12 }) {
                0 | 1 => {
                    let local = assignable + self.below(7 - assignable);
                    write!(out, "(local.set {local} {})", self.int(2))
                }
                2 | 3 => {
                    let op = self.of(&["store", "store32", "store16", "store8"]);
                    write!(out, "(i64.{op} offset={} {} {})", self.below(600), self.address(1), self.int(2))
                }
                4 => {
                    let local = self.below(3);
                    write!(out, "(local.set $v{local} {})", self.vector(2))
                }
                5 => {
                    let op = self.of(&["store", "store", "store32_lane"]);
                    let lane = if op == "store" { "" } else { "2" };
                    let offset = self.below(600);
                    write!(out, "(v128.{op} offset={offset} {lane} {} {})", self.address(1), self.vector(2))
                }
                6 => write!(
                    out,
                    "(if {} (then {}) (else {}))",
                    self.condition(1),
                    self.statements(depth - 1, assignable),
                    self.statements(depth - 1, assignable)
                ),
                7 => write!(
                    out,
                    "(block (br_if 0 {}) {})",
                    self.condition(1),
                    self.statements(depth - 1, assignable)
                ),
                // `$n` bounds the turns of all loops together.
                8 => write!(
                    out,
                    "(loop {} (br_if 0 (i32.and {} (i32.gt_s (local.tee $n (i32.sub (local.get $n) (i32.const 1)))
                     (i32.const 0)))))",
                    self.statements(depth - 1, assignable),
                    self.condition(1)
                ),
                9 => write!(
                    out,
                    "(block (block (block (br_table 0 1 2 (i32.wrap_i64 {}))) {}) {})",
                    self.int(1),
                    self.statements(depth - 1, assignable),
                    self.statements(depth - 1, assignable)
                ),
                10 => write!(
                    out,
                    "(if {} (then (return_call_indirect (type 0) {} {} (i64.and {} (i64.const 31)) {} (i32.const {}))))",
                    self.condition(1),
                    self.int(1),
                    self.int(1),
                    self.int(1),
                    self.int(1),
                    1 + self.below(FUNCTIONS.into())
                ),
                _ => write!(
                    out,
                    "(local.set 4 (call_indirect (type 0) {} {} {} {} (i32.const {})))",
                    self.int(1),
                    self.int(1),
                    self.int(1),
                    self.int(1),
                    if self.below(40) == 0 { 0 } else { 1 + self.below(7) }
                ),
            }
            .unwrap();
        }
        out
    }
}

/// The `i`th random function.
fn random_body(random: &mut Random, i: i64) -> String {
    // Every fourth assigns to the bases, too.
    let assignable = if i % 4 == 0 { 0 } else { 4 };
    let (locals, uses) = if i % 2 == 0 { crowd(9) } else { Default::default() };
    format!(
        "(local i64 i64 i64) (local $n i32) (local $f64 f64) (local{locals})
         (local $v0 v128) (local $v1 v128) (local $v2 v128) (local.set $n (i32.const 40))
         {uses} {} {}",
        random.statements(3, assignable),
        random.int(3)
    )
}

#[test]
fn random_programs() {
    let mut random = Random(1);
    let mut results = [0; 2];
    for i in 0..1500 {
        let body = random_body(&mut random, i);
        let base = |random: &mut Random| random.below(PAGE as u64 - 5000) as i64;
        let args = [base(&mut random), base(&mut random), INTS[random.below(14) as usize], i];
        let outcome = check(&body, args);
        results[usize::from(outcome.result.is_ok())] += 1;
    }
    // Both happen, or this does not test much.
    assert!(results[0] > 50 && results[1] > 500, "{results:?}");
}

/// What a hostile guest could send is not what a compiler of WebAssembly makes. This starts
/// with that, and changes some bytes. Most of the results are not valid any more, which has to
/// be an error and nothing else. The others compute nonsense, with what is in their memory,
/// and nothing around it.
#[test]
fn broken_modules() {
    const AROUND: usize = 4096;
    const NOTHING: [u8; AROUND] = [0x5a; AROUND];
    let mut random = Random(3);
    let (mut refused, mut ran, mut left, mut other) = (0, 0, 0, 0);
    let before: Vec<u8> = (0..PAGE as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let mut all = vec![0x5a; AROUND + PAGE + AROUND];
    let mut expected_memory = before.clone();
    for i in 0..200 {
        let good = module(&random_body(&mut random, i));
        for _ in 0..25 {
            let mut bad = good.clone();
            for _ in 0..1 + random.below(3) {
                // What comes before the body has 70 bytes, which are all needed.
                let start = if random.below(20) == 0 { 0 } else { 70 };
                let at = start + random.below((bad.len() - start) as u64) as usize;
                match random.below(12) {
                    0 => bad[at] = random.below(256) as u8,
                    1 => bad[at] ^= 1 << random.below(8),
                    // Another opcode of the same kind, or an index or offset nearby.
                    2..=9 => bad[at] = bad[at].wrapping_add(random.below(9) as u8).wrapping_sub(4),
                    10 => drop(bad.remove(at)),
                    _ => bad.insert(at, random.below(256) as u8),
                }
            }
            let codes = match compile_twice(&bad, &mut all[AROUND..][..PAGE]) {
                Ok(codes) => codes,
                Err(Error::Module(_) | Error::Unsupported(_)) => {
                    refused += 1;
                    continue;
                }
                Err(e) => panic!("{e}"),
            };
            for turn in 0..4 {
                // For most accesses, at the end of the memory: offsets are below 600.
                let base = |random: &mut Random| match (turn, random.below(4)) {
                    (0, _) => random.below(PAGE as u64) as i64,
                    (_, 0) => INTS[random.below(14) as usize],
                    _ => PAGE as i64 - random.below(620) as i64,
                };
                let args = [base(&mut random), base(&mut random), INTS[random.below(14) as usize], i];
                expected_memory.copy_from_slice(&before);
                // It could have an endless loop now, or be one of the few that wasmi does not know.
                let Ok(expected) = interpret_for(&bad, &mut expected_memory, args, Some(20_000)) else {
                    break;
                };
                for code in &codes {
                    all[AROUND..][..PAGE].copy_from_slice(&before);
                    let outcome = run(&code.code, args);
                    ran += 1;
                    let memory = &all[AROUND..][..PAGE];
                    // It may leave it to kwemu, before it does anything. Which of all NaNs it
                    // makes is not defined, so that a few can have other results.
                    let leaves = Outcome { result: Ok(args[3] << 8), calls: Vec::new() };
                    if outcome == leaves && memory == before {
                        left += 1;
                    } else if outcome != expected || memory != expected_memory {
                        other += 1;
                    }
                    assert!(outcome.calls.iter().all(|(index, _)| *index < FUNCTIONS));
                    let around = all[..AROUND] == NOTHING && all[AROUND + PAGE..] == NOTHING;
                    assert!(around, "{args:?} {bad:02x?}");
                }
            }
        }
    }
    // All of that happens, or this does not test much.
    let results = (refused, ran, left, other);
    assert!(refused > 2000 && ran > 2000 && left < ran * 3 / 4 && other < ran / 100, "{results:?}");
}

/// What a hostile guest could send to use up the host's time or memory.
#[test]
fn compiling_is_bounded() {
    // Every local has to be tracked through every loop.
    let deep = |locals: usize, loops: usize| {
        let mut body = format!("(local{})", " i64".repeat(locals));
        body += &"loop ".repeat(loops);
        for i in 4..4 + locals {
            write!(body, "local.get {i} i64.const 1 i64.add local.set {i} ").unwrap();
        }
        body + &"local.get 0 i32.wrap_i64 br_if 0 end ".repeat(loops) + "local.get 4"
    };
    let tables = |locals: usize| {
        let mut body = format!("(local{}) block loop ", " i64".repeat(locals));
        for i in 4..4 + locals {
            write!(body, "local.get {i} i64.const 1 i64.add local.set {i} ").unwrap();
        }
        format!("{body} (br_table {} (i32.wrap_i64 (local.get 0))) end end i64.const 0", "0 1 ".repeat(9_000))
    };
    let zero = "(i64.const 0)";
    let blocks = "block local.get 1 i32.wrap_i64 br_if 0 end ".repeat(400);
    let deep_stack = "local.get 1 ".repeat(9000);
    let fine = [
        deep(50, 500),
        deep(1000, 5000),
        tables(1000),
        format!("(local.get 0) {}", "(i64.popcnt)".repeat(60_000)),
        format!("{}{} {zero}", "block ".repeat(20_000), "end ".repeat(20_000)),
        format!("{}{} {zero}", "loop ".repeat(20_000), "end ".repeat(20_000)),
        format!("{} {zero}", "(drop (i64.load (i32.wrap_i64 (local.get 2))))".repeat(9_000)),
        format!("(block (block (br_table {} (i32.const 0)))) {zero}", "0 1 ".repeat(30_000)),
        format!("(local{}) (local.get 40000)", " i64".repeat(49_000)),
        format!("{} {blocks} {} {zero}", "local.get 0 i64.popcnt ".repeat(2000), "drop ".repeat(2000)),
        format!("(i64x2.splat (local.get 0)) {} (drop) {zero}", "(i8x16.popcnt)".repeat(30_000)),
        // All constants are different.
        format!(
            "(i64x2.splat (local.get 0)) {} (drop) {zero}",
            (0..3_000).map(|i| format!("(v128.const i32x4 1 2 3 {i}) (i32x4.add)")).collect::<String>()
        ),
        format!(
            "(local i64) {deep_stack} {} {} {zero}",
            "local.get 4 local.set 4 ".repeat(5000),
            "drop ".repeat(9000)
        ),
    ];
    let mut many = String::from("(local");
    many += &" i64".repeat(12_000);
    many += ") ";
    (4..12_004).for_each(|i| write!(many, "local.get {i} drop ").unwrap());
    let refused = [
        // They would need too much of the stack.
        format!("{many} {zero}"),
        format!("{} {} {zero}", "local.get 0 i64.popcnt ".repeat(12_000), "drop ".repeat(12_000)),
        format!("{} {} {zero}", "local.get 0 i64x2.splat ".repeat(5_000), "drop ".repeat(5_000)),
    ];
    for body in fine {
        let started = std::time::Instant::now();
        assert!(try_compile(&module(&body), &mut []).is_ok(), "{}", &body[..60]);
        assert!(started.elapsed().as_secs() < 10, "{:?}: {}", started.elapsed(), &body[..60]);
    }
    for body in refused {
        let result = try_compile(&module(&body), &mut []);
        assert!(matches!(result, Err(Error::Unsupported(_))), "{}: {:?}", &body[..60], result.err());
    }
}

/// Where a jump cannot get that far, the module is refused.
#[test]
fn long_jumps() {
    // Up to 1.1 MiB on AArch64, whose jumps reach 1 MiB.
    for (forward, back) in [(1_000, 1_000), (28_000, 28_000), (55_000, 10), (10, 55_000)] {
        let long = |count: usize| format!("local.get 1 {} local.set 1 ", "i64.popcnt ".repeat(count));
        let body = format!(
            "block local.get 0 i32.wrap_i64 br_if 0 {} end
             loop {} local.get 0 i64.const 1 i64.add local.tee 0 i64.const 3 i64.lt_s br_if 0 end local.get 1",
            long(forward),
            long(back)
        );
        let module = module(&body);
        match try_compile(&module, &mut []) {
            Ok(code) => {
                for a in [0, 1] {
                    let args = [a, i64::MAX, 0, 0];
                    assert_eq!(run(&code, args), interpret(&module, &mut [], args), "{forward} {back}");
                }
            }
            Err(Error::Unsupported(what)) => assert!(what.contains("long") && forward != back, "{what}"),
            Err(e) => panic!("{e}"),
        }
    }
}

/// Code that is dropped makes room, whatever the order.
#[test]
fn room_is_used_again() {
    let mut memory = [0u8; 0];
    let env = Env { memory: memory.as_mut_ptr() as usize, size: 0, threads: false, call, links: NO_LINKS };
    let mut compiler = Compiler::new(env).unwrap();
    const SIZE: usize = 1 << 20;
    compiler.arena = Arena::new(SIZE).unwrap();
    let large = |n: i64| module(&format!("(i64.const {n}) {}", "(i64.mul (local.get 0))".repeat(9_000)));
    let mut codes = Vec::new();
    loop {
        match compiler.compile(&large(codes.len() as i64)) {
            Ok(code) => codes.push(code),
            Err(Error::Full) => break,
            Err(e) => panic!("{e}"),
        }
    }
    let count = codes.len();
    assert!(count * codes[0].size() > SIZE / 2, "{count}");
    codes.remove(count / 2);
    codes.push(compiler.compile(&large(count as i64 / 2)).unwrap());
    assert!(matches!(compiler.compile(&large(0)), Err(Error::Full)));
    codes.sort_by_key(|code| run(code, [1, 0, 0, 0]).result.unwrap());
    for (i, code) in codes.iter().enumerate() {
        assert_eq!(run(code, [1, 0, 0, 0]).result, Ok(i as i64));
    }
}

/// The interpreter has no atomic instructions, so it runs what does the same with others.
#[test]
fn atomic_operations() {
    const SIZES: [(&str, &str, &str, u32); 7] = [
        ("i32", "", "", 4),
        ("i32", "8", "_u", 1),
        ("i32", "16", "_u", 2),
        ("i64", "", "", 8),
        ("i64", "8", "_u", 1),
        ("i64", "16", "_u", 2),
        ("i64", "32", "_u", 4),
    ];
    let changes = ["add", "sub", "and", "or", "xor", "xchg"];
    // With and without what makes the bounds check known, and so that values are in
    // registers, the frame, and locals which are the result.
    let addresses = ["(local.get 0)", "(i64.and (local.get 0) (i64.const 0xfff8))", "(i64.const 48)"];
    for (ty, size, u, bytes) in SIZES {
        let int = |local: &str| if ty == "i32" { format!("(i32.wrap_i64 {local})") } else { local.into() };
        let long = |value: String| if ty == "i32" { format!("(i64.extend_i32_u {value})") } else { value };
        for (address, offset) in addresses.iter().flat_map(|a| [0, 8, 24].map(|offset| (a, offset))) {
            let at = format!("offset={offset} (i32.wrap_i64 {address})");
            // What the instruction leaves goes to a local, and is used twice.
            let whole = |value: String| {
                format!(
                    "(local {ty} i64) (local.set 5 (i64.load {at})) (local.set 4 {value})
                     (i64.xor (i64.mul {} (i64.const 31)) (i64.add {} (local.get 5)))",
                    long("(local.get 4)".into()),
                    long("(local.get 4)".into()),
                )
            };
            let load = format!("({ty}.load{size}{u} {at})");
            let mut pairs = vec![(whole(format!("({ty}.atomic.load{size}{u} {at})")), whole(load.clone()))];
            let new = int("(i64.rotl (local.get 1) (i64.const 1))");
            for change in changes {
                let value = match change {
                    "xchg" => new.clone(),
                    _ => format!("({ty}.{change} (local.get 4) {new})"),
                };
                pairs.push((
                    whole(format!("({ty}.atomic.rmw{size}.{change}{u} {at} {new})")),
                    whole(format!("(local.tee 4 {load}) ({ty}.store{size} {at} {value})")),
                ));
            }
            // With what is there, and that plus something, which can be beyond the size.
            let expected = format!("({ty}.add {load} {})", int("(local.get 2)"));
            pairs.push((
                whole(format!("({ty}.atomic.rmw{size}.cmpxchg{u} {at} {expected} {new})")),
                whole(format!(
                    "(if ({ty}.eq {load} {expected}) (then (local.set 4 {load}) ({ty}.store{size} {at} {new}))
                      (else (local.set 4 {load}))) (local.get 4)"
                )),
            ));
            pairs.push((
                format!("({ty}.atomic.store{size} {at} {new}) (atomic.fence) (local.get 1)"),
                format!("({ty}.store{size} {at} {new}) (local.get 1)"),
            ));
            for (atomic, plain) in pairs {
                for args in
                    [[64, -3, 0, 0], [512, 0x1234_5678_9abc_def0, 1 << 32 | 1, 0], [128, 7, 1 << 16, 0]]
                {
                    check_as(&atomic, &plain, args);
                }
            }
        }
        // Not aligned, and beyond the end.
        for (address, is_aligned) in [(4097, bytes == 1), (65536, false), (-8, false), (4100, bytes <= 4)] {
            let body = |atomic: &str| long(format!("({ty}{atomic}{size}{u} (i32.wrap_i64 (local.get 2)))"));
            let expected = if is_aligned { check(&body(".load"), [0, 0, address, 0]).result } else { Err(2) };
            let module = module(&body(".atomic.load"));
            let mut memory = vec![0; PAGE];
            for (i, byte) in memory.iter_mut().enumerate() {
                *byte = (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0];
            }
            for code in compile_twice(&module, &mut memory).unwrap() {
                assert_eq!(run(&code.code, [0, 0, address, 0]).result, expected, "{ty} {size} {address}");
            }
        }
    }
}

/// Threads that change the same words.
#[test]
fn atomic_operations_of_threads() {
    const THREADS: i64 = 4;
    const TURNS: i64 = 20_000;
    let loops = |body: &str| {
        module(&format!(
            "(local i64) (loop {body} (local.set 0 (i64.sub (local.get 0) (i64.const 1)))
             (br_if 0 (i64.ne (local.get 0) (i64.const 0)))) (i64.const 0)"
        ))
    };
    let exchange = "(local.set 4 (i64.atomic.load32_u (i32.const 16)))
        (block (loop (br_if 1 (i64.eq (local.get 4) (local.tee 4 (i64.atomic.rmw32.cmpxchg_u (i32.const 16)
            (local.get 4) (i64.and (i64.add (local.get 4) (i64.const 1)) (i64.const 0xffffffff))))))
            (br 0)))";
    // The block above compares with what `local.tee` has changed: with two locals.
    let exchange = &exchange.replace("(local.tee 4 (i64.atomic", "(local.tee 3 (i64.atomic");
    let exchange = &exchange.replace("(br 0)", "(local.set 4 (local.get 3)) (br 0)");
    let modules = [
        "(drop (i64.atomic.rmw.add (i32.const 0) (i64.const 3)))",
        "(drop (i32.atomic.rmw16.sub_u (i32.const 8) (i32.const 1)))",
        "(drop (i64.atomic.rmw.xor (i32.const 24) (i64.rotl (local.get 1) (local.get 0))))",
        exchange,
    ]
    .map(loops);
    let mut memory = vec![0u64; PAGE / 8];
    let address = memory.as_mut_ptr() as usize;
    std::thread::scope(|s| {
        for thread in 0..THREADS {
            let modules = &modules;
            s.spawn(move || {
                let env = Env { memory: address, size: PAGE as u64, threads: true, call, links: NO_LINKS };
                let mut compiler = Compiler::new(env).unwrap();
                for module in modules {
                    let code = compiler.compile(module).unwrap();
                    let outcome = run(&code, [TURNS, 0x0123_4567 << thread, 0, 0]);
                    assert_eq!(outcome.result, Ok(0));
                }
            });
        }
    });
    let mut bits = 0;
    for thread in 0..THREADS {
        (1..=TURNS).for_each(|i| bits ^= (0x0123_4567u64 << thread).rotate_left(i as u32 % 64));
    }
    let count = THREADS * TURNS;
    let expected = [3 * count as u64, u64::from((count as u16).wrapping_neg()), count as u64, bits];
    assert_eq!(memory[..4], expected);
}
