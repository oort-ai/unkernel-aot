//! Vectors: each instruction, on all pairs of some values.

use super::*;

const LANES: [(&str, u32); 4] = [("i8x16", 1), ("i16x8", 2), ("i32x4", 4), ("i64x2", 8)];

/// One of each kind that instructions treat differently, in lanes of each size.
fn values() -> Vec<[u8; 16]> {
    let mut values = Vec::new();
    for byte in [0, 1, 0x7f, 0x80, 0xff] {
        values.push([byte; 16]);
    }
    values.push(std::array::from_fn(|i| i as u8 * 17));
    values.push(std::array::from_fn(|i| 31 - 2 * i as u8));
    for lanes in [[0x8000, 0x7fff, 0xff, 0x100, 0xffff, 1, 0x7f, 0xff80], [0x8000; 8]] {
        let lanes: [u16; 8] = lanes;
        values.push(std::array::from_fn(|i| lanes[i / 2].to_le_bytes()[i % 2]));
    }
    let ints = [i32::MIN, i32::MAX, 0xffff, -0x8000, 0x8000, -1, 0x0100_0001, -0x0200_0001];
    let floats = FLOATS.map(|float| float as f32);
    let near = [2147483520.0, 4294967040.0, 0.5, -0.5, 1.5, 16777215.0, f32::MAX, f32::from_bits(1)];
    let floats = floats.into_iter().chain(near).chain([-f32::NAN, 3.5, -4.5]).map(f32::to_bits);
    let words: Vec<u32> = ints.into_iter().map(|int| int as u32).chain(floats).collect();
    for words in words.as_chunks::<4>().0 {
        values.push(std::array::from_fn(|i| words[i / 4].to_le_bytes()[i % 4]));
    }
    let halves = [i64::MIN, i64::MAX, 0xffff_ffff, -0x8000_0000].map(|int| int as u64);
    let halves: Vec<u64> =
        halves.into_iter().chain(FLOATS[..24].iter().map(|float| float.to_bits())).collect();
    for halves in halves.as_chunks::<2>().0 {
        values.push(std::array::from_fn(|i| halves[i / 8].to_le_bytes()[i % 8]));
    }
    let mut random = Random(7);
    (0..4).for_each(|_| values.push(std::array::from_fn(|_| random.below(256) as u8)));
    values
}

/// NaNs become 0: which one an operation makes is not defined.
fn numbers(lanes: &str, value: &str) -> String {
    format!("(v128.and (local.tee $r {value}) ({lanes}.eq (local.get $r) (local.get $r)))")
}

/// Runs both on `memory`, which is all there is, with arguments of 0.
fn check_on(module: &[u8], memory: &[u8], what: &str) {
    let mut expected = memory.to_vec();
    let outcome = interpret(module, &mut expected, [0; 4]);
    let mut own = memory.to_vec();
    let codes = compile_twice(module, &mut own).unwrap_or_else(|e| panic!("{e}\n{what}"));
    for code in codes {
        own.copy_from_slice(memory);
        assert_eq!(run(&code.code, [0; 4]), outcome, "{what}");
        if let Some(at) = own.iter().zip(&expected).position(|(own, expected)| own != expected) {
            let at = at / 16 * 16;
            let count = values().len();
            let pair = at.wrapping_sub(OUTPUT) / 16;
            panic!(
                "{what}\nof {:02x?}\nand {:02x?}\nis {:02x?}\nnot {:02x?}",
                &memory[pair / count % count * 16..][..16],
                &memory[pair % count * 16..][..16],
                &own[at..][..16],
                &expected[at..][..16]
            );
        }
    }
}

const OUTPUT: usize = 4096;

/// `functions` of `$x`, `$y`, and one that they make, `$z`. They make vectors.
fn check_vectors(functions: &[String]) {
    let values = values();
    let mut memory = vec![0; PAGE];
    for (to, value) in memory.as_chunks_mut().0.iter_mut().zip(&values) {
        *to = *value;
    }
    let size = 16 * values.len();
    assert!(OUTPUT + size * size / 16 <= PAGE);
    for function in functions {
        let body = format!(
            "(local $x v128) (local $y v128) (local $z v128) (local $r v128) (local $i i32) (local $j i32)
             (local $to i32)
             (loop
                (local.set $x (v128.load (local.get $i)))
                (local.set $j (i32.const 0))
                (loop
                    (local.set $y (v128.load (local.get $j)))
                    (local.set $z (i32x4.add (local.get $x) (i64x2.shl (local.get $y) (i32.const 7))))
                    (v128.store offset={OUTPUT} (local.get $to) {function})
                    (local.set $to (i32.add (local.get $to) (i32.const 16)))
                    (br_if 0 (i32.lt_u (local.tee $j (i32.add (local.get $j) (i32.const 16)))
                        (i32.const {size}))))
                (br_if 0 (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 16)))
                    (i32.const {size}))))
             (i64.const 0)"
        );
        check_on(&module(&body), &memory, function);
    }
}

const X: &str = "(local.get $x)";
const Y: &str = "(local.get $y)";
const Z: &str = "(local.get $z)";

/// A number that `$y` has.
const COUNT: &str = "(i32x4.extract_lane 0 (local.get $y))";

#[test]
fn integer_lanes() {
    let mut functions = Vec::new();
    let mut unary = |op: String| functions.push(format!("({op} {X})"));
    for (lanes, _) in LANES {
        unary(format!("{lanes}.abs"));
        unary(format!("{lanes}.neg"));
    }
    unary("v128.not".into());
    unary("i8x16.popcnt".into());
    for sign in ["s", "u"] {
        unary(format!("i16x8.extadd_pairwise_i8x16_{sign}"));
        unary(format!("i32x4.extadd_pairwise_i16x8_{sign}"));
        for half in ["low", "high"] {
            for (from, to) in [("i8x16", "i16x8"), ("i16x8", "i32x4"), ("i32x4", "i64x2")] {
                unary(format!("{to}.extend_{half}_{from}_{sign}"));
            }
        }
    }

    let mut binary = |op: String| functions.push(format!("({op} {X} {Y})"));
    for (lanes, size) in LANES {
        for op in ["add", "sub", "eq", "ne", "lt_s", "gt_s", "le_s", "ge_s"] {
            binary(format!("{lanes}.{op}"));
        }
        if size < 8 {
            for op in ["lt_u", "gt_u", "le_u", "ge_u", "min_s", "min_u", "max_s", "max_u"] {
                binary(format!("{lanes}.{op}"));
            }
        }
        if size < 4 {
            for op in ["add_sat_s", "add_sat_u", "sub_sat_s", "sub_sat_u", "avgr_u"] {
                binary(format!("{lanes}.{op}"));
            }
        }
    }
    for op in [
        "i16x8.mul",
        "i32x4.mul",
        "i16x8.q15mulr_sat_s",
        "i32x4.dot_i16x8_s",
        "i8x16.narrow_i16x8_s",
        "i8x16.narrow_i16x8_u",
        "i16x8.narrow_i32x4_s",
        "i16x8.narrow_i32x4_u",
        "i8x16.swizzle",
        "v128.and",
        "v128.or",
        "v128.xor",
        "v128.andnot",
    ] {
        binary(op.into());
    }
    for (from, to) in [("i8x16", "i16x8"), ("i16x8", "i32x4"), ("i32x4", "i64x2")] {
        for (half, sign) in [("low", "s"), ("low", "u"), ("high", "s"), ("high", "u")] {
            binary(format!("{to}.extmul_{half}_{from}_{sign}"));
        }
    }
    functions.push(format!("(v128.bitselect {X} {Y} {Z})"));
    check_vectors(&functions);
}

#[test]
fn shifts() {
    let mut functions = Vec::new();
    for (lanes, size) in LANES {
        let bits = 8 * size;
        for op in ["shl", "shr_s", "shr_u"] {
            functions.push(format!("({lanes}.{op} {X} {COUNT})"));
            for count in [0, 1, bits / 2 + 1, bits - 1, bits, bits + 3] {
                functions.push(format!("({lanes}.{op} {X} (i32.const {count}))"));
            }
        }
    }
    check_vectors(&functions);
}

#[test]
fn float_lanes() {
    let mut functions = Vec::new();
    for lanes in ["f32x4", "f64x2"] {
        for op in ["add", "sub", "mul", "div", "min", "max"] {
            functions.push(numbers(lanes, &format!("({lanes}.{op} {X} {Y})")));
        }
        for op in ["eq", "ne", "lt", "gt", "le", "ge"] {
            functions.push(format!("({lanes}.{op} {X} {Y})"));
        }
        for op in ["abs", "neg"] {
            functions.push(format!("({lanes}.{op} {X})"));
        }
        for op in ["sqrt", "ceil", "floor", "trunc", "nearest"] {
            functions.push(numbers(lanes, &format!("({lanes}.{op} {X})")));
        }
        for op in ["madd", "nmadd"] {
            functions.push(numbers(lanes, &format!("({lanes}.relaxed_{op} {X} {Y} {Z})")));
        }
    }
    functions.push(numbers("f32x4", &format!("(f32x4.demote_f64x2_zero {X})")));
    functions.push(numbers("f64x2", &format!("(f64x2.promote_low_f32x4 {X})")));
    for sign in ["s", "u"] {
        functions.push(format!("(f32x4.convert_i32x4_{sign} {X})"));
        functions.push(format!("(i32x4.trunc_sat_f32x4_{sign} {X})"));
    }
    check_vectors(&functions);
}

#[test]
fn single_lanes() {
    let mut functions = Vec::new();
    for (lanes, size) in LANES {
        let ty = if size == 8 { "i64" } else { "i32" };
        let signs: &[&str] = if size < 4 { &["_s", "_u"] } else { &[""] };
        let test = format!("({lanes}.all_true {X})");
        functions.push(format!("(i32x4.splat {test})"));
        functions.push(format!("(select {Y} {Z} {test})"));
        functions.push(format!("(if (result v128) (i32.eqz {test}) (then {Y}) (else {Z}))"));
        for lane in 0..16 / size {
            for sign in signs {
                let get = format!("({lanes}.extract_lane{sign} {lane} {X})");
                functions.push(format!("({}.splat {get})", if size == 8 { "i64x2" } else { "i32x4" }));
                functions.push(format!("({lanes}.splat {get})"));
                functions.push(format!("({lanes}.replace_lane {lane} {Y} {get})"));
            }
            functions.push(format!("({lanes}.replace_lane {lane} {X} ({ty}.const 0x5a))"));
        }
    }
    for (lanes, count) in [("f32x4", 4), ("f64x2", 2)] {
        for lane in 0..count {
            let get = format!("({lanes}.extract_lane {lane} {X})");
            functions.push(format!("({lanes}.splat {get})"));
            for to in 0..count {
                functions.push(format!("({lanes}.replace_lane {to} {Y} {get})"));
            }
        }
    }
    functions.push(format!("(i32x4.splat (v128.any_true {X}))"));
    functions.push(format!("(select {Y} {Z} (v128.any_true {X}))"));
    check_vectors(&functions);
}

#[test]
fn constants_and_shuffles() {
    let mut functions = Vec::new();
    for bytes in
        ["0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0", "255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255"]
    {
        functions.push(format!("(v128.const i8x16 {bytes})"));
    }
    for value in [1, 0x40, 0x81, 0xfe] {
        functions.push(format!("(i8x16.add {X} (v128.const i8x16{}))", format!(" {value}").repeat(16)));
    }
    // The same one twice, and others around it.
    functions.push(format!(
        "(v128.xor (v128.const i32x4 1 2 3 4) (i32x4.add (v128.const i32x4 5 6 7 8)
            (i32x4.mul (v128.const i32x4 1 2 3 4) {X})))"
    ));
    let mut shuffle = |places: [u64; 16]| {
        let places: String = places.iter().map(|place| format!(" {place}")).collect();
        functions.push(format!("(i8x16.shuffle{places} {X} {Y})"));
    };
    for start in [0, 1, 8, 15, 16] {
        shuffle(std::array::from_fn(|i| start + i as u64));
    }
    shuffle([3; 16]);
    shuffle([20; 16]);
    let mut random = Random(3);
    for below in [16, 32, 32, 32, 32] {
        shuffle([(); 16].map(|()| random.below(below)));
    }
    check_vectors(&functions);
}

/// The last bytes of the memory, and what is beyond them.
#[test]
fn access() {
    let end = PAGE as i64;
    let mut accesses = vec![("(v128.load{})".to_string(), 16)];
    for size in [1, 2, 4, 8] {
        let bits = 8 * size;
        accesses.push((format!("(v128.load{bits}_splat{{}})"), size));
        if size >= 4 {
            accesses.push((format!("(v128.load{bits}_zero{{}})"), size));
        }
        for lane in 0..16 / size {
            accesses.push((format!("(v128.load{bits}_lane{{}} {lane} (local.get $v))"), size));
        }
    }
    let result = "(i64.xor (i64x2.extract_lane 0 (local.get $v)) (i64.mul (i64.const 3)
                     (i64x2.extract_lane 1 (local.get $v))))";
    let start =
        "(local $v v128) (local.set $v (i64x2.replace_lane 1 (i64x2.splat (local.get 0)) (local.get 1)))";
    let with = |access: &str, offset: i64, address: &str| {
        let access = access.replacen("{}", &format!(" offset={offset}"), 1);
        match access.find(" (local.get $v)") {
            Some(at) => format!("{} {address}{}", &access[..at], &access[at..]),
            None => format!("{} {address})", &access[..access.len() - 1]),
        }
    };
    let args = |at| [0x0123_4567_89ab_cdef, -0x0123_4567_89ab_cdef, at, 0];
    for (load, size) in &accesses {
        for at in [3, end - size, end - size + 1] {
            for offset in [0, 1, 160] {
                let load = with(load, offset, "(i32.wrap_i64 (local.get 2))");
                check(&format!("{start} (local.set $v {load}) {result}"), args(at - offset));
            }
        }
    }
    let mut stores = vec![("(v128.store{} (local.get $v))".to_string(), 16)];
    for size in [1, 2, 4, 8] {
        for lane in 0..16 / size {
            stores.push((format!("(v128.store{}_lane{{}} {lane} (local.get $v))", 8 * size), size));
        }
    }
    for (store, size) in &stores {
        for at in [3, end - size, end - size + 1] {
            let store = with(store, 2, "(i32.wrap_i64 (local.get 2))");
            let outcome = check(&format!("{start} {store} (local.get 3)"), args(at - 2));
            assert_eq!(outcome.result.is_ok(), at <= end - size);
        }
    }
}

/// Vectors that live across calls and branches, next to other values, in frames of any
/// size.
#[test]
fn vectors_in_every_place() {
    let start = "(local.set $v (i64x2.replace_lane 1 (i64x2.splat (local.get 0)) (local.get 1)))";
    let sum = "local.set $w local.get $w i64x2.extract_lane 0 local.get $w i64x2.extract_lane 1 i64.const 3
               i64.mul i64.xor";
    let bodies = [
        "local.get $v local.get 2 i64x2.splat i64x2.add",
        // One of the locals on the stack changes.
        "local.get $v local.get $v v128.not local.set $v local.get $v i8x16.sub",
        "local.get $v local.get $v v128.not local.tee $v i8x16.sub",
        "local.get $v local.set $w local.get $w local.set $v local.get $w",
        // In a block, or as its result.
        "local.get $v v128.not block (result v128) local.get $v local.get 2 i32.wrap_i64 br_if 0 v128.not end
             i32x4.sub",
        "local.get 2 i32.wrap_i64 if (result v128) local.get $v else v128.const i32x4 1 2 3 4 end",
        "block (result v128) block (result v128) local.get $v local.get 3 i32.wrap_i64 br_table 0 1 0 end
             v128.not end",
        "loop (result v128) local.get $v v128.not local.tee $v local.get 2 i64.const 1 i64.sub local.tee 2
             i64.const 0 i64.gt_s br_if 0 end",
        // Across a call.
        "local.get $v v128.not local.get 0 local.get 1 local.get 2 local.get 3 i32.const 3 call_indirect (type 0)
             i64x2.splat i32x4.add local.get $v v128.xor",
        // More than there are registers.
        "local.get $v v128.not local.get $v i8x16.neg local.get $v i16x8.neg local.get $v i32x4.neg
             local.get $v i64x2.neg local.get 0 f64.convert_i64_s f64x2.splat local.get 1 i64.const 5 i64.mul
             i64x2.splat i8x16.add i16x8.sub i32x4.add v128.xor i8x16.sub i64x2.add",
        // `select`, of values in each place.
        "local.get $v v128.const i32x4 1 2 3 4 local.get 2 i32.wrap_i64 select",
        "local.get $v v128.not local.get $v local.get 2 i64.const 5 i64.lt_s select",
        "local.get $v local.get $w local.get 2 local.get 3 i64.eq select",
        // Floats, and what goes back to integers.
        "local.get $v f64x2.extract_lane 1 local.get $v f64x2.extract_lane 0 f64.max local.set $f
             local.get $v local.get $f i64.reinterpret_f64 i64x2.replace_lane 0",
        // Never assigned: 0.
        "local.get $z local.get $v i32x4.add",
    ];
    for before in [0, 1, 2, 700, 1023, 5000] {
        for body in bodies {
            // Those before them move the vectors to places that are not aligned, or far away.
            let mut names: String = " i64".repeat(before);
            names.insert_str(0, "(local $f f64) (local");
            let mut uses = String::new();
            (0..before).for_each(|i| write!(uses, "local.get {} drop ", 5 + i).unwrap());
            let body = format!(
                "{names}) (local $v v128) (local $w v128) (local $z v128) {uses} {start} {body} {sum}"
            );
            for (c, d) in [(0, 0), (1, 1), (6, 2)] {
                check(&body, [0x0123_4567_89ab_cdef, -99, c, d]);
            }
        }
    }
}

/// Without locals that are vectors, the operand stack still has room for them, and an
/// old processor still refuses them.
#[test]
fn only_on_the_stack() {
    let load = |offset: u32| format!("i32.const 0 v128.load offset={offset} v128.not ");
    let loads: String = (0..7).map(|i| load(16 * i)).collect();
    let sums = "i32x4.sub i8x16.add ".repeat(3) + "i64x2.sub";
    let body = format!(
        "i32.const 256 {loads} local.get 0 i64.const 3 i64.mul block local.get 1 i32.wrap_i64 br_if 0 end
         i64x2.splat {sums} v128.store local.get 2"
    );
    check(&body, [5, 0, 7, 0]);
    check(&body, [5, 1, 7, 0]);
    let module = module("(i64x2.extract_lane 1 (v128.load (i32.const 0)))");
    let least = compile_linked(&module, &mut [0; PAGE], arch::Features::least());
    let refused = matches!(&least, Err(Error::Unsupported(what)) if what.contains("this processor"));
    assert_eq!(refused, cfg!(target_arch = "x86_64"), "{:?}", least.err());
}
