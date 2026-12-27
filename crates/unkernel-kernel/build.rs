//! Transpiles `unkernel.wasm` to Rust.
//!
//! 1. Split the custom sections off the module: the bundled initramfs and
//!    command line are kept as files, the rest (names, SMP patch) is dropped.
//! 2. Rename the WASI import module. wasm2rs implements the module called
//!    `wasi_snapshot_preview1` itself, on top of `std`, which would give the
//!    guest the host's real stdio and files. Under another name the imports
//!    become ordinary host calls that our runtime decides about.
//! 3. Drop code that cannot run here (see `STUBS`).
//! 4. Transpile.
//! 5. Make the code use the memory in `src/memory.rs`.
//! 6. Make functions check that there is stack left (see `check_stack`).
//! 7. With the feature `jit`, let the host replace functions (see `jit_hooks`).
//! 8. Generate the `Imports` implementation for the concrete `Host` type.
//!
//! With the feature `smp`, all of this is done with another kernel, which the module
//! carries as a patch (see `smp_patch`).

use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "smp_patch.rs"]
mod smp_patch;

use sha2::{Digest, Sha256};
use wasm2rs::{SplitOptions, TranspileOptions, Transpiler};
use wasmparser::{KnownCustom, Name, Parser, Payload, TypeRef};

/// Same length, so that no section size changes.
const WASI: &[u8; 22] = b"wasi_snapshot_preview1";
const WASI_RENAMED: &[u8; 22] = b"unkernel_wasi_preview1";

/// Imports the runtime implements (methods of `HostCalls`). Every other import
/// belongs to a device that is reported as absent.
const HANDLED: &[(&str, &str)] = &[
    ("unkernel_wasm_switch_to", "switch_to"),
    ("unkernel_wasm_driver_console_size", "console_size"),
    ("unkernel_wasm_driver_block_info", "block_info"),
    ("unkernel_wasm_driver_block_submit", "block_submit"),
    ("unkernel_wasm_driver_net_init", "net_init"),
    ("unkernel_wasm_driver_net_send", "net_send"),
    ("unkernel_wasm_driver_net_rx_len", "net_rx_len"),
    ("unkernel_wasm_driver_net_recv", "net_recv"),
    ("unkernel_wasm_driver_vsock_init", "vsock_init"),
    ("unkernel_wasm_driver_vsock_send", "vsock_send"),
    ("unkernel_wasm_driver_vsock_rx_len", "vsock_rx_len"),
    ("unkernel_wasm_driver_vsock_recv", "vsock_recv"),
    ("unkernel_wasm_driver_vsock_keep", "vsock_keep"),
    ("unkernel_wasm_driver_shm_init", "shm_init"),
    ("unkernel_wasm_driver_shm_request", "shm_request"),
    ("unkernel_wasm_driver_shm_reply", "shm_reply"),
    ("unkernel_wasm_driver_shm_attach", "shm_attach"),
    ("unkernel_wasm_driver_shm_detach", "shm_detach"),
    ("unkernel_wasm_snapshot_point", "snapshot_point"),
    ("unkernel_wasi_preview1_random_get", "random_get"),
    ("unkernel_wasi_preview1_clock_time_get", "clock_time_get"),
    ("unkernel_wasi_preview1_proc_exit", "proc_exit"),
    ("unkernel_wasi_preview1_fd_write", "fd_write"),
    ("unkernel_wasi_preview1_fd_read", "fd_read"),
    ("unkernel_wasi_preview1_poll_oneoff", "poll_oneoff"),
    ("unkernel_wasi_preview1_sched_yield", "sched_yield"),
    ("unkernel_wasi_preview1_args_sizes_get", "args_sizes_get"),
    ("unkernel_wasi_preview1_args_get", "args_get"),
    ("unkernel_wasi_preview1_fd_prestat_get", "fd_prestat_get"),
    ("unkernel_wasi_preview1_path_open", "path_open"),
    ("unkernel_wasi_preview1_fd_close", "fd_close"),
    ("unkernel_wasi_preview1_fd_filestat_get", "fd_filestat_get"),
];

/// The ones that only the kernel for several processors has.
const HANDLED_SMP: &[(&str, &str)] = &[
    ("unkernel_wasm_cpu_count", "cpu_count"),
    ("unkernel_wasm_cpu_start", "cpu_start"),
    ("unkernel_wasm_stack_drop", "stack_drop"),
];

/// Imports with a fixed answer.
const CONSTANT: &[(&str, &str)] = &[
    // No block request is ever left pending, so there is none to reap.
    ("unkernel_wasm_driver_block_reap", "0"),
    ("unkernel_wasm_init_flag", "kernel::INIT_FLAG"),
];

/// Without the feature `jit`, there is no JIT: kwemu interprets.
const JIT_OFF: &[(&str, &str)] = &[("unkernel_kw_host_jit_caps", "0")];
/// With it, `src/jit.rs` has these.
const JIT_ON: &[(&str, &str)] = &[
    ("unkernel_kw_host_jit_caps", "self.jit_caps()"),
    ("unkernel_kw_host_jit_compile", "self.jit_compile(a0, a1, a2)"),
    ("unkernel_kw_host_jit_free", "self.jit_free(a0)"),
];

const ENODEV: i32 = 19;

/// Functions whose bodies are dropped without the feature `jit`. `emitOp` is the
/// code generator of kwemu's JIT, which emits WebAssembly for the host to compile.
/// It is then never called (`JIT_OFF`), but as one function of 110,000 instructions
/// it takes LLVM a minute or more.
const STUBS: &[&str] = &[".La64.jit.emit.emitOp"];

/// The names of the functions that the JIT replaces: this, a number, and `).f`.
const SLOT: &str = ".Lemu.jitcore.Stub(";

/// What emits a module for some blocks, and what interprets an instruction for one.
const EMIT: &str = ".Lemu.jitcore.Jit(a64.jit.emit).emitModule";
const INTERPRET: &str = ".La64.opexec.jitGeneric";
/// What waits for another processor calls this in a loop.
const RELAX: &str = "kw_cpu_relax";

/// The kernels that `unkernel-jit` knows where things are in, when it compiles the guest's
/// code itself (`direct::layout`): for one processor, and for several. Others always emit
/// modules.
const KNOWN: [&str; 2] = [
    "462be42ae29e3b0797dbb49fd55bf1a092d8b7f31c4dcd781c42038edd52d61b",
    "39989e29104ca630eeeecc370f903150cbed52e8d14d886deb19db63293f3c49",
];

/// A function body: no locals, `unreachable`, `end`.
const UNREACHABLE: &[u8] = &[0x00, 0x00, 0x0b];

fn main() {
    let jit = env::var_os("CARGO_FEATURE_JIT").is_some();
    let smp = env::var_os("CARGO_FEATURE_SMP").is_some();
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=smp_patch.rs");
    println!("cargo:rerun-if-env-changed=UNKERNEL_WASM");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let input = wasm_path();
    println!("cargo:rerun-if-changed={}", input.display());
    let mut wasm = fs::read(&input).unwrap_or_else(|e| {
        panic!(
            "cannot read the kernel {}: {e}\n\
             Run `cargo xtask fetch` to download it, or set UNKERNEL_WASM.",
            input.display()
        )
    });

    if smp {
        wasm = smp_patch::apply(&wasm).expect("the module has no kernel for several processors");
    }

    // A plain array, since that is what the source of a constant can be.
    let id: Vec<u8> = Sha256::digest(&wasm).to_vec();
    fs::write(out.join("id.rs"), format!("{id:?}")).unwrap();

    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let is_known = KNOWN.contains(&&id[..]);

    let module = split(&wasm, if jit { &[] } else { STUBS });
    fs::write(out.join("initrd.cpio"), &module.initrd).unwrap();
    fs::write(out.join("cmdline.txt"), &module.cmdline).unwrap();
    let core = out.join("core.wasm");
    fs::write(&core, &module.core).unwrap();

    let dir = out.join("kernel");
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap();
    }
    fs::create_dir_all(&dir).unwrap();
    // Free functions in one module per file, so that rustc makes a codegen
    // unit of each and LLVM runs in parallel.
    let options = TranspileOptions::default().with_named_imports(true).with_named_exports(true).with_cgu(200);
    let transpiler = Transpiler::new(options)
        .with_split(SplitOptions { funcs_per_file: 200, max_bytes_per_file: 1 << 20 })
        .with_data_files(true);
    wasm2rs::build::run_to_dir(&transpiler, &out, &core, "kernel").expect("transpiling the kernel");

    let generated = fs::read_to_string(dir.join("lib.rs")).unwrap();
    let accessors = accessors(&generated);
    let generated = own_memory(&generated, smp);
    let (mut hooks, mut checked) = (0, 0);
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().unwrap().to_str().unwrap().starts_with("funcs_") {
            let source = fs::read_to_string(&path).unwrap();
            // It would leave the copies that `cache_memory` makes dangling.
            assert!(!source.contains("memory_grow"), "the kernel grows its memory");
            let mut source = check_stack(&cache_memory(&source, &accessors), &mut checked);
            if smp {
                hook(&mut source, module.relax, "__inst.imports.relax();");
            }
            if jit && is_known {
                // Lets the host compile the guest's code before kwemu emits a module for it.
                let emit = "if __inst.imports.compile_directly(l0, l1, l2, l3, l4) { return; }";
                hooks += usize::from(hook(&mut source, module.emit, emit));
                hooks += usize::from(hook_decoded(&mut source));
            }
            fs::write(&path, source).unwrap();
        }
    }
    assert_eq!(hooks, 2 * usize::from(jit && is_known), "the kernel has another JIT");
    // Most of them call others. If wasm2rs writes that in another way, none would.
    assert!(checked > 10_000, "only {checked} functions check the stack");
    let with_cached = generated.replacen(
        "pub trait Imports {\n",
        "pub trait Imports {\n    fn cached(&self) -> crate::Memory<'static>;\n    \
         fn stack(&self);\n    \
         fn relax(&mut self);\n    \
         fn wait(&mut self, addr: u64, expected: u64, width: usize, timeout: i64) -> i32;\n    \
         fn notify(&mut self, addr: u64, count: u32) -> i32;\n",
        1,
    );
    assert_ne!(with_cached, generated, "no Imports trait");
    // `Kernel` sets something there.
    let field = "    imports: H,\n";
    assert_eq!(with_cached.matches(field).count(), 1, "wasm2rs changed its instance");
    let with_cached = with_cached.replacen(field, "    pub(crate) imports: H,\n", 1);
    let library = if jit { jit_hooks(&with_cached, &module, &out) } else { with_cached };
    fs::write(dir.join("lib.rs"), library).unwrap();
    fs::write(out.join("host_impl.rs"), host_impl(&generated, smp, if jit { JIT_ON } else { JIT_OFF }))
        .unwrap();
}

/// kwemu has a function for each block of compiled code, at a slot of the function
/// table. As such it does nothing, which makes kwemu interpret the block. The host
/// is to put the compiled code in its place.
///
/// The generated table cannot hold such code. But all calls of the slots go through
/// one generated function, which gets the index of a function: there we ask
/// `jit::enter` first.
fn jit_hooks(library: &str, module: &Module, out: &Path) -> String {
    let slots = &module.slots;
    let (first, last) = (*slots.first().expect("the kernel has no JIT"), *slots.last().unwrap());
    assert_eq!((last - first) as usize + 1, slots.len(), "the JIT's functions are not in a row");
    // `t[7805] = 15674u32;` in the generated table.
    let index_in_table = |function: u32| {
        let assignment = format!("] = {function}u32;");
        let (before, _) = library.split_once(&assignment).expect("a slot is not in the table");
        before.rsplit_once("t[").unwrap().1.parse::<u32>().unwrap()
    };
    let sum = first + index_in_table(first);
    assert!(slots.iter().all(|f| f + index_in_table(*f) == sum), "the slots are not in a row");
    let constants = format!(
        "/// The functions that stand in for compiled code, and how many there are.\n\
         pub const FIRST: u32 = {first};\npub const COUNT: usize = {};\n\
         /// The index of any of them, plus its index in the table.\npub const SUM: u32 = {sum};\n\
         /// The index in the table of what interprets an instruction for compiled code.\n\
         pub const INTERPRET: u32 = {};\n",
        slots.len(),
        index_in_table(module.interpret),
    );
    fs::write(out.join("jit_slots.rs"), constants).unwrap();

    // The one that calls functions of four `i64`, which return one.
    let signature = "(&mut self, f: u32, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {\n";
    let (before, after) = library.split_once(signature).expect("no calls of compiled code");
    assert!(!after.contains(signature), "several functions call compiled code");
    let (rest, name) = before.rsplit_once("    pub fn ").unwrap();
    let hooked = format!(
        "{rest}    /// What `call_indirect` does.\n    \
         pub fn call_slot(&mut self, slot: u32, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{\n        \
         let f = *self.table().get(slot as usize).unwrap_or_else(|| trap_table_oob());\n        \
         self.{name}(f, a0, a1, a2, a3)\n    }}\n\n    \
         pub fn {name}{signature}        \
         if let Some(code) = self.imports.compiled(f) {{\n            \
         self.imports.stack();\n            \
             self.imports.entered(a0);\n            \
         return crate::jit::enter(self, code, [a0, a1, a2, a3]);\n        }}\n{after}"
    );
    hooked.replacen(
        "pub trait Imports {\n",
        "pub trait Imports {\n    fn compiled(&self, f: u32) -> Option<::std::ptr::NonNull<crate::jit::Slot>>;\n    \
         fn compile_directly(&mut self, result: i64, cpu: i64, block: i64, region: i64, limit: i64) -> bool;\n    \
         fn decoded(&mut self, cpu: i64, block: i64) -> i32;\n    \
         fn entered(&mut self, regs: i64);\n",
        1,
    )
}

/// Puts something at the start of a function. Returns whether that is in this file.
fn hook(source: &mut String, function: u32, first: &str) -> bool {
    let Some(start) = source.find(&format!("pub fn func{function}<")) else { return false };
    let body = start + source[start..].find("{\n").unwrap() + 2;
    source.insert_str(body, &format!("    {first}\n"));
    true
}

/// Lets the host say when a block is to be compiled that kwemu has just decoded: it writes
/// a number from its state there, which is how many instructions have to run in it before.
/// This is the only place that does so right after it reset another field. Returns whether
/// it is in this file.
fn hook_decoded(source: &mut String) -> bool {
    const RESET: &str = " as i32, 52, 0i32);\n";
    const READ: &str = ", __mem.r32(";
    const HOT: &str = " as i32, 9292116));\n";
    let mut found = None;
    for (at, _) in source.match_indices(RESET) {
        let next = at + RESET.len();
        let line = &source[next..next + source[next..].find('\n').unwrap() + 1];
        let block = &source[source[..at].rfind('(').unwrap() + 1..at];
        let Some(rest) = line.trim_start().strip_prefix(&format!("__mem.w32({block} as i32, 48{READ}"))
        else {
            continue;
        };
        if let Some(cpu) = rest.strip_suffix(HOT) {
            assert!(found.is_none(), "kwemu decodes blocks in several places");
            let hooked = format!("__mem.w32({block} as i32, 48, __inst.imports.decoded({cpu}, {block}));\n");
            found = Some((next..next + line.len(), hooked));
        }
    }
    let Some((line, hooked)) = found else { return false };
    source.replace_range(line, &hooked);
    true
}

fn wasm_path() -> PathBuf {
    if let Some(p) = env::var_os("UNKERNEL_WASM") {
        return p.into();
    }
    Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../artifacts/unkernel.wasm")
}

struct Module {
    core: Vec<u8>,
    /// The indices of the functions that `SLOT` names.
    slots: BTreeSet<u32>,
    /// Those of `EMIT`, `INTERPRET` and `RELAX`.
    emit: u32,
    interpret: u32,
    relax: u32,
    initrd: Vec<u8>,
    cmdline: Vec<u8>,
}

fn split(wasm: &[u8], stubbed: &[&str]) -> Module {
    const IMPORT: u8 = 2;
    const CODE: u8 = 10;
    let mut m = Module {
        core: wasm[..8].to_vec(),
        slots: BTreeSet::new(),
        emit: 0,
        interpret: 0,
        relax: 0,
        initrd: Vec::new(),
        cmdline: Vec::new(),
    };

    // The names come last in the file, but say which functions to stub.
    let mut imported = 0;
    let mut stubs = BTreeSet::new();
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.expect("parsing the kernel") {
            Payload::ImportSection(imports) => {
                let imports = imports.into_imports().map(|i| i.unwrap());
                imported = imports.filter(|i| matches!(i.ty, TypeRef::Func(_))).count() as u32;
            }
            Payload::CustomSection(custom) => match (custom.name(), custom.as_known()) {
                ("unkernel.initrd", _) => m.initrd = custom.data().to_vec(),
                ("unkernel.cmdline", _) => m.cmdline = custom.data().to_vec(),
                (_, KnownCustom::Name(names)) => {
                    for name in names {
                        let Name::Function(names) = name.expect("the name section") else { continue };
                        for name in names {
                            let name = name.unwrap();
                            if stubbed.contains(&name.name) {
                                stubs.insert(name.index - imported);
                            } else if name.name.starts_with(SLOT) {
                                m.slots.insert(name.index);
                            } else if name.name == EMIT {
                                m.emit = name.index;
                            } else if name.name == INTERPRET {
                                m.interpret = name.index;
                            } else if name.name == RELAX {
                                m.relax = name.index;
                            }
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    assert!(!m.initrd.is_empty(), "the module bundles no initramfs");
    if stubs.len() != stubbed.len() {
        println!("cargo:warning=the kernel has no function {stubbed:?}; compiling it may take very long");
    }

    let mut bodies = Vec::new();
    let mut code_count = 0;
    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload.unwrap();
        match &payload {
            Payload::CustomSection(_) => {}
            Payload::CodeSectionStart { count, .. } => code_count = *count,
            Payload::CodeSectionEntry(body) => {
                let index = bodies.len() as u32;
                bodies.push(if stubs.contains(&index) { UNREACHABLE } else { body.as_bytes() });
                if bodies.len() as u32 == code_count {
                    let mut code = Vec::new();
                    leb(&mut code, bodies.len());
                    for body in &bodies {
                        leb(&mut code, body.len());
                        code.extend_from_slice(body);
                    }
                    section(&mut m.core, CODE, &code);
                }
            }
            _ => {
                let Some((id, range)) = payload.as_section() else { continue };
                let mut data = wasm[range.start as usize..range.end as usize].to_vec();
                if id == IMPORT {
                    rename_wasi(&mut data);
                }
                section(&mut m.core, id, &data);
            }
        }
    }
    m
}

fn section(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    leb(out, data.len());
    out.extend_from_slice(data);
}

fn leb(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn rename_wasi(section: &mut [u8]) {
    let mut i = 0;
    while i + WASI.len() <= section.len() {
        if section[i..].starts_with(WASI) {
            section[i..i + WASI.len()].copy_from_slice(WASI_RENAMED);
            i += WASI.len();
        } else {
            i += 1;
        }
    }
}

/// The names of the generated methods that load and store: `r32`, `w8_64`, ...
fn accessors(generated: &str) -> Vec<&str> {
    let names: Vec<&str> = generated
        .lines()
        .filter_map(|line| line.trim().strip_prefix("fn ")?.split_once('('))
        .filter(|(_, rest)| {
            let rest = rest.trim_start_matches("&mut self").trim_start_matches("&self");
            rest.starts_with(", addr: i32, offset: u32")
        })
        .map(|(name, _)| name)
        .collect();
    assert!(names.contains(&"r64") && names.contains(&"w64"), "wasm2rs changed its accessors: {names:?}");
    [names, vec!["memory_fill", "memory_copy"]].concat()
}

/// Has the instance use `SharedMemory` of `src/memory.rs`. For the kernel for several
/// processors, wasm2rs has a type of that name, which reserves 4 GiB, makes all atomic
/// operations with a loop, and has no way to end a wait. For the other one, the memory is
/// a `Vec`.
fn own_memory(library: &str, smp: bool) -> String {
    if !smp {
        return library.replace("-> &mut Vec<u8>", "-> &mut [u8]");
    }
    let mut library = library.to_string();
    for (theirs, ours, count) in [
        ("    memory: SharedMemory,\n", "    memory: crate::SharedMemory,\n", 1),
        ("(memory: SharedMemory, ", "(memory: crate::SharedMemory, ", 1),
        ("(mem: SharedMemory, ", "(mem: crate::SharedMemory, ", 1),
        ("-> SharedMemory { self.memory.clone() }", "-> crate::SharedMemory { self.memory.clone() }", 1),
    ] {
        assert_eq!(library.matches(theirs).count(), count, "wasm2rs changed its shared memory: {theirs}");
        library = library.replace(theirs, ours);
    }
    // `pub fn __wasm_init_memory_flag(&self) -> i64 { self.g8 }` and `g8: 12075788i64,`
    let (_, getter) = library.split_once("fn __wasm_init_memory_flag(&self) -> i64 { self.").unwrap();
    let global = format!("            {}: ", getter.split_once(' ').unwrap().0);
    let value = library.split_once(&global).unwrap().1.split_once(',').unwrap().0;
    let flag =
        format!("\n/// Where the state of the data segments is.\npub const INIT_FLAG: i64 = {value};\n");
    library + &flag
}

/// Makes functions load and store through a local copy of the memory's address
/// and size, which never change (`Memory` in `src/lib.rs`).
///
/// wasm2rs goes through the instance each time. LLVM cannot know that a store to
/// the memory does not change these fields, so it loaded both again for every
/// access, and the interpreter makes about five of them per guest instruction.
fn cache_memory(source: &str, accessors: &[&str]) -> String {
    let mut out = String::with_capacity(source.len() + source.len() / 16);
    let mut lines = source.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        out.push_str(line);
        if !line.starts_with("pub fn func") || !line.ends_with("{\n") {
            continue;
        }
        let mut body = String::new();
        while let Some(line) = lines.next_if(|l| *l != "}\n") {
            body.push_str(line);
        }
        let mut cached = String::with_capacity(body.len());
        let mut rest = &*body;
        while let Some((before, after)) = rest.split_once("__inst.") {
            cached.push_str(before);
            // Atomic ones. They go through the type of `own_memory`.
            if let Some(after) = after.strip_prefix("memory.") {
                let waits = after.starts_with("wait(") || after.starts_with("notify(");
                cached.push_str(match () {
                    () if after.starts_with("atomic_") => "__mem.",
                    () if waits => "__inst.imports.",
                    () => "__inst.memory.",
                });
                rest = after;
                continue;
            }
            let accesses = after.split_once('(').is_some_and(|(name, _)| accessors.contains(&name));
            cached.push_str(if accesses { "__mem." } else { "__inst." });
            rest = after;
        }
        cached.push_str(rest);
        if cached.contains("__mem.") {
            out.push_str("    let __mem = __inst.imports.cached();\n");
        }
        out.push_str(&cached);
    }
    out
}

/// Makes functions that call others trap if little is left of the stack.
///
/// Those that do not are left out: each has one frame at most on top of one that was
/// checked, and what is left is enough for that. So every recursion is checked, however the
/// functions find each other.
fn check_stack(source: &str, checked: &mut usize) -> String {
    let calls = |body: &str| {
        let direct = body.match_indices("func").any(|(i, _)| {
            let rest = &body[i + 4..];
            let name = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            name.len() < rest.len() && name.starts_with('(')
        });
        direct || body.contains("call_ref_t")
    };
    let mut out = String::with_capacity(source.len() + source.len() / 32);
    let mut lines = source.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        out.push_str(line);
        if !line.starts_with("pub fn func") || !line.ends_with("{\n") {
            continue;
        }
        let start = out.len();
        while let Some(line) = lines.next_if(|l| *l != "}\n") {
            out.push_str(line);
        }
        if calls(&out[start..]) {
            out.insert_str(start, "    __inst.imports.stack();\n");
            *checked += 1;
        }
    }
    out
}

/// Writes `impl Imports for Host` from the methods of the generated trait.
fn host_impl(generated: &str, smp: bool, jit: &[(&str, &str)]) -> String {
    let mut out = String::from("#[allow(unused_variables)]\nimpl kernel::Imports for Host {\n");
    if jit == JIT_ON {
        out.push_str("    #[inline(always)]\n    fn compiled(&self, f: u32) -> Option<::std::ptr::NonNull<jit::Slot>> { self.compiled_code(f) }\n");
        out.push_str("    fn compile_directly(&mut self, result: i64, cpu: i64, block: i64, region: i64, limit: i64) -> bool { self.jit_direct(result, cpu, block, region, limit) }\n");
        out.push_str(
            "    fn decoded(&mut self, cpu: i64, block: i64) -> i32 { self.jit_decoded(cpu, block) }\n",
        );
        out.push_str(
            "    #[inline(always)]\n    fn entered(&mut self, regs: i64) { self.jit_entered(regs) }\n",
        );
    }
    out.push_str("    #[inline(always)]\n    fn cached(&self) -> Memory<'static> { self.memory }\n");
    out.push_str("    #[inline(always)]\n    fn stack(&self) { self.check_stack() }\n");
    out.push_str("    #[inline(always)]\n    fn relax(&mut self) { self.relaxed() }\n");
    out.push_str("    fn wait(&mut self, addr: u64, expected: u64, width: usize, timeout: i64) -> i32 { self.waited(addr, expected, width, timeout) }\n");
    out.push_str("    fn notify(&mut self, addr: u64, count: u32) -> i32 { self.notified(addr, count) }\n");
    if !smp {
        out.push_str("    fn memory(&self) -> &[u8] { self.bytes() }\n");
        out.push_str("    fn memory_mut(&mut self) -> &mut [u8] { self.bytes_mut() }\n");
    }
    let expected = [HANDLED, if smp { HANDLED_SMP } else { &[] }].concat();
    let mut handled = 0;
    let body = generated.split_once("pub trait Imports {").expect("no Imports trait").1;
    for line in body.lines().take_while(|l| *l != "}") {
        let Some(sig) = line.trim().strip_prefix("fn unkernel_").and_then(|s| s.strip_suffix(';')) else {
            continue;
        };
        let (name, rest) = sig.split_once('(').unwrap();
        let name = format!("unkernel_{name}");
        let args: Vec<&str> = rest
            .split_once(')')
            .unwrap()
            .0
            .split(", ")
            .filter_map(|a| a.split_once(": ").map(|(n, _)| n))
            .collect();
        let expr = if let Some((_, method)) = expected.iter().find(|(n, _)| *n == name) {
            handled += 1;
            let args: String = args.iter().map(|a| format!(", {a}")).collect();
            // This one also has to do something with the stack that it comes back to.
            let calls = if *method == "switch_to" { "" } else { "calls." };
            format!("self.{calls}{method}(self.memory{args})")
        } else if let Some((_, value)) = CONSTANT.iter().chain(jit).find(|(n, _)| *n == name) {
            (*value).to_string()
        } else if name == "unkernel_wasm_dump_stacktrace" {
            // An empty C string; `a1` is the buffer's size.
            "if a1 > 0 { let _ = self.memory.write_u8(a0 as usize, 0); }".to_string()
        } else if name.starts_with("unkernel_wasm_driver_") && name.ends_with("_init") {
            format!("-{ENODEV}")
        } else {
            format!("absent_device({name:?})")
        };
        writeln!(out, "    fn {name}({rest} {{ {expr} }}").unwrap();
    }
    out.push_str("}\n");
    assert_eq!(handled, expected.len(), "the kernel's host interface changed");
    out
}
