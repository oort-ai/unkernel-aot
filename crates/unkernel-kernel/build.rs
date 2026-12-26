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
//! 5. Generate the `Imports` implementation for the concrete `Host` type.

use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Imports with a fixed answer.
const CONSTANT: &[(&str, &str)] = &[
    // No block request is ever left pending, so there is none to reap.
    ("unkernel_wasm_driver_block_reap", "0"),
    // Whether a connection survives a restored snapshot.
    ("unkernel_wasm_driver_vsock_keep", "0"),
    // No host JIT: kwemu interprets.
    ("unkernel_kw_host_jit_caps", "0"),
    // -EBUSY: snapshots are not implemented yet.
    ("unkernel_wasm_snapshot_point", "-16"),
];

const ENODEV: i32 = 19;

/// Functions whose bodies are dropped. `emitOp` is the code generator of
/// kwemu's JIT, which emits WebAssembly for the host to compile. This host
/// offers no JIT (`kw_host_jit_caps`), so it is never called, but as one
/// function of 110,000 instructions it kept LLVM busy for longer than the rest
/// of the kernel together.
const STUBS: &[&str] = &[".La64.jit.emit.emitOp"];

/// A function body: no locals, `unreachable`, `end`.
const UNREACHABLE: &[u8] = &[0x00, 0x00, 0x0b];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=UNKERNEL_WASM");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let input = wasm_path();
    println!("cargo:rerun-if-changed={}", input.display());
    let wasm = fs::read(&input).unwrap_or_else(|e| {
        panic!(
            "cannot read the kernel {}: {e}\n\
             Run `cargo xtask fetch` to download it, or set UNKERNEL_WASM.",
            input.display()
        )
    });

    let module = split(&wasm);
    fs::write(out.join("initrd.cpio"), module.initrd).unwrap();
    fs::write(out.join("cmdline.txt"), module.cmdline).unwrap();
    let core = out.join("core.wasm");
    fs::write(&core, module.core).unwrap();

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
    fs::write(out.join("host_impl.rs"), host_impl(&generated)).unwrap();
}

fn wasm_path() -> PathBuf {
    if let Some(p) = env::var_os("UNKERNEL_WASM") {
        return p.into();
    }
    Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../artifacts/unkernel.wasm")
}

struct Module {
    core: Vec<u8>,
    initrd: Vec<u8>,
    cmdline: Vec<u8>,
}

fn split(wasm: &[u8]) -> Module {
    const IMPORT: u8 = 2;
    const CODE: u8 = 10;
    let mut m = Module { core: wasm[..8].to_vec(), initrd: Vec::new(), cmdline: Vec::new() };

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
                        let names = names.into_iter().map(|n| n.unwrap());
                        stubs.extend(names.filter(|n| STUBS.contains(&n.name)).map(|n| n.index - imported));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    assert!(!m.initrd.is_empty(), "the module bundles no initramfs");
    if stubs.len() != STUBS.len() {
        println!("cargo:warning=the kernel has no function {STUBS:?}; compiling it may take very long");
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

/// Writes `impl Imports for Host` from the methods of the generated trait.
fn host_impl(generated: &str) -> String {
    let mut out = String::from("#[allow(unused_variables)]\nimpl kernel::Imports for Host {\n");
    out.push_str("    #[inline(always)]\n    fn memory(&self) -> &[u8] { &self.memory }\n");
    out.push_str(
        "    #[inline(always)]\n    fn memory_mut(&mut self) -> &mut Vec<u8> { &mut self.memory }\n",
    );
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
        let expr = if let Some((_, method)) = HANDLED.iter().find(|(n, _)| *n == name) {
            handled += 1;
            let args: String = args.iter().map(|a| format!(", {a}")).collect();
            format!("self.calls.{method}(&mut self.memory{args})")
        } else if let Some((_, value)) = CONSTANT.iter().find(|(n, _)| *n == name) {
            (*value).to_string()
        } else if name == "unkernel_wasm_dump_stacktrace" {
            // An empty C string; `a1` is the buffer's size.
            "if a1 > 0 && let Some(b) = self.memory.get_mut(a0 as usize) { *b = 0 }".to_string()
        } else if name.starts_with("unkernel_wasm_driver_") && name.ends_with("_init") {
            format!("-{ENODEV}")
        } else {
            format!("absent_device({name:?})")
        };
        writeln!(out, "    fn {name}({rest} {{ {expr} }}").unwrap();
    }
    out.push_str("}\n");
    assert_eq!(handled, HANDLED.len(), "the kernel's host interface changed");
    out
}
