# unkernel-aot

Linux machines inside your Rust process: no hypervisor, no root, no daemon, and
no WebAssembly engine.

[unkernel](https://github.com/pithings/unkernel) is Linux 7.x built for
WebAssembly, with an AArch64 emulator for user space. This project translates
that kernel to Rust when your program is built, and runs it on an ordinary
thread.

```rust
use unkernel_aot::Command;

let out = Command::new("uname").arg("-sm").output()?;
assert_eq!(out.stdout, b"Linux aarch64\n");
```

**Status: early.** It boots to a shell and runs programs; see
[what is missing](#what-is-missing).

## Try it

```bash
cargo xtask fetch
```

downloads the pinned kernel (13 MB, from npm) and checks its SHA-256. Then:

```bash
cargo run --release --example run -- uname -a
```

```bash
cargo run --release --example shell
```

The first build takes minutes and about 6 GB of memory, nearly all of it for one
crate, `unkernel-kernel`. Later builds reuse it.

## API

[`Command`](crates/unkernel-aot/src/command.rs) boots a machine for one program,
and returns its exit code, stdout and stderr. It takes arguments, environment,
working directory, stdin, a timeout, and files to put into the guest, such as a
static `linux/arm64` binary.

[`Machine`](crates/unkernel-aot/src/machine.rs) is the machine itself: a console
to read and type on, disks (`MemDisk`, `FileDisk`, or your own `BlockDevice`),
the kernel command line, and the initramfs.

The guest can reach what you give it and nothing else. It has no network device
and does not see host files. Its memory is one buffer, and every access to it is
bounds-checked; a kernel that goes wrong ends as `Exit::Trap`.

Programs and images must be `linux/arm64`, on every host. CI boots machines on
Linux (x86-64), macOS (AArch64) and Windows (x86-64). Linux on AArch64 and macOS
on x86-64 should work but are untested; Windows on AArch64 is
[not supported](docs/design.md#tasks).

## How it works

| Crate | |
|---|---|
| `unkernel-kernel` | `build.rs` turns `unkernel.wasm` into Rust with a [patched wasm2rs](third_party/wasm2rs). Holds the generated code only, so that it is compiled once. |
| `unkernel-aot` | The runtime: host calls, task switching, disks, `Machine`, `Command`. |
| `xtask` | `cargo xtask fetch`. |

[docs/design.md](docs/design.md) has the reasons and the measurements.

## What is missing

- **OCI images**, and distribution root file systems in general. `Command` runs
  in the bundled busybox initramfs.
- **Networking**, and sharing host directories.
- **Streaming**: `Command` returns the output at the end. `Machine`'s console is
  live, but it is a terminal.
- **Snapshots.**
- **More than one CPU** per machine. Machines run in parallel with each other.
- **Speed**: a boot takes about 35 ms, but guest programs are interpreted, as
  fast as upstream's interpreter in Node and 2 to 3 times slower than its JIT.
  That JIT needs a WebAssembly engine on the host, which is what this project
  leaves out.
- **A native stack overflow in the kernel ends the host process.** Each kernel
  task has 1 MiB of native stack with a guard page. Linux bounds its own stack
  use, but nothing here proves that a hostile guest cannot reach the guard, so
  do not treat this as a hardened sandbox yet.

## Licence

The code in this repository is MIT OR Apache-2.0. **A binary built with it
contains Linux and BusyBox, and is subject to the GPL-2.0 when you distribute
it.** See [THIRD-PARTY.md](THIRD-PARTY.md).
