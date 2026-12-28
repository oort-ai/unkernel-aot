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

let python = unkernel_aot::Image::pull_missing("python:3.13-slim")?;
let out = python.command_with(["python", "-c", "print(6 * 7)"])?.output()?;
assert_eq!(out.stdout, b"42\n");

// Talk to it while it runs.
let mut child = Command::new("cat").stdin_piped().spawn()?;
child.stdin.take().unwrap().write_all(b"hello")?;
let mut text = String::new();
child.stdout.take().unwrap().read_to_string(&mut text)?;
assert_eq!((text.as_str(), child.wait()?), ("hello", 0));
```

**Status: early.** It runs programs from OCI images; see
[what is missing](#what-is-missing).

## Try it

`cargo xtask` is an alias that this repository defines, so run everything from
inside a clone of it:

```bash
git clone https://github.com/oort-ai/unkernel-aot && cd unkernel-aot
```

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

```bash
cargo run --release --example oci -- alpine:3.22 cat /etc/os-release
```

```bash
cargo run --release --example oci -- --net all alpine:3.22 wget -qO- https://example.com
```

```bash
cargo run --release --example oci -- --net all alpine:3.22 sh
```

```bash
cargo run --release --example oci -- -v .:/src alpine:3.22 ls -l /src
```

```bash
cargo run --release --example oci -- -p 8080:80 nginx:alpine
```

```bash
cargo run --release --example oci -- --net all --layer dev.layer alpine:3.22 apk add git
```

The first build takes minutes and about 6 GB of memory, nearly all of it for one
crate, `unkernel-kernel`. Later builds reuse it.

## API

[`Command`](crates/unkernel-aot/src/command.rs) boots a machine for one program,
and returns its exit code, stdout and stderr. It takes arguments, environment,
working directory, stdin, a timeout, and files to put into the guest, such as a
static `linux/arm64` binary. `Command::spawn` returns while the program runs, with
its streams as `Read` and `Write`, like `std::process::Child`. A program that
writes faster than you read waits.

[`Image`](crates/unkernel-aot/src/image.rs) is the root file system of an OCI or
Docker image: `Image::pull` gets a public one from its registry, and its methods
make `Command`s with the image's entry point, environment, working directory and
user. An image is converted once, to a single file, and is not changed by the
machines that use it. Images for anything but `linux/arm64` are refused.

`Image::pull` asks the registry each time whether the name stands for another image by now.
`Image::pull_missing` does so only if it was never pulled, which saves up to a second for each
run, and works without a network. It is to `pull` what `docker run` is to `docker pull`.

```rust
// A private image, with what `docker login` has saved.
let image = Image::pull_with(&Registry::new().docker_credentials(), "ghcr.io/me/app:1")?;
// Deletes what was not used for 30 days.
Image::prune(Duration::from_secs(30 * 24 * 60 * 60))?;
```

[`Machine`](crates/unkernel-aot/src/machine.rs) is the machine itself: a console
to read and type on, disks (`MemDisk`, `FileDisk`, or your own `BlockDevice`),
the kernel command line, and the initramfs.

[`Network`](crates/unkernel-aot/src/net/policy.rs) is what a machine can connect
to. By default that is nothing:

```rust
// Only these. Everything else is refused, and other names do not exist.
command.network(Network::new().allow("pypi.org:443").allow("*.pythonhosted.org"))
// Everything that the host can reach, except its own loopback interface and
// link-local addresses, such as the metadata service of a cloud.
command.network(Network::all())
// A server on this host's 127.0.0.1. The guest connects to `host.internal:8080`.
command.network(Network::new().allow("host.internal:8080"))
```

Others can connect to the ports that you publish, as with `docker run -p`:

```rust
// Port 8080 of this host's 127.0.0.1 leads to port 80 of the guest.
command.network(Network::new().publish(8080, 80))
// A free port, which `child.published(80)` tells.
command.network(Network::new().publish(0, 80))
// For everybody who can reach this host.
command.network(Network::new().publish_on(([0, 0, 0, 0], 8080), 80))
// UDP.
command.network(Network::new().publish_udp(5353, 53))
```

The host listens from the start of the machine. Until the server in the guest does, too,
connections are reset, so wait for it or try again. Publishing a port does not allow the
guest to connect to anything.

The network needs no privileges. It carries TCP, UDP and pings. The guest's kernel has only
IPv4, but if a name has only IPv6 addresses, and the host can reach them, then so can the
guest. The host sends the pings, and has to let its users do that: most Linux distributions,
macOS and Windows do.

What a program changes in the files of its image is gone at the end, unless you give it a
file to keep that in. Then what one installs, the next one has:

```rust
let install = image.command_with(["apk", "add", "curl"])?.network(Network::all());
install.layer("curl.layer").output()?;
let out = image.command_with(["curl", "--version"])?.layer("curl.layer").output()?;
```

The layer only has the differences, so it needs the same image each time. One machine at a
time can use it, and `Layer::clone_to` makes a copy for another one. It takes about 5 ms more
to boot.

`Command::terminal` runs the program on a terminal, like `docker run -t`, instead of with
pipes. Shells then have a prompt and job control:

```rust
let mut child = Command::new("sh").terminal(80, 24).stdin_piped().spawn()?;
```

What you write to `child.stdin` is typed there, and `child.stdout` has all that the terminal
is to show. `child.resize(132, 50)` changes its size.

`Command::share` gives the guest a directory of the host, at a path of its own:

```rust
// To read, and to read and write.
command.share("project", "/src").share_writable("results", "/out")
```

A program that is [restored](#snapshots) needs its directories again, and sees the files
as they are then. They can also be other directories, for example one for each copy.

The guest cannot leave it, by `..` or by a symbolic link. Files belong to the user
that runs the program.

`Command::shm` lets the host use the files in the program's `/dev/shm`, which are in the
guest's memory. The program can `mmap` them, and the host copies to and from the same
pages, at several GB/s:

```rust
let mut child = command.shm(true).stdin_piped().spawn()?;
let shm = child.shm().unwrap();
shm.create("input", size)?.write_at(0, &data)?;
// Tell the program, by its standard input for example. When it says that it is done:
shm.open("output")?.read_at(0, &mut result)?;
```

Programs can also export files without a name (`memfd_create`), by the ioctl of
`/dev/kwshm`, which gives them a number for `shm.open_id`.

The guest can reach what you give it and nothing else. Its memory is one buffer,
and every access to it is bounds-checked; a kernel that goes wrong, or calls itself
without an end, ends as `Exit::Trap`. That takes a program that unwinds: with
`panic = "abort"`, a trap ends the whole process.

### Snapshots

A [`Snapshot`](crates/unkernel-aot/src/snapshot.rs) is a machine as it was at one
moment. Start a program once, save it when it is ready, and continue from there as
often as you like:

```rust
let code = "import json; print('ready', flush=True); print(eval(input()))";
let mut child = python.command_with(["python", "-c", code])?.stdin_piped().spawn()?;
child.stdout.as_mut().unwrap().read_exact(&mut [0; 6])?;
let ready = child.snapshot()?;

let out = Command::restore(&ready).image(python).stdin("6 * 7\n").output()?;
assert_eq!(out.stdout, b"42\n");
```

Python is ready here after 3 to 4 s, and a restored one has answered after 0.1 s. A
shell takes 12 ms instead of 40.
`Snapshot::write_to` and `read_from` keep it in a file. It holds the memory of
the guest, so treat the file like the secrets in it. Network connections do not
survive. Files in shared directories are not part of it: the program goes on with those
that are there when it is restored.

A program with a [layer](#api) is saved by `Child::suspend`, which also ends it, so that the
layer stays as it was at that moment. Each restored program then gets a copy of its own:

```rust
let base = Layer::new("base.layer");
let mut child = command.layer(base.clone()).spawn()?;
// When it has installed what is needed, and is ready:
let ready = child.suspend()?;

for i in 0..10 {
    let layer = base.clone_to(format!("{i}.layer"))?;
    children.push(Command::restore(&ready).image(image.clone()).layer(layer).spawn()?);
}
```

On btrfs, XFS and APFS, the copies share their blocks until they change, and are made at
once. Elsewhere, what was written is copied. A layer that has changed since does not fit the
snapshot any more, and is refused.

`Machine::snapshot` does the same for a machine, and `Machine::suspend` for one with
disks that it writes to.

### Faster programs

With the feature `jit`, `Command::jit(true)` compiles guest code that runs often:

```rust
command.jit(true)
```

Programs that compute for more than a moment run about 1.5 to 6 times as fast, and
short ones as fast as before. It needs a host that allows making code at run time. It is
still no WebAssembly engine, but it is a compiler that takes input from the guest: leave
it out if you do not trust your guests.
[How it works](docs/design.md#compiling-guest-code).

Scripts that start many processes gain the most if those can share compiled code. For that,
`Command::fixed_addresses(true)` turns off that Linux has each at random addresses, which is
there to make attacks harder:

| 400 times `/bin/true` in a shell, with `jit-direct` | |
|---|---|
| By default | 0.52 s |
| With fixed addresses | 0.26 s |

Each machine first interprets a program, to find out what is worth compiling. If you run the
same ones again and again, give all of them a `JitProfile`. Then only the first has to:

```rust
let profile = JitProfile::new();
let command = command.jit(true).fixed_addresses(true).jit_profile(&profile);
```

It takes `fixed_addresses`, or machines that are [restored](#snapshots) from the same snapshot,
because code is only known again at the same address. It saves
[about a tenth of a short run](docs/design.md#what-earlier-machines-found-out), and nothing for
programs that run long. The profile lives as long as your process, and has no compiled code
in it.

`jit-direct` instead of `jit` takes another half off most programs, but is younger, and
[an experiment](docs/design.md#without-the-modules).

```bash
cargo run --release --features jit --example oci -- python:3.13-alpine python -c 'print(sum(range(10**7)))'
```

### Several processors

A machine has one processor, unless it is built with the feature `smp` and told
otherwise:

```rust
command.cpus(4)
```

Each is a thread of the host. Programs with several threads or processes then use as
many. It needs another kernel, which is a little slower: a program that has no use for
them takes 3 to 6% longer, or 10% if it is interpreted, and each one adds about 10 ms to
the boot. So leave out the feature if you do not need it.
[How it works](docs/design.md#several-processors).

```bash
cargo run --release --features smp,jit --example oci -- --cpus 4 alpine:3.22 nproc
```

### Images without a registry

[`unkernel-oci`](crates/unkernel-oci) does the conversion, and does not contain
the kernel. It also reads OCI layouts and `docker save` archives, and can log in
to a registry. To ship a program with its image in one binary, convert it first:

```bash
cargo run --release -p unkernel-oci --features registry --example convert -- alpine:3.22 alpine.img
```

and embed the file: `Image::embedded(include_bytes!("alpine.img"))`.

`Image::pull` is behind the default feature `pull`. Its TLS library needs a C
compiler to build; without the feature, Cargo is enough.

Programs and images must be `linux/arm64`, on every host. CI boots machines on
Linux (x86-64), macOS (AArch64) and Windows (x86-64). Linux on AArch64 and macOS
on x86-64 should work but are untested; Windows on AArch64 is
[not supported](docs/design.md#tasks).

### MCP server for AI agents

[`unkernel-mcp`](crates/unkernel-mcp) wraps `unkernel-aot` in a standalone
[Model Context Protocol (MCP)](https://modelcontextprotocol.io) server over `stdio`, giving AI
agents one-shot `exec`, stateful sessions, snapshots, and file helpers with default-deny network
and explicit host mounts:

```bash
cargo build --release -p unkernel-mcp
```

See [crates/unkernel-mcp/README.md](crates/unkernel-mcp/README.md) for CLI flags and `mcpServers`
configuration examples.

## How it works

| Crate | |
|---|---|
| `unkernel-kernel` | `build.rs` turns `unkernel.wasm` into Rust with a [patched wasm2rs](third_party/wasm2rs). Holds the generated code only, so that it is compiled once. |
| `unkernel-aot` | The runtime: host calls, task switching, disks, sockets, shared directories and memory, the network, `Machine`, `Command`, `Image`. |
| `unkernel-jit` | Compiles what the kernel's emulator emits. Only with the feature `jit`. With `jit-direct`, an experiment, it compiles the guest's code itself. |
| `unkernel-oci` | Pulls images, and converts them to EROFS. |
| `unkernel-mcp` | Standalone MCP server CLI (`stdio`) for AI agent sandboxing. |
| `xtask` | `cargo xtask fetch`. |

[docs/design.md](docs/design.md) has the reasons and the measurements.

## Benchmarks

Medians on Linux x86-64 (AMD Ryzen 5 5600G, 256 MiB guest RAM; every run includes a fresh boot). See [benchmarks/README.md](benchmarks/README.md) for interpreter-only numbers, methodology, and scripts to reproduce (`python3 benchmarks/run.py`).

| Workload (includes boot) | unkernel-aot (`jit-direct`) | unkernel-aot (`jit`) | [unkernel](https://github.com/pithings/unkernel) (Node.js, JIT) | [go-linux](https://github.com/goccy/go-linux) (`BasicBlockJIT`) | [unkernel-rs](https://github.com/NJannasch/unkernel-rs) (Wasmtime, JIT) |
| --- | ---: | ---: | ---: | ---: | ---: |
| boot, run `true`, power off | **39.5 ms** | 44.0 ms | 62.6 ms | 284.7 ms | 417.7 ms |
| 200 times `/bin/true` | **123.1 ms** | 130.8 ms | 134.2 ms | 347.0 ms | 797.9 ms |
| shell loop, 20k turns | **540.5 ms** | 1583.1 ms | 1372.0 ms | 560.1 ms | 2750.6 ms |
| awk loop, 20k turns | **198.6 ms** | 443.3 ms | 352.5 ms | 372.2 ms | 1038.0 ms |
| `sha256sum` of 8 MiB | **225.3 ms** | 418.8 ms | 437.5 ms | 544.2 ms | 1079.4 ms |
| `seq 20000 \| sort -r \| gzip` | **267.6 ms** | 671.3 ms | 664.1 ms | 483.9 ms | 1853.6 ms |

## What is missing

- **Shared directories:** no extended attributes, pipes, sockets or devices in them;
  on Windows, the guest cannot create symbolic links there either.
- **IPv6** in the guest. The kernel that `unkernel` ships is built without it, so programs
  that insist on it fail, and one cannot connect to an IPv6 address, only to a name.
- **Snapshots** of programs on a terminal.
- **Speed**: a run takes about 40 ms, but guest programs are interpreted, unless you
  [compile them](#faster-programs). Even then they are far from native.
- **Proof as a sandbox.** What a guest can do to the host is
  [limited, and tested](docs/design.md#what-a-hostile-guest-can-do), but nobody else has
  looked for holes yet. A kernel that a guest has taken over can also keep a processor busy
  so that `stop`, a timeout, and dropping the `Machine` wait for it without an end. For
  guests that you do not trust, use a process that you can kill, with limits of its own,
  and leave `jit` out.

## Licence

The code in this repository is MIT OR Apache-2.0. **A binary built with it
contains Linux and BusyBox, and is subject to the GPL-2.0 when you distribute
it.** See [THIRD-PARTY.md](THIRD-PARTY.md).
