# Design

Decisions, and what they rest on. Measurements are from one Linux x86-64
machine with 4 cores and 16 GB, rustc 1.100, with `unkernel` 0.3.0-261211 and
`wasm2rs` 0.8.1.

## The module

`unkernel.wasm` is the kernel for one processor. Validation passes with WebAssembly 2.0
features only: no threads, no memory64, no exceptions. (Pointers are 64-bit
integers in the code, and are wrapped to 32 bits at each access.)

- 15,849 functions, 7.5 MB of code, 36 data segments.
- Imports: `env.memory`, 13 WASI preview 1 functions, and 70 functions of the
  module `unkernel`, mostly device drivers.
- Exports: `_start`, `ret_from_fork`, `kw_resume` (snapshots), `kw_abi_version`,
  the function table, and the addresses `wasm_host_irqs`, `linux_banner`, `_end`
  and `kw_prof`.
- Custom sections carry the initramfs, the command line, and a patch that makes
  the kernel for [several processors](#several-processors).

The interface has no specification that we found; the npm package's JavaScript
host is the reference for the semantics here.

## Backend: wasm2rs

| | wasm2rs | WABT `wasm2c` 1.0.34 |
|---|---|---|
| Translates the kernel | yes | yes |
| Time to translate | 0.45 s | 2.6 s |
| Output | 1.44 M lines of Rust | 4.0 M lines of C |
| Needs a C compiler | no | yes |

Both work, so the deciding point is that wasm2rs keeps the build to Cargo alone,
on every platform. We compiled the C (505 CPU seconds with `clang -O2`) but did
not run it, so there is no comparison of speed at run time.

Because translation takes under a second, `build.rs` does it on every build.
There is no generated code to check in or publish, and nothing under the GPL in
the repository.

### Making it compile

- **One concrete host type.** The generated `Instance<H>` is generic. Used from
  another crate, it would be compiled again there, for minutes, on each change.
  `unkernel-kernel` instantiates it with its own `Host`. Guest memory is a field
  of `Host`, since each load and store goes through it; only host calls are
  dynamic.
- **Parallel code generation.** With `cgu`, functions are free functions in one
  module per file, and rustc gives each module a codegen unit.
- **The JIT's emitter is a stub**, unless the feature `jit` is on. Its function
  `emitOp`, which writes WebAssembly for the host to compile, has 110,000
  instructions. Only the JIT calls it, and we then report none (`kw_host_jit_caps`
  returns 0), so `build.rs` replaces its body with `unreachable`. A build takes 1 to
  3.5 minutes, and 5.7 GB of memory at its peak.

### Making it fast

Guest programs run in kwemu's interpreter, the function `kw_run`, so its code
decides the speed. It nests about 180 blocks. wasm2rs flattens anything deeper
than 40 into a `match` in a loop, which put two dispatches and many spills in
each guest instruction. We carry a [copy of wasm2rs](../third_party/wasm2rs) that
keeps the nesting; it differs in that one constant.

| Workload, with a boot | Flattened | Nested | Node 24, no JIT | Node 24, JIT |
|---|---|---|---|---|
| Shell loop, 20,000 turns | 19.3 s | 2.6 s | 2.7 s | 1.3 s |
| `sha256sum` of 1 MiB | 3.6 s | 0.29 s | 0.29 s | 0.11 s |

The Node columns are the upstream package on the same machine, and leave out the
boot. LLVM's own pass for this (`-enable-dfa-jump-thread`) made no difference.

`build.rs` also makes the generated functions keep the address and the size of the
memory in local variables. LLVM cannot know that a store to the memory leaves
these alone, and loaded them again for every access. That gave 4 to 5%.

What is left is the interpreter itself, at about 60 host instructions for each of
its operations. Things that we tried, and left out:

- No bounds checks: about 5% faster. They are what makes a stray access of the
  kernel a trap instead of a hole in the host, so they stay.
- Huge pages for the guest's memory: 0 to 4%.

Being much faster takes compiling guest code while it runs: see
[below](#compiling-guest-code).

Booting, running `true` and powering off takes 40 ms (median of 20 runs of
`cargo run --release --example bench`).

### Compiling guest code

With the feature `jit` and `Command::jit`, guest code that runs often is compiled to
code of the host. Both are off by default: they add a code generator to the binary,
and to what a hostile guest can attack.

kwemu does half of the work. It emits a small WebAssembly module per hot block, and
asks the host to put it in one of 1024 slots of its function table. The modules use
one function, about 80 kinds of instructions and 200 more for vectors, the memory and
the table. So it takes
no engine to run them, but a translator for those instructions. That is `unkernel-jit`,
which knows nothing of the kernel, and uses `wasmparser` for validation only.

- **It goes over the code once**, and writes machine code as it goes, like Liftoff in V8
  or Winch in Wasmtime. The operand stack only exists while compiling: an entry can be
  a constant, a local, or a register, and is written to the frame when registers run out
  or paths meet. Validation counts the uses of each local before that, and the most used
  get registers for the whole function. The others are in the frame, and registers that
  are free keep copies.
- **The guest waits for it.** We used Cranelift first. It took about 6.5 ms a block without
  optimisations, so it had to run on a thread, and short programs, or ones with a single
  CPU, got nothing out of it. This takes about 0.2 ms, for 4000 instructions of WebAssembly.
  With that, a thread made no difference beyond the noise, with four CPUs or with one.
- **Code goes to an arena** of 32 MiB, that is mapped twice: writable at one address,
  executable at another. A new block needs no system call, and no address is ever both.
  Where the second mapping is refused, there is one, whose protection changes for each
  block. The host only provides the memory that is used. The arena takes back the place of a
  block that is dropped. If there is none
  left, kwemu goes on interpreting.
- **The modules are not trusted.** They come out of the guest's memory. Each one is
  validated. The time and memory to compile one grow with its size, which is at most
  64 KiB, and a frame has at most 64 KiB. Tests change random bytes of modules, and see that
  what is still valid stays within the memory, right up to its end.
- **Bounds checks stay.** Most accesses are at a bounded distance from two arguments,
  the addresses of the guest's registers and of kwemu's state. These are checked
  once, at the start. If an argument is too close to the end of the memory, the code
  returns what the kernel's own function in the slot does, which makes kwemu interpret
  the block. An address in a local that was checked is not checked again until the
  local changes.
- **Blocks go on in each other.** At its end, a block looks up the next one, and if that is
  compiled, returns what it does (`return_call_indirect`). We give up the frame and
  jump, so the length of a chain does not matter. Otherwise each step would go back to
  kwemu. The index of the slot comes out of the guest's memory: it is checked, and then
  used in an array of the host. Slots without code are called, as before.
- **Traps do not unwind compiled code**, which has no tables for that. It leaves a
  number in its context and returns, and `enter` in `unkernel-kernel` panics in its
  place. A panic below compiled code is caught, and goes on above it.
- **Code outlives its slot** if a task sleeps in a function that the code called. It
  is freed when nothing is in it any more. Code that jumps notes in its context where,
  so that a call counts for the block that made it.

There is one backend for x86-64 and one for AArch64. `unkernel-jit` is tested against an
interpreter, wasmi, on each instruction, with operands in every place that they can
be, and on random programs. The other test suites run with the feature as well.

| Workload, with a boot (medians, s) | Interpreted | Cranelift | Compiled | Interpreted, one CPU | Cranelift, one CPU | Compiled, one CPU |
| --- | --- | --- | --- | --- | --- | --- |
| `sha256sum` of 8 MiB | 2.28 | 0.49 | 0.40 | 2.41 | 0.49 | 0.39 |
| Shell loop, 20,000 turns | 2.61 | 1.47 | 1.37 | 2.70 | 1.85 | 1.35 |
| `seq 20000 \| sort -r \| gzip` | 1.21 | 0.98 | 0.70 | 1.23 | 1.51 | 0.78 |
| `awk`, 20,000 turns | 0.85 | 0.52 | 0.56 | 0.82 | 0.87 | 0.49 |
| 200 times `/bin/true` | 0.128 | 0.142 | 0.129 | 0.123 | 0.195 | 0.129 |
| Boot, `true`, power off | 0.044 | 0.045 | 0.045 | 0.043 | 0.046 | 0.042 |

Each is the median of 12 or 13 runs, which took turns, on a virtual machine whose speed
varies by 20% and more. So small differences mean nothing. The programs are those of
`cargo run --release --features jit --example bench`.

With the feature, the kernel keeps `emitOp`, and a release build takes about 4 minutes
and 6 GB.

The table is from before blocks went on in each other. That takes 9% off a loop of shell
functions, 7% off the shell loop, and 8% off `seq | sort | gzip` (medians of 30 pairs of
runs), where there are many short blocks. We measured no difference beyond the noise for
`sha256sum`, `awk`, `grep` and starting programs. More is not to be had from this alone:
kwemu's code for looking up the next block takes about 100 instructions.

It is also from before vectors. kwemu keeps the guest's floating-point and vector
registers in them if the host says that it can: every AArch64 can, and x86-64 with AVX2.
With FMA3, the guest's `fmadd` is one instruction, too. The others get the same code as
before. A snapshot can go from one to the other, as the kernel asks again.

Programs that use the C library of Debian gain most, because that looks for bytes and copies
them with vectors. `python:3.13-slim` (medians of 11 runs each):

| In Python | Without | With vectors | And FMA |
| --- | --- | --- | --- |
| `bytes.find` in 300 kB, 30 times | 70.6 ms | 1.8 ms | 1.8 ms |
| A loop with floats | 42.9 ms | 35.5 ms | 31.8 ms |
| `json` | 50.1 ms | 45.9 ms | 45.0 ms |
| Calls of a function | 5.3 ms | 5.2 ms | 5.3 ms |
| All, with a boot | 4.05 s | 3.68 s | 3.58 s |

BusyBox's `awk` gets about 8% faster, and we measured nothing beyond the noise for the
shell loops and `sha256sum`. Vectors stay in the frame, except on the way from one instruction to
the next.

kwemu compiles a block when 131,072 instructions have run in it, which suits V8. This costs far
less, so when kwemu compiles its first block, we write other numbers to its
state: 65,536, or 16,384 [without the modules](#without-the-modules). The tables above are
from before that. It takes 10% off the shell loops with modules, and up to 37% without.
With still less, short programs got slower, and the others no faster.

### Code that is known

kwemu counts for each block how many instructions ran in it, and starts again when it decodes
the same code anew: on another processor, or in a program that has it at another address, as
all have with address randomisation. Until a block is compiled, it runs 16,384 instructions in
the interpreter, which takes several times as long as to compile it.

So a machine keeps hashes of the instructions of the blocks that it compiled, without their
addresses. The build adds a call to the place where kwemu has just decoded a block. If the hash
is there, the block only has to run an eighth of the instructions. All processors share the
hashes, and snapshots have them. They are a hint and nothing more: if one is wrong, a block is
compiled too early.

| With a boot and `jit-direct` (medians of 15) | 4 processors | | 1 processor | |
| --- | --- | --- | --- | --- |
| Shell loop, 20,000 turns | 654 → 455 ms | −30% | 395 → 389 ms | −2% |
| Four shell loops at once, 10,000 turns each | 538 → 433 ms | −20% | 620 → 616 ms | −1% |
| `seq 20000 \| sort -r \| gzip` | 293 → 271 ms | −8% | 250 → 247 ms | −1% |
| Four times that at once, with 9,000 numbers | 281 → 248 ms | −12% | 416 → 410 ms | −1% |
| Eight times `awk`, 4,000 turns | 395 → 344 ms | −13% | 306 → 295 ms | −4% |
| 30 times `seq`, `grep`, `sed`, `sort`, `md5sum` | 489 → 433 ms | −11% | 426 → 397 ms | −7% |
| 200 times `/bin/true` | 246 → 248 ms | +1% | 136 → 138 ms | +1% |
| `sha256sum` of 8 MiB | 255 → 255 ms | 0% | 239 → 245 ms | +3% |

Differences of 3% and less are noise here. In Python that was restored from a snapshot, 250 ms
of work with JSON and regular expressions take 12% less, and 60 ms the same. If known blocks
were compiled at once, programs that end soon would lose: `/bin/true` took 60 to 80% longer.

**The compiled code itself is not shared.** We measured what that could save. In these
workloads, all four processors together compile for 20 to 33 ms, which is 1 to 2% of their time.
At most half of that is for code that another one had compiled, and next to nothing if the
address has to be the same as well. For that, the code could not have in it what is different
for each processor and program: the addresses, the numbers of kwemu's operations, and where its
state is. All of this would have to be loaded instead, each time that a block runs. It would not
save much memory either. The arena of 32 MiB is only a range of addresses, and the host
provides what is used: about 3 MiB for all four together.

### Without the modules

The feature `jit-direct` is an experiment. `unkernel-jit` then compiles the guest's AArch64
instructions themselves (`src/direct.rs`).

kwemu still finds what runs often, chooses the blocks that belong together, and notices when
their code changes. `build.rs` puts a call to the host at the start of its `emitModule`. If the
host has code for the blocks, kwemu emits nothing, and later asks to put a module in a slot that
is not there: the host uses its code instead. The kernel itself is the same.

- **The code follows kwemu's protocol**: where the registers are, what a result means, how to
  look up an address, when to stop for an interrupt or at the end of a budget, and what to check
  before going on in another block. This only holds for the kernel that we know, and the one for
  several processors. `build.rs` compares the hash, and leaves others alone. The
  translator itself is written from Arm's manual.
- **Not all instructions.** If one of the blocks has one that is not known, all of them become a
  module, as before. Both kinds of code go on in each other. These are
  those that saturate, most that halve or round, and estimates. For most
  system registers, and exclusive accesses to pairs, the code calls kwemu's interpreter.
- **Atomic instructions** stay what they are on AArch64, if the host has them (`lse`), and else
  the blocks get a module. On x86-64, they become `lock xadd`, `xchg`, or `lock cmpxchg`, which
  goes on until it succeeds where there is nothing better. With one processor, there is no `lock`.
  Exclusive accesses (`ldxr`, `stxr`) use kwemu's own record of the last one on both, since code may
  stop between the two. With several processors, `stxr` compares the value too.
- **Ciphers and hashes use what the host has for them**: AES, SHA-1, SHA-256, SHA-512, SHA-3,
  `pmull` and `crc32`. On AArch64, they stay what they are. x86-64 has AES, SHA-1 and SHA-256, but
  divides them in another way, so that some pairs become one instruction: `aese` and
  `aesmc`, or `sha256h` and `sha256h2`. SHA-512 and SHA-3 are made of usual vector
  instructions there. A host without one of these gets a module instead.
- **`ld2` to `ld4` and `st2` to `st4`**, where the registers take turns in memory, are shuffles on
  x86-64: each register is put together from all the 16 bytes that have some of it. Swapping the
  channels of pictures (`ld3`, `st4`) takes 3.5 ms for 6.5 million pixels, and took 7.0 ms as a module.
- **Floats are exact**, down to the bits of a NaN and the flags of exceptions. x86-64 has most of
  that, but not all. There, after an operation, the code compares: if the result is not a number, or is
  the smallest normal one (where Arm and x86 do not agree on what underflow is), kwemu does it
  again. The flags are in `mxcsr` meanwhile. If the guest rounds in another way, or wants 0 for
  tiny numbers, the code does not run. AArch64 has all of it: the code sets `fpcr` to what the
  guest has there, and puts it back at its end.
- **Flags stay in the host's** until something changes these. They are only saved if they can
  still matter.
- **Ten of the guest's registers have registers** on x86-64, and eleven of its vector registers:
  those with the most uses in the blocks. The others are used in memory. On AArch64, it is 20, and
  all of the vector registers.
- **On AArch64, most instructions stay what they are**, with other numbers for the registers.
  Accesses to memory, jumps, and what depends on `pc` become others. What comes with these does
  not touch the flags, so that the guest's can stay in the host's all the time.
- **A block remembers the way to the next one.** See [below](#from-one-block-to-the-next).
- **Windows** has other rules for calls, which only matter where the code is entered and left,
  and where it calls the interpreter: other registers for the arguments, a fifth one on the
  stack, and more registers that belong to the caller.
- **What it reads is not trusted**, like the modules. Every access to the guest's memory has a
  bounds check after kwemu's own lookup of the address. A test fills kwemu's tables with
  addresses around the end of the memory.
- **It is tested against the interpreter**, with random programs, and with all other test suites.
  Some of the programs are all about infinities, NaNs and what is close to a limit.

On a Mac with Apple silicon, from one run each of `cargo run --release --example bench`, with either
feature:

| With a boot (medians) | Interpreted | `jit` | `jit-direct` | From `jit` |
| --- | --- | --- | --- | --- |
| `sha256sum` of 8 MiB | 1247 ms | 222 ms | 110 ms | −50% |
| Shell loop, 20,000 turns | 1496 ms | 533 ms | 212 ms | −60% |
| `awk`, 20,000 turns | 429 ms | 188 ms | 95 ms | −50% |
| `seq 20000 \| sort -r \| gzip` | 644 ms | 297 ms | 136 ms | −54% |
| 200 times `/bin/true` | 62 ms | 63 ms | 56 ms | −11% |
| Boot, `true`, power off | 20 ms | 20 ms | 18 ms | −10% |

The others are from x86-64:

| With a boot (medians of 22 pairs) | `jit` | `jit-direct` | |
| --- | --- | --- | --- |
| `sha256sum` of 16 MiB | 670 ms | 395 ms | −41% |
| Shell loop, 20,000 turns | 867 ms | 367 ms | −58% |
| Shell loop with functions, 9,000 turns | 775 ms | 324 ms | −58% |
| `awk`, 60,000 turns | 912 ms | 405 ms | −56% |
| `seq 20000 \| sort -r \| gzip` | 494 ms | 229 ms | −54% |
| `seq`, `grep`, `sed` | 785 ms | 337 ms | −57% |
| 200 times `/bin/true` | 121 ms | 114 ms | −5% |

The code is the same on Windows. From one run of `bench` in Wine, which is not Windows itself:

| With a boot (medians) | Interpreted | `jit` | `jit-direct` | From `jit` |
| --- | --- | --- | --- | --- |
| `sha256sum` of 8 MiB | 1970 ms | 394 ms | 238 ms | −40% |
| Shell loop, 20,000 turns | 2270 ms | 952 ms | 379 ms | −60% |
| `awk`, 20,000 turns | 675 ms | 398 ms | 172 ms | −57% |
| `seq 20000 \| sort -r \| gzip` | 1104 ms | 577 ms | 246 ms | −57% |

A program in Go is full of atomic instructions (medians of four to six runs, x86-64):

| In a Go program | `jit` | Atomics interpreted | `jit-direct` |
| --- | --- | --- | --- |
| 20 million times `atomic.AddInt64` | 72 ms | 387 ms | 47 ms |
| 5 million times `Lock` and `Unlock` | 59 ms | 197 ms | 39 ms |
| 300,000 values through a channel | 1174 ms | 528 ms | 442 ms |
| 200,000 slices of up to 4 kB | 755 ms | 538 ms | 336 ms |

| In `python:3.13-slim` (medians of 28 pairs) | `jit` | `jit-direct` | |
| --- | --- | --- | --- |
| Calls of a function | 5.1 ms | 2.5 ms | −51% |
| Sorting | 17.5 ms | 6.8 ms | −62% |
| `json` | 42.0 ms | 16.9 ms | −60% |
| A loop with floats | 31.6 ms | 18.1 ms | −43% |
| `bytes.find` | 1.8 ms | 1.0 ms | −44% |
| All, with a boot | 3.41 s | 2.27 s | −32% |

| C, built for vectors (medians of 15) | `jit` | `jit-direct` | |
| --- | --- | --- | --- |
| Five bodies and gravity, `f64` | 82.6 ms | 15.8 ms | −81% |
| Mandelbrot set, `f64` | 51.0 ms | 11.6 ms | −77% |
| Product of matrices, `f32` | 21.2 ms | 11.9 ms | −44% |
| `sin`, `exp` and `log` | 77.8 ms | 34.5 ms | −56% |
| Differences of bytes | 15.5 ms | 11.7 ms | −25% |

| `openssl speed`, 16 KiB, x86-64 (medians of 3) | `jit` | `jit-direct` | | The host's own |
| --- | --- | --- | --- | --- |
| SHA-1 | 279 MB/s | 734 MB/s | 2.6 × | 2016 MB/s |
| SHA-256 | 136 MB/s | 625 MB/s | 4.6 × | 1819 MB/s |
| SHA-512 | 121 MB/s | 211 MB/s | 1.7 × | 782 MB/s |
| SHA3-256 | 116 MB/s | 137 MB/s | 1.2 × | 298 MB/s |
| AES-128-CBC | 79 MB/s | 974 MB/s | 12 × | 1828 MB/s |
| AES-128-GCM | 66 MB/s | 1398 MB/s | 21 × | 17083 MB/s |
| AES-256-CTR | 96 MB/s | 2107 MB/s | 22 × | 7662 MB/s |
| ChaCha20-Poly1305 | 176 MB/s | 344 MB/s | 1.9 × | 3849 MB/s |

These vary by a quarter from run to run. The last one has no such instructions.

#### From one block to the next

kwemu compiles up to 16 blocks as one, and these jump to each other. From one of these regions to
another, the code has to look up the `pc` in kwemu's state: a hash, two places where the block can be,
whether it is still valid, and where its code is. In a shell loop or `awk`, that happens every 25 ns or
so, and took 20 to 30% of the time.

So the code keeps what it found, in a table of 4,096 links by `pc`, for each processor of the
guest. 95 to 99.8% of the jumps find theirs, and then only check that

- the generation of the page is the same. kwemu gives a page another one when it is flushed, mapped
  anew, or written to.
- the epoch is the same. This is ours: it goes up when code comes or goes, and when kwemu
  puts another block where one with a link was. kwemu has no hook for the last one, but `build.rs`
  has one for [code that is known](#code-that-is-known).
- the budget lasts, and there is no interrupt.

Otherwise, the code looks it up as before. Nothing has to know who jumps to a block, so that there
is nothing to undo when it goes away. This also works for `ret` and `br`. It is
not where the code is patched to jump directly: kwemu does not tell when a page is flushed.

What is in kwemu's state stays as it was, as kwemu goes on from there: which block runs, and how
often a region goes on in others, which is when it grows.

| CPU time without the boot, x86-64 (lower quartiles of 15 runs) | Before | With links | |
| --- | --- | --- | --- |
| Shell loop, 80,000 turns | 1261 ms | 1097 ms | −13% |
| Shell loop with functions, 60,000 turns | 1179 ms | 1109 ms | −6% |
| `awk`, 250,000 turns | 1328 ms | 1288 ms | −3% |
| `seq 40000 \| sort -r \| gzip` | 381 ms | 354 ms | −7% |
| `seq`, `grep`, `sed`, `md5sum` | 1411 ms | 1352 ms | −4% |

These vary by some 4% from one measurement to the next. Programs that are over soon gain nothing
that we could measure, and neither does `sha256sum`, which stays in one region.

The time for a jump is mostly spent waiting for memory, not on instructions. That is why
these did not help:

- To have a link, the check and the jump at each branch whose target is known, as other translators
  do. This was 6 to 9% slower than the table, as there is much more code.
- To compute the place in the table when compiling. There was no difference.

What is left is mostly that a region writes the guest's registers to memory at its end, and the
next one reads them again.

### What earlier machines found out

Each machine starts without compiled code. The obvious way to help one that runs the same
programs as another is to keep the code. But that would save little, because compiling is quick:

| Of the time of a run | `jit` | `jit-direct` |
| --- | --- | --- |
| Shell loop, 20,000 turns | 20 of 905 ms | 9 of 390 ms |
| `awk`, 20,000 turns | 7 of 344 ms | 3 of 170 ms |
| `seq 20000 \| sort -r \| gzip` | 18 of 552 ms | 5 of 240 ms |

It would also have a price. The code has addresses of its machine in it, and the numbers of
kwemu's operations. These are in the modules too, so that only a quarter to a half of those are the same
the next time, even at the same addresses. And machines would have to trust code that is there
because of another guest.

What takes longer is to find out what to compile: a block is interpreted until 16,384 instructions
have run in it, or 65,536 with modules. A machine [knows what it compiled itself](#code-that-is-known),
but the next one starts with nothing, unless it is restored from a snapshot. So a `JitProfile` ([`profile.rs`](../crates/unkernel-aot/src/profile.rs))
keeps that, and no code. When kwemu is about to have a block compiled, its fingerprint
goes there: a hash of its instructions and their address. When kwemu has decoded a block that the
machine itself does not know, the host looks there. If the profile knows the fingerprint, the block
only has to run 2048 instructions, or 8192 with modules, which is the same eighth.

- **Not at once.** kwemu compiles blocks together that go on in each other, and has to have seen
  them for that.
- **Once for each block and processor.** After that, it is up to what the machine itself knows.
- **Only at the same address.** We tried it without addresses, when machines did not know their own
  code yet: programs at random ones gained nothing.
- **Nothing depends on it being right.** A wrong or missing fingerprint only changes when a
  block is compiled. The compiler reads the guest's memory as always.
- **It is bounded**, as guests decide what goes there: two generations of 65,536 fingerprints, of
  which the older one is dropped when the newer one is full.

| With a boot, or restored (medians, x86-64) | `jit` | With a profile | `jit-direct` | With a profile |
| --- | --- | --- | --- | --- |
| Boot, `true`, power off | 45 ms | 44 ms | 51 ms | 52 ms |
| 200 times `/bin/true` | 119 ms | 111 ms | 128 ms | 114 ms |
| Shell loop, 2,000 turns | 271 ms | 240 ms | 115 ms | 102 ms |
| The same in a restored shell | 201 ms | 198 ms | 79 ms | 69 ms |
| Shell loop, 20,000 turns | 1296 ms | 1272 ms | 518 ms | 470 ms |
| `awk`, 20,000 turns | 561 ms | 558 ms | 189 ms | 196 ms |
| `seq 20000 \| sort -r \| gzip` | 648 ms | 634 ms | 279 ms | 263 ms |
| `sha256sum` of 8 MiB | 484 ms | 493 ms | 243 ms | 245 ms |
| `json` in a restored Python | 175 ms | 173 ms | 87 ms | 88 ms |

All have fixed addresses, except for the restored ones. The runs with and without took turns, for 7 s
each, so the slow ones ran only 5 to 8 times, on a host that was not quiet: differences of 5% are
noise. The short shell loop took 11 to 17% less with `jit-direct` each time that we measured. Before
machines knew their own code, a profile took almost half off it, but that is now mostly there
without one. At random addresses, a profile does not help: 200 processes took from 4% less to 12%
more.

## Host calls

wasm2rs implements WASI preview 1 itself: `fd_write` goes to the process's
stdout and `path_open` to its files. That is the opposite of default deny.
`build.rs` renames the import module, which turns these into plain imports that
[`host.rs`](../crates/unkernel-aot/src/host.rs) implements against nothing but
the machine's own state.

Drivers of devices that we do not have answer `-ENODEV` to `init`. If the kernel
calls one of their other functions all the same, the machine ends with a trap.

### What a hostile guest can do

A program in the guest may find a way into its kernel. So what the kernel passes to host
calls can be anything, and the host may not do more for it than for a kernel that is as it
should be. Every address is checked. What takes memory of the host has a limit:

| | |
|---|---|
| Native stacks | Half of each is for the kernel, and then it traps: see [Tasks](#tasks). 16384 for each processor. |
| One read or write of files | 1024 buffers, 16 MiB to the console. Copied by at most 1 MiB, like all of a disk's requests. |
| Random bytes, what to wait for, open files | 1 MiB and 64 in one call, 16 files. |
| Frames of the network | 64 KiB each. 1024 may wait for the network, or 16 MiB. |
| Vsock | 256 KiB for each connection and direction. 1024 packets may wait for the guest, which decides how small they are: with more, a single write could become 256 thousand. |
| Shared directories | Files and messages have limits. A path has 4096 bytes, also if directories move below each other. |
| Shared memory | 4096 files, which have the guest's pages twice at most, all together. |
| Snapshots | One map with a bit for each page. |
| Compiled code | Modules of 64 KiB, and 32 MiB of code. |

These are for each machine. The stacks are the most by far: with all of them used, they take
16 GiB, though Linux itself stops much earlier, because each task takes some of the guest's
memory.

**A loop is not interrupted.** Interrupts are the kernel's to look for, so one that does not,
and makes no host calls, runs for ever, and the machine's thread with it. wasm2rs can count
turns, but that would cost all guests some time. Those who need this can have a process for
each machine, and kill it.

## Tasks

A WebAssembly module cannot switch its call stack, so the kernel calls
`wasm_switch_to(prev, next, is_new, prev_dead)`, and the host has to come back
from that call when `prev` runs next. The JavaScript host uses JSPI. We use
stackful coroutines, from [corosensei](https://github.com/Amanieu/corosensei): it
has guard pages, and lets a panic (a trap) through to the scheduler. It supports
Linux and macOS on x86-64 and AArch64, and Windows on x86-64. **It does not
support Windows on AArch64**, so neither do we.

[`fiber.rs`](../crates/unkernel-aot/src/fiber.rs) is the scheduler. A processor of a
machine is one thread. A task gives up the thread by yielding what it wants to its
scheduler, which resumes `next`, or starts it on a new stack.

Each stack is 1 MiB. The tests pass with 16 KiB and crash with 8 KiB. On macOS, it is
16 MiB: a trap unwinds the kernel, and the unwinder there takes 5 MiB for its largest function. Only
pages that are used take memory.

**The end of the stack is a trap.** Linux bounds its own recursion, but a guest that has found a
hole in it need not. The guard page turns that into a signal, which ends the host's process.
So `build.rs` has each function that calls others compare the stack pointer with the limit of
the task first, and so does the way into [compiled code](#compiling-guest-code), which can call
itself as well. The limit is at half of the stack. The other half is for what does not check:
the functions that call none (the largest of all has a frame of 2 KiB), host calls, compiled
code, whose frames have up to 64 KiB, and the unwinder. wasm2rs has a limit for the depth of
calls, but it counts for each thread, on which we have many stacks, and a task that ends never
returns from its calls. In `cargo run --release --example bench`, the checks cost less
than what changes from one build to the next, which is up to 17% for a loop in awk.

All fibers hold the same `&mut Instance` on their stacks, though only one runs at
a time. Rust's aliasing model does not bless that. It holds in practice because a
fiber is suspended only inside a call that the optimiser cannot see through, and
that the instance's address was passed to.

## Several processors

With the feature `smp`, `build.rs` applies the patch that the module carries, and translates
what comes out, instead of the other kernel. It has atomic instructions, and imports to start
a processor and to wait for one. Each processor is an instance of the same module, on a thread
of its own, and they share the memory. That is what unkernel's JavaScript host does with
workers.

- **It is another build**, not an option of the machine. Two kernels would double the time to
  compile, and this one is slower.
- **The memory is behind raw pointers**, as nobody can have a reference to what others change.
  The kernel has plain loads where its source has `READ_ONCE`, so these are volatile here: the
  compiler must not keep a value while the code waits for another. We tried relaxed atomics,
  which would need a check that the address is aligned, and made the interpreter 10%
  slower. Stores are atomic if they are aligned.
- **A processor waits in two steps.** It spins for a few microseconds, and then sleeps
  (`memory.atomic.wait32`) until another wakes it.
  [`parking.rs`](../crates/unkernel-kernel/src/parking.rs) has the condition variables for that.
  To stop a machine, we end all of these waits, for ever. The kernel's loop that only spins gets a
  check of its own.
- **All devices are the first processor's.** The kernel sends it what others want.
- **Tasks move without their stacks.** A stack belongs to the thread that started it. The kernel
  moves a task that can start again with an empty stack, and tells us to drop the old one. That
  is the mechanism of [snapshots](#snapshots).
- **They start late** in a stock machine: once it is idle, or after a second. A `Command` asks
  for them during the boot (`kw.smp=boot`), so that its program finds all of them.
- **Each processor compiles** for itself. They only share [which code is worth
  it](#code-that-is-known). The modules have atomic instructions then. Without modules, `dmb` and `stlr` of the guest become what the host has for
  them. A test that needs them to keep loads behind stores fails in 1 of 10 turns without, and in
  none of 800,000 with them.
- **A snapshot has all processors**, so the restored machine needs as many. To stop them takes the
  kernel about 15 ms, instead of one or two.

The host is the one from [above](#compiling-guest-code). These are medians of 11 runs, with a boot
and with `jit-direct`:

| | One processor | `smp`, 1 | 2 | 4 |
| --- | --- | --- | --- | --- |
| Four shell loops at once, 20,000 turns each | 1113 ms | 1134 ms | 633 ms | 693 ms |
| Shell loop, 20,000 turns | 376 ms | 387 ms | 399 ms | 426 ms |
| `sha256sum` of 8 MiB | 227 ms | 233 ms | 169 ms | 186 ms |
| `awk`, 20,000 turns | 180 ms | 188 ms | 198 ms | 234 ms |
| `seq 20000 \| sort -r \| gzip` | 232 ms | 239 ms | 223 ms | 242 ms |
| 200 times `/bin/true` | 122 ms | 136 ms | 181 ms | 207 ms |
| Boot, `true`, power off | 48 ms | 54 ms | 65 ms | 79 ms |

The table is from before processors shared [what is worth compiling](#code-that-is-known).

More than two do not help here, and that is the host: four separate machines with one of these
loops each take as long as one machine with four, and twice as long as two.

## Interrupts and time

The kernel reads pending host interrupts from a word in its memory. Only the threads of
its processors touch that, so `Machine::write` sets a
bit in an atomic, and the first processor's thread moves it into guest memory at the
kernel's next `clock_time_get`, `poll_oneoff` or `sched_yield`. A busy guest gets
there too, by its timer: a test stops a guest that spins.

When all tasks sleep, the kernel calls `poll_oneoff`, and the thread waits on a
condition variable, using no CPU.

## Running a command

`Command` appends a second cpio archive to the bundled initramfs, with
[scripts](../crates/unkernel-aot/src/guest) that set the guest up, and the
caller's files.

stdin, stdout, stderr and the exit code each have a connection from the guest to
the host, over `AF_VSOCK`, the socket family for virtual machines. The console
would not do: it is one stream, and a terminal. The bundled `kwbox vsock connect`
copies between a connection and a pipe.

- **The program has pipes**, not the sockets themselves, so that it can open them
  again: `echo x > /dev/stderr` is common in images' start scripts, and fails on a
  socket.
- **Only the program has them open.** A pipe ends when its last writer does, so a
  helper that kept one would keep the host waiting.
- **It runs in a process namespace.** When it exits, the kernel kills what it left
  running, which might also have the pipes.

[`vsock.rs`](../crates/unkernel-aot/src/vsock.rs) is the host's end. Each
connection holds up to 256 KiB per direction, which virtio's credit scheme makes
the guest respect; what exceeds it resets the connection. So a guest cannot make
the host allocate by writing. `Command::output` has a limit of its own.

Piping 200 MB through `cat` in the guest, in and out, takes about 0.5 s.

With [`Command::terminal`](../crates/unkernel-aot/src/terminal.rs), the console is what is wanted
after all: `hvc0` becomes the terminal of a session of the program's own, and knows its size. Only the
exit code has a connection then. If the caller does not read, the machine waits as soon as there is
1 MiB.

## Snapshots

The stacks of the kernel's tasks are native ones and cannot be saved. They need not
be: the kernel can park all of its tasks at points from which they can start again
with an empty stack. The host sets a bit in the interrupt word, a thread of the
kernel parks everybody else, and calls `wasm_snapshot_point`. At that moment, its
memory is all there is of it. To restore it, the memory is put into a new instance,
whose `kw_resume` is called in place of `_start`.

[`snapshot.rs`](../crates/unkernel-aot/src/snapshot.rs) copies the pages that are in
use, of which the kernel has a map, and not zero. The devices add what they know:

- **Streams** go on where they were: what is on its way in each direction is saved.
  So the output that a program had written comes out of each restored one, unless it
  was read before.
- **Disks** are not saved, but have to be the same. We compare the size and a hash of
  64 blocks. The first one has the digest of an image, as its UUID; for other disks,
  this is no proof. A machine that can write to
  a disk has to end with its snapshot, because the kernel has parts of the file
  system in memory, which must match the disk. For [layers](#layers), we can tell.
- **Network** connections end, since the sockets on the host cannot be saved. The new
  stack does not know them, and answers with a reset. The guest may be waiting for
  data and not send anything, so we send it something that does not fit first.
- **Shared directories** are not saved, but the names of the files that the guest knows
  or has open. See [below](#shared-directories-in-snapshots).
- **Clocks:** the monotonic one goes on from where it was, and the other one shows the
  present.
- **Compiled code** is thrown away, but we save [which code that was](#code-that-is-known). A
  [profile](#what-earlier-machines-found-out) can add what other machines compiled.
  The kernel asks again whether there is a compiler, so builds with and without the feature `jit` can read each other's. With and
  without `smp`, they cannot: that is another kernel.

The kernel takes fresh random numbers when it is restored: a test compares what two
copies read from `/dev/urandom`. Generators inside programs are copied with their
state.

Tasks can fail to park: one that waits for another to start a program cannot, if that
one has parked before. The kernel gives up after 2 s, and we ask again, but only after
the guest had some time to run. Asking earlier would start the next attempt at once, and
the same tasks would be in the way for ever.

Parking also interrupts programs that are connecting a socket. Ours try again, and the
host lets a new connection take the place of one that the guest has not used.

A file with a snapshot is not trusted. What is wrong with its structure is an error.
What is in the memory is the guest's, which can do no more with it than a guest that
took over its own kernel.

On a server, saving a shell takes 6 ms and 16 MB, and Python with a few modules 14 ms
and 29 MB; the time is that of copying. A restored shell has run a command and ended
after 12 ms, which is 40 ms after a boot. For Python it is 0.1 s instead of 3 to 4 s.

## Network

The guest has an Ethernet device, and the cable ends in this process, as in QEMU's
user network, whose addresses we use: the guest is 10.0.2.15, the gateway
10.0.2.2, the DNS server 10.0.2.3. A thread per machine
([`stack.rs`](../crates/unkernel-aot/src/net/stack.rs)) relays between the guest's
packets and ordinary sockets of the host. That needs no privileges and no set-up,
and is the same on all three systems.

- **TCP** ends at [lightstack](https://github.com/oort-ai/lightstack), whatever its
  destination. The guest's SYN is answered once the host has connected, so that
  the guest sees a refused connection as one. Each side has 128 KiB of buffer; if
  that is full, the sender waits.
- **Published ports** are the other way round: the host listens, and the stack connects
  to the guest. The client is connected before we know of it, so if nothing listens in
  the guest, it gets a reset, as with Docker's proxy. The guest sees the client's own
  address, unless its answer to that would not come back to us: then it is the
  gateway's.
- **Clients that come while the guest boots** wait until it says that its network is up,
  by an ARP packet, or for a second. It drops what it gets before, and would hear of
  them again after a second.
- **A connection that breaks is reset** on the other side as well, also when the machine
  is stopped, so that nobody takes half an answer for a whole one. Not on macOS, where
  such a reset did not always arrive, and the client waited: there it is a normal end.
  What the guest sends just before it powers off is still delivered.
- **UDP** gets a host socket for each pair of guest port and destination, until it
  has been idle for a minute. Large datagrams are taken apart and put together.
- **Published UDP ports** have one host socket each, and a table of the last 256 clients,
  until they have been idle for a minute. The guest sees each as a different address, and
  what it sends there goes to that client. If it is refused, nobody hears of it.
- **Pings** are answered by the gateway and the DNS server. For others, the host sends one
  itself ([`ping.rs`](../crates/unkernel-aot/src/net/ping.rs)), with the kind of socket that
  Linux and macOS have for this, or with `IcmpSendEcho` on Windows. The guest gets its answer
  only if the host got one. If it may not ping there, or the host may not, it is told that
  the address is unreachable. A rule for one port allows no pings.
- **DNS** goes to the host's own resolver (`getaddrinfo`), with its configuration.
  It answers queries for IPv4 addresses; to others, it says that there is no such
  record.
- **IPv6** is not in the guest's kernel, which `unkernel` builds without it (+467 KB, by its
  notes). If a name has only IPv6 addresses, the guest gets one of 240.0.0.0/5 for each,
  which are reserved, and the host connects to the real one. It is a hash of the real one, so
  that a guest from a snapshot does not take one for another. This is what NAT46 does.
- A machine has at most 128 TCP connections, of which 96 can be to published ports, 32
  UDP sockets, 16 lookups and 16 pings at a time, because they are file descriptors and memory of
  the host's process.

What the guest may connect to is decided in
[`policy.rs`](../crates/unkernel-aot/src/net/policy.rs), when the guest connects:

- **By address, not by what is said.** Allowing a name allows the addresses that we
  gave the guest for it. We do not read TLS, so the guest can reach other sites at
  the same address. If that matters, put a proxy on the host and allow only
  `host.internal`.
- **Names that are not allowed are not looked up**, so that DNS does not carry data
  out. Names below an allowed `*.example.com` are, and its owner sees them.
- **The host's loopback interface has its own name.** Many services there trust
  whoever can connect. No other address or name leads there, also not a name that
  its owner points to 127.0.0.1 or `::1`.
- **Link-local addresses need a rule of their own**, also with `Network::all()`:
  169.254.169.254 gives a cloud machine's credentials to whoever asks. The IPv6 addresses
  that do the same cannot be allowed at all.

Packets are up to 15,000 bytes, ten times those of Ethernet. On a server in this
container, a guest received 100 MB at about 1.2 GB/s (0.1 with 1,500) and sent at
1.5 GB/s; one byte there and back takes about 90 µs. TLS and the like run in the
interpreter, and are much slower than that.

## Shared directories

The guest's kernel has the 9P file system, and the bundled `kwbox 9p` mounts it
over a socket to port 564 of the host. There,
[`share/`](../crates/unkernel-aot/src/share/mod.rs) answers, on a thread for each
directory. The machine's `wait` also waits for these threads, so that nothing
touches the directory afterwards.

- **The guest cannot leave the directory.** We open it once, and do everything
  relative to it with [cap-std](https://github.com/bytecodealliance/cap-std), which
  on Linux has the kernel enforce that (`openat2`, `RESOLVE_BENEATH`). Checking
  paths and then opening them would not do: another program, or another guest with
  the same directory, can put a link there in between.
- **We do not follow symbolic links.** The guest does, in its own file system. A link
  to `/etc/passwd` shows the guest's.
- **Read-only is decided here**, for each request, and not by how the guest mounts
  it.
- **Only regular files are opened**, because opening a pipe or a device can block or
  do something. The guest cannot create these, nor set the setuid and setgid bits,
  with which others on the host could run its programs as us.
- **Everything belongs to the user that runs the program.** This process creates
  files as whoever runs it, and showing that owner would have programs that are not
  root fail, or think that they own files that they do not. `chown` to anybody else
  fails.
- A guest has at most 256 files open and 16,384 known in each directory, because
  they are file descriptors and memory of the host's process.

The guest keeps attributes for a second, and file contents for as long as the time
of modification and size do not change. Writes go to the host at once. On a server
in this container, a guest read a file of 200 MB at 325 MB/s the first time, and
wrote at 290 MB/s; `ls -l` of 1,000 files takes 0.35 s, and creating as many 0.85 s.

### Shared directories in snapshots

- **The caller names the directories again**, and the snapshot only knows where the
  guest had them. So a file with a snapshot, which can come from anybody, does not
  decide what of the host the guest gets.
- **Requests are whole.** The thread that serves a directory takes a request only when
  all of it is there, and holds a lock until the answer is in the stream. The machine
  takes these locks to save the streams. So a request is either still in the stream, or
  its answer is.
- **Files are found by their paths.** Open ones are opened again, and need not have the
  same content: the directory may be a copy, on another system. But if there was already
  another file at the path when the program was saved, or if there is none when it is
  restored, the guest gets `ESTALE`, as from NFS. It would otherwise write to a file that
  it has never opened.
- **Files keep the inode numbers that the guest knows.** Otherwise it refuses to go on in
  its working directory, or at the top of a shared one, if that is a copy. The files at the
  known paths get the numbers of before, and any other file that happens to have one of
  these gets another. So two files never look like one.
- **What the guest has cached is dropped.** It believes attributes for a second, so its
  clock goes on a second later. Contents it keeps as long as a file's version does not
  change, which we make from the time and the size. Two directories can have files that
  agree in both, so each machine mixes a random number into it.

Files that the guest opened to append are open like that here, too. Before, the guest
decided where the end was, and overwrote what others had written since it last looked.

## Shared memory

The kernel has a driver, `/dev/kwshm`, for files in its memory: those in `/dev/shm`, and those
of `memfd_create`. It pins the pages of one and tells the host their addresses, if the host
([`shm.rs`](../crates/unkernel-aot/src/shm.rs)) asks for it by name, or a program by an
ioctl. Everything of the guest is in our memory already, so nothing has to be mapped.

- **There are no references to these pages**, only copies in and out, and atomic loads and
  stores of one number. A slice of them would have to stay the same for as long as somebody
  has it, but the guest can write them, or release them, at any time.
- **With several processors, the host copies while the guest runs.** All of the guest's
  memory is accessed as something that others change ([above](#several-processors)).
- **With one, the guest stops for it.** Its code is compiled as if nobody else had the
  memory, which is what makes it faster. So the host's threads wait until it sleeps, or
  makes one of the calls with which it looks for interrupts, and the guest waits until they
  have left. It lets in those who wait at that moment, and then goes on, so that a host that
  asks all the time does not stop it.
- **Pages are only used with a lock**, which the kernel's calls take that replace or
  withdraw them. The kernel frees a page after that call has returned.
- **The addresses are not trusted.** They are checked like any others of the guest's.
- **Files can be made before the program starts.** The host asks until there is a
  `/dev/shm`. The guest's init first mounts it elsewhere and then moves it, or the host could
  find the directory below it for a moment.
- **Snapshots** have the list of files, since the kernel does not tell it again.

Reading or writing 64 MiB goes at about 6.8 GB/s in this container. One number takes less than
1 µs if the guest is idle or has several processors. With one that computes, it is 50 µs in
the median and at most 0.2 ms. To open a file takes about 1 ms then, since a task of the guest
has to do it.

## Images

```
layers -> tree in memory ----------> directories and inodes
      \-> contents of files --------> data blocks            -> one file
```

`unkernel-oci` turns an image into an EROFS file system. The guest mounts it
read-only, with an overlayfs on top whose upper layer is in the guest's memory.

- **Why EROFS.** The kernel has it, squashfs and ext4. ext4 is made to be
  written. squashfs is always tables of compressed or stored blocks, and we do not
  want compression: the guest would decompress in translated code. Uncompressed
  EROFS is simple enough to write in 300 lines, and one file can serve any number
  of machines.
- **Why not unpack on the host.** That needs root for owners and devices, does
  not work on Windows or on case-insensitive file systems, and is where hostile
  archives escape with `..` and symbolic links. Here, paths are only ever looked
  up in a tree in memory, by the rules the guest would use.
- **One pass.** The contents of files go straight to the output. A file that a
  later layer replaces or deletes still takes space there.
- **Checks.** Each blob must have the size and SHA-256 that the manifest gives,
  and each layer the digest in the configuration. Uncompressed layers may have 64
  GiB in total, and JSON documents and extended tar headers have limits.
- **The tar reader is ours**, except for parsing headers: the `tar` crate reads
  extended headers into memory at whatever size they claim.

- **Logins of Docker are only used if the program asks for it**, and only when a
  registry wants one. Finding them can mean to run a credential helper, which may ask
  the user to unlock a keychain.
- **The cache is not cleaned by itself.** We cannot know which images will be booted
  without a network. `Image::prune` goes by the time of the last pull, which is the
  file's modification time, and only touches files with names of ours.
- **It also knows names.** To ask a registry what a tag stands for takes 0.3 to 0.8 s, and a
  boot 0.04 s. So the cache notes it at each pull, and `Image::pull_missing` goes by that, like
  `docker run`. `Image::pull` always asks, like `docker pull`.

In the guest, the image is the root of a mount namespace, not a chroot, so that
the program sees only its own mounts, and can use user namespaces. busybox's
`nsenter` sets the user, and one group. If the user has more, the program is started
through `su`, as a user of our own with these groups.

Converting took 1 to 2.4 s with the download, for seven images from Alpine (9 MB)
to `node:22-slim` (262 MB), on a data centre's network. We checked the results with
`fsck.erofs`, and compared Debian's 4,221 files with the layer's archive.

### Layers

The guest's changes go to the upper directory of an overlay. That is in memory, or with
`Command::layer` on a second disk: a file of the host with ext4, which is in the kernel.

- **We make the file system**, in [`ext4.rs`](../crates/unkernel-aot/src/ext4.rs), because the guest
  has no `mkfs.ext4`, and other hosts than Linux do not either. An empty one is small: groups
  that are not in use are marked so, and their tables as zeroed, which they are in a new file.
  8 GiB take 200 KiB. `e2fsck` has nothing to say about it.
- **The file is sparse.** Windows has to be asked for that. What the guest deletes is not given
  back, as its disks have no way to say so.
- **It is saved before the program's exit code is**, so that whoever waits for that can rely on it. If
  something could not be written, for example because the host's disk is full, there is no exit
  code, but an error: ext4 has `data_err=abort`, or it would not tell for the contents of files.
- **It belongs to one image**, and has its UUID. On another one, a layer would hide some of its files
  and miss others.
- **It is locked**, as two kernels with the same ext4 would destroy it. The lock ends with the
  machine, however that ends. After a crash, ext4's journal takes care: we killed processes that were
  writing, and all that the guest had synced was there.
- **A snapshot needs the layer as it was.** The guest does not have to write anything out for that: its
  requests are done when the call returns, so once all tasks are parked, its memory and the file
  together are exact. But if the file has changed since, the kernel would go on with an ext4 that is
  not there any more, and destroy it. 64 blocks of 8 GiB would not tell. So the file gets a random
  number when the program is suspended, and loses it before the next write, whoever makes that. It
  is in the first bytes, which ext4 leaves to boot loaders. The guest has them in its cache with the
  superblock, so it reads zeros there, and what it writes there is dropped. After a power failure of
  the host, the number can be there although a write was not lost: to sync it would cost each
  restored program some milliseconds.
- **Copies share blocks** where the host can do that: `FICLONE` on Linux, `clonefile` on macOS.
  Otherwise, we copy what is not a hole. Windows is not asked where those are, so all of the file is
  read there, but zeros are not written. The first block comes last, so that half a copy is not taken
  for a layer.

It adds 5 ms to a boot, and 10% to writing 200 MB. A copy takes 0.2 ms on btrfs, and a shell
that was restored with it has answered after 10 ms.
