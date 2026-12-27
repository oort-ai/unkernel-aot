# Cross-Implementation Benchmarks

This directory compares **unkernel-aot** against three other implementations that run the Linux-in-WebAssembly `unkernel` kernel:

| Implementation | Runtime / Strategy | Version / Ref |
|---|---|---|
| **unkernel-aot** (this repo) | AOT Rust via `wasm2rs`; optional `jit` (kwemu Wasm → native) and `jit-direct` (AArch64 → native) | `main` (`unkernel` `0.3.0-261211-8c60aa6`) |
| **[unkernel](https://github.com/pithings/unkernel)** (official) | Node.js / V8 WebAssembly + kwemu Wasm JIT | npm `unkernel@0.3.0-261211-8c60aa6` |
| **[unkernel-rs](https://github.com/NJannasch/unkernel-rs)** | Rust + Wasmtime (Cranelift) | `v0.17.1` (`3b8275e5`) |
| **[go-linux](https://github.com/goccy/go-linux)** | Pure Go via `wasm2go`; optional `BasicBlockJIT` | `v0.4.0` (`linuxwasm2go v0.5.0`) |

## Methodology

- Every measurement boots a **fresh Linux machine** with **256 MiB** of guest RAM, runs the workload to completion inside the bundled BusyBox user space, and shuts down the machine.
- One warmup boot is performed before timing each configuration:
  - For **unkernel (Node.js)**, the `WebAssembly.Module` is compiled once via `loadKernelModule()` and reused across boots (one-time compile is ~100 ms).
  - For **unkernel-rs**, Wasmtime's on-disk compiled artifact cache is warm before timing.
  - **unkernel-aot** and **go-linux** AOT-compile the kernel into the host binary, so there is no runtime Wasm compilation step.
- Each workload runs sequentially with no competing load: **20 runs** for `boot, run true, power off` and **5 runs** for each compute/process workload. All numbers below are **medians**.
- Default ASLR settings of each implementation are kept (`unkernel-aot` enables ASLR by default; official `unkernel` and `go-linux` default to ASLR off).

## Results

Measured on **2026-12-27** on **AMD Ryzen 5 5600G** (12 threads, Linux `7.3.8-zen1-1-zen` x86-64), with `rustc 1.103.0-nightly`, `node v26.15.1`, and `go1.27.5`. Raw data is in [`results.json`](results.json).

### With JIT enabled

| Workload (includes boot) | unkernel-aot (`jit-direct`) | unkernel-aot (`jit`) | unkernel (Node.js, JIT) | go-linux (`BasicBlockJIT`) | unkernel-rs (Wasmtime, JIT) |
| --- | ---: | ---: | ---: | ---: | ---: |
| boot, run `true`, power off | **39.5 ms** | 44.0 ms | 62.6 ms | 284.7 ms | 417.7 ms |
| 200 times `/bin/true` | **123.1 ms** | 130.8 ms | 134.2 ms | 347.0 ms | 797.9 ms |
| shell loop, 20k turns | **540.5 ms** | 1583.1 ms | 1372.0 ms | 560.1 ms | 2750.6 ms |
| awk loop, 20k turns | **198.6 ms** | 443.3 ms | 352.5 ms | 372.2 ms | 1038.0 ms |
| `sha256sum` of 8 MiB | **225.3 ms** | 418.8 ms | 437.5 ms | 544.2 ms | 1079.4 ms |
| `seq 20000 \| sort -r \| gzip` | **267.6 ms** | 671.3 ms | 664.1 ms | 483.9 ms | 1853.6 ms |

### Interpreter only (no JIT)

| Workload (includes boot) | unkernel-aot (interp) | unkernel (Node.js, interp) | go-linux (interp) | unkernel-rs (Wasmtime, interp) |
| --- | ---: | ---: | ---: | ---: |
| boot, run `true`, power off | **39.7 ms** | 58.0 ms | 60.2 ms | 368.8 ms |
| 200 times `/bin/true` | **119.2 ms** | 132.0 ms | 151.4 ms | 731.2 ms |
| shell loop, 20k turns | **2210.9 ms** | 2316.2 ms | 2570.3 ms | 3793.3 ms |
| awk loop, 20k turns | 863.6 ms | **670.2 ms** | 863.8 ms | 1567.7 ms |
| `sha256sum` of 8 MiB | **2022.9 ms** | 2223.1 ms | 2434.1 ms | 5334.1 ms |
| `seq 20000 \| sort -r \| gzip` | **1137.1 ms** | 1196.7 ms | 1437.1 ms | 2322.3 ms |

## Running the Benchmarks

Prerequisites: Rust (`cargo`), Node.js (`node` + `npm`), Go (`go`), and Python 3.

Run all implementations and regenerate `benchmarks/results.json`:

```bash
python3 benchmarks/run.py
```

Run a subset of targets (`aot`, `js`, `rs`, `go`):

```bash
python3 benchmarks/run.py --only aot,go
```

Skip rebuilding binaries if they are already up to date:

```bash
python3 benchmarks/run.py --skip-build
```
