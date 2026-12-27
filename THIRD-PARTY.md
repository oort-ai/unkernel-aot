# Licences

The source files in this repository are under **MIT OR Apache-2.0**
([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)), except for:

- `third_party/wasm2rs`, a build tool: MIT, copyright 2026 hirosassa
  ([LICENSE](third_party/wasm2rs/LICENSE)). Snippets of its runtime support are
  part of the code it generates.
- `crates/unkernel-kernel/smp_patch.rs`, which makes the kernel for several
  processors: translated from the tools and the JavaScript host of unkernel, which
  are under MIT, copyright (C) 2026 Pooya Parsa <pooya@pi0.io>. The text of that
  licence is in the file.
- `LICENSE-GPL-2.0`, the text of that licence.

**What you build from them is not.** `cargo xtask fetch` downloads a kernel, and
`crates/unkernel-kernel/build.rs` translates it to Rust and embeds it in your
binary. That binary contains the software below, so whoever distributes it has
to follow the GPL, version 2: pass on the licence text
([LICENSE-GPL-2.0](LICENSE-GPL-2.0)) and offer the complete corresponding
source. Running it, or keeping it to yourself, asks nothing of you. This is a
summary, not legal advice.

No part of the kernel, and no code generated from it, is in this repository.

| Component | Licence | Source |
|---|---|---|
| Linux 7.x for `arch/wasm`, with unkernel's patches and the `kwemu` emulator | GPL-2.0-only as a whole | [pithings/unkernel](https://github.com/pithings/unkernel), tag `v0.3.0-261211-8c60aa6` |
| BusyBox 1.37.0 (Alpine's `busybox-static`), in the bundled initramfs | GPL-2.0-only | [busybox.net](https://busybox.net), [aports](https://gitlab.alpinelinux.org/alpine/aports/-/tree/master/main/busybox) |

The crates that cargo downloads have licences of their own, all permissive.
[lightstack](https://github.com/oort-ai/lightstack), the network stack, is under
MIT OR Apache-2.0, but for its BBR congestion control, which is under BSD-3-Clause.
A binary has to come with [that notice](https://github.com/oort-ai/lightstack/blob/main/LICENSE-BBR).

## Reproducing the artifact

| | |
|---|---|
| Package | `unkernel@0.3.0-261211-8c60aa6` on npm |
| Tarball SHA-256 | `8171889657a74a951d824f1bc9ab8b0347b3f124aa313a3cf4f6acd64ec75a74` |
| `dist/unkernel.wasm` SHA-256 | `462be42ae29e3b0797dbb49fd55bf1a092d8b7f31c4dcd781c42038edd52d61b` |

Upstream's repository describes how to build `unkernel.wasm` from source. To use
a kernel of your own, set `UNKERNEL_WASM` to its path. `build.rs` changes it in
these ways before the translation: custom sections are removed, the import module
`wasi_snapshot_preview1` is renamed, and, without the feature `jit`, the body of the
function `.La64.jit.emit.emitOp` is replaced with `unreachable`. With the feature `smp`,
it applies the patch in the custom section `unkernel.kernel.smp.kwpatch` first. What that makes has the
SHA-256 `39989e29104ca630eeeecc370f903150cbed52e8d14d886deb19db63293f3c49`.
