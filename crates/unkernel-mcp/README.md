# unkernel-mcp

A standalone **Model Context Protocol (MCP)** server CLI that gives AI agents (Claude Code, Cursor, Codex, Antigravity, etc.) an isolated, rootless Linux sandbox powered by [`unkernel-aot`](../unkernel-aot).

No Docker, no KVM, no daemon, and no WebAssembly engine required.

## Build & Run

From the repository root:

```bash
cargo xtask fetch
cargo build --release -p unkernel-mcp
```

Optional features:
- `--features jit` or `--features jit-direct`: enables the `--jit` flag for faster guest compute (keep off for untrusted workloads).
- `--features smp`: enables `--cpus <N>` for multi-processor guests.
- `--no-default-features`: builds without OCI registry pulling (`pull`), requiring no C compiler.

## MCP Client Configuration

`unkernel-mcp` speaks MCP JSON-RPC 2.0 over `stdio` by default. Add it to your MCP client's `mcpServers` config:

```json
{
  "mcpServers": {
    "unkernel": {
      "command": "/path/to/unkernel-mcp",
      "args": [
        "--image", "python:3.13-slim",
        "--memory", "512",
        "--timeout", "30",
        "-v", "./workspace:/workspace:rw"
      ]
    }
  }
}
```

Omit `--image` to boot the bundled BusyBox initramfs directly (~40 ms cold boot).

## CLI Options & Security Defaults

All host privileges are granted explicitly via CLI flags by the user—the agent cannot self-escalate them through tool arguments:

| Flag | Default | Description |
|---|---|---|
| `--image <REF\|PATH>` | bundled BusyBox | Default `linux/arm64` OCI image or local converted EROFS file |
| `--pull` | off | Always re-check the registry when resolving image tags |
| `--net <none\|all>` | `none` | Network access (`none` = air-gapped, `all` = host-reachable outbound) |
| `--allow <HOST[:PORT]>` | none | Allowlist a specific outbound destination (repeatable) |
| `-v, --volume <H:G[:ro\|rw]>` | none | Mount host directory `H` at guest path `G` (`ro` by default; repeatable) |
| `--memory <MiB>` | `256` | Guest RAM limit in MiB |
| `--timeout <SECS>` | `30` | Default per-command timeout in seconds |
| `--cpus <N>` | `1` | Guest vCPU count (`>1` requires `--features smp`) |
| `--max-output <BYTES>` | `4194304` | Maximum stdout/stderr bytes captured per command |
| `--layer <PATH>` | none | Persistent ext4 overlay file (requires `--image`) |
| `--jit` | off | Enable guest JIT (requires `--features jit` or `jit-direct`) |
| `--fixed-addresses` | off | Disable guest ASLR for faster repeated runs under JIT |

## MCP Tools

| Tool | Description |
|---|---|
| `exec` | Run a one-shot command in a fresh Linux sandbox (`command`, optional `args`, `image`, `cwd`, `env`, `stdin`, `timeout_ms`) |
| `session_create` | Boot a persistent Linux session whose filesystem, env, and cwd survive across calls |
| `session_exec` | Execute a command inside an existing session (with per-call timeout) |
| `session_close` | Stop and destroy a live session |
| `session_list` | List active session IDs |
| `session_snapshot` | Capture an in-memory snapshot of an idle session |
| `session_restore` | Restore a snapshot into a new independent session in milliseconds |
| `read_file` | Read a UTF-8 file from a session (or ephemeral sandbox) |
| `write_file` | Write a UTF-8 file inside a session (creating parent directories as needed) |
| `list_files` | List directory entries inside a session (or ephemeral sandbox) |
