#!/usr/bin/env python3
"""Run cross-implementation benchmarks for unkernel-aot, official unkernel (Node.js),
unkernel-rs (Wasmtime), and go-linux (pure Go).

Usage:
    python3 benchmarks/run.py
    python3 benchmarks/run.py --only aot,js,rs,go
    python3 benchmarks/run.py --skip-build
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "benchmarks"


def run(cmd: list[str], cwd: Path = ROOT, capture: bool = False) -> str:
    print(f"+ {' '.join(cmd)}", file=sys.stderr, flush=True)
    if capture:
        res = subprocess.run(cmd, cwd=cwd, check=True, text=True, stdout=subprocess.PIPE)
        return res.stdout
    subprocess.run(cmd, cwd=cwd, check=True)
    return ""


def parse_last_json(stdout: str) -> dict:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            return json.loads(line)
    raise RuntimeError(f"no JSON object found in output:\n{stdout}")


def cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def cmd_version(cmd: list[str]) -> str:
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
        return out.splitlines()[0].strip()
    except Exception:
        return "unknown"


def env_info() -> dict:
    return {
        "date": datetime.date.today().isoformat(),
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu": cpu_model(),
        "cpus": os.cpu_count(),
        "rustc": cmd_version(["rustc", "--version"]),
        "node": cmd_version(["node", "--version"]),
        "go": cmd_version(["go", "version"]),
    }


def cargo_target_dir(cwd: Path) -> Path:
    out = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=cwd,
        text=True,
    )
    return Path(json.loads(out)["target_directory"])


def bench_aot(skip_build: bool) -> list[dict]:
    reports = []
    target_dir = cargo_target_dir(ROOT)
    bench_bin = target_dir / "release/examples/bench"

    if not skip_build:
        run(["cargo", "xtask", "fetch"])
        run(["cargo", "build", "--release", "-p", "unkernel-aot", "--example", "bench"])
    out = run([str(bench_bin), "--json", "--only-interp"], capture=True)
    reports.append(parse_last_json(out))

    if not skip_build:
        run(
            [
                "cargo",
                "build",
                "--release",
                "-p",
                "unkernel-aot",
                "--features",
                "jit",
                "--example",
                "bench",
            ]
        )
    out = run([str(bench_bin), "--json", "--only-jit"], capture=True)
    reports.append(parse_last_json(out))

    if not skip_build:
        run(
            [
                "cargo",
                "build",
                "--release",
                "-p",
                "unkernel-aot",
                "--features",
                "jit-direct",
                "--example",
                "bench",
            ]
        )
    out = run([str(bench_bin), "--json", "--only-jit"], capture=True)
    reports.append(parse_last_json(out))
    return reports


def bench_js(skip_build: bool) -> list[dict]:
    js_dir = BENCH_DIR / "unkernel-js"
    if not skip_build and not (js_dir / "node_modules").exists():
        run(["npm", "install", "--no-audit", "--no-fund"], cwd=js_dir)
    reports = []
    for extra in (["--no-jit"], []):
        out = run(["node", str(js_dir / "bench.mjs"), "--json", *extra], cwd=js_dir, capture=True)
        reports.append(parse_last_json(out))
    return reports


def bench_rs(skip_build: bool) -> list[dict]:
    rs_dir = BENCH_DIR / "unkernel-rs"
    if not skip_build:
        run(["cargo", "build", "--release"], cwd=rs_dir)
    bin_path = cargo_target_dir(rs_dir) / "release/unkernel-bench-rs"
    reports = []
    for extra in (["--no-jit"], []):
        out = run([str(bin_path), "--json", *extra], cwd=rs_dir, capture=True)
        reports.append(parse_last_json(out))
    return reports


def bench_go(skip_build: bool) -> list[dict]:
    go_dir = BENCH_DIR / "go-linux"
    bin_path = go_dir / "bench-go"
    if not skip_build:
        run(["go", "build", "-o", str(bin_path), "."], cwd=go_dir)
    reports = []
    for mode in ("none", "basicblock"):
        out = run([str(bin_path), f"-jit={mode}", "-json"], cwd=go_dir, capture=True)
        reports.append(parse_last_json(out))
    return reports


def format_markdown(reports: list[dict]) -> str:
    if not reports:
        return ""
    workloads = [r["name"] for r in reports[0]["results"]]
    headers = ["Workload"] + [rep["impl"] for rep in reports]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] + ["---:"] * len(reports)) + " |",
    ]
    for w in workloads:
        row = [w.replace("|", r"\|")]
        for rep in reports:
            match = next((e for e in rep["results"] if e["name"] == w), None)
            if match is None:
                row.append("—")
            else:
                row.append(f"{match['median_ms']:.1f} ms")
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--only",
        default="aot,js,rs,go",
        help="Comma-separated list of targets: aot, js, rs, go (default: all)",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip compiling/installing benchmark targets",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=BENCH_DIR / "results.json",
        help="Path to write JSON results (default: benchmarks/results.json)",
    )
    args = parser.parse_args()
    targets = [t.strip() for t in args.only.split(",") if t.strip()]

    dispatch = {
        "aot": bench_aot,
        "js": bench_js,
        "rs": bench_rs,
        "go": bench_go,
    }
    reports: list[dict] = []
    for t in targets:
        if t not in dispatch:
            raise SystemExit(f"unknown target {t!r}; expected one of {list(dispatch)}")
        reports.extend(dispatch[t](args.skip_build))

    payload = {"env": env_info(), "reports": reports}
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(format_markdown(reports))


if __name__ == "__main__":
    main()
