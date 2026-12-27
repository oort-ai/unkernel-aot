use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Serialize;
use unkernel_rs::{ExecOptions, Vm, VmConfig};

struct Workload {
    name: &'static str,
    runs: usize,
    cmd: &'static str,
}

const WORKLOADS: &[Workload] = &[
    Workload { name: "boot, run `true`, power off", runs: 20, cmd: "true" },
    Workload {
        name: "200 times /bin/true",
        runs: 5,
        cmd: "i=0; while [ $i -lt 200 ]; do /bin/true; i=$((i+1)); done",
    },
    Workload {
        name: "shell loop, 20k turns",
        runs: 5,
        cmd: "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done",
    },
    Workload {
        name: "awk loop, 20k turns",
        runs: 5,
        cmd: "awk 'BEGIN { for (i = 0; i < 20000; i++) s += i * 2 % 7; print s }'",
    },
    Workload {
        name: "sha256sum of 8 MiB",
        runs: 5,
        cmd: "head -c 8388608 /dev/zero | sha256sum",
    },
    Workload {
        name: "seq | sort -r | gzip",
        runs: 5,
        cmd: "seq 20000 | sort -r | gzip | wc -c",
    },
];

#[derive(Serialize)]
struct BenchEntry {
    name: &'static str,
    runs: usize,
    median_ms: f64,
    best_ms: f64,
}

#[derive(Serialize)]
struct BenchReport {
    r#impl: String,
    results: Vec<BenchEntry>,
}

fn make_config(jit: bool, bundle_file: Option<PathBuf>) -> VmConfig {
    VmConfig {
        memory_mib: 256,
        jit,
        bundle_file,
        ..VmConfig::default()
    }
}

fn run_once(cfg: &VmConfig, cmd: &str) -> Result<Duration, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let vm = Vm::boot(cfg.clone())?;
    let res = vm.exec(&ExecOptions::shell(cmd))?;
    drop(vm);
    let elapsed = started.elapsed();
    if res.exit_code != Some(0) {
        return Err(
            format!("`{cmd}` exited with {:?}: {}", res.exit_code, res.stderr_lossy()).into(),
        );
    }
    Ok(elapsed)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let jit = !args.iter().any(|a| a == "--no-jit");
    let json_out = args.iter().any(|a| a == "--json");
    let bundle_file = args
        .windows(2)
        .find(|w| w[0] == "--bundle")
        .map(|w| PathBuf::from(&w[1]));

    let cfg = make_config(jit, bundle_file);

    // Warmup one boot so Wasmtime disk cache & module load are warm.
    run_once(&cfg, WORKLOADS[0].cmd)?;

    let mut results = Vec::new();
    for w in WORKLOADS {
        let mut times = Vec::with_capacity(w.runs);
        for _ in 0..w.runs {
            times.push(run_once(&cfg, w.cmd)?);
        }
        times.sort();
        let ms = |t: Duration| t.as_secs_f64() * 1e3;
        let median_ms = ms(times[times.len() / 2]);
        let best_ms = ms(times[0]);
        if !json_out {
            println!("{:30} median {:8.1} ms, best {:8.1} ms", w.name, median_ms, best_ms);
        }
        results.push(BenchEntry { name: w.name, runs: w.runs, median_ms, best_ms });
    }

    if json_out {
        let report = BenchReport {
            r#impl: if jit {
                "unkernel-rs (Wasmtime, JIT)".into()
            } else {
                "unkernel-rs (Wasmtime, interp)".into()
            },
            results,
        };
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(())
}
