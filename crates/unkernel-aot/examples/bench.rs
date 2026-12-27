//! Times boots and guest computation: `cargo run --release --example bench`
//!
//! With `--features jit`, also with guest code compiled.
//! Pass `--json` to emit machine-readable JSON for `benchmarks/run.py`,
//! optionally with `--only-interp` or `--only-jit` and `--label <name>`.

use std::time::{Duration, Instant};

use unkernel_aot::Command;

struct Workload {
    name: &'static str,
    runs: usize,
    command: Command,
}

fn workloads() -> Vec<Workload> {
    let sh = |script: &str| Command::new("sh").arg("-c").arg(script);
    vec![
        Workload { name: "boot, run `true`, power off", runs: 20, command: Command::new("true") },
        Workload {
            name: "200 times /bin/true",
            runs: 5,
            command: sh("i=0; while [ $i -lt 200 ]; do /bin/true; i=$((i+1)); done"),
        },
        Workload {
            name: "shell loop, 20k turns",
            runs: 5,
            command: sh("i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done"),
        },
        Workload {
            name: "awk loop, 20k turns",
            runs: 5,
            command: sh("awk 'BEGIN { for (i = 0; i < 20000; i++) s += i * 2 % 7; print s }'"),
        },
        Workload {
            name: "sha256sum of 8 MiB",
            runs: 5,
            command: sh("head -c 8388608 /dev/zero | sha256sum"),
        },
        Workload { name: "seq | sort -r | gzip", runs: 5, command: sh("seq 20000 | sort -r | gzip | wc -c") },
    ]
}

fn main() -> Result<(), unkernel_aot::Error> {
    let args: Vec<String> = std::env::args().collect();
    let json = args.iter().any(|a| a == "--json");
    let only_interp = args.iter().any(|a| a == "--only-interp");
    let only_jit = args.iter().any(|a| a == "--only-jit");
    let label = args.windows(2).find(|w| w[0] == "--label").map(|w| w[1].clone());

    let workloads = workloads();

    if json {
        #[cfg(feature = "jit")]
        let use_jit = only_jit || !only_interp;
        #[cfg(not(feature = "jit"))]
        let use_jit = false;
        let _ = (only_interp, only_jit);

        // Warmup one boot.
        let warm = {
            #[cfg(feature = "jit")]
            if use_jit {
                Command::new("true").jit(true)
            } else {
                Command::new("true")
            }
            #[cfg(not(feature = "jit"))]
            Command::new("true")
        };
        let out = warm.output()?;
        assert!(out.success(), "warmup: {out:?}");

        let mut entries = Vec::with_capacity(workloads.len());
        for w in &workloads {
            let cmd = {
                #[cfg(feature = "jit")]
                if use_jit {
                    w.command.clone().jit(true)
                } else {
                    w.command.clone()
                }
                #[cfg(not(feature = "jit"))]
                w.command.clone()
            };
            let (median_ms, best_ms) = run_times(w.name, w.runs, &cmd)?;
            entries.push(serde_json::json!({
                "name": w.name,
                "runs": w.runs,
                "median_ms": median_ms,
                "best_ms": best_ms,
            }));
        }

        let default_label = if cfg!(feature = "jit-direct") && use_jit {
            "unkernel-aot (jit-direct)"
        } else if cfg!(feature = "jit") && use_jit {
            "unkernel-aot (jit)"
        } else {
            "unkernel-aot (interp)"
        };
        let report = serde_json::json!({
            "impl": label.as_deref().unwrap_or(default_label),
            "results": entries,
        });
        println!("{report}");
        return Ok(());
    }

    for w in &workloads {
        if !only_jit {
            time(w.name, w.runs, &w.command)?;
        }
        #[cfg(feature = "jit")]
        if !only_interp {
            time("  compiled", w.runs, &w.command.clone().jit(true))?;
        }
    }
    Ok(())
}

/// Every time includes a boot.
fn time(what: &str, runs: usize, command: &Command) -> Result<(), unkernel_aot::Error> {
    let (median, best) = run_times(what, runs, command)?;
    println!("{what:30} median {median:8.1} ms, best {best:8.1} ms");
    Ok(())
}

fn run_times(what: &str, runs: usize, command: &Command) -> Result<(f64, f64), unkernel_aot::Error> {
    let mut times = Vec::with_capacity(runs);
    for _ in 0..runs {
        let started = Instant::now();
        let out = command.output()?;
        times.push(started.elapsed());
        assert!(out.success(), "{what}: {out:?}");
    }
    times.sort();
    let ms = |t: Duration| t.as_secs_f64() * 1e3;
    Ok((ms(times[runs / 2]), ms(times[0])))
}
