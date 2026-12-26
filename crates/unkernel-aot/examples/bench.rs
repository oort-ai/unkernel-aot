//! Times boots and guest computation: `cargo run --release --example bench`
//!
//! With `--features jit`, also with guest code compiled.

use std::time::{Duration, Instant};

use unkernel_aot::Command;

fn main() -> Result<(), unkernel_aot::Error> {
    measure("boot, run `true`, power off", 20, &Command::new("true"))?;
    let sh = |script: &str| Command::new("sh").arg("-c").arg(script);
    measure("200 times /bin/true", 5, &sh("i=0; while [ $i -lt 200 ]; do /bin/true; i=$((i+1)); done"))?;
    measure("shell loop, 20k turns", 5, &sh("i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done"))?;
    measure(
        "awk loop, 20k turns",
        5,
        &sh("awk 'BEGIN { for (i = 0; i < 20000; i++) s += i * 2 % 7; print s }'"),
    )?;
    measure("sha256sum of 8 MiB", 5, &sh("head -c 8388608 /dev/zero | sha256sum"))?;
    measure("seq | sort -r | gzip", 5, &sh("seq 20000 | sort -r | gzip | wc -c"))?;
    Ok(())
}

fn measure(what: &str, runs: usize, command: &Command) -> Result<(), unkernel_aot::Error> {
    time(what, runs, command)?;
    #[cfg(feature = "jit")]
    time("  compiled", runs, &command.clone().jit(true))?;
    Ok(())
}

/// Every time includes a boot.
fn time(what: &str, runs: usize, command: &Command) -> Result<(), unkernel_aot::Error> {
    let mut times = Vec::new();
    for _ in 0..runs {
        let started = Instant::now();
        let out = command.output()?;
        times.push(started.elapsed());
        assert!(out.success(), "{what}: {out:?}");
    }
    times.sort();
    let ms = |t: Duration| t.as_secs_f64() * 1e3;
    println!("{what:30} median {:8.1} ms, best {:8.1} ms", ms(times[runs / 2]), ms(times[0]));
    Ok(())
}
