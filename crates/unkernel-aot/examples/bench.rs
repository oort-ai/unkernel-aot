//! Times boots and guest computation: `cargo run --release --example bench`

use std::time::{Duration, Instant};

use unkernel_aot::Command;

fn main() -> Result<(), unkernel_aot::Error> {
    measure("boot, run `true`, power off", 20, &Command::new("true"))?;
    let sh = |script: &str| Command::new("sh").arg("-c").arg(script);
    measure("100 fork + exec", 5, &sh("i=0; while [ $i -lt 100 ]; do /bin/true; i=$((i+1)); done"))?;
    measure("shell loop, 20k turns", 5, &sh("i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done"))?;
    measure("sha256sum of 1 MiB", 5, &sh("head -c 1048576 /dev/zero | sha256sum"))?;
    Ok(())
}

/// Every time includes a boot.
fn measure(what: &str, runs: usize, command: &Command) -> Result<(), unkernel_aot::Error> {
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
