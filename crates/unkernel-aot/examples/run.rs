//! Runs a program of the bundled busybox: `cargo run --release --example run -- uname -a`

use std::io::{IsTerminal, Read, Write};
use std::process::ExitCode;

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let program = args.next().ok_or("usage: run PROGRAM [ARG]...")?;
    let mut stdin = Vec::new();
    if !std::io::stdin().is_terminal() {
        std::io::stdin().read_to_end(&mut stdin)?;
    }
    let out = unkernel_aot::Command::new(program).args(args).stdin(stdin).output()?;
    std::io::stdout().write_all(&out.stdout)?;
    std::io::stderr().write_all(&out.stderr)?;
    Ok(ExitCode::from(out.code as u8))
}
