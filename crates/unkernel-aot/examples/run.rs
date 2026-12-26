//! Runs a program of the bundled busybox: `cargo run --release --example run -- uname -a`
//!
//! With `-i` first, the program gets this process's standard input, read to its end.

use std::io::{Read, Write};
use std::process::ExitCode;

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let mut stdin = Vec::new();
    let interactive = args.next_if(|a| a == "-i").is_some();
    let program = args.next().ok_or("usage: run [-i] PROGRAM [ARG]...")?;
    if interactive {
        std::io::stdin().read_to_end(&mut stdin)?;
    }
    let out = unkernel_aot::Command::new(program).args(args).stdin(stdin).output()?;
    std::io::stdout().write_all(&out.stdout)?;
    std::io::stderr().write_all(&out.stderr)?;
    Ok(ExitCode::from(out.code as u8))
}
