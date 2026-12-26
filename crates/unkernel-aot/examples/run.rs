//! Runs a program of the bundled busybox: `cargo run --release --example run -- uname -a`
//!
//! With `-i` first, the program gets this process's standard input.

use std::io::{copy, stderr, stdin, stdout};
use std::process::ExitCode;

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let interactive = args.next_if(|a| a == "-i").is_some();
    let program = args.next().ok_or("usage: run [-i] PROGRAM [ARG]...")?;
    let mut command = unkernel_aot::Command::new(program).args(args);
    if interactive {
        command = command.stdin_piped();
    }
    let mut child = command.spawn()?;
    if let Some(mut to) = child.stdin.take() {
        // Not joined: it may be waiting for input when the program ends.
        std::thread::spawn(move || copy(&mut stdin(), &mut to));
    }
    let mut errors = child.stderr.take().unwrap();
    let thread = std::thread::spawn(move || copy(&mut errors, &mut stderr()));
    copy(&mut child.stdout.take().unwrap(), &mut stdout())?;
    thread.join().unwrap()?;
    Ok(ExitCode::from(child.wait()? as u8))
}
