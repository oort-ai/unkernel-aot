//! Runs a program in an OCI image, like `docker run --rm`:
//!
//! `cargo run --release --example oci -- alpine:3.22 cat /etc/os-release`
//!
//! Without a program, it runs the image's default. Instead of a name, it takes a
//! file that `unkernel-oci` converted.

use std::io::{copy, stderr, stdout};
use std::path::Path;
use std::process::ExitCode;

use unkernel_aot::Image;

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let name = args.next().ok_or("usage: oci IMAGE [ARG]...")?;
    let image = if Path::new(&name).is_file() { Image::open(name)? } else { Image::pull(&name)? };
    let command = if args.peek().is_some() { image.command_with(args)? } else { image.command()? };
    let mut child = command.memory_mib(1024).spawn()?;
    let mut errors = child.stderr.take().unwrap();
    let thread = std::thread::spawn(move || copy(&mut errors, &mut stderr()));
    copy(&mut child.stdout.take().unwrap(), &mut stdout())?;
    thread.join().unwrap()?;
    Ok(ExitCode::from(child.wait()? as u8))
}
