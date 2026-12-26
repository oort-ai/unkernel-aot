//! Runs a program in an OCI image, like `docker run --rm`:
//!
//! `cargo run --release --example oci -- alpine:3.22 cat /etc/os-release`
//!
//! Without a program, it runs the image's default. Instead of a name, it takes a
//! file that `unkernel-oci` converted.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use unkernel_aot::Image;

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let name = args.next().ok_or("usage: oci IMAGE [ARG]...")?;
    let image = if Path::new(&name).is_file() { Image::open(name)? } else { Image::pull(&name)? };
    let command = if args.peek().is_some() { image.command_with(args)? } else { image.command()? };
    let out = command.memory_mib(1024).output()?;
    std::io::stdout().write_all(&out.stdout)?;
    std::io::stderr().write_all(&out.stderr)?;
    Ok(ExitCode::from(out.code as u8))
}
