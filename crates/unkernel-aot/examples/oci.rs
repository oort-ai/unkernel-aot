//! Runs a program in an OCI image, like `docker run --rm`:
//!
//! `cargo run --release --example oci -- alpine:3.22 cat /etc/os-release`
//!
//! Without a program, it runs the image's default. Instead of a name, it takes a
//! file that `unkernel-oci` converted.
//!
//! The program has no network, unless `--net` comes before the image: with `all`,
//! or a destination, such as `pypi.org:443`, as often as needed.
//!
//! It sees no files of the host, unless `-v HOST_DIR:GUEST_DIR` comes before the
//! image, for reading, or `-v HOST_DIR:GUEST_DIR:rw`.
//!
//! With `cargo run --features jit`, guest code that runs often is compiled.

use std::io::{copy, stderr, stdout};
use std::path::Path;
use std::process::ExitCode;

use unkernel_aot::{Image, Network};

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let usage = "usage: oci [--net all|DESTINATION]... [-v HOST_DIR:GUEST_DIR[:rw]]... IMAGE [ARG]...";
    let (mut all, mut destinations, mut shares) = (false, Vec::new(), Vec::new());
    while let Some(option) = args.next_if(|a| a == "--net" || a == "-v") {
        match args.next().ok_or(usage)? {
            a if option == "-v" => shares.push(a),
            a if a == "all" => all = true,
            a => destinations.push(a),
        }
    }
    let network = if all { Network::all() } else { Network::new() };
    let network = destinations.into_iter().fold(network, Network::allow);

    let name = args.next().ok_or(usage)?;
    let image = if Path::new(&name).is_file() { Image::open(name)? } else { Image::pull(&name)? };
    let command = if args.peek().is_some() { image.command_with(args)? } else { image.command()? };
    let command = shares.iter().try_fold(command, |command, share| {
        let (paths, writable) = share.strip_suffix(":rw").map_or((&**share, false), |paths| (paths, true));
        // From the right, because of `C:\`.
        let (host, guest) = paths.rsplit_once(':').ok_or(usage)?;
        Ok::<_, &str>(if writable { command.share_writable(host, guest) } else { command.share(host, guest) })
    })?;
    #[cfg(feature = "jit")]
    let command = command.jit(true);
    let mut child = command.network(network).memory_mib(1024).spawn()?;
    let mut errors = child.stderr.take().unwrap();
    let thread = std::thread::spawn(move || copy(&mut errors, &mut stderr()));
    copy(&mut child.stdout.take().unwrap(), &mut stdout())?;
    thread.join().unwrap()?;
    Ok(ExitCode::from(child.wait()? as u8))
}
