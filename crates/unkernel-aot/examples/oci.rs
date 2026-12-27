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
//! With `-p 8080:80` before the image, port 8080 of this host's 127.0.0.1 leads to its
//! port 80, and with `-p 0.0.0.0:8080:80`, that of all addresses.
//!
//! It sees no files of the host, unless `-v HOST_DIR:GUEST_DIR` comes before the
//! image, for reading, or `-v HOST_DIR:GUEST_DIR:rw`.
//!
//! The program gets the input of this one. It has no terminal, so a shell shows a prompt
//! only if it is told to: `alpine:3.22 sh -i`.
//!
//! With `cargo run --features jit`, guest code that runs often is compiled, and with
//! `--features smp`, `--cpus 4` before the image gives it four processors.

use std::io::{Read, Write, copy, stderr, stdin, stdout};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;

use unkernel_aot::{Image, Network};

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let usage = "usage: oci [--net all|DESTINATION]... [-p [ADDRESS:]HOST_PORT:GUEST_PORT]... \
                 [-v HOST_DIR:GUEST_DIR[:rw]]... [--cpus N] IMAGE [ARG]...";
    let (mut all, mut destinations, mut ports, mut shares) = (false, Vec::new(), Vec::new(), Vec::new());
    let mut cpus = 1;
    while let Some(option) = args.next_if(|a| matches!(&**a, "--net" | "-p" | "-v" | "--cpus")) {
        match args.next().ok_or(usage)? {
            a if option == "-v" => shares.push(a),
            a if option == "--cpus" => cpus = a.parse()?,
            a if option == "-p" => ports.push(port(&a).ok_or(usage)?),
            a if a == "all" => all = true,
            a => destinations.push(a),
        }
    }
    let network = if all { Network::all() } else { Network::new() };
    let network = destinations.into_iter().fold(network, Network::allow);
    let network = ports.into_iter().fold(network, |n, (host, guest)| n.publish_on(host, guest));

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
    #[cfg(feature = "smp")]
    let command = command.cpus(cpus);
    #[cfg(not(feature = "smp"))]
    if cpus != 1 {
        return Err("for more than one processor, use `cargo run --features smp`".into());
    }
    let mut child = command.network(network).memory_mib(1024).stdin_piped().spawn()?;
    let mut input = child.stdin.take().unwrap();
    // It ends with the process, at the latest.
    std::thread::spawn(move || copy(&mut stdin(), &mut input));
    let mut errors = child.stderr.take().unwrap();
    let thread = std::thread::spawn(move || copy(&mut errors, &mut stderr()));
    // `copy` would keep the last line until it is complete.
    let (mut output, mut buffer) = (child.stdout.take().unwrap(), [0; 1 << 16]);
    loop {
        match output.read(&mut buffer)? {
            0 => break,
            n => stdout().write_all(&buffer[..n])?,
        }
        stdout().flush()?;
    }
    thread.join().unwrap()?;
    Ok(ExitCode::from(child.wait()? as u8))
}

/// `8080:80`, or `192.0.2.1:8080:80`, or `[::1]:8080:80`.
fn port(text: &str) -> Option<(SocketAddr, u16)> {
    let (host, guest) = text.rsplit_once(':')?;
    let host = match host.parse::<u16>() {
        Ok(port) => (Ipv4Addr::LOCALHOST, port).into(),
        Err(_) => host.parse().ok()?,
    };
    Some((host, guest.parse().ok()?))
}
