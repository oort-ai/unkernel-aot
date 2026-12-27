//! Runs a program in an OCI image, like `docker run --rm`:
//!
//! `cargo run --release --example oci -- alpine:3.22 cat /etc/os-release`
//!
//! Without a program, it runs the image's default. Instead of a name, it takes a
//! file that `unkernel-oci` converted. A name is only looked up in its registry the first
//! time. With `--pull` before the image, that happens again.
//!
//! The program has no network, unless `--net` comes before the image: with `all`,
//! or a destination, such as `pypi.org:443`, as often as needed.
//!
//! With `-p 8080:80` before the image, port 8080 of this host's 127.0.0.1 leads to its
//! port 80, and with `-p 0.0.0.0:8080:80`, that of all addresses. `-p 5353:53/udp` is for
//! UDP.
//!
//! It sees no files of the host, unless `-v HOST_DIR:GUEST_DIR` comes before the
//! image, for reading, or `-v HOST_DIR:GUEST_DIR:rw`.
//!
//! What it changes in the image's files is gone at the end, unless `--layer FILE` comes
//! before the image: the next run with the same file goes on from there.
//!
//! The program gets the input of this one. If that and the output are a terminal, the
//! program has one, too, so that `alpine:3.22 sh` is a shell with a prompt. Ctrl-C then goes to
//! the program. `-it`, as Docker has it, is not needed, and does nothing.
//!
//! With `--fixed-addresses` before the image, scripts that start many processes are faster with
//! the feature `jit`, but programs are easier to attack.
//!
//! With `cargo run --features jit`, guest code that runs often is compiled, and with
//! `--features smp`, `--cpus 4` before the image gives it four processors.

mod terminal;

use std::io::{IsTerminal, Read, Write, copy, stderr, stdin};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use unkernel_aot::{Image, Network};

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let usage = "usage: oci [--pull] [--fixed-addresses] [--net all|DESTINATION]... [-p [ADDRESS:]HOST_PORT:GUEST_PORT[/udp]]... \
                 [-v HOST_DIR:GUEST_DIR[:rw]]... [--layer FILE] [--cpus N] IMAGE [ARG]...";
    let (mut all, mut destinations, mut ports, mut shares) = (false, Vec::new(), Vec::new(), Vec::new());
    let (mut layer, mut cpus) = (None, 1);
    let (mut pull, mut fixed) = (false, false);
    let is_option = |a: &String| {
        matches!(
            &**a,
            "--pull"
                | "--fixed-addresses"
                | "--net"
                | "-p"
                | "-v"
                | "--layer"
                | "--cpus"
                | "-i"
                | "-t"
                | "-it"
        )
    };
    while let Some(option) = args.next_if(is_option) {
        match &*option {
            "-i" | "-t" | "-it" => continue,
            "--pull" => {
                pull = true;
                continue;
            }
            "--fixed-addresses" => {
                fixed = true;
                continue;
            }
            _ => {}
        }
        match args.next().ok_or(usage)? {
            a if option == "-v" => shares.push(a),
            a if option == "--layer" => layer = Some(a),
            a if option == "--cpus" => cpus = a.parse()?,
            a if option == "-p" => ports.push(port(&a).ok_or(usage)?),
            a if a == "all" => all = true,
            a => destinations.push(a),
        }
    }
    let network = if all { Network::all() } else { Network::new() };
    let network = destinations.into_iter().fold(network, Network::allow);
    let network = ports.into_iter().fold(network, |n, (host, guest, is_udp)| match is_udp {
        true => n.publish_udp_on(host, guest),
        false => n.publish_on(host, guest),
    });

    let name = args.next().ok_or(usage)?;
    let image = if Path::new(&name).is_file() {
        Image::open(name)?
    } else if pull {
        Image::pull(&name)?
    } else {
        Image::pull_missing(&name)?
    };
    let command = if args.peek().is_some() { image.command_with(args)? } else { image.command()? };
    let command = shares.iter().try_fold(command, |command, share| {
        let (paths, writable) = share.strip_suffix(":rw").map_or((&**share, false), |paths| (paths, true));
        // From the right, because of `C:\`.
        let (host, guest) = paths.rsplit_once(':').ok_or(usage)?;
        Ok::<_, &str>(if writable { command.share_writable(host, guest) } else { command.share(host, guest) })
    })?;
    let mut command = command.fixed_addresses(fixed);
    if let Some(layer) = layer {
        command = command.layer(layer);
    }
    #[cfg(feature = "jit")]
    let command = command.jit(true);
    #[cfg(feature = "smp")]
    let command = command.cpus(cpus);
    #[cfg(not(feature = "smp"))]
    if cpus != 1 {
        return Err("for more than one processor, use `cargo run --features smp`".into());
    }
    let mut command = command.network(network).memory_mib(1024).stdin_piped();
    // Until the end of this function, also if that is an error.
    let raw = if stderr().is_terminal() { terminal::Raw::new() } else { None };
    if raw.is_some() {
        let (cols, rows) = terminal::size();
        command = command.terminal(cols, rows);
        if let Ok(term) = std::env::var("TERM") {
            command = command.env("TERM", term);
        }
    }
    let mut child = command.spawn()?;
    let mut input = child.stdin.take().unwrap();
    let is_terminal = raw.is_some();
    // It ends with the process, at the latest.
    std::thread::spawn(move || {
        if is_terminal {
            terminal::keys(|keys| input.write_all(keys))
        } else {
            copy(&mut stdin(), &mut input).map(|_| ())
        }
    });
    let errors = child.stderr.take();
    let thread = errors.map(|mut errors| std::thread::spawn(move || copy(&mut errors, &mut stderr())));
    // `copy` would keep the last line until it is complete.
    let (mut output, mut buffer) = (child.stdout.take().unwrap(), [0; 1 << 16]);
    std::thread::scope(|scope| {
        let (_running, ended) = channel::<()>();
        let child = &child;
        if is_terminal {
            // Not every system says when it changes.
            scope.spawn(move || {
                let mut last = terminal::size();
                while ended.recv_timeout(Duration::from_millis(250)) == Err(RecvTimeoutError::Timeout) {
                    let size = terminal::size();
                    if size != last {
                        child.resize(size.0, size.1);
                        last = size;
                    }
                }
            });
        }
        loop {
            match output.read(&mut buffer)? {
                0 => return std::io::Result::Ok(()),
                n => terminal::show(&buffer[..n])?,
            }
        }
    })?;
    if let Some(thread) = thread {
        thread.join().unwrap()?;
    }
    Ok(ExitCode::from(child.wait()? as u8))
}

/// `8080:80`, or `192.0.2.1:8080:80`, or `[::1]:8080:80`.
/// Also whether it is one of UDP.
fn port(text: &str) -> Option<(SocketAddr, u16, bool)> {
    let (text, is_udp) = match text.split_once('/') {
        Some((text, protocol @ ("tcp" | "udp"))) => (text, protocol == "udp"),
        Some(_) => return None,
        None => (text, false),
    };
    let (host, guest) = text.rsplit_once(':')?;
    let host = match host.parse::<u16>() {
        Ok(port) => (Ipv4Addr::LOCALHOST, port).into(),
        Err(_) => host.parse().ok()?,
    };
    Some((host, guest.parse().ok()?, is_udp))
}
