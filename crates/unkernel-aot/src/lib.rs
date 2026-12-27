//! In-process Linux machines: a real Linux kernel, compiled into your binary.
//!
//! The kernel is [unkernel](https://github.com/pithings/unkernel), Linux for
//! `arch/wasm` with an AArch64 user-space emulator, transpiled ahead of time to
//! Rust. There is no WebAssembly engine, no hypervisor and no root at run time.
//!
//! Run a program and collect what it wrote:
//!
//! ```no_run
//! let out = unkernel_aot::Command::new("uname").arg("-m").output()?;
//! assert_eq!(out.stdout, b"aarch64\n");
//! # Ok::<(), unkernel_aot::Error>(())
//! ```
//!
//! Programs come from the bundled busybox, or from an OCI [`Image`]:
//!
//! ```no_run
//! # #[cfg(feature = "pull")] {
//! let python = unkernel_aot::Image::pull_missing("python:3.13-slim")?;
//! let out = python.command_with(["python", "-c", "print(6 * 7)"])?.output()?;
//! assert_eq!(out.stdout, b"42\n");
//! # }
//! # Ok::<(), unkernel_aot::Error>(())
//! ```
//!
//! Or drive the machine's console with [`Machine`].
//!
//! Booting takes a moment, and so does starting the program. A [`Snapshot`] of a
//! program that is ready can be restored as often as you like:
//!
//! ```no_run
//! # use std::io::Read;
//! use unkernel_aot::Command;
//!
//! let script = "echo ready; read name; echo Hello, $name";
//! let mut child = Command::new("sh").args(["-c", script]).stdin_piped().spawn()?;
//! child.stdout.as_mut().unwrap().read_exact(&mut [0; 6])?;
//! let ready = child.snapshot()?;
//!
//! let out = Command::restore(&ready).stdin("you\n").output()?;
//! assert_eq!(out.stdout, b"Hello, you\n");
//! # Ok::<(), unkernel_aot::Error>(())
//! ```
//!
//! # What the guest can reach
//!
//! Nothing it was not given. It has its own memory, clocks, random numbers, a
//! console, and the [`BlockDevice`]s you attach. It has no access to host files,
//! except for directories that you [share](Command::share), and no network device,
//! unless you allow destinations, or [publish](Network::publish) a port, with
//! [`Network`].
//!
//! # Licence
//!
//! This crate is MIT OR Apache-2.0, but a binary that links it contains Linux,
//! which is GPL-2.0-only. See `THIRD-PARTY.md` in the repository.

mod child;
mod command;
mod cpio;
mod disk;
mod ext4;
mod fiber;
mod host;
mod image;
#[cfg(feature = "jit")]
mod jit;
mod layer;
mod machine;
mod net;
#[cfg(feature = "jit")]
mod profile;
mod share;
mod shm;
mod snapshot;
mod sparse;
mod terminal;
mod vsock;

pub use child::{Child, ChildOutput, ChildStdin};
pub use command::{Command, Output};
pub use disk::{BlockDevice, FileDisk, MemDisk};
pub use image::Image;
pub use layer::Layer;
pub use machine::{Exit, Machine, MachineBuilder};
pub use net::Network;
#[cfg(feature = "jit")]
pub use profile::JitProfile;
pub use shm::{Shm, ShmFile};
pub use snapshot::Snapshot;
pub use unkernel_oci;

/// Why a machine could not be started, or a [`Command`] gave no output.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The configuration cannot work.
    Config(String),
    /// The host refused a resource (a thread, or a port that is taken), or a file could
    /// not be read.
    Io(std::io::Error),
    /// An image could not be pulled, converted or opened.
    Image(unkernel_oci::Error),
    /// The command did not finish in the time it was given.
    TimedOut,
    /// The command wrote more than [`Command::max_output`] allows.
    TooMuchOutput,
    /// The machine could not be saved, for this reason. It goes on.
    Snapshot(String),
    /// The machine ended before the command reported a result.
    Machine {
        exit: Exit,
        /// The end of what the machine wrote to its console.
        console: String,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Config(why) => f.write_str(why),
            Error::Io(e) => e.fmt(f),
            Error::Image(e) => e.fmt(f),
            Error::TimedOut => f.write_str("the command timed out"),
            Error::TooMuchOutput => f.write_str("the command wrote more output than is allowed"),
            Error::Snapshot(why) => write!(f, "no snapshot was made: {why}"),
            Error::Machine { exit, console } => {
                write!(f, "the machine ended without a result ({exit})")?;
                if !console.is_empty() {
                    write!(f, "; its console ends with:\n{console}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Image(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<unkernel_oci::Error> for Error {
    fn from(e: unkernel_oci::Error) -> Self {
        Error::Image(e)
    }
}
