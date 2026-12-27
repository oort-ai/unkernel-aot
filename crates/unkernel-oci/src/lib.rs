//! Turns `linux/arm64` OCI and Docker images into single files that
//! `unkernel-aot` boots.
//!
//! ```no_run
//! # #[cfg(feature = "registry")] {
//! let image = unkernel_oci::Registry::new().image("alpine:3.22")?;
//! image.write_to("alpine.img")?;
//! # }
//! # Ok::<(), unkernel_oci::Error>(())
//! ```
//!
//! The file is an EROFS file system with the image's configuration behind it.
//! There is no daemon, no root and no unpacking on the host's file system: the
//! layers are applied to a tree in memory while the contents of files stream
//! into the output.
//!
//! This crate does not contain the kernel, so a build script can use it to make
//! an image that the program then embeds.

mod cache;
#[cfg(feature = "registry")]
mod docker;
mod erofs;
mod file;
mod layer;
mod local;
mod manifest;
#[cfg(feature = "registry")]
mod registry;
mod tar;
mod tree;

pub use cache::prune;
pub use file::{Config, read_trailer};
pub use manifest::Image;
#[cfg(feature = "registry")]
pub use registry::{Registry, cached};

/// Why an image could not be read, or converted.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(std::io::Error),
    /// The image is malformed, or uses something unsupported.
    Image(String),
    /// The image is not for `linux/arm64`, the only platform the guest runs.
    Platform(String),
    /// The registry could not be reached, or refused.
    Registry(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Image(why) | Error::Registry(why) => f.write_str(why),
            Error::Platform(has) => write!(f, "the image is not for linux/arm64, but for {has}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
