//! Converted OCI images, as root file systems.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "pull")]
use std::time::Duration;

use unkernel_oci::{Config, read_trailer};

use crate::{BlockDevice, Command, Error};

/// The root file system of an OCI or Docker image, and how to run it.
///
/// Images are converted to one file each, by the crate `unkernel-oci`, from a
/// registry or from the host. Machines read that file as they need it, and write
/// to memory of their own, so any number can use it at the same time.
#[derive(Clone)]
pub struct Image {
    data: Data,
    /// Of the file system. The configuration comes after it.
    size: u64,
    config: Arc<Config>,
}

#[derive(Clone)]
enum Data {
    File(Arc<File>),
    Static(&'static [u8]),
}

impl Image {
    /// Opens a converted image.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let mut file = File::open(path)?;
        let (config, size) = read_trailer(&mut file)?;
        Ok(Self { data: Data::File(Arc::new(file)), size, config: Arc::new(config) })
    }

    /// A converted image that is part of the program, by `include_bytes!`.
    pub fn embedded(bytes: &'static [u8]) -> Result<Self, Error> {
        let (config, size) = read_trailer(&mut io::Cursor::new(bytes))?;
        Ok(Self { data: Data::Static(bytes), size, config: Arc::new(config) })
    }

    /// Pulls an image such as `alpine:3.22` from its registry, without a login.
    /// It must be public and for `linux/arm64`. For others, there is
    /// [`pull_with`](Self::pull_with).
    ///
    /// This asks the registry each time what the name stands for, but fetches and
    /// converts each image only once. The results are kept in the user's cache
    /// directory, below `unkernel-aot`, or in `$UNKERNEL_CACHE`, until you
    /// [`prune`](Self::prune) them.
    ///
    /// For more control, use `unkernel_oci` and [`open`](Self::open).
    #[cfg(feature = "pull")]
    pub fn pull(reference: &str) -> Result<Self, Error> {
        Self::pull_with(&unkernel_oci::Registry::new(), reference)
    }

    /// Like [`pull`](Self::pull), with a login: your own, or what `docker login` has saved.
    ///
    /// ```no_run
    /// use unkernel_aot::{Image, unkernel_oci::Registry};
    ///
    /// let registry = Registry::new().docker_credentials();
    /// let image = Image::pull_with(&registry, "ghcr.io/me/private:1")?;
    /// # Ok::<(), unkernel_aot::Error>(())
    /// ```
    #[cfg(feature = "pull")]
    pub fn pull_with(registry: &unkernel_oci::Registry, reference: &str) -> Result<Self, Error> {
        Self::open(registry.image(reference)?.cached_in(cache_dir()?)?)
    }

    /// Like [`pull`](Self::pull), but if the name was pulled before, by any program of this
    /// user, this takes what it stood for then. That needs no network, and saves the time to
    /// ask, which is often longer than what the program takes. If the name has moved on in
    /// the registry, only `pull` notices.
    #[cfg(feature = "pull")]
    pub fn pull_missing(reference: &str) -> Result<Self, Error> {
        Self::pull_missing_with(&unkernel_oci::Registry::new(), reference)
    }

    /// Like [`pull_missing`](Self::pull_missing), with a login. That is not needed, or
    /// checked, for an image that is there.
    #[cfg(feature = "pull")]
    pub fn pull_missing_with(registry: &unkernel_oci::Registry, reference: &str) -> Result<Self, Error> {
        match unkernel_oci::cached(reference, cache_dir()?)? {
            Some(path) => Self::open(path),
            None => Self::pull_with(registry, reference),
        }
    }

    /// Deletes the images in the cache that were not used for at least `unused_for`, by
    /// any program of this user, or all of them with [`Duration::ZERO`]. Returns how many
    /// bytes that were. Machines that use such an image go on.
    #[cfg(feature = "pull")]
    pub fn prune(unused_for: Duration) -> Result<u64, Error> {
        Ok(unkernel_oci::prune(cache_dir()?, unused_for)?)
    }

    /// How the image wants to be run.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Runs what the image runs by default: its entry point, with its default
    /// arguments. Like `docker run IMAGE`.
    pub fn command(&self) -> Result<Command, Error> {
        self.command_with(self.config.cmd.iter().cloned())
    }

    /// Runs the entry point with other arguments. If the image has none, the
    /// first argument is the program. Like `docker run IMAGE ARGS`.
    pub fn command_with<S: Into<String>>(&self, args: impl IntoIterator<Item = S>) -> Result<Command, Error> {
        let mut words = self.config.entrypoint.iter().cloned().chain(args.into_iter().map(Into::into));
        let program = words.next().ok_or_else(|| Error::Config("the image has no default command".into()))?;
        Ok(self.program(program).args(words))
    }

    /// Runs a program of the image, whatever its entry point is, with the image's
    /// environment, working directory and user.
    pub fn program(&self, program: impl Into<String>) -> Command {
        let mut command = Command::new(program).image(self.clone());
        for variable in &self.config.env {
            let (name, value) = variable.split_once('=').unwrap_or((variable, ""));
            command = command.env(name, value);
        }
        if !self.config.working_dir.is_empty() {
            command = command.current_dir(&self.config.working_dir);
        }
        if !self.config.user.is_empty() {
            command = command.user(&self.config.user);
        }
        command
    }

    /// The file system alone, for a [`Machine`](crate::Machine) of your own: a
    /// read-only disk with EROFS.
    pub fn disk(&self) -> impl BlockDevice + 'static {
        Disk { data: self.data.clone(), size: self.size }
    }

    /// Tells it from others. It is in the superblock of the file system.
    pub(crate) fn uuid(&self) -> io::Result<[u8; 16]> {
        let mut uuid = [0; 16];
        self.disk().read_at(1024 + 48, &mut uuid)?;
        Ok(uuid)
    }
}

struct Disk {
    data: Data,
    size: u64,
}

impl BlockDevice for Disk {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_only(&self) -> bool {
        true
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.data {
            Data::File(file) => read_exact_at(file, offset, buf),
            Data::Static(bytes) => {
                let bytes = bytes.get(offset as usize..).and_then(|b| b.get(..buf.len()));
                buf.copy_from_slice(bytes.ok_or(io::ErrorKind::UnexpectedEof)?);
                Ok(())
            }
        }
    }
    fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::ReadOnlyFilesystem.into())
    }
}

/// Reads without the file's position, which the machines share.
#[cfg(unix)]
fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(file, buf, offset)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
        }
    }
    Ok(())
}

#[cfg(feature = "pull")]
fn cache_dir() -> Result<std::path::PathBuf, Error> {
    use std::path::PathBuf;
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = var("UNKERNEL_CACHE") {
        return Ok(dir);
    }
    let base = if cfg!(windows) {
        var("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| h.join("Library/Caches"))
    } else {
        var("XDG_CACHE_HOME").or_else(|| var("HOME").map(|h| h.join(".cache")))
    };
    let base = base.ok_or_else(|| Error::Config("no cache directory: set UNKERNEL_CACHE".into()))?;
    Ok(base.join("unkernel-aot"))
}
