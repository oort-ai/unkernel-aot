use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::{Error, Exit, Image, Machine, MemDisk, cpio};

/// Runs one program in a machine of its own, like [`std::process::Command`].
///
/// The guest's root file system is the bundled initramfs, with busybox, or an
/// [`Image`], plus the files that you [add](Self::file). Each run boots a new
/// machine, so runs share nothing, and what they write is gone at the end.
///
/// The output is handed over when the program has ended, not while it runs. It
/// is kept in guest memory until then.
#[derive(Clone)]
pub struct Command {
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    cwd: String,
    user: String,
    image: Option<Image>,
    stdin: Vec<u8>,
    files: Vec<(String, u32, Vec<u8>)>,
    memory_mib: usize,
    timeout: Option<Duration>,
}

/// What a [`Command`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The exit code. As in a shell, it is 128 + N for a program that signal N
    /// ended, and 127 for one that does not exist.
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == 0
    }
}

/// Where the initramfs has our files. `guest/init.sh` knows it too.
const DIR: &str = "/.unkernel-aot";
const CMDLINE: &str = "console=hvc0 quiet rdinit=/.unkernel-aot/init";

/// The result disk: a header block, stdout from the second block on, and stderr
/// from the block after that.
const BLOCK: u64 = 4096;
const MAGIC: &str = "UKAOT1";
/// Only an address range; the disk is sparse.
const RESULT_SIZE: u64 = 16 << 30;

/// How much of the console an [`Error::Machine`] shows.
const CONSOLE_KEPT: usize = 4096;

impl Command {
    /// `program` is looked up in the guest's `PATH`.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: vec![("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into())],
            cwd: "/".into(),
            user: "0".into(),
            image: None,
            stdin: Vec::new(),
            files: Vec::new(),
            memory_mib: 256,
            timeout: None,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<S: Into<String>>(mut self, args: impl IntoIterator<Item = S>) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Sets an environment variable. The host's environment is not passed on. The
    /// guest has a `PATH`, and a `HOME` from its `/etc/passwd`, if you set none.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        self.env.retain(|(k, _)| *k != key);
        self.env.push((key, value.into()));
        self
    }

    /// Uses the root file system of an image. The methods of [`Image`] that make
    /// commands do this, and apply the image's configuration as well.
    pub fn image(mut self, image: Image) -> Self {
        self.image = Some(image);
        self
    }

    /// Who runs the program (default: root). As in a Dockerfile, a name or a
    /// number, and perhaps a group: `nobody`, `1000:1000`. Names are looked up in
    /// the guest. Supplementary groups are not set.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = user.into();
        self
    }

    /// The working directory in the guest (default `/`). It is created if need
    /// be.
    pub fn current_dir(mut self, dir: impl Into<String>) -> Self {
        self.cwd = dir.into();
        self
    }

    /// What the program reads from its standard input (default: nothing).
    pub fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = data.into();
        self
    }

    /// Puts a file into the guest, for example a static `linux/arm64` program
    /// with mode `0o755`.
    pub fn file(mut self, path: impl Into<String>, mode: u32, data: impl Into<Vec<u8>>) -> Self {
        self.files.push((path.into(), mode, data.into()));
        self
    }

    /// The machine's memory, which also holds the files and the output (default
    /// 256 MiB).
    pub fn memory_mib(mut self, mib: usize) -> Self {
        self.memory_mib = mib;
        self
    }

    /// Stops the machine and fails with [`Error::TimedOut`] after this long,
    /// boot included (default: never).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Boots a machine, runs the program to its end, and collects its output.
    pub fn output(&self) -> Result<Output, Error> {
        let mut initrd = cpio::Archive::after(unkernel_kernel::INITRD);
        for (i, (path, mode, data)) in self.files.iter().enumerate() {
            if path.split('/').any(|c| c == "..") || path.ends_with('/') || path.trim_matches('/').is_empty()
            {
                return Err(Error::Config(format!("bad path for a guest file: {path:?}")));
            }
            initrd.file(&format!("{DIR}/files/{i}"), *mode, data);
        }
        initrd.file(&format!("{DIR}/stdin"), 0o600, &self.stdin);
        initrd.file(&format!("{DIR}/config"), 0o600, self.settings()?.as_bytes());
        initrd.file(&format!("{DIR}/prepare"), 0o600, include_bytes!("guest/prepare.sh"));
        initrd.file(&format!("{DIR}/start"), 0o600, include_bytes!("guest/start.sh"));
        initrd.file(&format!("{DIR}/init"), 0o700, include_bytes!("guest/init.sh"));

        let console = Arc::new(Mutex::new(Vec::new()));
        let sink = console.clone();
        let result = MemDisk::new(RESULT_SIZE);
        let mut machine = Machine::builder()
            .memory_mib(self.memory_mib)
            .cmdline(CMDLINE)
            .initrd(initrd.finish())
            .disk(result.clone())
            .console(move |bytes| {
                let mut kept = sink.lock().unwrap_or_else(PoisonError::into_inner);
                kept.extend_from_slice(bytes);
                let excess = kept.len().saturating_sub(CONSOLE_KEPT);
                kept.drain(..excess);
            });
        if let Some(image) = &self.image {
            machine = machine.disk(image.disk());
        }
        let mut machine = machine.spawn()?;
        let exit = match self.timeout {
            None => machine.wait(),
            Some(timeout) => machine.wait_timeout(timeout).ok_or(Error::TimedOut)?,
        };
        if let Exit::Halt(_) = exit
            && let Some(output) = read_result(&result)
        {
            return Ok(output);
        }
        let console = console.lock().unwrap_or_else(PoisonError::into_inner);
        Err(Error::Machine { exit, console: String::from_utf8_lossy(&console).trim().to_string() })
    }

    /// The part of the guest's init that depends on the command: shell
    /// assignments, and a function that runs the program.
    fn settings(&self) -> Result<String, Error> {
        if self.program.is_empty() {
            return Err(Error::Config("the name of the program is empty".into()));
        }
        let mut out = String::new();
        let image = if self.image.is_some() { "1" } else { "" };
        for (name, value) in [("image", image), ("cwd", &self.cwd), ("user", &self.user)] {
            out += &format!("{name}={}\n", quote(value)?);
        }
        out += "put_files() {\n:\n";
        for (i, (path, ..)) in self.files.iter().enumerate() {
            out += &format!("put {i} {}\n", quote(&format!("/{}", path.trim_start_matches('/')))?);
        }
        out += "}\nrun() {\nexec $box env -i";
        if !self.env.iter().any(|(k, _)| k == "HOME") {
            out += " HOME=\"$home\"";
        }
        for (key, value) in &self.env {
            if key.is_empty() || key.contains('=') {
                return Err(Error::Config(format!("bad name of an environment variable: {key:?}")));
            }
            out += " ";
            out += &quote(&format!("{key}={value}"))?;
        }
        out += " $box nsenter -r. -w\"./$dir\" -S $uid -G $gid --";
        for word in std::iter::once(&self.program).chain(&self.args) {
            out += " ";
            out += &quote(word)?;
        }
        out += "\n}\n";
        Ok(out)
    }
}

/// Quotes a word for the shell.
fn quote(word: &str) -> Result<String, Error> {
    if word.contains('\0') {
        return Err(Error::Config("an argument contains a NUL".into()));
    }
    Ok(format!("'{}'", word.replace('\'', r"'\''")))
}

/// `None` if the guest wrote no valid result.
fn read_result(disk: &MemDisk) -> Option<Output> {
    let mut header = [0; 128];
    disk.read(0, &mut header).ok()?;
    let line = std::str::from_utf8(&header).ok()?.lines().next()?;
    let mut words = line.split(' ');
    if words.next()? != MAGIC {
        return None;
    }
    let code = words.next()?.parse().ok()?;
    let stdout_len: u64 = words.next()?.parse().ok()?;
    let stderr_len: u64 = words.next()?.parse().ok()?;
    // The guest controls the lengths. It cannot have written more than it has
    // memory for, so do not allocate for more either.
    if stdout_len.checked_add(stderr_len)? > 4 << 30 {
        return None;
    }
    let read = |at: u64, len: u64| {
        let mut buf = vec![0; usize::try_from(len).ok()?];
        disk.read(at, &mut buf).ok()?;
        Some(buf)
    };
    Some(Output {
        code,
        stdout: read(BLOCK, stdout_len)?,
        stderr: read(BLOCK + stdout_len.next_multiple_of(BLOCK), stderr_len)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quote("a b").unwrap(), "'a b'");
        assert_eq!(quote("it's $x").unwrap(), r"'it'\''s $x'");
        assert!(quote("a\0b").is_err());
    }

    #[test]
    fn rejects_bad_names() {
        assert!(Command::new("").settings().is_err());
        assert!(Command::new("a").env("x=y", "z").settings().is_err());
        assert!(Command::new("a").file("/x\0", 0, "").settings().is_err());
    }

    #[test]
    fn parses_results() {
        let disk = MemDisk::new(1 << 20);
        assert_eq!(read_result(&disk), None);
        disk.write(0, b"UKAOT1 3 5 2\n").unwrap();
        disk.write(BLOCK, b"hello").unwrap();
        disk.write(2 * BLOCK, b"no").unwrap();
        let out = Output { code: 3, stdout: b"hello".to_vec(), stderr: b"no".to_vec() };
        assert_eq!(read_result(&disk), Some(out));
        // Longer than the disk.
        disk.write(0, b"UKAOT1 0 99999999 0\n").unwrap();
        assert_eq!(read_result(&disk), None);
    }
}
