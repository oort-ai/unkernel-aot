use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::{Error, Exit, Machine, MemDisk, cpio};

/// Runs one program in a machine of its own, like [`std::process::Command`].
///
/// The guest is the bundled initramfs, with busybox, plus the files that you
/// [add](Self::file). Each run boots a new machine, so runs share nothing.
///
/// The output is handed over when the program has ended, not while it runs. It
/// is kept in guest memory until then.
#[derive(Clone)]
pub struct Command {
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    cwd: String,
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

const INIT: &str = "/.unkernel-aot/init";
const STDIN: &str = "/.unkernel-aot/stdin";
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
            env: vec![
                ("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()),
                ("HOME".into(), "/root".into()),
            ],
            cwd: "/".into(),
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

    /// Sets an environment variable. The host's environment is not passed on.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        self.env.retain(|(k, _)| *k != key);
        self.env.push((key, value.into()));
        self
    }

    /// The working directory in the guest (default `/`).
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
        let script = self.script()?;
        let mut initrd = cpio::Archive::after(unkernel_kernel::INITRD);
        for (path, mode, data) in &self.files {
            if path.split('/').any(|c| c == "..") || path.contains('\0') || path.trim_matches('/').is_empty()
            {
                return Err(Error::Config(format!("bad path for a guest file: {path:?}")));
            }
            initrd.file(path, *mode, data);
        }
        initrd.file(STDIN, 0o600, &self.stdin);
        initrd.file(INIT, 0o700, script.as_bytes());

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
            })
            .spawn()?;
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

    /// The guest's init: runs the program and writes the result disk.
    fn script(&self) -> Result<String, Error> {
        // `env` would take a program with a `=` for a variable.
        if self.program.is_empty() || self.program.contains('=') {
            return Err(Error::Config(format!("bad program name: {:?}", self.program)));
        }
        let mut run = String::from("env -i");
        for (key, value) in &self.env {
            if key.is_empty() || key.contains('=') {
                return Err(Error::Config(format!("bad name of an environment variable: {key:?}")));
            }
            run += " ";
            run += &quote(&format!("{key}={value}"))?;
        }
        for word in std::iter::once(&self.program).chain(&self.args) {
            run += " ";
            run += &quote(word)?;
        }
        let cwd = quote(&self.cwd)?;
        Ok(format!(
            r#"#!/bin/busybox sh
export PATH=/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc -o nosuid,nodev,noexec proc /proc
mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/self/fd/0 /dev/stdin
ln -sf /proc/self/fd/1 /dev/stdout
ln -sf /proc/self/fd/2 /dev/stderr
mkdir -p /run /tmp /root /dev/pts /dev/shm
mount -t devpts -o nosuid,noexec devpts /dev/pts
mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs /dev/shm
mount -t tmpfs -o nosuid,nodev,mode=755 tmpfs /run
mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs /tmp
echo 0 > /proc/sys/kernel/printk
o=/run/.stdout e=/run/.stderr d=/dev/wda
( cd {cwd} && exec {run} ) < {STDIN} > $o 2> $e
c=$?
o_len=$(stat -c %s $o) e_len=$(stat -c %s $e)
dd if=$o of=$d bs={BLOCK} seek=1 conv=sync 2> /dev/null &&
dd if=$e of=$d bs={BLOCK} seek=$((1 + (o_len + {BLOCK} - 1) / {BLOCK})) conv=sync 2> /dev/null &&
sync &&
echo "{MAGIC} $c $o_len $e_len" | dd of=$d bs={BLOCK} conv=sync 2> /dev/null &&
sync
poweroff -f
"#
        ))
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
        assert!(Command::new("a=b").script().is_err());
        assert!(Command::new("").script().is_err());
        assert!(Command::new("a").env("x=y", "z").script().is_err());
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
