use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::vsock::Stream;
use crate::{Error, Exit, Machine, Output, Snapshot};

/// A program that runs in a machine of its own. Dropping it stops the machine,
/// unlike a [`std::process::Child`].
///
/// As with that, a program that writes much waits until somebody reads: read
/// [`stdout`](Self::stdout) and [`stderr`](Self::stderr), drop them, or use
/// [`wait_with_output`](Self::wait_with_output).
pub struct Child {
    /// If the command asked for it, with [`Command::stdin_piped`](crate::Command::stdin_piped).
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildOutput>,
    pub stderr: Option<ChildOutput>,
    pub(crate) status: Stream,
    pub(crate) machine: Machine,
    /// The end of the console's output.
    pub(crate) console: Arc<Mutex<Vec<u8>>>,
    pub(crate) max_output: usize,
    pub(crate) code: Option<i32>,
}

impl Child {
    /// Waits for the program to end, and returns its exit code; see
    /// [`Output::code`]. Closes [`stdin`](Self::stdin) first.
    pub fn wait(&mut self) -> Result<i32, Error> {
        drop(self.stdin.take());
        let exit = self.machine.wait();
        self.finish(exit)
    }

    /// Waits like [`wait`](Self::wait), but no longer than `timeout`, after which
    /// the program goes on. Does not close `stdin`.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Result<Option<i32>, Error> {
        match self.machine.wait_timeout(timeout) {
            Some(exit) => self.finish(exit).map(Some),
            None => Ok(None),
        }
    }

    /// Where the host listens for a port of the guest that was
    /// [published](crate::Network::publish). If there are several addresses, this is the
    /// first.
    pub fn published(&self, guest_port: u16) -> Option<SocketAddr> {
        self.machine.published(guest_port)
    }

    /// Saves the machine as it is now, with the program, and lets it go on.
    /// [`Command::restore`](crate::Command::restore) continues from there.
    ///
    /// Save a program that is ready to work, for example after it has said so on its
    /// standard output. What it has written and you have not read is saved as well,
    /// as is what it has not read of its input. Its connections to the network break.
    ///
    /// This fails with [`Error::Snapshot`] if the program has ended, and with
    /// [`Error::Config`] if it has [shared](crate::Command::share) directories, whose
    /// open files only exist here.
    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        if !self.machine.servers.is_empty() {
            return Err(Error::Config("a program with shared directories cannot be saved".into()));
        }
        self.machine.snapshot()
    }

    /// Stops the machine at once. [`wait`](Self::wait) then fails, unless the
    /// program had ended before.
    pub fn kill(&self) {
        self.machine.stop();
    }

    /// Reads the output to its end, and waits for the program.
    pub fn wait_with_output(mut self) -> Result<Output, Error> {
        drop(self.stdin.take());
        let (stdout, stderr) = (self.stdout.take(), self.stderr.take());
        let (shared, max) = (self.machine.shared.clone(), self.max_output);
        let read = |stream: Option<ChildOutput>| {
            let mut data = Vec::new();
            if let Some(stream) = stream {
                stream.take(max as u64 + 1).read_to_end(&mut data)?;
            }
            if data.len() > max {
                // Also ends the other stream.
                shared.stop();
                return Err(Error::TooMuchOutput);
            }
            Ok(data)
        };
        let (stdout, stderr) = std::thread::scope(|s| {
            let stderr = s.spawn(|| read(stderr));
            (read(stdout), stderr.join().expect("reading does not panic"))
        });
        let (stdout, stderr) = (stdout?, stderr?);
        Ok(Output { code: self.wait()?, stdout, stderr })
    }

    fn finish(&mut self, exit: Exit) -> Result<i32, Error> {
        if self.code.is_none() {
            // The machine has ended, so this does not wait.
            let mut text = [0; 16];
            let n = self.status.read(&mut text);
            self.code = std::str::from_utf8(&text[..n]).ok().and_then(|t| t.trim().parse().ok());
        }
        if let Some(code) = self.code {
            return Ok(code);
        }
        if exit == Exit::TimedOut {
            return Err(Error::TimedOut);
        }
        let console = self.console.lock().unwrap_or_else(PoisonError::into_inner);
        Err(Error::Machine { exit, console: String::from_utf8_lossy(&console).trim().to_string() })
    }
}

/// Writes to a program's standard input. Dropping it closes that.
///
/// Fails with [`BrokenPipe`](io::ErrorKind::BrokenPipe) if the program does not
/// read any more. Data is on its way at once, so there is no need to flush, but
/// a successful write does not mean that the program has read it.
pub struct ChildStdin(pub(crate) Stream);

impl Write for ChildStdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for ChildStdin {
    fn drop(&mut self) {
        self.0.finish();
    }
}

/// Reads what a program writes to its standard output or error, as it does.
/// Dropping it breaks the pipe: writing then ends the program, by default.
///
/// It also ends when the machine is stopped. [`Child::wait`] tells.
pub struct ChildOutput(pub(crate) Stream);

impl Read for ChildOutput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.0.read(buf))
    }
}

impl Drop for ChildOutput {
    fn drop(&mut self) {
        self.0.reset();
    }
}
