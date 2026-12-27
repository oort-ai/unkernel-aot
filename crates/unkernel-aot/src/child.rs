use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::host::Shared;
use crate::terminal::Screen;
use crate::vsock::Stream;
use crate::{Error, Exit, Machine, Output, Shm, Snapshot};

/// A program that runs in a machine of its own. Dropping it stops the machine,
/// unlike a [`std::process::Child`].
///
/// As with that, a program that writes much waits until somebody reads: read
/// [`stdout`](Self::stdout) and [`stderr`](Self::stderr), drop them, or use
/// [`wait_with_output`](Self::wait_with_output).
pub struct Child {
    /// If the command asked for it, with [`Command::stdin_piped`](crate::Command::stdin_piped).
    pub stdin: Option<ChildStdin>,
    /// With a [terminal](crate::Command::terminal), all that the program writes.
    pub stdout: Option<ChildOutput>,
    /// Not with a terminal.
    pub stderr: Option<ChildOutput>,
    pub(crate) status: Stream,
    pub(crate) machine: Machine,
    /// The end of the console's output.
    pub(crate) console: Arc<Mutex<Vec<u8>>>,
    pub(crate) has_terminal: bool,
    pub(crate) has_layer: bool,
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

    /// The same for a [UDP port](crate::Network::publish_udp).
    pub fn published_udp(&self, guest_port: u16) -> Option<SocketAddr> {
        self.machine.published_udp(guest_port)
    }

    /// The files in the program's `/dev/shm`, if the command [asked](crate::Command::shm)
    /// for them.
    pub fn shm(&self) -> Option<Shm> {
        self.machine.shm()
    }

    /// Tells the program the new size of its [terminal](crate::Command::terminal).
    pub fn resize(&self, cols: u16, rows: u16) {
        if self.has_terminal {
            self.machine.resize(cols, rows);
        }
    }

    /// Saves the machine as it is now, with the program, and lets it go on.
    /// [`Command::restore`](crate::Command::restore) continues from there.
    ///
    /// Save a program that is ready to work, for example after it has said so on its
    /// standard output. What it has written and you have not read is saved as well,
    /// as is what it has not read of its input. Its connections to the network break.
    ///
    /// Files in [shared](crate::Command::share) directories are not saved, only their
    /// names.
    ///
    /// It takes some milliseconds, but 2 s more if the guest has to try again, for example
    /// because a program was just starting another one.
    ///
    /// This fails with [`Error::Snapshot`] if the program has ended, or has a
    /// [terminal](crate::Command::terminal) or a [layer](crate::Command::layer), whose file would
    /// change while the snapshot does not. Use [`suspend`](Self::suspend) for that.
    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        self.check_terminal()?;
        if self.has_layer {
            return Err(Error::Snapshot("a program with a layer can only be suspended".into()));
        }
        self.machine.snapshot()
    }

    /// Saves the program like [`snapshot`](Self::snapshot), and stops its machine. If that fails,
    /// it goes on.
    ///
    /// The program can have a [layer](crate::Command::layer). The snapshot and the file then
    /// belong together: [`Layer::clone_to`](crate::Layer::clone_to) makes copies of it, one for
    /// each program that is to be [restored](crate::Command::restore). As soon as somebody uses the
    /// file itself, it does not fit the snapshot any more, and to restore that with it is an error.
    ///
    /// The last seconds of what was written can be in the snapshot only. If you also use the layer
    /// without it, for other commands, let the program call `sync` before.
    ///
    /// [`wait`](Self::wait) fails afterwards, because the program has not ended.
    pub fn suspend(&mut self) -> Result<Snapshot, Error> {
        self.check_terminal()?;
        self.machine.suspend()
    }

    fn check_terminal(&self) -> Result<(), Error> {
        if self.has_terminal {
            return Err(Error::Snapshot("the program has a terminal".into()));
        }
        Ok(())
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
/// If the program has a [terminal](crate::Command::terminal), this types on it. Dropping it
/// then does nothing: what ends the input there is Ctrl-D, `\x04`.
///
/// Fails with [`BrokenPipe`](io::ErrorKind::BrokenPipe) if the program does not
/// read any more. Data is on its way at once, so there is no need to flush, but
/// a successful write does not mean that the program has read it.
pub struct ChildStdin(pub(crate) Input);

pub(crate) enum Input {
    Stream(Stream),
    Terminal(Arc<Shared>),
}

impl Write for ChildStdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.0 {
            Input::Stream(stream) => stream.write(buf),
            Input::Terminal(machine) if machine.is_over() => Err(io::ErrorKind::BrokenPipe.into()),
            Input::Terminal(machine) => {
                machine.send(buf);
                Ok(buf.len())
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for ChildStdin {
    fn drop(&mut self) {
        if let Input::Stream(stream) = &self.0 {
            stream.finish();
        }
    }
}

/// Reads what a program writes to its standard output or error, as it does.
/// Dropping it breaks the pipe: writing then ends the program, by default.
///
/// It also ends when the machine is stopped. [`Child::wait`] tells.
pub struct ChildOutput(pub(crate) Source);

pub(crate) enum Source {
    Stream(Stream),
    Terminal(Arc<Screen>),
}

impl Read for ChildOutput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(match &mut self.0 {
            Source::Stream(stream) => stream.read(buf),
            Source::Terminal(screen) => screen.read(buf),
        })
    }
}

impl Drop for ChildOutput {
    fn drop(&mut self) {
        match &self.0 {
            Source::Stream(stream) => stream.reset(),
            Source::Terminal(screen) => screen.close(),
        }
    }
}
