//! This process's own terminal, for a program that runs on it.

use std::io::{ErrorKind, IsTerminal, Read, Result, Write, stdin, stdout};

/// While it exists, keys come one by one, Ctrl-C included, and nothing else shows them.
pub struct Raw(os::Mode);

impl Raw {
    /// `None` if the input or the output is not a terminal.
    pub fn new() -> Option<Self> {
        (stdin().is_terminal() && stdout().is_terminal()).then(os::raw).flatten().map(Self)
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        os::restore(&self.0);
    }
}

/// Columns and rows.
pub fn size() -> (u16, u16) {
    os::size().filter(|(cols, rows)| *cols > 0 && *rows > 0).unwrap_or((80, 24))
}

/// Passes keys on until there are no more, or nobody wants them.
pub fn keys(mut to: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut buffer = [0; 1024];
    loop {
        match stdin().read(&mut buffer) {
            // This is what Rust makes of Ctrl-Z on Windows.
            Ok(0) if cfg!(windows) => to(b"\x1a")?,
            Ok(0) => return Ok(()),
            Ok(n) => to(&buffer[..n])?,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

pub fn show(bytes: &[u8]) -> Result<()> {
    let mut out = stdout().lock();
    match out.write_all(bytes) {
        // Consoles of Windows only take text.
        Err(e) if e.kind() == ErrorKind::InvalidData => {
            out.write_all(String::from_utf8_lossy(bytes).as_bytes())?
        }
        result => result?,
    }
    out.flush()
}

#[cfg(unix)]
mod os {
    use std::io::{stdin, stdout};

    use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};

    pub type Mode = Termios;

    pub fn raw() -> Option<Mode> {
        let old = tcgetattr(stdin()).ok()?;
        let mut new = old.clone();
        new.make_raw();
        tcsetattr(stdin(), OptionalActions::Now, &new).ok()?;
        Some(old)
    }

    pub fn restore(mode: &Mode) {
        let _ = tcsetattr(stdin(), OptionalActions::Drain, mode);
    }

    pub fn size() -> Option<(u16, u16)> {
        tcgetwinsize(stdout()).ok().map(|size| (size.ws_col, size.ws_row))
    }
}

#[cfg(windows)]
mod os {
    use windows_sys::Win32::System::Console::*;

    /// Of the input, and the output.
    pub type Mode = [u32; 2];

    const HANDLES: [STD_HANDLE; 2] = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE];

    pub fn raw() -> Option<Mode> {
        let mut old = [0; 2];
        for (handle, mode) in HANDLES.into_iter().zip(&mut old) {
            // SAFETY: this only writes to `mode`.
            if unsafe { GetConsoleMode(GetStdHandle(handle), mode) } == 0 {
                return None;
            }
        }
        // Keys and colours are the sequences that Unix knows.
        let output = ENABLE_PROCESSED_OUTPUT
            | ENABLE_WRAP_AT_EOL_OUTPUT
            | ENABLE_VIRTUAL_TERMINAL_PROCESSING
            | DISABLE_NEWLINE_AUTO_RETURN;
        if !set(&[ENABLE_VIRTUAL_TERMINAL_INPUT, output]) {
            set(&old);
            return None;
        }
        Some(old)
    }

    fn set(modes: &Mode) -> bool {
        // SAFETY: this takes any handle and any mode.
        HANDLES
            .into_iter()
            .zip(modes)
            .all(|(handle, mode)| unsafe { SetConsoleMode(GetStdHandle(handle), *mode) } != 0)
    }

    pub fn restore(mode: &Mode) {
        set(mode);
    }

    pub fn size() -> Option<(u16, u16)> {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: this only writes to `info`.
        if unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) } == 0 {
            return None;
        }
        let window = info.srWindow;
        Some(((window.Right - window.Left + 1) as u16, (window.Bottom - window.Top + 1) as u16))
    }
}
