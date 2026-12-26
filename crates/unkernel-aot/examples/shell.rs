//! A shell in the guest, on this terminal: `cargo run --release --example shell`
//!
//! The terminal stays in line mode, so the guest sees whole lines. `poweroff -f`
//! or end-of-file ends the machine.

use std::io::{BufRead, Write};
use std::time::Duration;

use unkernel_aot::Machine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut machine = Machine::builder()
        .console(|bytes| {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(bytes).and_then(|()| out.flush());
        })
        .spawn()?;
    let (tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line + "\n").is_err() {
                return;
            }
        }
    });
    loop {
        if let Some(exit) = machine.wait_timeout(Duration::from_millis(10)) {
            eprintln!("\r\n[{exit}]");
            return Ok(());
        }
        loop {
            match lines.try_recv() {
                Ok(line) => machine.write(line),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
    }
}
