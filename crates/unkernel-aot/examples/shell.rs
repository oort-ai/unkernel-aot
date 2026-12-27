//! A shell in the guest, on this terminal: `cargo run --release --example shell`
//!
//! `poweroff -f` ends the machine.

mod terminal;

use std::sync::mpsc::channel;
use std::time::Duration;

use unkernel_aot::Machine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw = terminal::Raw::new();
    let mut machine = Machine::builder()
        .console(|bytes| {
            let _ = terminal::show(bytes);
        })
        .spawn()?;
    let (tx, keys) = channel();
    std::thread::spawn(move || terminal::keys(|keys| tx.send(keys.to_vec()).map_err(std::io::Error::other)));
    let mut size = None;
    loop {
        if let Some(exit) = machine.wait_timeout(Duration::from_millis(10)) {
            drop(raw);
            eprintln!("\n[{exit}]");
            return Ok(());
        }
        let now = terminal::size();
        if raw.is_some() && size != Some(now) {
            size = Some(now);
            machine.resize(now.0, now.1);
        }
        for keys in keys.try_iter() {
            machine.write(keys);
        }
    }
}
