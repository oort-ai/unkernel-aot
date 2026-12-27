//! Machines that are saved, and go on elsewhere.

mod common;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::WithFeatures;
use unkernel_aot::{Child, Command, Error, Exit, Machine, MemDisk, Network, Snapshot};

const LIMIT: Duration = Duration::from_secs(60);

fn sh(script: &str) -> Command {
    Command::new("sh").args(["-c", script]).timeout(LIMIT).with_features()
}

fn restore(snapshot: &Snapshot) -> Command {
    Command::restore(snapshot).timeout(LIMIT).with_features()
}

/// Starts it, and waits for it to write `text`.
fn start(command: Command, text: &str) -> Child {
    let mut child = command.spawn().unwrap();
    expect(&mut child, text);
    child
}

fn expect(child: &mut Child, text: &str) {
    let mut read = vec![0; text.len()];
    let end = child.stdout.as_mut().unwrap().read_exact(&mut read);
    assert_eq!(String::from_utf8_lossy(&read), text, "{end:?}");
}

fn stdout(command: Command) -> String {
    let out = command.output().unwrap();
    assert_eq!((out.code, String::from_utf8_lossy(&out.stderr)), (0, "".into()));
    String::from_utf8(out.stdout).unwrap()
}

fn config_error<T>(result: Result<T, Error>, text: &str) {
    match result {
        Err(Error::Config(why)) => assert!(why.contains(text), "{why}"),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("it worked"),
    }
}

#[test]
fn restores_often() {
    let mut child = start(sh("x=1; echo ready; read y; echo $x $y; exit 7").stdin_piped(), "ready\n");
    let snapshot = child.snapshot().unwrap();
    assert_eq!(snapshot.memory_mib(), 256);

    let mut file = Vec::new();
    snapshot.write_to(&mut file).unwrap();
    println!("{snapshot:?}");
    let read = Snapshot::read_from(&file[..]).unwrap();
    std::thread::scope(|s| {
        for (i, snapshot) in [&snapshot, &read, &snapshot].into_iter().enumerate() {
            s.spawn(move || {
                let out = restore(snapshot).stdin(format!("{i}\n")).output().unwrap();
                assert_eq!((out.code, out.stdout), (7, format!("1 {i}\n").into_bytes()));
            });
        }
    });
    // Without input, and with one that comes later.
    assert_eq!(restore(&snapshot).output().unwrap().stdout, b"1\n");
    let mut other = restore(&snapshot).stdin_piped().spawn().unwrap();
    other.stdin.as_mut().unwrap().write_all(b"other\n").unwrap();
    assert_eq!(other.wait_with_output().unwrap().stdout, b"1 other\n");

    // The first one has gone on, and can be saved again.
    child.snapshot().unwrap();
    child.stdin.as_mut().unwrap().write_all(b"first\n").unwrap();
    expect(&mut child, "1 first\n");
    assert_eq!(child.wait().unwrap(), 7);
    assert!(matches!(child.snapshot(), Err(Error::Snapshot(_))));
}

#[test]
fn restored_programs_can_be_saved() {
    let script = "n=0; while read x; do n=$((n + x)); echo $n; done";
    let mut child = sh(script).stdin_piped().spawn().unwrap();
    for (i, sum) in ["1\n", "3\n", "6\n", "10\n"].into_iter().enumerate() {
        child.stdin.as_mut().unwrap().write_all(format!("{}\n", i + 1).as_bytes()).unwrap();
        expect(&mut child, sum);
        let snapshot = child.snapshot().unwrap();
        child = restore(&snapshot).stdin_piped().spawn().unwrap();
    }
}

#[test]
fn streams_are_saved() {
    // More than fits into the guest's buffers, in both directions.
    const SIZE: usize = 2 << 20;
    let data: Vec<u8> = (0..SIZE).map(|i| (i / 100 % 251) as u8).collect();
    let mut child = sh("cat; echo end >&2").stdin(data.clone()).spawn().unwrap();
    let mut read = vec![0; SIZE / 2 + 1];
    child.stdout.as_mut().unwrap().read_exact(&mut read).unwrap();
    let snapshot = child.snapshot().unwrap();
    for out in [restore(&snapshot).output().unwrap(), child.wait_with_output().unwrap()] {
        assert!([&read[..], &out.stdout].concat() == data);
        assert_eq!((out.code, &out.stderr[..]), (0, &b"end\n"[..]));
    }
}

#[test]
fn saves_a_machine_that_boots() {
    let child = sh("echo hello").spawn().unwrap();
    let snapshot = child.snapshot().unwrap();
    assert_eq!(stdout(restore(&snapshot)), "hello\n");
    assert_eq!(child.wait_with_output().unwrap().stdout, b"hello\n");
}

/// The guest connects its streams when it starts, and the last one when it ends.
#[test]
fn saves_a_program_from_start_to_end() {
    for run in 0..4 {
        let mut child = sh("cat; echo end; exit 3").stdin("hello\n").spawn().unwrap();
        loop {
            // To stop all tasks takes the kernel for several processors 15 ms, most of
            // it without any program. A restored one would never get on.
            let pause = if cfg!(feature = "smp") && run % 2 == 0 { 25_000 } else { 700 };
            std::thread::sleep(Duration::from_micros(pause + run * 200));
            match child.snapshot() {
                Ok(snapshot) if run % 2 == 0 => child = restore(&snapshot).spawn().unwrap(),
                Ok(_) => {}
                Err(Error::Snapshot(why)) if why.contains("ended") => break,
                Err(e) => panic!("{e}"),
            }
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!((out.code, String::from_utf8(out.stdout).unwrap()), (3, "hello\nend\n".into()));
    }
}

#[test]
fn saves_busy_programs() {
    let script = "echo ready; i=0; while [ $i -lt 20000 ]; do i=$((i + 1)); done & \
                  seq 20000 | sort -n | md5sum; wait; echo $i";
    let child = start(sh(script), "ready\n");
    let rest = |out: unkernel_aot::Output| (out.code, String::from_utf8(out.stdout).unwrap());
    let snapshots: Vec<_> = (0..3)
        .map(|_| {
            std::thread::sleep(Duration::from_millis(20));
            child.snapshot().unwrap()
        })
        .collect();
    let mut results: Vec<_> = snapshots.iter().map(|s| rest(restore(s).output().unwrap())).collect();
    let expected = rest(sh(script).output().unwrap());
    let expected = (expected.0, expected.1.strip_prefix("ready\n").unwrap().to_string());
    results.push(rest(child.wait_with_output().unwrap()));
    assert!(results.iter().all(|r| *r == expected), "{results:?}, not {expected:?}");
}

#[test]
fn time_and_random_numbers_go_on() {
    let script = "cat /dev/zero | head -c 1 > /dev/null; head -c 8 /dev/urandom > /dev/null; echo ready; \
                  read x; head -c 8 /dev/urandom | md5sum; date +%s; cut -d. -f1 /proc/uptime";
    let child = start(sh(script).stdin_piped(), "ready\n");
    let snapshot = child.snapshot().unwrap();
    drop(child);
    std::thread::sleep(Duration::from_secs(2));
    let mut random = HashSet::new();
    for _ in 0..3 {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let out = stdout(restore(&snapshot));
        let lines: Vec<_> = out.lines().collect();
        assert!(random.insert(lines[0].to_string()), "the same random numbers again");
        let date: u64 = lines[1].parse().unwrap();
        assert!((now..now + 30).contains(&date), "{date} instead of {now}");
        // As if no time had passed.
        assert!(lines[2].parse::<u64>().unwrap() < 30);
    }
}

#[test]
fn network() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let network = || Network::new().allow(format!("host.internal:{port}"));
    // One that sends, and one that waits for something, and has to be told.
    let script = format!(
        "nc host.internal {port} > /dev/null & nc host.internal {port} < /dev/zero; wait; echo over; \
         read x; nc host.internal {port}"
    );
    let child = sh(&script).network(network()).stdin_piped().spawn().unwrap();
    let first = [(); 2].map(|()| listener.accept().unwrap().0);
    // Both are connected, and one of them has sent this.
    let mut sent = 0;
    while sent < 100_000 {
        for mut stream in &first {
            stream.set_nonblocking(true).unwrap();
            sent += stream.read(&mut [0; 10_000]).unwrap_or(0);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let snapshot = child.snapshot().unwrap();
    drop((child, first));

    config_error(restore(&snapshot).spawn(), "network");
    // The connection is gone, and there can be a new one.
    let mut child = restore(&snapshot).network(network()).stdin("\n").spawn().unwrap();
    expect(&mut child, "over\n");
    let mut second = listener.accept().unwrap().0;
    second.write_all(b"new").unwrap();
    second.shutdown(Shutdown::Write).unwrap();
    assert_eq!(child.wait_with_output().unwrap().stdout, b"new");
}

/// A server that is ready, saved with a client, and restored twice.
#[test]
fn published_port() {
    let publish = || Network::new().publish(0, 80);
    let connect = |child: &Child| {
        let stream = TcpStream::connect(child.published(80).unwrap()).unwrap();
        // macOS refuses this if there was a reset already.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
        stream
    };
    let ask = |mut stream: TcpStream| {
        stream.write_all(b"hello")?;
        stream.shutdown(Shutdown::Write)?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).map(|_| answer)
    };
    let child = sh("nc -lk -p 80 -e cat").network(publish()).spawn().unwrap();
    while ask(connect(&child)).is_err() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut old = connect(&child);
    old.write_all(b"x").unwrap();
    old.read_exact(&mut [0]).unwrap();
    let snapshot = child.snapshot().unwrap();
    let copies = [(); 2].map(|()| restore(&snapshot).network(publish()).spawn().unwrap());
    for child in copies.iter().chain([&child]) {
        assert_eq!(ask(connect(child)).unwrap(), "hello");
    }
    // The one that was saved goes on.
    assert_eq!(ask(old).unwrap(), "hello");
}

#[test]
fn what_cannot_be_changed() {
    let child = start(sh("echo ready; read x").stdin_piped(), "ready\n");
    let snapshot = child.snapshot().unwrap();
    let changed = "can only get another input";
    config_error(restore(&snapshot).arg("x").spawn(), changed);
    config_error(restore(&snapshot).file("/x", 0o600, "x").spawn(), changed);
    config_error(restore(&snapshot).share(".", "/x").spawn(), "no such directory");
    config_error(restore(&snapshot).memory_mib(512).spawn(), "memory");
    config_error(restore(&snapshot).network(Network::all()).spawn(), "no network");
    config_error(Machine::restore(&snapshot).spawn(), "of a program");

    let child = start(sh("echo ready; sleep 100"), "ready\n");
    let snapshot = child.snapshot().unwrap();
    config_error(restore(&snapshot).stdin("x").spawn(), "input had ended");
}

/// Where the console's output goes, and waiting for it.
#[derive(Clone, Default)]
struct Console(Arc<Mutex<Vec<u8>>>);

impl Console {
    fn sink(&self) -> impl FnMut(&[u8]) + Send + 'static {
        let out = self.0.clone();
        move |bytes| out.lock().unwrap().extend_from_slice(bytes)
    }

    fn wait_for(&self, text: &str) {
        let start = Instant::now();
        while !String::from_utf8_lossy(&self.0.lock().unwrap()).contains(text) {
            let shown = || String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned();
            assert!(start.elapsed() < LIMIT, "no {text:?} in {:?}", shown());
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn machines_with_disks() {
    let disk = MemDisk::new(1 << 20);
    let console = Console::default();
    let mut machine =
        Machine::builder().disk(disk.clone()).console(console.sink()).timeout(LIMIT).spawn().unwrap();
    // The console echoes what is typed, so that has to look different.
    machine.write("n=1; echo first > /dev/wda; echo rea''dy\n");
    console.wait_for("ready");
    let Err(Error::Snapshot(why)) = machine.snapshot() else { panic!("it can write to the disk") };
    assert!(why.contains("writable"), "{why}");
    // It goes on.
    machine.write("n=$((n + 1)); echo n''ow $n\n");
    console.wait_for("now 2");

    let snapshot = machine.suspend().unwrap();
    assert_eq!(machine.wait(), Exit::Stopped);
    assert!(matches!(machine.snapshot(), Err(Error::Snapshot(_))));
    for i in 0..2 {
        let console = Console::default();
        let mut machine = Machine::restore(&snapshot)
            .disk(disk.fork())
            .console(console.sink())
            .timeout(LIMIT)
            .spawn()
            .unwrap();
        machine.write(format!("echo n''ow $((n + {i})) $(head -c 5 /dev/wda); poweroff -f\n"));
        console.wait_for(&format!("now {} first", 2 + i));
        assert_eq!(machine.wait(), Exit::Halt(0));
    }

    config_error(Machine::restore(&snapshot).spawn(), "1 disks");
    config_error(Machine::restore(&snapshot).disk(disk.fork()).memory_mib(64).spawn(), "memory");
    config_error(Command::restore(&snapshot).spawn(), "of a machine");
    disk.write(0, b"changed").unwrap();
    config_error(Machine::restore(&snapshot).disk(disk).spawn(), "not as it was");
}
