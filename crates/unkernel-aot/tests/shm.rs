//! Files in the guest's memory that the host uses as well.

mod common;

use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

use common::WithFeatures;
use unkernel_aot::{Child, Command, Error, Machine, Snapshot};

const LIMIT: Duration = Duration::from_secs(60);

fn sh(script: &str) -> Command {
    Command::new("sh").args(["-c", script]).shm(true).stdin_piped().timeout(LIMIT).with_features()
}

fn say(child: &mut Child, line: &str) {
    writeln!(child.stdin.as_mut().unwrap(), "{line}").unwrap();
}

/// The next line that it writes.
fn hear(child: &mut Child) -> String {
    let mut line = Vec::new();
    let mut byte = [0];
    let stdout = child.stdout.as_mut().unwrap();
    while stdout.read(&mut byte).unwrap() == 1 && byte != *b"\n" {
        line.push(byte[0]);
    }
    String::from_utf8(line).unwrap()
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i / 1000 % 251) as u8).collect()
}

fn kind<T>(result: std::io::Result<T>) -> ErrorKind {
    result.err().expect("it worked").kind()
}

/// What `kwbox shm` says of the file that it exports: its number, and a hash.
fn exported(line: &str) -> (u32, u32) {
    let field = |name: &str| {
        let found = line.split(' ').find_map(|word| word.strip_prefix(name));
        found.unwrap_or_else(|| panic!("{line:?}"))
    };
    (field("id=").parse().unwrap(), u32::from_str_radix(field("fnv="), 16).unwrap())
}

fn fnv(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5, |hash, b| (hash ^ u32::from(*b)).wrapping_mul(0x0100_0193))
}

#[test]
fn files_of_both() {
    const SIZE: usize = 5_000_003;
    // The first file is made while the guest boots.
    let mut child = sh("read x; cd /dev/shm; stat -c '%s %a' in; tr '\\000-\\377' '\\001-\\377\\000' < in > out; \
                        chmod 444 out; echo done; read x; rm in out; echo gone; read x; ls /dev/shm; echo end")
    .spawn()
    .unwrap();
    let shm = child.shm().unwrap();
    let input = shm.create("in", SIZE as u64).unwrap();
    assert_eq!((input.len().unwrap(), input.is_writable().unwrap()), (SIZE as u64, true));
    let data = pattern(SIZE);
    // In parts that have nothing to do with pages.
    for (i, part) in data.chunks(777_777).enumerate() {
        input.write_at(i as u64 * 777_777, part).unwrap();
    }
    assert_eq!(kind(shm.create("in", 1)), ErrorKind::AlreadyExists);
    assert_eq!(kind(shm.open("out")), ErrorKind::NotFound);

    say(&mut child, "");
    assert_eq!((hear(&mut child), hear(&mut child)), (format!("{SIZE} 666"), "done".into()));
    let output = shm.open("out").unwrap();
    let mut read = vec![0; SIZE];
    output.read_at(0, &mut read).unwrap();
    assert!(read.iter().zip(&data).all(|(a, b)| *a == b.wrapping_add(1)));
    let mut few = [0; 3];
    output.read_at(1_999_999, &mut few).unwrap();
    assert_eq!(few, [data[1_999_999] + 1, data[2_000_000] + 1, data[2_000_001] + 1]);

    output.read_at(SIZE as u64, &mut []).unwrap();
    assert_eq!(kind(output.read_at(SIZE as u64 - 2, &mut few)), ErrorKind::InvalidInput);
    assert_eq!(kind(output.read_at(u64::MAX, &mut few)), ErrorKind::InvalidInput);
    assert_eq!(kind(input.write_at(SIZE as u64, b"x")), ErrorKind::InvalidInput);

    // What is deleted stays, for those who have it open.
    say(&mut child, "");
    assert_eq!(hear(&mut child), "gone");
    output.read_at(1_999_999, &mut few).unwrap();
    assert_eq!(few[0], data[1_999_999] + 1);
    assert!(!output.refresh().unwrap());
    assert_eq!(kind(shm.open("out")), ErrorKind::NotFound);
    say(&mut child, "");
    assert_eq!(hear(&mut child), "end");
    assert_eq!(child.wait().unwrap(), 0);
    assert_eq!(kind(input.write_at(0, b"x")), ErrorKind::BrokenPipe);
    assert_eq!(kind(shm.create("late", 1)), ErrorKind::BrokenPipe);
}

#[test]
fn sizes_change() {
    let script = "cd /dev/shm; mkdir d; ln -s f l; printf abc > f; echo; read x; printf defgh >> f; echo; \
                  read x; : > f; echo; read x";
    let mut child = sh(script).spawn().unwrap();
    hear(&mut child);
    let shm = child.shm().unwrap();
    let file = shm.open("f").unwrap();
    assert_eq!(file.len().unwrap(), 3);
    assert!(!file.refresh().unwrap());
    say(&mut child, "");
    hear(&mut child);
    assert_eq!(file.len().unwrap(), 3);
    assert!(file.refresh().unwrap());
    let mut all = [0; 8];
    file.read_at(0, &mut all).unwrap();
    assert_eq!((file.len().unwrap(), &all), (8, b"abcdefgh"));
    say(&mut child, "");
    hear(&mut child);
    assert!(file.refresh().unwrap());
    assert_eq!(file.len().unwrap(), 0);

    for other in ["d", "l"] {
        assert_eq!(kind(shm.open(other)), ErrorKind::InvalidInput, "{other}");
    }
    assert_eq!(kind(shm.open("..")), ErrorKind::InvalidInput);
    // More than half of the memory, and more than there is.
    assert_eq!(kind(shm.create("big", 200 << 20)), ErrorKind::OutOfMemory);
}

/// Files that are dropped do not use up what the guest can share.
#[test]
fn dropped_files_are_closed() {
    let mut child = sh("read x").spawn().unwrap();
    let shm = child.shm().unwrap();
    // It allows 4096.
    let file = shm.create("f", 16 << 20).unwrap();
    for _ in 0..200 {
        shm.open("f").unwrap().store_u32(0, 7).unwrap();
    }
    assert_eq!(file.load_u32(0).unwrap(), 7);
    say(&mut child, "");
    assert_eq!(child.wait().unwrap(), 0);
}

#[test]
fn files_without_a_name() {
    let mut child = sh("exec kwbox shm memfd 100000").spawn().unwrap();
    let shm = child.shm().unwrap();
    let (id, hash) = exported(&hear(&mut child));
    let file = shm.open_id(id).unwrap();
    let mut data = vec![0; 100_000];
    file.read_at(0, &mut data).unwrap();
    assert_eq!(fnv(&data), hash);
    data[50_000..50_010].copy_from_slice(b"0123456789");
    file.write_at(50_000, &data[50_000..50_010]).unwrap();
    say(&mut child, "");
    assert_eq!(exported(&format!("id=0 {}", hear(&mut child))).1, fnv(&data));
    drop(file);
    // That was not ours to release.
    let file = shm.open_id(id).unwrap();
    assert_eq!(kind(shm.open_id(id + 1)), ErrorKind::NotFound);
    say(&mut child, "release");
    assert!(hear(&mut child).contains("released"));
    assert_eq!(kind(file.read_at(0, &mut data)), ErrorKind::NotFound);
}

#[test]
fn read_only_files() {
    let script = "echo hello > /dev/shm/x; exec kwbox shm export /dev/shm/x -r";
    let mut child = sh(script).spawn().unwrap();
    let (id, _) = exported(&hear(&mut child));
    let file = child.shm().unwrap().open_id(id).unwrap();
    let mut data = [0; 6];
    file.read_at(0, &mut data).unwrap();
    assert_eq!((&data, file.is_writable().unwrap()), (b"hello\n", false));
    assert_eq!(kind(file.write_at(0, b"x")), ErrorKind::PermissionDenied);
    assert_eq!(kind(file.store_u32(0, 1)), ErrorKind::PermissionDenied);
}

/// The host gets its turn, and so does the guest.
#[test]
fn while_the_guest_computes() {
    let script = "read x; while [ \"$(cat /dev/shm/stop)\" != yes ]; do n=$((n+1)); done; echo $n";
    let mut child = sh(script).spawn().unwrap();
    let shm = child.shm().unwrap();
    let file = shm.create("stop", 4).unwrap();
    file.write_at(0, b"no\n\n").unwrap();
    let much = shm.create("much", 1 << 20).unwrap();
    say(&mut child, "");
    let (start, mut count, mut longest) = (Instant::now(), 0, Duration::ZERO);
    let (mut data, mut value) = (vec![0; 1 << 20], 0u8);
    while start.elapsed() < Duration::from_millis(700) {
        let turn = Instant::now();
        value = value.wrapping_add(1);
        much.write_at(0, &vec![value; 1 << 20]).unwrap();
        much.read_at(0, &mut data).unwrap();
        assert!(data.iter().all(|b| *b == value));
        longest = longest.max(turn.elapsed());
        count += 1;
    }
    file.write_at(0, b"yes\n").unwrap();
    let turns: u32 = hear(&mut child).parse().unwrap();
    println!("the host had {count} turns, one of {longest:?}, and the guest {turns}");
    assert!(count > 3 && turns > 3);
}

#[test]
fn machines_that_are_saved() {
    let script = "echo old > /dev/shm/named; echo; read x; cat /dev/shm/named; exec kwbox shm memfd 5000 3";
    let mut child = sh(script).spawn().unwrap();
    hear(&mut child);
    let shm = child.shm().unwrap();
    let ours = shm.open("named").unwrap();
    ours.write_at(0, b"new").unwrap();
    let mut bytes = Vec::new();
    child.snapshot().unwrap().write_to(&mut bytes).unwrap();
    // The first one goes on.
    ours.write_at(0, b"ONE").unwrap();
    say(&mut child, "");
    assert_eq!(hear(&mut child), "ONE");
    let (id, hash) = exported(&hear(&mut child));
    let second = child.snapshot().unwrap();

    let restore =
        |snapshot: &Snapshot| Command::restore(snapshot).stdin_piped().timeout(LIMIT).with_features();
    let mut child = restore(&Snapshot::read_from(&bytes[..]).unwrap()).spawn().unwrap();
    let file = child.shm().unwrap().open("named").unwrap();
    let mut data = [0; 4];
    file.read_at(0, &mut data).unwrap();
    assert_eq!(&data, b"new\n");
    say(&mut child, "");
    assert_eq!(hear(&mut child), "new");

    // The guest does not say again what it has exported.
    let mut child = restore(&second).spawn().unwrap();
    let file = child.shm().unwrap().open_id(id).unwrap();
    let mut data = vec![0; 5000];
    file.read_at(0, &mut data).unwrap();
    assert_eq!(fnv(&data), hash);
    file.write_at(0, b"x").unwrap();
    data[0] = b'x';
    say(&mut child, "");
    assert_eq!(exported(&format!("id=0 {}", hear(&mut child))).1, fnv(&data));

    let other = Command::new("sh").args(["-c", "echo; read x"]).stdin_piped().timeout(LIMIT).with_features();
    let mut other = other.spawn().unwrap();
    assert!(other.shm().is_none());
    hear(&mut other);
    let error = restore(&other.snapshot().unwrap()).shm(true).spawn().err().unwrap();
    assert!(matches!(&error, Error::Config(why) if why.contains("files in memory")), "{error}");
}

/// The bundled initramfs on its own.
#[test]
fn stock_machine() {
    let (tx, console) = std::sync::mpsc::channel();
    let machine = Machine::builder()
        .shm(true)
        .timeout(LIMIT)
        .console(move |bytes| drop(tx.send(bytes.to_vec())))
        .spawn()
        .unwrap();
    machine.write("echo from the guest > /dev/shm/file; echo it is $((40 + 2))\n");
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("it is 42") {
        seen.extend(console.recv_timeout(LIMIT).unwrap());
    }
    let mut data = [0; 14];
    machine.shm().unwrap().open("file").unwrap().read_at(0, &mut data).unwrap();
    assert_eq!(&data, b"from the guest");
}
