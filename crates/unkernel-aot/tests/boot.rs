//! Boots real machines.

mod common;

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::WithFeatures;
use unkernel_aot::{Command, Error, Exit, Machine, MemDisk};

const LIMIT: Duration = Duration::from_secs(120);

fn sh(script: &str) -> Command {
    Command::new("sh").arg("-c").arg(script).timeout(LIMIT).with_features()
}

#[test]
fn echo() {
    let out = Command::new("echo").args(["hello", "it's  $HOME"]).timeout(LIMIT).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello it's  $HOME\n");
    assert_eq!(out.stderr, b"");
    assert!(out.success());
}

#[test]
fn is_linux_on_arm64() {
    let out = Command::new("uname").arg("-sm").timeout(LIMIT).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "Linux aarch64\n");
}

#[test]
fn streams_and_exit_code() {
    let out = sh("cat; echo oops >&2; exit 7").stdin("from the host").output().unwrap();
    assert_eq!(out.stdout, b"from the host");
    assert_eq!(out.stderr, b"oops\n");
    assert_eq!(out.code, 7);
}

#[test]
fn binary_output_across_blocks() {
    let data: Vec<u8> = (0..300_001u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let out = sh("tee /dev/stderr").stdin(data.clone()).output().unwrap();
    assert!(out.stdout == data, "stdout differs");
    assert!(out.stderr == data, "stderr differs");
}

#[test]
fn environment_directory_and_files() {
    let out = sh("echo $GREETING; pwd; ./tool; env | wc -l")
        .env("GREETING", "hi there")
        .current_dir("/opt/x")
        .file("/opt/x/tool", 0o755, "#!/bin/sh\necho tool runs\n")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("hi there\n/opt/x\ntool runs\n"), "{text}");
}

#[test]
fn missing_program() {
    let out = Command::new("no-such-program").timeout(LIMIT).output().unwrap();
    assert_eq!(out.code, 127);
    assert!(!out.stderr.is_empty());
}

#[test]
fn many_processes_and_pipes() {
    let out = sh("i=0; while [ $i -lt 40 ]; do (echo $i) & i=$((i+1)); done | sort -n | tail -1; wait")
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"39\n");
}

/// The streams are pipes. Files would be truncated here.
#[test]
fn reopens_its_streams() {
    let out = sh("echo a; echo b > /dev/stdout; echo c; echo d > /dev/stderr; echo e >&2").output().unwrap();
    assert_eq!((&out.stdout[..], &out.stderr[..]), (&b"a\nb\nc\n"[..], &b"d\ne\n"[..]));
}

/// The sleep still has the streams open.
#[test]
fn ends_with_its_program() {
    let started = Instant::now();
    let out = sh("sleep 1000 & echo started; kill -TERM $$").output().unwrap();
    assert!(started.elapsed() < Duration::from_secs(60));
    assert_eq!((&out.stdout[..], &out.stderr[..], out.code), (&b"started\n"[..], &b""[..], 128 + 15));
}

#[test]
fn runs_as_another_user() {
    let out = sh("id -u; id -g; echo $HOME; cat; echo x > /dev/stdout")
        .user("1000:1001")
        .stdin("in\n")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "1000\n1001\n/\nin\nx\n");
    let r = sh("true").user("nosuchuser").output();
    assert!(r.unwrap_err().to_string().contains("no user nosuchuser"));
}

/// The output comes while the program runs, and what it reads can depend on that.
#[test]
fn talks_to_a_running_program() {
    let mut child = sh("echo ready; while read -r l; do echo \"got $l\"; echo x >&2; done; exit 4")
        .stdin_piped()
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines().map(Result::unwrap);
    assert_eq!(lines.next().unwrap(), "ready");
    for word in ["a", "b", "c"] {
        writeln!(stdin, "{word}").unwrap();
        assert_eq!(lines.next().unwrap(), format!("got {word}"));
    }
    assert_eq!(child.wait_timeout(Duration::from_millis(50)).unwrap(), None);
    drop(stdin);
    assert_eq!(lines.next(), None);
    assert_eq!((child.wait().unwrap(), child.wait().unwrap()), (4, 4));
    let mut stderr = String::new();
    child.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
    assert_eq!(stderr, "x\nx\nx\n");
}

/// More than the guest has memory for, both ways.
#[test]
fn streams_more_than_fits() {
    const SIZE: usize = 100 << 20;
    let mut child = Command::new("cat").memory_mib(64).timeout(LIMIT).stdin_piped().spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let chunk = |i: usize| vec![(i % 251) as u8; 1 << 16];
    std::thread::scope(|s| {
        s.spawn(move || (0..SIZE >> 16).for_each(|i| stdin.write_all(&chunk(i)).unwrap()));
        let mut buf = vec![0; 1 << 16];
        for i in 0..SIZE >> 16 {
            stdout.read_exact(&mut buf).unwrap();
            assert!(buf == chunk(i), "chunk {i} differs");
        }
        assert_eq!(stdout.read(&mut buf).unwrap(), 0);
    });
    assert_eq!(child.wait().unwrap(), 0);
}

#[test]
fn closed_streams() {
    // Nobody reads: the program ends, by SIGPIPE.
    let mut child = sh("while :; do echo y || exit 9; done").spawn().unwrap();
    drop(child.stdout.take());
    assert!([9, 128 + 13].contains(&child.wait().unwrap()));
    // The program does not read.
    let mut child = sh("exec < /dev/null; sleep 1000").stdin_piped().spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let error = (0..1000).find_map(|_| stdin.write_all(&[0; 1 << 16]).err());
    assert_eq!(error.unwrap().kind(), ErrorKind::BrokenPipe);
    child.kill();
    assert!(matches!(child.wait(), Err(Error::Machine { exit: Exit::Stopped, .. })));
    // Data that is not read does not keep the program from ending.
    let out = sh("exit 3").stdin(vec![0; 1 << 20]).output().unwrap();
    assert_eq!(out.code, 3);
}

#[test]
fn too_much_output() {
    let r = Command::new("yes").timeout(LIMIT).max_output(1 << 20).output();
    assert!(matches!(r, Err(Error::TooMuchOutput)), "{r:?}");
}

/// The guest never sleeps here, so stopping relies on its clock reads.
#[test]
fn timeout_stops_a_busy_guest() {
    let started = Instant::now();
    let r = sh("while :; do :; done").timeout(Duration::from_secs(3)).output();
    assert!(matches!(r, Err(Error::TimedOut)), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn guest_sleep_takes_real_time() {
    let started = Instant::now();
    assert!(sh("sleep 1").output().unwrap().success());
    assert!(started.elapsed() >= Duration::from_secs(1));
}

/// Default deny: no network device but loopback, and no disk.
#[test]
fn sees_no_host_devices() {
    let out = sh("ls /sys/class/net; ls /sys/class/block | grep wd; true").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let words: Vec<_> = text.split_whitespace().filter(|w| *w != "lo").collect();
    assert_eq!(words, [""; 0]);
}

#[test]
fn console_and_disks() {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let disk = MemDisk::new(1 << 20);
    disk.write(512, b"written by the host").unwrap();
    let mut machine =
        Machine::builder().disk(disk.clone()).console(move |b| drop(tx.send(b.to_vec()))).spawn().unwrap();
    let mut seen = String::new();
    let mut wait_for = |what: &str| {
        let until = Instant::now() + LIMIT;
        while !seen.contains(what) {
            let left = until.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(b) => seen += &String::from_utf8_lossy(&b),
                Err(e) => panic!("{e} waiting for {what:?}; the console shows:\n{seen}"),
            }
        }
    };
    wait_for("# ");
    machine.write("dd if=/dev/wda bs=512 skip=1 count=1 2>/dev/null | cut -c1-19\n");
    wait_for("written by the host");
    machine.write("echo by-the-guest | dd of=/dev/wda conv=notrunc 2>/dev/null; sync; echo do''ne\n");
    wait_for("done");
    machine.write("poweroff -f\n");
    let exit = machine.wait_timeout(LIMIT);
    assert_eq!(exit, Some(Exit::Halt(0)));
    let mut buf = [0; 12];
    disk.read(0, &mut buf).unwrap();
    assert_eq!(&buf, b"by-the-guest");
}

#[test]
fn stop_and_drop() {
    let mut machine = Machine::builder().spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    machine.stop();
    assert_eq!(machine.wait(), Exit::Stopped);
    drop(Machine::builder().spawn().unwrap());
}

#[test]
fn too_little_memory_is_an_error() {
    assert!(matches!(Machine::builder().memory_mib(16).spawn(), Err(Error::Config(_))));
}

/// Without an image, the files that this takes are the program's own.
#[test]
fn supplementary_groups() {
    let groups = "root:x:0:\nextra:x:70:root\n";
    let command = sh("id -G; cat /etc/group; wc -l < /etc/passwd").file("/etc/group", 0o644, groups);
    let out = command.output().unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("0 70\n{groups}1\n"));
}

#[test]
fn addresses_are_random_unless_told() {
    let script = "for i in 1 2 3; do head -n 1 /proc/self/maps | cut -d ' ' -f 1; done | sort -u | wc -l";
    let command = Command::new("sh").args(["-c", script]).with_features();
    for (command, expected) in [(command.clone(), "3\n"), (command.fixed_addresses(true), "1\n")] {
        let out = command.output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
    }
}
