//! Boots real machines.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use unkernel_aot::{Command, Error, Exit, Machine, MemDisk};

const LIMIT: Duration = Duration::from_secs(120);

fn sh(script: &str) -> Command {
    Command::new("sh").arg("-c").arg(script).timeout(LIMIT)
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

/// Default deny: no network device but loopback, no disk but the result's.
#[test]
fn sees_no_host_devices() {
    let out = sh("ls /sys/class/net; ls /sys/class/block | grep wd").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let words: Vec<_> = text.split_whitespace().filter(|w| *w != "lo").collect();
    assert_eq!(words, ["wda"]);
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
