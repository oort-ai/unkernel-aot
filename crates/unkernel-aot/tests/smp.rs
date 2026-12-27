//! Machines with several processors.
#![cfg(feature = "smp")]

mod common;

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::WithFeatures;
use unkernel_aot::{Command, Error, Exit, Machine, Snapshot};

const LIMIT: Duration = Duration::from_secs(90);

fn sh(cpus: usize, script: &str) -> Command {
    Command::new("sh").args(["-c", script]).timeout(LIMIT).with_features().cpus(cpus)
}

fn stdout(command: &Command) -> String {
    let out = command.output().unwrap();
    assert_eq!((out.code, String::from_utf8_lossy(&out.stderr)), (0, "".into()));
    String::from_utf8(out.stdout).unwrap()
}

/// Waits for the program to have written `text`.
fn expect(from: &mut impl Read, text: &str) {
    let mut read = vec![0; text.len()];
    let end = from.read_exact(&mut read);
    assert_eq!(String::from_utf8_lossy(&read), text, "{end:?}");
}

/// Loops that use as many processors.
fn busy(n: usize) -> String {
    format!("for i in $(seq {n}); do while :; do :; done & done;")
}

#[test]
fn has_as_many_as_it_should() {
    for cpus in [1, 2, 3, 16] {
        let found = stdout(&sh(cpus, "nproc; grep -c ^processor /proc/cpuinfo"));
        assert_eq!(found, format!("{cpus}\n{cpus}\n"));
    }
    for cpus in [0, 17] {
        for result in
            [sh(cpus, "true").output().map(|_| ()), Machine::builder().cpus(cpus).spawn().map(|_| ())]
        {
            let Err(Error::Config(why)) = result else { panic!("{cpus} processors: {result:?}") };
            assert!(why.contains("1 to 16"), "{why}");
        }
    }
}

/// Programs on all processors get the results that they get on one.
#[test]
fn many_programs_at_once() {
    let script = "for i in 1 2 3 4 5 6; do
            (seq $((i * 1000)) | sort -r | gzip | gunzip | sort -n | sha256sum > /tmp/$i) &
        done; wait; cat /tmp/[1-6]";
    let expected = stdout(&sh(1, script));
    assert_eq!(expected.lines().count(), 6);
    assert_eq!(stdout(&sh(4, script)), expected);
}

/// A process starts on one, and goes on elsewhere.
#[test]
fn processes_move() {
    let script = "i=0; while [ $i -lt 150 ]; do
            echo $i | cat | cat | (read x; [ $x = $i ] && echo -n .); i=$((i + 1))
        done; mkfifo /tmp/a /tmp/b
        (while read x; do echo $((x + 1)); done < /tmp/a > /tmp/b) &
        exec 3> /tmp/a 4< /tmp/b; x=0
        while [ $x -lt 500 ]; do echo $x >&3; read x <&4; done; echo $x";
    assert_eq!(stdout(&sh(4, script)), ".".repeat(150) + "500\n");
}

/// Each processor of the guest is a thread of the host, so they all make progress in the
/// time of one.
#[test]
fn all_processors_are_used() {
    // The state and the processor are the 3rd and 39th fields, and the program's name in
    // parentheses the second.
    let script = busy(3)
        + "for i in $(seq 40); do
            cut -d')' -f2- /proc/[0-9]*/stat 2> /dev/null | cut -d' ' -f2,38 | grep ^R; usleep 20000
        done | cut -d' ' -f2 | sort -u; kill $(jobs -p)";
    let used = stdout(&sh(3, &script));
    assert_eq!(used, "0\n1\n2\n");
}

/// The machine ends with its program, whatever the others do.
#[test]
fn ends_with_busy_processors() {
    let out = sh(4, &(busy(6) + "echo end; exit 3")).output().unwrap();
    assert_eq!((out.code, &out.stdout[..]), (3, &b"end\n"[..]));

    let started = Instant::now();
    let r = sh(4, &(busy(6) + "wait")).timeout(Duration::from_secs(3)).output();
    assert!(matches!(r, Err(Error::TimedOut)), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(20));

    // Dropping it waits for its threads.
    let mut child = sh(4, &(busy(6) + "echo ready; wait")).spawn().unwrap();
    expect(child.stdout.as_mut().unwrap(), "ready\n");
    drop(child);
}

/// The kernel gives up on a processor that is not the first one.
#[test]
fn panic_of_another_processor() {
    // Like above.
    let script = busy(3)
        + "while :; do set -- $(cut -d')' -f2- /proc/$$/stat)
            shift 36; [ $1 != 0 ] && echo c > /proc/sysrq-trigger; done";
    let error = sh(4, &script).output().unwrap_err();
    assert!(error.to_string().contains("sysrq triggered crash"), "{error}");
}

#[test]
fn snapshots() {
    let script = busy(2)
        + "cat /dev/zero | gzip > /dev/null & echo ready; read x; nproc; echo $x; \
                            seq 1000 | sort -n | md5sum; kill $(jobs -p)";
    let mut child = sh(3, &script).stdin_piped().spawn().unwrap();
    expect(child.stdout.as_mut().unwrap(), "ready\n");
    let snapshot = child.snapshot().unwrap();
    let mut file = Vec::new();
    snapshot.write_to(&mut file).unwrap();
    let read = Snapshot::read_from(&file[..]).unwrap();
    let hash = stdout(&sh(1, "seq 1000 | sort -n | md5sum"));
    for (i, snapshot) in [&snapshot, &read, &snapshot].into_iter().enumerate() {
        let restored = Command::restore(snapshot).timeout(LIMIT).with_features().cpus(3);
        assert_eq!(stdout(&restored.stdin(format!("{i}\n"))), format!("3\n{i}\n{hash}"));
    }
    // It goes on, and can be saved again.
    let again = child.snapshot().unwrap();
    let restored = Command::restore(&again).timeout(LIMIT);
    assert_eq!(stdout(&restored.stdin("again\n")), format!("3\nagain\n{hash}"));
    child.stdin.as_mut().unwrap().write_all(b"first\n").unwrap();
    expect(child.stdout.as_mut().unwrap(), &format!("3\nfirst\n{hash}"));

    for cpus in [1, 2, 4] {
        let result = Command::restore(&snapshot).cpus(cpus).spawn().map(|_| ());
        let Err(Error::Config(why)) = result else { panic!("{cpus} processors: {result:?}") };
        assert!(why.contains("processors"), "{why}");
    }
}

/// A machine that is saved while its processors start, or before.
#[test]
fn snapshots_while_it_boots() {
    for wait in [0, 20, 40, 60, 80, 100] {
        let child = sh(4, "nproc; echo hello").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(wait));
        match child.snapshot() {
            Ok(snapshot) => {
                let out = Command::restore(&snapshot).timeout(LIMIT).output().unwrap();
                assert!(out.success() && b"4\nhello\n".ends_with(&out.stdout), "{out:?}");
            }
            Err(Error::Snapshot(why)) if why.contains("ended") => {}
            Err(e) => panic!("{e}"),
        }
        assert_eq!(child.wait_with_output().unwrap().stdout, b"4\nhello\n");
    }
}

/// Without `Command`, the processors start after the boot.
#[test]
fn stock_machine() {
    let seen: Arc<Mutex<Vec<u8>>> = Arc::default();
    let sink = seen.clone();
    let mut machine = Machine::builder()
        .cpus(3)
        .console(move |bytes| sink.lock().unwrap().extend(bytes))
        .timeout(LIMIT)
        .spawn()
        .unwrap();
    // The console echoes what is typed, so that has to look different.
    machine.write("while [ $(nproc) != 3 ]; do :; done; echo n''ow 3; poweroff -f\n");
    assert_eq!(machine.wait(), Exit::Halt(0));
    let seen = seen.lock().unwrap();
    assert!(String::from_utf8_lossy(&seen).contains("now 3"));
}
