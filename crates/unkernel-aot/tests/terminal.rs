//! Programs on a terminal.

mod common;

use std::io::{Read, Write};
use std::time::Duration;

use common::WithFeatures;
use unkernel_aot::{Child, Command, Error};

fn sh(script: &str) -> Command {
    let command = Command::new("sh").args(["-c", script]).timeout(Duration::from_secs(60));
    command.with_features().terminal(80, 24)
}

/// Reads until the output ends with `text`.
fn expect(child: &mut Child, text: &str) -> String {
    let (mut read, mut byte) = (Vec::new(), [0]);
    while !read.ends_with(text.as_bytes()) {
        let n = child.stdout.as_mut().unwrap().read(&mut byte).unwrap();
        assert!(n > 0, "only {:?}", String::from_utf8_lossy(&read));
        read.push(byte[0]);
    }
    String::from_utf8(read).unwrap()
}

#[test]
fn is_a_terminal() {
    let out = sh("tty; stty size; echo $TERM; [ -t 0 ] && [ -t 1 ] && [ -t 2 ] && echo yes >&2; exit 3");
    let out = out.output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "/dev/hvc0\r\n24 80\r\nxterm\r\nyes\r\n");
    assert_eq!((out.code, out.stderr), (3, vec![]));
}

/// As with `docker run -it`: no "can't access tty; job control turned off".
#[test]
fn shell_with_job_control() {
    let command = Command::new("sh").arg("-i").env("PS1", "> ").timeout(Duration::from_secs(60));
    let mut child = command.with_features().terminal(80, 24).stdin_piped().spawn().unwrap();
    let mut keys = child.stdin.take().unwrap();
    assert_eq!(expect(&mut child, "> "), "> ");
    // Ctrl-C ends the program, and not the shell.
    // It says so itself: until it has the terminal, the shell would get this.
    keys.write_all(b"sh -c 'echo $((6 * 7)); exec sleep 1000'\r").unwrap();
    expect(&mut child, "\r\n42\r\n");
    keys.write_all(b"\x03").unwrap();
    expect(&mut child, "> ");
    keys.write_all(b"sleep 1000 &\rjobs\r").unwrap();
    expect(&mut child, "Running");
    expect(&mut child, "> ");
    keys.write_all(b"kill %1; exit 5\r").unwrap();
    assert_eq!(child.wait().unwrap(), 5);
}

#[test]
fn input_ends_with_a_key() {
    let out = sh("cat").stdin("one\n\x04").output().unwrap();
    assert_eq!((out.code, String::from_utf8_lossy(&out.stdout)), (0, "one\r\none\r\n".into()));
}

#[test]
fn changes_its_size() {
    let mut child =
        sh("trap 'stty size; exit' WINCH; echo ready; while :; do sleep 0.1; done").spawn().unwrap();
    expect(&mut child, "ready\r\n");
    child.resize(132, 50);
    expect(&mut child, "50 132\r\n");
    assert_eq!(child.wait().unwrap(), 0);
}

/// Also what comes last, and if there is more than the host keeps.
#[test]
fn everything_arrives() {
    let out = sh("stty -opost; seq 400000").output().unwrap();
    let expected: String = (1..=400_000).map(|i| format!("{i}\n")).collect();
    assert!(String::from_utf8(out.stdout).unwrap() == expected);
}

#[test]
fn nobody_reads() {
    let mut child = sh("seq 400000; exit 4").spawn().unwrap();
    drop(child.stdout.take());
    assert_eq!(child.wait().unwrap(), 4);

    // It waits, and can still be stopped.
    let mut child = sh("yes").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    child.kill();
    assert!(child.wait().is_err());
}

#[test]
fn users_have_theirs() {
    let out = sh("id -u; echo hello > /dev/tty; tty").user("1000:1000").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "1000\r\nhello\r\n/dev/hvc0\r\n");
}

#[test]
fn is_not_saved() {
    let child = sh("sleep 100").spawn().unwrap();
    let Err(Error::Snapshot(why)) = child.snapshot() else { panic!() };
    assert_eq!(why, "the program has a terminal");
}
