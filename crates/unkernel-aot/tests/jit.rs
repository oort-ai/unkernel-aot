//! Programs that run long enough to be compiled.

#![cfg(feature = "jit")]

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use unkernel_aot::{Command, Error, JitProfile};

const LIMIT: Duration = Duration::from_secs(120);

fn sh(script: &str) -> Command {
    Command::new("sh").args(["-c", script]).timeout(LIMIT).jit(true)
}

fn run(command: &Command) -> String {
    let out = command.output().unwrap();
    assert!(out.success() && out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn hashes_are_right() {
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let expected: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(run(&sh("sha256sum").stdin(data)), format!("{expected}  -\n"));
}

/// Integers, floats, strings, sorting, compression, and many processes that share
/// the slots for compiled code.
const MANY: &str = r#"
        awk 'BEGIN { for (i = 1; i < 8000; i++) { s += sin(i) * i / 7; t = (t * 31 + i) % 1000003 }
                     printf "%.12g %d\n", s, t }'
        seq 8000 | awk '{ print $1 * 7919 % 20011 }' | sort -n | md5sum
        seq 10000 | gzip | gunzip | sha1sum
        seq 3000 | sed 's/\([0-9]\)\1/<\1>/g' | grep -c '<'
        i=0; while [ $i -lt 5000 ]; do i=$((i + 1)); x=$(((x * 1103515245 + 12345) % 2147483648)); done; echo $x
        for i in 1 2 3 4; do (seq 1 3000 | awk -v n=$i '{ s += $1 * n } END { print s }') > /tmp/$i & done
        wait; cat /tmp/1 /tmp/2 /tmp/3 /tmp/4
        head -c 100000 /dev/zero | tr '\0' 'a' | fold -w 100 | wc -lc
    "#;

#[test]
fn computes_like_the_interpreter() {
    assert_eq!(run(&sh(MANY)), run(&sh(MANY).jit(false)));
}

/// Several machines use a profile at once, and others after them.
#[test]
fn computes_the_same_with_a_profile() {
    let profile = JitProfile::new();
    let command = sh(MANY).fixed_addresses(true).jit_profile(&profile);
    let expected = run(&sh(MANY).jit(false));
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| assert_eq!(run(&command), expected));
        }
    });
    assert_eq!(run(&command), expected);
    // Programs at random addresses, too.
    assert_eq!(run(&command.fixed_addresses(false)), expected);
}

/// Interrupts still reach a program that only runs compiled code.
#[test]
fn compiled_loops_can_be_interrupted() {
    let script = "(while :; do :; done) & sleep 1; kill $!; wait $! 2>/dev/null; echo $?";
    assert_eq!(run(&sh(script)), "143\n");

    let started = Instant::now();
    let limit = Duration::from_secs(2);
    let result = sh("while :; do :; done").timeout(limit).output();
    assert!(matches!(result, Err(Error::TimedOut)), "{result:?}");
    assert!(started.elapsed() < limit * 5);
}
