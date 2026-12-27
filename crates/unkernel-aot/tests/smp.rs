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
    // Like above. One alone could stay on the first, but not as many as there are.
    let script = "for i in $(seq 4); do
            while read -r line < /proc/self/stat; do
                set -- $line; [ ${39} != 0 ] && echo c > /proc/sysrq-trigger
            done &
        done; wait";
    let error = sh(4, script).output().unwrap_err();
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

/// Starts three threads. Then all four add 1 to the same numbers, 50,000 times, in turn with
/// `ldadd`, `ldaxr` and `stlxr`, `casal`, and under a lock made of `swpa` and `stlr`. The exit
/// code is how many of these have a wrong sum.
#[rustfmt::skip]
const RACE: [u32; 71] = [
    0x1000_0013, 0x9140_0673, 0xd280_0076, 0xd281_e000, 0xf2a0_00a0, 0x9100_03e1, 0xd280_0002,
    0xd280_0003, 0xd280_0004, 0xd280_1b88, 0xd400_0001, 0xb400_00a0, 0xb7f8_0720, 0xf100_06d6,
    0x54ff_fea1, 0xd280_0037, 0x5298_6a15, 0x5280_0021, 0xb821_0262, 0x9101_0264, 0x885f_fc83,
    0x1100_0463, 0x8805_fc83, 0x35ff_ffa5, 0x9102_0264, 0xf940_0083, 0xaa03_03e6, 0x9100_0467,
    0xc8e6_fc87, 0xeb03_00df, 0xaa06_03e3, 0x54ff_ff61, 0x9103_0264, 0xb8a1_8085, 0x35ff_ffe5,
    0xb940_0883, 0x1100_0463, 0xb900_0883, 0x889f_fc9f, 0x7100_06b5, 0x54ff_fd21, 0x9104_0264,
    0xb8e1_0085, 0xb500_0097, 0xd280_0000, 0xd280_0ba8, 0xd400_0001, 0xd280_0f88, 0xd400_0001,
    0x88df_fc85, 0x7100_10bf, 0x54ff_ff81, 0x5281_a801, 0x72a0_0061, 0xd280_0000, 0xb940_0262,
    0x6b01_005f, 0x9a80_0400, 0xb940_4262, 0x6b01_005f, 0x9a80_0400, 0xb940_8262, 0x6b01_005f,
    0x9a80_0400, 0xb940_ca62, 0x6b01_005f, 0x9a80_0400, 0xd280_0bc8, 0xd400_0001, 0xd280_0c60,
    0x17ff_fffd,
];

#[test]
fn atomic_instructions() {
    // One segment for all, with room for the numbers in the next page.
    let mut file = b"\x7fELF\x02\x01\x01".to_vec();
    file.resize(16, 0);
    file.extend([2u16, 183].map(u16::to_le_bytes).concat());
    file.extend(1u32.to_le_bytes());
    file.extend([0x40_1000u64, 64, 0].map(u64::to_le_bytes).concat());
    file.extend(0u32.to_le_bytes());
    file.extend([64u16, 56, 1, 64, 0, 0].map(u16::to_le_bytes).concat());
    file.extend([1u32, 7].map(u32::to_le_bytes).concat());
    let size = 4 * RACE.len() as u64;
    file.extend([0x1000u64, 0x40_1000, 0x40_1000, size, 0x3000, 0x1000].map(u64::to_le_bytes).concat());
    file.resize(0x1000, 0);
    file.extend(RACE.map(u32::to_le_bytes).concat());
    for cpus in [4, 2] {
        let command = Command::new("/tmp/race").file("/tmp/race", 0o755, &file[..]);
        let out = command.timeout(LIMIT).with_features().cpus(cpus).output().unwrap();
        assert_eq!(out.code, 0, "{out:?}");
    }
}
