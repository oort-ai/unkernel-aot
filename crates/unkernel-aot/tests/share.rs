//! Directories of the host in the guest.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use common::WithFeatures;
use unkernel_aot::{Child, Command, Error, Snapshot};

/// A new directory, which is removed at the end.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("unkernel-aot-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) -> &Self {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
        self
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sh(script: &str) -> Command {
    Command::new("sh").args(["-c", script]).timeout(Duration::from_secs(60)).with_features()
}

/// Runs it, and returns what it wrote to both streams.
fn run(command: Command) -> String {
    let out = command.output().unwrap();
    String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
}

#[test]
fn reads_and_writes() {
    let (input, output) = (Temp::new("in"), Temp::new("out"));
    input.write("a", "one\n").write("b/c", "two\n");
    let script = "
        cat /in/a /in/b/c > /out/both
        cd /out && mkdir -p d/e && echo 1 > d/e/f && echo 2 >> d/e/f
        mv d/e d/g && cp d/g/f copy && ln copy hard && rm copy
        echo long line > cut && truncate -s 4 cut
        echo gone > gone && exec 3< gone && rm gone && cat <&3
        cat /in/none; ls d; df /out | wc -l";
    let command = sh(script).share(&input.0, "/in").share_writable(&output.0, "/out/");
    assert_eq!(run(command), "gone\ng\n2\ncat: can't open '/in/none': No such file or directory\n");
    assert_eq!(output.read("both"), "one\ntwo\n");
    assert_eq!((output.read("d/g/f"), output.read("hard")), ("1\n2\n".into(), "1\n2\n".into()));
    assert_eq!(output.read("cut"), "long");
    assert!(!output.0.join("copy").exists() && !output.0.join("gone").exists());
}

#[test]
fn shares_are_read_only_by_default() {
    let dir = Temp::new("read-only");
    dir.write("a", "one\n");
    // Also for a guest that can mount it again.
    let script = "cd /in; mount -o remount,rw /in; echo x > b; echo x > a; rm a; cat a";
    let out = run(sh(script).share(&dir.0, "/in"));
    assert!(out.starts_with("one\n"), "{out}");
    assert_eq!(out.matches("Read-only file system").count(), 3, "{out}");
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    assert_eq!(dir.read("a"), "one\n");
}

#[test]
fn much_data_and_many_files() {
    let dir = Temp::new("much");
    let data: Vec<u8> = (0..20 << 20).map(|i| (i / 1000 % 251) as u8).collect();
    dir.write("data", &data);
    for i in 0..3000 {
        dir.write(&format!("many/a file with a rather long name {i}"), "");
    }
    let script = "cp /d/data /d/copy; ls /d/many | sort -u | wc -l; rm -r /d/many; ls /d";
    assert_eq!(run(sh(script).share_writable(&dir.0, "/d")), "3000\ncopy\ndata\n");
    assert!(fs::read(dir.0.join("copy")).unwrap() == data);
}

#[test]
fn sees_what_the_host_changes() {
    let dir = Temp::new("changes");
    dir.write("a", "one\n");
    let script = "cat /d/a; echo > /d/ready; until [ -e /d/go ]; do sleep 0.1; done; sleep 1.1; cat /d/a";
    let child = sh(script).share_writable(&dir.0, "/d").spawn().unwrap();
    while !dir.0.join("ready").exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    dir.write("a", "two\n").write("go", "");
    assert_eq!(child.wait_with_output().unwrap().stdout, b"one\ntwo\n");
}

#[test]
fn files_belong_to_the_user() {
    let dir = Temp::new("user");
    dir.write("a", "");
    let script =
        "stat -c '%u:%g' /d /d/a; echo x > /d/b; stat -c %u /d/b; chown 0 /d/b 2> /dev/null; echo $?";
    let command = sh(script).user("1000:100").share_writable(&dir.0, "/d");
    assert_eq!(run(command), "1000:100\n1000:100\n1000\n1\n");
    assert_eq!(dir.read("b"), "x\n");
}

#[cfg(unix)]
#[test]
fn modes_and_links() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = Temp::new("modes");
    dir.write("script", "#!/bin/sh\necho ran\n").write("secret", "of the host\n");
    let share = dir.0.join("share");
    fs::create_dir(&share).unwrap();
    fs::rename(dir.0.join("script"), share.join("script")).unwrap();
    std::os::unix::fs::symlink(dir.0.join("secret"), share.join("out")).unwrap();
    std::os::unix::fs::symlink("../etc/hostname", share.join("up")).unwrap();
    let script = "cd /d; chmod 750 script; ./script; touch -d @1000000000 script; ln -s script link; ./link
        readlink link; chmod 4755 script 2> /dev/null || echo no; mkfifo p 2> /dev/null || echo no
        echo of the guest > /etc/hostname; cat up; cat out 2> /dev/null || echo no";
    let command = sh(script).share_writable(&share, "/d");
    assert_eq!(run(command), "ran\nran\nscript\nno\nno\nof the guest\nno\n");
    let script = fs::metadata(share.join("script")).unwrap();
    assert_eq!((script.permissions().mode() & 0o7777, script.mtime()), (0o750, 1_000_000_000));
    assert_eq!(fs::read_link(share.join("link")).unwrap(), std::path::Path::new("script"));
}

#[test]
fn refuses_what_cannot_be_shared() {
    let dir = Temp::new("refuses");
    dir.write("file", "");
    for (host, guest) in [("none", "/d"), ("file", "/d"), (".", "/"), (".", "/d/../e")] {
        let error = Command::new("true").share(dir.0.join(host), guest).output().unwrap_err();
        assert!(matches!(error, Error::Config(_)), "{host} {guest}: {error}");
    }
    // A directory cannot be made there.
    let error = sh("").file("/a", 0o644, "").share(&dir.0, "/a/b").output().unwrap_err();
    assert!(error.to_string().contains("cannot share a directory at /a/b"), "{error}");
}

/// Starts it, waits until it writes `ready`, and saves it.
fn start(command: Command) -> (Child, Snapshot) {
    let mut child = command.stdin_piped().spawn().unwrap();
    let mut line = [0; 6];
    child.stdout.as_mut().unwrap().read_exact(&mut line).unwrap();
    assert_eq!(&line, b"ready\n");
    let snapshot = child.snapshot().unwrap();
    (child, snapshot)
}

fn restore(snapshot: &Snapshot) -> Command {
    Command::restore(snapshot).timeout(Duration::from_secs(60)).with_features()
}

#[test]
fn restored_programs_see_the_files_of_now() {
    let (input, output) = (Temp::new("restored-in"), Temp::new("restored-out"));
    input.write("a", "one\n").write("sub/b", "b1\n").write("list/x", "");
    output.write("log", "log\n");
    // It knows everything of the files when it is saved, and is in one of the directories.
    let script = "cd /in/sub; exec 3< ../a 4>> /out/log; read y <&3
        { cat b; ls ../list; cat ../none; } > /dev/null 2>&1; echo before >&4; echo ready; read x
        cat ../a b; ls ../list; cat ../none; cat <&3; echo after $x >&4; cat /out/log";
    let (mut child, snapshot) = start(sh(script).share(&input.0, "/in").share_writable(&output.0, "/out"));
    assert_eq!(output.read("log"), "log\nbefore\n");
    let mut file = Vec::new();
    snapshot.write_to(&mut file).unwrap();
    let snapshot = Snapshot::read_from(&file[..]).unwrap();

    // The same length, so that only the time tells. The program is still there.
    input.write("a", "two\nmore\n").write("sub/b", "b2\n").write("list/y", "").write("none", "now\n");
    let shared = || restore(&snapshot).share_writable(&output.0, "/out/").share(&input.0, "/in");
    let expected = |log: &str| format!("two\nmore\nb2\nx\ny\nnow\nmore\n{log}");
    let out = shared().stdin("1\n").output().unwrap();
    let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert_eq!(text, expected("log\nbefore\nafter 1\n"));

    // Other directories, whose files look the same from outside.
    let (input2, output2) = (Temp::new("restored-in2"), Temp::new("restored-out2"));
    input2.write("a", "ONE\n").write("sub/b", "B1\n").write("list/z", "").write("none", "");
    output2.write("log", "");
    #[cfg(unix)]
    for name in ["a", "sub/b"] {
        let time = fs::metadata(input.0.join(name)).unwrap().modified().unwrap();
        fs::File::options().write(true).open(input2.0.join(name)).unwrap().set_modified(time).unwrap();
    }
    let command = restore(&snapshot).share(&input2.0, "/in").share_writable(&output2.0, "/out");
    assert_eq!(run(command.stdin("2\n")), "ONE\nB1\nz\nafter 2\n");

    // Nothing of this has harmed the first one.
    child.stdin.as_mut().unwrap().write_all(b"0\n").unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(output.read("log"), "log\nbefore\nafter 1\nafter 0\n");
    assert_eq!(child.wait_with_output().unwrap().code, 0);
}

/// A program can be anywhere in its directory, and get another one.
#[test]
fn restored_programs_can_move() {
    let (one, two) = (Temp::new("move1"), Temp::new("move2"));
    for (dir, name) in [(&two, "two"), (&one, "one")] {
        dir.write("a", name).write("sub/b", name).write(&format!("sub/{name}"), "");
    }
    for cwd in ["/d", "/d/sub"] {
        let script = "ls -R /d > /dev/null; exec 3< /d/sub; echo ready; read x
            ls . > /dev/null && ls .. /d > /dev/null && ls /d/sub /proc/self/fd/3/
            stat -c %n . /d /d/sub; cat /d/a /d/sub/b; echo x > new && ls /d/new /d/sub/new; pwd -P";
        let (child, snapshot) = start(sh(script).current_dir(cwd).share_writable(&one.0, "/d"));
        drop(child);
        for (dir, name) in [(&one, "one"), (&two, "two")] {
            let out = run(restore(&snapshot).share_writable(&dir.0, "/d"));
            let list = |dir| format!("{dir}:\nb\n{name}\n");
            let new = &format!("{cwd}/new");
            let none = if cwd == "/d" { "/d/sub/new" } else { "/d/new" };
            let expected = [
                list("/d/sub"),
                format!("\n{}", list("/proc/self/fd/3/")),
                format!(".\n/d\n/d/sub\n{name}{name}"),
            ];
            assert!(out.starts_with(&expected.concat()), "{cwd} {name}: {out}");
            assert!(out.contains(new) && out.contains(&format!("{cwd}\n")), "{out}");
            assert!(out.contains(&format!("ls: {none}: No such file")), "{out}");
            assert!(!out.contains("Stale"), "{out}");
            fs::remove_file(dir.0.join(cwd.trim_start_matches("/d").trim_matches('/')).join("new")).unwrap();
        }
    }
}

#[test]
fn files_that_a_restored_program_has_lost() {
    let dir = Temp::new("lost");
    dir.write("a", "a\n").write("b", "b\n").write("c", "c\n");
    let script = "exec 3< /d/a 4< /d/b 5< /d/c; rm /d/a; echo ready; read x
        cat <&3; cat <&4; cat <&5; echo new > /d/a; cat /d/a";
    let (child, snapshot) = start(sh(script).share_writable(&dir.0, "/d"));
    drop(child);
    fs::remove_file(dir.0.join("b")).unwrap();
    let out = run(restore(&snapshot).share_writable(&dir.0, "/d"));
    assert!(out.starts_with("c\nnew\n"), "{out}");
    assert_eq!(out.matches("Stale file handle").count(), 2, "{out}");
}

/// Whatever a program was doing with its files when it was saved.
#[test]
fn saves_programs_that_use_files() {
    let dir = Temp::new("busy");
    let data: Vec<u8> = (0..3 << 20).map(|i| (i / 1000 % 251) as u8).collect();
    dir.write("data", &data);
    for i in 0..300 {
        dir.write(&format!("many/a file with a rather long name {i}"), i.to_string());
    }
    // All of it can be done twice, because the saved program goes on for a moment.
    let script = "cd /d; for i in 1 2 3 4 5 6; do
            cat data > copy$i; mkdir -p new/$i; cat many/* | md5sum > new/$i/sum & ls many | wc -l; wait
            find many | sort | md5sum > new/$i/names; mv -f new/$i/names new/$i/list; cmp data copy$i
        done; cat new/*/* | sort -u | wc -l; echo end";
    let mut child = sh(script).share_writable(&dir.0, "/d").spawn().unwrap();
    let mut count = 0;
    while child.wait_timeout(Duration::from_millis(60)).unwrap().is_none() && count < 15 {
        let snapshot = child.snapshot().unwrap();
        drop(child);
        child = restore(&snapshot).share_writable(&dir.0, "/d").spawn().unwrap();
        count += 1;
    }
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert_eq!(text, format!("{}2\nend\n", "300\n".repeat(6)));
    assert!(count > 2, "{count}");
    for i in 1..=6 {
        assert!(fs::read(dir.0.join(format!("copy{i}"))).unwrap() == data);
    }
}

#[test]
fn restored_programs_need_their_directories() {
    let dir = Temp::new("needs");
    let (child, snapshot) = start(sh("echo ready; read x; echo $x").share(&dir.0, "/a"));
    drop(child);
    let bad = [
        (restore(&snapshot), "a read-only directory at /a"),
        (restore(&snapshot).share(&dir.0, "/b"), "a read-only directory at /a"),
        (restore(&snapshot).share_writable(&dir.0, "/a"), "a read-only directory at /a"),
        (restore(&snapshot).share(&dir.0, "/a").share(&dir.0, "/a"), "no such directory at /a"),
        (restore(&snapshot).share(dir.0.join("none"), "/a"), "cannot share"),
    ];
    for (command, expected) in bad {
        match command.output() {
            Err(Error::Config(why)) => assert!(why.contains(expected), "{why}"),
            other => panic!("{other:?}, not {expected}"),
        }
    }
    let out = restore(&snapshot).share(&dir.0, "a/").stdin("x\n").output().unwrap();
    assert_eq!(out.stdout, b"x\n");
}
