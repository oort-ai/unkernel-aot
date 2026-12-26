//! Directories of the host in the guest.

mod common;

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use common::MaybeJit;
use unkernel_aot::{Command, Error};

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
    Command::new("sh").args(["-c", script]).timeout(Duration::from_secs(60)).maybe_jit()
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
