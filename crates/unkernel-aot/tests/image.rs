//! Boots machines on OCI images. The images are made here, from the bundled
//! busybox, so that no network is needed.

mod common;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::WithFeatures;
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};
use unkernel_aot::{Command, Error, Image, Layer, Snapshot, unkernel_oci};

const LIMIT: Duration = Duration::from_secs(120);

/// busybox, from the kernel's initramfs.
fn busybox() -> Vec<u8> {
    let mut cpio = unkernel_kernel::INITRD;
    loop {
        let field = |i: usize| {
            usize::from_str_radix(std::str::from_utf8(&cpio[6 + 8 * i..][..8]).unwrap(), 16).unwrap()
        };
        let (size, name_len) = (field(6), field(11));
        let data = (110 + name_len).next_multiple_of(4);
        let name = &cpio[110..][..name_len - 1];
        if name.ends_with(b"bin/busybox") && size > 0 {
            return cpio[data..][..size].to_vec();
        }
        assert_ne!(name, b"TRAILER!!!");
        cpio = &cpio[data + size.next_multiple_of(4)..];
    }
}

struct TarLayer(Builder<Vec<u8>>);

impl TarLayer {
    fn new() -> Self {
        Self(Builder::new(Vec::new()))
    }

    fn add(&mut self, kind: EntryType, path: &str, mode: u32, owner: u64, target: &str, data: &[u8]) {
        let mut h = Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_uid(owner);
        h.set_gid(owner);
        h.set_mtime(1_000_000_000);
        h.set_size(data.len() as u64);
        if target.is_empty() {
            self.0.append_data(&mut h, path, data).unwrap();
        } else {
            self.0.append_link(&mut h, path, target).unwrap();
        }
    }

    fn file(&mut self, path: &str, mode: u32, data: impl AsRef<[u8]>) {
        self.add(EntryType::Regular, path, mode, 0, "", data.as_ref());
    }
    fn dir(&mut self, path: &str, mode: u32, owner: u64) {
        self.add(EntryType::Directory, path, mode, owner, "", &[]);
    }
    fn symlink(&mut self, path: &str, target: &str) {
        self.add(EntryType::Symlink, path, 0o777, 0, target, &[]);
    }
    fn hard_link(&mut self, path: &str, target: &str) {
        self.add(EntryType::Link, path, 0o644, 0, target, &[]);
    }

    fn finish(self) -> Vec<u8> {
        self.0.into_inner().unwrap()
    }
}

/// busybox in `/usr/bin`, with `/bin` a link to that, as in distributions.
fn base() -> TarLayer {
    let mut l = TarLayer::new();
    l.dir("usr/bin", 0o755, 0);
    l.symlink("bin", "usr/bin");
    l.file("usr/bin/busybox", 0o755, busybox());
    for applet in ["sh", "cat", "ls", "id", "stat", "readlink", "sha256sum", "wc", "grep", "sleep"] {
        l.symlink(&format!("bin/{applet}"), "busybox");
    }
    l
}

/// Writes an OCI layout, and converts it. Every other layer is compressed.
fn image(name: &str, layers: Vec<TarLayer>, config: serde_json::Value) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let blobs = dir.join("blobs/sha256");
    std::fs::create_dir_all(&blobs).unwrap();
    let hex = |data: &[u8]| Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect::<String>();
    let blob = |media_type: &str, data: &[u8]| {
        std::fs::write(blobs.join(hex(data)), data).unwrap();
        serde_json::json!({
            "mediaType": format!("application/vnd.oci.image.{media_type}"),
            "digest": format!("sha256:{}", hex(data)),
            "size": data.len(),
        })
    };
    let (mut descriptors, mut diff_ids) = (Vec::new(), Vec::new());
    for (i, layer) in layers.into_iter().enumerate() {
        let tar = layer.finish();
        diff_ids.push(format!("sha256:{}", hex(&tar)));
        descriptors.push(if i % 2 == 0 {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(&tar).unwrap();
            blob("layer.v1.tar+gzip", &gz.finish().unwrap())
        } else {
            blob("layer.v1.tar", &tar)
        });
    }
    let config = serde_json::json!({
        "os": "linux", "architecture": "arm64", "config": config,
        "rootfs": { "type": "layers", "diff_ids": diff_ids },
    });
    let config = blob("config.v1+json", config.to_string().as_bytes());
    let manifest = serde_json::json!({ "schemaVersion": 2, "config": config, "layers": descriptors });
    let manifest = blob("manifest.v1+json", manifest.to_string().as_bytes());
    let index = serde_json::json!({ "schemaVersion": 2, "manifests": [manifest] });
    std::fs::write(dir.join("index.json"), index.to_string()).unwrap();

    let file = dir.join("converted.img");
    unkernel_oci::Image::open(&dir, None).unwrap().write_to(&file).unwrap();
    file
}

fn run(command: Command) -> String {
    let out = command.timeout(LIMIT).with_features().output().unwrap();
    assert!(out.success() && out.stderr.is_empty(), "{out:?}\n{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// The kernel's reading of what we wrote.
#[test]
fn layers_and_file_system() {
    let data: Vec<u8> = (0..1_000_003u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let long = format!("/{}", "x/".repeat(2000));
    let mut one = base();
    one.dir("many", 0o755, 0);
    for i in 0..1000 {
        one.file(&format!("many/a-rather-long-file-name-{i}"), 0o644, i.to_string());
    }
    one.file("data", 0o640, &data);
    one.hard_link("again", "data");
    one.symlink("long", &long);
    one.dir("owned", 0o1770, 70_000);
    one.dir("opaque/sub", 0o755, 0);
    for path in ["gone", "opaque/old", "opaque/sub/old", "replaced"] {
        one.file(path, 0o644, "old");
    }
    let mut two = TarLayer::new();
    two.file(".wh.gone", 0, "");
    two.file("opaque/new", 0o644, "");
    two.file("opaque/.wh..wh..opq", 0, "");
    two.file("replaced", 0o600, "new");
    // Through the link from the layer below.
    two.file("bin/greet", 0o755, "#!/bin/sh\necho hello\n");
    let file = image("layers", vec![one, two], serde_json::json!({}));
    let script = r"
        ls many | wc -l; cat many/a-rather-long-file-name-0 many/a-rather-long-file-name-999; echo
        sha256sum < data; stat -c '%h %a %s %Y' data again; readlink long | wc -c
        stat -c '%u %g %a' owned; ls opaque; ls gone 2>&1; cat replaced; echo; /usr/bin/greet
        stat -c '%a %u' /";
    let out = run(Image::open(file).unwrap().program("sh").args(["-c", script]));
    let sum: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    let expected = format!(
        "1000\n0999\n{sum}  -\n2 640 1000003 1000000000\n2 640 1000003 1000000000\n{}\n70000 70000 1770\nnew\n\
         ls: gone: No such file or directory\nnew\nhello\n755 0\n",
        long.len() + 1,
    );
    assert_eq!(out, expected);
}

#[test]
fn applies_the_configuration() {
    let mut l = base();
    // Without a newline at the end.
    l.file("etc/passwd", 0o644, "root:x:0:0:root:/root:/bin/sh\napp:x:500:501:App:/home/app:/bin/sh");
    l.file("etc/group", 0o644, "root:x:0:\napp:x:501:\nextra:x:600:\n");
    let config = serde_json::json!({
        "Entrypoint": ["/bin/sh", "-c", "echo $0 $1 $GREETING $HOME; pwd; id -u; id -g; cat"],
        "Cmd": ["default"], "Env": ["GREETING=hi=there", "PATH=/bin"], "WorkingDir": "/srv/app", "User": "app",
    });
    let image = Image::open(image("config", vec![l], config)).unwrap();
    let lines = |c: Command| run(c.stdin("stdin")).replace('\n', "|");
    let default = image.command().unwrap();
    assert_eq!(lines(default.clone()), "default hi=there /home/app|/srv/app|500|501|stdin");
    let args = image.command_with(["a", "it's"]).unwrap().user("0:extra").env("HOME", "/h");
    assert_eq!(lines(args), "a it's hi=there /h|/srv/app|0|600|stdin");
    let r = default.user("nobody").output();
    assert!(r.unwrap_err().to_string().contains("no user nobody"));
}

/// As in Docker: those of `/etc/group`, unless a group is named.
#[test]
fn supplementary_groups() {
    let mut l = base();
    l.file(
        "etc/passwd",
        0o644,
        "root:x:0:0::/root:/bin/sh\napp:x:500:501::/:/bin/sh\nappy:x:7:7::/:/bin/sh\n",
    );
    // Without a newline at the end.
    l.file("etc/group", 0o644, "app:x:501:\na:x:600:root,app\nb:x:601:appy\nc:x:602:app,x\nd:x:603:app");
    let config = serde_json::json!({ "User": "app", "WorkingDir": "/srv" });
    let image = Image::open(image("groups", vec![l], config)).unwrap();
    let script = "echo $(id -u) $(id -g) $(id -G) $(pwd) $HOME; echo x > /dev/stderr; wc -l < /etc/passwd";
    let many: String = (0..32).map(|i| format!("g{i}:x:{}:app\n", 700 + i)).collect();
    let refused = image.program("true").file("/etc/group", 0o644, many).timeout(LIMIT).output();
    assert!(refused.unwrap_err().to_string().contains("more than 31 groups"));
    let ids = |user: &str| {
        let command = image.program("sh").args(["-c", script]).user(user).timeout(LIMIT).with_features();
        let out = command.output().unwrap();
        assert_eq!((out.code, &*out.stderr), (0, &b"x\n"[..]), "{out:?}");
        String::from_utf8(out.stdout).unwrap().replace('\n', "|")
    };
    for (user, expected) in [
        ("app", "500 501 501 600 602 603"),
        ("500", "500 501 501 600 602 603"),
        ("app:a", "500 600 600"),
        ("0", "0 0 0 600"),
        ("1234", "1234 0 0"),
    ] {
        let home = if user == "0" { "/root" } else { "/" };
        assert_eq!(ids(user), format!("{expected} /srv {home}|3|"), "{user}");
    }
}

/// Two machines at once, on an image in memory.
#[test]
fn machines_share_an_image_but_not_their_writes() {
    let file = image("shared", vec![base()], serde_json::json!({ "Cmd": ["sh"] }));
    let image = Image::embedded(Vec::leak(std::fs::read(file).unwrap())).unwrap();
    let script = "ls /mine 2> /dev/null; echo $0 > /mine; echo x > /bin/new; sleep 1; cat /mine; /tool";
    let run_as = |name: &'static str| {
        let command = image.program("sh").args(["-c", script, name]);
        // Through the image's `/bin`, a relative link.
        run(command.file("/bin/tool", 0o755, "#!/bin/sh\necho tool\n").file("tool", 0o755, "#!/bin/tool\n"))
    };
    std::thread::scope(|s| {
        let other = s.spawn(|| run_as("one"));
        assert_eq!(run_as("two"), "two\ntool\n");
        assert_eq!(other.join().unwrap(), "one\ntool\n");
    });
}

/// The program's `/dev/shm` is that of the host, for all users.
#[test]
fn files_in_memory() {
    let path = image("shm", vec![base()], serde_json::json!({ "User": "1000" }));
    let script = "read x; cd /dev/shm; tr a-z A-Z < in > out; echo ! >> in; id -u; umask; stat -c %a out";
    let command = Image::open(path).unwrap().command_with(["sh", "-c", script]).unwrap();
    let mut child = command.shm(true).stdin_piped().timeout(LIMIT).with_features().spawn().unwrap();
    let shm = child.shm().unwrap();
    // This comes long before that directory is there.
    let file = shm.create("in", 6).unwrap();
    file.write_at(0, b"hello\n").unwrap();
    child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    let mut said = [0; 14];
    child.stdout.as_mut().unwrap().read_exact(&mut said).unwrap();
    assert_eq!(str::from_utf8(&said).unwrap(), "1000\n0022\n644\n");
    child.wait().unwrap();
}

#[test]
fn snapshots_need_their_image() {
    let mut l = base();
    l.file("data", 0o644, "from the image");
    let file = image("saved", vec![l], serde_json::json!({}));
    let (image, again) = (Image::open(&file).unwrap(), Image::open(&file).unwrap());
    let script = "echo mine > /mine; echo ready; read x; cat /mine /data";
    let command = image.program("sh").args(["-c", script]).stdin_piped().timeout(LIMIT).with_features();
    let mut child = command.spawn().unwrap();
    child.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
    let snapshot = child.snapshot().unwrap();
    assert_eq!(run(Command::restore(&snapshot).image(again)), "mine\nfrom the image");

    let mut l = base();
    l.file("data", 0o644, "from another image");
    let other = Image::open(self::image("other", vec![l], serde_json::json!({}))).unwrap();
    for (command, why) in [
        (Command::restore(&snapshot).image(other), "not as it was"),
        (Command::restore(&snapshot), "needs 1 disks"),
    ] {
        assert!(command.spawn().err().unwrap().to_string().contains(why));
    }
}

/// `CAP_NET_BIND_SERVICE` as an extended attribute: `setcap cap_net_bind_service+ep`.
#[test]
fn file_capabilities() {
    let mut l = base();
    let mut value = [0; 20];
    value[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    value[4..8].copy_from_slice(&(1u32 << 10).to_le_bytes());
    l.0.append_pax_extensions([("SCHILY.xattr.security.capability", &value[..])]).unwrap();
    l.file("capable/cat", 0o755, busybox());
    let file = image("capabilities", vec![l], serde_json::json!({ "User": "1000" }));
    let script = "for p in /bin/cat /capable/cat; do $p /proc/self/status | grep CapEff; done";
    let out = run(Image::open(file).unwrap().program("sh").args(["-c", script]));
    assert_eq!(out, "CapEff:\t0000000000000000\nCapEff:\t0000000000000400\n");
}

#[test]
fn rejects_other_files() {
    assert!(Image::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).is_err());
    assert!(Image::embedded(b"").is_err());
}

/// A script in an image of its own, and the file for a layer that does not exist yet.
fn layered(name: &str) -> (impl Fn(&str) -> Command, PathBuf) {
    let mut l = base();
    l.dir("data", 0o750, 7);
    l.file("data/old", 0o644, "old\n");
    l.file("data/gone", 0o644, "gone\n");
    l.dir("data/dir", 0o755, 0);
    l.file("data/dir/hidden", 0o644, "hidden\n");
    let path = image(name, vec![l], serde_json::json!({}));
    let layer = path.with_extension("layer");
    let _ = std::fs::remove_file(&layer);
    let image = Image::open(path).unwrap();
    let sh = move |script: &str| {
        image.program("/bin/sh").args(["-c", &format!("PATH=/bin; {script}")]).timeout(LIMIT).with_features()
    };
    (sh, layer)
}

fn text(command: &Command) -> String {
    let out = command.output().unwrap();
    assert_eq!((out.code, String::from_utf8_lossy(&out.stderr)), (0, "".into()));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn layers_keep_changes() {
    let (sh, layer) = layered("layer-keeps");
    let state = "cd /data; cat old new/file; readlink link; ls -A . dir; stat -c '%a %u %g' . new new/file";
    let change = "cd /data; echo more >> old; busybox rm gone; busybox rm -r dir; busybox mkdir dir new;
        echo new > new/file; busybox chmod 640 new/file; busybox chown 5:6 new/file; busybox ln -s new/file link;
        busybox chmod 711 .";
    let expected = "old\nmore\nnew\nnew/file\n.:\ndir\nlink\nnew\nold\n\ndir:\n711 7 7\n755 0 0\n640 5 6\n";
    assert_eq!(text(&sh(&format!("{change}; {state}")).layer(&layer)), expected);
    for _ in 0..2 {
        assert_eq!(text(&sh(state).layer(&layer)), expected);
    }
    // The image is as before, and it is all in one file.
    assert_eq!(text(&sh("cd /data; cat old gone dir/hidden; ls")), "old\ngone\nhidden\ndir\ngone\nold\n");
    let copy = layer.with_extension("copy");
    std::fs::rename(&layer, &copy).unwrap();
    assert_eq!(text(&sh(state).layer(&copy)), expected);
    // What the program leaves behind is saved whatever its exit code is.
    let out = sh("echo end > /data/end; exit 3").layer(&copy).output().unwrap();
    assert_eq!(out.code, 3);
    assert_eq!(text(&sh("cat /data/end").layer(&copy)), "end\n");
}

/// Suspends a program with a layer, which goes on in copies of it.
#[test]
fn programs_with_layers_go_on() {
    let (sh, path) = layered("layer-suspended");
    let image = || Image::open(path.with_extension("img")).unwrap();
    let base = Layer::new(&path);
    let copy = |name: &str| {
        let to = path.with_extension(name);
        let _ = std::fs::remove_file(&to);
        base.clone_to(to)
    };
    // Some of it is on the disk, and some only in the guest's memory. One file is open.
    let script = "busybox seq 20000 > /data/synced; busybox sync; busybox seq 30000 > /data/new;
        busybox rm -f /data/gone; exec 3> /data/open; echo before >&3; echo ready; read x; echo $x >&3;
        cat /data/open; busybox sha256sum /data/synced /data/new; ls /data";
    let start = || {
        let mut child = sh(script).layer(&path).stdin_piped().spawn().unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
        child
    };
    let mut child = start();
    let error = copy("early").unwrap_err();
    assert!(error.to_string().contains("a machine uses it"), "{error}");
    let snapshot = child.suspend().unwrap();
    assert!(matches!(child.wait(), Err(Error::Machine { .. })));
    assert!(matches!(child.suspend(), Err(Error::Snapshot(_))));

    let mut file = Vec::new();
    snapshot.write_to(&mut file).unwrap();
    let read = Snapshot::read_from(&file[..]).unwrap();
    let restore = |snapshot: &Snapshot, layer: &Layer, input: &str| {
        let command = Command::restore(snapshot).image(image()).layer(layer.clone());
        command.stdin(format!("{input}\n")).timeout(LIMIT).with_features()
    };
    let mut hashes = String::new();
    for n in [20_000, 30_000] {
        let data: String = (1..=n).map(|i| format!("{i}\n")).collect();
        let hash: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
        hashes += &format!("{hash}  /data/{}\n", if n == 20_000 { "synced" } else { "new" });
    }
    let expected = |input: &str| format!("before\n{input}\n{hashes}dir\nnew\nold\nopen\nsynced\n");
    let copies = ["one", "two"].map(|name| (name, copy(name).unwrap()));
    let late = copy("late").unwrap();
    // At the same time.
    std::thread::scope(|s| {
        for ((name, layer), snapshot) in copies.iter().zip([&snapshot, &read]) {
            let (restore, expected) = (&restore, &expected);
            s.spawn(move || assert_eq!(text(&restore(snapshot, layer, name)), expected(name)));
        }
    });
    // Each has its own, also for programs that boot.
    for (name, layer) in &copies {
        assert_eq!(text(&sh("cat /data/open").layer(layer.clone())), format!("before\n{name}\n"));
    }

    // The one that was suspended is as good as a copy, but only once.
    let changed = |layer: &Layer| {
        let error = restore(&snapshot, layer, "again").output().unwrap_err();
        assert!(matches!(&error, Error::Config(why) if why.contains("has changed")), "{error:?}");
    };
    assert_eq!(text(&restore(&snapshot, &base, "itself")), expected("itself"));
    changed(&base);
    changed(&copy("copy").unwrap());
    changed(&copies[0].1);
    // Not even if nothing changes that the program would notice.
    text(&sh("true").layer(late.clone()));
    changed(&late);

    // A restored one can be suspended, too, and only fits the newer snapshot.
    let mut child = start();
    let first = child.suspend().unwrap();
    let command = Command::restore(&first).image(image()).layer(base.clone()).stdin_piped();
    let mut child = command.timeout(LIMIT).with_features().spawn().unwrap();
    let second = child.suspend().unwrap();
    let error = restore(&first, &base, "").output().unwrap_err();
    assert!(error.to_string().contains("has changed"), "{error}");
    assert_eq!(text(&restore(&second, &base, "second")), expected("second"));
}

#[test]
fn restored_layers_have_to_fit() {
    let fails = |command: Command, why: &str| {
        let error = command.output().unwrap_err();
        assert!(matches!(error, Error::Config(_)) && error.to_string().contains(why), "{error:?}");
    };
    let (sh, path) = layered("layer-restored");
    let image = Image::open(path.with_extension("img")).unwrap();
    let start = |command: Command| {
        let mut child = command.stdin_piped().spawn().unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
        child
    };
    let with = start(sh("echo ready; read x; true").layer(&path)).suspend().unwrap();
    let without = start(sh("echo ready; read x; true")).suspend().unwrap();
    text(&Command::restore(&without).image(image.clone()));
    fails(Command::restore(&without).image(image.clone()).layer(&path), "had no layer");
    fails(Command::restore(&with).image(image.clone()), "needs it again");
    fails(Command::restore(&with).layer(&path), "an image");
    // This does not make one.
    let missing = path.with_extension("missing");
    fails(Command::restore(&with).image(image.clone()).layer(&missing), "missing");
    assert!(!missing.exists());
    assert!(matches!(Layer::new(&missing).clone_to(path.with_extension("copy")), Err(Error::Config(_))));

    // Copies replace nothing.
    let before = std::fs::metadata(&path).unwrap().len();
    assert!(matches!(Layer::new(&path).clone_to(&path), Err(Error::Config(_))));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), before);
    // None of this has changed it.
    text(&Command::restore(&with).image(image).layer(&path));
}

/// Much more than what the guest has memory for, so that it has to be written meanwhile.
#[test]
fn layers_hold_large_files() {
    let (sh, layer) = layered("layer-large");
    // If all is interpreted, this takes more than a minute, or two on a slow host.
    let sh = |script: &str| sh(script).timeout(3 * LIMIT);
    let write = "i=0; while [ $i -lt 4 ]; do busybox seq 1$i 2000000 > /data/$i; i=$((i+1)); done; busybox sha256sum /data/[0-3]";
    let hashes = text(&sh(write).memory_mib(64).layer(&layer));
    assert_eq!(hashes.lines().count(), 4);
    assert_eq!(text(&sh("busybox sha256sum /data/[0-3]").layer(&layer)), hashes);
}

/// The machine ends in the middle. What was synced before is there.
#[test]
fn layers_survive_crashes() {
    let (sh, layer) = layered("layer-crashes");
    for i in 0..4 {
        let script = format!(
            "cat /data/n* 2> /dev/null; echo {i} > /data/n{i}; busybox sync; echo ready;
             while :; do echo $((n = n + 1)) > /data/other$n; done"
        );
        let mut child = sh(&script).layer(&layer).spawn().unwrap();
        let mut expected: String = (0..i).map(|n| format!("{n}\n")).collect();
        expected += "ready\n";
        let mut read = vec![0; expected.len()];
        child.stdout.as_mut().unwrap().read_exact(&mut read).unwrap();
        assert_eq!(String::from_utf8_lossy(&read), expected);
        drop(child);
    }
}

#[test]
fn layers_that_do_not_fit() {
    let fails = |command: Command, why: &str| {
        let error = command.output().unwrap_err();
        assert!(matches!(error, Error::Config(_)) && error.to_string().contains(why), "{error:?}");
    };
    let (sh, layer) = layered("layer-wrong");
    let mut child = sh("echo ready; cat").layer(&layer).stdin_piped().spawn().unwrap();
    child.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
    fails(sh("true").layer(&layer), "another machine");
    let error = child.snapshot().map(|_| ()).unwrap_err();
    assert!(matches!(&error, Error::Snapshot(why) if why.contains("layer")), "{error:?}");
    assert_eq!(child.wait().unwrap(), 0);
    text(&sh("true").layer(&layer));

    let (other, _) = layered("layer-other");
    text(&other("true").layer(&layer)); // It has the same contents, so it is the same image.
    let mut l = base();
    l.file("else", 0o644, "");
    let another = Image::open(image("layer-another", vec![l], serde_json::json!({}))).unwrap();
    fails(another.program("/bin/sh").layer(&layer), "another image");
    fails(Command::new("true").layer(&layer), "an image");

    let file = layer.with_extension("text");
    for contents in ["mine".to_string(), "x".repeat(20 << 20)] {
        std::fs::write(&file, &contents).unwrap();
        fails(sh("true").layer(&file), "another kind of file");
        assert!(std::fs::read_to_string(&file).unwrap() == contents);
    }
    let new = layer.with_extension("new");
    let _ = std::fs::remove_file(&new);
    for size in [0, 1 << 20, 1 << 50] {
        fails(sh("true").layer(Layer::new(&new).size(size)), "bytes");
    }
    // Then it can have another size.
    let small = Layer::new(&new).size(64 << 20);
    let kib: u32 =
        text(&sh("busybox df -k / | busybox awk 'END { print $2 }'").layer(small)).trim().parse().unwrap();
    assert!((40 << 10..64 << 10).contains(&kib), "{kib}");
    // When it is full, the program hears of it, and the rest is saved.
    let full = "echo kept > /kept; busybox head -c 70000000 /dev/zero > /big 2> /dev/null || echo full";
    assert_eq!(text(&sh(full).layer(&new)), "full\n");
    assert_eq!(text(&sh("cat /kept").layer(&new)), "kept\n");
}
