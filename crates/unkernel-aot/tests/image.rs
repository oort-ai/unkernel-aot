//! Boots machines on OCI images. The images are made here, from the bundled
//! busybox, so that no network is needed.

mod common;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::WithFeatures;
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};
use unkernel_aot::{Command, Image, unkernel_oci};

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

struct Layer(Builder<Vec<u8>>);

impl Layer {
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
fn base() -> Layer {
    let mut l = Layer::new();
    l.dir("usr/bin", 0o755, 0);
    l.symlink("bin", "usr/bin");
    l.file("usr/bin/busybox", 0o755, busybox());
    for applet in ["sh", "cat", "ls", "id", "stat", "readlink", "sha256sum", "wc", "grep", "sleep"] {
        l.symlink(&format!("bin/{applet}"), "busybox");
    }
    l
}

/// Writes an OCI layout, and converts it. Every other layer is compressed.
fn image(name: &str, layers: Vec<Layer>, config: serde_json::Value) -> PathBuf {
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
    let mut two = Layer::new();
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
