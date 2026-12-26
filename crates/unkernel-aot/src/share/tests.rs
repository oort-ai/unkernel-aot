//! What a guest could send that Linux does not.

use std::fs;

use super::*;

/// A new directory with `shared` in it, which gets shared, and `secret` beside it.
fn setup(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("unkernel-aot-unit-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("shared/sub")).unwrap();
    fs::write(dir.join("shared/file"), "content").unwrap();
    fs::write(dir.join("secret"), "secret").unwrap();
    dir
}

/// Also if the guest took the permissions away. Windows wants everything in it
/// closed, the shared directory too.
fn clean_up(dir: &Path) {
    fn unlock(path: &Path) {
        let metadata = fs::symlink_metadata(path).unwrap();
        if metadata.is_symlink() {
            return;
        }
        #[cfg(unix)]
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        #[cfg(windows)]
        {
            let mut permissions = metadata.permissions();
            #[allow(clippy::permissions_set_readonly_false)] // Only Unix has the problem.
            permissions.set_readonly(false);
            fs::set_permissions(path, permissions).unwrap();
        }
        if metadata.is_dir() {
            fs::read_dir(path).unwrap().for_each(|entry| unlock(&entry.unwrap().path()));
        }
    }
    unlock(dir);
    fs::remove_dir_all(dir).unwrap();
}

fn share(dir: &Path, writable: bool) -> [Share; 1] {
    [Share::open(&dir.join("shared"), writable).unwrap()]
}

/// Fields of a request.
#[derive(Clone, Copy)]
enum F<'a> {
    B(u8),
    H(u16),
    W(u32),
    D(u64),
    S(&'a [u8]),
}
use F::*;

struct Client<'a>(Session<'a>);

impl<'a> Client<'a> {
    fn new(shares: &'a [Share]) -> Self {
        let mut client = Self(Session::new(shares));
        client.ok(TATTACH, &[W(0), W(!0), S(b""), S(b"0:0:0"), W(0)]);
        client
    }

    fn call(&mut self, kind: u8, fields: &[F]) -> Result<Vec<u8>, Errno> {
        let mut request = Writer::default();
        request.start();
        for field in fields {
            match *field {
                B(v) => request.u8(v),
                H(v) => request.u16(v),
                W(v) => request.u32(v),
                D(v) => request.u64(v),
                S(v) => request.string(v),
            }
        }
        request.finish(kind, 5);
        let mut reply = Writer::default();
        self.0.answer(&request.0, &mut reply);
        let reply = reply.0;
        assert_eq!(reply[..4], (reply.len() as u32).to_le_bytes());
        assert_eq!(reply[5..7], [5, 0]);
        if reply[4] == RLERROR {
            return Err(Errno(u32::from_le_bytes(reply[7..].try_into().unwrap())));
        }
        assert_eq!(reply[4], kind + 1);
        Ok(reply[HEADER..].to_vec())
    }

    fn ok(&mut self, kind: u8, fields: &[F]) -> Vec<u8> {
        self.call(kind, fields).unwrap()
    }

    /// How far it gets from the root.
    fn walk(&mut self, fid: u32, names: &[&str]) -> Result<u8, Errno> {
        let mut fields = vec![W(0), W(fid), H(names.len() as u16)];
        fields.extend(names.iter().map(|n| S(n.as_bytes())));
        self.call(TWALK, &fields).map(|reply| reply[0])
    }

    fn read(&mut self, fid: u32) -> Vec<u8> {
        self.ok(TREAD, &[W(fid), D(0), W(100)])[4..].to_vec()
    }
}

#[test]
fn names_do_not_leave_the_directory() {
    let dir = setup("names");
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);

    assert_eq!(c.walk(1, &["..", "..", "sub", ".."]), Ok(4));
    let qid = |c: &mut Client, fid| c.ok(TGETATTR, &[W(fid), D(0)])[8..21].to_vec();
    assert_eq!(qid(&mut c, 0), qid(&mut c, 1));
    assert_eq!(c.walk(1, &["..", "secret"]), Ok(1));
    assert_eq!(c.walk(1, &["secret"]), Err(Errno::NOENT));

    let outside = dir.join("secret");
    for name in ["", ".", "../secret", "sub/../../secret", "a/b", "a\0b", outside.to_str().unwrap()] {
        assert_eq!(c.walk(1, &[name]), Err(Errno::INVAL), "{name:?}");
        assert_eq!(c.call(TMKDIR, &[W(0), S(name.as_bytes()), W(0o755), W(0)]), Err(Errno::INVAL));
    }
    for name in ["..", "../new", "/new"].map(str::as_bytes) {
        let two = [W(0), S(b"file"), W(0), S(name)];
        assert_eq!(c.call(TRENAMEAT, &two), Err(Errno::INVAL));
        assert_eq!(c.call(TRENAMEAT, &[two[2], two[3], two[0], two[1]]), Err(Errno::INVAL));
        assert_eq!(c.call(TLCREATE, &[W(0), S(name), W(1), W(0o644), W(0)]), Err(Errno::INVAL));
        assert_eq!(c.call(TUNLINKAT, &[W(0), S(name), W(0)]), Err(Errno::INVAL));
        assert_eq!(c.call(TLINK, &[W(0), W(0), S(name)]), Err(Errno::INVAL));
    }
    if cfg!(windows) {
        for name in ["..\\secret", "C:secret", "file::$DATA", "file.", "file "] {
            assert_eq!(c.walk(1, &[name]), Err(Errno::INVAL), "{name:?}");
        }
    }
    let long = "x".repeat(256);
    assert_eq!(c.walk(1, &[&long]), Err(Errno::NAMETOOLONG));
    // The directory itself stays.
    assert_eq!(c.call(TREMOVE, &[W(0)]), Err(Errno::BUSY));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    drop(c);
    drop(shares);
    clean_up(&dir);
}

#[cfg(unix)]
#[test]
fn links_do_not_leave_the_directory() {
    use std::os::unix::fs::symlink;
    let dir = setup("links");
    symlink(dir.join("secret"), dir.join("shared/absolute")).unwrap();
    symlink("../secret", dir.join("shared/relative")).unwrap();
    symlink("..", dir.join("shared/up")).unwrap();
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);

    for name in ["absolute", "relative"] {
        assert_eq!(c.walk(1, &[name]), Ok(1));
        // It is the guest's to follow.
        assert!(c.ok(TREADLINK, &[W(1)]).ends_with(b"secret"));
        for flags in [0, 1, 2, O_TRUNC] {
            assert_eq!(c.call(TLOPEN, &[W(1), W(flags)]), Err(Errno::ACCES));
        }
        let create = [W(0), S(name.as_bytes()), W(1 | O_TRUNC), W(0o644), W(0)];
        assert_eq!(c.call(TLCREATE, &create), Err(Errno::ACCES));
        // Sets the size, which would need to open it, and the mode.
        for valid in [SET_SIZE, SET_MODE] {
            let zero = [D(0); 5];
            let fields = [&[W(1), W(valid), W(0o777), W(0), W(0)][..], &zero].concat();
            assert!(c.call(TSETATTR, &fields).is_err());
        }
    }
    // The first step is the link. The second would be through it.
    assert_eq!(c.walk(1, &["up", "secret"]), Ok(1));

    // A directory that the guest knows becomes a link behind its back.
    assert_eq!(c.walk(1, &["sub"]), Ok(1));
    fs::remove_dir(dir.join("shared/sub")).unwrap();
    symlink("..", dir.join("shared/sub")).unwrap();
    let walk = [W(1), W(2), H(1), S(b"secret")];
    assert!(c.call(TWALK, &walk).is_err());
    assert!(c.call(TLCREATE, &[W(1), S(b"new"), W(1), W(0o644), W(0)]).is_err());
    assert!(c.call(TUNLINKAT, &[W(1), S(b"secret"), W(0)]).is_err());
    assert!(c.call(TRENAMEAT, &[W(0), S(b"file"), W(1), S(b"file")]).is_err());
    assert!(c.call(TLOPEN, &[W(1), W(0)]).is_err());

    assert_eq!(fs::read(dir.join("secret")).unwrap(), b"secret");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    drop(c);
    drop(shares);
    clean_up(&dir);
}

#[cfg(unix)]
#[test]
fn pipes_do_not_block() {
    let dir = setup("pipes");
    let status = std::process::Command::new("mkfifo").arg(dir.join("shared/pipe")).status().unwrap();
    assert!(status.success());
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);
    assert_eq!(c.walk(1, &["pipe"]), Ok(1));
    assert_eq!(c.call(TLOPEN, &[W(1), W(0)]), Err(Errno::ACCES));
    assert_eq!(c.call(TMKNOD, &[W(0), S(b"null"), W(0o20666), W(1), W(3), W(0)]), Err(Errno::PERM));
    drop(c);
    drop(shares);
    clean_up(&dir);
}

#[test]
fn read_only_means_that() {
    let dir = setup("read-only");
    let shares = share(&dir, false);
    let mut c = Client::new(&shares);
    c.walk(1, &["file"]).unwrap();
    let requests: &[(u8, &[F])] = &[
        (TLOPEN, &[W(1), W(1)]),
        (TLOPEN, &[W(1), W(2)]),
        (TLOPEN, &[W(1), W(O_TRUNC)]),
        (TLCREATE, &[W(0), S(b"new"), W(1), W(0o644), W(0)]),
        (TSETATTR, &[W(1), W(SET_MODE), W(0), W(0), W(0), D(0), D(0), D(0), D(0), D(0)]),
        (TMKDIR, &[W(0), S(b"new"), W(0o755), W(0)]),
        (TSYMLINK, &[W(0), S(b"new"), S(b"file"), W(0)]),
        (TLINK, &[W(0), W(1), S(b"new")]),
        (TUNLINKAT, &[W(0), S(b"file"), W(0)]),
        (TRENAMEAT, &[W(0), S(b"file"), W(0), S(b"new")]),
        (TRENAME, &[W(1), W(0), S(b"new")]),
    ];
    for (kind, fields) in requests {
        assert_eq!(c.call(*kind, fields), Err(Errno::ROFS), "{kind}");
    }
    c.ok(TLOPEN, &[W(1), W(0)]);
    assert_eq!(c.read(1), b"content");
    assert_eq!(c.call(TWRITE, &[W(1), D(0), W(1), B(0)]), Err(Errno::ROFS));
    assert_eq!(c.call(TREMOVE, &[W(1)]), Err(Errno::ROFS));
    assert_eq!(fs::read(dir.join("shared/file")).unwrap(), b"content");
    drop(c);
    drop(shares);
    clean_up(&dir);
}

#[test]
fn open_files_follow_renames_and_survive_removal() {
    let dir = setup("rename");
    fs::write(dir.join("shared/sub/a"), "a").unwrap();
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);
    c.walk(1, &["sub", "a"]).unwrap();
    c.walk(2, &["sub", "a"]).unwrap();
    c.ok(TRENAMEAT, &[W(0), S(b"sub"), W(0), S(b"moved")]);
    c.ok(TLOPEN, &[W(1), W(2)]);
    c.ok(TWRITE, &[W(1), D(1), W(1), B(b'b')]);
    assert_eq!(fs::read(dir.join("shared/moved/a")).unwrap(), b"ab");
    if cfg!(unix) {
        c.ok(TREMOVE, &[W(2)]);
        assert!(!dir.join("shared/moved/a").exists());
        c.ok(TGETATTR, &[W(1), D(0)]);
        assert_eq!(c.read(1), b"ab");
    }
    drop(c);
    drop(shares);
    clean_up(&dir);
}

#[test]
fn what_a_guest_can_hold_is_limited() {
    let dir = setup("limits");
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);
    for fid in 1..=MAX_OPEN as u32 {
        c.walk(fid, &["file"]).unwrap();
        c.ok(TLOPEN, &[W(fid), W(0)]);
    }
    c.walk(9999, &["file"]).unwrap();
    assert_eq!(c.call(TLOPEN, &[W(9999), W(0)]), Err(Errno::NFILE));
    c.walk(9998, &[]).unwrap();
    assert_eq!(c.call(TLCREATE, &[W(9998), S(b"new"), W(1), W(0o644), W(0)]), Err(Errno::NFILE));
    assert!(!dir.join("shared/new").exists());
    c.ok(TCLUNK, &[W(1)]);
    c.ok(TLOPEN, &[W(9999), W(0)]);

    let error = (10_000..).find_map(|fid| c.walk(fid, &[]).err());
    assert_eq!((error, c.0.fids.len()), (Some(Errno::NFILE), MAX_FIDS));
    drop(c);
    drop(shares);
    clean_up(&dir);
}

#[test]
fn survives_nonsense() {
    let dir = setup("nonsense");
    let shares = share(&dir, true);
    let mut session = Session::new(&shares);
    let mut reply = Writer::default();
    // Requests that are often almost right: small numbers, and names that exist.
    let mut seed = 1u64;
    let mut random = move |n: u64| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let kinds: Vec<u8> = (TSTATFS..=TREMOVE).filter(|k| k % 2 == 0).collect();
    let names: [&[u8]; 7] = [b"file", b"sub", b"..", b".", b"a", b"b", b"../secret"];
    let mut done = std::collections::BTreeSet::new();
    for i in 0..60_000 {
        let mut request = Writer::default();
        request.start();
        for _ in 0..random(11) {
            match random(6) {
                0 => request.u8(random(256) as u8),
                1 => request.u16(random(4) as u16),
                2 | 3 => request.u32(random(8) as u32),
                4 => request.u64(random(9)),
                _ => request.string(names[random(7) as usize]),
            }
        }
        let kind = if i % 50 == 0 { TATTACH } else { kinds[random(kinds.len() as u64) as usize] };
        request.finish(kind, 1);
        if kind == TATTACH {
            request.start();
            request.u32(random(8) as u32);
            request.u32(0);
            request.string(b"");
            request.string(b"0:0:0");
            request.finish(kind, 1);
        }
        session.answer(&request.0, &mut reply);
        assert!(reply.0.len() <= MAX_MESSAGE as usize);
        if reply.0[4] != RLERROR {
            done.insert(kind);
        }
    }
    // It got somewhere. How far depends on the system.
    assert!(done.len() >= 12, "{done:?}");
    assert_eq!(fs::read(dir.join("secret")).unwrap(), b"secret");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    drop(session);
    drop(shares);
    clean_up(&dir);
}
