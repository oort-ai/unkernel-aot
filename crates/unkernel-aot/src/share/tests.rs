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
        // macOS does not take a longer one. `remove_dir_all` goes from one to the next.
        if cfg!(target_os = "macos") && path.as_os_str().len() >= 1000 {
            return;
        }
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

fn share(dir: &Path, writable: bool) -> Arc<[Share]> {
    [Share::open(&dir.join("shared"), "/d".into(), writable).unwrap()].into()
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

struct Client(Session);

impl Client {
    fn new(shares: &Arc<[Share]>) -> Self {
        let mut client = Self(Session::new(shares.clone()));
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

    // As many names as the protocol allows, and one more.
    c.0.fids.retain(|fid, _| *fid == 0);
    assert_eq!(c.walk(1, &["."; 17]), Err(Errno::INVAL));
    // Each name is short, and so is each request, but not what they lead to.
    let name = "n".repeat(200);
    let mut depth = 0;
    let error = loop {
        // The fid `depth` is of the deepest directory of the chain, which moves into a new one.
        c.ok(TMKDIR, &[W(0), S(b"outer"), W(0o755), W(0)]);
        let to = c.walk(5000, &["outer"]).and_then(|_| {
            let inner = [S(name.as_bytes()), W(5000), S(name.as_bytes())];
            if depth == 0 {
                c.ok(TMKDIR, &[W(5000), S(name.as_bytes()), W(0o755), W(0)]);
                c.walk(1, &["outer", &name]).map(drop)
            } else {
                c.call(TRENAMEAT, &[W(0), inner[0], inner[1], inner[2]]).map(drop)
            }
        });
        if let Err(e) = to {
            break e;
        }
        c.ok(TCLUNK, &[W(5000)]);
        // The new one takes the place of what is in it.
        if let Err(e) = c.call(TRENAMEAT, &[W(0), S(b"outer"), W(0), S(name.as_bytes())]) {
            break e;
        }
        depth += 1;
        assert!(depth < 100);
    };
    assert_eq!((error, depth > 10), (Errno::NAMETOOLONG, true));
    assert!(c.0.fids.values().all(|fid| fid.path.as_os_str().len() <= MAX_PATH));
    c.ok(TGETATTR, &[W(1), D(0)]);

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
    let mut session = Session::new(shares.clone());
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

/// Saves the session, and restores it with another directory, by way of a file.
fn save_and_restore(session: &Session, dir: &Path) -> Client {
    let saved = session.save("/d".into(), true);
    let mut w = crate::snapshot::Encoder::default();
    saved.encode(&mut w);
    let read = Saved::decode(&mut crate::snapshot::Decoder::new(&w.finish()[..])).unwrap();
    assert_eq!(saved, read);
    let mut shares = [Share::open(dir, "/d".into(), true).unwrap()];
    read.keep_numbers(&mut shares).unwrap();
    Client(Session::restore(shares.into(), &read))
}

#[test]
fn restored_sessions_go_on() {
    let dir = setup("restored");
    for i in 0..5 {
        fs::write(dir.join(format!("shared/sub/{i}")), "x").unwrap();
    }
    for name in ["removed", "replaced", "later"] {
        fs::write(dir.join("shared").join(name), name).unwrap();
    }
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);
    c.walk(1, &["file"]).unwrap();
    c.walk(2, &["file"]).unwrap();
    c.ok(TLOPEN, &[W(2), W(2)]);
    c.walk(3, &["sub"]).unwrap();
    c.ok(TLOPEN, &[W(3), W(0)]);
    // As much as two entries of a directory take, which are `.` and `..`.
    assert_eq!(c.ok(TREADDIR, &[W(3), D(0), W(53)]).len(), 4 + 25 + 26);
    for (fid, name) in [(4, "removed"), (5, "replaced"), (6, "later")] {
        c.walk(fid, &[name]).unwrap();
        c.ok(TLOPEN, &[W(fid), W(0)]);
    }
    if cfg!(unix) {
        fs::remove_file(dir.join("shared/removed")).unwrap();
        fs::write(dir.join("shared/new"), "another").unwrap();
        fs::rename(dir.join("shared/new"), dir.join("shared/replaced")).unwrap();
    }

    let same = dir.join("shared");
    let mut r = save_and_restore(&c.0, &same);
    let version = |c: &mut Client| c.ok(TGETATTR, &[W(1), D(0)])[9..13].to_vec();
    assert_ne!(version(&mut c), version(&mut r));
    assert_eq!(r.read(2), b"content");
    r.ok(TWRITE, &[W(2), D(0), W(1), B(b'C')]);
    assert_eq!(fs::read(dir.join("shared/file")).unwrap(), b"Content");
    let names = |c: &mut Client| {
        let list = c.ok(TREADDIR, &[W(3), D(2), W(1000)]);
        // All have names of one letter.
        list[4..].chunks(25).map(|entry| entry[24]).collect::<Vec<_>>()
    };
    assert_eq!(names(&mut c), names(&mut r));
    assert_eq!(r.read(6), b"later");
    if cfg!(unix) {
        for fid in [4, 5] {
            assert_eq!(c.read(fid), if fid == 4 { &b"removed"[..] } else { b"replaced" });
            let zeros = [W(fid), W(SET_MODE), W(0), W(0), W(0), D(0), D(0), D(0), D(0), D(0)];
            for (kind, fields) in
                [(TREAD, &[W(fid), D(0), W(9)][..]), (TGETATTR, &[W(fid), D(0)]), (TSETATTR, &zeros)]
            {
                assert_eq!(r.call(kind, fields), Err(Errno::STALE), "{fid} {kind}");
            }
        }
        // It stays lost, although there is something of this name.
        let mut again = save_and_restore(&r.0, &same);
        assert_eq!(again.call(TREAD, &[W(5), D(0), W(9)]), Err(Errno::STALE));
        // Until the guest opens it anew.
        assert_eq!(again.walk(7, &["replaced"]), Ok(1));
        again.ok(TLOPEN, &[W(7), W(0)]);
        assert_eq!(again.read(7), b"another");
    }
    r.ok(TCLUNK, &[W(4)]);

    // With another directory, which has just one of them.
    fs::create_dir(dir.join("other")).unwrap();
    fs::write(dir.join("other/file"), "other").unwrap();
    let mut o = save_and_restore(&c.0, &dir.join("other"));
    assert_eq!(o.read(2), b"other");
    assert_eq!(o.call(TREAD, &[W(6), D(0), W(9)]), Err(Errno::STALE));
    assert_eq!(o.call(TREADDIR, &[W(3), D(2), W(1000)]), Err(Errno::STALE));

    drop((c, r, o));
    drop(shares);
    clean_up(&dir);
}

/// What the guest takes for one file has to be one, and it must know its directories
/// again.
#[test]
fn files_keep_their_numbers() {
    let dir = setup("numbers");
    let (one, two) = (dir.join("shared"), dir.join("two"));
    fs::write(one.join("sub/b"), "b").unwrap();
    fs::hard_link(one.join("sub/b"), one.join("link")).unwrap();
    fs::write(one.join("kind"), "a file").unwrap();
    fs::create_dir_all(two.join("sub")).unwrap();
    fs::create_dir(two.join("kind")).unwrap();
    for name in ["sub/b", "link", "file", "new"] {
        fs::write(two.join(name), "x").unwrap();
    }
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);
    let paths: [&[&str]; 6] = [&[], &["sub"], &["sub", "b"], &["link"], &["file"], &["kind"]];
    for (i, path) in paths.iter().enumerate() {
        c.walk(i as u32 + 1, path).unwrap();
    }
    let number = |c: &mut Client, fid| c.ok(TGETATTR, &[W(fid), D(0)])[13..21].to_vec();
    let old: Vec<_> = (1..=6).map(|fid| number(&mut c, fid)).collect();
    assert_eq!(old[2], old[3]);

    let mut same = save_and_restore(&c.0, &one);
    assert_eq!((1..=6).map(|fid| number(&mut same, fid)).collect::<Vec<_>>(), old);
    drop(same);

    // Twice, as the second one has to go by what the first one said.
    let mut other = save_and_restore(&c.0, &two);
    let first: Vec<_> = (1..=6).map(|fid| number(&mut other, fid)).collect();
    let mut again = save_and_restore(&other.0, &two);
    assert_eq!((1..=6).map(|fid| number(&mut again, fid)).collect::<Vec<_>>(), first);
    for i in [0, 1, 4] {
        assert_eq!(first[i], old[i], "{:?}", paths[i]);
    }
    // These are two files now.
    assert_ne!(first[2], first[3]);
    assert!(first[2] == old[2] || first[3] == old[2]);
    assert_ne!(first[5], old[5]);

    // A file gets the number that another one had.
    let numbers = |known: &[(u64, u64)], of: &[u64]| {
        let mut numbers = Numbers::default();
        numbers.set_others(1 << 40);
        known.iter().for_each(|(number, known)| numbers.keep(*number, *known));
        of.iter().map(|n| numbers.for_guest(*n)).collect::<Vec<_>>()
    };
    assert_eq!(numbers(&[(5, 5), (2, 1)], &[5, 2, 1, 7]), [5, 1, 1 | 1 << 40, 7]);

    drop((c, other, again));
    drop(shares);
    clean_up(&dir);
}

#[test]
fn appends_to_where_the_end_is() {
    let dir = setup("append");
    let shares = share(&dir, true);
    let mut c = Client::new(&shares);
    c.walk(1, &["file"]).unwrap();
    c.ok(TLOPEN, &[W(1), W(1 | O_APPEND)]);
    c.walk(2, &[]).unwrap();
    c.ok(TLCREATE, &[W(2), S(b"new"), W(1 | O_APPEND), W(0o644), W(0)]);
    let write = |c: &mut Client, fid, offset| c.ok(TWRITE, &[W(fid), D(offset), W(1), B(b'x')]);
    for name in ["file", "new"] {
        fs::write(dir.join("shared").join(name), "longer content").unwrap();
    }
    write(&mut c, 1, 7);
    write(&mut c, 2, 0);
    write(&mut save_and_restore(&c.0, &dir.join("shared")), 1, 8);
    assert_eq!(fs::read(dir.join("shared/file")).unwrap(), b"longer contentxx");
    assert_eq!(fs::read(dir.join("shared/new")).unwrap(), b"longer contentx");
    // Such a file can be cut as well.
    c.ok(TSETATTR, &[W(1), W(SET_SIZE), W(0), W(0), W(0), D(1), D(0), D(0), D(0), D(0)]);
    assert_eq!(fs::read(dir.join("shared/file")).unwrap(), b"l");
    c.ok(TLOPEN, &[W(1), W(1 | O_APPEND | O_TRUNC)]);
    write(&mut c, 1, 0);
    assert_eq!(c.read(1), b"x");
    drop(c);
    drop(shares);
    clean_up(&dir);
}

#[test]
fn a_saved_path_cannot_leave_the_directory() {
    for path in [&b"../secret"[..], b"/etc", b"a//b", b"a/..", b"a/", b".", b"a\0"] {
        let mut w = crate::snapshot::Encoder::default();
        w.bytes(b"/d");
        w.bool(true);
        w.bool(true);
        [0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0].into_iter().for_each(|n| w.u32(n));
        w.bytes(path);
        let read = Saved::decode(&mut crate::snapshot::Decoder::new(&w.finish()[..]));
        assert!(matches!(read, Err(crate::Error::Config(_))), "{path:?}");
    }
}
