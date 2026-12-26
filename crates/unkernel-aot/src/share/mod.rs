//! Directories of the host that the guest gets, served over 9P2000.L.
//!
//! Every access goes through a [`Dir`] of cap-std, which does not leave the
//! directory: not by `..`, not by a symbolic link, and not if somebody exchanges
//! one for the other meanwhile. On top of that, names from the guest are single
//! components, and symbolic links are only followed by the guest, in its own
//! view of the files.

mod errno;
mod host;
mod wire;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::thread::JoinHandle;

use cap_fs_ext::{DirEntryExt, DirExt, FollowSymlinks, OpenOptionsFollowExt, SystemTimeSpec};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, File, OpenOptions, ReadDir};

use self::errno::Errno;
use self::host::Attributes;
use self::wire::*;
use crate::host::Shared;
use crate::vsock::Stream;

/// The port that the guest's `kwbox 9p` connects to, once for each mount.
const PORT: u32 = 564;

/// The largest message. The guest asks for no more either.
const MAX_MESSAGE: u32 = 128 << 10;

/// What a mount can have of the host: files it knows, and files it has open. The
/// latter are file descriptors, of which a process often may have only 1024.
const MAX_FIDS: usize = 16384;
const MAX_OPEN: usize = 256;
const MAX_PATH: usize = 4096;

// Flags of the guest's `open`, `unlinkat` and `chmod`, which are those of Linux on
// AArch64.
const O_ACCMODE: u32 = 3;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;
const AT_REMOVEDIR: u32 = 0x200;
const SETUID_SETGID: u32 = 0o6000;

// What `Tsetattr` sets.
const SET_MODE: u32 = 1;
const SET_UID: u32 = 2;
const SET_GID: u32 = 4;
const SET_SIZE: u32 = 8;
const SET_ATIME: u32 = 0x10;
const SET_MTIME: u32 = 0x20;
const SET_ATIME_TO: u32 = 0x80;
const SET_MTIME_TO: u32 = 0x100;

/// A directory to share.
pub struct Share {
    dir: Dir,
    device: u64,
    writable: bool,
}

impl Share {
    pub fn open(path: &Path, writable: bool) -> std::io::Result<Self> {
        let dir = Dir::open_ambient_dir(path, ambient_authority())?;
        let device = Attributes::new(&dir.symlink_metadata(".")?, 0).device;
        Ok(Self { dir, device, writable })
    }

    fn attributes(&self, path: &Path) -> Result<Attributes, Errno> {
        Ok(Attributes::new(&self.dir.symlink_metadata(here(path))?, self.device))
    }

    /// Opens a regular file. Others may do something when they are opened, or
    /// block, and are not looked at.
    fn open_file(&self, path: &Path, write: bool) -> Result<File, Errno> {
        if !self.attributes(path)?.is_file() {
            return Err(Errno::ACCES);
        }
        let mut options = OpenOptions::new();
        options.read(true).write(write);
        let file = match self.dir.open_with(path, nofollow(&mut options)) {
            // The guest checks permissions, and asked for writing only.
            Err(e) if write && Errno::from(&e) == Errno::ACCES => {
                self.dir.open_with(path, options.read(false))?
            }
            file => file?,
        };
        // It may have been exchanged.
        if !file.metadata()?.is_file() {
            return Err(Errno::ACCES);
        }
        Ok(file)
    }
}

fn nofollow(options: &mut OpenOptions) -> &OpenOptions {
    host::nonblocking(options);
    options.follow(FollowSymlinks::No)
}

/// The path of the shared directory itself is empty here, but not for the system.
fn here(path: &Path) -> &Path {
    if path.as_os_str().is_empty() { Path::new(".") } else { path }
}

/// Serves the directories to the guest, until the machine ends. The guest names
/// them by their index: see `Session::attach`.
pub fn serve(shared: &Arc<Shared>, shares: Vec<Share>) -> std::io::Result<Vec<JoinHandle<()>>> {
    let shares: Arc<[Share]> = shares.into();
    (0..shares.len())
        .map(|slot| {
            let connection = Connection(Stream::both(shared, PORT, slot as u32));
            let shares = shares.clone();
            std::thread::Builder::new()
                .name("unkernel-share".into())
                .spawn(move || connection.run(&mut Session::new(&shares)))
        })
        .collect()
}

struct Connection(Stream);

impl Connection {
    fn run(&self, session: &mut Session) {
        let mut request = Vec::new();
        let mut reply = Writer::default();
        loop {
            request.resize(HEADER, 0);
            if !self.fill(&mut request) {
                return;
            }
            let size = u32::from_le_bytes(request[..4].try_into().unwrap());
            if size < HEADER as u32 || size > MAX_MESSAGE {
                return;
            }
            request.resize(size as usize, 0);
            if !self.fill(&mut request[HEADER..]) {
                return;
            }
            session.answer(&request, &mut reply);
            let mut rest = &reply.0[..];
            while !rest.is_empty() {
                let Ok(n) = self.0.write(rest) else { return };
                rest = &rest[n..];
            }
        }
    }

    fn fill(&self, mut buf: &mut [u8]) -> bool {
        while !buf.is_empty() {
            let n = self.0.read(buf);
            if n == 0 {
                return false;
            }
            buf = &mut buf[n..];
        }
        true
    }
}

/// The guest gets errors then, also after a panic, instead of waiting for ever.
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.reset();
    }
}

/// One mount.
struct Session<'a> {
    shares: &'a [Share],
    /// What the guest mounted, and who it says owns the files.
    mounted: Option<(&'a Share, u32, u32)>,
    max_message: u32,
    fids: HashMap<u32, Fid>,
    /// Each open file has a clone.
    open: Rc<()>,
}

/// The guest's name for a file.
struct Fid {
    /// Relative to the shared directory, and without links or `..`.
    path: PathBuf,
    open: Option<(Open, Rc<()>)>,
}

enum Open {
    File(File),
    Dir(Box<Listing>),
}

impl Fid {
    fn new(path: PathBuf) -> Self {
        Self { path, open: None }
    }

    /// The file if it is open. It may not be at its path any more.
    fn file(&self) -> Option<&File> {
        match &self.open {
            Some((Open::File(file), _)) => Some(file),
            _ => None,
        }
    }
}

/// Reads a directory, from where the last reply ended.
struct Listing {
    entries: ReadDir,
    /// The guest's offset of the next entry. The first two are `.` and `..`.
    next: u64,
    /// An entry that did not fit into the last reply.
    left: Option<(Vec<u8>, Attributes)>,
}

impl<'a> Session<'a> {
    fn new(shares: &'a [Share]) -> Self {
        Self { shares, mounted: None, max_message: MAX_MESSAGE, fids: HashMap::new(), open: Rc::new(()) }
    }

    fn answer(&mut self, request: &[u8], out: &mut Writer) {
        let kind = request[4];
        let tag = u16::from_le_bytes([request[5], request[6]]);
        out.start();
        match self.handle(kind, &mut Reader(&request[HEADER..]), out) {
            Ok(()) => out.finish(kind + 1, tag),
            Err(e) => {
                out.start();
                out.u32(e.0);
                out.finish(RLERROR, tag);
            }
        }
    }

    fn handle(&mut self, kind: u8, r: &mut Reader, out: &mut Writer) -> Result<(), Errno> {
        match kind {
            TVERSION => {
                self.max_message = r.u32()?.clamp(4096, MAX_MESSAGE);
                self.fids.clear();
                out.u32(self.max_message);
                out.string(if r.string()? == b"9P2000.L" { b"9P2000.L" } else { b"unknown" });
                return Ok(());
            }
            TATTACH => return self.attach(r, out),
            // Requests are answered in order, so it has been.
            TFLUSH => return Ok(()),
            _ => {}
        }
        let (share, uid, gid) = self.mounted.ok_or(Errno::BADF)?;
        let writable = || if share.writable { Ok(()) } else { Err(Errno::ROFS) };
        match kind {
            TWALK => self.walk(share, r, out)?,
            TCLUNK => {
                self.fids.remove(&r.u32()?).ok_or(Errno::BADF)?;
            }
            TREMOVE => {
                let fid = self.fids.remove(&r.u32()?).ok_or(Errno::BADF)?;
                writable()?;
                let is_dir = share.attributes(&fid.path)?.is_dir();
                remove(share, &fid.path, is_dir)?;
            }
            TSTATFS => {
                self.fid(r)?;
                host::statistics(&share.dir)?.write(out);
            }
            TGETATTR => {
                let fid = self.fid(r)?;
                let attributes = match fid.file() {
                    Some(file) => Attributes::new(&file.metadata()?, share.device),
                    None => share.attributes(&fid.path)?,
                };
                attributes.write(uid, gid, out);
            }
            TSETATTR => {
                let fid = self.fid(r)?;
                writable()?;
                set_attributes(share, fid, uid, gid, r)?;
            }
            TLOPEN => {
                let (number, flags) = (r.u32()?, r.u32()?);
                let fid = self.fids.get(&number).ok_or(Errno::BADF)?;
                let attributes = share.attributes(&fid.path)?;
                let open = if attributes.is_dir() {
                    Open::Dir(Box::new(Listing::new(share, &fid.path)?))
                } else {
                    let write = flags & O_ACCMODE != 0;
                    if write || flags & O_TRUNC != 0 {
                        writable()?;
                    }
                    let file = share.open_file(&fid.path, write || flags & O_TRUNC != 0)?;
                    if flags & O_TRUNC != 0 {
                        file.set_len(0)?;
                    }
                    Open::File(file)
                };
                self.set_open(number, open)?;
                out.qid(attributes.qid);
                out.u32(0);
            }
            TLCREATE => {
                let number = r.u32()?;
                let path = self.child(number, r.string()?)?;
                let (flags, mode) = (r.u32()?, r.u32()?);
                writable()?;
                self.may_open()?;
                let mut options = OpenOptions::new();
                options.read(true).write(true).create_new(true);
                host::set_mode(&mut options, mode & 0o777);
                let file = match share.dir.open_with(&path, nofollow(&mut options)) {
                    Err(e) if flags & O_EXCL == 0 && Errno::from(&e) == Errno::EXIST => {
                        let file = share.open_file(&path, flags & O_ACCMODE != 0)?;
                        if flags & O_TRUNC != 0 {
                            file.set_len(0)?;
                        }
                        file
                    }
                    file => file?,
                };
                let attributes = Attributes::new(&file.metadata()?, share.device);
                self.set_open(number, Open::File(file))?;
                self.fids.get_mut(&number).expect("it was just there").path = path;
                out.qid(attributes.qid);
                out.u32(0);
            }
            TREAD => {
                let fid = self.fid(r)?;
                let (offset, count) = (r.u64()?, r.u32()?);
                let file = fid.file().ok_or(Errno::BADF)?;
                let count = count.min(self.max_message - HEADER as u32 - 4) as usize;
                out.u32(0);
                let start = out.0.len();
                out.0.resize(start + count, 0);
                let mut n = 0;
                while n < count {
                    match host::read_at(file, &mut out.0[start + n..], offset + n as u64)? {
                        0 => break,
                        k => n += k,
                    }
                }
                out.0.truncate(start + n);
                out.0[start - 4..start].copy_from_slice(&(n as u32).to_le_bytes());
            }
            TWRITE => {
                let fid = self.fid(r)?;
                let (offset, count) = (r.u64()?, r.u32()?);
                writable()?;
                let file = fid.file().ok_or(Errno::BADF)?;
                out.u32(host::write_at(file, r.bytes(count as usize)?, offset)? as u32);
            }
            TREADDIR => self.list(share, r, out)?,
            TREADLINK => {
                let target = share.dir.read_link_contents(&self.fid(r)?.path)?;
                let target = host::to_guest(target.as_os_str());
                if target.len() > MAX_PATH {
                    return Err(Errno::NAMETOOLONG);
                }
                out.string(&target);
            }
            TFSYNC => {
                if let Some(file) = self.fid(r)?.file() {
                    file.sync_all()?;
                }
            }
            // The guest's kernel has checked against its own locks. The host's
            // programs do not get to see them.
            TLOCK => {
                self.fid(r)?;
                out.u8(0);
            }
            TGETLOCK => {
                self.fid(r)?;
                r.u8()?;
                const UNLOCKED: u8 = 2;
                out.u8(UNLOCKED);
                out.0.extend_from_slice(r.bytes(20)?);
                out.string(r.string()?);
            }
            TMKDIR => {
                let number = r.u32()?;
                let path = self.child(number, r.string()?)?;
                let mode = r.u32()?;
                writable()?;
                host::create_dir(&share.dir, &path, mode & 0o777)?;
                out.qid(share.attributes(&path)?.qid);
            }
            TSYMLINK => {
                let number = r.u32()?;
                let path = self.child(number, r.string()?)?;
                let target = r.string()?;
                writable()?;
                host::symlink(&share.dir, target, &path)?;
                out.qid(share.attributes(&path)?.qid);
            }
            TLINK => {
                let number = r.u32()?;
                let from = self.fid(r)?.path.clone();
                let to = self.child(number, r.string()?)?;
                writable()?;
                share.dir.hard_link(from, &share.dir, to)?;
            }
            // Devices, and pipes and sockets that would only work in the guest.
            TMKNOD => return Err(Errno::PERM),
            TUNLINKAT => {
                let number = r.u32()?;
                let path = self.child(number, r.string()?)?;
                let flags = r.u32()?;
                writable()?;
                remove(share, &path, flags & AT_REMOVEDIR != 0)?;
            }
            TRENAMEAT => {
                let number = r.u32()?;
                let from = self.child(number, r.string()?)?;
                let number = r.u32()?;
                let to = self.child(number, r.string()?)?;
                writable()?;
                self.rename(share, from, to)?;
            }
            TRENAME => {
                let from = self.fid(r)?.path.clone();
                let number = r.u32()?;
                let to = self.child(number, r.string()?)?;
                writable()?;
                self.rename(share, from, to)?;
            }
            // Authentication, extended attributes, and what does not exist.
            _ => return Err(Errno::OPNOTSUPP),
        }
        Ok(())
    }

    /// The name of the file system is the index of the share, and the user and
    /// group that the program runs as: `0:1000:1000`. Files belong to them,
    /// because this process does everything as whoever runs it.
    fn attach(&mut self, r: &mut Reader, out: &mut Writer) -> Result<(), Errno> {
        let (number, _auth, _user) = (r.u32()?, r.u32()?, r.string()?);
        let name = str::from_utf8(r.string()?).map_err(|_| Errno::NOENT)?;
        let numbers: Vec<u32> = name.split(':').map_while(|n| n.parse().ok()).collect();
        let [index, uid, gid] = numbers[..] else { return Err(Errno::NOENT) };
        let share = self.shares.get(index as usize).ok_or(Errno::NOENT)?;
        // The guest attaches again for each of its users.
        if self.mounted.is_some_and(|(mounted, ..)| !std::ptr::eq(mounted, share)) {
            return Err(Errno::BUSY);
        }
        out.qid(share.attributes(Path::new(""))?.qid);
        self.add(number, Fid::new(PathBuf::new()))?;
        self.mounted = Some((share, uid, gid));
        Ok(())
    }

    fn fid(&self, r: &mut Reader) -> Result<&Fid, Errno> {
        self.fids.get(&r.u32()?).ok_or(Errno::BADF)
    }

    fn add(&mut self, number: u32, fid: Fid) -> Result<(), Errno> {
        if self.fids.len() >= MAX_FIDS {
            return Err(Errno::NFILE);
        }
        self.fids.insert(number, fid);
        Ok(())
    }

    fn may_open(&self) -> Result<(), Errno> {
        if Rc::strong_count(&self.open) > MAX_OPEN { Err(Errno::NFILE) } else { Ok(()) }
    }

    fn set_open(&mut self, number: u32, open: Open) -> Result<(), Errno> {
        self.may_open()?;
        let token = self.open.clone();
        self.fids.get_mut(&number).ok_or(Errno::BADF)?.open = Some((open, token));
        Ok(())
    }

    /// The path of something in the directory `number`.
    fn child(&self, number: u32, name: &[u8]) -> Result<PathBuf, Errno> {
        join(&self.fids.get(&number).ok_or(Errno::BADF)?.path, name)
    }

    fn walk(&mut self, share: &Share, r: &mut Reader, out: &mut Writer) -> Result<(), Errno> {
        let from = self.fid(r)?;
        let (number, count) = (r.u32()?, r.u16()?);
        let mut path = from.path.clone();
        let mut qids = Vec::new();
        for i in 0..count {
            let name = r.string()?;
            let mut step = || {
                let next = if name == b".." {
                    path.parent().unwrap_or(&path).to_path_buf()
                } else {
                    join(&path, name)?
                };
                qids.push(share.attributes(&next)?.qid);
                path = next;
                Ok(())
            };
            match step() {
                Err(e) if i == 0 => return Err(e),
                Err(_) => break,
                Ok(()) => {}
            }
        }
        if qids.len() == count as usize {
            self.add(number, Fid::new(path))?;
        }
        out.u16(qids.len() as u16);
        qids.into_iter().for_each(|qid| out.qid(qid));
        Ok(())
    }

    fn rename(&mut self, share: &Share, from: PathBuf, to: PathBuf) -> Result<(), Errno> {
        if from.as_os_str().is_empty() {
            return Err(Errno::BUSY);
        }
        share.dir.rename(&from, &share.dir, &to)?;
        for fid in self.fids.values_mut() {
            if let Ok(rest) = fid.path.strip_prefix(&from) {
                // Joining an empty path would add a slash.
                fid.path = if rest.as_os_str().is_empty() { to.clone() } else { to.join(rest) };
            }
        }
        Ok(())
    }

    fn list(&mut self, share: &Share, r: &mut Reader, out: &mut Writer) -> Result<(), Errno> {
        let fid = self.fids.get_mut(&r.u32()?).ok_or(Errno::BADF)?;
        let (offset, count) = (r.u64()?, r.u32()?);
        let Some((Open::Dir(listing), _)) = &mut fid.open else { return Err(Errno::BADF) };
        if listing.next != offset {
            **listing = Listing::new(share, &fid.path)?;
            while listing.next < offset && listing.next(share, &fid.path)?.is_some() {}
        }
        out.u32(0);
        let start = out.0.len();
        let end = start + count.min(self.max_message - HEADER as u32 - 4) as usize;
        while let Some((name, attributes)) = listing.next(share, &fid.path)? {
            if out.0.len() + 24 + name.len() > end {
                if out.0.len() == start {
                    return Err(Errno::INVAL);
                }
                listing.next -= 1;
                listing.left = Some((name, attributes));
                break;
            }
            out.qid(attributes.qid);
            out.u64(listing.next);
            // The type of the entry is that of the mode.
            out.u8((attributes.mode >> 12) as u8);
            out.string(&name);
        }
        let n = (out.0.len() - start) as u32;
        out.0[start - 4..start].copy_from_slice(&n.to_le_bytes());
        Ok(())
    }
}

impl Listing {
    fn new(share: &Share, path: &Path) -> Result<Self, Errno> {
        Ok(Self { entries: share.dir.read_dir(here(path))?, next: 0, left: None })
    }

    fn next(&mut self, share: &Share, path: &Path) -> Result<Option<(Vec<u8>, Attributes)>, Errno> {
        let entry = if let Some(left) = self.left.take() {
            left
        } else if self.next == 0 {
            (b".".to_vec(), share.attributes(path)?)
        } else if self.next == 1 {
            (b"..".to_vec(), share.attributes(path.parent().unwrap_or(path))?)
        } else {
            loop {
                let Some(entry) = self.entries.next() else { return Ok(None) };
                let entry = entry?;
                // It may be gone already.
                if let Ok(metadata) = entry.full_metadata() {
                    break (
                        host::to_guest(&entry.file_name()).into_owned(),
                        Attributes::new(&metadata, share.device),
                    );
                }
            }
        };
        self.next += 1;
        Ok(Some(entry))
    }
}

fn join(dir: &Path, name: &[u8]) -> Result<PathBuf, Errno> {
    if name.is_empty() || name == b"." || name == b".." || name.iter().any(|b| matches!(b, 0 | b'/')) {
        return Err(Errno::INVAL);
    }
    let path = dir.join(host::from_guest(name)?);
    if name.len() > 255 || path.as_os_str().len() > MAX_PATH {
        return Err(Errno::NAMETOOLONG);
    }
    Ok(path)
}

fn remove(share: &Share, path: &Path, is_dir: bool) -> Result<(), Errno> {
    if path.as_os_str().is_empty() {
        return Err(Errno::BUSY);
    }
    if is_dir {
        share.dir.remove_dir(path)?;
    } else {
        share.dir.remove_file_or_symlink(path)?;
    }
    Ok(())
}

fn set_attributes(share: &Share, fid: &Fid, uid: u32, gid: u32, r: &mut Reader) -> Result<(), Errno> {
    let (valid, mode, new_uid, new_gid) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
    let size = r.u64()?;
    let mut time = |set, to| -> Result<_, Errno> {
        let at = (r.u64()?, r.u64()?);
        Ok(match (valid & set != 0, valid & to != 0) {
            (false, _) => None,
            (true, false) => Some(SystemTimeSpec::SymbolicNow),
            (true, true) => Some(host::time(at)?),
        })
    };
    let atime = time(SET_ATIME, SET_ATIME_TO)?;
    let mtime = time(SET_MTIME, SET_MTIME_TO)?;

    // Everything has the same owner, and nobody can give files away.
    if valid & SET_UID != 0 && new_uid != uid || valid & SET_GID != 0 && new_gid != gid {
        return Err(Errno::PERM);
    }
    if valid & SET_MODE != 0 {
        // These would let others on the host run a program of the guest's as us.
        if mode & SETUID_SETGID != 0 {
            return Err(Errno::PERM);
        }
        host::set_permissions(&share.dir, here(&fid.path), fid.file(), mode & 0o1777)?;
    }
    if valid & SET_SIZE != 0 {
        match fid.file() {
            Some(file) if file.set_len(size).is_ok() => {}
            _ => share.open_file(&fid.path, true)?.set_len(size)?,
        }
    }
    if atime.is_some() || mtime.is_some() {
        host::set_times(&share.dir, here(&fid.path), fid.file(), atime, mtime)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
