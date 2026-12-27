//! What a snapshot has of a machine's directories: which files the guest knows, and
//! which it has open, by their paths. Nothing of the files themselves.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use super::*;
use crate::Error;
use crate::snapshot::{Decoder, Encoder};
use crate::vsock::{State, Vsock};

/// A directory while a machine has it.
pub struct Served {
    pub guest: String,
    pub writable: bool,
    /// Of its thread, which may have ended.
    pub session: Weak<Mutex<Session>>,
}

/// What is saved of one directory, and of the connection of the same number. It says
/// where the guest had it, but not what it was here: that is for the caller to say again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub guest: String,
    pub writable: bool,
    mounted: Option<(u32, u32, u32)>,
    max_message: u32,
    fids: Vec<Known>,
}

/// A [`Fid`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct Known {
    number: u32,
    path: PathBuf,
    qid: Qid,
    opened: Opened,
}

/// The inode numbers of files that a restored machine knows, where they are not the ones
/// that the files have now. The guest insists on them for directories that are in use.
///
/// No two files have the same one, or the guest would take them for one file.
#[derive(Default)]
pub struct Numbers {
    /// From ours to the guest's, also if they are the same.
    known: HashMap<u64, u64>,
    given: HashSet<u64>,
    /// Changes one of ours that the guest has for another file.
    others: u64,
}

impl Numbers {
    pub fn for_guest(&self, number: u64) -> u64 {
        match self.known.get(&number) {
            Some(known) => *known,
            None if self.given.contains(&number) => number ^ self.others,
            None => number,
        }
    }

    /// `difference` is not zero.
    pub fn set_others(&mut self, difference: u64) {
        self.others = difference;
    }

    pub fn keep(&mut self, number: u64, known: u64) {
        // One file may have become two, if there were links to it.
        if !self.known.contains_key(&number) && self.given.insert(known) {
            self.known.insert(number, known);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opened {
    No,
    To(Access),
    Dir,
    Lost,
}

/// In the order of their numbers in a file.
const OPENED: [Opened; 6] = [
    Opened::No,
    Opened::To(Access::Read),
    Opened::To(Access::Write),
    Opened::To(Access::Append),
    Opened::Dir,
    Opened::Lost,
];

/// Saves the directories and the streams, at a moment when no request is half done: it
/// waits either with the streams, or its answer does.
pub fn save(served: &[Served], vsock: &Vsock) -> (Vec<Saved>, State) {
    let sessions: Vec<_> = served.iter().map(|s| s.session.upgrade()).collect();
    let held: Vec<_> = sessions.iter().map(|s| s.as_deref().map(lock)).collect();
    let saved = served.iter().zip(&held).map(|(served, session)| {
        let (guest, writable) = (served.guest.clone(), served.writable);
        match session {
            Some(session) => session.save(guest, writable),
            // The guest has unmounted it.
            None => Saved { guest, writable, mounted: None, max_message: MAX_MESSAGE, fids: Vec::new() },
        }
    });
    (saved.collect(), vsock.save())
}

impl Session {
    pub fn save(&self, guest: String, writable: bool) -> Saved {
        let share = self.mounted.and_then(|(index, ..)| self.shares.get(index as usize));
        let mut fids: Vec<_> = self
            .fids
            .iter()
            .map(|(number, fid)| {
                let opened = match &fid.open {
                    None => Opened::No,
                    Some((Open::Dir(_), _)) => Opened::Dir,
                    Some((Open::Lost, _)) => Opened::Lost,
                    Some((Open::File { file, access }, _)) => match share {
                        // Something else may be there by now, or nothing.
                        Some(share) if share.is_at(file, &fid.path) => Opened::To(*access),
                        _ => Opened::Lost,
                    },
                };
                Known { number: *number, path: fid.path.clone(), qid: fid.qid, opened }
            })
            .collect();
        fids.sort_unstable_by_key(|fid| fid.number);
        Saved { guest, writable, mounted: self.mounted, max_message: self.max_message, fids }
    }

    /// Goes on with `shares`, whose files can be others now. What was open is opened
    /// again; if that is not possible, the guest is told when it uses it.
    pub fn restore(shares: Arc<[Share]>, saved: &Saved) -> Self {
        let mut session = Self::new(shares.clone());
        session.mounted = saved.mounted;
        session.max_message = saved.max_message;
        let share = saved.mounted.and_then(|(index, ..)| shares.get(index as usize));
        for Known { number, path, qid, opened } in &saved.fids {
            let open = |access| match share.map(|share| share.open_file(path, access)) {
                Some(Ok(file)) if session.may_open().is_ok() => Open::File { file, access },
                _ => Open::Lost,
            };
            let open = match opened {
                Opened::No => None,
                Opened::To(access) => Some(open(*access)),
                Opened::Dir => match share.map(|share| Listing::new(share, path)) {
                    // It is read up to where the guest was when it asks for more.
                    Some(Ok(listing)) if session.may_open().is_ok() => Some(Open::Dir(Box::new(listing))),
                    _ => Some(Open::Lost),
                },
                Opened::Lost => Some(Open::Lost),
            };
            let open = open.map(|open| (open, session.open.clone()));
            session.fids.insert(*number, Fid { path: path.clone(), qid: *qid, open });
        }
        session
    }
}

impl Share {
    /// Whether this open file is the one at the path.
    fn is_at(&self, file: &File, path: &Path) -> bool {
        let here = file.metadata().map(|m| self.describe(&m));
        matches!((here, self.attributes(path)), (Ok(a), Ok(b)) if a.qid.path == b.qid.path)
    }
}

impl Saved {
    /// Has the files that are now at the paths go by the numbers that the guest knows.
    pub fn keep_numbers(&self, shares: &mut [Share]) -> std::io::Result<()> {
        let share = self.mounted.and_then(|(index, ..)| shares.get_mut(index as usize));
        let Some(share) = share else { return Ok(()) };
        let mut now = Vec::new();
        for fid in self.fids.iter().filter(|fid| fid.opened != Opened::Lost) {
            if let Ok(metadata) = share.dir.symlink_metadata(here(&fid.path)) {
                let qid = Attributes::new(&metadata, share.device, share.salt).qid;
                if qid.kind == fid.qid.kind {
                    now.push((qid.path, fid.qid.path, fid.opened != Opened::No));
                }
            }
        }
        // Files that are the same as before come first, and then those that are in use.
        now.sort_by_key(|(number, known, open)| (number != known, !open));
        share.numbers.set_others(getrandom::u64()? | 1);
        now.into_iter().for_each(|(number, known, _)| share.numbers.keep(number, known));
        Ok(())
    }

    pub fn encode(&self, w: &mut Encoder) {
        w.bytes(self.guest.as_bytes());
        w.bool(self.writable);
        w.bool(self.mounted.is_some());
        let (index, uid, gid) = self.mounted.unwrap_or_default();
        for number in [index, uid, gid, self.max_message, self.fids.len() as u32] {
            w.u32(number);
        }
        for Known { number, path, qid, opened } in &self.fids {
            w.u32(*number);
            w.u32(qid.kind.into());
            w.u32(qid.version);
            w.u64(qid.path);
            w.u32(OPENED.iter().position(|o| o == opened).expect("all are there") as u32);
            // As the guest writes it, whatever this system does.
            let names = path.components().filter_map(|c| match c {
                Component::Normal(name) => Some(host::to_guest(name)),
                _ => None,
            });
            w.bytes(&names.collect::<Vec<_>>().join(&b'/'));
        }
    }

    pub fn decode<R: std::io::Read>(r: &mut Decoder<R>) -> Result<Self, Error> {
        let damaged = || Error::Config("the snapshot is damaged".into());
        let guest = String::from_utf8(r.bytes()?).map_err(|_| damaged())?;
        let writable = r.bool()?;
        let is_mounted = r.bool()?;
        let mounted = (r.u32()?, r.u32()?, r.u32()?);
        let max_message = r.u32()?.clamp(MIN_MESSAGE, MAX_MESSAGE);
        let fids = (0..r.count(MAX_FIDS as u32)?).map(|_| {
            let number = r.u32()?;
            let qid = Qid { kind: r.u32()? as u8, version: r.u32()?, path: r.u64()? };
            let opened = *OPENED.get(r.u32()? as usize).ok_or_else(damaged)?;
            let bytes = r.bytes()?;
            let mut path = PathBuf::new();
            for name in bytes.split(|b| *b == b'/').filter(|_| !bytes.is_empty()) {
                // The same rules as for names from the guest.
                path = join(&path, name).map_err(|_| damaged())?;
            }
            Ok(Known { number, path, qid, opened })
        });
        let fids = fids.collect::<Result<_, Error>>()?;
        Ok(Self { guest, writable, mounted: is_mounted.then_some(mounted), max_message, fids })
    }
}
