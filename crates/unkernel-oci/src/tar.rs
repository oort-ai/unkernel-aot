//! Reads tar streams: ustar, with the GNU and PAX extensions that image tools
//! write.
//!
//! The `tar` crate parses the headers. The framing is ours, because that crate
//! reads extended headers into memory whatever size they claim to have.

use std::io::{self, Read};

use crate::Error;
use crate::tree::Meta;

const BLOCK: usize = 512;
/// For a long name, or a set of PAX records. The latter hold extended attributes.
const MAX_EXTENSION: u64 = 1 << 20;

pub struct Tar<R> {
    inner: R,
    /// Bytes read from `inner`.
    pos: u64,
    /// What is left of the entry's contents, and of the padding after them.
    left: u64,
    padding: u64,
}

pub struct Entry {
    pub path: Vec<u8>,
    pub kind: Kind,
    pub meta: Meta,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    /// The contents are read from the [`Tar`].
    File {
        size: u64,
    },
    HardLink(Vec<u8>),
    Symlink(Vec<u8>),
    /// A device or a FIFO: the type bits of the mode, major and minor.
    Node(u16, u32, u32),
}

/// What extended headers say about the entry that follows them.
#[derive(Default)]
struct Extended {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<(u64, u32)>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl<R: Read> Tar<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, pos: 0, left: 0, padding: 0 }
    }

    /// Where the contents of the current entry begin, if none were read yet.
    pub fn position(&self) -> u64 {
        self.pos
    }

    /// Goes on to the next entry.
    pub fn next(&mut self) -> Result<Option<Entry>, Error> {
        let mut ext = Extended::default();
        loop {
            let rest = self.left + self.padding;
            self.skip(rest)?;
            (self.left, self.padding) = (0, 0);

            let mut header = tar::Header::new_old();
            if !self.read_header(header.as_mut_bytes())? || header.as_bytes().iter().all(|b| *b == 0) {
                return Ok(None);
            }
            // Of the header with spaces for the checksum itself.
            let bytes = header.as_bytes();
            let sum = |r: std::ops::Range<usize>| bytes[r].iter().map(|b| u32::from(*b)).sum::<u32>();
            if header.cksum()? != sum(0..148) + sum(156..BLOCK) + 8 * 32 {
                return Err(bad("the checksum of a tar header is wrong"));
            }

            // Some tools leave fields empty. Go, and so Docker, reads that as 0.
            let empty = |r: std::ops::Range<usize>| bytes[r].iter().all(|b| matches!(b, 0 | b' '));
            let mode = if empty(100..108) { 0 } else { header.mode()? };
            let uid = if empty(108..116) { 0 } else { header.uid()? };
            let gid = if empty(116..124) { 0 } else { header.gid()? };
            let mut size = if empty(124..136) { 0 } else { header.entry_size()? };
            let typeflag = bytes[156];
            match typeflag {
                b'L' | b'K' | b'x' | b'g' => {
                    if size > MAX_EXTENSION {
                        return Err(bad("an extended tar header is too long"));
                    }
                    self.start(size);
                    let mut data = Vec::new();
                    self.read_to_end(&mut data)?;
                    if self.left > 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                    match typeflag {
                        b'L' => ext.path = Some(until_nul(&data)),
                        b'K' => ext.link = Some(until_nul(&data)),
                        b'x' => ext.pax(&data)?,
                        // Comments, such as git's commit id.
                        _ => {}
                    }
                    continue;
                }
                _ => {}
            }

            let path = ext.path.take().unwrap_or_else(|| header.path_bytes().into_owned());
            let link = ext.link.take().or_else(|| header.link_name_bytes().map(|l| l.into_owned()));
            let link = || link.ok_or_else(|| bad("a link without a target in a tar archive"));
            let device = |fmt| {
                let (major, minor) = (header.device_major()?, header.device_minor()?);
                Ok::<_, io::Error>(Kind::Node(fmt, major.unwrap_or(0), minor.unwrap_or(0)))
            };
            let kind = match typeflag {
                // How old archives mark directories.
                b'0' | 0 if path.ends_with(b"/") => Kind::Dir,
                b'0' | 0 | b'7' => {
                    size = ext.size.unwrap_or(size);
                    Kind::File { size }
                }
                b'1' => Kind::HardLink(link()?),
                b'2' => Kind::Symlink(link()?),
                b'3' => device(0o020_000)?,
                b'4' => device(0o060_000)?,
                b'5' => Kind::Dir,
                b'6' => Kind::Node(0o010_000, 0, 0),
                other => {
                    return Err(bad(format!("a tar entry of the unsupported type {:?}", other as char)));
                }
            };
            // The others have no contents, whatever their size says.
            self.start(if let Kind::File { size } = kind { size } else { 0 });

            let id = |id: u64| u32::try_from(id).map_err(|_| bad("a user or group id above 32 bits"));
            let (mtime, mtime_nsec) = match ext.mtime {
                Some(t) => t,
                // Before 1970, in some archives.
                None => (header.mtime().unwrap_or(0), 0),
            };
            let meta = Meta {
                mode: (mode & 0o7777) as u16,
                uid: ext.uid.map_or_else(|| id(uid), Ok)?,
                gid: ext.gid.map_or_else(|| id(gid), Ok)?,
                mtime,
                mtime_nsec,
                xattrs: ext.xattrs.drain(..).collect(),
            };
            return Ok(Some(Entry { path, kind, meta }));
        }
    }

    fn start(&mut self, size: u64) {
        self.left = size;
        self.padding = size.wrapping_neg() % BLOCK as u64;
    }

    fn skip(&mut self, n: u64) -> io::Result<()> {
        let skipped = io::copy(&mut (&mut self.inner).take(n), &mut io::sink())?;
        self.pos += skipped;
        if skipped < n { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(()) }
    }

    /// `false` at the end of the stream.
    fn read_header(&mut self, header: &mut [u8; BLOCK]) -> io::Result<bool> {
        let mut n = 0;
        while n < BLOCK {
            match self.inner.read(&mut header[n..]) {
                Ok(0) if n == 0 => return Ok(false),
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.pos += BLOCK as u64;
        Ok(true)
    }
}

/// Reads the contents of the current entry.
impl<R: Read> Read for Tar<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (&mut self.inner).take(self.left).read(buf)?;
        self.left -= n as u64;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Extended {
    /// Records are `LENGTH KEY=VALUE\n`, with the length of all of that.
    fn pax(&mut self, mut data: &[u8]) -> Result<(), Error> {
        while !data.is_empty() {
            let malformed = || bad("a malformed PAX header");
            let space = data.iter().take(20).position(|b| *b == b' ').ok_or_else(malformed)?;
            let len: usize = number(&data[..space]).ok_or_else(malformed)?;
            if len <= space + 1 || len > data.len() || data[len - 1] != b'\n' {
                return Err(malformed());
            }
            let record = &data[space + 1..len - 1];
            data = &data[len..];
            let eq = record.iter().position(|b| *b == b'=').ok_or_else(malformed)?;
            let (key, value) = (&record[..eq], &record[eq + 1..]);
            match key {
                b"path" => self.path = Some(value.to_vec()),
                b"linkpath" => self.link = Some(value.to_vec()),
                b"size" => self.size = Some(number(value).ok_or_else(malformed)?),
                b"uid" => self.uid = Some(number(value).ok_or_else(malformed)?),
                b"gid" => self.gid = Some(number(value).ok_or_else(malformed)?),
                b"mtime" => self.mtime = Some(time(value).ok_or_else(malformed)?),
                _ if key.starts_with(b"GNU.sparse.") => {
                    return Err(bad("sparse files in a tar archive are not supported"));
                }
                _ => {
                    if let Some(name) = key.strip_prefix(b"SCHILY.xattr.") {
                        self.xattrs.push((name.to_vec(), value.to_vec()));
                    }
                }
            }
        }
        Ok(())
    }
}

fn number<T: std::str::FromStr>(text: &[u8]) -> Option<T> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// Seconds, perhaps with a fraction. Times before 1970 become 1970.
fn time(text: &[u8]) -> Option<(u64, u32)> {
    let text = std::str::from_utf8(text).ok()?;
    if text.starts_with('-') {
        return Some((0, 0));
    }
    let (secs, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits: String = fraction.chars().chain(std::iter::repeat('0')).take(9).collect();
    Some((secs.parse().ok()?, digits.parse().ok()?))
}

fn until_nul(data: &[u8]) -> Vec<u8> {
    data.split(|b| *b == 0).next().unwrap_or_default().to_vec()
}

fn bad(why: impl Into<String>) -> Error {
    Error::Image(why.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(typeflag: u8, path: &str, size: u64) -> tar::Header {
        let mut h = tar::Header::new_ustar();
        h.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
        h.as_mut_bytes()[156] = typeflag;
        h.set_size(size);
        h.set_mode(0o644);
        h.set_uid(1);
        h.set_gid(2);
        h.set_mtime(3);
        h.set_cksum();
        h
    }

    fn push(out: &mut Vec<u8>, typeflag: u8, path: &str, data: &[u8]) {
        out.extend_from_slice(header(typeflag, path, data.len() as u64).as_bytes());
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
    }

    fn record(key: &str, value: &str) -> String {
        let rest = key.len() + value.len() + 3;
        let len = (rest..).find(|n| n.to_string().len() + rest == *n).unwrap();
        format!("{len} {key}={value}\n")
    }

    #[test]
    fn names_contents_and_pax() {
        let mut out = Vec::new();
        push(&mut out, b'0', "short", b"abc");
        let long = "d/".repeat(100) + "f";
        let pax = record("path", &long)
            + &record("uid", "70000000")
            + &record("mtime", "12.5")
            + &record("SCHILY.xattr.user.k", "a=b\n");
        push(&mut out, b'x', "pax", pax.as_bytes());
        push(&mut out, b'0', "ignored", b"");
        push(&mut out, b'L', "gnu", b"long\0");
        push(&mut out, b'5', "ignored", b"");
        out.extend_from_slice(&[0; 1024]);

        let mut tar = Tar::new(&out[..]);
        let e = tar.next().unwrap().unwrap();
        assert_eq!((&e.path[..], e.kind), (&b"short"[..], Kind::File { size: 3 }));
        assert_eq!((e.meta.uid, e.meta.gid, e.meta.mtime), (1, 2, 3));
        assert_eq!(tar.position(), 512);
        let mut data = Vec::new();
        tar.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"abc");
        let e = tar.next().unwrap().unwrap();
        assert_eq!(e.path, long.as_bytes());
        assert_eq!((e.meta.uid, e.meta.gid), (70_000_000, 2));
        assert_eq!((e.meta.mtime, e.meta.mtime_nsec), (12, 500_000_000));
        assert_eq!(e.meta.xattrs[&b"user.k"[..]], b"a=b\n");
        let e = tar.next().unwrap().unwrap();
        assert_eq!((&e.path[..], e.kind), (&b"long"[..], Kind::Dir));
        assert!(e.meta.xattrs.is_empty());
        assert!(tar.next().unwrap().is_none());
    }

    #[test]
    fn rejects_damage() {
        let mut wrong = header(b'0', "a", 0);
        wrong.as_mut_bytes()[0] = b'b';
        assert!(Tar::new(&wrong.as_bytes()[..]).next().is_err());
        // An extended header that claims to be huge is not read.
        assert!(Tar::new(&header(b'x', "a", 1 << 40).as_bytes()[..]).next().is_err());
        assert!(Tar::new(&[1; 100][..]).next().is_err());
        for pax in ["5 a=b\n", "x a=b\n", "6 a=b", "99 a=b\n", "3 \n", "1 \n"] {
            assert!(Extended::default().pax(pax.as_bytes()).is_err(), "{pax:?}");
        }
    }

    #[test]
    fn a_cut_off_file_is_an_error() {
        let mut out = Vec::new();
        push(&mut out, b'0', "a", &[7; 600]);
        out.truncate(700);
        let mut tar = Tar::new(&out[..]);
        tar.next().unwrap().unwrap();
        assert!(tar.next().is_err());
    }
}
