//! Applies layers: compressed tar archives of what changed.

use std::io::{self, BufRead, BufReader, Read};

use flate2::bufread::MultiGzDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::erofs::Writer;
use crate::tar::{Kind as TarKind, Tar};
use crate::tree::{Inode, Kind, Tree};

/// A bound for all layers of an image together, uncompressed: a small download
/// must not fill the disk.
pub const MAX_UNPACKED: u64 = 64 << 30;

/// Applies the layer `blob`, whose uncompressed contents must have the digest
/// `diff_id`, and counts them against `budget`.
pub fn apply(
    blob: impl Read,
    diff_id: &str,
    budget: &mut u64,
    tree: &mut Tree,
    out: &mut Writer,
) -> Result<(), Error> {
    let mut blob = BufReader::with_capacity(1 << 16, blob);
    // The media type says this too, but not all tools are right about it.
    let magic = blob.fill_buf()?;
    let (gzip, zstd) = (magic.starts_with(&[0x1F, 0x8B]), is_zstd(magic));
    let tar: Box<dyn Read> = if gzip {
        Box::new(MultiGzDecoder::new(&mut blob))
    } else if zstd {
        Box::new(Zstd { source: &mut blob, decoder: FrameDecoder::new(), in_frame: false })
    } else {
        Box::new(&mut blob)
    };
    let mut tar = Verified::new(tar, Some(diff_id.into()), None, "the layer's contents");
    tar.budget = *budget;
    tree.next_layer();
    unpack(&mut tar, tree, out)?;
    *budget = tar.finish()?;
    // So that the digest of the blob is checked as well.
    io::copy(&mut blob, &mut io::sink())?;
    Ok(())
}

fn unpack(tar: &mut impl Read, tree: &mut Tree, out: &mut Writer) -> Result<(), Error> {
    let mut tar = Tar::new(tar);
    while let Some(entry) = tar.next()? {
        let path = entry.path;
        let end = path.iter().rposition(|b| *b != b'/').map_or(0, |i| i + 1);
        let name_at = path[..end].iter().rposition(|b| *b == b'/').map_or(0, |i| i + 1);
        let (dir, name) = (&path[..name_at], &path[name_at..end]);
        if let Some(hidden) = name.strip_prefix(b".wh.") {
            if hidden == b".wh..opq" {
                tree.opaque(dir)?;
            } else if !hidden.starts_with(b".wh.") {
                // The others are AUFS's own.
                tree.whiteout(&[dir, hidden].concat())?;
            }
            continue;
        }
        let kind = match entry.kind {
            TarKind::Dir => Kind::Dir(Default::default()),
            TarKind::File { size } => Kind::File { block: out.append(&mut tar, size)?, size },
            TarKind::HardLink(target) => {
                tree.hard_link(&path, &target)?;
                continue;
            }
            TarKind::Symlink(target) => Kind::Symlink(target),
            TarKind::Node(fmt, major, minor) => Kind::Node(fmt, major, minor),
        };
        tree.insert(&path, Inode { meta: entry.meta, kind })?;
    }
    Ok(())
}

fn is_zstd(magic: &[u8]) -> bool {
    // A frame, or a skippable frame.
    magic.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || matches!(magic, [first, 0x2A, 0x4D, 0x18, ..] if first >> 4 == 5)
}

/// Decompresses a sequence of zstd frames. Seekable formats have many.
struct Zstd<R> {
    source: R,
    decoder: FrameDecoder,
    in_frame: bool,
}

impl<R: BufRead> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.in_frame {
                if self.source.fill_buf()?.is_empty() {
                    return Ok(0);
                }
                match self.decoder.init(&mut self.source) {
                    Ok(()) => self.in_frame = true,
                    Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                        length,
                        ..
                    })) => {
                        io::copy(&mut (&mut self.source).take(length.into()), &mut io::sink())?;
                        continue;
                    }
                    Err(e) => return Err(io::Error::other(e)),
                }
            }
            while self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(io::Error::other)?;
            }
            match self.decoder.read(buf)? {
                0 => self.in_frame = false,
                n => return Ok(n),
            }
        }
    }
}

/// Reads a stream that has to have a certain digest and size. The error comes
/// with the last read.
pub struct Verified<R> {
    inner: R,
    hash: Sha256,
    digest: Option<String>,
    size: Option<u64>,
    /// How much may still come.
    budget: u64,
    seen: u64,
    what: &'static str,
}

impl<R: Read> Verified<R> {
    pub fn new(inner: R, digest: Option<String>, size: Option<u64>, what: &'static str) -> Self {
        let budget = size.unwrap_or(u64::MAX);
        Self { inner, hash: Sha256::new(), digest, size, budget, seen: 0, what }
    }

    /// Reads and checks the rest. Returns what is left of the budget.
    fn finish(mut self) -> Result<u64, Error> {
        io::copy(&mut self, &mut io::sink())?;
        Ok(self.budget)
    }
}

impl<R: Read> Read for Verified<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bad = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.seen += n as u64;
        self.budget = self
            .budget
            .checked_sub(n as u64)
            .ok_or_else(|| bad(format!("{} are larger than they should be", self.what)))?;
        if n == 0 && !buf.is_empty() {
            if self.size.is_some_and(|size| size != self.seen) {
                return Err(bad(format!("{} are cut off", self.what)));
            }
            if let Some(digest) = &self.digest {
                let actual = sha256(self.hash.clone());
                if *digest != actual {
                    return Err(bad(format!("{} have the digest {actual}, not {digest}", self.what)));
                }
            }
        }
        Ok(n)
    }
}

pub fn sha256(hash: Sha256) -> String {
    let hex: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies() {
        let digest = sha256(Sha256::new_with_prefix(b"data"));
        let read = |data: &[u8], size| {
            Verified::new(data, Some(digest.clone()), size, "test data").finish().map(drop)
        };
        read(b"data", None).unwrap();
        read(b"data", Some(4)).unwrap();
        assert!(read(b"dat!", Some(4)).is_err());
        assert!(read(b"dat", Some(4)).is_err());
        assert!(read(b"data+", Some(4)).is_err());
    }

    #[test]
    fn zstd_with_many_frames() {
        // Skippable, "ab" and "c" as raw blocks, skippable.
        let skip = [0x50, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 9, 9, 9];
        let frame = |data: &[u8]| {
            // Single segment, one last raw block.
            let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, data.len() as u8];
            f.extend_from_slice(&((data.len() as u32) << 3 | 1).to_le_bytes()[..3]);
            f.extend_from_slice(data);
            f
        };
        let all = [&skip[..], &frame(b"ab"), &frame(b"c"), &skip].concat();
        assert!(is_zstd(&all) && is_zstd(&frame(b"")));
        let mut out = Vec::new();
        let mut zstd = Zstd { source: &all[..], decoder: FrameDecoder::new(), in_frame: false };
        zstd.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
    }
}
