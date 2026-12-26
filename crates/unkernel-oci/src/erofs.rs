//! Writes EROFS, Linux's read-only file system, without compression.
//!
//! See `fs/erofs/erofs_fs.h` in Linux for the format. The image is written in
//! one pass: a block for the superblock, then the contents of files as they
//! arrive, then directories, then the inodes. The superblock is filled in last.

use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};

use crate::Error;
use crate::tree::{Inode, Kind, Meta, ROOT, Tree};

pub const BLOCK: usize = 4096;
const SUPERBLOCK: u64 = 1024;
const MAGIC: u32 = 0xE0F5_E1E2;
const COMPAT_MTIME: u32 = 2;

/// Inodes are addressed in units of this.
const SLOT: usize = 32;
/// Of the extended kind, which has 32-bit ids and a time stamp.
const INODE: usize = 64;
const XATTR_HEADER: usize = 12;
const DIRENT: usize = 12;

/// `i_format`: an extended inode with its contents in blocks, or with the last,
/// partial block right behind the inode.
const FLAT_PLAIN: u16 = 1;
const FLAT_INLINE: u16 = 1 | 2 << 1;

const S_IFDIR: u16 = 0o040_000;
const S_IFREG: u16 = 0o100_000;
const S_IFLNK: u16 = 0o120_000;

pub struct Writer {
    out: BufWriter<File>,
    blocks: u32,
}

impl Writer {
    pub fn new(file: File) -> io::Result<Self> {
        let mut out = BufWriter::with_capacity(1 << 18, file);
        out.write_all(&[0; BLOCK])?;
        Ok(Self { out, blocks: 1 })
    }

    /// Stores `size` bytes from `data`, and returns their first block.
    pub fn append(&mut self, data: &mut impl Read, size: u64) -> Result<u32, Error> {
        let start = self.blocks;
        if size == 0 {
            return Ok(0);
        }
        self.grow(size.div_ceil(BLOCK as u64))?;
        if io::copy(&mut data.take(size), &mut self.out)? < size {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        self.zeros((size.wrapping_neg() % BLOCK as u64) as usize)?;
        Ok(start)
    }

    fn grow(&mut self, blocks: u64) -> Result<(), Error> {
        let sum = u32::try_from(u64::from(self.blocks) + blocks);
        self.blocks = sum.map_err(|_| Error::Image("the image is larger than 16 TiB".into()))?;
        Ok(())
    }

    fn zeros(&mut self, n: usize) -> io::Result<()> {
        self.out.write_all(&[0; BLOCK][..n])
    }

    /// Writes everything but the contents of files. The file ends with the image, which
    /// `uuid` is to tell from others.
    pub fn finish(mut self, tree: &Tree, uuid: [u8; 16]) -> Result<File, Error> {
        let mut plan = Plan::new(tree)?;
        for i in 0..plan.order.len() {
            let inode = plan.order[i];
            let body = match &tree.inodes[inode].kind {
                Kind::Dir(_) => plan.directory(tree, inode),
                Kind::Symlink(target) => target.clone(),
                _ => continue,
            };
            let slot = plan.slots[inode].as_mut().unwrap();
            debug_assert_eq!(body.len(), slot.size);
            let whole = if slot.inline { body.len() / BLOCK * BLOCK } else { body.len() };
            slot.block = self.append(&mut &body[..whole], whole as u64)?;
            slot.tail = body[whole..].to_vec();
        }

        let meta_block = self.blocks;
        self.grow(plan.end.div_ceil(BLOCK as u64))?;
        let mut pos = 0;
        for inode in &plan.order {
            let slot = plan.slots[*inode].as_ref().unwrap();
            let bytes = slot.encode(&tree.inodes[*inode], *inode)?;
            self.zeros((slot.offset - pos) as usize)?;
            self.out.write_all(&bytes)?;
            pos = slot.offset + bytes.len() as u64;
        }
        self.zeros((pos.wrapping_neg() % BLOCK as u64) as usize)?;

        let mut sb = Vec::with_capacity(128);
        put32(&mut sb, MAGIC);
        put32(&mut sb, 0); // checksum, which COMPAT_SB_CHKSUM would announce
        put32(&mut sb, COMPAT_MTIME);
        sb.push(BLOCK.trailing_zeros() as u8);
        sb.push(0);
        put16(&mut sb, plan.nid(ROOT) as u16);
        put64(&mut sb, plan.order.len() as u64);
        put64(&mut sb, 0); // time, for inodes that have none
        put32(&mut sb, 0);
        put32(&mut sb, self.blocks);
        put32(&mut sb, meta_block);
        put32(&mut sb, 0); // no shared xattrs
        sb.extend_from_slice(&uuid);
        sb.resize(128, 0); // no name, or incompatible features
        self.out.seek(SeekFrom::Start(SUPERBLOCK))?;
        self.out.write_all(&sb)?;
        self.out.seek(SeekFrom::End(0))?;
        self.out.into_inner().map_err(|e| e.into_error().into())
    }
}

/// Where the inodes go.
struct Plan {
    /// Reachable inodes, the root first.
    order: Vec<usize>,
    slots: Vec<Option<Slot>>,
    /// Bytes of metadata.
    end: u64,
}

struct Slot {
    /// In the metadata area.
    offset: u64,
    /// For directories.
    parent: usize,
    links: u32,
    /// Of the body, for directories and symbolic links.
    size: usize,
    inline: bool,
    /// The body's blocks, and what is inline.
    block: u32,
    tail: Vec<u8>,
}

impl Plan {
    fn new(tree: &Tree) -> Result<Self, Error> {
        let mut plan =
            // The root's number must fit into 16 bits, and 0 is not a good inode number.
            Plan { order: Vec::new(), slots: tree.inodes.iter().map(|_| None).collect(), end: SLOT as u64 };
        plan.add(tree, ROOT, ROOT);
        let mut done = 0;
        while let Some(&inode) = plan.order.get(done) {
            done += 1;
            let Kind::Dir(entries) = &tree.inodes[inode].kind else { continue };
            for entry in entries.values() {
                match &mut plan.slots[entry.inode] {
                    Some(slot) => slot.links += 1,
                    None => plan.add(tree, entry.inode, inode),
                }
                if let Kind::Dir(_) = tree.inodes[entry.inode].kind {
                    plan.slots[inode].as_mut().unwrap().links += 1; // its `..`
                }
            }
        }
        Ok(plan)
    }

    fn add(&mut self, tree: &Tree, inode: usize, parent: usize) {
        let node = &tree.inodes[inode];
        let (size, links) = match &node.kind {
            Kind::Dir(_) => (dir_size(tree, inode), 2),
            Kind::Symlink(target) => (target.len(), 1),
            _ => (0, 1),
        };
        let tail = size % BLOCK;
        let head = INODE + xattrs(&node.meta).len();
        // What is inline must not cross a block boundary.
        let inline = tail > 0 && head + tail <= BLOCK;
        let len = head + if inline { tail } else { 0 };
        let mut offset = self.end.next_multiple_of(SLOT as u64);
        if inline && offset as usize % BLOCK + len > BLOCK {
            offset = offset.next_multiple_of(BLOCK as u64);
        }
        self.end = offset + len as u64;
        self.slots[inode] = Some(Slot { offset, parent, links, size, inline, block: 0, tail: Vec::new() });
        self.order.push(inode);
    }

    fn nid(&self, inode: usize) -> u64 {
        self.slots[inode].as_ref().unwrap().offset / SLOT as u64
    }

    /// The body of a directory: blocks of entries, each followed by their names.
    fn directory(&self, tree: &Tree, inode: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, block) in
            dir_blocks(tree, inode, self.slots[inode].as_ref().unwrap().parent).iter().enumerate()
        {
            out.resize(i * BLOCK, 0);
            let mut name_at = block.len() * DIRENT;
            for (name, target) in block {
                put64(&mut out, self.nid(*target));
                put16(&mut out, name_at as u16);
                out.push(file_type(&tree.inodes[*target].kind));
                out.push(0);
                name_at += name.len();
            }
            for (name, _) in block {
                out.extend_from_slice(name);
            }
        }
        out
    }
}

/// The names of a directory in order, with their inodes, as they fill blocks.
fn dir_blocks(tree: &Tree, inode: usize, parent: usize) -> Vec<Vec<(&[u8], usize)>> {
    let Kind::Dir(entries) = &tree.inodes[inode].kind else { unreachable!() };
    let mut names: Vec<(&[u8], usize)> = entries.iter().map(|(n, e)| (&n[..], e.inode)).collect();
    names.extend([(&b"."[..], inode), (&b".."[..], parent)]);
    // The kernel searches by bisection over all blocks.
    names.sort_unstable();
    let mut blocks = vec![Vec::new()];
    let mut used = 0;
    for (name, inode) in names {
        let len = DIRENT + name.len();
        if used + len > BLOCK {
            blocks.push(Vec::new());
            used = 0;
        }
        used += len;
        blocks.last_mut().unwrap().push((name, inode));
    }
    blocks
}

fn dir_size(tree: &Tree, inode: usize) -> usize {
    let blocks = dir_blocks(tree, inode, ROOT);
    let last: usize = blocks[blocks.len() - 1].iter().map(|(name, _)| DIRENT + name.len()).sum();
    (blocks.len() - 1) * BLOCK + last
}

fn file_type(kind: &Kind) -> u8 {
    match kind {
        Kind::File { .. } => 1,
        Kind::Dir(_) => 2,
        Kind::Node(0o020_000, ..) => 3,
        Kind::Node(0o060_000, ..) => 4,
        Kind::Node(..) => 5,
        Kind::Symlink(_) => 7,
    }
}

impl Slot {
    fn encode(&self, inode: &Inode, number: usize) -> Result<Vec<u8>, Error> {
        let (fmt, size, data) = match &inode.kind {
            Kind::Dir(_) => (S_IFDIR, self.size as u64, self.block),
            Kind::Symlink(_) => (S_IFLNK, self.size as u64, self.block),
            Kind::File { block, size } => (S_IFREG, *size, *block),
            Kind::Node(fmt, major, minor) => {
                (*fmt, 0, minor & 0xFF | (major & 0xFFF) << 8 | (minor & 0xF_FF00) << 12)
            }
        };
        let meta = &inode.meta;
        let xattrs = xattrs(meta);
        let xattr_count = if xattrs.is_empty() { 0 } else { (xattrs.len() - XATTR_HEADER) / 4 + 1 };
        let xattr_count = u16::try_from(xattr_count)
            .map_err(|_| Error::Image("a file has more than 256 KiB of extended attributes".into()))?;
        let mut out = Vec::with_capacity(INODE + xattrs.len() + self.tail.len());
        put16(&mut out, if self.inline { FLAT_INLINE } else { FLAT_PLAIN });
        put16(&mut out, xattr_count);
        put16(&mut out, fmt | meta.mode);
        put16(&mut out, 0);
        put64(&mut out, size);
        put32(&mut out, data);
        put32(&mut out, number as u32 + 1);
        put32(&mut out, meta.uid);
        put32(&mut out, meta.gid);
        put64(&mut out, meta.mtime);
        put32(&mut out, meta.mtime_nsec);
        put32(&mut out, self.links);
        out.resize(INODE, 0);
        out.extend_from_slice(&xattrs);
        out.extend_from_slice(&self.tail);
        Ok(out)
    }
}

/// The attributes as they follow the inode; empty if there are none.
fn xattrs(meta: &Meta) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in &meta.xattrs {
        // `trusted` is left out. It is where overlayfs keeps its own state, which
        // an image must not forge; and tools that make images leave it out too.
        let (index, name) = match &name[..] {
            b"system.posix_acl_access" => (2, &b""[..]),
            b"system.posix_acl_default" => (3, &b""[..]),
            n if n.starts_with(b"user.") => (1, &n[5..]),
            n if n.starts_with(b"security.") => (6, &n[9..]),
            _ => continue,
        };
        let (Ok(name_len), Ok(value_len)) = (u8::try_from(name.len()), u16::try_from(value.len())) else {
            continue; // longer than Linux allows
        };
        if out.is_empty() {
            out.resize(XATTR_HEADER, 0);
        }
        out.push(name_len);
        out.push(index);
        put16(&mut out, value_len);
        out.extend_from_slice(name);
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
