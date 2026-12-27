//! Makes an empty ext4 file system, as `mkfs.ext4` would: the guest has none.
//!
//! Nothing but the parts below has to be written, as the rest is zero: it is marked as unused, or
//! as zeroed.

use std::io::{self, Seek, SeekFrom, Write};

const BLOCK: usize = 4096;
/// As many as one block has bits.
const GROUP_BLOCKS: u32 = 8 * BLOCK as u32;
/// One for each 16 KiB, like `mkfs.ext4`.
const GROUP_INODES: u32 = GROUP_BLOCKS / 4;
const INODE: usize = 256;
const TABLE_BLOCKS: u32 = GROUP_INODES * INODE as u32 / BLOCK as u32;

const ROOT: u32 = 2;
const JOURNAL: u32 = 8;
/// The first that is not reserved.
const LOST_FOUND: u32 = 11;

pub const MIN_SIZE: u64 = 16 << 20;
/// Block numbers have 32 bits.
pub const MAX_SIZE: u64 = (u32::MAX as u64 / GROUP_BLOCKS as u64) * (GROUP_BLOCKS as u64) * BLOCK as u64;

/// Where the superblock is, and what is in it.
pub const SUPERBLOCK: u64 = 1024;
pub const MAGIC: (usize, [u8; 2]) = (0x38, 0xef53u16.to_le_bytes());
pub const UUID: usize = 0x68;

/// Writes to `disk`, which has `size` bytes, all of them zero. The superblock comes last. `now` is
/// in seconds since 1970.
pub fn format(
    disk: &mut (impl Write + Seek),
    size: u64,
    uuid: [u8; 16],
    hash_seed: [u8; 16],
    now: u32,
) -> io::Result<()> {
    assert!((MIN_SIZE..=MAX_SIZE).contains(&size));
    let layout = Layout::new((size / BLOCK as u64) as u32);
    let mut put = |block: u32, data: &[u8]| {
        disk.seek(SeekFrom::Start(u64::from(block) * BLOCK as u64))?;
        disk.write_all(data)
    };

    // After the first group's own blocks.
    let root = layout.used(0);
    let (lost_found, journal) = (root + 1, root + 2);
    let first_used = journal + layout.journal;

    put(root, &directory(&[(ROOT, "."), (ROOT, ".."), (LOST_FOUND, "lost+found")]))?;
    put(lost_found, &directory(&[(LOST_FOUND, "."), (ROOT, "..")]))?;
    put(journal, &journal_superblock(layout.journal, uuid))?;

    let mut inodes = Block::new();
    let mut inode = |number: u32, mode, links, start, blocks| {
        inodes.0[(number as usize - 1) * INODE..][..INODE]
            .copy_from_slice(&inode(mode, links, start, blocks, now));
    };
    inode(ROOT, 0o040_755, 3, root, 1);
    inode(JOURNAL, 0o100_600, 1, journal, layout.journal);
    inode(LOST_FOUND, 0o040_700, 2, lost_found, 1);
    let journal_map: [u8; 60] = inodes.0[(JOURNAL as usize - 1) * INODE + 0x28..][..60].try_into().unwrap();
    put(layout.table(0), &inodes.0)?;

    put(layout.inode_bitmap(0), &bitmap(LOST_FOUND, GROUP_INODES))?;
    let last = layout.groups - 1;
    for group in [0, last] {
        let used = if group == 0 { first_used } else { layout.used(group) };
        put(layout.block_bitmap(group), &bitmap(used, layout.blocks_of(group)))?;
    }

    let mut descriptors = vec![0; layout.descriptor_blocks as usize * BLOCK];
    let mut free = 0;
    for (group, out) in (0..layout.groups).zip(descriptors.chunks_mut(32)) {
        const INODES_UNUSED: u16 = 1;
        const BLOCKS_UNUSED: u16 = 2;
        const TABLE_ZEROED: u16 = 4;
        let (used, inodes, directories) =
            if group == 0 { (first_used, LOST_FOUND, 2) } else { (layout.used(group), 0, 0) };
        let mut flags = TABLE_ZEROED;
        if group != 0 {
            flags |= INODES_UNUSED;
            if group != last {
                flags |= BLOCKS_UNUSED;
            }
        }
        let free_blocks = layout.blocks_of(group) - used;
        free += u64::from(free_blocks);
        put32(out, 0x0, layout.block_bitmap(group));
        put32(out, 0x4, layout.inode_bitmap(group));
        put32(out, 0x8, layout.table(group));
        put16(out, 0xc, free_blocks as u16);
        put16(out, 0xe, (GROUP_INODES - inodes) as u16);
        put16(out, 0x10, directories);
        put16(out, 0x12, flags);
        put16(out, 0x1c, (GROUP_INODES - inodes) as u16);
        let checksum = [&uuid[..], &group.to_le_bytes(), &out[..0x1e]].into_iter().fold(!0, crc16);
        put16(out, 0x1e, checksum);
    }

    let mut superblock = superblock(&layout, free as u32, uuid, hash_seed, now);
    superblock[0x10c..][..60].copy_from_slice(&journal_map);
    put32(&mut superblock, 0x10c + 64, layout.journal * BLOCK as u32);
    for group in (0..layout.groups).filter(|group| has_copy(*group)).rev() {
        put(layout.start(group) + 1, &descriptors)?;
        put16(&mut superblock, 0x5a, group as u16);
        if group != 0 {
            put(layout.start(group), &superblock)?;
        }
    }
    disk.flush()?;
    disk.seek(SeekFrom::Start(SUPERBLOCK))?;
    disk.write_all(&superblock)
}

/// Each group has a copy of the superblock and the descriptors of all groups, if it is one of those
/// that do, a bitmap of its blocks, one of its inodes, and its inodes.
struct Layout {
    blocks: u32,
    groups: u32,
    descriptor_blocks: u32,
    /// Blocks of the journal.
    journal: u32,
}

impl Layout {
    fn new(blocks: u32) -> Self {
        let layout = |blocks: u32| {
            let groups = blocks.div_ceil(GROUP_BLOCKS);
            // From 4 to 64 MiB.
            let journal = (blocks / 64).clamp(1024, 16384);
            Self { blocks, groups, descriptor_blocks: groups.div_ceil(BLOCK as u32 / 32), journal }
        };
        let all = layout(blocks);
        let last = all.groups - 1;
        // The last one may be too small to be of use.
        if last > 0 && all.blocks_of(last) < all.used(last) + 64 { layout(all.start(last)) } else { all }
    }

    fn start(&self, group: u32) -> u32 {
        group * GROUP_BLOCKS
    }

    fn blocks_of(&self, group: u32) -> u32 {
        (self.blocks - self.start(group)).min(GROUP_BLOCKS)
    }

    fn block_bitmap(&self, group: u32) -> u32 {
        self.start(group) + if has_copy(group) { 1 + self.descriptor_blocks } else { 0 }
    }

    fn inode_bitmap(&self, group: u32) -> u32 {
        self.block_bitmap(group) + 1
    }

    fn table(&self, group: u32) -> u32 {
        self.block_bitmap(group) + 2
    }

    /// How many blocks at its start are taken.
    fn used(&self, group: u32) -> u32 {
        self.table(group) + TABLE_BLOCKS - self.start(group)
    }
}

/// The feature `sparse_super`: the powers of 3, 5 and 7, and the first two.
fn has_copy(group: u32) -> bool {
    let is_power = |base: u32| {
        let mut n = group;
        while n > 1 && n.is_multiple_of(base) {
            n /= base;
        }
        n == 1
    };
    group <= 1 || [3, 5, 7].into_iter().any(is_power)
}

fn superblock(layout: &Layout, free: u32, uuid: [u8; 16], hash_seed: [u8; 16], now: u32) -> [u8; 1024] {
    // Journal, extended attributes, indexed directories.
    const COMPATIBLE: u32 = 0x4 | 0x8 | 0x20;
    // File types in directories, extents.
    const INCOMPATIBLE: u32 = 0x2 | 0x40;
    // Few copies, large and huge files, checksums of descriptors, many directories in one, large
    // inodes.
    const READ_ONLY_COMPATIBLE: u32 = 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40;
    let mut out = [0; 1024];
    for (at, value) in [
        (0x0, layout.groups * GROUP_INODES),
        (0x4, layout.blocks),
        (0xc, free),
        (0x10, layout.groups * GROUP_INODES - LOST_FOUND),
        // The size of blocks and clusters: 1 KiB << 2.
        (0x18, 2),
        (0x1c, 2),
        (0x20, GROUP_BLOCKS),
        (0x24, GROUP_BLOCKS),
        (0x28, GROUP_INODES),
        (0x30, now),
        (0x40, now),
        // The version that has what follows.
        (0x4c, 1),
        (0x54, LOST_FOUND),
        (0x5c, COMPATIBLE),
        (0x60, INCOMPATIBLE),
        (0x64, READ_ONLY_COMPATIBLE),
        (0xe0, JOURNAL),
        // Mount options: extended attributes of users, access control lists.
        (0x100, 0x4 | 0x8),
        (0x108, now),
    ] {
        put32(&mut out, at, value);
    }
    out[MAGIC.0..][..2].copy_from_slice(&MAGIC.1);
    // No check is due after any number of mounts.
    put16(&mut out, 0x36, !0);
    // It is clean. After an error, it becomes read-only.
    put16(&mut out, 0x3a, 1);
    put16(&mut out, 0x3c, 2);
    put16(&mut out, 0x58, INODE as u16);
    out[UUID..][..16].copy_from_slice(&uuid);
    out[0x78..][..8].copy_from_slice(b"unkernel");
    out[0xec..][..16].copy_from_slice(&hash_seed);
    // Half MD4, and that there is a copy of where the journal is.
    out[0xfc] = 1;
    out[0xfd] = 1;
    put16(&mut out, 0x15c, 32);
    put16(&mut out, 0x15e, 32);
    out
}

/// One with a single extent.
fn inode(mode: u16, links: u16, start: u32, blocks: u32, now: u32) -> [u8; INODE] {
    const EXTENTS: u32 = 0x8_0000;
    let mut out = [0; INODE];
    put16(&mut out, 0x0, mode);
    put32(&mut out, 0x4, blocks * BLOCK as u32);
    for time in [0x8, 0xc, 0x10, 0x90] {
        put32(&mut out, time, now);
    }
    put16(&mut out, 0x1a, links);
    put32(&mut out, 0x1c, blocks * (BLOCK as u32 / 512));
    put32(&mut out, 0x20, EXTENTS);
    let map = &mut out[0x28..];
    put16(map, 0x0, 0xf30a);
    put16(map, 0x2, 1);
    put16(map, 0x4, 4);
    put16(map, 0x10, blocks as u16);
    put32(map, 0x14, start);
    put16(&mut out, 0x80, 32);
    out
}

fn directory(entries: &[(u32, &str)]) -> [u8; BLOCK] {
    const DIRECTORY: u8 = 2;
    let mut out = [0; BLOCK];
    let mut at = 0;
    for (i, (inode, name)) in entries.iter().enumerate() {
        // The last one takes what is left.
        let length = if i + 1 == entries.len() { BLOCK - at } else { (8 + name.len()).next_multiple_of(4) };
        let entry = &mut out[at..];
        put32(entry, 0, *inode);
        put16(entry, 4, length as u16);
        entry[6] = name.len() as u8;
        entry[7] = DIRECTORY;
        entry[8..][..name.len()].copy_from_slice(name.as_bytes());
        at += length;
    }
    out
}

/// An empty journal. Unlike all else, this is big-endian.
fn journal_superblock(blocks: u32, uuid: [u8; 16]) -> [u8; 1024] {
    let mut out = [0; 1024];
    // The magic number, and the type.
    let start = [0xc03b_3998, 4, 0, BLOCK as u32, blocks, 1, 1, 0];
    for (value, out) in start.into_iter().zip(out.chunks_mut(4)) {
        out.copy_from_slice(&u32::to_be_bytes(value));
    }
    out[0x30..][..16].copy_from_slice(&uuid);
    // One file system uses it.
    out[0x43] = 1;
    out
}

/// The first `used` bits are set, and those from `count`, which do not exist.
fn bitmap(used: u32, count: u32) -> [u8; BLOCK] {
    let mut out = [0; BLOCK];
    for bit in (0..used).chain(count..8 * BLOCK as u32) {
        out[bit as usize / 8] |= 1 << (bit % 8);
    }
    out
}

struct Block([u8; BLOCK]);

impl Block {
    fn new() -> Self {
        Self([0; BLOCK])
    }
}

fn put16(out: &mut [u8], at: usize, value: u16) {
    out[at..][..2].copy_from_slice(&value.to_le_bytes());
}

fn put32(out: &mut [u8], at: usize, value: u32) {
    out[at..][..4].copy_from_slice(&value.to_le_bytes());
}

/// With the polynomial 0x8005, lowest bit first.
fn crc16(start: u16, data: &[u8]) -> u16 {
    data.iter().fold(start, |crc, byte| {
        (0..8).fold(crc ^ u16::from(*byte), |crc, _| if crc & 1 == 1 { crc >> 1 ^ 0xa001 } else { crc >> 1 })
    })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::process::Command;

    use super::*;

    #[test]
    fn checksums() {
        // The check value of CRC-16/MODBUS, which is this one.
        assert_eq!(crc16(!0, b"123456789"), 0x4b37);
    }

    #[test]
    fn copies() {
        let copies: Vec<_> = (0..130).filter(|group| has_copy(*group)).collect();
        assert_eq!(copies, [0, 1, 3, 5, 7, 9, 25, 27, 49, 81, 125]);
    }

    /// Those that have the last group cut, too small to be of use, and more than one block of
    /// descriptors.
    #[test]
    fn e2fsck_finds_nothing() {
        const MIB: u64 = 1 << 20;
        let dir = std::env::temp_dir().join(format!("unkernel-aot-{}-ext4", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for size in
            [MIN_SIZE, MIN_SIZE + 5000, 128 * MIB, 129 * MIB, 131 * MIB, 1000 * MIB, 8192 * MIB, 20_000 * MIB]
        {
            let path = dir.join("image");
            let mut file = File::create(&path).unwrap();
            file.set_len(size).unwrap();
            format(&mut file, size, [7; 16], [9; 16], 1_700_000_000).unwrap();
            drop(file);
            // Where there is none, there are the tests that use layers.
            if let Ok(out) = Command::new("e2fsck").arg("-fn").arg(&path).output() {
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(out.status.success(), "{size}: {text}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
