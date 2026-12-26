//! Writes `newc` cpio archives. The kernel unpacks an initramfs made of several
//! archives in a row, so ours goes after the bundled one.

use std::collections::BTreeSet;

pub struct Archive {
    out: Vec<u8>,
    dirs: BTreeSet<String>,
    ino: u32,
}

const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;

impl Archive {
    /// An archive that follows `before` in the same initramfs.
    pub fn after(before: &[u8]) -> Self {
        let mut a = Self { out: before.to_vec(), dirs: BTreeSet::new(), ino: 0 };
        a.pad();
        a
    }

    /// Adds a regular file, and the directories above it.
    pub fn file(&mut self, path: &str, mode: u32, data: &[u8]) {
        let path = path.trim_start_matches('/');
        for (i, _) in path.match_indices('/') {
            let dir = &path[..i];
            if self.dirs.insert(dir.to_string()) {
                self.entry(dir, S_IFDIR | 0o755, &[]);
            }
        }
        self.entry(path, S_IFREG | (mode & 0o7777), data);
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.ino = 0;
        self.entry("TRAILER!!!", 0, &[]);
        self.out
    }

    fn entry(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.ino += 1;
        let size = u32::try_from(data.len()).expect("a file of 4 GiB in an initramfs");
        let fields = [self.ino, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, name.len() as u32 + 1, 0];
        self.out.extend_from_slice(b"070701");
        for f in fields {
            self.out.extend_from_slice(format!("{f:08X}").as_bytes());
        }
        self.out.extend_from_slice(name.as_bytes());
        self.out.push(0);
        self.pad();
        self.out.extend_from_slice(data);
        self.pad();
    }

    fn pad(&mut self) {
        self.out.resize(self.out.len().next_multiple_of(4), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let mut a = Archive::after(b"xyz");
        a.file("/a/b", 0o755, b"hello");
        let out = a.finish();
        assert_eq!(out.len() % 4, 0);
        assert_eq!(&out[..10], b"xyz\x00070701");
        let text = String::from_utf8_lossy(&out);
        assert_eq!(text.matches("070701").count(), 3); // a, a/b, trailer
        assert!(text.contains("a/b\0") && text.contains("hello") && text.contains("TRAILER!!!"));
    }
}
