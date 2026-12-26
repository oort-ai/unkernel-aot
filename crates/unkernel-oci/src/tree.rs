//! The image's file system while layers are applied to it.
//!
//! It exists in memory only, so nothing in a layer (`..`, symbolic links, device
//! nodes) can touch the host. File contents are elsewhere; see [`Kind::File`].

use std::collections::BTreeMap;

use crate::Error;

pub const ROOT: usize = 0;

/// Linux's limits. The depth is what fits into a path.
const NAME_MAX: usize = 255;
const PATH_MAX: usize = 4096;
const MAX_DEPTH: usize = 2048;
const MAX_LINKS: usize = 40;

#[derive(Debug, Clone, Default)]
pub struct Meta {
    /// Without the file type.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub mtime_nsec: u32,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Debug)]
pub enum Kind {
    Dir(BTreeMap<Vec<u8>, Entry>),
    /// The contents are in the output, from this block on.
    File {
        block: u32,
        size: u64,
    },
    Symlink(Vec<u8>),
    /// A device or a FIFO: the type bits of the mode, major and minor.
    Node(u16, u32, u32),
}

#[derive(Debug)]
pub struct Inode {
    pub meta: Meta,
    pub kind: Kind,
}

/// A name in a directory. Hard links are entries of the same inode.
#[derive(Debug)]
pub struct Entry {
    pub inode: usize,
    /// The layer that wrote it last.
    layer: usize,
}

pub struct Tree {
    /// Includes ones that nothing refers to any more.
    pub inodes: Vec<Inode>,
    layer: usize,
}

impl Tree {
    pub fn new() -> Self {
        let mut tree = Self { inodes: Vec::new(), layer: 0 };
        tree.new_dir();
        tree
    }

    /// Whiteouts from here on do not affect what is added from here on.
    pub fn next_layer(&mut self) {
        self.layer += 1;
    }

    /// Adds a file, replacing what is there. Only a directory over a directory
    /// keeps the contents.
    pub fn insert(&mut self, path: &[u8], inode: Inode) -> Result<(), Error> {
        if let Kind::Symlink(target) = &inode.kind
            && (target.is_empty() || target.len() >= PATH_MAX)
        {
            return Err(bad("a symbolic link has a bad target", path));
        }
        let Some((parent, name)) = self.parent(path, true)? else {
            if let Kind::Dir(_) = inode.kind {
                self.inodes[ROOT].meta = inode.meta;
                return Ok(());
            }
            return Err(bad("the root is not a directory", path));
        };
        let layer = self.layer;
        if let Kind::Dir(_) = inode.kind
            && let Some(old) = self.dir(parent).get_mut(name)
        {
            old.layer = layer;
            let old = old.inode;
            if let Kind::Dir(_) = self.inodes[old].kind {
                self.inodes[old].meta = inode.meta;
                return Ok(());
            }
        }
        self.inodes.push(inode);
        let entry = Entry { inode: self.inodes.len() - 1, layer };
        self.dir(parent).insert(name.to_vec(), entry);
        Ok(())
    }

    /// Adds another name for an existing file.
    pub fn hard_link(&mut self, path: &[u8], target: &[u8]) -> Result<(), Error> {
        let old = match self.parent(target, false)? {
            Some((parent, name)) => self.dir(parent).get(name).map(|e| e.inode),
            None => None,
        };
        let old = old
            .filter(|i| !matches!(self.inodes[*i].kind, Kind::Dir(_)))
            .ok_or_else(|| bad("a hard link has no target", path))?;
        let (parent, name) = self.parent(path, true)?.ok_or_else(|| bad("the root is a link", path))?;
        let entry = Entry { inode: old, layer: self.layer };
        self.dir(parent).insert(name.to_vec(), entry);
        Ok(())
    }

    /// Removes what lower layers have at `path`.
    pub fn whiteout(&mut self, path: &[u8]) -> Result<(), Error> {
        if let Some((parent, name)) = self.parent(path, false)?
            && let Some(entry) = self.dir(parent).remove(name)
            && self.prune(&entry)
        {
            self.dir(parent).insert(name.to_vec(), entry);
        }
        Ok(())
    }

    /// Removes what lower layers have in the directory `path`.
    pub fn opaque(&mut self, path: &[u8]) -> Result<(), Error> {
        let names = components(path)?;
        if let Some(dir) = self.walk(&names, false)? {
            self.prune_children(dir);
        }
        Ok(())
    }

    /// Removes the parts of `entry` from lower layers. Whether anything is left.
    fn prune(&mut self, entry: &Entry) -> bool {
        let children =
            matches!(self.inodes[entry.inode].kind, Kind::Dir(_)) && self.prune_children(entry.inode);
        children || entry.layer == self.layer
    }

    fn prune_children(&mut self, dir: usize) -> bool {
        let mut children = std::mem::take(self.dir(dir));
        children.retain(|_, entry| self.prune(entry));
        let any = !children.is_empty();
        *self.dir(dir) = children;
        any
    }

    fn dir(&mut self, inode: usize) -> &mut BTreeMap<Vec<u8>, Entry> {
        match &mut self.inodes[inode].kind {
            Kind::Dir(entries) => entries,
            _ => unreachable!("inode {inode} is not a directory"),
        }
    }

    fn new_dir(&mut self) -> usize {
        let meta = Meta { mode: 0o755, ..Meta::default() };
        self.inodes.push(Inode { meta, kind: Kind::Dir(BTreeMap::new()) });
        self.inodes.len() - 1
    }

    /// The directory and the last component of a path. `None` for the root, or
    /// if the directory does not exist and `create` is not set.
    fn parent<'p>(&mut self, path: &'p [u8], create: bool) -> Result<Option<(usize, &'p [u8])>, Error> {
        let mut names = components(path)?;
        let Some(name) = names.pop() else { return Ok(None) };
        Ok(self.walk(&names, create)?.map(|dir| (dir, name)))
    }

    /// Finds a directory, following symbolic links as the guest would, with this
    /// tree as the root: with `/bin` a link to `usr/bin`, a layer's `bin/x` is
    /// `usr/bin/x`.
    fn walk(&mut self, names: &[&[u8]], create: bool) -> Result<Option<usize>, Error> {
        let shown = || names.join(&b'/');
        let mut dirs = vec![ROOT];
        let mut todo: Vec<Vec<u8>> = names.iter().rev().map(|n| n.to_vec()).collect();
        let mut links = 0;
        while let Some(name) = todo.pop() {
            if name == b".." {
                dirs.truncate((dirs.len() - 1).max(1));
                continue;
            }
            let dir = dirs[dirs.len() - 1];
            let Some(next) = self.dir(dir).get(&name[..]).map(|e| e.inode) else {
                if !create {
                    return Ok(None);
                }
                check_name(&name)?;
                let inode = self.new_dir();
                let entry = Entry { inode, layer: self.layer };
                self.dir(dir).insert(name, entry);
                dirs.push(inode);
                if dirs.len() > MAX_DEPTH {
                    return Err(bad("directories are nested too deeply", &shown()));
                }
                continue;
            };
            match &self.inodes[next].kind {
                Kind::Dir(_) => dirs.push(next),
                Kind::Symlink(target) => {
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(bad("too many symbolic links", &shown()));
                    }
                    if target.starts_with(b"/") {
                        dirs.truncate(1);
                    }
                    todo.extend(split(target).rev().map(<[u8]>::to_vec));
                }
                _ if !create => return Ok(None),
                _ => return Err(bad("a file is used as a directory", &shown())),
            }
        }
        Ok(dirs.pop())
    }
}

fn split(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|b| *b == b'/').filter(|c| !c.is_empty() && *c != b".")
}

/// Splits the path of an entry, which must stay below the root by itself.
fn components(path: &[u8]) -> Result<Vec<&[u8]>, Error> {
    if path.len() >= PATH_MAX {
        return Err(bad("a path is too long", &path[..100]));
    }
    let names: Vec<_> = split(path).collect();
    for name in &names {
        if *name == b".." {
            return Err(bad("a path contains `..`", path));
        }
        check_name(name)?;
    }
    Ok(names)
}

fn check_name(name: &[u8]) -> Result<(), Error> {
    if name.len() > NAME_MAX || name.contains(&0) { Err(bad("a bad file name", name)) } else { Ok(()) }
}

fn bad(why: &str, path: &[u8]) -> Error {
    Error::Image(format!("{why}: {:?}", String::from_utf8_lossy(path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inode(kind: Kind) -> Inode {
        Inode { meta: Meta::default(), kind }
    }

    fn file(tree: &mut Tree, path: &str) {
        tree.insert(path.as_bytes(), inode(Kind::File { block: 0, size: 0 })).unwrap();
    }

    fn dir(tree: &mut Tree, path: &str) {
        tree.insert(path.as_bytes(), inode(Kind::Dir(BTreeMap::new()))).unwrap();
    }

    fn link(tree: &mut Tree, path: &str, target: &str) {
        tree.insert(path.as_bytes(), inode(Kind::Symlink(target.into()))).unwrap();
    }

    fn list(tree: &Tree) -> Vec<String> {
        fn walk(tree: &Tree, inode: usize, prefix: &str, out: &mut Vec<String>) {
            if let Kind::Dir(entries) = &tree.inodes[inode].kind {
                for (name, entry) in entries {
                    let path = format!("{prefix}{}", String::from_utf8_lossy(name));
                    out.push(path.clone());
                    walk(tree, entry.inode, &format!("{path}/"), out);
                }
            }
        }
        let mut out = Vec::new();
        walk(tree, ROOT, "", &mut out);
        out
    }

    #[test]
    fn replaces_and_merges() {
        let mut t = Tree::new();
        file(&mut t, "./a/f");
        dir(&mut t, "/a/");
        assert_eq!(list(&t), ["a", "a/f"]);
        file(&mut t, "a");
        assert_eq!(list(&t), ["a"]);
        dir(&mut t, "a");
        file(&mut t, "a/g");
        assert_eq!(list(&t), ["a", "a/g"]);
    }

    #[test]
    fn whiteouts_spare_their_own_layer() {
        let mut t = Tree::new();
        for path in ["a/old", "a/sub/old", "b/old", "c"] {
            file(&mut t, path);
        }
        t.next_layer();
        file(&mut t, "a/sub/new");
        t.opaque(b"a").unwrap();
        t.whiteout(b"b").unwrap();
        t.whiteout(b"missing/x").unwrap();
        file(&mut t, "c");
        t.whiteout(b"c").unwrap();
        assert_eq!(list(&t), ["a", "a/sub", "a/sub/new", "c"]);
    }

    #[test]
    fn follows_links_inside_the_root() {
        let mut t = Tree::new();
        dir(&mut t, "usr/bin");
        link(&mut t, "bin", "usr/bin");
        link(&mut t, "up", "../../../usr");
        file(&mut t, "bin/x");
        file(&mut t, "up/y");
        link(&mut t, "abs", "/var/new");
        file(&mut t, "abs/z");
        assert_eq!(
            list(&t),
            ["abs", "bin", "up", "usr", "usr/bin", "usr/bin/x", "usr/y", "var", "var/new", "var/new/z"]
        );
        link(&mut t, "loop", "loop");
        assert!(t.insert(b"loop/x", inode(Kind::Symlink(b"y".to_vec()))).is_err());
    }

    #[test]
    fn hard_links_share_the_inode() {
        let mut t = Tree::new();
        file(&mut t, "a");
        t.hard_link(b"d/b", b"a").unwrap();
        let a = t.dir(ROOT)[&b"a"[..]].inode;
        let d = t.dir(ROOT)[&b"d"[..]].inode;
        assert_eq!(t.dir(d)[&b"b"[..]].inode, a);
        t.hard_link(b"a", b"a").unwrap();
        assert!(t.hard_link(b"c", b"none").is_err());
        assert!(t.hard_link(b"c", b"d").is_err());
    }

    #[test]
    fn rejects_bad_paths() {
        let mut t = Tree::new();
        file(&mut t, "f");
        for path in ["../x", "a/../../x", "f/x", &"n".repeat(256), &"d/".repeat(2048)] {
            let r = t.insert(path.as_bytes(), inode(Kind::File { block: 0, size: 0 }));
            assert!(r.is_err(), "{path}");
        }
        assert!(t.insert(b"/", inode(Kind::Symlink(b"x".to_vec()))).is_err());
    }
}
