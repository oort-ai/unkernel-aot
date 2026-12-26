//! Images on the host: OCI layouts, and `docker save` archives.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::manifest::{Blobs, Descriptor, Image, check_digest, choose, is_digest, parse};
use crate::tar::{Kind, Tar};
use crate::{Error, file::null_is_default};

/// Of a layout. It has the same form as an index.
#[derive(Deserialize)]
struct Index {
    #[serde(default, deserialize_with = "null_is_default")]
    manifests: Vec<Descriptor>,
}

/// An element of `manifest.json` in a `docker save` archive.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Saved {
    config: String,
    #[serde(default, deserialize_with = "null_is_default")]
    repo_tags: Vec<String>,
    layers: Vec<String>,
}

pub fn open(path: &Path, name: Option<&str>) -> Result<Image, Error> {
    let files = if path.is_dir() { Files::Dir(path.to_owned()) } else { Files::archive(path)? };
    if let Some(index) = files.read("index.json")? {
        let mut manifests = parse::<Index>(&index, "index")?.manifests;
        if let Some(wanted) = name {
            manifests.retain(|m| self::name(m).is_some_and(|n| same_name(n, wanted)));
            if manifests.is_empty() {
                return Err(not_there(wanted));
            }
        }
        let manifest = choose(manifests)?;
        return Image::resolve(Box::new(files), manifest);
    }
    let Some(manifest) = files.read("manifest.json")? else {
        return Err(Error::Image(format!("neither an OCI layout nor a Docker archive: {}", path.display())));
    };
    let mut images: Vec<Saved> = parse(&manifest, "manifest")?;
    if let Some(wanted) = name {
        images.retain(|i| i.repo_tags.iter().any(|t| same_name(t, wanted)));
    }
    let image = match (images.len(), name) {
        (1, _) => images.remove(0),
        (0, Some(wanted)) => return Err(not_there(wanted)),
        (0, None) => return Err(Error::Image("there is no image in the archive".into())),
        _ => {
            let tags: Vec<_> = images.iter().flat_map(|i| &i.repo_tags).map(String::as_str).collect();
            return Err(Error::Image(format!(
                "there are several images; choose one of: {}",
                tags.join(", ")
            )));
        }
    };
    let blob = |name: String| Descriptor {
        media_type: String::new(),
        digest: name,
        size: None,
        platform: None,
        annotations: BTreeMap::new(),
    };
    // Named after its digest: `HEX.json` or `blobs/sha256/HEX`. Check that.
    let stem = image.config.rsplit('/').next().unwrap_or_default().trim_end_matches(".json");
    let digest = format!("sha256:{stem}");
    check_digest(&digest)?;
    let Some(config) = files.read(&image.config)? else {
        return Err(Error::Image("the image's configuration is not in the archive".into()));
    };
    let actual = crate::layer::sha256(sha2::Digest::new_with_prefix(&config));
    if actual != digest {
        return Err(Error::Image(format!("the image's configuration has the digest {actual}, not {digest}")));
    }
    let layers = image.layers.into_iter().map(blob).collect();
    Image::new(Box::new(files), digest, &blob(image.config), layers)
}

fn not_there(name: &str) -> Error {
    Error::Image(format!("there is no image named {name:?}"))
}

/// The name that tools give to an image in a layout.
pub fn name(manifest: &Descriptor) -> Option<&str> {
    ["io.containerd.image.name", "org.opencontainers.image.ref.name"]
        .iter()
        .find_map(|key| manifest.annotations.get(*key))
        .map(String::as_str)
}

/// `docker.io/library/alpine:3.22` is also called `alpine:3.22`.
fn same_name(a: &str, b: &str) -> bool {
    let short = |n: &str| {
        let n = n.strip_prefix("docker.io/").unwrap_or(n);
        n.strip_prefix("library/").unwrap_or(n).to_string()
    };
    short(a) == short(b)
}

enum Files {
    Dir(PathBuf),
    /// The offset and size of each file.
    Archive(PathBuf, BTreeMap<String, (u64, u64)>),
}

impl Files {
    fn archive(path: &Path) -> Result<Self, Error> {
        let mut tar = Tar::new(BufReader::with_capacity(1 << 18, File::open(path)?));
        let mut files = BTreeMap::new();
        let mut links = Vec::new();
        while let Some(entry) = tar.next()? {
            let name = clean(&String::from_utf8_lossy(&entry.path));
            match entry.kind {
                Kind::File { size } => drop(files.insert(name, (tar.position(), size))),
                // Old Docker versions link a layer that occurs twice.
                Kind::Symlink(target) => links.push((name, String::from_utf8_lossy(&target).into_owned())),
                _ => {}
            }
        }
        for (name, target) in links {
            // `ID/layer.tar` is a link to `../ID/layer.tar`.
            if let Some(at) = files.get(&clean(target.trim_start_matches("../"))).copied() {
                files.insert(name, at);
            }
        }
        Ok(Files::Archive(path.to_owned(), files))
    }

    fn open_file(&self, name: &str) -> io::Result<Box<dyn Read>> {
        match self {
            Files::Dir(dir) => Ok(Box::new(File::open(dir.join(name))?)),
            Files::Archive(path, files) => {
                let (offset, size) = files.get(&clean(name)).ok_or(io::ErrorKind::NotFound)?;
                let mut file = File::open(path)?;
                file.seek(SeekFrom::Start(*offset))?;
                Ok(Box::new(file.take(*size)))
            }
        }
    }

    /// Reads a small file. `None` if there is none.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let mut bytes = Vec::new();
        match self.open_file(name) {
            Ok(file) => file.take(4 << 20).read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(bytes))
    }
}

impl Blobs for Files {
    fn open(&self, blob: &Descriptor) -> Result<Box<dyn Read + '_>, Error> {
        let name = match self {
            // The names in a Docker archive are only looked up in its index.
            Files::Archive(..) if !is_digest(&blob.digest) => blob.digest.clone(),
            _ => format!("blobs/{}", check_digest(&blob.digest)?.replace(':', "/")),
        };
        self.open_file(&name).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Image(format!("a part of the image is missing: {name}")),
            _ => e.into(),
        })
    }
}

fn clean(name: &str) -> String {
    name.trim_start_matches("./").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(same_name("docker.io/library/alpine:3.22", "alpine:3.22"));
        assert!(same_name("me/x:1", "docker.io/me/x:1"));
        assert!(!same_name("alpine:3.22", "alpine:3.21"));
    }
}
