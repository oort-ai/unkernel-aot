//! Indexes, manifests and configurations.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::cache;
use crate::erofs::Writer;
use crate::file::{Config, null_is_default, write_trailer};
use crate::layer::{self, Verified};
use crate::tree::Tree;
use crate::{Error, local};

/// For JSON documents. Registries have the same limit.
const MAX_DOCUMENT: u64 = 4 << 20;

/// Where the parts of an image come from.
pub trait Blobs: Send {
    /// Opens a blob. The caller checks its size and digest.
    fn open(&self, blob: &Descriptor) -> Result<Box<dyn Read + '_>, Error>;

    /// Opens a manifest or index, which registries keep apart.
    fn open_manifest(&self, manifest: &Descriptor) -> Result<Box<dyn Read + '_>, Error> {
        self.open(manifest)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    #[serde(default)]
    pub media_type: String,
    /// Or a file name, in a `docker save` archive.
    pub digest: String,
    pub size: Option<u64>,
    pub platform: Option<Platform>,
    #[serde(default, deserialize_with = "null_is_default")]
    pub annotations: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    #[serde(default)]
    pub variant: String,
}

/// An index, or a manifest.
#[derive(Deserialize)]
struct Document {
    #[serde(default, deserialize_with = "null_is_default")]
    manifests: Vec<Descriptor>,
    config: Option<Descriptor>,
    #[serde(default, deserialize_with = "null_is_default")]
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct ConfigFile {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    variant: String,
    #[serde(default, deserialize_with = "null_is_default")]
    config: Config,
    rootfs: RootFs,
}

#[derive(Deserialize)]
struct RootFs {
    #[serde(default, deserialize_with = "null_is_default")]
    diff_ids: Vec<String>,
}

impl Platform {
    fn is_ours(&self) -> bool {
        self.os == "linux" && self.architecture == "arm64" && matches!(&self.variant[..], "" | "v8")
    }

    fn name(&self) -> String {
        let name = format!("{}/{}", self.os, self.architecture);
        if self.variant.is_empty() { name } else { format!("{name}/{}", self.variant) }
    }
}

/// An image in a registry, a directory or an archive.
pub struct Image {
    blobs: Box<dyn Blobs>,
    digest: String,
    config: Config,
    /// With their diff ids.
    layers: Vec<(Descriptor, String)>,
    /// What it was asked for by, with its registry.
    #[cfg(feature = "registry")]
    pub(crate) name: Option<String>,
}

impl Image {
    /// Opens an image on the host: an OCI layout, as a directory or a tar
    /// archive, or what `docker save` writes.
    ///
    /// If it holds several images, `name` chooses one, such as `alpine:3.22`.
    pub fn open(path: impl AsRef<Path>, name: Option<&str>) -> Result<Self, Error> {
        local::open(path.as_ref(), name)
    }

    /// Identifies the contents: the digest of the manifest, or if there is none,
    /// as in some archives, of the configuration.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// How the image wants to be run.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// From a manifest, or an index that has one for our platform.
    pub(crate) fn resolve(blobs: Box<dyn Blobs>, mut from: Descriptor) -> Result<Self, Error> {
        // An index can be in an index, but no tool nests more deeply.
        for _ in 0..4 {
            let bytes = read_all(blobs.open_manifest(&from)?, &from)?;
            let document: Document = parse(&bytes, "manifest")?;
            if let Some(config) = document.config {
                return Self::new(blobs, from.digest, &config, document.layers);
            }
            from = choose(document.manifests)?;
        }
        Err(Error::Image("the image's indexes are nested too deeply".into()))
    }

    pub(crate) fn new(
        blobs: Box<dyn Blobs>,
        digest: String,
        config: &Descriptor,
        layers: Vec<Descriptor>,
    ) -> Result<Self, Error> {
        let bytes = read_all(blobs.open(config)?, config)?;
        let file: ConfigFile = parse(&bytes, "configuration")?;
        let platform = Platform { os: file.os, architecture: file.architecture, variant: file.variant };
        if !platform.is_ours() {
            return Err(Error::Platform(platform.name()));
        }
        if layers.len() != file.rootfs.diff_ids.len() {
            return Err(Error::Image("the image's manifest and configuration disagree on the layers".into()));
        }
        if let Some(layer) = layers.iter().find(|l| l.media_type.contains("encrypted")) {
            return Err(Error::Image(format!("a layer has the unsupported type {}", layer.media_type)));
        }
        let layers = layers.into_iter().zip(file.rootfs.diff_ids).collect();
        Ok(Self {
            blobs,
            digest,
            config: file.config,
            layers,
            #[cfg(feature = "registry")]
            name: None,
        })
    }

    /// Converts the image to a file. `path` is replaced once that has succeeded.
    pub fn write_to(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        let path = path.as_ref();
        // In the same directory, for the rename.
        let partial = cache::partial(path);
        let result = File::create(&partial).map_err(Error::from).and_then(|file| {
            self.write(file)?;
            Ok(std::fs::rename(&partial, path)?)
        });
        if result.is_err() {
            let _ = std::fs::remove_file(&partial);
        }
        result
    }

    /// Converts the image to a file in the directory `dir`, named after its
    /// digest, unless it is there already. Returns the file's path. [`prune`](crate::prune)
    /// deletes old ones.
    pub fn cached_in(&self, dir: impl AsRef<Path>) -> Result<PathBuf, Error> {
        let dir = dir.as_ref();
        let path = match cache::find(dir, &self.digest) {
            Some(path) => path,
            None => {
                std::fs::create_dir_all(dir)?;
                let path = dir.join(cache::file_name(&self.digest));
                self.write_to(&path)?;
                path
            }
        };
        #[cfg(feature = "registry")]
        if let Some(name) = &self.name {
            // Only `cached` misses it, for example if the directory is somebody else's.
            let _ = cache::set_name(dir, name, &self.digest);
        }
        Ok(path)
    }

    fn write(&self, file: File) -> Result<(), Error> {
        let mut out = Writer::new(file)?;
        let mut tree = Tree::new();
        let mut budget = layer::MAX_UNPACKED;
        for (blob, diff_id) in &self.layers {
            layer::apply(verified(self.blobs.open(blob)?, blob), diff_id, &mut budget, &mut tree, &mut out)?;
        }
        // Snapshots of machines rely on this to recognise the image.
        let id = Sha256::digest(&self.digest);
        let mut file = out.finish(&tree, *id.first_chunk().expect("a hash has 32 bytes"))?;
        write_trailer(&mut file, &self.config)?;
        Ok(file.flush()?)
    }
}

/// The one manifest for our platform.
pub fn choose(manifests: Vec<Descriptor>) -> Result<Descriptor, Error> {
    let mut others = Vec::new();
    let mut unknown = Vec::new();
    let mut found: Vec<Descriptor> = Vec::new();
    for m in manifests {
        match &m.platform {
            Some(p) if p.is_ours() => found.push(m),
            // Attestations are listed like this.
            Some(p) if p.os == "unknown" => {}
            Some(p) => others.push(p.name()),
            // Its configuration will tell.
            None => unknown.push(m),
        }
    }
    if found.is_empty() {
        found = unknown;
    }
    found.dedup_by(|a, b| a.digest == b.digest);
    match found.len() {
        1 => Ok(found.remove(0)),
        0 if others.is_empty() => Err(Error::Image("there is no image".into())),
        0 => Err(Error::Platform(others.join(", "))),
        _ => {
            let names: Vec<_> = found.iter().map(|m| local::name(m).unwrap_or(&m.digest)).collect();
            Err(Error::Image(format!("there are several images; choose one of: {}", names.join(", "))))
        }
    }
}

/// The digest, if `text` is one that we can check. Blobs are files and URLs, so
/// this is also what keeps other paths out.
pub fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

pub fn check_digest(text: &str) -> Result<&str, Error> {
    if is_digest(text) { Ok(text) } else { Err(Error::Image(format!("not a SHA-256 digest: {text:?}"))) }
}

fn verified<R: Read>(blob: R, descriptor: &Descriptor) -> Verified<R> {
    let digest = is_digest(&descriptor.digest).then(|| descriptor.digest.clone());
    Verified::new(blob, digest, descriptor.size, "the image's data")
}

fn read_all(blob: impl Read, descriptor: &Descriptor) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    let mut blob = verified(blob, descriptor).take(MAX_DOCUMENT);
    blob.read_to_end(&mut bytes)?;
    if blob.limit() == 0 {
        return Err(Error::Image("one of the image's documents is larger than 4 MiB".into()));
    }
    Ok(bytes)
}

pub fn parse<T: DeserializeOwned>(json: &[u8], what: &str) -> Result<T, Error> {
    serde_json::from_slice(json).map_err(|e| Error::Image(format!("the image's {what} is malformed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(digest: &str, platform: Option<&str>) -> Descriptor {
        let platform = platform.map(|p| {
            let mut p = p.split('/').map(String::from);
            let (os, architecture) = (p.next().unwrap(), p.next().unwrap());
            Platform { os, architecture, variant: p.next().unwrap_or_default() }
        });
        let digest = digest.into();
        Descriptor {
            media_type: String::new(),
            digest,
            size: None,
            platform,
            annotations: Default::default(),
        }
    }

    #[test]
    fn chooses_the_platform() {
        let all = |list: &[(&str, Option<&str>)]| list.iter().map(|(d, p)| manifest(d, *p)).collect();
        let list =
            [("x", Some("linux/amd64")), ("y", Some("linux/arm64/v8")), ("z", Some("unknown/unknown"))];
        assert_eq!(choose(all(&list)).unwrap().digest, "y");
        assert_eq!(choose(all(&[("n", None)])).unwrap().digest, "n");
        assert_eq!(choose(all(&[("n", None), ("n", None)])).unwrap().digest, "n");
        assert!(matches!(choose(all(&[("n", None), ("m", None)])), Err(Error::Image(_))));
        assert!(matches!(choose(all(&[])), Err(Error::Image(_))));
        let r = choose(all(&[("x", Some("linux/amd64")), ("7", Some("linux/arm/v7"))]));
        assert_eq!(
            r.unwrap_err().to_string(),
            "the image is not for linux/arm64, but for linux/amd64, linux/arm/v7"
        );
    }

    #[test]
    fn digests() {
        assert!(is_digest(&format!("sha256:{}", "0a".repeat(32))));
        for bad in ["sha256:../../etc/passwd", "sha512:00", &format!("sha256:{}", "0A".repeat(32))] {
            assert!(!is_digest(bad), "{bad}");
        }
    }
}
