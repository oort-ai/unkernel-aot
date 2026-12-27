//! A directory with converted images, named after their digests.

use std::fs::File;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::Error;
use crate::manifest::is_digest;

/// After which time without a change nobody is writing a file any more.
const ABANDONED: Duration = Duration::from_secs(60 * 60);

pub fn file_name(digest: &str) -> String {
    format!("{}.img", digest.replace(':', "-"))
}

/// Notes that an image is used now, for [`prune`].
pub fn touch(path: &Path) {
    // It may be somebody else's. Then it is not for us to delete either.
    let _ = File::options().write(true).open(path).and_then(|f| f.set_modified(SystemTime::now()));
}

/// Deletes the images that [`Image::cached_in`](crate::Image::cached_in) has put in the
/// directory `dir`, and has not returned for at least `unused_for`; with
/// [`Duration::ZERO`], all of them. Also deletes what conversions that were interrupted
/// have left there, but no other files. Returns how many bytes that were.
///
/// Machines that use such an image go on. If `dir` does not exist, there is nothing to do.
pub fn prune(dir: impl AsRef<Path>, unused_for: Duration) -> Result<u64, Error> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        entries => entries?,
    };
    let (mut freed, mut failed) = (0, None);
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(limit) = name.to_str().and_then(|name| limit(name, unused_for)) else { continue };
        let removed = entry.metadata().and_then(|data| {
            // One from the future is as good as new.
            let age = data.modified()?.elapsed().unwrap_or_default();
            if !data.is_file() || age < limit {
                return Ok(0);
            }
            std::fs::remove_file(entry.path()).map(|()| data.len())
        });
        match removed {
            Ok(bytes) => freed += bytes,
            // Somebody else was faster.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failed = Some(e),
        }
    }
    failed.map_or(Ok(freed), |e| Err(e.into()))
}

/// How old a file has to be, if it is one of ours.
fn limit(name: &str, unused_for: Duration) -> Option<Duration> {
    let (image, rest) = name.split_once(".img")?;
    if !is_digest(&image.replacen('-', ":", 1)) {
        return None;
    }
    if rest.is_empty() {
        return Some(unused_for);
    }
    rest.ends_with(".partial").then_some(ABANDONED)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn deletes_only_old_images() {
        let dir = std::env::temp_dir().join(format!("unkernel-oci-{}-prune", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let day = Duration::from_secs(24 * 60 * 60);
        let add = |name: &str, age: Duration| {
            let path = dir.join(name);
            std::fs::write(&path, "12345").unwrap();
            let file = File::options().write(true).open(&path).unwrap();
            file.set_modified(SystemTime::now() - age).unwrap();
            path
        };
        let image = |digit: &str| file_name(&format!("sha256:{}", digit.repeat(64)));
        let old = add(&image("a"), 10 * day);
        let used = add(&image("b"), 10 * day);
        let new = add(&image("c"), day);
        let abandoned = add(&format!("{}.1-0.partial", image("d")), 2 * ABANDONED);
        let partial = add(&format!("{}.2-0.partial", image("d")), Duration::ZERO);
        let others = ["mine.img", "sha256-ab.img", "notes", &format!("{}.bak", image("e"))]
            .map(|name| add(name, 100 * day));
        std::fs::create_dir_all(dir.join(image("f"))).unwrap();

        touch(&used);
        // As a machine has it.
        let mut open = File::open(&old).unwrap();
        assert_eq!(prune(&dir, 5 * day).unwrap(), 10);
        assert!(!old.exists() && !abandoned.exists());
        let mut contents = String::new();
        open.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "12345");
        assert!(used.exists() && new.exists() && partial.exists());
        assert_eq!(prune(&dir, Duration::ZERO).unwrap(), 10);
        assert!(!used.exists() && !new.exists() && partial.exists());
        assert!(others.iter().all(|path| path.exists()) && dir.join(image("f")).exists());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(prune(&dir, Duration::ZERO).unwrap(), 0);
    }
}
