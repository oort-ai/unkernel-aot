//! The output: an EROFS image, the configuration as JSON, the length of that,
//! and a magic number.

use std::io::{self, Read, Seek, SeekFrom, Write};

use serde::{Deserialize, Deserializer, Serialize};

use crate::Error;
use crate::erofs::BLOCK;

const MAGIC: &[u8; 8] = b"UKOCI\0\0\x01";
const FOOTER: u64 = 16;
const MAX_CONFIG: u64 = 4 << 20;

/// How the image wants to be run. The same as `config` in OCI's image
/// configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Config {
    #[serde(deserialize_with = "null_is_default")]
    pub entrypoint: Vec<String>,
    /// Arguments for the entry point, or the whole command if there is none.
    #[serde(deserialize_with = "null_is_default")]
    pub cmd: Vec<String>,
    /// Each `NAME=value`.
    #[serde(deserialize_with = "null_is_default")]
    pub env: Vec<String>,
    #[serde(deserialize_with = "null_is_default")]
    pub working_dir: String,
    /// A name or number, and perhaps `:` and a group.
    #[serde(deserialize_with = "null_is_default")]
    pub user: String,
}

/// Go writes `null` for an empty list.
pub fn null_is_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    d: D,
) -> Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

/// `out` is at the end of the EROFS image.
pub fn write_trailer(out: &mut impl Write, config: &Config) -> Result<(), Error> {
    let json = serde_json::to_vec(config).map_err(io::Error::from)?;
    out.write_all(&json)?;
    out.write_all(&(json.len() as u64).to_le_bytes())?;
    out.write_all(MAGIC)?;
    Ok(())
}

/// Reads the configuration from a converted image, and the size of the EROFS
/// image, which is at the start.
pub fn read_trailer(image: &mut (impl Read + Seek)) -> Result<(Config, u64), Error> {
    let bad = || Error::Image("not an image that unkernel-oci made".into());
    let end = image.seek(SeekFrom::End(0))?;
    let footer_at = end.checked_sub(FOOTER).ok_or_else(bad)?;
    image.seek(SeekFrom::Start(footer_at))?;
    let mut footer = [0; FOOTER as usize];
    image.read_exact(&mut footer)?;
    let (len, magic) = footer.split_at(8);
    let len = u64::from_le_bytes(len.try_into().unwrap());
    let size = footer_at.checked_sub(len).ok_or_else(bad)?;
    if magic != MAGIC || len > MAX_CONFIG || size % BLOCK as u64 != 0 {
        return Err(bad());
    }
    image.seek(SeekFrom::Start(size))?;
    let mut json = vec![0; len as usize];
    image.read_exact(&mut json)?;
    Ok((serde_json::from_slice(&json).map_err(|_| bad())?, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailer_round_trip() {
        let config: Config =
            serde_json::from_str(r#"{"Cmd":["a","b"],"Entrypoint":null,"User":"x","Labels":{"k":"v"}}"#)
                .unwrap();
        assert_eq!((&config.cmd[..], &config.user[..]), (&["a".to_string(), "b".into()][..], "x"));
        let mut out = vec![0; 2 * BLOCK];
        write_trailer(&mut out, &config).unwrap();
        let (read, size) = read_trailer(&mut io::Cursor::new(&out)).unwrap();
        assert_eq!((read, size), (config, 2 * BLOCK as u64));
        out.pop();
        assert!(read_trailer(&mut io::Cursor::new(&out)).is_err());
        assert!(read_trailer(&mut io::Cursor::new(b"short")).is_err());
    }
}
