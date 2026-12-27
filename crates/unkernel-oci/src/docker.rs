//! The logins that `docker login` has saved.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

use crate::Error;

/// What Docker calls its own registry.
const HUB: &str = "https://index.docker.io/v1/";

/// Who we are, for a registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Login {
    Password {
        user: String,
        password: String,
    },
    /// For the token service, instead of a password.
    IdentityToken(String),
}

impl Login {
    fn new(user: String, password: String) -> Self {
        // What credential helpers say for this.
        if user == "<token>" { Self::IdentityToken(password) } else { Self::Password { user, password } }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Config {
    auths: HashMap<String, Auth>,
    creds_store: String,
    cred_helpers: HashMap<String, String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Auth {
    auth: String,
    identitytoken: String,
}

/// `$DOCKER_CONFIG`, or `.docker` in the user's directory.
pub fn directory() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    var("DOCKER_CONFIG").or_else(|| var(home).map(|h| h.join(".docker")))
}

/// Finds the login for a registry, whose `host` can have a port. There may be none.
pub fn login(directory: &Path, host: &str) -> Result<Option<Login>, Error> {
    let file = directory.join("config.json");
    let bad = |why: &str| Error::Registry(format!("{}: {why}", file.display()));
    let config = match std::fs::read(&file) {
        Ok(json) => json,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(bad(&e.to_string())),
    };
    // The error has the position and not the contents.
    let config: Config = serde_json::from_slice(&config)
        .map_err(|e| bad(&format!("malformed at line {}, column {}", e.line(), e.column())))?;
    let server = if is_hub(host) { HUB } else { host };
    let helper = find(&config.cred_helpers, host).unwrap_or(&config.creds_store);
    if !helper.is_empty() {
        if !helper.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
            return Err(bad(&format!("not the name of a credential helper: {helper:?}")));
        }
        return ask(format!("docker-credential-{helper}").as_ref(), server);
    }
    let Some(auth) = find(&config.auths, host) else { return Ok(None) };
    if !auth.identitytoken.is_empty() {
        return Ok(Some(Login::IdentityToken(auth.identitytoken.clone())));
    }
    if auth.auth.is_empty() {
        return Ok(None);
    }
    let pair = decode_base64(&auth.auth).and_then(|bytes| String::from_utf8(bytes).ok());
    let (user, password) = pair
        .as_deref()
        .and_then(|pair| pair.split_once(':'))
        .ok_or_else(|| bad(&format!("the login for {host} is malformed")))?;
    Ok(Some(Login::new(user.into(), password.trim_end_matches('\0').into())))
}

fn is_hub(host: &str) -> bool {
    matches!(host, "docker.io" | "index.docker.io" | "registry-1.docker.io")
}

/// The entry for a host. Its key can be a URL, from old versions of Docker.
fn find<'a, T>(entries: &'a HashMap<String, T>, host: &str) -> Option<&'a T> {
    let host_of = |key: &'a str| {
        let key = key.strip_prefix("https://").or(key.strip_prefix("http://")).unwrap_or(key);
        key.split('/').next().unwrap_or_default()
    };
    let matches = |key: &'a str| host_of(key) == host || is_hub(host) && is_hub(host_of(key));
    let exact = if is_hub(host) { HUB } else { host };
    entries.get(exact).or_else(|| entries.iter().find(|(key, _)| matches(key)).map(|(_, entry)| entry))
}

/// Asks a program that keeps logins, such as one for the system's keychain.
fn ask(program: &OsStr, server: &str) -> Result<Option<Login>, Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Answer {
        username: String,
        secret: String,
    }
    let failed = |why: &str| Error::Registry(format!("{}: {why}", program.display()));
    let run = || {
        let mut child =
            Command::new(program).arg("get").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        // If it does not read this, its answer tells why.
        let _ = child.stdin.take().expect("it is piped").write_all(server.as_bytes());
        child.wait_with_output()
    };
    let out = run().map_err(|e| failed(&e.to_string()))?;
    if !out.status.success() {
        let why: String = String::from_utf8_lossy(&out.stdout).trim().chars().take(200).collect();
        // The words are part of the protocol.
        return if why == "credentials not found in native keychain" { Ok(None) } else { Err(failed(&why)) };
    }
    let answer: Answer =
        serde_json::from_slice(&out.stdout).map_err(|_| failed("its answer is malformed"))?;
    Ok(Some(Login::new(answer.username, answer.secret)))
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for digit in text.trim_end_matches('=').bytes() {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory with this configuration.
    fn directory(name: &str, config: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("unkernel-oci-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), config).unwrap();
        dir
    }

    fn password(user: &str, password: &str) -> Option<Login> {
        Some(Login::Password { user: user.into(), password: password.into() })
    }

    #[test]
    fn saved_in_the_file() {
        let dir = directory(
            "file",
            r#"{ "auths": {
                "https://index.docker.io/v1/": { "auth": "bWU6YTpiPw==" },
                "ghcr.io": { "auth": "eDp5" },
                "https://old.example/v1/": { "auth": "eDp5" },
                "azure.example": { "auth": "MDA6", "identitytoken": "T" },
                "localhost:5000": {},
                "bad.example": { "auth": "?" }
            }, "HttpHeaders": {} }"#,
        );
        let login = |host| login(&dir, host);
        assert_eq!(login("registry-1.docker.io").unwrap(), password("me", "a:b?"));
        assert_eq!(login("ghcr.io").unwrap(), password("x", "y"));
        assert_eq!(login("old.example").unwrap(), password("x", "y"));
        assert_eq!(login("azure.example").unwrap(), Some(Login::IdentityToken("T".into())));
        for none in ["localhost:5000", "localhost", "io", "evil-ghcr.io"] {
            assert_eq!(login(none).unwrap(), None, "{none}");
        }
        assert!(login("bad.example").is_err());
        std::fs::write(dir.join("config.json"), r#"{ "auths": "secret" }"#).unwrap();
        assert!(!login("ghcr.io").unwrap_err().to_string().contains("secret"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(login("ghcr.io").unwrap(), None);
    }

    #[test]
    fn helpers_are_chosen_by_host() {
        let dir = directory(
            "helpers",
            r#"{ "auths": { "a.example": { "auth": "eDp5" } },
                "credsStore": "not-there-1", "credHelpers": { "b.example": "not-there-2", "c.example": "../x" } }"#,
        );
        for (host, why) in [
            ("a.example", "docker-credential-not-there-1:"),
            ("b.example", "docker-credential-not-there-2:"),
            ("c.example", "not the name"),
        ] {
            assert!(login(&dir, host).unwrap_err().to_string().contains(why), "{host}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn asks_helpers() {
        use std::os::unix::fs::PermissionsExt;
        let dir = directory("ask", "");
        let helper = dir.join("helper");
        let script = r#"#!/bin/sh
            read -r server
            case "$1 $server" in
            "get a.example") echo '{"ServerURL":"a.example","Username":"me","Secret":"s"}' ;;
            "get b.example") echo '{"ServerURL":"b.example","Username":"<token>","Secret":"T"}' ;;
            "get c.example") echo "credentials not found in native keychain"; exit 1 ;;
            "get d.example") echo '{"Secret":"s"}' ;;
            *) echo "locked"; exit 1 ;;
            esac"#;
        std::fs::write(&helper, script).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        // What another test starts has the file open, too, until it runs.
        let busy = |e: std::io::Error| e.kind() == std::io::ErrorKind::ExecutableFileBusy;
        while Command::new(&helper).stdin(Stdio::null()).output().is_err_and(busy) {}
        let ask = |server| ask(helper.as_ref(), server);
        assert_eq!(ask("a.example").unwrap(), password("me", "s"));
        assert_eq!(ask("b.example").unwrap(), Some(Login::IdentityToken("T".into())));
        assert_eq!(ask("c.example").unwrap(), None);
        assert!(ask("d.example").unwrap_err().to_string().ends_with("its answer is malformed"));
        assert!(ask("e.example").unwrap_err().to_string().ends_with("locked"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
