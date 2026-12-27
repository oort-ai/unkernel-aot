//! Pulls from registries, over the OCI distribution API.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use ureq::http::{Response, StatusCode, header};
use ureq::tls::{RootCerts, TlsConfig};
use ureq::{Agent, Body};

use crate::Error;
use crate::cache;
use crate::docker::{self, Login};
use crate::manifest::{Blobs, Descriptor, Image, check_digest, is_digest};

const MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.docker.distribution.manifest.v2+json";

/// Pulls images from registries.
///
/// It asks for no more than the image it is given, anonymously unless it has
/// [credentials](Self::credentials), or is told to use
/// [Docker's](Self::docker_credentials).
/// `HTTPS_PROXY` and `NO_PROXY` apply, and the system's certificates are trusted.
#[derive(Clone)]
pub struct Registry {
    agent: Agent,
    credentials: Credentials,
}

#[derive(Clone)]
enum Credentials {
    None,
    Given(Login),
    /// What Docker has, in this directory.
    Docker(PathBuf),
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .build();
        let config = Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .timeout_per_read(Some(Duration::from_secs(60)))
            .user_agent(concat!("unkernel-oci/", env!("CARGO_PKG_VERSION")))
            .build();
        Self { agent: config.new_agent(), credentials: Credentials::None }
    }

    /// For registries and images that need a login. They are sent to the
    /// registry of each image, or to the token service that it names.
    pub fn credentials(mut self, user: impl Into<String>, password: impl Into<String>) -> Self {
        self.credentials =
            Credentials::Given(Login::Password { user: user.into(), password: password.into() });
        self
    }

    /// Uses the logins that `docker login` has saved, each for its registry: those in
    /// Docker's `config.json`, or from the credential helpers that this names, which are
    /// programs that then run. This happens when a registry asks who we are. If there is
    /// no login for it, we are anonymous.
    ///
    /// The file is in `$DOCKER_CONFIG`, or in `.docker` in the user's directory.
    pub fn docker_credentials(self) -> Self {
        match docker::directory() {
            Some(directory) => self.docker_credentials_in(directory),
            None => self,
        }
    }

    /// Like [`docker_credentials`](Self::docker_credentials), with the `config.json` in
    /// another directory.
    pub fn docker_credentials_in(mut self, directory: impl Into<PathBuf>) -> Self {
        self.credentials = Credentials::Docker(directory.into());
        self
    }

    /// Looks an image up: `alpine`, `alpine:3.22`, `ghcr.io/owner/name:tag` or
    /// `name@sha256:...`. This fetches its description, not yet its layers.
    ///
    /// The connection is HTTPS, except to a registry on `localhost`.
    pub fn image(&self, reference: &str) -> Result<Image, Error> {
        let reference = Reference::parse(reference)?;
        let name = reference.full();
        let digest = reference.version;
        let connection =
            Connection { registry: self.clone(), base: reference.base, repository: reference.repository };
        let blobs = Remote { connection, authorization: Mutex::new(None), login: OnceLock::new() };
        let mut from = Descriptor {
            media_type: String::new(),
            digest,
            size: None,
            platform: None,
            annotations: Default::default(),
        };
        let mut image = if is_digest(&from.digest) {
            Image::resolve(Box::new(blobs), from)?
        } else {
            // Hash the tag's manifest here, so that it has a digest from now on.
            let mut bytes = Vec::new();
            blobs.open_manifest(&from)?.take(4 << 20).read_to_end(&mut bytes)?;
            from.digest = crate::layer::sha256(sha2::Digest::new_with_prefix(&bytes));
            Image::resolve(Box::new(Tagged { blobs, digest: from.digest.clone(), bytes }), from)?
        };
        image.name = Some(name);
        Ok(image)
    }
}

/// The file of the image that `reference` stood for when it was last pulled, and put in the
/// directory `dir` by [`Image::cached_in`], if it is still there. This does not ask the
/// registry, where the name may stand for a newer one by now.
pub fn cached(reference: &str, dir: impl AsRef<Path>) -> Result<Option<PathBuf>, Error> {
    Ok(cache::named(dir.as_ref(), &Reference::parse(reference)?.full()))
}

/// A parsed image name.
#[derive(Debug, PartialEq, Eq)]
struct Reference {
    /// `https://HOST`
    base: String,
    repository: String,
    /// A tag, or a digest.
    version: String,
}

impl Reference {
    /// The same for all ways to write it.
    fn full(&self) -> String {
        format!("{}/{}@{}", self.base, self.repository, self.version)
    }

    fn parse(text: &str) -> Result<Self, Error> {
        let bad = || Error::Image(format!("not an image name: {text:?}"));
        let (name, digest) = match text.split_once('@') {
            Some((name, digest)) => (name, Some(check_digest(digest)?)),
            None => (text, None),
        };
        // A colon before the last slash is a port.
        let (name, tag) = match name.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') => (name, Some(tag)),
            _ => (name, None),
        };
        let (host, repository) = match name.split_once('/') {
            Some((host, rest)) if host.contains(['.', ':']) || host == "localhost" => {
                (host, rest.to_string())
            }
            _ => ("docker.io", name.to_string()),
        };
        // These go into URLs.
        let word = |s: &str, more: &str| {
            s.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                && s.chars().all(|c| c.is_ascii_alphanumeric() || more.contains(c))
        };
        let version = digest.or(tag).unwrap_or("latest");
        if !(word(host, ".-:") && word(version, "_.-:"))
            || !repository.split('/').all(|part| word(part, "_.-") && !part.contains(char::is_uppercase))
        {
            return Err(bad());
        }
        let is_local = matches!(host.split(':').next(), Some("localhost" | "127.0.0.1"));
        let (base, repository) = match host {
            "docker.io" | "index.docker.io" => (
                "https://registry-1.docker.io".to_string(),
                if repository.contains('/') { repository } else { format!("library/{repository}") },
            ),
            _ if is_local => (format!("http://{host}"), repository),
            _ => (format!("https://{host}"), repository),
        };
        Ok(Self { base, repository, version: version.to_string() })
    }
}

struct Connection {
    registry: Registry,
    base: String,
    repository: String,
}

struct Remote {
    connection: Connection,
    /// The header that the registry last accepted.
    authorization: Mutex<Option<String>>,
    /// Once we had to look for it.
    login: OnceLock<Option<Login>>,
}

impl Blobs for Remote {
    fn open(&self, blob: &Descriptor) -> Result<Box<dyn Read + '_>, Error> {
        self.get(&format!("blobs/{}", check_digest(&blob.digest)?), "*/*")
    }

    fn open_manifest(&self, manifest: &Descriptor) -> Result<Box<dyn Read + '_>, Error> {
        self.get(&format!("manifests/{}", manifest.digest), MANIFESTS)
    }
}

/// A registry, with the document that a tag stood for when we asked.
struct Tagged {
    blobs: Remote,
    digest: String,
    bytes: Vec<u8>,
}

impl Blobs for Tagged {
    fn open(&self, blob: &Descriptor) -> Result<Box<dyn Read + '_>, Error> {
        self.blobs.open(blob)
    }

    fn open_manifest(&self, manifest: &Descriptor) -> Result<Box<dyn Read + '_>, Error> {
        if manifest.digest == self.digest {
            return Ok(Box::new(&self.bytes[..]));
        }
        self.blobs.open_manifest(manifest)
    }
}

impl Remote {
    fn get(&self, path: &str, accept: &str) -> Result<Box<dyn Read>, Error> {
        let Connection { registry, base, repository } = &self.connection;
        let url = format!("{base}/v2/{repository}/{path}");
        let send = |authorization: Option<&str>| {
            let mut request = registry.agent.get(&url).header(header::ACCEPT, accept);
            if let Some(authorization) = authorization {
                // Not passed on in redirects, which lead to storage elsewhere.
                request = request.header(header::AUTHORIZATION, authorization);
            }
            request.call().map_err(|e| Error::Registry(format!("{url}: {e}")))
        };
        let mut authorization = self.authorization.lock().unwrap_or_else(PoisonError::into_inner);
        let mut response = send(authorization.as_deref())?;
        // We have no token yet, or it expired during a long pull.
        if response.status() == StatusCode::UNAUTHORIZED {
            *authorization = Some(self.authorize(&response)?);
            response = send(authorization.as_deref())?;
        }
        match response.status() {
            StatusCode::OK => Ok(Box::new(response.into_body().into_reader())),
            status => Err(refused(&url, status, response)),
        }
    }

    /// Who we are, for this registry.
    fn login(&self) -> Result<Option<&Login>, Error> {
        if let Some(login) = self.login.get() {
            return Ok(login.as_ref());
        }
        let Connection { registry, base, .. } = &self.connection;
        let login = match &registry.credentials {
            Credentials::None => None,
            Credentials::Given(login) => Some(login.clone()),
            Credentials::Docker(directory) => {
                let host = base.split_once("://").map_or(&**base, |(_, host)| host);
                docker::login(directory, host)?
            }
        };
        Ok(self.login.get_or_init(|| login).as_ref())
    }

    /// Answers the challenge in a 401 response.
    fn authorize(&self, response: &Response<Body>) -> Result<String, Error> {
        let Connection { registry, base, repository } = &self.connection;
        let login = self.login()?;
        let basic = match login {
            Some(Login::Password { user, password }) => {
                Some(format!("Basic {}", base64(format!("{user}:{password}").as_bytes())))
            }
            _ => None,
        };
        let challenges = response.headers().get_all(header::WWW_AUTHENTICATE);
        let challenges: Vec<&str> = challenges.iter().filter_map(|v| v.to_str().ok()).collect();
        let bearer = challenges.iter().find_map(|c| c.strip_prefix("Bearer ").or(c.strip_prefix("bearer ")));
        let Some(bearer) = bearer else {
            return basic.ok_or_else(|| Error::Registry(format!("{base} needs credentials")));
        };
        let realm = parameter(bearer, "realm").unwrap_or_default();
        if !(realm.starts_with("https://") || realm.starts_with("http://") && base.starts_with("http://")) {
            return Err(Error::Registry(format!("{base} names a token service without HTTPS: {realm:?}")));
        }
        let scope = format!("repository:{repository}:pull");
        let service = parameter(bearer, "service");
        let response = if let Some(Login::IdentityToken(token)) = login {
            registry.agent.post(realm).send_form([
                ("grant_type", "refresh_token"),
                ("client_id", "unkernel-oci"),
                ("service", service.unwrap_or_default()),
                ("scope", &scope),
                ("refresh_token", token),
            ])
        } else {
            let mut request = registry.agent.get(realm).query("scope", &scope);
            if let Some(service) = service {
                request = request.query("service", service);
            }
            if let Some(basic) = basic {
                request = request.header(header::AUTHORIZATION, basic);
            }
            request.call()
        };
        let response = response.map_err(|e| Error::Registry(format!("{realm}: {e}")))?;
        if response.status() != StatusCode::OK {
            return Err(refused(realm, response.status(), response));
        }
        #[derive(Deserialize)]
        struct Token {
            token: Option<String>,
            access_token: Option<String>,
        }
        let token: Token = serde_json::from_reader(response.into_body().into_reader().take(1 << 20))
            .map_err(|e| Error::Registry(format!("{realm}: {e}")))?;
        let token = token.token.or(token.access_token);
        token.map(|t| format!("Bearer {t}")).ok_or_else(|| Error::Registry(format!("{realm} gave no token")))
    }
}

/// Says what a registry said.
fn refused(url: &str, status: StatusCode, response: Response<Body>) -> Error {
    #[derive(Deserialize)]
    struct Errors {
        errors: Vec<Message>,
    }
    #[derive(Deserialize)]
    struct Message {
        message: String,
    }
    let body = response.into_body().into_reader().take(1 << 16);
    let errors = serde_json::from_reader(body).map_or(Vec::new(), |e: Errors| e.errors);
    let mut text = format!("{url}: {status}");
    for error in errors {
        text += &format!(": {}", error.message);
    }
    Error::Registry(text)
}

/// A parameter of a challenge: `realm="https://...",service="..."`.
fn parameter<'a>(challenge: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = challenge;
    loop {
        let (key, after) = rest.split_once('=')?;
        let (value, next) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"')?,
            None => after.split_at(after.find(',').unwrap_or(after.len())),
        };
        if key.trim().eq_ignore_ascii_case(name) {
            return Some(value);
        }
        rest = next.trim_start_matches([',', ' ']);
    }
}

fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let bits = chunk.iter().fold(0, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            let digit = DIGITS[(bits >> (18 - 6 * i)) as usize & 63] as char;
            out.push(if i <= chunk.len() { digit } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references() {
        let parse = |t: &str| Reference::parse(t).map(|r| (r.base, r.repository, r.version));
        let ok = |t, b: &str, r: &str, v: &str| assert_eq!(parse(t).unwrap(), (b.into(), r.into(), v.into()));
        let hub = "https://registry-1.docker.io";
        ok("alpine", hub, "library/alpine", "latest");
        ok("alpine:3.22", hub, "library/alpine", "3.22");
        ok("docker.io/me/x_y:1", hub, "me/x_y", "1");
        ok("ghcr.io/a/b/c", "https://ghcr.io", "a/b/c", "latest");
        ok("localhost:5000/x:t", "http://localhost:5000", "x", "t");
        ok("example.com:443/x", "https://example.com:443", "x", "latest");
        let digest = format!("sha256:{}", "ab".repeat(32));
        ok(&format!("alpine:3@{digest}"), hub, "library/alpine", &digest);
        for bad in ["", "a b", "A", "x/../y", "a:", "a@sha256:1", "a?x=y", "evil.com@x/y", "a.b/", "a//b"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn challenges() {
        let c = r#"realm="https://a/token?x=1,2",service=reg,scope="a:b""#;
        assert_eq!(parameter(c, "realm"), Some("https://a/token?x=1,2"));
        assert_eq!(parameter(c, "service"), Some("reg"));
        assert_eq!(parameter(c, "scope"), Some("a:b"));
        assert_eq!(parameter(c, "none"), None);
    }

    #[test]
    fn base64_padding() {
        let all: Vec<_> = ["", "f", "fo", "foo", "foob"].iter().map(|s| base64(s.as_bytes())).collect();
        assert_eq!(all, ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg=="]);
    }
}
