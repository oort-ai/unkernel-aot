//! Pulls from a registry on this machine that wants a token and keeps its blobs
//! on another host, as public ones do. Also opens a `docker save` archive.
#![cfg(feature = "registry")]

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use unkernel_oci::{Error, Image, Registry, cached, read_trailer};

fn digest(data: &[u8]) -> String {
    let hex: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

fn temp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn layer() -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(5);
    header.set_mode(0o644);
    tar.append_data(&mut header, "file", &b"hello"[..]).unwrap();
    tar.into_inner().unwrap()
}

fn config(architecture: &str, layer: &[u8]) -> Vec<u8> {
    serde_json::json!({
        "os": "linux", "architecture": architecture, "config": { "Cmd": ["run"] },
        "rootfs": { "type": "layers", "diff_ids": [digest(layer)] },
    })
    .to_string()
    .into_bytes()
}

struct Server {
    port: u16,
    /// `METHOD PATH`, in order.
    log: Arc<Mutex<Vec<String>>>,
}

/// Has the images `ok`, `amd64` and `damaged`.
fn serve() -> Server {
    let mut blobs = HashMap::new();
    let mut manifests = HashMap::new();
    let mut descriptor = |data: Vec<u8>| {
        let d = serde_json::json!({ "digest": digest(&data), "size": data.len() });
        blobs.insert(digest(&data), data);
        d
    };
    let mut to_damage = String::new();
    for (tag, architecture) in [("ok", "arm64"), ("amd64", "amd64"), ("damaged", "arm64")] {
        let mut layer = layer();
        // Later zeros are ignored in an archive, but make the blobs differ.
        layer.resize(layer.len() + tag.len() * 512, 0);
        let config = descriptor(config(architecture, &layer));
        let layer = descriptor(layer);
        let manifest = serde_json::json!({ "config": config, "layers": [layer] }).to_string();
        let index = serde_json::json!({ "manifests": [
            { "digest": digest(b"other"), "size": 5, "platform": { "os": "linux", "architecture": "s390x" } },
            { "digest": digest(manifest.as_bytes()), "size": manifest.len(),
              "platform": { "os": "linux", "architecture": architecture } },
        ]});
        manifests.insert(digest(manifest.as_bytes()), manifest);
        manifests.insert(tag.to_string(), index.to_string());
        if tag == "damaged" {
            to_damage = layer["digest"].as_str().unwrap().to_string();
        }
    }
    blobs.get_mut(&to_damage).unwrap()[520] ^= 1;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let requests = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap_or(0) < 3 {
                    break;
                }
                lines.push(line.trim().to_string());
            }
            let Some(first) = lines.first() else { continue };
            let path = first.split(' ').nth(1).unwrap().to_string();
            let header = |name: &str| {
                let prefix = format!("{name}:");
                lines.iter().find(|l| l.to_lowercase().starts_with(&prefix)).map(|l| l[prefix.len()..].trim())
            };
            requests.lock().unwrap().push(path.clone());
            let authorization = header("authorization");
            let not_found =
                || ("404 Not Found", String::new(), b"{\"errors\":[{\"message\":\"unknown\"}]}".to_vec());
            let (status, extra, body) = if path.starts_with("/token?") {
                assert!(path.contains("scope=repository") && path.contains("service=test"), "{path}");
                // base64 of `me:secret`
                assert_eq!(authorization, Some("Basic bWU6c2VjcmV0"));
                ("200 OK", String::new(), b"{\"token\":\"T\"}".to_vec())
            } else if path == "/token" {
                let mut form = vec![0; header("content-length").unwrap().parse().unwrap()];
                stream.read_exact(&mut form).unwrap();
                let form = String::from_utf8(form).unwrap();
                for part in
                    ["grant_type=refresh_token", "service=test", "scope=repository", "refresh_token=I"]
                {
                    assert!(form.contains(part), "{form}");
                }
                assert_eq!(authorization, None);
                ("200 OK", String::new(), b"{\"access_token\":\"T\"}".to_vec())
            } else if let Some(name) = path.strip_prefix("/storage/") {
                assert_eq!(authorization, None, "the token was sent elsewhere");
                assert!(header("host").unwrap().starts_with("localhost:"));
                blobs.get(name).map_or_else(not_found, |b| ("200 OK", String::new(), b.clone()))
            } else if authorization != Some("Bearer T") {
                let realm = format!("http://127.0.0.1:{port}/token");
                let challenge = format!("WWW-Authenticate: Bearer realm=\"{realm}\",service=\"test\"\r\n");
                ("401 Unauthorized", challenge, Vec::new())
            } else if let Some(name) = path.strip_prefix("/v2/some/image/manifests/") {
                manifests.get(name).map_or_else(not_found, |m| ("200 OK", String::new(), m.clone().into()))
            } else if let Some(name) = path.strip_prefix("/v2/some/image/blobs/") {
                let to = format!("Location: http://localhost:{port}/storage/{name}\r\n");
                ("307 Temporary Redirect", to, Vec::new())
            } else {
                not_found()
            };
            let head = format!(
                "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.get_mut().write_all(&[head.as_bytes(), &body].concat());
        }
    });
    Server { port, log }
}

#[test]
fn pulls() {
    let server = serve();
    let registry = Registry::new().credentials("me", "secret");
    let name = |tag: &str| format!("127.0.0.1:{}/some/image:{tag}", server.port);
    let dir = temp("pulls");

    let image = registry.image(&name("ok")).unwrap();
    assert_eq!(image.config().cmd, ["run"]);
    let file = image.cached_in(&dir).unwrap();
    let (config, size) = read_trailer(&mut File::open(&file).unwrap()).unwrap();
    assert_eq!(config, *image.config());
    // The superblock's magic number, and the file's contents.
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(bytes[1024..1028], [0xE2, 0xE1, 0xF5, 0xE0]);
    assert_eq!(&bytes[4096..4101], b"hello");
    assert!(size > 4096);

    // Once more: no layer is fetched. By digest, it is the same image.
    server.log.lock().unwrap().clear();
    let by_digest = format!("127.0.0.1:{}/some/image@{}", server.port, image.digest());
    for reference in [name("ok"), by_digest] {
        assert_eq!(registry.image(&reference).unwrap().cached_in(&dir).unwrap(), file);
    }
    let log = server.log.lock().unwrap().clone();
    assert_eq!(log.iter().filter(|p| p.starts_with("/storage/")).count(), 2, "{log:?}"); // configurations

    match registry.image(&name("amd64")) {
        Err(Error::Platform(has)) => assert_eq!(has, "linux/s390x, linux/amd64"),
        other => panic!("{:?}", other.err()),
    }
    let damaged = registry.image(&name("damaged")).unwrap();
    let error = damaged.cached_in(&dir).unwrap_err().to_string();
    assert!(error.contains("digest"), "{error}");
    let is_image = |path: &PathBuf| !path.extension().is_some_and(|e| e == "name");
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).filter(is_image).collect();
    assert_eq!(left, [file]);
    let error = registry.image(&name("none")).err().unwrap().to_string();
    assert!(error.contains("404") && error.contains("unknown"), "{error}");
}

/// By tag and by digest, but only what was there, and without the registry.
#[test]
fn finds_pulled_images() {
    let server = serve();
    let registry = Registry::new().credentials("me", "secret");
    let repository = format!("127.0.0.1:{}/some/image", server.port);
    let (tag, dir) = (format!("{repository}:ok"), temp("finds"));
    assert_eq!(cached(&tag, &dir).unwrap(), None);
    assert_eq!(cached(&tag, dir.join("none")).unwrap(), None);
    let image = registry.image(&tag).unwrap();
    let file = image.cached_in(&dir).unwrap();
    let by_digest = format!("{repository}@{}", image.digest());
    assert_eq!(cached(&by_digest, &dir).unwrap(), None);
    registry.image(&by_digest).unwrap().cached_in(&dir).unwrap();

    server.log.lock().unwrap().clear();
    for name in [&tag, &by_digest] {
        assert_eq!(cached(name, &dir).unwrap().as_ref(), Some(&file));
    }
    for other in [&format!("{repository}:amd64"), &repository, "some/image:ok"] {
        assert_eq!(cached(other, &dir).unwrap(), None);
    }
    assert!(cached("Not a name", &dir).is_err());
    assert!(server.log.lock().unwrap().is_empty());

    // What the files say is not trusted.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "name") {
            std::fs::write(path, "../../x").unwrap();
        }
    }
    assert_eq!(cached(&tag, &dir).unwrap(), None);
    registry.image(&tag).unwrap().cached_in(&dir).unwrap();
    assert_eq!(cached(&tag, &dir).unwrap().as_ref(), Some(&file));
    std::fs::remove_file(file).unwrap();
    assert_eq!(cached(&tag, &dir).unwrap(), None);
}

#[test]
fn uses_docker_logins() {
    let server = serve();
    let host = format!("127.0.0.1:{}", server.port);
    let dir = temp("logins");
    let registry = Registry::new().docker_credentials_in(&dir);
    let config = |json: serde_json::Value| std::fs::write(dir.join("config.json"), json.to_string()).unwrap();
    for auth in [
        serde_json::json!({ "auth": "bWU6c2VjcmV0" }),
        serde_json::json!({ "auth": "MDA6", "identitytoken": "I" }),
    ] {
        config(serde_json::json!({ "auths": { &host: auth, "other.example": { "auth": "eDp5" } } }));
        let image = registry.image(&format!("{host}/some/image:ok")).unwrap();
        image.write_to(dir.join("image")).unwrap();
    }
    // It is asked for when the registry wants it, and its problems are reported.
    config(serde_json::json!({ "credsStore": "not-there" }));
    let error = registry.image(&format!("{host}/some/image:ok")).err().unwrap().to_string();
    assert!(error.contains("docker-credential-not-there"), "{error}");
}

#[test]
fn opens_docker_archives() {
    let layer = layer();
    let archive = |architecture: &str, damage: bool| {
        let config = config(architecture, &layer);
        let name = format!("{}.json", &digest(&config)["sha256:".len()..]);
        let mut contents = layer.clone();
        contents[520] ^= u8::from(damage);
        let manifest = serde_json::json!([
            { "Config": name, "RepoTags": ["me/app:1"], "Layers": ["a/layer.tar"] },
        ]);
        let mut tar = tar::Builder::new(Vec::new());
        for (path, data) in
            [("a/layer.tar", &contents), (&name, &config), ("manifest.json", &manifest.to_string().into())]
        {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            tar.append_data(&mut header, path, &data[..]).unwrap();
        }
        let path = temp(&format!("archive-{architecture}-{damage}")).join("saved.tar");
        std::fs::write(&path, tar.into_inner().unwrap()).unwrap();
        path
    };
    let good = archive("arm64", false);
    let out = good.with_file_name("out.img");
    for name in [None, Some("me/app:1"), Some("docker.io/me/app:1")] {
        Image::open(&good, name).unwrap().write_to(&out).unwrap();
        assert_eq!(&std::fs::read(&out).unwrap()[4096..4101], b"hello");
    }
    assert!(Image::open(&good, Some("other")).is_err());
    assert!(matches!(Image::open(archive("amd64", false), None), Err(Error::Platform(_))));
    let error = Image::open(archive("arm64", true), None).unwrap().write_to(&out).unwrap_err();
    assert!(error.to_string().contains("digest"), "{error}");
}
