//! Repository tasks. `cargo xtask fetch` downloads the pinned kernel artifact.

use std::error::Error;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The pinned upstream release. Bump all three constants together.
const VERSION: &str = "0.3.0-261211-8c60aa6";
const TARBALL_SHA256: &str = "8171889657a74a951d824f1bc9ab8b0347b3f124aa313a3cf4f6acd64ec75a74";
const WASM_SHA256: &str = "462be42ae29e3b0797dbb49fd55bf1a092d8b7f31c4dcd781c42038edd52d61b";
const WASM_IN_TARBALL: &str = "package/dist/unkernel.wasm";

fn main() -> ExitCode {
    let task = std::env::args().nth(1);
    let result = match task.as_deref() {
        Some("fetch") => fetch(),
        _ => Err("usage: cargo xtask fetch".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

fn artifacts_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask is in the workspace").join("artifacts")
}

fn fetch() -> Result<()> {
    let dir = artifacts_dir();
    let wasm_path = dir.join("unkernel.wasm");
    if std::fs::read(&wasm_path).is_ok_and(|b| sha256(&b) == WASM_SHA256) {
        println!("{} is up to date ({VERSION})", wasm_path.display());
        return Ok(());
    }
    std::fs::create_dir_all(&dir)?;

    let url = format!("https://registry.npmjs.org/unkernel/-/unkernel-{VERSION}.tgz");
    println!("downloading {url}");
    // curl ships with Linux distributions, macOS and Windows 10+, and honours
    // the user's proxy and CA configuration.
    let out = Command::new("curl")
        .args(["--fail", "--silent", "--show-error", "--location", "--retry", "3", &url])
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim()).into());
    }
    check("tarball", &out.stdout, TARBALL_SHA256)?;

    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(out.stdout.as_slice()));
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.as_ref() != Path::new(WASM_IN_TARBALL) {
            continue;
        }
        let mut wasm = Vec::new();
        entry.read_to_end(&mut wasm)?;
        check("unkernel.wasm", &wasm, WASM_SHA256)?;
        // Rename into place, so that an interrupted run leaves no partial file.
        let tmp = dir.join("unkernel.wasm.tmp");
        std::fs::write(&tmp, &wasm)?;
        std::fs::rename(&tmp, &wasm_path)?;
        println!("wrote {} ({} bytes)", wasm_path.display(), wasm.len());
        return Ok(());
    }
    Err(format!("{WASM_IN_TARBALL} is not in the tarball").into())
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn check(what: &str, bytes: &[u8], want: &str) -> Result<()> {
    let got = sha256(bytes);
    if got != want {
        return Err(format!("{what}: SHA-256 mismatch\n  expected {want}\n  got      {got}").into());
    }
    Ok(())
}
