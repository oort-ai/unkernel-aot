//! CLI configuration and security defaults for `unkernel-mcp`.

use std::path::PathBuf;
use std::time::Duration;

use unkernel_aot::Network;

/// Host directory shared into the guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountSpec {
    pub host: PathBuf,
    pub guest: String,
    pub writable: bool,
}

/// Network access granted to sandboxes. Defaults to deny-all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub allow_all: bool,
    pub allow: Vec<String>,
}

impl NetworkPolicy {
    pub fn to_network(&self) -> Network {
        let base = if self.allow_all { Network::all() } else { Network::new() };
        self.allow.iter().fold(base, |net, dest| net.allow(dest.as_str()))
    }
}

/// Server-wide configuration set by the user via CLI flags.
///
/// Security-sensitive host capabilities (network access, host mounts, memory/CPU caps,
/// JIT opt-in) are fixed at startup so the guest or agent cannot self-escalate them.
#[derive(Clone, Debug)]
pub struct Config {
    /// Default OCI image reference or local EROFS image file. `None` uses the bundled BusyBox initramfs.
    pub image: Option<String>,
    /// Always re-check the registry when pulling an image tag (`Image::pull` instead of `pull_missing`).
    pub pull: bool,
    /// Network policy applied to all sandboxes.
    pub network: NetworkPolicy,
    /// Host directories mounted into every sandbox.
    pub mounts: Vec<MountSpec>,
    /// Guest RAM limit in MiB (default 256).
    pub memory_mib: usize,
    /// Default per-command timeout (default 30 s).
    pub timeout: Duration,
    /// Guest vCPU count (default 1; >1 requires the `smp` feature).
    pub cpus: usize,
    /// Maximum stdout/stderr bytes captured per command (default 4 MiB).
    pub max_output: usize,
    /// Optional persistent ext4 layer file (requires `--image`).
    pub layer: Option<PathBuf>,
    /// Enable guest JIT compilation (requires the `jit` or `jit-direct` feature; off by default).
    pub jit: bool,
    /// Disable guest ASLR for faster repeated process execution under JIT.
    pub fixed_addresses: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            image: None,
            pull: false,
            network: NetworkPolicy::default(),
            mounts: Vec::new(),
            memory_mib: 256,
            timeout: Duration::from_secs(30),
            cpus: 1,
            max_output: 4 << 20,
            layer: None,
            jit: false,
            fixed_addresses: false,
        }
    }
}

/// Result of parsing CLI arguments.
#[derive(Debug)]
pub enum ParseOutcome {
    Run(Config),
    Help(String),
    Version(String),
}

pub const USAGE: &str = "\
unkernel-mcp — MCP server CLI for AI agent sandboxing powered by unkernel-aot

USAGE:
    unkernel-mcp [OPTIONS]

OPTIONS:
    --image <REF|PATH>          Default OCI image or converted EROFS file (default: bundled BusyBox)
    --pull                      Always re-check the registry when pulling images
    --net <none|all>            Network mode: none (default) or all
    --allow <HOST[:PORT]>       Allow outbound access to a host/pattern (repeatable)
    -v, --volume <H:G[:ro|rw]>  Mount host directory H at guest path G (default: ro; repeatable)
    --memory <MiB>              Guest memory in MiB (default: 256)
    --timeout <SECS>            Default command timeout in seconds (default: 30)
    --cpus <N>                  Number of guest vCPUs (default: 1; >1 requires --features smp)
    --max-output <BYTES>        Max captured output bytes per command (default: 4194304)
    --layer <PATH>              Persistent ext4 overlay file (requires --image)
    --jit                       Enable guest JIT (requires --features jit or jit-direct)
    --fixed-addresses           Disable guest ASLR (faster repeated runs with JIT)
    -h, --help                  Print this help message
    -V, --version               Print version information
";

impl Config {
    /// Parse CLI arguments (excluding argv[0]).
    pub fn parse<I, S>(args: I) -> Result<ParseOutcome, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut cfg = Config::default();
        let mut iter = args.into_iter().map(Into::into);

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE.to_string())),
                "-V" | "--version" => {
                    return Ok(ParseOutcome::Version(format!("unkernel-mcp {}", env!("CARGO_PKG_VERSION"))));
                }
                "--image" => {
                    cfg.image = Some(next_value(&mut iter, "--image")?);
                }
                "--pull" => cfg.pull = true,
                "--net" => {
                    let val = next_value(&mut iter, "--net")?;
                    match val.as_str() {
                        "none" => {
                            cfg.network.allow_all = false;
                            cfg.network.allow.clear();
                        }
                        "all" => cfg.network.allow_all = true,
                        other => {
                            return Err(format!("invalid --net value {other:?} (expected `none` or `all`)"));
                        }
                    }
                }
                "--allow" => {
                    cfg.network.allow.push(next_value(&mut iter, "--allow")?);
                }
                "-v" | "--volume" => {
                    let spec = next_value(&mut iter, &arg)?;
                    cfg.mounts.push(parse_mount(&spec)?);
                }
                "--memory" => {
                    let val = next_value(&mut iter, "--memory")?;
                    cfg.memory_mib =
                        val.parse::<usize>().map_err(|_| format!("invalid --memory value {val:?}"))?;
                    if cfg.memory_mib == 0 {
                        return Err("--memory must be greater than 0".into());
                    }
                }
                "--timeout" => {
                    let val = next_value(&mut iter, "--timeout")?;
                    let secs = val.parse::<u64>().map_err(|_| format!("invalid --timeout value {val:?}"))?;
                    if secs == 0 {
                        return Err("--timeout must be greater than 0".into());
                    }
                    cfg.timeout = Duration::from_secs(secs);
                }
                "--cpus" => {
                    let val = next_value(&mut iter, "--cpus")?;
                    cfg.cpus = val.parse::<usize>().map_err(|_| format!("invalid --cpus value {val:?}"))?;
                    if cfg.cpus == 0 {
                        return Err("--cpus must be greater than 0".into());
                    }
                }
                "--max-output" => {
                    let val = next_value(&mut iter, "--max-output")?;
                    cfg.max_output =
                        val.parse::<usize>().map_err(|_| format!("invalid --max-output value {val:?}"))?;
                }
                "--layer" => {
                    cfg.layer = Some(PathBuf::from(next_value(&mut iter, "--layer")?));
                }
                "--jit" => cfg.jit = true,
                "--fixed-addresses" => cfg.fixed_addresses = true,
                other => return Err(format!("unknown argument: {other}\n\n{USAGE}")),
            }
        }

        cfg.validate()?;
        Ok(ParseOutcome::Run(cfg))
    }

    /// Validate feature flags and cross-option invariants.
    pub fn validate(&self) -> Result<(), String> {
        #[cfg(not(feature = "jit"))]
        if self.jit {
            return Err(
                "--jit requires building unkernel-mcp with `--features jit` or `--features jit-direct`"
                    .into(),
            );
        }
        #[cfg(not(feature = "smp"))]
        if self.cpus > 1 {
            return Err("--cpus > 1 requires building unkernel-mcp with `--features smp`".into());
        }
        if self.layer.is_some() && self.image.is_none() {
            return Err("--layer requires --image".into());
        }
        Ok(())
    }
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next().ok_or_else(|| format!("missing value for {flag}"))
}

/// Parse `HOST:GUEST[:ro|rw]` (splitting from the right so Windows drive letters like `C:\foo` work).
pub fn parse_mount(spec: &str) -> Result<MountSpec, String> {
    let (paths, writable) = if let Some(rest) = spec.strip_suffix(":rw") {
        (rest, true)
    } else if let Some(rest) = spec.strip_suffix(":ro") {
        (rest, false)
    } else {
        (spec, false)
    };
    let (host, guest) = paths
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid mount spec {spec:?} (expected HOST:GUEST[:ro|rw])"))?;
    if host.is_empty() || guest.is_empty() || !guest.starts_with('/') {
        return Err(format!(
            "invalid mount spec {spec:?} (host must be non-empty and guest must be an absolute path)"
        ));
    }
    Ok(MountSpec { host: PathBuf::from(host), guest: guest.to_string(), writable })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_defaults() {
        let ParseOutcome::Run(cfg) = Config::parse::<_, &str>([]).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(cfg.memory_mib, 256);
        assert_eq!(cfg.timeout, Duration::from_secs(30));
        assert!(!cfg.network.allow_all);
        assert!(cfg.network.allow.is_empty());
        assert!(cfg.mounts.is_empty());
        assert!(!cfg.jit);
    }

    #[test]
    fn parse_mounts_and_network() {
        let ParseOutcome::Run(cfg) = Config::parse([
            "--image",
            "alpine:3.22",
            "--allow",
            "pypi.org:443",
            "-v",
            "/tmp/a:/work:rw",
            "-v",
            "/tmp/b:/data:ro",
            "--memory",
            "512",
            "--timeout",
            "60",
        ])
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(cfg.image.as_deref(), Some("alpine:3.22"));
        assert_eq!(cfg.network.allow, vec!["pypi.org:443"]);
        assert_eq!(cfg.mounts.len(), 2);
        assert!(cfg.mounts[0].writable);
        assert_eq!(cfg.mounts[0].guest, "/work");
        assert!(!cfg.mounts[1].writable);
        assert_eq!(cfg.mounts[1].guest, "/data");
        assert_eq!(cfg.memory_mib, 512);
        assert_eq!(cfg.timeout, Duration::from_secs(60));
    }

    #[test]
    fn reject_layer_without_image() {
        let err = Config::parse(["--layer", "state.layer"]).unwrap_err();
        assert!(err.contains("--image"));
    }

    #[test]
    fn reject_relative_guest_mount() {
        assert!(parse_mount("/tmp:relative").is_err());
    }
}
