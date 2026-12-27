//! Sandbox execution, stateful sessions, snapshots, and file helpers backed by [`unkernel_aot`].

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use unkernel_aot::{Child, ChildOutput, ChildStdin, Command, Error, Image, Layer, Snapshot};

use crate::config::Config;

/// POSIX `/bin/sh` loop that executes commands framed by unique per-call sentinel lines.
///
/// Only `read -r` touches stdin, and user commands run with `</dev/null`, so user code
/// cannot desynchronize the control stream. Between commands the guest is blocked on
/// `read`, making it safe to snapshot at any idle point.
const SESSION_DRIVER: &str = r#"printf '__UNKERNEL_MCP_READY__\n'
while IFS= read -r __m; do
  __cmd=""
  while IFS= read -r __l; do
    [ "$__l" = "$__m" ] && break
    __cmd="$__cmd$__l
"
  done
  eval "$__cmd" </dev/null
  __ec=$?
  printf '\n%s:%d\n' "$__m" "$__ec"
  printf '\n%s\n' "$__m" >&2
done
"#;

const READY_LINE: &[u8] = b"__UNKERNEL_MCP_READY__\n";

/// Parameters for a one-shot `exec` call.
#[derive(Debug, Default, Deserialize)]
pub struct ExecRequest {
    /// Shell command string (run via `sh -c <command>`), unless `args` is provided.
    pub command: String,
    /// Optional explicit argument vector. When non-empty, `command` is executed directly
    /// as the program name with `args` instead of via `sh -c`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional OCI image reference or local EROFS file overriding the CLI default.
    pub image: Option<String>,
    /// Optional working directory inside the guest.
    pub cwd: Option<String>,
    /// Optional environment variables.
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Optional UTF-8 stdin passed to the command.
    pub stdin: Option<String>,
    /// Optional timeout in milliseconds (overrides the CLI `--timeout` default).
    pub timeout_ms: Option<u64>,
}

/// Output returned by `exec` and `session_exec`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

/// Parameters for creating a stateful session.
#[derive(Debug, Default, Deserialize)]
pub struct SessionCreateRequest {
    /// Optional OCI image reference or local EROFS file overriding the CLI default.
    pub image: Option<String>,
    /// Optional initial working directory inside the guest.
    pub cwd: Option<String>,
    /// Optional initial environment variables.
    #[serde(default)]
    pub env: HashMap<String, String>,
}

/// Parameters for executing a command inside an existing session.
#[derive(Debug, Deserialize)]
pub struct SessionExecRequest {
    pub session_id: String,
    pub command: String,
    pub timeout_ms: Option<u64>,
}

struct Session {
    image: Option<Image>,
    has_layer: bool,
    child: Child,
    stdin: ChildStdin,
    stdout: Option<ChildOutput>,
    stdout_buf: Vec<u8>,
    stderr: Option<ChildOutput>,
    stderr_buf: Vec<u8>,
}

struct SavedSnapshot {
    snapshot: Snapshot,
    image: Option<Image>,
}

/// Manages one-shot sandboxes, live stateful sessions, and in-memory snapshots.
pub struct SandboxManager {
    config: Config,
    images: HashMap<String, Image>,
    sessions: HashMap<String, Session>,
    snapshots: HashMap<String, SavedSnapshot>,
}

impl SandboxManager {
    pub fn new(config: Config) -> Self {
        Self { config, images: HashMap::new(), sessions: HashMap::new(), snapshots: HashMap::new() }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Run a one-shot command in a fresh Linux machine.
    pub fn exec(&mut self, req: ExecRequest) -> Result<ExecOutput, String> {
        let started = Instant::now();
        let image = self.resolve_image(req.image.as_deref())?;
        let timeout = req.timeout_ms.map(Duration::from_millis).unwrap_or(self.config.timeout);

        let mut cmd = if let Some(ref img) = image {
            if req.args.is_empty() {
                img.command_with(["sh", "-c", &req.command]).map_err(|e| e.to_string())?
            } else {
                let mut argv = Vec::with_capacity(1 + req.args.len());
                argv.push(req.command.as_str());
                argv.extend(req.args.iter().map(String::as_str));
                img.command_with(argv).map_err(|e| e.to_string())?
            }
        } else if req.args.is_empty() {
            Command::new("sh").args(["-c", &req.command])
        } else {
            Command::new(&req.command).args(&req.args)
        };

        if let Some(cwd) = req.cwd {
            cmd = cmd.current_dir(cwd);
        }
        for (k, v) in req.env {
            cmd = cmd.env(k, v);
        }
        if let Some(stdin) = req.stdin {
            cmd = cmd.stdin(stdin.into_bytes());
        }

        let layer = self.config.layer.as_ref().map(Layer::new);
        cmd = self.apply_policy(cmd, timeout, layer);

        let out = cmd.output().map_err(format_aot_error)?;
        Ok(ExecOutput {
            exit_code: out.code,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Boot a persistent Linux session and return its `session_id`.
    pub fn session_create(&mut self, req: SessionCreateRequest) -> Result<String, String> {
        let image = self.resolve_image(req.image.as_deref())?;
        let mut cmd = if let Some(ref img) = image {
            img.command_with(["sh", "-c", SESSION_DRIVER]).map_err(|e| e.to_string())?
        } else {
            Command::new("sh").args(["-c", SESSION_DRIVER])
        };

        if let Some(cwd) = req.cwd {
            cmd = cmd.current_dir(cwd);
        }
        for (k, v) in req.env {
            cmd = cmd.env(k, v);
        }

        let layer = self.config.layer.as_ref().map(Layer::new);
        let has_layer = layer.is_some();
        // Sessions live across many commands, so do not put a per-command timeout on the VM itself.
        cmd = self.apply_policy_no_timeout(cmd, layer).stdin_piped();

        let mut child = cmd.spawn().map_err(format_aot_error)?;
        let stdin = child.stdin.take().ok_or("missing piped stdin on session child")?;
        let mut stdout = child.stdout.take().ok_or("missing stdout on session child")?;
        let stderr = child.stderr.take().ok_or("missing stderr on session child")?;
        let mut stdout_buf = Vec::new();

        read_until_bytes(&mut stdout, &mut stdout_buf, READY_LINE, self.config.max_output)
            .map_err(|e| format!("session failed to become ready: {e}"))?;

        let id = random_id("sess");
        self.sessions.insert(
            id.clone(),
            Session {
                image,
                has_layer,
                child,
                stdin,
                stdout: Some(stdout),
                stdout_buf,
                stderr: Some(stderr),
                stderr_buf: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Run a shell command inside a live session, preserving filesystem, env, and cwd state.
    pub fn session_exec(&mut self, req: SessionExecRequest) -> Result<ExecOutput, String> {
        let started = Instant::now();
        let timeout = req.timeout_ms.map(Duration::from_millis).unwrap_or(self.config.timeout);
        let max_output = self.config.max_output;

        let mut session = self
            .sessions
            .remove(&req.session_id)
            .ok_or_else(|| format!("unknown session_id: {}", req.session_id))?;

        let result = run_in_session(&mut session, &req.command, timeout, max_output);
        match result {
            Ok((exit_code, stdout, stderr)) => {
                self.sessions.insert(req.session_id, session);
                Ok(ExecOutput {
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms: started.elapsed().as_millis() as u64,
                })
            }
            Err(err) => {
                // Drop the wedged or broken session so the VM stops cleanly.
                drop(session);
                Err(err)
            }
        }
    }

    /// Stop and remove a live session.
    pub fn session_close(&mut self, session_id: &str) -> Result<(), String> {
        self.sessions
            .remove(session_id)
            .map(|_| ())
            .ok_or_else(|| format!("unknown session_id: {session_id}"))
    }

    /// List active session IDs.
    pub fn session_list(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.sessions.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Take an in-memory snapshot of an idle session and return its `snapshot_id`.
    pub fn session_snapshot(&mut self, session_id: &str) -> Result<String, String> {
        let session =
            self.sessions.get(session_id).ok_or_else(|| format!("unknown session_id: {session_id}"))?;
        if session.has_layer {
            return Err(
                "session_snapshot is not supported when --layer is attached (layers require suspending the session)"
                    .into(),
            );
        }
        let snapshot = session.child.snapshot().map_err(format_aot_error)?;
        let snap_id = random_id("snap");
        self.snapshots.insert(snap_id.clone(), SavedSnapshot { snapshot, image: session.image.clone() });
        Ok(snap_id)
    }

    /// Restore a saved snapshot into a new independent live session and return its `session_id`.
    pub fn session_restore(&mut self, snapshot_id: &str) -> Result<String, String> {
        let saved =
            self.snapshots.get(snapshot_id).ok_or_else(|| format!("unknown snapshot_id: {snapshot_id}"))?;

        let mut cmd = Command::restore(&saved.snapshot).stdin_piped().max_output(self.config.max_output);
        if let Some(ref img) = saved.image {
            cmd = cmd.image(img.clone());
        }
        if !self.config.network.allow_all && self.config.network.allow.is_empty() {
            // No network device was attached at snapshot time.
        } else {
            cmd = cmd.network(self.config.network.to_network());
        }
        for m in &self.config.mounts {
            cmd =
                if m.writable { cmd.share_writable(&m.host, &m.guest) } else { cmd.share(&m.host, &m.guest) };
        }

        let mut child = cmd.spawn().map_err(format_aot_error)?;
        let stdin = child.stdin.take().ok_or("missing piped stdin on restored child")?;
        let stdout = child.stdout.take().ok_or("missing stdout on restored child")?;
        let stderr = child.stderr.take().ok_or("missing stderr on restored child")?;

        let id = random_id("sess");
        self.sessions.insert(
            id.clone(),
            Session {
                image: saved.image.clone(),
                has_layer: false,
                child,
                stdin,
                stdout: Some(stdout),
                stdout_buf: Vec::new(),
                stderr: Some(stderr),
                stderr_buf: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Read a UTF-8 file inside a session (or in an ephemeral sandbox if `session_id` is `None`).
    pub fn read_file(&mut self, session_id: Option<&str>, path: &str) -> Result<String, String> {
        let cmd = format!("cat -- {}", shell_quote(path));
        let out = self.run_helper(session_id, &cmd)?;
        if out.exit_code != 0 {
            return Err(format!("read_file failed (exit {}): {}", out.exit_code, out.stderr.trim()));
        }
        Ok(out.stdout)
    }

    /// Write a UTF-8 file inside a session (creates parent directories if needed).
    pub fn write_file(&mut self, session_id: &str, path: &str, content: &str) -> Result<(), String> {
        let marker = unique_marker(content);
        let qpath = shell_quote(path);
        let parent_cmd = format!("mkdir -p -- \"$(dirname -- {qpath})\"");
        let write_cmd = if content.ends_with('\n') {
            format!("{parent_cmd} && cat <<'{marker}' > {qpath}\n{content}{marker}")
        } else if content.is_empty() {
            format!("{parent_cmd} && : > {qpath}")
        } else {
            // Preserve exact content without trailing newline using printf.
            format!("{parent_cmd} && printf '%s' {} > {qpath}", shell_quote(content))
        };
        let out = self.session_exec(SessionExecRequest {
            session_id: session_id.to_string(),
            command: write_cmd,
            timeout_ms: None,
        })?;
        if out.exit_code != 0 {
            return Err(format!("write_file failed (exit {}): {}", out.exit_code, out.stderr.trim()));
        }
        Ok(())
    }

    /// List entries in a directory inside a session (or ephemeral sandbox if `session_id` is `None`).
    pub fn list_files(&mut self, session_id: Option<&str>, path: &str) -> Result<String, String> {
        let cmd = format!("ls -la -- {}", shell_quote(path));
        let out = self.run_helper(session_id, &cmd)?;
        if out.exit_code != 0 {
            return Err(format!("list_files failed (exit {}): {}", out.exit_code, out.stderr.trim()));
        }
        Ok(out.stdout)
    }

    fn run_helper(&mut self, session_id: Option<&str>, cmd: &str) -> Result<ExecOutput, String> {
        if let Some(id) = session_id {
            self.session_exec(SessionExecRequest {
                session_id: id.to_string(),
                command: cmd.to_string(),
                timeout_ms: None,
            })
        } else {
            self.exec(ExecRequest { command: cmd.to_string(), ..ExecRequest::default() })
        }
    }

    fn resolve_image(&mut self, image_ref: Option<&str>) -> Result<Option<Image>, String> {
        let Some(name) = image_ref.or(self.config.image.as_deref()) else {
            return Ok(None);
        };
        if let Some(img) = self.images.get(name) {
            return Ok(Some(img.clone()));
        }
        let img = if Path::new(name).is_file() {
            Image::open(name).map_err(|e| e.to_string())?
        } else {
            #[cfg(feature = "pull")]
            {
                if self.config.pull {
                    Image::pull(name).map_err(|e| e.to_string())?
                } else {
                    Image::pull_missing(name).map_err(|e| e.to_string())?
                }
            }
            #[cfg(not(feature = "pull"))]
            {
                return Err(format!(
                    "cannot pull image {name:?}: unkernel-mcp was built without the `pull` feature"
                ));
            }
        };
        self.images.insert(name.to_string(), img.clone());
        Ok(Some(img))
    }

    fn apply_policy(&self, cmd: Command, timeout: Duration, layer: Option<Layer>) -> Command {
        self.apply_policy_no_timeout(cmd, layer).timeout(timeout)
    }

    fn apply_policy_no_timeout(&self, mut cmd: Command, layer: Option<Layer>) -> Command {
        cmd = cmd
            .memory_mib(self.config.memory_mib)
            .max_output(self.config.max_output)
            .fixed_addresses(self.config.fixed_addresses)
            .network(self.config.network.to_network());
        for m in &self.config.mounts {
            cmd =
                if m.writable { cmd.share_writable(&m.host, &m.guest) } else { cmd.share(&m.host, &m.guest) };
        }
        if let Some(layer) = layer {
            cmd = cmd.layer(layer);
        }
        #[cfg(feature = "jit")]
        if self.config.jit {
            cmd = cmd.jit(true);
        }
        #[cfg(feature = "smp")]
        {
            cmd = cmd.cpus(self.config.cpus);
        }
        cmd
    }
}

fn run_in_session(
    session: &mut Session,
    command: &str,
    timeout: Duration,
    max_output: usize,
) -> Result<(i32, String, String), String> {
    let marker = unique_marker(command);
    let mut payload = String::with_capacity(command.len() + marker.len() * 2 + 4);
    payload.push_str(&marker);
    payload.push('\n');
    payload.push_str(command);
    if !command.ends_with('\n') {
        payload.push('\n');
    }
    payload.push_str(&marker);
    payload.push('\n');

    session
        .stdin
        .write_all(payload.as_bytes())
        .map_err(|e| format!("failed to write command to session: {e}"))?;

    let stdout_needle = format!("\n{marker}:");
    let stderr_needle = format!("\n{marker}\n");

    let (tx_out, rx_out) = mpsc::channel();
    let (tx_err, rx_err) = mpsc::channel();

    let mut out_stream = session.stdout.take().ok_or("session stdout stream unavailable")?;
    let mut err_stream = session.stderr.take().ok_or("session stderr stream unavailable")?;
    let mut stdout_carry = std::mem::take(&mut session.stdout_buf);
    let mut stderr_carry = std::mem::take(&mut session.stderr_buf);

    // Spawn owned threads so that on timeout we return immediately; the caller then drops
    // `Session` (stopping the guest VM), which closes the streams and unblocks both threads.
    std::thread::spawn(move || {
        let res =
            read_stdout_with_code(&mut out_stream, &mut stdout_carry, stdout_needle.as_bytes(), max_output);
        let _ = tx_out.send((res, out_stream, stdout_carry));
    });

    std::thread::spawn(move || {
        let res = read_until_bytes(&mut err_stream, &mut stderr_carry, stderr_needle.as_bytes(), max_output);
        let _ = tx_err.send((res, err_stream, stderr_carry));
    });

    let deadline = Instant::now() + timeout;
    let out_msg = rx_out.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    let err_msg = rx_err.recv_timeout(deadline.saturating_duration_since(Instant::now()));

    match (out_msg, err_msg) {
        (Ok((Ok((out_bytes, code)), out_s, out_c)), Ok((Ok(err_bytes), err_s, err_c))) => {
            session.stdout = Some(out_s);
            session.stdout_buf = out_c;
            session.stderr = Some(err_s);
            session.stderr_buf = err_c;
            Ok((
                code,
                String::from_utf8_lossy(&out_bytes).into_owned(),
                String::from_utf8_lossy(&err_bytes).into_owned(),
            ))
        }
        (Ok((Err(e), _, _)), _) | (_, Ok((Err(e), _, _))) => Err(e),
        (Err(_), _) | (_, Err(_)) => {
            Err(format!("session command timed out after {} ms (session closed)", timeout.as_millis()))
        }
    }
}

fn read_until_bytes(
    reader: &mut impl Read,
    carry: &mut Vec<u8>,
    needle: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(carry, needle) {
            let before = carry[..pos].to_vec();
            carry.drain(..pos + needle.len());
            return Ok(before);
        }
        if carry.len() > max_bytes {
            return Err(format!("output exceeded limit of {max_bytes} bytes"));
        }
        let n = reader.read(&mut chunk).map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Err("session ended unexpectedly (EOF)".into());
        }
        carry.extend_from_slice(&chunk[..n]);
    }
}

fn read_stdout_with_code(
    reader: &mut impl Read,
    carry: &mut Vec<u8>,
    needle: &[u8],
    max_bytes: usize,
) -> Result<(Vec<u8>, i32), String> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(carry, needle) {
            let after_needle = pos + needle.len();
            if let Some(nl_rel) = carry[after_needle..].iter().position(|&b| b == b'\n') {
                let code_str = std::str::from_utf8(&carry[after_needle..after_needle + nl_rel])
                    .map_err(|e| format!("invalid exit code utf8: {e}"))?;
                let code = code_str
                    .trim()
                    .parse::<i32>()
                    .map_err(|e| format!("invalid exit code {code_str:?}: {e}"))?;
                let before = carry[..pos].to_vec();
                carry.drain(..after_needle + nl_rel + 1);
                return Ok((before, code));
            }
        }
        if carry.len() > max_bytes {
            return Err(format!("stdout exceeded limit of {max_bytes} bytes"));
        }
        let n = reader.read(&mut chunk).map_err(|e| format!("stdout read error: {e}"))?;
        if n == 0 {
            return Err("session ended unexpectedly (EOF on stdout)".into());
        }
        carry.extend_from_slice(&chunk[..n]);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}_{hex}")
}

fn unique_marker(avoid: &str) -> String {
    loop {
        let m = random_id("__UNKERNEL_MCP_END");
        if !avoid.contains(&m) {
            return m;
        }
    }
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn format_aot_error(err: Error) -> String {
    err.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting_handles_special_chars() {
        assert_eq!(shell_quote("hello"), "'hello'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
    }

    #[test]
    fn subslice_search() {
        assert_eq!(find_subslice(b"abc\nMARKER:0\n", b"\nMARKER:"), Some(3));
        assert_eq!(find_subslice(b"hello", b"xyz"), None);
    }
}
