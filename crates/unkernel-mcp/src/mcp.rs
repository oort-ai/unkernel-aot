//! Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::Config;
use crate::sandbox::{ExecRequest, SandboxManager, SessionCreateRequest, SessionExecRequest};

/// MCP protocol version advertised in `initialize`.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

/// Stateful MCP server wrapping a [`SandboxManager`].
pub struct Server {
    sandbox: SandboxManager,
}

impl Server {
    pub fn new(config: Config) -> Self {
        Self { sandbox: SandboxManager::new(config) }
    }

    /// Process a single JSON-RPC line and return an optional response JSON object.
    /// Notifications (requests without `id`) return `None`.
    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                return Some(error_response(Value::Null, -32700, format!("parse error: {e}")));
            }
        };

        // Notifications have no `id` and expect no response.
        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => ok_response(
                id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "unkernel-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "ping" => ok_response(id, json!({})),
            "tools/list" => ok_response(id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tool_call(id, req.params),
            other => error_response(id, -32601, format!("method not found: {other}")),
        };
        Some(response)
    }

    fn handle_tool_call(&mut self, id: Value, params: Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error_response(id, -32602, "missing tool `name`".into());
        };
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

        let result = match name {
            "exec" => self.call_exec(args),
            "session_create" => self.call_session_create(args),
            "session_exec" => self.call_session_exec(args),
            "session_close" => self.call_session_close(args),
            "session_list" => Ok(json!({ "sessions": self.sandbox.session_list() })),
            "session_snapshot" => self.call_session_snapshot(args),
            "session_restore" => self.call_session_restore(args),
            "read_file" => self.call_read_file(args),
            "write_file" => self.call_write_file(args),
            "list_files" => self.call_list_files(args),
            other => return error_response(id, -32602, format!("unknown tool: {other}")),
        };

        match result {
            Ok(payload) => ok_response(id, tool_ok(payload)),
            Err(msg) => ok_response(id, tool_err(msg)),
        }
    }

    fn call_exec(&mut self, args: Value) -> Result<Value, String> {
        let req: ExecRequest =
            serde_json::from_value(args).map_err(|e| format!("invalid arguments for exec: {e}"))?;
        let out = self.sandbox.exec(req)?;
        serde_json::to_value(out).map_err(|e| e.to_string())
    }

    fn call_session_create(&mut self, args: Value) -> Result<Value, String> {
        let req: SessionCreateRequest =
            serde_json::from_value(args).map_err(|e| format!("invalid arguments for session_create: {e}"))?;
        let session_id = self.sandbox.session_create(req)?;
        Ok(json!({ "session_id": session_id }))
    }

    fn call_session_exec(&mut self, args: Value) -> Result<Value, String> {
        let req: SessionExecRequest =
            serde_json::from_value(args).map_err(|e| format!("invalid arguments for session_exec: {e}"))?;
        let out = self.sandbox.session_exec(req)?;
        serde_json::to_value(out).map_err(|e| e.to_string())
    }

    fn call_session_close(&mut self, args: Value) -> Result<Value, String> {
        let id = require_str(&args, "session_id")?;
        self.sandbox.session_close(id)?;
        Ok(json!({ "closed": id }))
    }

    fn call_session_snapshot(&mut self, args: Value) -> Result<Value, String> {
        let id = require_str(&args, "session_id")?;
        let snapshot_id = self.sandbox.session_snapshot(id)?;
        Ok(json!({ "snapshot_id": snapshot_id }))
    }

    fn call_session_restore(&mut self, args: Value) -> Result<Value, String> {
        let snap_id = require_str(&args, "snapshot_id")?;
        let session_id = self.sandbox.session_restore(snap_id)?;
        Ok(json!({ "session_id": session_id }))
    }

    fn call_read_file(&mut self, args: Value) -> Result<Value, String> {
        let path = require_str(&args, "path")?;
        let session_id = args.get("session_id").and_then(Value::as_str);
        let content = self.sandbox.read_file(session_id, path)?;
        Ok(json!({ "path": path, "content": content }))
    }

    fn call_write_file(&mut self, args: Value) -> Result<Value, String> {
        let session_id = require_str(&args, "session_id")?;
        let path = require_str(&args, "path")?;
        let content = require_str(&args, "content")?;
        self.sandbox.write_file(session_id, path, content)?;
        Ok(json!({ "path": path, "bytes": content.len() }))
    }

    fn call_list_files(&mut self, args: Value) -> Result<Value, String> {
        let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
        let session_id = args.get("session_id").and_then(Value::as_str);
        let listing = self.sandbox.list_files(session_id, path)?;
        Ok(json!({ "path": path, "listing": listing }))
    }
}

/// Serve MCP JSON-RPC 2.0 line-by-line from `reader` and write responses to `writer`.
pub fn run_stdio(config: Config, mut reader: impl BufRead, mut writer: impl Write) -> std::io::Result<()> {
    let mut server = Server::new(config);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = server.handle_line(trimmed) {
            serde_json::to_writer(&mut writer, &resp)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn require_str<'a>(obj: &'a Value, field: &str) -> Result<&'a str, String> {
    obj.get(field).and_then(Value::as_str).ok_or_else(|| format!("missing required string field `{field}`"))
}

fn ok_response(id: Value, result: Value) -> Value {
    serde_json::to_value(JsonRpcResponse { jsonrpc: "2.0", id, result: Some(result), error: None })
        .expect("serializing JsonRpcResponse cannot fail")
}

fn error_response(id: Value, code: i32, message: String) -> Value {
    serde_json::to_value(JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcError { code, message }),
    })
    .expect("serializing JsonRpcResponse cannot fail")
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false
    })
}

fn tool_err(message: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    })
}

/// JSON Schema definitions returned by `tools/list`.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "exec",
            "description": "Run a one-shot command inside a fresh, isolated Linux sandbox and return exit_code, stdout, and stderr.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command executed via `sh -c` (or program name when `args` is provided)."
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional explicit argument list; bypasses `sh -c` when non-empty."
                    },
                    "image": {
                        "type": "string",
                        "description": "Optional linux/arm64 OCI image reference or local EROFS file."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Working directory inside the guest."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Environment variables for the command."
                    },
                    "stdin": {
                        "type": "string",
                        "description": "Optional UTF-8 standard input."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional timeout in milliseconds."
                    }
                },
                "required": ["command"]
            }
        },
        {
            "name": "session_create",
            "description": "Boot a persistent Linux sandbox session whose filesystem, environment variables, and working directory persist across `session_exec` calls.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "image": {
                        "type": "string",
                        "description": "Optional linux/arm64 OCI image reference or local EROFS file."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Initial working directory inside the guest."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Initial environment variables."
                    }
                }
            }
        },
        {
            "name": "session_exec",
            "description": "Execute a shell command inside an existing stateful Linux session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "command": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                },
                "required": ["session_id", "command"]
            }
        },
        {
            "name": "session_close",
            "description": "Stop and destroy a running sandbox session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "session_list",
            "description": "List all currently active session IDs.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "session_snapshot",
            "description": "Capture an in-memory snapshot of an idle session so it can be restored or branched later in milliseconds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "session_restore",
            "description": "Restore a previously captured snapshot into a new independent live session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot_id": { "type": "string" }
                },
                "required": ["snapshot_id"]
            }
        },
        {
            "name": "read_file",
            "description": "Read a UTF-8 file from a sandbox session (or an ephemeral sandbox if `session_id` is omitted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "session_id": { "type": "string" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "write_file",
            "description": "Write a UTF-8 file inside an existing sandbox session, creating parent directories as needed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["session_id", "path", "content"]
            }
        },
        {
            "name": "list_files",
            "description": "List files in a directory inside a sandbox session (or an ephemeral sandbox if `session_id` is omitted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path (default `.`)." },
                    "session_id": { "type": "string" }
                }
            }
        }
    ])
}
