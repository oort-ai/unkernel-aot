use std::io::Cursor;

use serde_json::{Value, json};
use unkernel_mcp::config::{Config, MountSpec};
use unkernel_mcp::{Server, run_stdio};

fn call(server: &mut Server, id: u64, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    server.handle_line(&req.to_string()).expect("request with id must return a response")
}

fn call_tool(server: &mut Server, id: u64, name: &str, arguments: Value) -> Value {
    let resp = call(server, id, "tools/call", json!({ "name": name, "arguments": arguments }));
    assert!(resp.get("error").is_none(), "unexpected JSON-RPC error: {resp}");
    let result = resp.get("result").expect("missing result");
    assert_eq!(result["isError"], json!(false), "tool {name} failed: {result}");
    result["structuredContent"].clone()
}

#[test]
fn mcp_handshake_and_tool_listing() {
    let mut server = Server::new(Config::default());

    let init = call(
        &mut server,
        1,
        "initialize",
        json!({ "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "test", "version": "0.1" } }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "unkernel-mcp");

    // Notification returns no response.
    let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    assert!(server.handle_line(&notif.to_string()).is_none());

    let ping = call(&mut server, 2, "ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    let tools = call(&mut server, 3, "tools/list", json!({}));
    let names: Vec<&str> =
        tools["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"exec"));
    assert!(names.contains(&"session_create"));
    assert!(names.contains(&"session_exec"));
    assert!(names.contains(&"session_snapshot"));
    assert!(names.contains(&"session_restore"));
    assert!(names.contains(&"read_file"));
    assert!(names.contains(&"write_file"));
    assert!(names.contains(&"list_files"));
}

#[test]
fn exec_one_shot_via_stdio() {
    let input = format!(
        "{}\n{}\n",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "exec",
                "arguments": {
                    "command": "echo \"hello $WHO\" && echo warn >&2 && uname -m",
                    "env": { "WHO": "agent" }
                }
            }
        })
    );

    let mut out = Vec::new();
    run_stdio(Config::default(), Cursor::new(input.as_bytes()), &mut out).unwrap();
    let lines: Vec<Value> =
        String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2);

    let exec_res = &lines[1]["result"]["structuredContent"];
    assert_eq!(exec_res["exit_code"], 0);
    assert_eq!(exec_res["stdout"], "hello agent\naarch64\n");
    assert_eq!(exec_res["stderr"], "warn\n");
}

#[test]
fn stateful_session_files_and_snapshot_restore() {
    let mut server = Server::new(Config::default());

    let created = call_tool(&mut server, 1, "session_create", json!({}));
    let sess = created["session_id"].as_str().unwrap().to_string();

    // State (cwd, env, files) persists across session_exec calls.
    let r1 = call_tool(
        &mut server,
        2,
        "session_exec",
        json!({ "session_id": sess, "command": "mkdir -p /tmp/work && cd /tmp/work && export FOO=bar" }),
    );
    assert_eq!(r1["exit_code"], 0);

    call_tool(
        &mut server,
        3,
        "write_file",
        json!({ "session_id": sess, "path": "/tmp/work/note.txt", "content": "v1\nline2\n" }),
    );
    let read =
        call_tool(&mut server, 4, "read_file", json!({ "session_id": sess, "path": "/tmp/work/note.txt" }));
    assert_eq!(read["content"], "v1\nline2\n");

    let listing = call_tool(&mut server, 5, "list_files", json!({ "session_id": sess, "path": "/tmp/work" }));
    assert!(listing["listing"].as_str().unwrap().contains("note.txt"));

    // Snapshot while idle, mutate original, then restore and verify isolation.
    let snap = call_tool(&mut server, 6, "session_snapshot", json!({ "session_id": sess }));
    let snap_id = snap["snapshot_id"].as_str().unwrap().to_string();

    call_tool(
        &mut server,
        7,
        "write_file",
        json!({ "session_id": sess, "path": "/tmp/work/note.txt", "content": "mutated" }),
    );

    let restored = call_tool(&mut server, 8, "session_restore", json!({ "snapshot_id": snap_id }));
    let sess2 = restored["session_id"].as_str().unwrap().to_string();

    let r2 = call_tool(
        &mut server,
        9,
        "session_exec",
        json!({ "session_id": sess2, "command": "pwd && printf '%s:%s' \"$FOO\" \"$(cat /tmp/work/note.txt)\"" }),
    );
    assert_eq!(r2["exit_code"], 0);
    assert_eq!(r2["stdout"], "/tmp/work\nbar:v1\nline2");

    // Original still sees mutated value.
    let orig_read =
        call_tool(&mut server, 10, "read_file", json!({ "session_id": sess, "path": "/tmp/work/note.txt" }));
    assert_eq!(orig_read["content"], "mutated");

    let list = call_tool(&mut server, 11, "session_list", json!({}));
    assert_eq!(list["sessions"].as_array().unwrap().len(), 2);

    call_tool(&mut server, 12, "session_close", json!({ "session_id": sess }));
    call_tool(&mut server, 13, "session_close", json!({ "session_id": sess2 }));
}

#[test]
fn host_mount_read_only_and_writable() {
    let base = std::env::temp_dir().join(format!("unkernel-mcp-test-{}", std::process::id()));
    let ro_dir = base.join("ro");
    let rw_dir = base.join("rw");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::create_dir_all(&rw_dir).unwrap();
    std::fs::write(ro_dir.join("hello.txt"), "from-host\n").unwrap();

    let cfg = Config {
        mounts: vec![
            MountSpec { host: ro_dir.clone(), guest: "/in".into(), writable: false },
            MountSpec { host: rw_dir.clone(), guest: "/out".into(), writable: true },
        ],
        ..Config::default()
    };

    let mut server = Server::new(cfg);
    let res = call_tool(
        &mut server,
        1,
        "exec",
        json!({ "command": "cat /in/hello.txt && echo written > /out/result.txt && ! touch /in/fail 2>/dev/null" }),
    );
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["stdout"], "from-host\n");
    assert_eq!(std::fs::read_to_string(rw_dir.join("result.txt")).unwrap(), "written\n");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn session_exec_timeout_does_not_hang() {
    let mut server = Server::new(Config::default());
    let sess =
        call_tool(&mut server, 1, "session_create", json!({}))["session_id"].as_str().unwrap().to_string();

    let resp = call(
        &mut server,
        2,
        "tools/call",
        json!({
            "name": "session_exec",
            "arguments": { "session_id": sess, "command": "sleep 30", "timeout_ms": 300 }
        }),
    );
    assert_eq!(resp["result"]["isError"], json!(true));
    assert!(resp["result"]["content"][0]["text"].as_str().unwrap().contains("timed out"));

    // Timed-out session should have been cleaned up.
    let list = call_tool(&mut server, 3, "session_list", json!({}));
    assert!(list["sessions"].as_array().unwrap().is_empty());
}
