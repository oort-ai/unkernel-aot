//! Model Context Protocol (MCP) server for AI agent sandboxing powered by [`unkernel_aot`].
//!
//! Exposes isolated Linux execution, stateful sessions, snapshots, and file helpers
//! over JSON-RPC 2.0 (`stdio`).

pub mod config;
pub mod mcp;
pub mod sandbox;

pub use config::{Config, MountSpec, NetworkPolicy};
pub use mcp::{Server, run_stdio};
pub use sandbox::SandboxManager;
