//! Shared types for the IT-Kajigger endpoint agent and its tray helper.
//!
//! Everything that crosses a process boundary lives here: the wire protocol
//! (`docs/agent-protocol.md`), the policy document, the files the service and
//! the tray exchange, and the validation rules for untrusted strings.

pub mod configs;
pub mod files;
pub mod idle;
pub mod paths;
pub mod policy;
pub mod preview;
pub mod protocol;
pub mod secret;
pub mod spooler;
pub mod status_handoff;
pub mod timefmt;
pub mod traylink;
pub mod validate;

/// Version reported in `hello`, enrollment, and the tray's About window.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
