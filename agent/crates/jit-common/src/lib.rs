//! Shared pieces of the ITKJ JIT admin module (`docs/jit-admin.md`).
//!
//! Everything that crosses a process boundary on the endpoint lives here: pipe names and framing, the messages of
//! the UI, logon, agent, and elevation pipes, the names of contract 2's routes and record states, and the
//! signed-statement format shared with the server. The broker owns the
//! broker-to-server wire types (sections 4.3 to 6 of the contract) in its own crate; they are not needed elsewhere.

pub mod consts;
pub mod elevate;
pub mod frame;
pub mod link;
pub mod logon;
pub mod pipe;
pub mod signed;
pub mod states;
pub mod ui;

/// Version of the JIT module programs (the agent workspace version).
pub const JIT_VERSION: &str = env!("CARGO_PKG_VERSION");
