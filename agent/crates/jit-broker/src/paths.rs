//! Where the module keeps its programs and data (contract section 2).

use std::path::{Path, PathBuf};

use kajigger_jit_common::consts;

#[derive(Debug, Clone)]
pub struct Paths {
    /// `%ProgramFiles%\ITKJ\JIT`
    pub program: PathBuf,
    /// `%ProgramData%\ITKJ\JIT`
    pub data: PathBuf,
    pub journal: PathBuf,
    pub outbox: PathBuf,
    pub staging: PathBuf,
    pub logs: PathBuf,
}

impl Paths {
    pub fn new(program: PathBuf, data: PathBuf) -> Paths {
        Paths {
            journal: data.join("journal"),
            outbox: data.join("outbox"),
            staging: data.join("staging"),
            logs: data.join("logs"),
            program,
            data,
        }
    }

    /// The installed locations, from the registry and the known-folder API (never from the environment).
    #[cfg(windows)]
    pub fn system() -> Paths {
        let program = crate::sys::fs::program_files_dir().join(consts::PROGRAM_DIR);
        let data = crate::sys::fs::program_data_dir().join(consts::DATA_DIR);
        Paths::new(program, data)
    }

    pub fn broker_exe(&self) -> PathBuf {
        self.program.join(consts::BROKER_EXE)
    }

    pub fn ui_exe(&self) -> PathBuf {
        self.program.join(consts::UI_EXE)
    }

    /// The UI's icon as a file, for its notification app ID.
    pub fn ui_icon(&self) -> PathBuf {
        self.program.join(consts::UI_ICON)
    }

    pub fn credprov_dll(&self) -> PathBuf {
        self.program.join(consts::CREDPROV_DLL)
    }

    /// The elevation provider (contract 2; present from module version 0.1.26).
    pub fn elevprov_dll(&self) -> PathBuf {
        self.program.join(consts::ELEVPROV_DLL)
    }

    /// The broker key (DPAPI machine scope, SYSTEM-only ACL; D3).
    pub fn key_file(&self) -> PathBuf {
        self.data.join("broker-key.bin")
    }

    pub fn pins_file(&self) -> PathBuf {
        self.data.join("pins.json")
    }

    /// The signed policy as received.
    pub fn policy_file(&self) -> PathBuf {
        self.data.join("policy.json")
    }

    /// Small mutable state: device ID, server URL, key status.
    pub fn state_file(&self) -> PathBuf {
        self.data.join("state.json")
    }

    /// Written by the supervisor every few seconds; the broker refuses login grants while it is stale.
    pub fn supervisor_heartbeat(&self) -> PathBuf {
        self.data.join("supervisor.alive")
    }

    /// Held by the broker for its whole life: one broker writes the journal.
    pub fn writer_lock(&self) -> PathBuf {
        self.journal.join("broker.lock")
    }

    /// Held by whoever closes an account (broker, supervisor, sweep), one at a time.
    pub fn cleanup_lock(&self) -> PathBuf {
        self.journal.join("cleanup.lock")
    }

    /// Written by `install`, `prepare-update`, and `uninstall` (running as SYSTEM or an administrator) to tell the
    /// broker to stop taking work (`drain`), to end every lease (`end_all`), or to retire its key (`retire`). Only
    /// SYSTEM and Administrators can write in the data folder, so unlike a service control no user can send it.
    pub fn control_file(&self) -> PathBuf {
        self.data.join("control.json")
    }

    /// The answer to `retire` (contract 4.1): `{"seq": n, "accepted": bool}`, written by the broker once the server
    /// acknowledged its `retire` envelope and read by `uninstall`. Every broker start removes an earlier one.
    pub fn retired_file(&self) -> PathBuf {
        self.data.join("retired.json")
    }

    pub fn all_private_dirs(&self) -> [&Path; 5] {
        [&self.data, &self.journal, &self.outbox, &self.staging, &self.logs]
    }
}
