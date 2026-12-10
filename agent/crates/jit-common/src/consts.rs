//! Names and locations fixed by the contract (`docs/jit-admin.md` sections 1 and 2).

/// The UI pipe (section 3.1): users connect here.
pub const PIPE_UI: &str = r"\\.\pipe\itkj-jit";
/// The logon pipe (section 3.2): only `LogonUI.exe` running as SYSTEM may use it.
pub const PIPE_LOGON: &str = r"\\.\pipe\itkj-jit-logon";
/// The agent pipe (section 3.3): only the agent service may use it.
pub const PIPE_AGENT: &str = r"\\.\pipe\itkj-jit-agent";
/// The elevation pipe (section 3.4): only a verified Windows consent process may use it.
pub const PIPE_ELEVATE: &str = r"\\.\pipe\itkj-jit-elevate";

/// Largest frame on the UI and logon pipes.
pub const MAX_FRAME_UI: usize = 64 * 1024;
/// Largest frame on the agent pipe.
pub const MAX_FRAME_AGENT: usize = 4 * 1024 * 1024;
/// Largest frame on the elevation pipe.
pub const MAX_FRAME_ELEVATE: usize = 16 * 1024;

/// Program folder, relative to `%ProgramFiles%`.
pub const PROGRAM_DIR: &str = r"ITKJ\JIT";
/// Data folder, relative to `%ProgramData%`.
pub const DATA_DIR: &str = r"ITKJ\JIT";

pub const BROKER_EXE: &str = "itkj-jit-broker.exe";
pub const UI_EXE: &str = "itkj-jit-ui.exe";
/// The UI's notification app ID (`SetCurrentProcessExplicitAppUserModelID`), registered by `install` under
/// `HKLM\SOFTWARE\Classes\AppUserModelId` with a display name and the icon file [`UI_ICON`].
pub const TOAST_APP_ID: &str = "ITKJ.JitAccess";
/// The UI's icon as a file next to the UI (written by `install`; notifications need a file, not a resource).
pub const UI_ICON: &str = "itkj-jit-ui.ico";
pub const CREDPROV_DLL: &str = "itkj_jit_credprov.dll";

pub const BROKER_SERVICE: &str = "ITKJJitBroker";
pub const BROKER_SERVICE_DISPLAY: &str = "ITKJ JIT Broker";
pub const SUPERVISOR_SERVICE: &str = "ITKJJitSupervisor";
pub const SUPERVISOR_SERVICE_DISPLAY: &str = "ITKJ JIT Supervisor";

/// Scheduled task folder and the periodic backstop task (section 2).
pub const TASK_FOLDER: &str = r"\ITKJ";
pub const BACKSTOP_TASK: &str = r"\ITKJ\JIT cleanup";
/// One-shot task per temporary-account lease: this prefix plus the lease ID.
pub const LEASE_TASK_PREFIX: &str = r"\ITKJ\JIT lease ";

/// The Credential Provider's CLSID (D20).
pub const CREDPROV_CLSID: &str = "{648cd6f3-87e8-46e0-837c-79732ec4e3b4}";

/// The elevation provider: a credential provider of its own, loaded only for the credential-dialog scenario and
/// offering its tile only inside `%SystemRoot%\System32\consent.exe` (D20, D27).
pub const ELEVPROV_DLL: &str = "itkj_jit_elevprov.dll";
pub const ELEVPROV_CLSID: &str = "{e88e057a-1439-488b-be14-c3708acfcdef}";
/// The Windows consent process: the only host the elevation provider shows a tile in, and the only client the
/// elevation pipe accepts, relative to `%SystemRoot%`.
pub const CONSENT_EXE_REL: &str = r"System32\consent.exe";
/// The broker's observer mode (`itkj-jit-broker.exe observe`, D27).
pub const OBSERVE_MODE: &str = "observe";

/// Context-menu verb key name (section 2).
pub const CONTEXT_VERB: &str = "ITKJJitRun";

/// Temporary account names: this prefix and 8 random lowercase hex characters (section 2).
pub const TEMP_ACCOUNT_PREFIX: &str = "itkjjit_";
/// Comment written on every temporary account, followed by the lease ID.
pub const TEMP_ACCOUNT_COMMENT: &str = "ITKJ JIT temporary account ";

/// The agent service's program, relative to `%ProgramFiles%` (section 3.3 caller check).
pub const AGENT_EXE_REL: &str = r"ITKJ\Endpoint Agent\itkj-agent.exe";
