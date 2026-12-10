//! Starts a process as LocalSystem in a chosen Windows session and desktop: a copy of this process's own SYSTEM
//! token with the session ID set (`DuplicateTokenEx`, `SetTokenInformation(TokenSessionId)`,
//! `CreateProcessAsUserW`). Used by the broker for the observer (plan S2.5 starting point) and by the lab to put its
//! hand on the secure desktop.

use itkj_native_uac_proto::facts::Owned;
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{HANDLE, LUID, WAIT_OBJECT_0};
use windows::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, LookupPrivilegeValueW, SecurityImpersonation, SetTokenInformation,
    TokenPrimary, TokenSessionId, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ALL_ACCESS,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
};

fn enable_privilege(name: &str) {
    let mut tok = HANDLE::default();
    // SAFETY: own process token; closed by `Owned`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut tok) }.is_err() {
        return;
    }
    let tok = Owned(tok);
    let mut luid = LUID::default();
    // SAFETY: valid name and out pointer.
    if unsafe { LookupPrivilegeValueW(None, &HSTRING::from(name), &mut luid) }.is_err() {
        return;
    }
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
    };
    // SAFETY: valid token and structure.
    let _ = unsafe { AdjustTokenPrivileges(tok.0, false, Some(&tp), 0, None, None) };
}

/// A running child: its process handle, ID and start time.
pub struct Child {
    pub process: Owned,
    pub pid: u32,
}

impl Child {
    /// Waits up to `ms`; on timeout ends the child. Returns the exit code, or `None` when it was ended.
    pub fn wait(&self, ms: u32) -> Option<u32> {
        // SAFETY: valid process handle.
        if unsafe { WaitForSingleObject(self.process.0, ms) } != WAIT_OBJECT_0 {
            // SAFETY: as above.
            let _ = unsafe { TerminateProcess(self.process.0, 1) };
            return None;
        }
        let mut code = 0u32;
        // SAFETY: as above.
        unsafe { GetExitCodeProcess(self.process.0, &mut code) }.ok()?;
        Some(code)
    }
}

/// Starts `command_line` as LocalSystem in `session` on `desktop` (for example `WinSta0\Winlogon`).
pub fn as_system(session: u32, desktop: &str, command_line: &str) -> Result<Child, String> {
    enable_privilege("SeTcbPrivilege");
    enable_privilege("SeAssignPrimaryTokenPrivilege");
    enable_privilege("SeIncreaseQuotaPrivilege");
    let mut own = HANDLE::default();
    // SAFETY: own process token; closed by `Owned`.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) }.map_err(|e| format!("OpenProcessToken: {e}"))?;
    let own = Owned(own);
    let mut dup = HANDLE::default();
    // SAFETY: valid token and out pointer.
    unsafe { DuplicateTokenEx(own.0, TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary, &mut dup) }
        .map_err(|e| format!("DuplicateTokenEx: {e}"))?;
    let dup = Owned(dup);
    let s = session;
    // SAFETY: valid token and a 4-byte session ID.
    unsafe { SetTokenInformation(dup.0, TokenSessionId, &s as *const u32 as *const _, 4) }
        .map_err(|e| format!("SetTokenInformation: {e}"))?;
    let mut desk: Vec<u16> = desktop.encode_utf16().chain([0]).collect();
    let mut cmd: Vec<u16> = command_line.encode_utf16().chain([0]).collect();
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desk.as_mut_ptr()),
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: valid token, mutable command line buffer and structures.
    unsafe {
        CreateProcessAsUserW(
            Some(dup.0),
            None,
            Some(PWSTR(cmd.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            None,
            None,
            &si,
            &mut pi,
        )
    }
    .map_err(|e| format!("CreateProcessAsUserW: {e}"))?;
    let _thread = Owned(pi.hThread);
    Ok(Child { process: Owned(pi.hProcess), pid: pi.dwProcessId })
}
