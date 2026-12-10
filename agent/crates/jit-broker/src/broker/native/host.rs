//! Reading the facts the consumer and scope checks need, on Windows (contract section 11.1). WS5a.
//!
//! Everything here reads; nothing changes the system. The pure checks are in [`super::consumer`].

use std::path::Path;
use std::time::Duration;

use windows_sys::Win32::Security::{TokenGroups, TOKEN_GROUPS};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSIsRemoteSession, WTSQuerySessionInformationW,
};

use super::consumer::{ParentFacts, Probe, ScopeFacts, SignerFacts, APPINFO_SERVICE};
use crate::evidence::win::{file_facts, open_without_waiting, NoWaitOpen};
use crate::sys::fs::{sid_to_string, token_information};
use crate::sys::pipe::{process_basics, ClientProcess};
use crate::sys::service::{self, SvcState};
use crate::wire::Requester;

/// How long the broker waits to open the client's image for its signature.
const SIGNATURE_OPEN_PATIENCE: Duration = Duration::from_secs(2);
/// `FILE_EXECUTE`: the image comparison refuses a file handle without it.
const FILE_EXECUTE: u32 = 0x0020;
/// `FILE_SHARE_READ`.
const FILE_SHARE_READ: u32 = 0x0001;
const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

/// The consumer facts of a held pipe client: its parent read now, the Application Information service's process,
/// and the signature of its image read from a handle the broker opened itself.
pub fn probe(client: &ClientProcess) -> Probe {
    let parent = client
        .parent_pid
        .and_then(|pid| process_basics(pid).ok())
        .map(|b| ParentFacts {
            pid: b.pid,
            created: b.created,
            image: b.image,
        });
    let appinfo_pid = match service::query(APPINFO_SERVICE) {
        (SvcState::Running, Some(pid)) => Some(pid),
        _ => None,
    };
    Probe {
        pid: client.pid,
        created: client.created,
        image: client.image.clone(),
        user_sid: client.user_sid.clone(),
        integrity_rid: client.integrity_rid,
        token_session: client.token_session_id,
        pipe_session: client.pipe_session_id,
        parent,
        appinfo_pid,
        signer: signer_of(client),
        pipe_client_pid: client.pipe_client_pid,
        connected_at: client.connected_at,
    }
}

/// The signature of the client's image, tied to the process (WS4 hand-over N2): the file at the image's path is held
/// so nobody can write, delete, or rename it; its signature is read where it lies directly in System32
/// (`evidence::system32_signature`, embedded or catalog); the file read must be the file held; and the file held must
/// be the very file the process was created from (`ClientProcess::image_is`). An image renamed after the start, or a
/// copy put under its old name, is `Unreadable`, which fails the consumer check.
pub fn signer_of(client: &ClientProcess) -> SignerFacts {
    match held_signature(&client.image) {
        Some((signer, held)) if client.image_is(&held) => signer,
        _ => SignerFacts::Unreadable,
    }
}

/// The signature of the file directly in System32 at `path`, with a handle that holds that same file (execute
/// access for the image comparison; read sharing only). `None` when the file cannot be held, is not a plain file
/// directly in System32, or another file was read.
fn held_signature(path: &Path) -> Option<(SignerFacts, std::fs::File)> {
    let hold = NoWaitOpen {
        access: FILE_EXECUTE,
        share: FILE_SHARE_READ,
        folders: false,
        as_itself: true,
        patience: SIGNATURE_OPEN_PATIENCE,
    };
    let held = open_without_waiting(path, hold).ok()?;
    let (signature, identity) = crate::evidence::system32_signature(path.to_str()?, &crate::sys::fs::system_dir())?;
    if file_facts(&held).ok()?.identity != identity {
        return None;
    }
    let signer = SignerFacts::Read {
        state: signature.state,
        subject: signature.subject,
    };
    Some((signer, held))
}

/// The signature of `path` as [`signer_of`] reads it, without the process comparison (for a test).
#[cfg(test)]
pub fn signer_at(path: &Path) -> SignerFacts {
    held_signature(path).map_or(SignerFacts::Unreadable, |(signer, _)| signer)
}

/// The certified scope's facts for a prompt in `session_id` whose provider reported `window`.
pub fn scope(session_id: u32, window: u64) -> ScopeFacts {
    // SAFETY: plain call.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    ScopeFacts {
        session_id,
        console_session: (console != u32::MAX).then_some(console),
        remote: is_remote(session_id),
        user_is_admin: user_is_admin(session_id),
        secure_desktop: crate::sys::reg::uac_prompts_on_secure_desktop(),
        window,
    }
}

/// `WTSIsRemoteSession` for `session_id`.
fn is_remote(session_id: u32) -> Option<bool> {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes = 0u32;
    // SAFETY: the out pointers are valid; the buffer is freed below with `WTSFreeMemory`.
    unsafe {
        if WTSQuerySessionInformationW(
            std::ptr::null_mut(),
            session_id,
            WTSIsRemoteSession,
            &mut buffer,
            &mut bytes,
        ) == 0
            || buffer.is_null()
        {
            return None;
        }
        let remote = (bytes >= 1).then(|| *(buffer as *const u8) != 0);
        WTSFreeMemory(buffer as *mut _);
        remote
    }
}

/// Whether the token of the user signed in to `session_id` lists Administrators in any state (enabled, or deny-only
/// as in a UAC-filtered token). `None` when it cannot be read.
fn user_is_admin(session_id: u32) -> Option<bool> {
    let token = crate::sys::sessions::user_token(session_id).ok()?;
    let buffer = token_information(token.raw(), TokenGroups).ok()?;
    // SAFETY: `buffer` holds a TOKEN_GROUPS with `GroupCount` entries whose SIDs point into the same buffer.
    unsafe {
        let groups = &*(buffer.as_ptr() as *const TOKEN_GROUPS);
        let entries = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        let mut admin = false;
        for g in entries {
            admin |= sid_to_string(g.Sid).ok()? == SID_ADMINISTRATORS;
        }
        Some(admin)
    }
}

/// The requester of a prompt: the user signed in to its session (`requester_basis: session_user`). `None` when
/// nobody is, or the session cannot be read.
pub fn requester(session_id: u32) -> Option<Requester> {
    let s = crate::sys::sessions::get(session_id)?;
    let sid = s.user_sid.filter(|sid| crate::util::is_sid(sid))?;
    let logon_id = s.logon_id.filter(|&l| l != 0)?;
    Some(Requester {
        name: s
            .user_name
            .map(|n| crate::util::clean_text_max(&n, 256))
            .unwrap_or_else(|| sid.clone()),
        sid,
        logon_id: crate::util::logon_id_text(logon_id),
        session_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read-only: the facts of this test process's own session can be read (the session user's token needs
    /// LocalSystem, so it may be `None` here).
    #[test]
    fn scope_facts_of_this_session_read() {
        let mut session = 0u32;
        // SAFETY: valid out pointer.
        unsafe {
            windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(std::process::id(), &mut session);
        }
        let facts = scope(session, 0);
        assert_eq!(facts.session_id, session);
        assert!(facts.remote.is_some());
        assert!(
            !super::super::consumer::scope_issues(&facts).is_empty(),
            "no window: never in scope"
        );
    }
}
