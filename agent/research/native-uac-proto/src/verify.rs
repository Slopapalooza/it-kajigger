//! P2: what the broker can prove about the process at the other end of a connection, through documented
//! APIs only, and the rule it applies ("is this Windows' own consent process?").
//!
//! Everything here comes from the kernel or from the file on disk, never from the client's message: the client
//! process ID (`GetNamedPipeClientProcessId`), its main image path, its token (by impersonating the client at
//! identification level), and the Authenticode signature of that image (embedded or catalog).

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;

use serde_json::{json, Value};
use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Security::{RevertToSelf, TOKEN_QUERY};
use windows::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeClientSessionId, ImpersonateNamedPipeClient,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use crate::facts::{self, Owned};

const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const LOCAL_SYSTEM: &str = "S-1-5-18";
const SYSTEM_INTEGRITY: u32 = 0x4000;
const EXPECTED_SIGNER: &str = "Microsoft Windows";

/// `%SystemRoot%\System32\consent.exe` on this machine.
pub fn consent_path() -> String {
    let mut buf = [0u16; 260];
    // SAFETY: valid buffer.
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    format!(r"{}\consent.exe", String::from_utf16_lossy(&buf[..n.min(buf.len())]))
}

/// The leaf signer's display name of a valid Authenticode signature on `path`, and where it was found.
pub fn signer_of(path: &str) -> Result<(String, &'static str), String> {
    let wpath = HSTRING::from(path);
    let mut fi = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wpath.as_ptr()),
        ..Default::default()
    };
    let mut wd = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut fi },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let r = trust(&mut wd);
    if r == 0 {
        let s = signer(&wd);
        close(&mut wd);
        return s
            .map(|s| (s, "embedded"))
            .ok_or_else(|| "valid signature without a readable signer".into());
    }
    close(&mut wd);
    if r != TRUST_E_NOSIGNATURE {
        return Err(format!("embedded signature invalid: 0x{:08x}", r as u32));
    }
    let mut last = String::from("no catalog");
    for alg in [w!("SHA256"), w!("SHA1")] {
        match catalog_signer(path, alg) {
            Ok(s) => return Ok((s, "catalog")),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn trust(wd: &mut WINTRUST_DATA) -> i32 {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `wd` and everything it points at outlive the call.
    unsafe { WinVerifyTrust(HWND::default(), &mut action, wd as *mut WINTRUST_DATA as *mut c_void) }
}

fn close(wd: &mut WINTRUST_DATA) {
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = trust(wd);
}

fn signer(wd: &WINTRUST_DATA) -> Option<String> {
    // SAFETY: state data from a successful verify, read before it is closed.
    unsafe {
        let pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
        if pd.is_null() {
            return None;
        }
        let sg = WTHelperGetProvSignerFromChain(pd, 0, false, 0);
        if sg.is_null() {
            return None;
        }
        let pc = WTHelperGetProvCertFromChain(sg, 0);
        if pc.is_null() || (*pc).pCert.is_null() {
            return None;
        }
        let cert = (*pc).pCert;
        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) as usize;
        let mut buf = vec![0u16; n.max(1)];
        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf)) as usize;
        Some(String::from_utf16_lossy(&buf[..n.saturating_sub(1)]))
    }
}

fn catalog_signer(path: &str, alg: PCWSTR) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("open: {e}"))?;
    let fh = HANDLE(file.as_raw_handle());
    let mut admin = 0isize;
    // SAFETY: valid out pointer and algorithm name.
    unsafe { CryptCATAdminAcquireContext2(&mut admin, None, alg, None, None) }
        .map_err(|e| format!("catalog admin: {e}"))?;
    let result = (|| {
        let mut len = 0u32;
        // SAFETY: size query.
        let _ = unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, fh, &mut len, None, None) };
        if len == 0 || len > 64 {
            return Err("hash size".to_string());
        }
        let mut hash = vec![0u8; len as usize];
        // SAFETY: buffer of `len` bytes.
        unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, fh, &mut len, Some(hash.as_mut_ptr()), None) }
            .map_err(|e| format!("hash: {e}"))?;
        // SAFETY: valid admin context and hash.
        let cat = unsafe { CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None) };
        if cat == 0 {
            return Err("not in any installed catalog".into());
        }
        let r = (|| {
            let mut ci = CATALOG_INFO {
                cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                ..Default::default()
            };
            // SAFETY: valid catalog context and out structure.
            unsafe { CryptCATCatalogInfoFromContext(cat, &mut ci, 0) }.map_err(|e| format!("catalog info: {e}"))?;
            let tag = HSTRING::from(hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
            let wpath = HSTRING::from(path);
            let mut wci = WINTRUST_CATALOG_INFO {
                cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(ci.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                hMemberFile: fh,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: len,
                hCatAdmin: admin,
                ..Default::default()
            };
            let mut wd = WINTRUST_DATA {
                cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_CATALOG,
                Anonymous: WINTRUST_DATA_0 { pCatalog: &mut wci },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                ..Default::default()
            };
            let r = trust(&mut wd);
            let s = if r == 0 { signer(&wd) } else { None };
            close(&mut wd);
            if r != 0 {
                return Err(format!("catalog signature invalid: 0x{:08x}", r as u32));
            }
            s.ok_or_else(|| "catalog signature without a readable signer".to_string())
        })();
        // SAFETY: releases the catalog context from the enumeration above.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(admin, cat, 0) };
        r
    })();
    // SAFETY: releases the admin context acquired above.
    let _ = unsafe { CryptCATAdminReleaseContext(admin, 0) };
    result
}


/// The process ID of the Application Information service (`Appinfo`), which starts consent.exe for every elevation.
pub fn appinfo_pid() -> Option<u32> {
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };
    // SAFETY: plain calls; both handles are closed below.
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT).ok()?;
        let svc = OpenServiceW(scm, w!("Appinfo"), SERVICE_QUERY_STATUS);
        let r = svc.as_ref().ok().and_then(|s| {
            let mut st = SERVICE_STATUS_PROCESS::default();
            let mut need = 0u32;
            let buf = std::slice::from_raw_parts_mut(
                &mut st as *mut SERVICE_STATUS_PROCESS as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            );
            QueryServiceStatusEx(*s, SC_STATUS_PROCESS_INFO, Some(buf), &mut need).ok()?;
            Some(st.dwProcessId).filter(|p| *p != 0)
        });
        if let Ok(s) = svc {
            let _ = CloseServiceHandle(s);
        }
        let _ = CloseServiceHandle(scm);
        r
    }
}

/// What the broker established about one connection's client.
pub struct Verdict {
    pub trusted: bool,
    pub reasons: Vec<String>,
    pub facts: Value,
    pub pid: u32,
    /// Creation time of the client process (100 ns since 1601).
    pub created: Option<u64>,
    /// The client process's token session.
    pub session: Option<u32>,
    /// The client process, opened for `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`; the broker keeps it for the
    /// attempt's whole life so the process ID cannot be reused meanwhile and its exit is seen at once.
    pub process: Option<Owned>,
}

/// Checks the process at the other end of `pipe`. Must be called after at least one read from the pipe (Windows lets
/// a server impersonate its client only then).
pub fn check_client(pipe: HANDLE) -> Verdict {
    let mut reasons = Vec::new();
    let mut pid = 0u32;
    let mut pipe_session = u32::MAX;
    // SAFETY: valid pipe handle and out pointers.
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) }.is_err() {
        return Verdict {
            trusted: false,
            reasons: vec!["client process ID unavailable".into()],
            facts: json!({}),
            pid: 0,
            created: None,
            session: None,
            process: None,
        };
    }
    // SAFETY: as above.
    let _ = unsafe { GetNamedPipeClientSessionId(pipe, &mut pipe_session) };

    // Holding the process handle for the whole check keeps its ID from being reused meanwhile.
    // SAFETY: plain call; the handle is closed by `Owned`.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, false, pid) }
        .ok()
        .map(Owned);
    let image = process.as_ref().and_then(|p| facts::image_path(p.0));
    let created = process.as_ref().and_then(|p| facts::creation_time(p.0));
    if process.is_none() {
        reasons.push(format!("cannot open client process {pid}"));
    }

    // The client's token, as the pipe delivered it (identification level).
    let (mut user, mut integrity, mut token_session, mut elevation) = (None, None, None, None);
    // SAFETY: valid pipe handle; the impersonation is reverted right below on every path.
    if unsafe { ImpersonateNamedPipeClient(pipe) }.is_ok() {
        let mut tok = HANDLE::default();
        // SAFETY: this thread's impersonation token, opened as the server itself.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut tok) }.is_ok() {
            let tok = Owned(tok);
            user = facts::token_user_sid(tok.0);
            integrity = facts::token_integrity(tok.0);
            token_session = facts::token_session(tok.0);
            elevation = facts::token_elevation_type(tok.0);
        }
        // SAFETY: ends the impersonation started above. A server that cannot revert must not go on.
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    } else {
        reasons.push("cannot impersonate the client".into());
    }

    let expected_image = consent_path();
    let signature = image.as_deref().map(signer_of);
    let parent = facts::parent_of(pid);
    let appinfo = appinfo_pid();
    // The parent must be the Application Information service's process, started before the client.
    let parent_created = parent.as_ref().and_then(|(p, _)| {
        // SAFETY: plain call; the handle is closed by `Owned`.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *p) }.ok().map(Owned)?;
        facts::creation_time(h.0)
    });

    // The decision. Each rule is something a process the standard user starts cannot meet.
    match &image {
        Some(p) if p.eq_ignore_ascii_case(&expected_image) => {}
        Some(p) => reasons.push(format!("image is {p}, not {expected_image}")),
        None => reasons.push("image path unavailable".into()),
    }
    if user.as_deref() != Some(LOCAL_SYSTEM) {
        reasons.push(format!(
            "token user is {}, not LocalSystem",
            user.as_deref().unwrap_or("unknown")
        ));
    }
    if integrity.unwrap_or(0) < SYSTEM_INTEGRITY {
        reasons.push(format!(
            "integrity is {}, not system",
            integrity.map(facts::integrity_name).unwrap_or("unknown")
        ));
    }
    match (token_session, pipe_session) {
        (Some(t), p) if t == p && t != 0 => {}
        (t, p) => reasons.push(format!("session mismatch or session 0 (token {t:?}, pipe {p})")),
    }
    match &signature {
        Some(Ok((s, _))) if s == EXPECTED_SIGNER => {}
        Some(Ok((s, _))) => reasons.push(format!("signed by {s}, not {EXPECTED_SIGNER}")),
        Some(Err(e)) => reasons.push(format!("signature: {e}")),
        None => {}
    }
    match (parent.as_ref().map(|(p, _)| *p), appinfo) {
        (Some(p), Some(a)) if p == a => {
            if !matches!((parent_created, created), (Some(pc), Some(c)) if pc < c) {
                reasons.push("parent process ID reused (parent started after the client)".into());
            }
        }
        (p, a) => reasons.push(format!("parent is {p:?}, not the Application Information service ({a:?})")),
    }
    // Same process from start to end of the check.
    let mut pid_after = 0u32;
    // SAFETY: as above.
    let _ = unsafe { GetNamedPipeClientProcessId(pipe, &mut pid_after) };
    let created_after = process.as_ref().and_then(|p| facts::creation_time(p.0));
    if pid_after != pid || created_after != created {
        reasons.push("client process changed during the check".into());
    }

    let facts = json!({
        "client_pid": pid,
        "pipe_session": pipe_session,
        "image": image,
        "expected_image": expected_image,
        "token_user": user,
        "token_integrity": integrity.map(facts::integrity_name),
        "token_session": token_session,
        "token_elevation_type": elevation,
        "signature": signature.map(|r| match r {
            Ok((s, how)) => json!({ "valid": true, "signer": s, "found_in": how }),
            Err(e) => json!({ "valid": false, "error": e }),
        }),
        "parent": parent.map(|(p, n)| json!({ "pid": p, "exe": n })),
        "appinfo_pid": appinfo,
    });
    Verdict {
        trusted: reasons.is_empty(),
        reasons,
        facts,
        pid,
        created,
        session: token_session,
        process,
    }
}
