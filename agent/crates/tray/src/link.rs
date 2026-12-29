//! The tray's end of the tray link (protocol section 7.1): a thread that connects to the service's pipe while the
//! policy shows the tray, says hello, and answers the service's questions about this user's own printers.
//!
//! The pipe must belong to SYSTEM (its owner), which is what the service makes it: a program a user started could
//! otherwise take the pipe's name first and ask every other user's tray about their printers. A pipe owned by the
//! tray's own user is accepted too (an agent run by hand for development), since that user can read their own
//! printers anyway. The pipe is opened for identification only: the service learns who the tray runs as but cannot
//! act as the user.

#![cfg(windows)]

use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kajigger_common::traylink::{
    decode, read_frame, write_frame, AgentToTray, PrintersAnswer, TrayToAgent, CLIENT_ACCESS, FEATURE_DEFAULT_PRINTER,
    FEATURE_DRIVES, FEATURE_IDLE, FEATURE_PRINTERS, FEATURE_SETTINGS, FEATURE_WALLPAPER, PIPE_NAME, SERVICE_OWNER_SID,
};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// How long to wait before trying again when the service is not there or the connection ended.
const RETRY: Duration = Duration::from_secs(10);
/// How often to look whether the policy shows the tray again.
const IDLE: Duration = Duration::from_secs(5);

static ENABLED: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);

/// The policy shows the tray (`tray_enabled` of the tray status): only then does the tray answer the service.
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// Starts the link thread, once.
pub fn start() {
    if STARTED.swap(true, Ordering::Relaxed) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("tray-link".to_string())
        .spawn(|| loop {
            if !ENABLED.load(Ordering::Relaxed) {
                std::thread::sleep(IDLE);
                continue;
            }
            // Errors only mean "try again later": the service is stopped, restarting, or from before the tray link.
            let _ = session(PIPE_NAME);
            std::thread::sleep(RETRY);
        });
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = null_mut();
    // SAFETY: `sid` is valid for the call; `text` receives a LocalAlloc string freed below.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0usize;
        while *text.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as _);
        Ok(s)
    }
}

/// The SID of the user this process runs as.
fn own_sid() -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess is a pseudo handle; `token` is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u64; 64];
    let mut needed = 0u32;
    // SAFETY: the buffer is 512 bytes and aligned for TOKEN_USER, which with its SID fits easily.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut _,
            (buffer.len() * 8) as u32,
            &mut needed,
        )
    };
    let error = io::Error::last_os_error();
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(error);
    }
    // SAFETY: the buffer holds a TOKEN_USER whose SID points into the same buffer.
    sid_text(unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid })
}

/// The owner of the pipe the handle is open on.
fn pipe_owner(handle: HANDLE) -> io::Result<String> {
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle is open with READ_CONTROL; `sd` receives a LocalAlloc descriptor that `owner` points into.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let sid = sid_text(owner);
    // SAFETY: allocated by GetSecurityInfo.
    unsafe { LocalFree(sd) };
    sid
}

/// Whether a pipe with this owner may be talked to by the tray of `me`.
pub fn trusted_owner(owner: &str, me: &str) -> bool {
    owner == SERVICE_OWNER_SID || owner == me
}

/// Opens the service's pipe, at identification level, and checks who serves it.
fn connect(name: &str) -> io::Result<File> {
    let w = wide(name);
    // SAFETY: plain call; the handle is owned by the File below.
    let handle = unsafe {
        CreateFileW(
            w.as_ptr(),
            CLIENT_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle we own, closed when the File is dropped.
    let pipe = unsafe { File::from_raw_handle(handle as _) };
    let owner = pipe_owner(handle)?;
    let me = own_sid()?;
    if !trusted_owner(&owner, &me) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the tray link pipe belongs to {owner}, not to the service"),
        ));
    }
    Ok(pipe)
}

/// Sets the desktop wallpaper the user's own registry names (protocol section 16.11). The path is read here, in the
/// user's session, never taken from the link.
fn set_wallpaper_from_registry() {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SPI_SETDESKWALLPAPER,
    };
    let key = wide("Control Panel\\Desktop");
    let name = wide("Wallpaper");
    let mut buf = vec![0u16; 1024];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: the buffer is `bytes` long; the strings are NUL-terminated and live until the call returns.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 || buf[0] == 0 {
        return;
    }
    // SAFETY: `buf` holds a NUL-terminated path; Windows copies it.
    unsafe {
        SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, buf.as_mut_ptr().cast(), SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
    }
}

/// Tells the windows of this session that settings changed (protocol section 16.35): first with `TraySettings`, which
/// the taskbar reads, then with no parameter. Each window gets at most 2 seconds, and hung ones are skipped.
fn broadcast_settings_change() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };
    let tray_settings = wide("TraySettings");
    for lparam in [tray_settings.as_ptr() as isize, 0] {
        let mut result = 0usize;
        // SAFETY: a broadcast with a NUL-terminated string (or nothing) that lives until the call returns.
        unsafe {
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, lparam, SMTO_ABORTIFHUNG, 2000, &mut result);
        }
    }
}

/// One connection: hello, then a request and its answer at a time, until either side hangs up.
pub fn session(name: &str) -> io::Result<()> {
    let mut pipe = connect(name)?;
    write_frame(
        &mut pipe,
        &TrayToAgent::Hello {
            version: kajigger_common::AGENT_VERSION.to_string(),
            features: vec![
                FEATURE_PRINTERS.to_string(),
                FEATURE_SETTINGS.to_string(),
                FEATURE_WALLPAPER.to_string(),
                FEATURE_DRIVES.to_string(),
                FEATURE_DEFAULT_PRINTER.to_string(),
                FEATURE_IDLE.to_string(),
            ],
        },
    )?;
    loop {
        let body = read_frame(&mut pipe)?;
        let request = match decode::<AgentToTray>(&body) {
            Ok(AgentToTray::PrintersRequest(r)) => r,
            Ok(AgentToTray::SettingsChanged { wallpaper }) => {
                if ENABLED.load(Ordering::Relaxed) {
                    // On a thread of its own: a hung window must not hold up the link.
                    std::thread::spawn(move || {
                        if wallpaper {
                            set_wallpaper_from_registry();
                        }
                        broadcast_settings_change();
                    });
                }
                continue;
            }
            Ok(AgentToTray::DrivesChanged(d)) => {
                let answer = if ENABLED.load(Ordering::Relaxed) {
                    crate::drives::drives_changed(&d)
                } else {
                    kajigger_common::traylink::DrivesResult { id: d.id, results: Vec::new() }
                };
                write_frame(&mut pipe, &TrayToAgent::DrivesResult(answer))?;
                continue;
            }
            Ok(AgentToTray::SetDefaultPrinter(p)) => {
                let result = if ENABLED.load(Ordering::Relaxed) {
                    crate::drives::set_default_printer(&p.printer)
                } else {
                    Err("the tray helper is turned off in this device's policy".to_string())
                };
                let answer = kajigger_common::traylink::DefaultPrinterResult {
                    id: p.id,
                    ok: result.is_ok(),
                    error: result.err(),
                };
                write_frame(&mut pipe, &TrayToAgent::DefaultPrinterResult(answer))?;
                continue;
            }
            Ok(AgentToTray::IdleRequest { id }) => {
                let idle_ms = if ENABLED.load(Ordering::Relaxed) { crate::idle::idle_ms() } else { None };
                write_frame(&mut pipe, &TrayToAgent::IdleResult { id, idle_ms })?;
                continue;
            }
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        };
        if !ENABLED.load(Ordering::Relaxed) {
            let off = PrintersAnswer::failed(request.id, "the tray helper is turned off in this device's policy");
            let _ = write_frame(&mut pipe, &TrayToAgent::PrintersAnswer(off));
            return Ok(());
        }
        let answer = crate::printers::answer(request);
        write_frame(&mut pipe, &TrayToAgent::PrintersAnswer(answer))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::traylink::{encode, AnswerStatus, ListResult, PrintersOp, PrintersRequest};
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    #[test]
    fn only_a_pipe_of_system_or_of_this_user_is_trusted() {
        let me = "S-1-5-21-1-1001";
        assert!(trusted_owner("S-1-5-18", me));
        assert!(trusted_owner(me, me));
        // Another user's program that took the name first, or the Administrators group.
        assert!(!trusted_owner("S-1-5-21-1-1002", me));
        assert!(!trusted_owner("S-1-5-32-544", me));
        assert!(!trusted_owner("", me));
    }

    /// A stand-in for the service: a pipe this test owns, which the tray accepts as its own user's.
    struct FakeService(HANDLE);

    impl FakeService {
        fn new(name: &str) -> FakeService {
            use windows_sys::Win32::Security::Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            };
            use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
            let w = wide(name);
            // The pipe names the test's user as its owner, with full access for that user alone. Default security
            // says the same for an ordinary account, but gives an elevated administrator's pipe to the
            // Administrators group, and the tray refuses that owner.
            let me = own_sid().expect("own sid");
            let sddl = wide(&format!("O:{me}D:P(A;;GA;;;{me})"));
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: `sd` receives a LocalAlloc descriptor, freed below once the pipe exists.
            let converted = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            };
            assert_ne!(converted, 0, "{}", io::Error::last_os_error());
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            // SAFETY: plain call; `attrs` and the descriptor it points to live until the call returns.
            let h = unsafe {
                CreateNamedPipeW(
                    w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    65536,
                    65536,
                    0,
                    &attrs,
                )
            };
            let error = io::Error::last_os_error();
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once.
            unsafe { LocalFree(sd) };
            assert_ne!(h, INVALID_HANDLE_VALUE, "{error}");
            FakeService(h)
        }

        fn accept(&self) {
            // SAFETY: a pipe handle we own.
            unsafe { ConnectNamedPipe(self.0, null_mut()) };
        }

        fn read(&self) -> Vec<u8> {
            let mut header = [0u8; 4];
            self.read_exact(&mut header);
            let mut body = vec![0u8; kajigger_common::traylink::body_len(header).unwrap()];
            self.read_exact(&mut body);
            body
        }

        fn read_exact(&self, buf: &mut [u8]) {
            let mut done = 0usize;
            while done < buf.len() {
                let mut n = 0u32;
                // SAFETY: the buffer slice is valid for `len - done` bytes.
                let ok = unsafe {
                    ReadFile(
                        self.0,
                        buf[done..].as_mut_ptr(),
                        (buf.len() - done) as u32,
                        &mut n,
                        null_mut(),
                    )
                };
                assert!(ok != 0 && n > 0, "read: {}", io::Error::last_os_error());
                done += n as usize;
            }
        }

        fn write(&self, bytes: &[u8]) {
            let mut n = 0u32;
            // SAFETY: the bytes are valid for the call.
            let ok = unsafe { WriteFile(self.0, bytes.as_ptr(), bytes.len() as u32, &mut n, null_mut()) };
            assert!(ok != 0 && n as usize == bytes.len());
        }
    }

    impl Drop for FakeService {
        fn drop(&mut self) {
            // SAFETY: closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    #[test]
    fn the_tray_says_hello_and_answers_the_service() {
        let name = format!(r"\\.\pipe\itkj-tray-link-test-{}", uuid::Uuid::new_v4().simple());
        let service = FakeService::new(&name);
        set_enabled(true);
        let tray = {
            let name = name.clone();
            std::thread::spawn(move || session(&name))
        };
        service.accept();
        match decode::<TrayToAgent>(&service.read()).expect("hello") {
            TrayToAgent::Hello { version, features } => {
                assert_eq!(version, kajigger_common::AGENT_VERSION);
                let want = [FEATURE_PRINTERS, FEATURE_SETTINGS, FEATURE_WALLPAPER, FEATURE_DRIVES, FEATURE_DEFAULT_PRINTER, FEATURE_IDLE];
                assert_eq!(features, want.map(str::to_string).to_vec());
            }
            other => panic!("{other:?}"),
        }
        let ask = |id: u64, request: PrintersOp| {
            service.write(&encode(&AgentToTray::PrintersRequest(PrintersRequest { id, request })).unwrap());
            match decode::<TrayToAgent>(&service.read()).expect("answer") {
                TrayToAgent::PrintersAnswer(a) => a,
                other => panic!("{other:?}"),
            }
        };
        let list = ask(1, PrintersOp::List);
        assert_eq!((list.id, list.status), (1, AnswerStatus::Ok));
        serde_json::from_value::<ListResult>(list.result).expect("a list");
        let refused = ask(
            2,
            PrintersOp::Jobs {
                printer: r"\\attacker.example\x".to_string(),
            },
        );
        assert_eq!((refused.id, refused.status), (2, AnswerStatus::Failed));
        // Stage 3 frames, with nothing this PC would act on: no plausible letter, and a printer not in the list.
        let drives = kajigger_common::traylink::DrivesChanged { id: 3, connect: vec!["1".into()], disconnect: Vec::new() };
        service.write(&encode(&AgentToTray::DrivesChanged(drives)).unwrap());
        match decode::<TrayToAgent>(&service.read()).expect("drives") {
            TrayToAgent::DrivesResult(r) => assert_eq!((r.id, r.results.len()), (3, 0)),
            other => panic!("{other:?}"),
        }
        let printer = kajigger_common::traylink::SetDefaultPrinter { id: 4, printer: r"\\nowhere.invalid\none".into() };
        service.write(&encode(&AgentToTray::SetDefaultPrinter(printer)).unwrap());
        match decode::<TrayToAgent>(&service.read()).expect("printer") {
            TrayToAgent::DefaultPrinterResult(r) => assert_eq!((r.id, r.ok), (4, false)),
            other => panic!("{other:?}"),
        }
        service.write(&encode(&AgentToTray::IdleRequest { id: 5 }).unwrap());
        match decode::<TrayToAgent>(&service.read()).expect("idle") {
            TrayToAgent::IdleResult { id, idle_ms } => assert!(id == 5 && idle_ms.is_some()),
            other => panic!("{other:?}"),
        }
        drop(service);
        assert!(
            tray.join().expect("thread").is_err(),
            "the session ends when the service hangs up"
        );
    }
}
