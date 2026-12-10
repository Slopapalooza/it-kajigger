//! In-process smoke test: loads the provider through `DllGetClassObject` and drives it the way LogonUI does,
//! against a fake broker installed through the `test-seam` feature (never enabled in release builds).
//!
//! Run with `cargo test -p kajigger-jit-credprov --features test-seam`.
#![cfg(all(windows, feature = "test-seam"))]

use std::cell::RefCell;
use std::ffi::c_void;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use itkj_jit_credprov::transport::Transport;
use itkj_jit_credprov::{seam, DllCanUnloadNow, DllGetClassObject};
use kajigger_jit_common::logon::{ChallengeState, Credential, LogonOp, LogonRequest, LogonResponse, Surface};
use windows::core::{implement, ComObject, Interface, Ref, Result, BOOL, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, E_NOTIMPL, HWND, NTSTATUS, S_OK};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::Security::Authentication::Identity::{KerbInteractiveLogon, KERB_INTERACTIVE_UNLOCK_LOGON};
use windows::Win32::System::Com::{CoTaskMemFree, IClassFactory};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetSystemMetrics, PeekMessageW, TranslateMessage, MSG, PM_REMOVE, SM_REMOTESESSION,
};

const CLSID: GUID = GUID::from_u128(0x648cd6f3_87e8_46e0_837c_79732ec4e3b4);
const PASSWORD: &str = "Tr0ub4dor-and-3-more";

static BEGINS: Mutex<Vec<(Surface, u32)>> = Mutex::new(Vec::new());

struct FakeBroker {
    polls: u32,
}

impl Transport for FakeBroker {
    fn call(&mut self, req: &LogonRequest) -> io::Result<LogonResponse> {
        let mut r = match &req.op {
            LogonOp::Begin { surface, session_id } => {
                BEGINS.lock().unwrap().push((*surface, *session_id));
                LogonResponse {
                    ok: true,
                    challenge_id: Some("c-1".into()),
                    qr_text: Some("https://rmm.example.com/jit/qr/c-1".into()),
                    match_code: Some("042117".into()),
                    expires_in_s: Some(60),
                    device_name: Some("PC-042".into()),
                    company_name: Some("Contoso".into()),
                    ..Default::default()
                }
            }
            LogonOp::Poll { .. } => {
                self.polls += 1;
                if self.polls < 2 {
                    LogonResponse {
                        ok: true,
                        state: Some(ChallengeState::Pending),
                        ..Default::default()
                    }
                } else {
                    LogonResponse {
                        ok: true,
                        state: Some(ChallengeState::Approved),
                        credential: Some(Credential {
                            username: "itkjjit_0a1b2c3d".into(),
                            domain: "PC-042".into(),
                            password: PASSWORD.into(),
                        }),
                        ..Default::default()
                    }
                }
            }
            LogonOp::Cancel { .. } => LogonResponse {
                ok: true,
                ..Default::default()
            },
        };
        r.id = req.id;
        Ok(r)
    }
}

fn fake_connect() -> io::Result<Box<dyn Transport>> {
    Ok(Box::new(FakeBroker { polls: 0 }))
}

#[implement(ICredentialProviderEvents)]
struct ProviderEvents {
    changed: RefCell<u32>,
}

impl ICredentialProviderEvents_Impl for ProviderEvents_Impl {
    fn CredentialsChanged(&self, ctx: usize) -> Result<()> {
        assert_eq!(ctx, 77);
        *self.changed.borrow_mut() += 1;
        Ok(())
    }
}

#[implement(ICredentialProviderCredentialEvents)]
struct CredEvents {
    strings: RefCell<Vec<(u32, String)>>,
    bitmaps: RefCell<u32>,
}

impl ICredentialProviderCredentialEvents_Impl for CredEvents_Impl {
    fn SetFieldState(
        &self,
        _: Ref<'_, ICredentialProviderCredential>,
        _: u32,
        _: CREDENTIAL_PROVIDER_FIELD_STATE,
    ) -> Result<()> {
        Ok(())
    }
    fn SetFieldInteractiveState(
        &self,
        _: Ref<'_, ICredentialProviderCredential>,
        _: u32,
        _: CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        Ok(())
    }
    fn SetFieldString(&self, c: Ref<'_, ICredentialProviderCredential>, fid: u32, psz: &PCWSTR) -> Result<()> {
        assert!(c.is_some());
        // SAFETY: a valid string for the duration of the call.
        let s = unsafe { psz.to_string() }.unwrap();
        self.strings.borrow_mut().push((fid, s));
        Ok(())
    }
    fn SetFieldCheckbox(&self, _: Ref<'_, ICredentialProviderCredential>, _: u32, _: BOOL, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
    fn SetFieldBitmap(&self, _: Ref<'_, ICredentialProviderCredential>, fid: u32, hbmp: HBITMAP) -> Result<()> {
        assert_eq!(fid, 0);
        assert!(!hbmp.is_invalid());
        *self.bitmaps.borrow_mut() += 1;
        Ok(())
    }
    fn SetFieldComboBoxSelectedItem(&self, _: Ref<'_, ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn DeleteFieldComboBoxItem(&self, _: Ref<'_, ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn AppendFieldComboBoxItem(&self, _: Ref<'_, ICredentialProviderCredential>, _: u32, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
    fn SetFieldSubmitButton(&self, _: Ref<'_, ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn OnCreatingWindow(&self) -> Result<HWND> {
        Ok(HWND::default())
    }
}

fn provider() -> ICredentialProvider {
    let mut factory: Option<IClassFactory> = None;
    // SAFETY: valid GUIDs and out pointer.
    let hr = unsafe { DllGetClassObject(&CLSID, &IClassFactory::IID, &mut factory as *mut _ as *mut *mut c_void) };
    assert_eq!(hr, S_OK);
    // SAFETY: a valid factory.
    unsafe {
        factory
            .unwrap()
            .CreateInstance::<Option<&windows::core::IUnknown>, ICredentialProvider>(None)
    }
    .unwrap()
}

fn pump_until(deadline: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        let mut msg = MSG::default();
        // SAFETY: standard message pump on this thread, which owns the provider's timer.
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn unknown_classes_and_unsupported_scenarios_are_refused() {
    let mut out: *mut c_void = std::ptr::null_mut();
    let other = GUID::from_u128(0x1);
    // SAFETY: valid pointers.
    let hr = unsafe { DllGetClassObject(&other, &IClassFactory::IID, &mut out) };
    assert_eq!(hr, CLASS_E_CLASSNOTAVAILABLE);
    assert!(out.is_null());

    for cpus in [CPUS_CREDUI, CPUS_CHANGE_PASSWORD, CPUS_PLAP, CPUS_INVALID] {
        let p = provider();
        // SAFETY: valid provider.
        let e = unsafe { p.SetUsageScenario(cpus, 0) }.unwrap_err();
        assert_eq!(e.code(), E_NOTIMPL);
    }
}

#[test]
fn logon_flow_from_qr_to_serialization() {
    // SAFETY: no arguments.
    if unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0 {
        // Production hides the tile in remote sessions; the seam lifts that so this test runs over Remote Desktop.
        seam::allow_remote_session(true);
    }
    seam::set(Some(fake_connect));
    let p = provider();
    // SAFETY: every call below uses the provider exactly as LogonUI would, on one thread.
    unsafe {
        p.SetUsageScenario(CPUS_LOGON, 0).unwrap();
        let pev_obj = ComObject::new(ProviderEvents {
            changed: RefCell::new(0),
        });
        let pev: ICredentialProviderEvents = pev_obj.to_interface();
        p.Advise(&pev, 77).unwrap();

        assert_eq!(p.GetFieldDescriptorCount().unwrap(), 9);
        for i in 0..9 {
            let d = p.GetFieldDescriptorAt(i).unwrap();
            assert_eq!((*d).dwFieldID, i);
            if i == 0 {
                // The image is the large tile picture, not a sign-in option icon.
                assert_eq!((*d).cpft, CPFT_TILE_IMAGE);
                assert_eq!((*d).guidFieldType, GUID::zeroed());
            }
            CoTaskMemFree(Some((*d).pszLabel.0 as *const c_void));
            CoTaskMemFree(Some(d as *const c_void));
        }
        assert!(p.GetFieldDescriptorAt(9).is_err());

        let (mut count, mut default, mut auto) = (0u32, 0u32, BOOL(1));
        p.GetCredentialCount(&mut count, &mut default, &mut auto).unwrap();
        assert_eq!(
            (count, default, auto.as_bool()),
            (1, CREDENTIAL_PROVIDER_NO_DEFAULT, false)
        );

        let cred = p.GetCredentialAt(0).unwrap();
        // Without ICredentialProviderCredential2 LogonUI shows the credential as a tile of its own, not as a
        // sign-in option of a user tile or of "Other user" (which a default workgroup sign-in screen does not show).
        assert!(cred.cast::<ICredentialProviderCredential2>().is_err());

        let cev_obj = ComObject::new(CredEvents {
            strings: RefCell::new(Vec::new()),
            bitmaps: RefCell::new(0),
        });
        let cev: ICredentialProviderCredentialEvents = cev_obj.to_interface();
        cred.Advise(&cev).unwrap();
        assert!(!cred.SetSelected().unwrap().as_bool(), "selecting never auto-submits");

        // Before approval GetSerialization hands out nothing.
        let mut resp = CPGSR_RETURN_CREDENTIAL_FINISHED;
        let mut cpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
        let (mut status, mut icon) = (PWSTR::null(), CPSI_NONE);
        cred.GetSerialization(&mut resp, &mut cpcs, &mut status, &mut icon)
            .unwrap();
        assert_eq!(resp, CPGSR_NO_CREDENTIAL_NOT_FINISHED);
        assert!(cpcs.rgbSerialization.is_null());

        let got = pump_until(Duration::from_secs(15), || *pev_obj.changed.borrow() > 0);
        assert!(got, "approval did not arrive");
        let begins = BEGINS.lock().unwrap().clone();
        let mut session = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &mut session).unwrap();
        assert_eq!(begins.last(), Some(&(Surface::Logon, session)));

        // The timer raised CredentialsChanged once and showed the QR code and match code on the way.
        pump_until(Duration::from_secs(2), || false);
        assert_eq!(*pev_obj.changed.borrow(), 1, "raised once per approval");
        assert!(
            *cev_obj.bitmaps.borrow() >= 1,
            "the QR code was pushed as the tile image"
        );
        let strings = cev_obj.strings.borrow().clone();
        assert!(
            strings.iter().any(|(f, s)| *f == 4 && s == "Match code: 042 117"),
            "{strings:?}"
        );
        assert!(strings.iter().any(|(f, s)| *f == 5 && s == "Contoso, device PC-042"));
        assert!(strings
            .iter()
            .any(|(f, s)| *f == 6 && s.starts_with("This code expires in 0:")));
        assert!(
            strings.iter().all(|(_, s)| !s.contains(PASSWORD)),
            "the password is never displayed"
        );
        // LogonUI re-enumerates after CredentialsChanged: it may deselect, un-advise, and re-advise the tile before
        // it asks for the serialization. The approved credential must survive that, without a new challenge.
        let begins_before = BEGINS.lock().unwrap().len();
        cred.SetDeselected().unwrap();
        cred.UnAdvise().unwrap();
        pump_until(Duration::from_millis(1_200), || false);
        let (mut c, mut d, mut a) = (0, 0, BOOL(0));
        p.GetCredentialCount(&mut c, &mut d, &mut a).unwrap();
        assert_eq!(
            (c, d, a.as_bool()),
            (1, 0, true),
            "still ready for auto-logon while un-advised"
        );
        cred.Advise(&cev).unwrap();
        assert!(!cred.SetSelected().unwrap().as_bool());
        pump_until(Duration::from_millis(1_200), || false);
        assert_eq!(BEGINS.lock().unwrap().len(), begins_before, "no new challenge");
        assert_eq!(*pev_obj.changed.borrow(), 1, "no second CredentialsChanged");

        let (mut c, mut d, mut a) = (0, 0, BOOL(0));
        p.GetCredentialCount(&mut c, &mut d, &mut a).unwrap();
        assert_eq!((c, d, a.as_bool()), (1, 0, true));

        cred.GetSerialization(&mut resp, &mut cpcs, &mut status, &mut icon)
            .unwrap();
        assert_eq!(resp, CPGSR_RETURN_CREDENTIAL_FINISHED);
        assert_eq!(cpcs.clsidCredentialProvider, CLSID);
        assert!(cpcs.cbSerialization as usize > std::mem::size_of::<KERB_INTERACTIVE_UNLOCK_LOGON>());
        let buf = std::slice::from_raw_parts_mut(cpcs.rgbSerialization, cpcs.cbSerialization as usize);
        let h = std::ptr::read_unaligned(buf.as_ptr() as *const KERB_INTERACTIVE_UNLOCK_LOGON);
        assert_eq!(h.Logon.MessageType, KerbInteractiveLogon);
        let read = |off: usize, len: usize| -> String {
            let units: Vec<u16> = buf[off..off + len]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).unwrap()
        };
        assert_eq!(
            read(h.Logon.UserName.Buffer.0 as usize, h.Logon.UserName.Length as usize),
            "itkjjit_0a1b2c3d"
        );
        assert_eq!(
            read(
                h.Logon.LogonDomainName.Buffer.0 as usize,
                h.Logon.LogonDomainName.Length as usize
            ),
            "PC-042"
        );
        let pw = read(h.Logon.Password.Buffer.0 as usize, h.Logon.Password.Length as usize);
        assert_ne!(pw, PASSWORD, "the password is handed over in protected form");
        buf.fill(0);
        CoTaskMemFree(Some(cpcs.rgbSerialization as *const c_void));

        // Once only.
        let mut again = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
        cred.GetSerialization(&mut resp, &mut again, &mut status, &mut icon)
            .unwrap();
        assert_eq!(resp, CPGSR_NO_CREDENTIAL_NOT_FINISHED);
        assert!(again.rgbSerialization.is_null());

        // A failed sign-in is reported in plain words.
        cred.ReportResult(NTSTATUS(0xC000006Du32 as i32), NTSTATUS(0), &mut status, &mut icon)
            .unwrap();
        assert_eq!(icon, CPSI_ERROR);
        assert!(!status.is_null());
        assert!(status.to_string().unwrap().contains("could not sign in"));
        CoTaskMemFree(Some(status.0 as *const c_void));

        cred.SetDeselected().unwrap();
        cred.UnAdvise().unwrap();
        p.UnAdvise().unwrap();
        drop(cred);
        drop(p);
    }
    seam::set(None);
    seam::allow_remote_session(false);
    // Every object is gone; the worker threads hold their own module reference, not an object count.
    assert!(pump_until(Duration::from_secs(5), || DllCanUnloadNow() == S_OK));
}
