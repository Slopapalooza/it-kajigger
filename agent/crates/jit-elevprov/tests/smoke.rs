//! In-process smoke test: loads the provider through `DllGetClassObject` and drives it the way `consent.exe` does,
//! against a fake broker installed through the `test-seam` feature (never enabled in release builds).
//!
//! Run with `cargo test -p kajigger-jit-elevprov --features test-seam`.
#![cfg(all(windows, feature = "test-seam"))]

use std::cell::RefCell;
use std::ffi::c_void;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use itkj_jit_elevprov::transport::Transport;
use itkj_jit_elevprov::{seam, DllCanUnloadNow, DllGetClassObject};
use kajigger_jit_common::elevate::{
    AckOutcome, ElevOp, ElevRequest, ElevResponse, ReleaseTrigger, TilePhase, TileStatus, YesAction,
};
use kajigger_jit_common::logon::Credential;
use windows::core::{implement, ComObject, Interface, Ref, Result, BOOL, GUID, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, E_NOTIMPL, HWND, S_OK};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::Security::Authentication::Identity::{KerbInteractiveLogon, KERB_INTERACTIVE_UNLOCK_LOGON};
use windows::Win32::System::Com::{CoTaskMemFree, IClassFactory};
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE};

const CLSID: GUID = GUID::from_u128(0xe88e057a_1439_488b_be14_c3708acfcdef);
const PASSWORD: &str = "Tr0ub4dor-and-3-more";
const FID_STATUS: u32 = 3;
const FID_REASON: u32 = 5;

/// One test at a time: the seam and the fake broker's record are process-wide.
static SERIAL: Mutex<()> = Mutex::new(());
/// What the fake broker received, in order.
static OPS: Mutex<Vec<ElevOp>> = Mutex::new(Vec::new());

fn ops() -> Vec<ElevOp> {
    OPS.lock().unwrap().clone()
}

fn status(seq: u64, phase: TilePhase, yes: YesAction) -> TileStatus {
    TileStatus {
        seq,
        phase,
        text: format!("Status {seq}"),
        detail: None,
        yes,
        reason_needed: phase == TilePhase::AskReason,
        auto_continue: phase == TilePhase::Approved,
    }
}

/// Asks for a reason, takes the request, then approves with automatic continuation offered.
struct FakeBroker {
    submitted: bool,
}

impl Transport for FakeBroker {
    fn call(&mut self, req: &ElevRequest, _limit: Duration) -> io::Result<ElevResponse> {
        OPS.lock().unwrap().push(req.op.clone());
        let mut r = ElevResponse {
            ok: true,
            ..Default::default()
        };
        match &req.op {
            ElevOp::Hello { .. } => {
                r.attempt_id = Some("att-1".into());
                r.status = Some(status(1, TilePhase::Checking, YesAction::None));
            }
            ElevOp::Status { .. } => {
                std::thread::sleep(Duration::from_millis(20));
                r.status = Some(if self.submitted {
                    status(4, TilePhase::Approved, YesAction::Release)
                } else {
                    status(2, TilePhase::AskReason, YesAction::Submit)
                });
            }
            ElevOp::Submit { .. } => {
                self.submitted = true;
                r.status = Some(status(3, TilePhase::Sent, YesAction::None));
            }
            ElevOp::Release { .. } => {
                r.credential = Some(Credential {
                    username: "itkjjit_0a1b2c3d".into(),
                    domain: "PC-042".into(),
                    password: PASSWORD.into(),
                });
            }
            _ => {}
        }
        r.id = req.id;
        Ok(r)
    }
}

fn fake_connect() -> io::Result<Box<dyn Transport>> {
    Ok(Box::new(FakeBroker { submitted: false }))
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
    fn SetFieldBitmap(&self, _: Ref<'_, ICredentialProviderCredential>, _: u32, _: HBITMAP) -> Result<()> {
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
        Ok(HWND(0x1234 as *mut c_void))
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
        // SAFETY: standard message pump on this thread, which owns the tile's timer.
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

/// A packed serialization naming `user`, built like the provider's own.
fn packed(user: &str) -> Vec<u8> {
    let parts: Vec<Vec<u16>> = ["PC-042", user, PASSWORD]
        .iter()
        .map(|s| s.encode_utf16().collect())
        .collect();
    let mut buf = vec![0u8; 64 + parts.iter().map(|p| p.len() * 2).sum::<usize>()];
    buf[0..4].copy_from_slice(&2u32.to_le_bytes());
    let mut offset = 64;
    for (i, p) in parts.iter().enumerate() {
        let at = 8 + 16 * i;
        let bytes = (p.len() * 2) as u16;
        buf[at..at + 2].copy_from_slice(&bytes.to_le_bytes());
        buf[at + 2..at + 4].copy_from_slice(&bytes.to_le_bytes());
        buf[at + 8..at + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        for (j, u) in p.iter().enumerate() {
            buf[offset + 2 * j..offset + 2 * j + 2].copy_from_slice(&u.to_le_bytes());
        }
        offset += p.len() * 2;
    }
    buf
}

#[test]
fn unknown_classes_other_scenarios_and_other_hosts_are_refused() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: *mut c_void = std::ptr::null_mut();
    let other = GUID::from_u128(0x1);
    // SAFETY: valid pointers.
    let hr = unsafe { DllGetClassObject(&other, &IClassFactory::IID, &mut out) };
    assert_eq!(hr, CLASS_E_CLASSNOTAVAILABLE);
    assert!(out.is_null());

    seam::allow_any_host(false);
    // The test process is not consent.exe: even the credential dialog gets no tile here.
    for cpus in [
        CPUS_CREDUI,
        CPUS_LOGON,
        CPUS_UNLOCK_WORKSTATION,
        CPUS_CHANGE_PASSWORD,
        CPUS_PLAP,
    ] {
        let p = provider();
        // SAFETY: valid provider.
        let e = unsafe { p.SetUsageScenario(cpus, 0) }.unwrap_err();
        assert_eq!(e.code(), E_NOTIMPL);
    }
    // Inside consent.exe only the credential dialog gets the tile.
    seam::allow_any_host(true);
    for cpus in [CPUS_LOGON, CPUS_UNLOCK_WORKSTATION, CPUS_CHANGE_PASSWORD, CPUS_PLAP] {
        let p = provider();
        // SAFETY: valid provider.
        assert_eq!(unsafe { p.SetUsageScenario(cpus, 0) }.unwrap_err().code(), E_NOTIMPL);
    }
    seam::allow_any_host(false);
}

#[test]
fn a_handed_back_serialization_is_never_touched() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    seam::allow_any_host(true);
    let p = provider();
    // SAFETY: the provider used as the prompt would.
    unsafe {
        p.SetUsageScenario(CPUS_CREDUI, 0).unwrap();
        for (user, clsid) in [
            ("itkjjit_0a1b2c3d", GUID::from_u128(0x2)),
            ("pat", CLSID),
            ("pat", GUID::from_u128(0x2)),
        ] {
            let original = packed(user);
            let mut handed = original.clone();
            let cs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION {
                ulAuthenticationPackage: 0,
                clsidCredentialProvider: clsid,
                cbSerialization: handed.len() as u32,
                rgbSerialization: handed.as_mut_ptr(),
            };
            assert_eq!(p.SetSerialization(&cs).unwrap_err().code(), E_NOTIMPL);
            assert_eq!(
                handed, original,
                "the password option keeps what Windows handed back (D5, N1)"
            );
        }
        assert_eq!(p.SetSerialization(std::ptr::null()).unwrap_err().code(), E_NOTIMPL);
    }
    seam::allow_any_host(false);
}

#[test]
fn request_approval_and_automatic_continuation_end_to_end() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    OPS.lock().unwrap().clear();
    seam::allow_any_host(true);
    seam::set(Some(fake_connect));
    let p = provider();
    // SAFETY: every call below uses the provider exactly as the prompt would, on one thread.
    unsafe {
        p.SetUsageScenario(CPUS_CREDUI, 0).unwrap();
        let pev_obj = ComObject::new(ProviderEvents {
            changed: RefCell::new(0),
        });
        let pev: ICredentialProviderEvents = pev_obj.to_interface();
        p.Advise(&pev, 77).unwrap();

        assert_eq!(p.GetFieldDescriptorCount().unwrap(), 7);
        for i in 0..7 {
            let d = p.GetFieldDescriptorAt(i).unwrap();
            assert_eq!((*d).dwFieldID, i);
            CoTaskMemFree(Some((*d).pszLabel.0 as *const c_void));
            CoTaskMemFree(Some(d as *const c_void));
        }
        assert!(p.GetFieldDescriptorAt(7).is_err());

        // Never the default, never automatic submission, before anything happened.
        let (mut count, mut default, mut auto) = (0u32, 0u32, BOOL(1));
        p.GetCredentialCount(&mut count, &mut default, &mut auto).unwrap();
        assert_eq!(
            (count, default, auto.as_bool()),
            (1, CREDENTIAL_PROVIDER_NO_DEFAULT, false)
        );
        let cred = p.GetCredentialAt(0).unwrap();
        let cev_obj = ComObject::new(CredEvents {
            strings: RefCell::new(Vec::new()),
        });
        let cev: ICredentialProviderCredentialEvents = cev_obj.to_interface();
        cred.Advise(&cev).unwrap();

        // H1: nothing reaches the broker and no field changes until the tile is selected.
        pump_until(Duration::from_millis(600), || false);
        assert!(ops().is_empty(), "no pipe call before selection");
        assert!(cev_obj.strings.borrow().is_empty(), "no field update before selection");

        assert!(!cred.SetSelected().unwrap().as_bool(), "selecting never submits");
        let cev_ref = &cev_obj;
        let shown = |text: &str| {
            let t = text.to_string();
            move || {
                cev_ref
                    .strings
                    .borrow()
                    .iter()
                    .any(|(f, s)| *f == FID_STATUS && *s == t)
            }
        };
        assert!(
            pump_until(Duration::from_secs(10), shown("Status 2")),
            "the broker's status is shown"
        );
        match ops().first() {
            Some(ElevOp::Hello { instance, window, .. }) => {
                assert_eq!(instance.len(), 24, "base64 of 16 bytes");
                assert_eq!(*window, 0x1234);
            }
            other => panic!("hello first, got {other:?}"),
        }

        // Yes sends the request with the reason and keeps the prompt open.
        cred.SetStringValue(FID_REASON, &HSTRING::from("label printer driver"))
            .unwrap();
        let mut resp = CPGSR_RETURN_CREDENTIAL_FINISHED;
        let mut cpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
        let (mut text, mut icon) = (PWSTR::null(), CPSI_NONE);
        cred.GetSerialization(&mut resp, &mut cpcs, &mut text, &mut icon)
            .unwrap();
        assert_eq!(resp, CPGSR_NO_CREDENTIAL_NOT_FINISHED);
        assert!(cpcs.rgbSerialization.is_null() && text.is_null());
        assert!(pump_until(Duration::from_secs(5), || ops().iter().any(
            |o| matches!(o, ElevOp::Submit { reason } if reason == "label printer driver")
        )));

        // Approved with automatic continuation offered: the tile asks Windows to enumerate again, once.
        assert!(pump_until(Duration::from_secs(10), || *pev_obj.changed.borrow() > 0));
        pump_until(Duration::from_millis(600), || false);
        assert_eq!(*pev_obj.changed.borrow(), 1, "raised once per attempt");
        let (mut c, mut d, mut a) = (0, 0, BOOL(0));
        p.GetCredentialCount(&mut c, &mut d, &mut a).unwrap();
        assert_eq!((c, d, a.as_bool()), (1, 0, true));

        cred.GetSerialization(&mut resp, &mut cpcs, &mut text, &mut icon)
            .unwrap();
        assert_eq!(resp, CPGSR_RETURN_CREDENTIAL_FINISHED);
        assert_eq!(cpcs.clsidCredentialProvider, CLSID);
        let buf = std::slice::from_raw_parts_mut(cpcs.rgbSerialization, cpcs.cbSerialization as usize);
        let h = std::ptr::read_unaligned(buf.as_ptr() as *const KERB_INTERACTIVE_UNLOCK_LOGON);
        assert_eq!(h.Logon.MessageType, KerbInteractiveLogon, "message type 2, never 0");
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
        assert_eq!(
            read(h.Logon.Password.Buffer.0 as usize, h.Logon.Password.Length as usize),
            PASSWORD
        );
        buf.fill(0);
        CoTaskMemFree(Some(cpcs.rgbSerialization as *const c_void));
        assert!(
            cev_obj.strings.borrow().iter().all(|(_, s)| !s.contains(PASSWORD)),
            "the password is never shown"
        );

        // Once only: the next Yes releases nothing.
        let mut again = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
        cred.GetSerialization(&mut resp, &mut again, &mut text, &mut icon)
            .unwrap();
        assert_eq!(resp, CPGSR_NO_CREDENTIAL_NOT_FINISHED);
        assert!(again.rgbSerialization.is_null());

        assert!(pump_until(Duration::from_secs(5), || ops().iter().any(|o| matches!(
            o,
            ElevOp::Ack {
                outcome: AckOutcome::Returned
            }
        ))));
        let releases: Vec<ReleaseTrigger> = ops()
            .iter()
            .filter_map(|o| match o {
                ElevOp::Release { trigger } => Some(*trigger),
                _ => None,
            })
            .collect();
        assert_eq!(releases, [ReleaseTrigger::Auto], "one automatic release");

        cred.SetDeselected().unwrap();
        cred.UnAdvise().unwrap();
        p.UnAdvise().unwrap();
        drop(cred);
        drop(p);
    }
    assert!(pump_until(Duration::from_secs(5), || ops()
        .iter()
        .any(|o| matches!(o, ElevOp::Bye))));
    let selections: Vec<bool> = ops()
        .iter()
        .filter_map(|o| match o {
            ElevOp::Selection { selected } => Some(*selected),
            _ => None,
        })
        .collect();
    assert!(selections.len() <= 1, "{selections:?}");
    seam::set(None);
    seam::allow_any_host(false);
    assert!(pump_until(Duration::from_secs(5), || DllCanUnloadNow() == S_OK));
}
