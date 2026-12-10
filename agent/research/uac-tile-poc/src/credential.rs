//! The one tile, "Request access from IT".
//!
//! Two forms of the same tile, picked by the provider:
//! - `Credential` (`ICredentialProviderCredential` only): a tile of its own, not tied to a Windows account. Default.
//! - `UserCredential` (also `ICredentialProviderCredential2`): tied to the account named by the `AttachToUserSid`
//!   switch, so the dialog lists it as one of that account's sign-in options (question 2 only).
//!
//! No edit fields, so nothing typed can reach it. `GetSerialization` never returns a credential: it reports the
//! request to the stub pipe server and answers with one of the documented "no credential" responses, chosen by the
//! `SubmitResult` switch (0 not finished, 1 finished (default), 2 "return no credential, finished").

use std::cell::RefCell;
use std::time::Duration;

use serde_json::{json, Value};
use windows::core::{implement, IUnknownImpl, Result, BOOL, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{E_INVALIDARG, E_NOTIMPL, E_POINTER, HWND, NTSTATUS};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::UI::Shell::{
    ICredentialProviderCredential, ICredentialProviderCredential2, ICredentialProviderCredential2_Impl,
    ICredentialProviderCredentialEvents, ICredentialProviderCredential_Impl, SHStrDupW, CPFIS_NONE,
    CPFS_DISPLAY_IN_BOTH, CPFS_DISPLAY_IN_SELECTED_TILE, CPFS_HIDDEN, CPGSR_NO_CREDENTIAL_FINISHED,
    CPGSR_NO_CREDENTIAL_NOT_FINISHED, CPGSR_RETURN_NO_CREDENTIAL_FINISHED, CPSI_ERROR, CPSI_NONE, CPSI_SUCCESS,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    CREDENTIAL_PROVIDER_FIELD_STATE, CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, CREDENTIAL_PROVIDER_STATUS_ICON,
};
use windows::Win32::UI::WindowsAndMessaging::{GetClassNameW, GetWindowTextW};

use crate::proto::exchange;
use crate::provider::switch;
use crate::{bitmap, facts, guard, log};

pub const FID_LOGO: u32 = 0;
pub const FID_LABEL: u32 = 1;
pub const FID_TITLE: u32 = 2;
pub const FID_STATUS: u32 = 3;
pub const FID_SUBMIT: u32 = 4;
pub const FIELD_COUNT: u32 = 5;

const INTRO: &str = "ITKJ Admin Access proof of concept. This tile never signs anyone in.";

/// One line for the tile from a server answer.
fn verdict_text(answer: &std::result::Result<Value, String>) -> String {
    match answer {
        Ok(v) => {
            let verdict = v["verdict"].as_str().unwrap_or("?");
            let reasons: Vec<&str> = v["reasons"]
                .as_array()
                .map(|a| a.iter().filter_map(|r| r.as_str()).collect())
                .unwrap_or_default();
            if reasons.is_empty() {
                format!("Host check: {verdict}.")
            } else {
                format!("Host check: {verdict} ({}).", reasons.join("; "))
            }
        }
        Err(e) => format!("Host check: no answer from the broker stub ({e})."),
    }
}

fn dup(s: &str) -> Result<PWSTR> {
    // SAFETY: copies a valid string into CoTaskMem memory the caller frees.
    unsafe { SHStrDupW(&HSTRING::from(s)) }
}

fn window_facts(hwnd: HWND) -> Value {
    let mut class = [0u16; 256];
    let mut title = [0u16; 512];
    // SAFETY: valid buffers; the window belongs to the host's own dialog.
    let (nc, nt) = unsafe { (GetClassNameW(hwnd, &mut class), GetWindowTextW(hwnd, &mut title)) };
    json!({
        "hwnd": format!("{:?}", hwnd.0),
        "class": String::from_utf16_lossy(&class[..nc.max(0) as usize]),
        "title": String::from_utf16_lossy(&title[..nt.max(0) as usize]),
    })
}

/// What both forms of the tile share.
pub struct Core {
    events: RefCell<Option<ICredentialProviderCredentialEvents>>,
    status: RefCell<String>,
}

impl Core {
    fn new(hello: &std::result::Result<Value, String>) -> Core {
        Core {
            events: RefCell::new(None),
            status: RefCell::new(format!("{INTRO} {}", verdict_text(hello))),
        }
    }

    fn advise(&self, ev: Option<ICredentialProviderCredentialEvents>) -> Result<()> {
        // The documented owner window for any window the tile would create. Only its class and title are read;
        // nothing inside it is enumerated.
        // SAFETY: the dialog's events interface, on its own thread.
        let owner = ev.as_ref().map(|e| unsafe { e.OnCreatingWindow() });
        log::tile(
            "Credential.Advise",
            json!({ "owner_window": owner.map(|r| log::outcome(&r.map(window_facts).map_err(|e| e.to_string()))) }),
        );
        *self.events.borrow_mut() = ev;
        Ok(())
    }

    fn unadvise(&self) -> Result<()> {
        self.events.borrow_mut().take();
        log::tile("Credential.UnAdvise", json!({}));
        Ok(())
    }

    fn field_state(
        &self,
        fid: u32,
        pcpfs: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        pcpfis: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        if pcpfs.is_null() || pcpfis.is_null() {
            return Err(E_POINTER.into());
        }
        let s = match fid {
            FID_LOGO | FID_TITLE => CPFS_DISPLAY_IN_BOTH,
            FID_LABEL => CPFS_HIDDEN,
            FID_STATUS | FID_SUBMIT => CPFS_DISPLAY_IN_SELECTED_TILE,
            _ => return Err(E_INVALIDARG.into()),
        };
        // SAFETY: both pointers were checked for null.
        unsafe {
            *pcpfs = s;
            *pcpfis = CPFIS_NONE;
        }
        Ok(())
    }

    fn string(&self, fid: u32) -> Result<PWSTR> {
        match fid {
            FID_LABEL | FID_TITLE => dup("Request access from IT"),
            FID_STATUS => dup(&self.status.borrow()),
            _ => Err(E_INVALIDARG.into()),
        }
    }

    fn serialize(
        &self,
        me: &ICredentialProviderCredential,
        pcpgsr: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        pcpcs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        ppsz: *mut PWSTR,
        pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if pcpgsr.is_null() || pcpcs.is_null() || ppsz.is_null() || pcpsi.is_null() {
            return Err(E_POINTER.into());
        }
        // Never a credential: the serialization stays empty in every path below.
        // SAFETY: all four pointers were checked.
        unsafe {
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            *pcpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
            *ppsz = PWSTR::null();
            *pcpsi = CPSI_NONE;
        }
        let answer = exchange(
            json!({ "event": "submit", "claimed": facts::this_process() }),
            Duration::from_millis(5000),
        );
        let trusted = matches!(&answer, Ok(v) if v["verdict"] == "trusted");
        // Which of the three documented "no credential" answers to give (question: can the tile end the prompt?).
        let (response, response_name) = match switch("SubmitResult", 1) {
            0 => (CPGSR_NO_CREDENTIAL_NOT_FINISHED, "CPGSR_NO_CREDENTIAL_NOT_FINISHED"),
            2 => (
                CPGSR_RETURN_NO_CREDENTIAL_FINISHED,
                "CPGSR_RETURN_NO_CREDENTIAL_FINISHED",
            ),
            _ => (CPGSR_NO_CREDENTIAL_FINISHED, "CPGSR_NO_CREDENTIAL_FINISHED"),
        };
        log::tile(
            "GetSerialization",
            json!({ "answer": log::outcome(&answer), "returned": response_name, "credential_returned": false }),
        );
        let text = format!(
            "Request reported to IT (proof of concept). {} No credential was returned.",
            verdict_text(&answer)
        );
        *self.status.borrow_mut() = text.clone();
        if let Some(ev) = self.events.borrow().clone() {
            // SAFETY: the dialog's events interface, on its own thread.
            let _ = unsafe { ev.SetFieldString(me, FID_STATUS, &HSTRING::from(text.as_str())) };
        }
        // SAFETY: as above.
        unsafe {
            *pcpgsr = response;
            *pcpsi = if trusted { CPSI_SUCCESS } else { CPSI_ERROR };
            if let Ok(t) = dup(&text) {
                *ppsz = t;
            }
        }
        Ok(())
    }

    fn report_result(
        &self,
        status: NTSTATUS,
        substatus: NTSTATUS,
        ppsz: *mut PWSTR,
        pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if !ppsz.is_null() {
            // SAFETY: the caller's out parameter, checked for null.
            unsafe { *ppsz = PWSTR::null() };
        }
        if !pcpsi.is_null() {
            // SAFETY: as above.
            unsafe { *pcpsi = CPSI_NONE };
        }
        log::tile(
            "ReportResult",
            json!({ "status": format!("0x{:08x}", status.0), "substatus": format!("0x{:08x}", substatus.0) }),
        );
        Ok(())
    }
}

/// The tile of its own.
#[implement(ICredentialProviderCredential)]
pub struct Credential {
    core: Core,
}

impl Credential {
    pub fn new(hello: &std::result::Result<Value, String>) -> Credential {
        Credential { core: Core::new(hello) }
    }
}

/// The tile as a sign-in option of one Windows account.
#[implement(ICredentialProviderCredential2)]
pub struct UserCredential {
    core: Core,
    sid: String,
}

impl UserCredential {
    pub fn new(hello: &std::result::Result<Value, String>, sid: String) -> UserCredential {
        UserCredential {
            core: Core::new(hello),
            sid,
        }
    }
}

impl ICredentialProviderCredential2_Impl for UserCredential_Impl {
    fn GetUserSid(&self) -> Result<PWSTR> {
        guard(|| {
            log::tile("GetUserSid", json!({ "sid": self.sid }));
            dup(&self.sid)
        })
    }
}

/// `ICredentialProviderCredential` for both forms, delegating to `Core`.
macro_rules! credential_impl {
    ($impl_ty:ident, $me:ident => $base:expr) => {
        impl ICredentialProviderCredential_Impl for $impl_ty {
            fn Advise(&self, pcpce: windows::core::Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
                guard(|| self.core.advise(pcpce.cloned()))
            }

            fn UnAdvise(&self) -> Result<()> {
                guard(|| self.core.unadvise())
            }

            fn SetSelected(&self) -> Result<BOOL> {
                guard(|| {
                    log::tile("SetSelected", json!({}));
                    // Never submit on selection.
                    Ok(BOOL(0))
                })
            }

            fn SetDeselected(&self) -> Result<()> {
                guard(|| {
                    log::tile("SetDeselected", json!({}));
                    Ok(())
                })
            }

            fn GetFieldState(
                &self,
                fid: u32,
                pcpfs: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
                pcpfis: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
            ) -> Result<()> {
                guard(|| self.core.field_state(fid, pcpfs, pcpfis))
            }

            fn GetStringValue(&self, fid: u32) -> Result<PWSTR> {
                guard(|| self.core.string(fid))
            }

            fn GetBitmapValue(&self, fid: u32) -> Result<HBITMAP> {
                guard(|| {
                    if fid != FID_LOGO {
                        return Err(E_INVALIDARG.into());
                    }
                    bitmap::tile_bitmap().ok_or_else(|| E_NOTIMPL.into())
                })
            }

            fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
                Err(E_NOTIMPL.into())
            }

            fn GetSubmitButtonValue(&self, fid: u32) -> Result<u32> {
                if fid == FID_SUBMIT {
                    Ok(FID_STATUS)
                } else {
                    Err(E_INVALIDARG.into())
                }
            }

            fn GetComboBoxValueCount(&self, _: u32, _: *mut u32, _: *mut u32) -> Result<()> {
                Err(E_NOTIMPL.into())
            }

            fn GetComboBoxValueAt(&self, _: u32, _: u32) -> Result<PWSTR> {
                Err(E_NOTIMPL.into())
            }

            fn SetStringValue(&self, _: u32, _: &PCWSTR) -> Result<()> {
                Err(E_NOTIMPL.into())
            }

            fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
                Err(E_NOTIMPL.into())
            }

            fn SetComboBoxSelectedValue(&self, _: u32, _: u32) -> Result<()> {
                Err(E_NOTIMPL.into())
            }

            fn CommandLinkClicked(&self, _: u32) -> Result<()> {
                Err(E_NOTIMPL.into())
            }

            fn GetSerialization(
                &self,
                pcpgsr: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
                pcpcs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
                ppsz: *mut PWSTR,
                pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
            ) -> Result<()> {
                guard(|| {
                    let $me = self;
                    let me: ICredentialProviderCredential = $base;
                    self.core.serialize(&me, pcpgsr, pcpcs, ppsz, pcpsi)
                })
            }

            fn ReportResult(
                &self,
                status: NTSTATUS,
                substatus: NTSTATUS,
                ppsz: *mut PWSTR,
                pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
            ) -> Result<()> {
                guard(|| self.core.report_result(status, substatus, ppsz, pcpsi))
            }
        }
    };
}

credential_impl!(Credential_Impl, me => me.to_interface::<ICredentialProviderCredential>());
credential_impl!(UserCredential_Impl, me => (*me.to_interface::<ICredentialProviderCredential2>()).clone());
