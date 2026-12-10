//! The one tile, "Request access from IT".
//!
//! Nothing happens until the user selects it (U3). `SetSelected` starts a worker thread that says `hello` to the
//! broker (instance nonce and the dialog's owner window) and then long-polls `status`. A thread timer on the dialog's
//! own thread copies status changes onto the tile, so the dialog's events interface is only ever called on its thread.
//! At "Yes" (`GetSerialization`): before approval the tile sends the request and keeps the prompt open
//! (`CPGSR_NO_CREDENTIAL_NOT_FINISHED`); after approval it asks the broker to release the credential, packs it and
//! returns it (`CPGSR_RETURN_CREDENTIAL_FINISHED`). That release is the one bounded wait on the dialog's thread.
//! No edit fields: nothing typed can reach the tile.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use windows::core::{implement, ComObject, IUnknownImpl, Result, BOOL, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, HWND, NTSTATUS};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::CoTaskMemAlloc;
use windows::Win32::UI::Shell::{
    ICredentialProviderCredential, ICredentialProviderCredentialEvents, ICredentialProviderCredential_Impl,
    ICredentialProviderEvents, SHStrDupW, CPFIS_NONE, CPFS_DISPLAY_IN_BOTH, CPFS_DISPLAY_IN_SELECTED_TILE, CPFS_HIDDEN,
    CPGSR_NO_CREDENTIAL_NOT_FINISHED, CPGSR_RETURN_CREDENTIAL_FINISHED, CPSI_ERROR, CPSI_NONE, CPSI_SUCCESS,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    CREDENTIAL_PROVIDER_FIELD_STATE, CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, CREDENTIAL_PROVIDER_STATUS_ICON,
};
use windows::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

use crate::proto::exchange;
use crate::{bitmap, enter, facts, guard, log, pack, switches, wipe, CLSID};

pub const FID_LOGO: u32 = 0;
pub const FID_LABEL: u32 = 1;
pub const FID_TITLE: u32 = 2;
pub const FID_STATUS: u32 = 3;
pub const FID_SUBMIT: u32 = 4;
pub const FIELD_COUNT: u32 = 5;

const TITLE: &str = "Request access from IT";
const TEXT_CHECKING: &str = "Checking with IT...";
const TEXT_REFUSED: &str =
    "Admin Access cannot answer this prompt. Choose No, or sign in with an administrator's password.";
const TEXT_UNREACHABLE: &str =
    "Admin Access is not available right now. Choose No, or sign in with an administrator's password.";
const TICK_MS: u32 = 200;
/// Broker states after which the worker stops polling.
const TERMINAL: [&str; 6] = ["released", "closed", "prompt_closed", "superseded", "voided", "denied_final"];

/// What the worker thread learned from the broker; read by the dialog's thread.
#[derive(Clone, Default)]
pub struct View {
    pub attempt: Option<String>,
    pub state: String,
    pub text: String,
    pub version: u64,
}

#[derive(Default)]
struct Shared {
    view: View,
    stop: bool,
}

type SharedRef = Arc<Mutex<Shared>>;

fn lock(s: &SharedRef) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|p| p.into_inner())
}

fn dup(s: &str) -> Result<PWSTR> {
    // SAFETY: copies a valid string into CoTaskMem memory the caller frees.
    unsafe { SHStrDupW(&HSTRING::from(s)) }
}

fn new_nonce() -> String {
    use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut b = [0u8; 16];
    // SAFETY: valid buffer; system RNG.
    let _ = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Fire-and-forget message to the broker (ack, result): never waits on the dialog's thread.
fn tell(msg: Value) {
    let _ = std::thread::Builder::new()
        .name("native-uac-proto-tell".into())
        .spawn(move || {
            let r = exchange(msg.clone(), Duration::from_secs(5));
            if switches().trace {
                log::tile("told", json!({ "event": msg["event"], "answer": log::outcome(&r) }));
            }
        });
}

thread_local! {
    /// Thread timers of live tiles on this (the dialog's) thread.
    static TIMERS: RefCell<Vec<(usize, ComObject<Credential>)>> = const { RefCell::new(Vec::new()) };
}

extern "system" fn on_timer(_: HWND, _: u32, id: usize, _: u32) {
    let c = TIMERS
        .try_with(|t| t.borrow().iter().find(|(i, _)| *i == id).map(|(_, c)| c.clone()))
        .ok()
        .flatten();
    if let Some(c) = c {
        let _ = guard(|| {
            let me: ICredentialProviderCredential = c.to_interface::<ICredentialProviderCredential>();
            c.refresh(&me);
            Ok(())
        });
    }
}

#[implement(ICredentialProviderCredential)]
pub struct Credential {
    events: RefCell<Option<ICredentialProviderCredentialEvents>>,
    provider_events: Rc<RefCell<Option<(ICredentialProviderEvents, usize)>>>,
    owner: Cell<isize>,
    nonce: String,
    shared: SharedRef,
    shown_version: Cell<u64>,
    shown_text: RefCell<String>,
    started: Cell<bool>,
    timer: Cell<usize>,
    signaled: Cell<bool>,
    serializations: Cell<u32>,
    /// The user pressed "Yes" on this tile to send the request (technician route).
    sent: Cell<bool>,
    /// Our tile is the selected choice (between SetSelected and SetDeselected).
    selected: Cell<bool>,
}

impl Credential {
    pub fn new(provider_events: Rc<RefCell<Option<(ICredentialProviderEvents, usize)>>>) -> ComObject<Credential> {
        ComObject::new(Credential {
            events: RefCell::new(None),
            provider_events,
            owner: Cell::new(0),
            nonce: new_nonce(),
            shared: Arc::new(Mutex::new(Shared {
                view: View { text: TEXT_CHECKING.into(), state: "idle".into(), ..Default::default() },
                stop: false,
            })),
            shown_version: Cell::new(u64::MAX),
            shown_text: RefCell::new(String::new()),
            started: Cell::new(false),
            timer: Cell::new(0),
            signaled: Cell::new(false),
            serializations: Cell::new(0),
            sent: Cell::new(false),
            selected: Cell::new(false),
        })
    }

    pub fn view(&self) -> View {
        lock(&self.shared).view.clone()
    }

    /// Continuing without a second "Yes" (plan U2, tenant option): only with the `AutoSubmit` switch, only after the
    /// user pressed "Yes" on this attempt to send it, and only while our tile is still the selected choice.
    pub fn auto_ready(&self) -> bool {
        self.auto_allowed(&self.view())
    }

    fn auto_allowed(&self, v: &View) -> bool {
        switches().auto_submit && v.state == "approved" && self.sent.get() && self.selected.get()
    }

    pub fn stop(&self) {
        lock(&self.shared).stop = true;
    }

    fn start_worker(&self) {
        if self.started.replace(true) {
            return;
        }
        let shared = self.shared.clone();
        let nonce = self.nonce.clone();
        let hwnd = self.owner.get();
        let _ = std::thread::Builder::new()
            .name("native-uac-proto-worker".into())
            .spawn(move || worker(shared, nonce, hwnd));
    }

    fn start_timer(me: &ComObject<Credential>) {
        if me.timer.get() != 0 {
            return;
        }
        // SAFETY: a thread timer on the dialog's thread with a callback in this pinned module.
        let id = unsafe { SetTimer(None, 0, TICK_MS, Some(on_timer)) };
        if id == 0 {
            return;
        }
        me.timer.set(id);
        let _ = TIMERS.try_with(|t| t.borrow_mut().push((id, me.clone())));
    }

    fn stop_timer(&self) {
        let id = self.timer.replace(0);
        if id == 0 {
            return;
        }
        // SAFETY: kills the thread timer this tile created on this thread.
        let _ = unsafe { KillTimer(None, id) };
        let removed = TIMERS
            .try_with(|t| {
                let mut t = t.borrow_mut();
                t.iter().position(|(i, _)| *i == id).map(|p| t.swap_remove(p))
            })
            .ok()
            .flatten();
        drop(removed);
    }

    /// On the dialog's thread: shows a changed status and, with `AutoSubmit`, raises `CredentialsChanged` once.
    fn refresh(&self, me: &ICredentialProviderCredential) {
        let v = self.view();
        if v.version != self.shown_version.get() || *self.shown_text.borrow() != v.text {
            if let Some(ev) = self.events.borrow().clone() {
                // SAFETY: the dialog's events interface, on its own thread.
                let r = unsafe { ev.SetFieldString(me, FID_STATUS, &HSTRING::from(v.text.as_str())) };
                if switches().trace {
                    log::tile(
                        "status_shown",
                        json!({ "version": v.version, "state": v.state, "text": v.text, "ok": r.is_ok() }),
                    );
                }
            }
            self.shown_version.set(v.version);
            *self.shown_text.borrow_mut() = v.text.clone();
        }
        if switches().auto_submit && v.state == "approved" && !self.signaled.get() {
            if !self.auto_allowed(&v) {
                if switches().trace {
                    log::tile("auto_withheld", json!({ "sent": self.sent.get(), "selected": self.selected.get() }));
                }
                self.signaled.set(true);
                return;
            }
            self.signaled.set(true);
            let pe = self.provider_events.borrow().clone();
            if let Some((ev, ctx)) = pe {
                // SAFETY: the dialog's provider events interface, on its own thread.
                let r = unsafe { ev.CredentialsChanged(ctx) };
                log::tile("credentials_changed", json!({ "ok": r.is_ok() }));
            }
        }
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
            FID_LABEL | FID_TITLE => dup(TITLE),
            FID_STATUS => dup(&self.view().text),
            _ => Err(E_INVALIDARG.into()),
        }
    }

    fn set_text(&self, state: Option<&str>, text: &str) {
        let mut s = lock(&self.shared);
        if let Some(st) = state {
            s.view.state = st.into();
        }
        s.view.text = text.into();
    }

    fn apply_reply(&self, v: &Value) {
        let mut s = lock(&self.shared);
        if let Some(st) = v["state"].as_str() {
            s.view.state = st.into();
        }
        if let Some(t) = v["text"].as_str() {
            s.view.text = t.into();
        }
        if let Some(n) = v["version"].as_u64() {
            s.view.version = n;
        }
    }

    /// P2 probe: asks the broker to release another attempt from this host. Anything received is wiped unused.
    fn probe(&self, target: &str) {
        let (attempt, nonce) = target.split_once(':').unwrap_or((target, ""));
        let r = exchange(
            json!({ "event": "release", "attempt": attempt, "nonce": nonce, "probe": true }),
            Duration::from_secs(5),
        );
        let delivered = match &r {
            Ok(v) => v["ok"] == true,
            Err(_) => false,
        };
        let summary = match r {
            Ok(mut v) => {
                if let Some(Value::String(p)) = v.get_mut("password") {
                    wipe(p);
                }
                json!({ "ok": v["ok"], "reason": v["reason"], "delivered": delivered })
            }
            Err(e) => json!({ "error": e, "delivered": false }),
        };
        log::tile("probe_release", json!({ "target_attempt": attempt, "answer": summary }));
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
        // SAFETY: all four pointers were checked.
        unsafe {
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            *pcpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
            *ppsz = PWSTR::null();
            *pcpsi = CPSI_NONE;
        }
        let n = self.serializations.get() + 1;
        self.serializations.set(n);
        // Read at each call, not once per host process (rerun R8 sets it while the host is already running, to aim a
        // later tile instance in the same host at an earlier attempt).
        if let Some(target) = crate::provider::switch_str("ProbeAttempt") {
            self.probe(&target);
        }
        let v = self.view();
        let started = log::now_ms();
        let mut icon = CPSI_NONE;
        let mut returned = "CPGSR_NO_CREDENTIAL_NOT_FINISHED";
        let mut detail = json!({});
        match (&v.attempt, v.state.as_str()) {
            (Some(att), "approved") => {
                let r = exchange(
                    json!({ "event": "release", "attempt": att, "nonce": self.nonce, "serialization": n }),
                    Duration::from_secs(5),
                );
                match r {
                    Ok(mut reply) if reply["ok"] == true => {
                        let mut password = match reply.get_mut("password") {
                            Some(Value::String(p)) => std::mem::take(p),
                            _ => String::new(),
                        };
                        let user = reply["user"].as_str().unwrap_or_default().to_string();
                        let domain = reply["domain"].as_str().unwrap_or_default().to_string();
                        let packed = pack::pack(switches().pack_mode, &domain, &user, &password);
                        wipe(&mut password);
                        match packed {
                            Ok(p) => {
                                let len = p.bytes.len();
                                // SAFETY: plain allocation; the dialog frees it with the serialization.
                                let mem = unsafe { CoTaskMemAlloc(len) } as *mut u8;
                                if mem.is_null() {
                                    tell(json!({ "event": "ack", "attempt": att, "nonce": self.nonce, "outcome": "dropped", "why": "out of memory" }));
                                    return Err(E_OUTOFMEMORY.into());
                                }
                                // SAFETY: `mem` holds `len` bytes.
                                unsafe {
                                    std::ptr::copy_nonoverlapping(p.bytes.as_ptr(), mem, len);
                                    *pcpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION {
                                        ulAuthenticationPackage: p.auth_package,
                                        clsidCredentialProvider: CLSID,
                                        cbSerialization: len as u32,
                                        rgbSerialization: mem,
                                    };
                                    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
                                }
                                returned = "CPGSR_RETURN_CREDENTIAL_FINISHED";
                                icon = CPSI_SUCCESS;
                                detail = json!({ "form": p.form, "bytes": len, "auth_package": p.auth_package, "user": user });
                                self.set_text(Some("released"), "Approved. Windows is signing in the temporary administrator.");
                                tell(json!({ "event": "ack", "attempt": att, "nonce": self.nonce, "outcome": "returned", "form": p.form, "bytes": len, "serialization": n }));
                            }
                            Err(e) => {
                                self.set_text(None, "Admin Access could not prepare the sign-in. Choose Yes to try again.");
                                icon = CPSI_ERROR;
                                detail = json!({ "pack_error": e });
                                tell(json!({ "event": "ack", "attempt": att, "nonce": self.nonce, "outcome": "dropped", "why": e }));
                            }
                        }
                    }
                    Ok(reply) => {
                        let text = reply["text"].as_str().unwrap_or("IT did not release access for this prompt.").to_string();
                        self.apply_reply(&reply);
                        self.set_text(None, &text);
                        icon = CPSI_ERROR;
                        detail = json!({ "refused": reply["reason"] });
                    }
                    Err(e) => {
                        self.set_text(None, "No answer from Admin Access. Choose Yes to try again.");
                        icon = CPSI_ERROR;
                        detail = json!({ "error": e });
                    }
                }
            }
            (Some(att), "ready") => {
                let r = exchange(json!({ "event": "submit", "attempt": att, "nonce": self.nonce }), Duration::from_secs(5));
                match r {
                    Ok(reply) if reply["ok"] == true => {
                        self.apply_reply(&reply);
                        self.sent.set(true);
                        detail = json!({ "submitted": true, "state": reply["state"] });
                    }
                    Ok(reply) => {
                        self.apply_reply(&reply);
                        icon = CPSI_ERROR;
                        detail = json!({ "submitted": false, "reason": reply["reason"] });
                    }
                    Err(e) => {
                        self.set_text(None, "No answer from Admin Access. Choose Yes to try again.");
                        icon = CPSI_ERROR;
                        detail = json!({ "error": e });
                    }
                }
            }
            (None, _) => {
                if !self.started.get() {
                    self.start_worker();
                }
                icon = if v.state == "refused" { CPSI_ERROR } else { CPSI_NONE };
            }
            _ => {}
        }
        let text = self.view().text;
        if switches().trace {
            log::tile(
                "GetSerialization",
                json!({ "n": n, "state_before": v.state, "returned": returned, "ms": log::now_ms() - started, "detail": detail, "text": text }),
            );
        }
        if let Some(ev) = self.events.borrow().clone() {
            // SAFETY: the dialog's events interface, on its own thread.
            let _ = unsafe { ev.SetFieldString(me, FID_STATUS, &HSTRING::from(text.as_str())) };
            *self.shown_text.borrow_mut() = text.clone();
        }
        // SAFETY: as above.
        unsafe {
            *pcpsi = icon;
            if returned != "CPGSR_RETURN_CREDENTIAL_FINISHED" {
                if let Ok(t) = dup(&text) {
                    *ppsz = t;
                }
            }
        }
        Ok(())
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        lock(&self.shared).stop = true;
    }
}

/// The worker: `hello`, then long polls of `status` until the attempt ends or the tile stops.
fn worker(shared: SharedRef, nonce: String, hwnd: isize) {
    let claimed = facts::this_process();
    let set = |state: &str, text: &str| {
        let mut s = lock(&shared);
        s.view.state = state.into();
        s.view.text = text.into();
        s.view.version = s.view.version.wrapping_add(1_000_000);
    };
    let hello = exchange(
        json!({ "event": "hello", "nonce": nonce, "hwnd": hwnd, "claimed": claimed }),
        Duration::from_secs(8),
    );
    if switches().trace {
        log::tile("hello_answer", json!({ "answer": log::outcome(&hello) }));
    }
    let attempt = match hello {
        Ok(v) if v["ok"] == true => {
            let mut s = lock(&shared);
            s.view.attempt = v["attempt"].as_str().map(String::from);
            s.view.state = v["state"].as_str().unwrap_or("ready").into();
            s.view.text = v["text"].as_str().unwrap_or("").into();
            s.view.version = v["version"].as_u64().unwrap_or(1);
            s.view.attempt.clone()
        }
        Ok(_) => {
            set("refused", TEXT_REFUSED);
            None
        }
        Err(_) => {
            set("unreachable", TEXT_UNREACHABLE);
            None
        }
    };
    let Some(attempt) = attempt else { return };
    let mut failures = 0;
    loop {
        let (since, stop, state) = {
            let s = lock(&shared);
            (s.view.version, s.stop, s.view.state.clone())
        };
        if stop || TERMINAL.contains(&state.as_str()) {
            break;
        }
        let r = exchange(
            json!({ "event": "status", "attempt": attempt, "nonce": nonce, "since": since }),
            Duration::from_secs(25),
        );
        match r {
            Ok(v) if v["ok"] == true => {
                failures = 0;
                let mut s = lock(&shared);
                if let Some(n) = v["version"].as_u64() {
                    if n != s.view.version {
                        s.view.version = n;
                        s.view.state = v["state"].as_str().unwrap_or_default().into();
                        s.view.text = v["text"].as_str().unwrap_or_default().into();
                    }
                }
            }
            Ok(v) => {
                let mut s = lock(&shared);
                s.view.state = v["state"].as_str().unwrap_or("voided").into();
                if let Some(t) = v["text"].as_str() {
                    s.view.text = t.into();
                }
                break;
            }
            Err(_) => {
                failures += 1;
                if failures >= 3 {
                    set("unreachable", TEXT_UNREACHABLE);
                    break;
                }
                std::thread::sleep(Duration::from_millis(1000));
            }
        }
    }
}

impl ICredentialProviderCredential_Impl for Credential_Impl {
    fn Advise(&self, pcpce: windows::core::Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        guard(|| {
            enter("Credential.Advise")?;
            let ev = pcpce.cloned();
            // The documented owner window for any window the tile would create: the dialog's own window. The broker
            // hands it to the observer, which checks that it belongs to the verified consent.exe before reading.
            // SAFETY: the dialog's events interface, on its own thread.
            if let Some(Ok(h)) = ev.as_ref().map(|e| unsafe { e.OnCreatingWindow() }) {
                self.owner.set(h.0 as isize);
            }
            *self.events.borrow_mut() = ev;
            let me: ComObject<Credential> = self.to_object();
            Credential::start_timer(&me);
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            enter("Credential.UnAdvise")?;
            self.events.borrow_mut().take();
            self.stop_timer();
            Ok(())
        })
    }

    fn SetSelected(&self) -> Result<BOOL> {
        guard(|| {
            enter("SetSelected")?;
            self.selected.set(true);
            self.start_worker();
            // Never submit on selection.
            Ok(BOOL(0))
        })
    }

    fn SetDeselected(&self) -> Result<()> {
        guard(|| {
            enter("SetDeselected")?;
            self.selected.set(false);
            Ok(())
        })
    }

    fn GetFieldState(
        &self,
        fid: u32,
        pcpfs: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        pcpfis: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        guard(|| {
            enter("GetFieldState")?;
            self.field_state(fid, pcpfs, pcpfis)
        })
    }

    fn GetStringValue(&self, fid: u32) -> Result<PWSTR> {
        guard(|| {
            enter("GetStringValue")?;
            self.string(fid)
        })
    }

    fn GetBitmapValue(&self, fid: u32) -> Result<HBITMAP> {
        guard(|| {
            enter("GetBitmapValue")?;
            if fid != FID_LOGO {
                return Err(E_INVALIDARG.into());
            }
            bitmap::tile_bitmap().ok_or_else(|| E_NOTIMPL.into())
        })
    }

    fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
        guard(|| {
            enter("GetCheckboxValue")?;
            Err(E_NOTIMPL.into())
        })
    }

    fn GetSubmitButtonValue(&self, fid: u32) -> Result<u32> {
        guard(|| {
            enter("GetSubmitButtonValue")?;
            if fid == FID_SUBMIT {
                Ok(FID_STATUS)
            } else {
                Err(E_INVALIDARG.into())
            }
        })
    }

    fn GetComboBoxValueCount(&self, _: u32, _: *mut u32, _: *mut u32) -> Result<()> {
        guard(|| {
            enter("GetComboBoxValueCount")?;
            Err(E_NOTIMPL.into())
        })
    }

    fn GetComboBoxValueAt(&self, _: u32, _: u32) -> Result<PWSTR> {
        guard(|| {
            enter("GetComboBoxValueAt")?;
            Err(E_NOTIMPL.into())
        })
    }

    fn SetStringValue(&self, _: u32, _: &PCWSTR) -> Result<()> {
        guard(|| {
            enter("SetStringValue")?;
            Err(E_NOTIMPL.into())
        })
    }

    fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
        guard(|| {
            enter("SetCheckboxValue")?;
            Err(E_NOTIMPL.into())
        })
    }

    fn SetComboBoxSelectedValue(&self, _: u32, _: u32) -> Result<()> {
        guard(|| {
            enter("SetComboBoxSelectedValue")?;
            Err(E_NOTIMPL.into())
        })
    }

    fn CommandLinkClicked(&self, _: u32) -> Result<()> {
        guard(|| {
            enter("CommandLinkClicked")?;
            Err(E_NOTIMPL.into())
        })
    }

    fn GetSerialization(
        &self,
        pcpgsr: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        pcpcs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        ppsz: *mut PWSTR,
        pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            enter("GetSerialization")?;
            let me: ICredentialProviderCredential = self.to_interface::<ICredentialProviderCredential>();
            self.serialize(&me, pcpgsr, pcpcs, ppsz, pcpsi)
        })
    }

    fn ReportResult(
        &self,
        status: NTSTATUS,
        substatus: NTSTATUS,
        ppsz: *mut PWSTR,
        pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            enter("ReportResult")?;
            if !ppsz.is_null() {
                // SAFETY: the caller's out parameter, checked for null.
                unsafe { *ppsz = PWSTR::null() };
            }
            if !pcpsi.is_null() {
                // SAFETY: as above.
                unsafe { *pcpsi = CPSI_NONE };
            }
            let st = format!("0x{:08x}", status.0 as u32);
            let sub = format!("0x{:08x}", substatus.0 as u32);
            log::tile("ReportResult", json!({ "status": st, "substatus": sub }));
            if let Some(att) = self.view().attempt {
                tell(json!({ "event": "result", "attempt": att, "nonce": self.nonce, "status": st, "substatus": sub }));
            }
            Ok(())
        })
    }
}
