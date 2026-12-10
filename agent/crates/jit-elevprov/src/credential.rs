//! The one tile, "Request access from IT" (`ICredentialProviderCredential`).
//!
//! Nothing happens until the user selects it (gate review H1). The first `SetSelected` starts the worker thread
//! (`worker.rs`: `hello`, then the broker's status) and a thread timer on the prompt's own thread that copies status
//! changes onto the tile, so the prompt's events interfaces are only ever called on its thread. At Yes
//! (`GetSerialization`): while IT has not decided, the tile sends the request and keeps the prompt open
//! (`CPGSR_NO_CREDENTIAL_NOT_FINISHED`); once the broker holds a grant, it asks for the credential, packs it and
//! returns it (`CPGSR_RETURN_CREDENTIAL_FINISHED`). That wait for `release`, at most 5 seconds, is the only wait on the
//! prompt's thread (H2). The tile shows no text of its own beyond its title and the reason field's label.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use kajigger_jit_common::elevate::{AckOutcome, RELEASE_WAIT_MS};
use windows::core::{implement, ComObject, IUnknownImpl, Result, BOOL, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{E_INVALIDARG, E_NOTIMPL, E_POINTER, HWND, NTSTATUS};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::UI::Shell::{
    ICredentialProviderCredential, ICredentialProviderCredentialEvents, ICredentialProviderCredential_Impl,
    ICredentialProviderEvents, SHStrDupW, CPFIS_NONE, CPFS_DISPLAY_IN_BOTH, CPFS_DISPLAY_IN_SELECTED_TILE, CPFS_HIDDEN,
    CPGSR_NO_CREDENTIAL_NOT_FINISHED, CPGSR_RETURN_CREDENTIAL_FINISHED, CPSI_NONE,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    CREDENTIAL_PROVIDER_FIELD_STATE, CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, CREDENTIAL_PROVIDER_STATUS_ICON,
};
use windows::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

use crate::fields::{self, FID_DETAIL, FID_IMAGE, FID_LABEL, FID_REASON, FID_STATUS, FID_SUBMIT, FID_TITLE};
use crate::tile::{Shown, Tile, Yes};
use crate::worker::{self, Cmd, Link, Released};
use crate::{guard, pack, transport, ObjectCount, CLSID, PROVIDER_VERSION};

/// The provider's events interface and its context, shared with the provider.
pub type ProviderEvents = Rc<RefCell<Option<(ICredentialProviderEvents, usize)>>>;

/// How often the timer copies the broker's status onto the tile.
const TICK_MS: u32 = 200;

fn dup(s: &str) -> Result<PWSTR> {
    // SAFETY: copies a valid string into CoTaskMem memory the caller frees.
    unsafe { SHStrDupW(&HSTRING::from(s)) }
}

/// A fresh instance nonce: base64 of 16 random bytes (section 3.4). `None` when the system has no randomness to
/// give, and then the tile offers nothing.
fn new_instance() -> Option<String> {
    use base64::Engine;
    use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut b = [0u8; 16];
    // SAFETY: valid buffer; the system's preferred generator.
    unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .ok()?;
    Some(base64::engine::general_purpose::STANDARD.encode(b))
}

thread_local! {
    /// Thread timers of live tiles on this (the prompt's) thread.
    static TIMERS: RefCell<Vec<(usize, ComObject<Credential>)>> = const { RefCell::new(Vec::new()) };
}

extern "system" fn on_timer(_: HWND, _: u32, id: usize, _: u32) {
    // All of it inside the guard: a panic must never unwind into the prompt (security review F6).
    let _ = guard(|| {
        let c = TIMERS
            .try_with(|t| t.borrow().iter().find(|(i, _)| *i == id).map(|(_, c)| c.clone()))
            .ok()
            .flatten();
        if let Some(c) = c {
            let me: ICredentialProviderCredential = c.to_interface();
            c.tick(&me);
        }
        Ok(())
    });
}

#[implement(ICredentialProviderCredential)]
pub struct Credential {
    _count: ObjectCount,
    tile: RefCell<Tile>,
    link: Arc<Link>,
    instance: Option<String>,
    events: RefCell<Option<ICredentialProviderCredentialEvents>>,
    provider_events: ProviderEvents,
    timer: Cell<usize>,
    /// What the fields show now, to skip unchanged updates.
    shown: RefCell<Option<Shown>>,
}

impl Credential {
    pub fn new(provider_events: ProviderEvents) -> Credential {
        Credential {
            _count: ObjectCount::new(),
            tile: RefCell::new(Tile::new()),
            link: Link::new(),
            instance: new_instance(),
            events: RefCell::new(None),
            provider_events,
            timer: Cell::new(0),
            shown: RefCell::new(None),
        }
    }

    /// The provider is going away: the worker sends what must not be lost, then `bye`, and ends.
    pub fn shutdown(&self) {
        self.link.stop();
        self.stop_timer();
    }

    /// `GetCredentialCount`: claims the default with automatic submission when the tile may (U2, H27).
    pub fn claim_auto_default(&self) -> bool {
        self.sync();
        self.tile.borrow_mut().claim_auto_default()
    }

    /// Copies the worker's latest status into the tile.
    fn sync(&self) {
        let (status, broken) = self.link.snapshot();
        let mut t = self.tile.borrow_mut();
        if let Some(s) = status {
            t.set_status(s);
        }
        if broken {
            t.broken();
        }
    }

    /// On the timer, on the prompt's thread: shows status changes and raises the one allowed `CredentialsChanged`.
    fn tick(&self, me: &ICredentialProviderCredential) {
        self.sync();
        self.show(me);
        if self.tile.borrow_mut().take_auto_signal() {
            let pe = self.provider_events.borrow().clone();
            if let Some((ev, ctx)) = pe {
                // SAFETY: the prompt's provider events interface, on its own thread.
                let _ = unsafe { ev.CredentialsChanged(ctx) };
            }
        }
    }

    /// Pushes changed field text and visibility to the prompt.
    fn show(&self, me: &ICredentialProviderCredential) {
        let now = self.tile.borrow().shown();
        if self.shown.borrow().as_ref() == Some(&now) {
            return;
        }
        let Some(ev) = self.events.borrow().clone() else {
            return;
        };
        // SAFETY: the prompt's events interface, on its own thread.
        unsafe {
            let _ = ev.SetFieldString(me, FID_STATUS, &HSTRING::from(now.text.as_str()));
            let _ = ev.SetFieldString(me, FID_DETAIL, &HSTRING::from(now.detail.as_deref().unwrap_or("")));
            let _ = ev.SetFieldState(me, FID_DETAIL, detail_state(&now));
            let _ = ev.SetFieldState(me, FID_REASON, reason_state(&now));
        }
        *self.shown.borrow_mut() = Some(now);
    }

    fn start_timer(me: &ComObject<Credential>) {
        if me.timer.get() != 0 {
            return;
        }
        // SAFETY: a thread timer on the prompt's thread with a callback in this pinned module.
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
        // Take the entry out first and drop it after the table is released: dropping it may run `Drop`.
        let removed = TIMERS
            .try_with(|t| {
                let mut t = t.borrow_mut();
                t.iter().position(|(i, _)| *i == id).map(|p| t.swap_remove(p))
            })
            .ok()
            .flatten();
        drop(removed);
    }

    /// Starts the worker on the first selection. It connects on its own thread, never on the prompt's.
    fn start_worker(&self, window: u64) {
        let Some(instance) = self.instance.clone() else {
            self.link.fail();
            return;
        };
        let link = self.link.clone();
        let spawned = std::thread::Builder::new()
            .name("itkj-elevprov-worker".into())
            .spawn(move || {
                let l2 = link.clone();
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    // Looked up here, so the release on the prompt's thread never waits for LSA.
                    pack::prefetch_package();
                    match transport::connect() {
                        Ok(mut t) => worker::run(&link, &mut *t, instance, window, PROVIDER_VERSION),
                        Err(_) => link.fail(),
                    }
                }));
                if r.is_err() {
                    l2.fail();
                }
            });
        if spawned.is_err() {
            self.link.fail();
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
        // SAFETY: all four pointers were checked.
        unsafe {
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            *pcpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
            *ppsz = PWSTR::null();
            *pcpsi = CPSI_NONE;
        }
        self.sync();
        let yes = self.tile.borrow_mut().yes();
        match yes {
            Yes::Nothing => {}
            Yes::Submit(reason) => self.link.push(Cmd::Submit(reason)),
            Yes::Release(trigger) => {
                let got = self
                    .link
                    .release(trigger, Duration::from_millis(RELEASE_WAIT_MS as u64));
                if let Released::Credential(cred) = got {
                    match pack::serialize(cred, CLSID) {
                        Ok(cs) => {
                            self.tile.borrow_mut().released();
                            // SAFETY: as above; the prompt owns and frees the buffer from here on.
                            unsafe {
                                *pcpcs = cs;
                                *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
                            }
                            // Nothing that could fail runs after the credential is handed over: an error now would
                            // make Windows ignore the buffer, unwiped, after the broker was told `returned` (F7).
                            // The prompt closes; the tile need not be drawn again.
                            self.link.push(Cmd::Ack(AckOutcome::Returned));
                            return Ok(());
                        }
                        // The credential was wiped when packing consumed it; the broker closes it at once.
                        Err(_) => self.link.push(Cmd::Ack(AckOutcome::Dropped)),
                    }
                }
            }
        }
        self.sync();
        self.show(me);
        Ok(())
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        // Runs inside COM's `Release`: a panic must not unwind into the prompt (F6).
        let link = &self.link;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| link.stop()));
    }
}

fn detail_state(s: &Shown) -> CREDENTIAL_PROVIDER_FIELD_STATE {
    if s.detail.is_some() {
        CPFS_DISPLAY_IN_SELECTED_TILE
    } else {
        CPFS_HIDDEN
    }
}

fn reason_state(s: &Shown) -> CREDENTIAL_PROVIDER_FIELD_STATE {
    if s.reason_visible {
        CPFS_DISPLAY_IN_SELECTED_TILE
    } else {
        CPFS_HIDDEN
    }
}

impl ICredentialProviderCredential_Impl for Credential_Impl {
    fn Advise(&self, pcpce: windows::core::Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        guard(|| {
            *self.events.borrow_mut() = pcpce.cloned();
            // Windows may advise again after `CredentialsChanged`; the timer resumes only for a tile already chosen.
            if self.tile.borrow().started() {
                Credential::start_timer(&self.to_object());
            }
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            self.events.borrow_mut().take();
            self.stop_timer();
            *self.shown.borrow_mut() = None;
            Ok(())
        })
    }

    fn SetSelected(&self) -> Result<BOOL> {
        guard(|| {
            let change = self.tile.borrow_mut().select();
            if change.first {
                // The prompt's own window, which the broker's observer checks belongs to the verified process.
                let ev = self.events.borrow().clone();
                // SAFETY: the prompt's events interface, on its own thread.
                let window = ev
                    .and_then(|e| unsafe { e.OnCreatingWindow() }.ok())
                    .map_or(0, |h| h.0 as usize as u64);
                self.start_worker(window);
                Credential::start_timer(&self.to_object());
            }
            if let Some(selected) = change.report {
                self.link.push(Cmd::Selection(selected));
            }
            // Never submit on selection.
            Ok(BOOL(0))
        })
    }

    fn SetDeselected(&self) -> Result<()> {
        guard(|| {
            let change = self.tile.borrow_mut().deselect();
            if let Some(selected) = change.report {
                self.link.push(Cmd::Selection(selected));
            }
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
            if pcpfs.is_null() || pcpfis.is_null() {
                return Err(E_POINTER.into());
            }
            let shown = self.tile.borrow().shown();
            let s = match fid {
                FID_IMAGE | FID_TITLE => CPFS_DISPLAY_IN_BOTH,
                FID_LABEL => CPFS_HIDDEN,
                FID_STATUS | FID_SUBMIT => CPFS_DISPLAY_IN_SELECTED_TILE,
                FID_DETAIL => detail_state(&shown),
                FID_REASON => reason_state(&shown),
                _ => return Err(E_INVALIDARG.into()),
            };
            // SAFETY: both pointers were checked for null.
            unsafe {
                *pcpfs = s;
                *pcpfis = CPFIS_NONE;
            }
            Ok(())
        })
    }

    fn GetStringValue(&self, fid: u32) -> Result<PWSTR> {
        guard(|| {
            let t = self.tile.borrow();
            match fid {
                FID_LABEL | FID_TITLE => dup(fields::TITLE),
                FID_STATUS => dup(&t.shown().text),
                FID_DETAIL => dup(t.shown().detail.as_deref().unwrap_or("")),
                FID_REASON => dup(t.reason()),
                _ => Err(E_INVALIDARG.into()),
            }
        })
    }

    fn GetBitmapValue(&self, fid: u32) -> Result<HBITMAP> {
        guard(|| {
            if fid != FID_IMAGE {
                return Err(E_INVALIDARG.into());
            }
            fields::tile_bitmap().ok_or_else(|| E_NOTIMPL.into())
        })
    }

    fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetSubmitButtonValue(&self, fid: u32) -> Result<u32> {
        guard(|| {
            if fid == FID_SUBMIT {
                Ok(FID_STATUS)
            } else {
                Err(E_INVALIDARG.into())
            }
        })
    }

    fn GetComboBoxValueCount(&self, _: u32, _: *mut u32, _: *mut u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetComboBoxValueAt(&self, _: u32, _: u32) -> Result<PWSTR> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn SetStringValue(&self, fid: u32, psz: &PCWSTR) -> Result<()> {
        guard(|| {
            if fid != FID_REASON {
                return Err(E_INVALIDARG.into());
            }
            let text = if psz.is_null() {
                String::new()
            } else {
                // SAFETY: a valid string for the duration of the call.
                unsafe { psz.to_string() }.unwrap_or_default()
            };
            self.tile.borrow_mut().set_reason(&text);
            Ok(())
        })
    }

    fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn SetComboBoxSelectedValue(&self, _: u32, _: u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn CommandLinkClicked(&self, _: u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetSerialization(
        &self,
        pcpgsr: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        pcpcs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        ppsz: *mut PWSTR,
        pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            let me: ICredentialProviderCredential = self.to_interface();
            self.serialize(&me, pcpgsr, pcpcs, ppsz, pcpsi)
        })
    }

    /// Not expected: the elevation prompt was never seen calling it (prototype P4). Passed on when it comes.
    fn ReportResult(
        &self,
        status: NTSTATUS,
        substatus: NTSTATUS,
        ppsz: *mut PWSTR,
        pcpsi: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            if !ppsz.is_null() {
                // SAFETY: the caller's out parameter, checked for null.
                unsafe { *ppsz = PWSTR::null() };
            }
            if !pcpsi.is_null() {
                // SAFETY: as above.
                unsafe { *pcpsi = CPSI_NONE };
            }
            if self.tile.borrow().started() {
                self.link.push(Cmd::Result(status.0, substatus.0));
            }
            Ok(())
        })
    }
}
