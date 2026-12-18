//! The one credential tile, "Temporary technician access" (`ICredentialProviderCredential`).
//!
//! The credential deliberately does not implement `ICredentialProviderCredential2`. A credential with that interface
//! belongs to a Windows user: LogonUI shows it only as a sign-in option under that user's tile, or under "Other
//! user", which a workgroup PC with the default policy does not show (lab, Windows 11 24H2). Without it LogonUI lists
//! the credential as a tile of its own next to the user tiles, and its image field becomes the large tile picture,
//! which is where the QR code goes. The same tile works on the sign-in screen, the lock screen, and the unlock screen.
//!
//! Threading: LogonUI calls every method on its UI thread. The worker thread never touches COM; it only updates
//! the shared `Tile`. A UI-thread timer (every 500 ms, from `Advise` to `UnAdvise`) copies changes onto the screen
//! through LogonUI's events interface and raises `CredentialsChanged` once an approval arrives. No lock is held while
//! LogonUI is called, so LogonUI may call back into the provider at any point.

use std::cell::{Cell, RefCell};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Instant;

use kajigger_jit_common::logon::Surface;
use windows::core::{implement, ComObject, Error, IUnknownImpl, Ref, Result, BOOL, HSTRING, PWSTR};
use windows::Win32::Foundation::{E_INVALIDARG, E_NOTIMPL, E_POINTER, HWND, NTSTATUS};
use windows::Win32::Graphics::Gdi::{CreateDIBSection, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP};
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::Win32::UI::Shell::{
    ICredentialProviderCredential, ICredentialProviderCredentialEvents, ICredentialProviderCredential_Impl,
    ICredentialProviderEvents, SHStrDupW, CPFIS_NONE, CPFS_DISPLAY_IN_BOTH, CPFS_DISPLAY_IN_SELECTED_TILE, CPFS_HIDDEN,
    CPGSR_NO_CREDENTIAL_FINISHED, CPGSR_NO_CREDENTIAL_NOT_FINISHED, CPGSR_RETURN_CREDENTIAL_FINISHED, CPSI_ERROR,
    CPSI_NONE, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    CREDENTIAL_PROVIDER_FIELD_STATE, CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, CREDENTIAL_PROVIDER_STATUS_ICON,
};
use windows::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};

use crate::fields::{self, Show, FID_LOGO, FID_NEW_CODE, FIELD_COUNT};
use crate::qr::{self, Image};
use crate::tile::{text, Phase, View};
use crate::worker::{self, Shared};
use crate::{guard, ObjectCount, CLSID};

const TICK_MS: u32 = 500;

thread_local! {
    /// Credentials with a running timer, by timer ID. The strong reference is dropped in `stop_timer`.
    static TIMERS: RefCell<Vec<(usize, ComObject<Credential>)>> = const { RefCell::new(Vec::new()) };
}

#[implement(ICredentialProviderCredential)]
pub struct Credential {
    _count: ObjectCount,
    pub(crate) shared: Arc<Shared>,
    surface: Surface,
    session_id: u32,
    /// Hand the credential over as an unlock (`KerbWorkstationUnlockLogon`): only in LogonUI's unlock scenario.
    unlock_logon: bool,
    events: RefCell<Option<ICredentialProviderCredentialEvents>>,
    provider_events: RefCell<Option<(ICredentialProviderEvents, usize)>>,
    timer: Cell<usize>,
    /// What was last pushed to LogonUI.
    shown: RefCell<Option<View>>,
    /// The QR text (`Some(None)`: the logo) of the last tile bitmap LogonUI was given, by `SetFieldBitmap` or
    /// `GetBitmapValue`. Unlike `shown`, `Advise` keeps it (D3-14): a new bitmap, which LogonUI keeps for its
    /// lifetime, is made only when the code changed, not each time the lock screen advises again.
    bitmap_qr: RefCell<Option<Option<String>>>,
}

impl Credential {
    /// `surface` is what the broker is asked for; `expected_user` is the temporary account being unlocked (any other
    /// account in the released credential is refused); `unlock_logon` is true in LogonUI's unlock scenario.
    pub fn new(surface: Surface, session_id: u32, expected_user: Option<String>, unlock_logon: bool) -> Credential {
        let shared = Arc::new(Shared::new(surface));
        shared.lock().set_expected_user(expected_user);
        Credential {
            _count: ObjectCount::new(),
            shared,
            surface,
            session_id,
            unlock_logon,
            events: RefCell::new(None),
            provider_events: RefCell::new(None),
            timer: Cell::new(0),
            shown: RefCell::new(None),
            bitmap_qr: RefCell::new(None),
        }
    }

    pub fn set_provider_events(&self, ev: Option<(ICredentialProviderEvents, usize)>) {
        *self.provider_events.borrow_mut() = ev;
    }

    /// Whether `GetCredentialCount` may ask for auto-logon with this tile (never after the credential hold).
    pub fn autologon_ready(&self) -> bool {
        let mut tile = self.shared.lock();
        tile.tick(Instant::now());
        tile.autologon_ready()
    }

    /// Stops the worker and timer and wipes any credential (provider released or unadvised).
    pub fn shutdown(&self) {
        self.stop_timer();
        self.shared.lock().stop();
        self.shared.notify();
        self.events.borrow_mut().take();
        self.provider_events.borrow_mut().take();
    }

    fn start(&self, generation: Option<u64>) {
        if let Some(g) = generation {
            if !worker::spawn(self.shared.clone(), g, self.surface, self.session_id) {
                self.shared.lock().unreachable(g);
            }
        }
    }

    fn start_timer(&self, me: ComObject<Credential>) {
        if self.timer.get() != 0 {
            return;
        }
        // SAFETY: a thread timer with a callback in this module; it is killed before the credential can be released
        // (the timer table holds a reference until then), so the module stays loaded while it exists.
        let id = unsafe { SetTimer(None, 0, TICK_MS, Some(on_timer)) };
        if id == 0 {
            return;
        }
        self.timer.set(id);
        let _ = TIMERS.try_with(|t| t.borrow_mut().push((id, me)));
    }

    fn stop_timer(&self) {
        let id = self.timer.replace(0);
        if id == 0 {
            return;
        }
        // SAFETY: kills the thread timer this credential created on this thread.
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

    /// Copies the tile's current view onto the screen and raises `CredentialsChanged` after an approval.
    fn refresh(&self, me: &ICredentialProviderCredential) {
        let now = Instant::now();
        let (view, signal, start, holding) = {
            let mut tile = self.shared.lock();
            tile.tick(now);
            let start = tile.start_due(now);
            (
                tile.view(now),
                tile.take_signal(),
                start,
                tile.autologon_ready() || tile.pending(),
            )
        };
        self.start(start);
        if self.events.borrow().is_none() && !holding {
            // Un-advised with no challenge running and nothing left to wipe on time: the timer was only kept for
            // those.
            self.stop_timer();
            return;
        }
        if tile_changed(&view, &self.shown.borrow()) {
            let events = self.events.borrow().clone();
            if let Some(ev) = events {
                let old = self.shown.borrow().clone();
                push(&ev, me, &view, old.as_ref(), &self.bitmap_qr);
            }
            *self.shown.borrow_mut() = Some(view);
        }
        if signal {
            let pe = self.provider_events.borrow().clone();
            if let Some((ev, ctx)) = pe {
                // SAFETY: LogonUI's events interface, called on its own thread.
                let _ = unsafe { ev.CredentialsChanged(ctx) };
            }
        }
    }

    fn view(&self) -> View {
        self.shared.lock().view(Instant::now())
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        let id = self.timer.replace(0);
        if id != 0 {
            // SAFETY: kills a timer this credential created.
            let _ = unsafe { KillTimer(None, id) };
        }
        self.shared.lock().stop();
        self.shared.notify();
    }
}

/// Whether LogonUI needs a new tile bitmap (pure): it was never given one, or the one it has shows another code.
fn bitmap_needed(given: Option<&Option<String>>, qr: &Option<String>) -> bool {
    given != Some(qr)
}

fn tile_changed(view: &View, shown: &Option<View>) -> bool {
    shown.as_ref() != Some(view)
}

fn field_state(s: Show) -> CREDENTIAL_PROVIDER_FIELD_STATE {
    match s {
        Show::Hidden => CPFS_HIDDEN,
        Show::Selected => CPFS_DISPLAY_IN_SELECTED_TILE,
        Show::Both => CPFS_DISPLAY_IN_BOTH,
    }
}

/// Sends LogonUI the fields that differ from what it shows.
fn push(
    ev: &ICredentialProviderCredentialEvents,
    me: &ICredentialProviderCredential,
    v: &View,
    old: Option<&View>,
    bitmap_qr: &RefCell<Option<Option<String>>>,
) {
    for fid in 0..FIELD_COUNT {
        if fid == FID_LOGO {
            if bitmap_needed(bitmap_qr.borrow().as_ref(), &v.qr) {
                if let Some(bmp) = tile_bitmap(v) {
                    // SAFETY: LogonUI's events interface on its own thread. The bitmap is not deleted afterwards:
                    // whether LogonUI copies it is not documented, and deleting a handle it still uses would break
                    // the tile. At most one bitmap per new code is left to process exit (`bitmap_qr`, D3-14).
                    if unsafe { ev.SetFieldBitmap(me, fid, bmp) }.is_ok() {
                        *bitmap_qr.borrow_mut() = Some(v.qr.clone());
                    }
                }
            }
            continue;
        }
        let new_s = fields::string(fid, v);
        let new_show = fields::show(fid, v);
        let (old_s, old_show) = match old {
            Some(o) => (fields::string(fid, o), Some(fields::show(fid, o))),
            None => (None, None),
        };
        if new_s != old_s || old.is_none() {
            if let Some(s) = &new_s {
                // SAFETY: as above; the string outlives the call.
                let _ = unsafe { ev.SetFieldString(me, fid, &HSTRING::from(s.as_str())) };
            }
        }
        if Some(new_show) != old_show {
            // SAFETY: as above.
            let _ = unsafe { ev.SetFieldState(me, fid, field_state(new_show)) };
        }
    }
}

fn canvas() -> u32 {
    // SAFETY: no arguments.
    qr::canvas_for_dpi(unsafe { GetDpiForSystem() })
}

fn tile_bitmap(v: &View) -> Option<HBITMAP> {
    let side = canvas();
    let img = match &v.qr {
        Some(t) => qr::render_qr(t, side)?,
        None => qr::render_logo(side),
    };
    hbitmap(&img)
}

/// A 32-bit top-down DIB section holding `img`. The caller owns it.
fn hbitmap(img: &Image) -> Option<HBITMAP> {
    let side = i32::try_from(img.side).ok()?;
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: side,
            biHeight: -side,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits = std::ptr::null_mut();
    // SAFETY: `bmi` describes a top-down 32-bit image; `bits` receives the pixel memory.
    let bmp = unsafe { CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0) }.ok()?;
    if bits.is_null() {
        return None;
    }
    // SAFETY: the DIB section holds side * side 32-bit pixels, the same count as `img.pixels`.
    unsafe { std::ptr::copy_nonoverlapping(img.pixels.as_ptr(), bits as *mut u32, img.pixels.len()) };
    Some(bmp)
}

fn dup(s: &str) -> Result<PWSTR> {
    // SAFETY: copies a valid string into CoTaskMem memory the caller frees.
    unsafe { SHStrDupW(&HSTRING::from(s)) }
}

unsafe extern "system" fn on_timer(_hwnd: HWND, _msg: u32, id: usize, _time: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let found = TIMERS
            .try_with(|t| t.borrow().iter().find(|(i, _)| *i == id).map(|(_, c)| c.clone()))
            .ok()
            .flatten();
        if let Some(c) = found {
            let me: ICredentialProviderCredential = c.to_interface::<ICredentialProviderCredential>();
            c.refresh(&me);
        }
    }));
}

impl ICredentialProviderCredential_Impl for Credential_Impl {
    fn Advise(&self, pcpce: Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        guard(|| {
            *self.events.borrow_mut() = pcpce.cloned();
            *self.shown.borrow_mut() = None;
            self.start_timer(self.to_object());
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            self.events.borrow_mut().take();
            // Same rule as a deselect: a running challenge goes on (the lock screen un-advises the tile when it
            // returns to its curtain), and an approved credential survives an un-advise/re-advise while LogonUI
            // re-enumerates after `CredentialsChanged`. The timer keeps running so an approval still raises
            // `CredentialsChanged` and the credential is still wiped when `CREDENTIAL_HOLD` passes; it stops itself
            // once neither is left.
            let holding = {
                let mut tile = self.shared.lock();
                tile.deselect();
                tile.autologon_ready() || tile.pending()
            };
            self.shared.notify();
            if !holding {
                self.stop_timer();
            }
            Ok(())
        })
    }

    fn SetSelected(&self) -> Result<BOOL> {
        guard(|| {
            let g = self.shared.lock().select(Instant::now());
            self.start(g);
            // Never auto-submit on selection: only an approved credential triggers sign-in.
            Ok(BOOL(0))
        })
    }

    fn SetDeselected(&self) -> Result<()> {
        guard(|| {
            self.shared.lock().deselect();
            self.shared.notify();
            Ok(())
        })
    }

    fn GetFieldState(
        &self,
        dwfieldid: u32,
        pcpfs: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        pcpfis: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        guard(|| {
            if pcpfs.is_null() || pcpfis.is_null() {
                return Err(E_POINTER.into());
            }
            if dwfieldid >= FIELD_COUNT {
                return Err(E_INVALIDARG.into());
            }
            let s = fields::show(dwfieldid, &self.view());
            // SAFETY: both pointers were checked for null and are LogonUI's out parameters.
            unsafe {
                *pcpfs = field_state(s);
                *pcpfis = CPFIS_NONE;
            }
            Ok(())
        })
    }

    fn GetStringValue(&self, dwfieldid: u32) -> Result<PWSTR> {
        guard(|| {
            if dwfieldid >= FIELD_COUNT || dwfieldid == FID_LOGO {
                return Err(E_INVALIDARG.into());
            }
            dup(&fields::string(dwfieldid, &self.view()).unwrap_or_default())
        })
    }

    fn GetBitmapValue(&self, dwfieldid: u32) -> Result<HBITMAP> {
        guard(|| {
            if dwfieldid != FID_LOGO {
                return Err(E_INVALIDARG.into());
            }
            let view = self.view();
            let bmp = tile_bitmap(&view).ok_or_else(|| Error::from(E_NOTIMPL))?;
            *self.bitmap_qr.borrow_mut() = Some(view.qr.clone());
            Ok(bmp)
        })
    }

    fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn GetSubmitButtonValue(&self, _: u32) -> Result<u32> {
        Err(E_NOTIMPL.into())
    }

    fn GetComboBoxValueCount(&self, _: u32, _: *mut u32, _: *mut u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn GetComboBoxValueAt(&self, _: u32, _: u32) -> Result<PWSTR> {
        Err(E_NOTIMPL.into())
    }

    fn SetStringValue(&self, _: u32, _: &windows::core::PCWSTR) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn SetComboBoxSelectedValue(&self, _: u32, _: u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn CommandLinkClicked(&self, dwfieldid: u32) -> Result<()> {
        guard(|| {
            if dwfieldid != FID_NEW_CODE {
                return Err(E_INVALIDARG.into());
            }
            let g = self.shared.lock().new_code(Instant::now());
            self.shared.notify();
            self.start(g);
            let me: ICredentialProviderCredential = self.to_interface::<ICredentialProviderCredential>();
            self.refresh(&me);
            Ok(())
        })
    }

    fn GetSerialization(
        &self,
        pcpgsr: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        pcpcs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        ppszoptionalstatustext: *mut PWSTR,
        pcpsioptionalstatusicon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            if pcpgsr.is_null()
                || pcpcs.is_null()
                || ppszoptionalstatustext.is_null()
                || pcpsioptionalstatusicon.is_null()
            {
                return Err(E_POINTER.into());
            }
            // SAFETY: all four pointers were checked and are LogonUI's out parameters.
            unsafe {
                *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
                *pcpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
                *ppszoptionalstatustext = PWSTR::null();
                *pcpsioptionalstatusicon = CPSI_NONE;
            }
            // Without an approved credential there is nothing to submit (for example the Enter key on the tile).
            // `tick` first: a credential past `CREDENTIAL_HOLD` is wiped, not submitted.
            let taken = {
                let mut tile = self.shared.lock();
                tile.tick(Instant::now());
                tile.take_credential()
            };
            let Some(cred) = taken else {
                return Ok(());
            };
            match crate::pack::serialize(cred, self.unlock_logon, CLSID) {
                // SAFETY: as above. LogonUI owns the serialization buffer from here on.
                Ok(s) => unsafe {
                    *pcpcs = s;
                    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
                },
                Err(_) => {
                    self.shared.lock().serialization_failed();
                    // SAFETY: as above.
                    unsafe {
                        *pcpgsr = CPGSR_NO_CREDENTIAL_FINISHED;
                        *pcpsioptionalstatusicon = CPSI_ERROR;
                        if let Ok(t) = dup(text::SIGNIN_FAILED) {
                            *ppszoptionalstatustext = t;
                        }
                    }
                }
            }
            Ok(())
        })
    }

    fn ReportResult(
        &self,
        ntsstatus: NTSTATUS,
        _ntssubstatus: NTSTATUS,
        ppszoptionalstatustext: *mut PWSTR,
        pcpsioptionalstatusicon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            if !ppszoptionalstatustext.is_null() {
                // SAFETY: LogonUI's out parameter, checked for null.
                unsafe { *ppszoptionalstatustext = PWSTR::null() };
            }
            if !pcpsioptionalstatusicon.is_null() {
                // SAFETY: as above.
                unsafe { *pcpsioptionalstatusicon = CPSI_NONE };
            }
            let failed = {
                let mut tile = self.shared.lock();
                let was_signing_in = *tile.phase() == Phase::SigningIn;
                tile.sign_in_result(ntsstatus.is_ok());
                was_signing_in && ntsstatus.is_err()
            };
            if failed && !ppszoptionalstatustext.is_null() && !pcpsioptionalstatusicon.is_null() {
                // SAFETY: as above.
                unsafe {
                    if let Ok(t) = dup(text::SIGNIN_FAILED) {
                        *ppszoptionalstatustext = t;
                    }
                    *pcpsioptionalstatusicon = CPSI_ERROR;
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tile_bitmap_is_made_only_for_a_new_code() {
        let code = Some("https://example.invalid/q/1".to_string());
        assert!(bitmap_needed(None, &code), "never given one");
        assert!(!bitmap_needed(Some(&code), &code), "the same code after another Advise");
        assert!(bitmap_needed(Some(&code), &Some("https://example.invalid/q/2".into())), "Get a new code");
        assert!(bitmap_needed(Some(&code), &None), "back to the logo");
        assert!(!bitmap_needed(Some(&None), &None));
    }
}
