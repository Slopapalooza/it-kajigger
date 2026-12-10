//! The watch of a released native lease (contract section 11.5, N4). WS5b.
//!
//! One thread per release, started before the credential leaves the broker so that nothing it watches for is missed:
//!
//! - the Security log's failed sign-ins ([`super::seclog`]): one from the verified host, other than the type 11
//!   `0xC000010B` a good release logs, is a failed sign-in (`sidlease::on_sign_in_failure`, once); one from any other
//!   caller changes nothing and raises `native_foreign_sign_in_failure`;
//! - the lease's journaled exchange: a sign-in seen after `failed` raises `native_sign_in_after_failure`
//!   ([`Tracker`], pure).
//!
//! The account's process starts are watched for the whole route by [`super::procwatch`], and WS3 raises
//! `native_first_process_unseen` itself. The Security log may be unreadable (audit policy): the logon session still
//! decides, and the watch says so in the log. It ends when the lease closes, or after [`WATCH_MAX`].

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use kajigger_jit_common::states::ExchangeState;
use serde_json::json;

use super::correlate::{self, Account, FailureSignal, Host};
use super::seclog::FailedSignIns;
use super::Shared;
use crate::broker::sidlease;
use crate::journal::ExchangeView;

/// How often the watch looks at the Security log and the journal.
const LOOK: Duration = Duration::from_millis(250);
/// How long a lease is watched at most.
pub const WATCH_MAX: Duration = Duration::from_secs(30 * 60);
/// The most `native_foreign_sign_in_failure` events one lease raises.
const FOREIGN_MAX: u32 = 5;

/// What the watch of one lease needs.
#[derive(Debug, Clone)]
pub struct Target {
    pub lease_id: String,
    pub account: Account,
    pub host: Host,
}

/// Starts the watch and waits (at most `wait`, before anything is consumed) until the Security log is open, so a
/// failed sign-in that follows the release is not missed. A watch that is late or cannot start leaves the lease to the
/// logon session, which decides anyway (the log can be turned off by audit policy).
pub fn start(shared: &Arc<Shared>, target: Target, wait: Duration) {
    // One watch per lease: a release asked again after a refusal that kept the grant finds it running.
    if !watched().insert(target.lease_id.clone()) {
        return;
    }
    let (ready_tx, ready_rx) = mpsc::channel();
    let s = shared.clone();
    let lease_id = target.lease_id.clone();
    let spawned = std::thread::Builder::new().name("native-watch".into()).spawn(move || {
        let signins = FailedSignIns::open()
            .map_err(|e| {
                log::warn!(
                    "native lease {}: the Security log's failed sign-ins are not read: {e}",
                    target.lease_id
                )
            })
            .ok();
        let _ = ready_tx.send(());
        // A panic ends only this lease's watch, and says so (WS5b review W8): the logon session still decides.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&s, &target, signins))).is_err() {
            log::error!(
                "native lease {}: the sign-in watch failed unexpectedly; failed sign-ins are no longer read",
                target.lease_id
            );
        }
        watched().remove(&target.lease_id);
    });
    match spawned {
        Ok(_) => {
            if ready_rx.recv_timeout(wait).is_err() {
                log::warn!("native lease {lease_id}: the watch was not ready in time; the release goes on");
            }
        }
        Err(e) => {
            watched().remove(&lease_id);
            log::warn!("native lease {lease_id}: the lease cannot be watched: {e}")
        }
    }
}

/// The leases a sign-in watch runs for.
fn watched() -> MutexGuard<'static, BTreeSet<String>> {
    static WATCHED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    WATCHED.lock().unwrap_or_else(|e| e.into_inner())
}

fn run(shared: &Arc<Shared>, t: &Target, mut signins: Option<FailedSignIns>) {
    let begun = Instant::now();
    let mut tracker = Tracker::default();
    let mut foreign = 0u32;
    let mut rejected_told = false;
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(LOOK);
        if let Some(log_reader) = signins.as_mut() {
            for f in log_reader.drain() {
                match correlate::classify_failure(&f, &t.account, &t.host) {
                    FailureSignal::Rejected if !rejected_told => {
                        rejected_told = true;
                        log::info!("native lease {}: the prompt's sign-in failed (4625)", t.lease_id);
                        sidlease::on_sign_in_failure(shared, &t.lease_id);
                    }
                    FailureSignal::Foreign if foreign < FOREIGN_MAX => {
                        foreign += 1;
                        let mut core = shared.lock();
                        shared.report_event(
                            &mut core,
                            correlate::EVENT_FOREIGN_FAILURE,
                            "warning",
                            "Another program tried to sign in to the temporary administrator account and failed.",
                            json!({
                                "lease_id": t.lease_id,
                                "logon_type": f.logon_type,
                                "status": format!("0x{:08x}", f.status),
                                "sub_status": format!("0x{:08x}", f.sub_status),
                                "caller_image": f.caller_image.as_deref().map(|i| crate::util::clean_text_max(i, 512)),
                            }),
                        );
                    }
                    _ => {}
                }
            }
        }
        let (exchange, closed) = {
            let core = shared.lock();
            match core.journal.state().leases.get(&t.lease_id) {
                Some(v) => (v.exchange.clone(), v.closed.is_some()),
                None => (None, true),
            }
        };
        let (after_failure, done) = tracker.look(exchange.as_ref(), closed);
        if after_failure {
            let mut core = shared.lock();
            shared.report_event(
                &mut core,
                correlate::EVENT_SIGN_IN_AFTER_FAILURE,
                "warning",
                "The temporary administrator account signed in after its sign-in was taken as failed.",
                json!({"lease_id": t.lease_id}),
            );
        }
        if done || begun.elapsed() >= WATCH_MAX {
            return;
        }
    }
}

/// What the watch has seen of the lease's journaled exchange (pure over what [`Tracker::look`] is given).
#[derive(Debug, Default)]
pub struct Tracker {
    saw_failed: bool,
    told: bool,
}

impl Tracker {
    /// Looks at the lease once, given its exchange and whether it closed (or is gone): whether to raise
    /// `native_sign_in_after_failure` now, and whether the watch is over.
    pub fn look(&mut self, exchange: Option<&ExchangeView>, closed: bool) -> (bool, bool) {
        let Some(x) = exchange else { return (false, true) };
        if x.state == ExchangeState::Failed {
            self.saw_failed = true;
        }
        // A sign-in journaled after the credential was closed came after `failed`: a good release signs in first and
        // closes the credential after (section 11.5). Looks between the two may miss `failed` itself. The journal's
        // order decides (`signed_in_after_close`): the two dates can share a second. A lease folded before that flag
        // existed is judged by its dates.
        let after_close = matches!(x.state, ExchangeState::Authenticated | ExchangeState::Started)
            && (x.signed_in_after_close
                || x.authenticated_wall
                    .zip(x.credential_closed_wall)
                    .is_some_and(|(signed, closed)| signed > closed));
        let raise = x.authenticated_wall.is_some() && (self.saw_failed || after_close) && !self.told;
        self.told |= raise;
        (raise, closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(state: ExchangeState) -> ExchangeView {
        let mut x: ExchangeView = serde_json::from_value(json!({
            "state": "prepared",
            "grant_id": "g1",
            "prepared_wall": 90,
            "workload": "not_started",
        }))
        .unwrap();
        x.state = state;
        x.released_wall = Some(100);
        x
    }

    #[test]
    fn a_sign_in_after_failed_is_raised_once() {
        let mut t = Tracker::default();
        let failed = exchange(ExchangeState::Failed);
        assert_eq!(t.look(Some(&failed), false), (false, false));
        let mut late = exchange(ExchangeState::Authenticated);
        late.authenticated_wall = Some(104);
        assert_eq!(t.look(Some(&late), false), (true, false));
        assert_eq!(t.look(Some(&late), false), (false, false), "once");
    }

    #[test]
    fn a_sign_in_journaled_after_the_close_counts_even_when_failed_was_not_seen() {
        let mut t = Tracker::default();
        let mut late = exchange(ExchangeState::Authenticated);
        late.credential_closed_wall = Some(102);
        late.authenticated_wall = Some(104);
        assert!(t.look(Some(&late), false).0);
        // A good release: signed in, then the credential closed.
        let mut t = Tracker::default();
        let mut good = exchange(ExchangeState::Authenticated);
        good.authenticated_wall = Some(101);
        good.credential_closed_wall = Some(101);
        assert!(!t.look(Some(&good), false).0);
        // `unconfirmed` stays as it is after a late sign-in; nothing contradicts it.
        let mut t = Tracker::default();
        let mut unconfirmed = exchange(ExchangeState::Unconfirmed);
        unconfirmed.credential_closed_wall = Some(102);
        unconfirmed.authenticated_wall = Some(104);
        assert!(!t.look(Some(&unconfirmed), false).0);
    }

    /// Answer 3: the sign-in and the close can share a second; the journal's order decides. A sign-in journaled after
    /// the close in the same second raises `native_sign_in_after_failure`; one journaled before it does not.
    #[test]
    fn a_sign_in_after_the_close_in_the_same_second_is_raised() {
        let mut t = Tracker::default();
        let mut late = exchange(ExchangeState::Authenticated);
        late.credential_closed_wall = Some(102);
        late.authenticated_wall = Some(102);
        late.signed_in_after_close = true;
        assert!(t.look(Some(&late), false).0);
        let mut t = Tracker::default();
        let mut good = late.clone();
        good.signed_in_after_close = false;
        assert!(!t.look(Some(&good), false).0);
    }

    #[test]
    fn the_watch_ends_with_the_lease() {
        let mut t = Tracker::default();
        assert_eq!(t.look(None, false), (false, true));
        assert!(t.look(Some(&exchange(ExchangeState::Released)), true).1);
        assert!(!t.look(Some(&exchange(ExchangeState::Released)), false).1);
    }
}
