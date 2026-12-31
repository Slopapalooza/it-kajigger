//! The capability report v2 (D26, `docs/jit-admin.md` section 12, `docs/jit-capability-matrix.md`). WS4.
//!
//! The broker detects its platform's security configuration, matches it against the certification table it ships
//! with, and reports one state per route (`certified`, `handoff`, `unsupported`, `off`) with a reason. It refuses a
//! route it does not report as usable, whatever the server asks.
//!
//! [`compute`] is the pure part (facts and overrides in, report out) and carries the tests; [`capabilities`] detects
//! the facts (cached for [`FACTS_TTL`]) and applies the `route_overrides` of the policy in force
//! ([`set_route_overrides`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kajigger_jit_common::consts::{CREDPROV_CLSID, ELEVPROV_CLSID};
use kajigger_jit_common::states::{AutoRules, Continuation, Identity, ObservationLevel, Route, RouteState};

use crate::sys;
use crate::sys::platform::ProductType;
use crate::wire::v2::{
    CapOs, Capabilities, CredentialProviderFacts, EnforcementProvider, LogonRightFacts, Providers, RouteReport,
    RouteReports, ScanProvider, SecurityFacts, SurfaceRow,
};
use crate::wire::RouteOverride;

/// The certification table revision as a literal, for [`MATRIX_REV`] and [`REPORTED_MATRIX_REV`].
macro_rules! matrix_rev {
    () => {
        "2026.12.2"
    };
}

/// The certification table revision (`docs/jit-capability-matrix.md`). Raised with every row change.
#[cfg_attr(feature = "lab-certification", allow(dead_code))] // A lab build reports `REPORTED_MATRIX_REV` only.
pub const MATRIX_REV: &str = matrix_rev!();

/// The `matrix_rev` this build reports: [`MATRIX_REV`], with `-lab` in a lab certification build (feature
/// `lab-certification`), so every capability report and the server show the build is one.
#[cfg(not(feature = "lab-certification"))]
pub const REPORTED_MATRIX_REV: &str = MATRIX_REV;
/// The `matrix_rev` this build reports: [`MATRIX_REV`], with `-lab` in a lab certification build (feature
/// `lab-certification`), so every capability report and the server show the build is one.
#[cfg(feature = "lab-certification")]
pub const REPORTED_MATRIX_REV: &str = concat!(matrix_rev!(), "-lab");
/// The capability report version.
pub const REPORT_V: u32 = 2;
/// The adapter revision of every route in this build.
pub const ADAPTER_REV: u32 = 1;
/// How long detected facts are reused before they are read again.
pub const FACTS_TTL: Duration = Duration::from_secs(300);

/// Route reasons (section 12.1).
pub mod reason {
    pub const NOT_INSTALLED: &str = "not_installed";
    pub const OS_BUILD: &str = "os_build";
    pub const PRODUCT_TYPE: &str = "product_type";
    pub const ADMIN_PROTECTION: &str = "admin_protection";
    pub const JOIN: &str = "join";
    pub const UAC_SETTING: &str = "uac_setting";
    /// Another product's sign-in add-on is registered, and the policy does not allow it (`native_other_providers`).
    pub const CREDENTIAL_PROVIDERS: &str = "credential_providers";
    /// Another product's sign-in add-on is not validly signed, or someone other than an administrator can change it.
    pub const CREDENTIAL_PROVIDERS_UNVERIFIED: &str = "credential_providers_unverified";
    /// A credential provider filter is registered. No setting allows one.
    pub const CREDENTIAL_PROVIDER_FILTERS: &str = "credential_provider_filters";
    pub const LOGON_RIGHTS: &str = "logon_rights";
    pub const POLICY: &str = "policy";
    pub const OVERRIDE: &str = "override";
}

/// One native-route row of the certification table (matrix section 1 and 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeRow {
    /// The Windows feature release (`25H2`); certification is per feature release.
    pub feature_release: &'static str,
    /// The build number that feature release has (the third part of `10.0.26200.x`).
    pub build: u32,
    /// The route is offered on this feature release: `unsupported` (`not_installed`) where it is not.
    pub offered: bool,
    /// The end-to-end lab ran the acceptance tests on this feature release and passed them (matrix section 5). An offered
    /// row that is not acceptance tested is reported as such (`acceptance_tested` false), and the portal says so.
    pub acceptance_tested: bool,
    /// What the observer reads without opening "Show more details".
    pub observation: ObservationLevel,
    /// The observer may open "Show more details" (matrix section 2): only then is `observation` `path` where the path
    /// hides behind it. Without it nearly every prompt is `unidentified`, which `native_unidentified` denies by default.
    pub opening_certified: bool,
    /// How a prompt continues after release (gate P1).
    pub continuation: Continuation,
    /// Readings of long command lines were measured whole (check N7); until then a reading longer than 256
    /// characters counts as cut.
    pub long_command_lines: bool,
    /// How long a native prompt stays open, in seconds: Windows closes it about this long after it opens or after the
    /// last input in it (pointer movement included), so never earlier than this after the Yes that sent the request
    /// (gate P1; matrix section 1). The native route's wait budget is bounded by it (contract `native_wait_s`).
    pub prompt_limit_s: u32,
}

/// Automatic rules on the native route (`auto_rules`): `off` on every row, for good (gate review C1 and its rerun
/// ruling). Rerun R2 failed: the prompt's location line is the requesting program's own command line, so nothing read
/// from a prompt may approve it without a person. Rows have no field for it, so no row can turn it on; it returns only
/// in a later contract, with a source for the started file the requesting program cannot set.
pub const NATIVE_AUTO_RULES: AutoRules = AutoRules::Off;

/// The prompt limit where no certified row gives one: Windows closes the prompt about 122 seconds after it opens or
/// after the last input in it (pointer movement included), as the prototype measured it (P1t, matrix section 1).
pub const PROMPT_LIMIT_S: u32 = 122;

/// A feature release the route is offered on before the end-to-end lab has run there (the maintainer's decision of
/// 2026-12-30, matrix section 1). The values are the prototype's, measured on 25H2 only.
const fn untested(feature_release: &'static str, build: u32) -> NativeRow {
    NativeRow {
        feature_release,
        build,
        offered: true,
        acceptance_tested: false,
        observation: ObservationLevel::NamePublisher,
        opening_certified: true,
        continuation: Continuation::UserYes,
        long_command_lines: false,
        prompt_limit_s: PROMPT_LIMIT_S,
    }
}

/// The native route's table. No row is acceptance tested yet. The prototype measured 25H2, on builds 26200.7840 (gates)
/// and 26200.9974 (reruns R1 to R9); the prompt limit of 122 s held on both (R3, R4). Nothing was measured on the other
/// releases: where the prompt's layout is not one the observer knows, the prompt is `unidentified`, never misread.
pub const NATIVE_ROWS: &[NativeRow] = &[
    untested("25H2", 26200),
    untested("26H2", 26300),
    untested("24H2", 26100),
    untested("23H2", 22631),
    untested("22H2", 22621),
    untested("21H2", 22000),
    // Windows 10
    untested("22H2", 19045),
    untested("21H2", 19044),
];

/// The table this build matches devices against. A lab certification build (feature `lab-certification`) uses the same
/// one and differs only in the `matrix_rev` it reports, so a lab's results are never taken for a release build's.
const ACTIVE_ROWS: &[NativeRow] = NATIVE_ROWS;

/// How a device may be joined for the native route. The released account is a local one that the credential names with
/// the computer's name, so a domain changes nothing the route relies on. Joined to Entra ID alone was not asked for or
/// tried, and `unknown` is never accepted.
const JOINS: [&str; 3] = ["workgroup", "domain", "hybrid"];

/// What the module has installed that the routes need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    /// The QR sign-in credential provider is registered.
    pub credprov_registered: bool,
    /// The install state's QR sign-in choice (`None` when the install state could not be read).
    pub qr_login: Option<bool>,
    /// The elevation credential provider (native route) is registered.
    pub elevprov_registered: bool,
}

/// Everything the report is computed from.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    /// `10.0.26200.7840`
    pub build: String,
    pub feature_release: Option<String>,
    pub product_type: ProductType,
    /// `x64 | arm64 | x86`, as the platform reports it.
    pub arch: String,
    pub security: SecurityFacts,
    pub scan: ScanProvider,
    pub is_vm: bool,
    pub install: Install,
    /// The policy's `native_other_providers`: other products' sign-in add-ons do not turn the native route off, as long
    /// as each one passes [`crate::evidence::protected_component`].
    pub other_providers_allowed: bool,
}

/// The build number (third part) of a `major.minor.build.ubr` text; 0 when it cannot be read.
fn build_number(build: &str) -> u32 {
    build.split('.').nth(2).and_then(|b| b.parse().ok()).unwrap_or(0)
}

/// The report's architecture name (`x86_64`, `aarch64`, `x86`) for the platform's (`x64`, `arm64`, `x86`).
pub fn arch_name(arch: &str) -> &str {
    match arch {
        "x64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
}

/// Whether a `route_overrides` entry turns `route` off on `build`: the grant gate's compare
/// ([`crate::grant::route_overridden`], [`crate::grant::build_within`]), the only copy, so the route the report shows
/// off is the route the broker refuses.
fn overridden(overrides: &[RouteOverride], route: Route, build: &str) -> bool {
    crate::grant::route_overridden(overrides, route, build)
}

/// The native route's state and reason, and the table row it matched (first failing check wins, in the order of
/// matrix section 3).
fn native_state<'a>(facts: &Facts, rows: &'a [NativeRow]) -> (RouteState, Option<&'static str>, Option<&'a NativeRow>) {
    let unsupported = |r| (RouteState::Unsupported, Some(r), None);
    if facts.product_type != ProductType::Workstation {
        return unsupported(reason::PRODUCT_TYPE);
    }
    let build = build_number(&facts.build);
    let Some(row) = rows
        .iter()
        .find(|r| r.build == build && facts.feature_release.as_deref() == Some(r.feature_release))
    else {
        return unsupported(reason::OS_BUILD);
    };
    let s = &facts.security;
    if s.admin_protection {
        return unsupported(reason::ADMIN_PROTECTION);
    }
    if !JOINS.contains(&s.join.as_str()) {
        return unsupported(reason::JOIN);
    }
    if !s.uac.enabled
        || !matches!(s.uac.user_prompt.as_str(), "credential" | "credential_secure")
        || !s.uac.secure_desktop
    {
        return unsupported(reason::UAC_SETTING);
    }
    // Another product's credential provider runs inside the elevation prompt, next to the released password.
    // Remote-support tools often install one. It turns the native route off for the whole device unless the policy allows
    // other providers (`native_other_providers`) and each one is validly signed and only administrators can change it.
    // The facts are read again for every attempt and release, so a provider added or replaced meanwhile counts at once.
    // Filters stay refused, whatever the policy says.
    let others = &s.credential_providers;
    if others.filters > 0 {
        return unsupported(reason::CREDENTIAL_PROVIDER_FILTERS);
    }
    if others.unverified > 0 {
        return unsupported(reason::CREDENTIAL_PROVIDERS_UNVERIFIED);
    }
    if others.third_party > 0 && !facts.other_providers_allowed {
        return unsupported(reason::CREDENTIAL_PROVIDERS);
    }
    if s.logon_rights.temp_account_interactive != "allowed" || s.logon_rights.smartcard_required {
        return unsupported(reason::LOGON_RIGHTS);
    }
    // Matrix section 1: the elevation provider is registered only where the row offers the route.
    if !row.offered || !facts.install.elevprov_registered {
        return unsupported(reason::NOT_INSTALLED);
    }
    (RouteState::Certified, None, Some(row))
}

fn report(state: RouteState, reason: Option<&str>, identity: Identity) -> RouteReport {
    RouteReport {
        state,
        adapter_rev: ADAPTER_REV,
        reason: reason.map(str::to_string),
        identity,
        observation: None,
        continuation: None,
        auto_rules: None,
        acceptance_tested: None,
    }
}

/// Applies an override: `off`/`override` whatever the device's own state.
fn with_override(mut r: RouteReport, off: bool) -> RouteReport {
    if off {
        r.state = RouteState::Off;
        r.reason = Some(reason::OVERRIDE.into());
    }
    r
}

/// The report for these facts and overrides, matched against `rows` (pure).
pub fn compute(facts: &Facts, overrides: &[RouteOverride], rows: &[NativeRow]) -> Capabilities {
    let off = |route| overridden(overrides, route, &facts.build);
    let temp_accounts = if facts.product_type == ProductType::DomainController {
        Err(reason::PRODUCT_TYPE)
    } else if facts.security.admin_protection {
        Err(reason::ADMIN_PROTECTION)
    } else {
        Ok(())
    };

    let fixed_task = with_override(
        report(RouteState::Certified, None, Identity::BrokerTask),
        off(Route::FixedTask),
    );
    let managed_launch = with_override(
        match temp_accounts {
            Ok(()) => report(RouteState::Certified, None, Identity::TempAccount),
            Err(r) => report(RouteState::Unsupported, Some(r), Identity::TempAccount),
        },
        off(Route::ManagedLaunch),
    );
    let technician_login = with_override(
        match (temp_accounts, &facts.install) {
            (Err(r), _) => report(RouteState::Unsupported, Some(r), Identity::TempLogin),
            (
                Ok(()),
                Install {
                    qr_login: Some(false), ..
                },
            ) => report(RouteState::Off, Some(reason::POLICY), Identity::TempLogin),
            (
                Ok(()),
                Install {
                    credprov_registered: false,
                    ..
                },
            ) => report(
                RouteState::Unsupported,
                Some(reason::NOT_INSTALLED),
                Identity::TempLogin,
            ),
            (Ok(()), _) => report(RouteState::Certified, None, Identity::TempLogin),
        },
        off(Route::TechnicianLogin),
    );
    let (state, why, row) = native_state(facts, rows);
    let mut native_uac = with_override(report(state, why, Identity::TempAccount), off(Route::NativeUac));
    let native_row = row.filter(|_| native_uac.state == RouteState::Certified);
    native_uac.observation = Some(native_row.map_or(ObservationLevel::None, observation_level));
    native_uac.continuation = native_row.map(|row| row.continuation);
    native_uac.acceptance_tested = native_row.map(|row| row.acceptance_tested);
    // Native route only, always set, always `off` (C1, rerun ruling).
    native_uac.auto_rules = Some(NATIVE_AUTO_RULES);

    let surfaces = surfaces(
        managed_launch.state == RouteState::Certified,
        fixed_task.state == RouteState::Certified,
        native_uac.state == RouteState::Certified,
        technician_login.state == RouteState::Certified,
    );

    Capabilities {
        v: REPORT_V,
        matrix_rev: REPORTED_MATRIX_REV.into(),
        os: CapOs {
            build: facts.build.clone(),
            feature_release: facts.feature_release.clone(),
            product_type: facts.product_type.as_str().into(),
            arch: arch_name(&facts.arch).into(),
        },
        security: facts.security.clone(),
        providers: Providers {
            scan: facts.scan.clone(),
            // This build has the baseline enforcement profile only (`strict_descendants` is false; grants that
            // require `strict` are refused).
            enforcement: EnforcementProvider {
                profile: "baseline".into(),
                rev: 1,
                strict: false,
            },
        },
        routes: RouteReports {
            fixed_task,
            managed_launch,
            native_uac,
            technician_login,
        },
        surfaces,
        is_vm: facts.is_vm,
        offline: true,
    }
}

/// The surface table (matrix section 4) for this device: native columns only where the native route is certified,
/// and a route only where it is certified; elsewhere the row offers its `alternative`.
fn surfaces(managed: bool, fixed: bool, native: bool, technician: bool) -> Vec<SurfaceRow> {
    struct Row {
        surface: &'static str,
        route: Option<Route>,
        detected: &'static str,
        evidence: &'static str,
        exact_binding: bool,
        broker_launch: bool,
        native_continuation: bool,
        closure_verified: bool,
        alternative: Option<&'static str>,
    }
    let explicit = |surface, route: Route, usable: bool, alternative| Row {
        surface,
        route: usable.then_some(route),
        detected: "explicit",
        evidence: if usable { "file" } else { "none" },
        exact_binding: usable,
        broker_launch: usable,
        native_continuation: false,
        closure_verified: usable,
        // Matrix section 4: the explicit surfaces have no alternative where their route works.
        alternative: (!usable).then_some(alternative),
    };
    // A native surface where the route is certified; otherwise the module sees no prompt and offers the alternative.
    let native_row = |surface, takes_route: bool, closure: bool, alternative| Row {
        surface,
        route: (native && takes_route).then_some(Route::NativeUac),
        detected: if native { "prompt_only" } else { "no" },
        evidence: if native { "observed" } else { "none" },
        exact_binding: false,
        broker_launch: false,
        native_continuation: native && takes_route,
        closure_verified: native && takes_route && closure,
        alternative,
    };
    let rows = [
        explicit("context_menu", Route::ManagedLaunch, managed, "technician"),
        explicit("session_ui", Route::ManagedLaunch, managed, "technician"),
        explicit(
            "catalog",
            if managed {
                Route::ManagedLaunch
            } else {
                Route::FixedTask
            },
            managed || fixed,
            "technician",
        ),
        native_row(
            "manifest_elevation",
            true,
            true,
            Some(if managed { "managed_launch" } else { "technician" }),
        ),
        native_row(
            "windows_installer",
            true,
            false,
            Some(if managed { "managed_launch" } else { "fixed_task" }),
        ),
        native_row("script_host", false, false, Some("fixed_task")),
        native_row("self_updater", true, true, Some("fixed_task")),
        native_row("com_elevation", false, false, Some("fixed_task")),
        native_row("packaged_app", true, true, Some("technician")),
        Row {
            surface: "task_or_service",
            route: fixed.then_some(Route::FixedTask),
            detected: "no",
            evidence: "none",
            exact_binding: false,
            broker_launch: false,
            native_continuation: false,
            closure_verified: fixed,
            alternative: Some("fixed_task"),
        },
        Row {
            surface: "remote_desktop",
            route: None,
            detected: "no",
            evidence: "none",
            exact_binding: false,
            broker_launch: false,
            native_continuation: false,
            closure_verified: false,
            alternative: Some(if technician { "technician_login" } else { "technician" }),
        },
        Row {
            surface: "remote_support",
            route: None,
            detected: "no",
            evidence: "none",
            exact_binding: false,
            broker_launch: false,
            native_continuation: false,
            closure_verified: false,
            alternative: None,
        },
    ];
    rows.into_iter()
        .map(|r| SurfaceRow {
            surface: r.surface.into(),
            route: r.route,
            detected: r.detected.into(),
            evidence: r.evidence.into(),
            exact_binding: r.exact_binding,
            broker_launch: r.broker_launch,
            native_continuation: r.native_continuation,
            // Windows or the user starts the program on every surface; nothing here prevents execution.
            execution_prevention: false,
            closure_verified: r.closure_verified,
            alternative: r.alternative.map(str::to_string),
        })
        .collect()
}

// ------------------------------------------------------------------ detection

/// The providers (or filters) that are neither Windows' own nor this module's.
#[derive(Debug, Default, PartialEq, Eq)]
struct Others {
    count: u32,
    /// How many of them [`crate::evidence::protected_component`] refuses.
    unverified: u32,
    /// Each one in words, for the log.
    notes: Vec<String>,
}

/// Finds the providers (or filters) that are neither Windows' own nor this module's. An entry whose DLL cannot be
/// checked counts, as unverified; a list that cannot be read counts as one such entry (fail closed). `Disabled` removes a
/// provider from the count, as Windows documents for providers; a filter counts whatever its `Disabled` value, as nothing
/// says Windows skips one (security review F16).
fn third_party(which: &str, own: &[&str], system32: &std::path::Path) -> Others {
    match sys::platform::credential_provider_entries(which) {
        Ok(entries) => others_among(entries, which, own, system32),
        Err(e) => Others {
            count: 1,
            unverified: 1,
            notes: vec![format!("{which} could not be read: {e}")],
        },
    }
}

/// [`third_party`] for a list already read. A provider for which Windows has nothing to load is only logged: no foreign
/// code reaches the prompt through it, and many devices still list providers that Windows itself no longer has. It
/// counts again as soon as a program is registered for it, as this runs for every attempt and every release.
fn others_among(
    entries: Vec<sys::platform::ProviderEntry>,
    which: &str,
    own: &[&str],
    system32: &std::path::Path,
) -> Others {
    let providers = which == "Credential Providers";
    let mut others = Others::default();
    for entry in entries {
        if (entry.disabled && providers) || own.iter().any(|c| c.eq_ignore_ascii_case(&entry.clsid)) {
            continue;
        }
        let full = entry.dll.as_deref().map(|dll| {
            if dll.contains('\\') {
                dll.to_string()
            } else {
                format!("{}\\{dll}", system32.display())
            }
        });
        if full
            .as_deref()
            .is_some_and(|dll| crate::evidence::windows_component(dll, system32))
        {
            continue;
        }
        if providers && entry.loads_nothing {
            others.notes.push(crate::util::clean_text(&format!(
                "{which} {} (no DLL): not counted: Windows has nothing to load for it",
                entry.clsid
            )));
            continue;
        }
        others.count += 1;
        let checked = match full.as_deref() {
            Some(dll) => crate::evidence::protected_component(dll),
            None => Err("no DLL is registered for it".to_string()),
        };
        others.unverified += u32::from(checked.is_err());
        others.notes.push(crate::util::clean_text(&format!(
            "{which} {} ({}): {}",
            entry.clsid,
            full.as_deref().unwrap_or("no DLL"),
            match &checked {
                Ok(signer) => format!("signed by {signer}, and only administrators can change it"),
                Err(why) => format!("not accepted: {why}"),
            }
        )));
    }
    others
}

/// Logs the other products' sign-in add-ons when they differ from the last time: the capability report only counts them.
fn log_others(notes: Vec<String>) {
    static LAST: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if *last != notes {
        for note in &notes {
            log::info!(target: "caps", "another product's sign-in add-on: {note}");
        }
        *last = notes;
    }
}

/// Reads every fact the report needs from this device.
pub fn detect() -> Facts {
    use crate::sys::platform as p;
    let os = p::os_info();
    // F13: an update revision that cannot be read is reported as unknown (`10.0.26200`), never as `.0`.
    let build = if p::update_revision().is_some() {
        os.build.clone()
    } else {
        os.build.split('.').take(3).collect::<Vec<_>>().join(".")
    };
    let system32 = sys::fs::system_dir();
    let processes = sys::procs::list().ok();
    let (app_control, hvci) = p::ci_flags(p::code_integrity_options());
    let own = [CREDPROV_CLSID, ELEVPROV_CLSID];
    let elevprov_registered = p::credential_provider_entries("Credential Providers").is_ok_and(|list| {
        list.iter()
            .any(|e| e.clsid.eq_ignore_ascii_case(ELEVPROV_CLSID) && e.dll.is_some())
    });
    let defender = crate::evidence::posture().defender_active;
    let providers = third_party("Credential Providers", &own, &system32);
    let filters = third_party("Credential Provider Filters", &own, &system32);
    let credential_providers = CredentialProviderFacts {
        third_party: providers.count,
        unverified: providers.unverified,
        filters: filters.count,
    };
    log_others(providers.notes.into_iter().chain(filters.notes).collect());
    Facts {
        feature_release: p::feature_release(&os.build),
        build,
        product_type: os.product_type,
        arch: os.arch,
        security: SecurityFacts {
            admin_protection: p::admin_protection(),
            uac: p::uac(),
            app_control: app_control.into(),
            applocker: p::applocker().into(),
            credential_guard: p::credential_guard(processes.as_deref()),
            lsa_protection: processes.as_deref().and_then(p::lsa_protection),
            hvci,
            join: p::join().into(),
            credential_providers,
            logon_rights: LogonRightFacts {
                temp_account_interactive: p::temp_account_interactive().into(),
                smartcard_required: p::smartcard_required(),
            },
        },
        scan: ScanProvider {
            engine: if defender { "defender" } else { "none" }.into(),
            on_demand: defender && crate::evidence::scan_on_demand(),
        },
        is_vm: p::is_vm(),
        install: Install {
            credprov_registered: sys::reg::credprov_registered(),
            qr_login: sys::reg::read_install_state().map(|(_, qr)| qr),
            elevprov_registered,
        },
        other_providers_allowed: other_providers_allowed(),
    }
}

static FACTS: Mutex<Option<(Instant, Facts)>> = Mutex::new(None);
static OVERRIDES: Mutex<Vec<RouteOverride>> = Mutex::new(Vec::new());
/// The policy's `native_other_providers`; false until a policy says otherwise.
static OTHER_PROVIDERS: AtomicBool = AtomicBool::new(false);

/// The detected facts, read again when older than [`FACTS_TTL`].
fn facts() -> Facts {
    let mut cached = FACTS.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((at, facts)) = cached.as_ref() {
        if at.elapsed() < FACTS_TTL {
            // The policy's answer is never a cached one.
            return Facts {
                other_providers_allowed: other_providers_allowed(),
                ..facts.clone()
            };
        }
    }
    let facts = detect();
    *cached = Some((Instant::now(), facts.clone()));
    facts
}

/// The facts read now, for a decision about one attempt (security review F12): a change to the UAC values, the
/// providers, or the join turns the native route off at the next prompt, not up to [`FACTS_TTL`] later. The cache is
/// updated too.
fn fresh_facts() -> Facts {
    let facts = detect();
    *FACTS.lock().unwrap_or_else(|p| p.into_inner()) = Some((Instant::now(), facts.clone()));
    facts
}

/// Forgets the cached facts, so the next report reads them again (after an install change).
#[allow(dead_code)] // For the broker's install handling (WS3/WS5).
pub fn refresh() {
    *FACTS.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

/// Records the `route_overrides` of the policy now in force (D26). The broker calls it whenever it applies a policy
/// bundle, an empty list included.
#[allow(dead_code)] // Called by the broker's policy handling (WS3), see the WS4 hand-over.
pub fn set_route_overrides(overrides: &[RouteOverride]) {
    *OVERRIDES.lock().unwrap_or_else(|p| p.into_inner()) = overrides.to_vec();
}

/// Records the `native_other_providers` of the policy now in force. The broker calls it with [`set_route_overrides`];
/// `install` and `repair`, which have no policy, call it with what the broker last recorded in the install state.
pub fn set_other_providers_allowed(allowed: bool) {
    OTHER_PROVIDERS.store(allowed, Ordering::SeqCst);
}

/// The `native_other_providers` in force ([`set_other_providers_allowed`]).
pub fn other_providers_allowed() -> bool {
    OTHER_PROVIDERS.load(Ordering::SeqCst)
}

fn overrides() -> Vec<RouteOverride> {
    OVERRIDES.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// This device's capability report (`register.capabilities`).
#[allow(dead_code)] // For `server::register_body` (WS3), see the WS4 hand-over.
pub fn capabilities() -> Capabilities {
    compute(&facts(), &overrides(), ACTIVE_ROWS)
}

/// The native route's state on this device, with the overrides in force.
#[allow(dead_code)] // For the native route (WS5).
pub fn native_uac_state() -> RouteState {
    compute(&fresh_facts(), &overrides(), ACTIVE_ROWS)
        .routes
        .native_uac
        .state
}

/// The native route's state as it would be with the elevation provider registered (WS5a item 7). The installer asks
/// this before it registers the provider: `native_uac_state` reports `not_installed` until the provider is
/// registered, and the provider is registered only where the route would then be certified. Every other check
/// applies as in `native_uac_state`, overrides included.
#[allow(dead_code)] // For `install.rs` (WS5), see the WS4 hand-over.
pub fn native_uac_state_before_registration() -> RouteState {
    native_state_before_registration(fresh_facts(), &overrides(), ACTIVE_ROWS)
}

fn native_state_before_registration(mut facts: Facts, overrides: &[RouteOverride], rows: &[NativeRow]) -> RouteState {
    facts.install.elevprov_registered = true;
    compute(&facts, overrides, rows).routes.native_uac.state
}

/// Whether automatic rules may approve a native prompt on this device (`auto_rules` of the native route, security
/// review D4): `Off` on every device and every row ([`NATIVE_AUTO_RULES`], gate review C1 and its rerun ruling). Any
/// rule the broker evaluates itself refuses a native prompt.
#[allow(dead_code)] // For the broker's own rule evaluation (WS3), see the WS4 hand-over.
pub fn native_auto_rules() -> AutoRules {
    NATIVE_AUTO_RULES
}

/// How long a native prompt stays open on this device (WS5a item 8): Windows closes it this long after it opens or
/// after the last input in it (pointer movement included), so never earlier than this after the Yes that sent the
/// request. The certified row's value, or [`PROMPT_LIMIT_S`] where no certified row applies. The capability report
/// does not carry it: the contract has no field for it (see the WS4 hand-over).
#[allow(dead_code)] // For the native route (WS5), see the WS4 hand-over.
pub fn native_prompt_limit() -> std::time::Duration {
    std::time::Duration::from_secs(u64::from(prompt_limit_for(&fresh_facts(), &overrides(), ACTIVE_ROWS)))
}

fn prompt_limit_for(facts: &Facts, overrides: &[RouteOverride], rows: &[NativeRow]) -> u32 {
    certified_row(facts, overrides, rows).map_or(PROMPT_LIMIT_S, |row| row.prompt_limit_s)
}

/// Whether the observer may open "Show more details" on this device: the native route is certified on a row that
/// records all certification conditions for the opening (matrix section 2, gate review H21).
#[allow(dead_code)] // For the observer (WS5b).
pub fn may_open_details() -> bool {
    class_rules().opening_certified
}

/// What this device's certified row allows for the native evidence class (`evidence::observed::classify`): nothing
/// unless the native route is certified here.
#[allow(dead_code)] // For the native route (WS5b).
pub fn class_rules() -> crate::evidence::observed::ClassRules {
    class_rules_for(&fresh_facts(), &overrides(), ACTIVE_ROWS)
}

/// What the observer reads on a certified row: the path where the row certifies the opening behind which it hides,
/// otherwise what the row records. The report and the class rules both use this (security review F4).
fn observation_level(row: &NativeRow) -> ObservationLevel {
    if row.opening_certified {
        ObservationLevel::Path
    } else {
        row.observation
    }
}

fn certified_row<'a>(facts: &Facts, overrides: &[RouteOverride], rows: &'a [NativeRow]) -> Option<&'a NativeRow> {
    let (state, _, row) = native_state(facts, rows);
    row.filter(|_| state == RouteState::Certified && !overridden(overrides, Route::NativeUac, &facts.build))
}

fn class_rules_for(
    facts: &Facts,
    overrides: &[RouteOverride],
    rows: &[NativeRow],
) -> crate::evidence::observed::ClassRules {
    let row = certified_row(facts, overrides, rows);
    crate::evidence::observed::ClassRules {
        observation: row.map_or(ObservationLevel::None, observation_level),
        opening_certified: row.is_some_and(|r| r.opening_certified),
        long_command_lines: row.is_some_and(|r| r.long_command_lines),
    }
}

#[cfg(test)]
fn opening_certified(facts: &Facts, overrides: &[RouteOverride], rows: &[NativeRow]) -> bool {
    class_rules_for(facts, overrides, rows).opening_certified
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::v2::UacFacts;

    /// Turning on `native_other_providers` for a device with another product's sign-in add-on changes the report twice:
    /// once the policy is in force, and once `repair` registered the elevation provider. The broker has to send both,
    /// as the server refuses the route until a report calls it certified.
    #[test]
    fn allowing_other_add_ons_changes_the_report_at_each_step() {
        let mut facts = candidate();
        facts.security.credential_providers.third_party = 1;
        facts.install.elevprov_registered = false;
        let report = |f: &Facts| {
            let caps = compute(f, &[], TESTED);
            let native = &caps.routes.native_uac;
            let shown = (native.state, native.reason.clone());
            (shown, serde_json::to_value(&caps).unwrap())
        };
        let (shown, before) = report(&facts);
        assert_eq!(shown, (RouteState::Unsupported, Some("credential_providers".into())));
        facts.other_providers_allowed = true;
        let (shown, allowed) = report(&facts);
        assert_eq!(shown, (RouteState::Unsupported, Some("not_installed".into())));
        facts.install.elevprov_registered = true;
        let (shown, ready) = report(&facts);
        assert_eq!(shown, (RouteState::Certified, None));
        assert!(before != allowed && allowed != ready);
    }

    /// The configuration the prototype measured (Windows 11 25H2, workgroup, standard user, console), everything
    /// installed.
    /// An entry left behind without a program does not count as another product's add-on; one whose program could not be
    /// read does, and so does a filter.
    #[test]
    fn an_entry_that_loads_nothing_is_not_an_add_on() {
        let system32 = sys::fs::system_dir();
        let entry = |dll: Option<&str>, loads_nothing: bool| sys::platform::ProviderEntry {
            clsid: "{2D8B3101-E025-480D-917C-835522C7F628}".into(),
            dll: dll.map(str::to_string),
            disabled: false,
            loads_nothing,
        };
        let among = |entries, which| {
            let found = others_among(entries, which, &[], &system32);
            assert_eq!(found.notes.len(), 1, "{found:?}");
            (found.count, found.unverified, found.notes[0].clone())
        };
        let (count, unverified, note) = among(vec![entry(None, true)], "Credential Providers");
        assert_eq!((count, unverified), (0, 0));
        assert!(note.contains("nothing to load"), "{note}");
        for (entry, which) in [
            (entry(None, false), "Credential Providers"),
            (
                entry(Some(r"C:\itkj-no-such-folder\provider.dll"), false),
                "Credential Providers",
            ),
            (entry(None, true), "Credential Provider Filters"),
        ] {
            let (count, unverified, note) = among(vec![entry], which);
            assert_eq!((count, unverified), (1, 1), "{note}");
            assert!(note.contains("not accepted"), "{note}");
        }
    }

    fn candidate() -> Facts {
        Facts {
            build: "10.0.26200.7840".into(),
            feature_release: Some("25H2".into()),
            product_type: ProductType::Workstation,
            arch: "x64".into(),
            security: SecurityFacts {
                admin_protection: false,
                uac: UacFacts {
                    enabled: true,
                    user_prompt: "credential".into(),
                    secure_desktop: true,
                    enumerate_admins: false,
                },
                app_control: "off".into(),
                applocker: "off".into(),
                credential_guard: Some(false),
                lsa_protection: None,
                hvci: Some(true),
                join: "workgroup".into(),
                credential_providers: CredentialProviderFacts {
                    third_party: 0,
                    unverified: 0,
                    filters: 0,
                },
                logon_rights: LogonRightFacts {
                    temp_account_interactive: "allowed".into(),
                    smartcard_required: false,
                },
            },
            scan: ScanProvider {
                engine: "defender".into(),
                on_demand: true,
            },
            is_vm: false,
            install: Install {
                credprov_registered: true,
                qr_login: Some(true),
                elevprov_registered: true,
            },
            other_providers_allowed: false,
        }
    }

    /// One acceptance tested row that may not open the details, so the tests tell each field apart.
    const TESTED: &[NativeRow] = &[NativeRow {
        acceptance_tested: true,
        opening_certified: false,
        ..NATIVE_ROWS[0]
    }];
    /// A row the table does not offer.
    const NOT_OFFERED: &[NativeRow] = &[NativeRow {
        offered: false,
        ..NATIVE_ROWS[0]
    }];

    fn native(facts: &Facts, rows: &[NativeRow]) -> (RouteState, Option<String>) {
        let r = compute(facts, &[], rows).routes.native_uac;
        (r.state, r.reason)
    }

    fn unsupported(reason: &str) -> (RouteState, Option<String>) {
        (RouteState::Unsupported, Some(reason.into()))
    }

    /// Gate review C1 and its rerun ruling: automatic rules are off on the native route on every row, certified or
    /// not, on this device and in every report.
    #[test]
    fn native_automatic_rules_are_off_for_good() {
        assert_eq!(NATIVE_AUTO_RULES, AutoRules::Off);
        assert_eq!(native_auto_rules(), AutoRules::Off);
        let every_row = [NativeRow {
            long_command_lines: true,
            opening_certified: true,
            observation: ObservationLevel::Path,
            continuation: Continuation::Auto,
            ..TESTED[0]
        }];
        for rows in [NATIVE_ROWS, TESTED, NOT_OFFERED, &every_row[..]] {
            let n = compute(&candidate(), &[], rows).routes.native_uac;
            assert_eq!(n.auto_rules, Some(AutoRules::Off));
        }
        assert_eq!(
            compute(&candidate(), &[], &every_row).routes.native_uac.state,
            RouteState::Certified,
            "even on a certified row"
        );
        assert!(NATIVE_ROWS.iter().all(|r| r.prompt_limit_s == 122));
    }

    /// The shipped table (the maintainer's decision of 2026-12-30): the route is offered on every listed release, each
    /// report says it is not acceptance tested, and a release that is not listed stays unsupported.
    #[test]
    fn the_shipped_table_offers_the_listed_releases_as_not_acceptance_tested() {
        assert_eq!(MATRIX_REV, "2026.12.2");
        assert!(NATIVE_ROWS
            .iter()
            .all(|r| r.offered && !r.acceptance_tested && r.opening_certified && !r.long_command_lines));
        let releases = [
            ("26H2", 26300),
            ("25H2", 26200),
            ("24H2", 26100),
            ("23H2", 22631),
            ("22H2", 22621),
            ("21H2", 22000),
            ("22H2", 19045),
            ("21H2", 19044),
        ];
        assert_eq!(NATIVE_ROWS.len(), releases.len());
        for (release, build) in releases {
            let mut facts = candidate();
            facts.build = format!("10.0.{build}.1000");
            facts.feature_release = Some(release.into());
            let c = compute(&facts, &[], NATIVE_ROWS);
            assert_eq!((c.v, c.matrix_rev.as_str()), (2, REPORTED_MATRIX_REV));
            let n = c.routes.native_uac;
            assert_eq!((n.state, n.reason), (RouteState::Certified, None), "{release} {build}");
            assert_eq!(n.acceptance_tested, Some(false), "{release} {build}");
            assert_eq!(n.observation, Some(ObservationLevel::Path));
            assert_eq!(n.auto_rules, Some(AutoRules::Off));
            assert!(opening_certified(&facts, &[], NATIVE_ROWS));
            // The name Windows gives the build is the one the table's fallback uses.
            assert_eq!(sys::platform::feature_release_of(None, build).as_deref(), Some(release));
        }
        for (release, build) in [("22H2", 26200), ("1809", 17763), ("27H2", 27000)] {
            let mut facts = candidate();
            facts.build = format!("10.0.{build}.1000");
            facts.feature_release = Some(release.into());
            assert_eq!(
                native(&facts, NATIVE_ROWS),
                unsupported(reason::OS_BUILD),
                "{release} {build}"
            );
        }
        let n = compute(&candidate(), &[], TESTED).routes.native_uac;
        assert_eq!(n.acceptance_tested, Some(true));
        let c = compute(&candidate(), &[], NATIVE_ROWS);
        for r in [c.routes.fixed_task, c.routes.managed_launch, c.routes.technician_login] {
            assert_eq!(r.acceptance_tested, None, "native route only");
        }
    }

    #[test]
    fn a_row_that_is_not_offered_gives_no_native_route() {
        let c = compute(&candidate(), &[], NOT_OFFERED);
        let n = &c.routes.native_uac;
        assert_eq!(
            (n.state, n.reason.as_deref()),
            (RouteState::Unsupported, Some("not_installed"))
        );
        assert_eq!(n.observation, Some(ObservationLevel::None));
        assert_eq!(n.continuation, None);
        assert_eq!(n.auto_rules, Some(AutoRules::Off));
        assert_eq!(n.identity, Identity::TempAccount);
        assert_eq!(n.acceptance_tested, None);
        assert_eq!(class_rules_for(&candidate(), &[], NOT_OFFERED), Default::default());
        assert!(!opening_certified(&candidate(), &[], NOT_OFFERED));
        let native_rows: Vec<_> = c
            .surfaces
            .iter()
            .filter(|r| r.evidence == "observed" || r.native_continuation || r.route == Some(Route::NativeUac))
            .collect();
        assert!(
            native_rows.is_empty(),
            "native surfaces without a certified route: {native_rows:?}"
        );
    }

    /// Every build uses the shipped table. A lab certification build (feature `lab-certification`) says it is one in
    /// every report, so the server can refuse it (review B1).
    #[test]
    fn only_a_lab_build_reports_the_lab_revision() {
        assert_eq!(ACTIVE_ROWS, NATIVE_ROWS);
        let lab = cfg!(feature = "lab-certification");
        assert_eq!(REPORTED_MATRIX_REV, if lab { "2026.12.2-lab" } else { "2026.12.2" });
        let mut unregistered = candidate();
        unregistered.install.elevprov_registered = false;
        assert_eq!(native(&unregistered, ACTIVE_ROWS), unsupported(reason::NOT_INSTALLED));
        assert_eq!(
            native_state_before_registration(unregistered, &[], ACTIVE_ROWS),
            RouteState::Certified,
            "the installer registers the elevation provider"
        );
    }

    #[test]
    fn other_routes_follow_the_table() {
        let c = compute(&candidate(), &[], NATIVE_ROWS);
        let all = [
            (&c.routes.fixed_task, Identity::BrokerTask),
            (&c.routes.managed_launch, Identity::TempAccount),
            (&c.routes.technician_login, Identity::TempLogin),
        ];
        for (r, identity) in all {
            assert_eq!(
                (r.state, r.reason.as_deref(), r.identity),
                (RouteState::Certified, None, identity)
            );
            assert_eq!(
                (r.adapter_rev, r.observation, r.continuation, r.auto_rules),
                (1, None, None, None)
            );
        }
        assert_eq!(c.os.arch, "x86_64");
        assert_eq!(c.os.feature_release.as_deref(), Some("25H2"));
        assert_eq!(c.providers.enforcement.profile, "baseline");
        assert!(c.offline);

        // Domain controllers and Administrator protection take the temporary-account routes away.
        let dc = Facts {
            product_type: ProductType::DomainController,
            ..candidate()
        };
        let c = compute(&dc, &[], NATIVE_ROWS);
        assert_eq!(c.routes.fixed_task.state, RouteState::Certified);
        for r in [
            &c.routes.managed_launch,
            &c.routes.technician_login,
            &c.routes.native_uac,
        ] {
            assert_eq!(
                (r.state, r.reason.as_deref()),
                (RouteState::Unsupported, Some("product_type"))
            );
        }
        let mut ap = candidate();
        ap.security.admin_protection = true;
        let c = compute(&ap, &[], NATIVE_ROWS);
        for r in [&c.routes.managed_launch, &c.routes.technician_login] {
            assert_eq!(
                (r.state, r.reason.as_deref()),
                (RouteState::Unsupported, Some("admin_protection"))
            );
        }
        // A server keeps managed launch (matrix: domain controllers only).
        let server = Facts {
            product_type: ProductType::Server,
            ..candidate()
        };
        assert_eq!(
            compute(&server, &[], NATIVE_ROWS).routes.managed_launch.state,
            RouteState::Certified
        );

        // QR sign-in: turned off at install, or its provider missing.
        let mut off = candidate();
        off.install.qr_login = Some(false);
        let r = compute(&off, &[], NATIVE_ROWS).routes.technician_login;
        assert_eq!((r.state, r.reason.as_deref()), (RouteState::Off, Some("policy")));
        let mut missing = candidate();
        missing.install.credprov_registered = false;
        let r = compute(&missing, &[], NATIVE_ROWS).routes.technician_login;
        assert_eq!(
            (r.state, r.reason.as_deref()),
            (RouteState::Unsupported, Some("not_installed"))
        );
    }

    #[test]
    fn native_reasons_in_order() {
        assert_eq!(native(&candidate(), TESTED), (RouteState::Certified, None));

        let with = |f: &dyn Fn(&mut Facts)| {
            let mut facts = candidate();
            f(&mut facts);
            native(&facts, TESTED)
        };
        assert_eq!(
            with(&|f| f.product_type = ProductType::Server),
            unsupported("product_type")
        );
        assert_eq!(with(&|f| f.build = "10.0.26100.2605".into()), unsupported("os_build"));
        assert_eq!(
            with(&|f| f.feature_release = Some("24H2".into())),
            unsupported("os_build")
        );
        assert_eq!(with(&|f| f.feature_release = None), unsupported("os_build"));
        assert_eq!(with(&|f| f.build = "garbage".into()), unsupported("os_build"));
        assert_eq!(
            with(&|f| f.security.admin_protection = true),
            unsupported("admin_protection")
        );
        for join in ["domain", "hybrid"] {
            assert_eq!(
                with(&|f| f.security.join = join.into()),
                (RouteState::Certified, None),
                "{join}"
            );
        }
        for join in ["entra", "unknown", ""] {
            assert_eq!(with(&|f| f.security.join = join.into()), unsupported("join"), "{join}");
        }
        assert_eq!(with(&|f| f.security.uac.enabled = false), unsupported("uac_setting"));
        for prompt in ["deny", "unknown"] {
            assert_eq!(
                with(&|f| f.security.uac.user_prompt = prompt.into()),
                unsupported("uac_setting")
            );
        }
        assert_eq!(
            with(&|f| f.security.uac.user_prompt = "credential_secure".into()),
            (RouteState::Certified, None)
        );
        assert_eq!(
            with(&|f| f.security.uac.secure_desktop = false),
            unsupported("uac_setting")
        );
        // Other products' sign-in add-ons: off unless the policy allows them, and then only verified ones. A filter is
        // never allowed.
        let others = |third_party, unverified, filters, allowed| {
            with(&|f| {
                f.security.credential_providers = CredentialProviderFacts {
                    third_party,
                    unverified,
                    filters,
                };
                f.other_providers_allowed = allowed;
            })
        };
        assert_eq!(others(0, 0, 0, true), (RouteState::Certified, None));
        assert_eq!(others(1, 0, 0, false), unsupported("credential_providers"));
        assert_eq!(others(5, 0, 0, true), (RouteState::Certified, None));
        for allowed in [false, true] {
            assert_eq!(
                others(2, 1, 0, allowed),
                unsupported("credential_providers_unverified"),
                "{allowed}"
            );
            assert_eq!(
                others(0, 0, 1, allowed),
                unsupported("credential_provider_filters"),
                "{allowed}"
            );
            assert_eq!(others(2, 1, 1, allowed), unsupported("credential_provider_filters"));
        }
        for rights in ["denied", "unknown"] {
            assert_eq!(
                with(&|f| f.security.logon_rights.temp_account_interactive = rights.into()),
                unsupported("logon_rights")
            );
        }
        assert_eq!(
            with(&|f| f.security.logon_rights.smartcard_required = true),
            unsupported("logon_rights")
        );
        assert_eq!(
            with(&|f| f.install.elevprov_registered = false),
            unsupported("not_installed")
        );
        // WS5a item 7: the installer's question ignores the registration, and nothing else.
        let mut unregistered = candidate();
        unregistered.install.elevprov_registered = false;
        assert_eq!(
            native_state_before_registration(unregistered.clone(), &[], TESTED),
            RouteState::Certified
        );
        assert_eq!(
            native_state_before_registration(unregistered.clone(), &[], NOT_OFFERED),
            RouteState::Unsupported,
            "the row is not offered"
        );
        let mut entra = unregistered;
        entra.security.join = "entra".into();
        assert_eq!(
            native_state_before_registration(entra, &[], TESTED),
            RouteState::Unsupported
        );
        // The first failing check wins.
        assert_eq!(
            with(&|f| {
                f.security.join = "entra".into();
                f.security.uac.enabled = false;
            }),
            unsupported("join")
        );
    }

    #[test]
    fn native_observation_and_continuation_only_where_certified() {
        let c = compute(&candidate(), &[], TESTED);
        let n = &c.routes.native_uac;
        assert_eq!(
            n.observation,
            Some(ObservationLevel::NamePublisher),
            "the opening is not certified"
        );
        assert_eq!(n.continuation, Some(Continuation::UserYes));
        assert_eq!(
            n.auto_rules,
            Some(AutoRules::Off),
            "a certified row still has automatic rules off"
        );
        assert!(!opening_certified(&candidate(), &[], TESTED));
        let rules_on = [NativeRow {
            long_command_lines: true,
            ..TESTED[0]
        }];
        assert!(class_rules_for(&candidate(), &[], &rules_on).long_command_lines);
        let mut entra_joined = candidate();
        entra_joined.security.join = "entra".into();
        assert!(!class_rules_for(&entra_joined, &[], &rules_on).long_command_lines);
        // WS5a item 8: the prompt limit comes from the certified row, else the prototype's value.
        let longer = [NativeRow {
            prompt_limit_s: 150,
            ..TESTED[0]
        }];
        assert_eq!(prompt_limit_for(&candidate(), &[], &longer), 150);
        assert_eq!(prompt_limit_for(&entra_joined, &[], &longer), PROMPT_LIMIT_S);
        assert_eq!(prompt_limit_for(&candidate(), &[], NATIVE_ROWS), PROMPT_LIMIT_S);
        let with_opening = [NativeRow {
            opening_certified: true,
            ..TESTED[0]
        }];
        let n = compute(&candidate(), &[], &with_opening).routes.native_uac;
        assert_eq!(n.observation, Some(ObservationLevel::Path));
        assert!(opening_certified(&candidate(), &[], &with_opening));
        // Not on another configuration, nor under an override.
        let n = compute(&entra_joined, &[], &with_opening).routes.native_uac;
        assert_eq!((n.observation, n.continuation), (Some(ObservationLevel::None), None));
        assert!(!opening_certified(&entra_joined, &[], &with_opening));
        let o = [RouteOverride {
            route: Route::NativeUac,
            min_build: None,
            max_build: None,
            reason: Some("bad update".into()),
        }];
        let n = compute(&candidate(), &o, &with_opening).routes.native_uac;
        assert_eq!((n.state, n.reason.as_deref()), (RouteState::Off, Some("override")));
        assert_eq!((n.observation, n.continuation), (Some(ObservationLevel::None), None));
        assert!(!opening_certified(&candidate(), &o, &with_opening));

        // Native surfaces where certified.
        let c = compute(&candidate(), &[], TESTED);
        let row = |name: &str| c.surfaces.iter().find(|r| r.surface == name).unwrap().clone();
        let m = row("manifest_elevation");
        assert_eq!(
            (m.route, m.detected.as_str(), m.evidence.as_str()),
            (Some(Route::NativeUac), "prompt_only", "observed")
        );
        assert!(m.native_continuation && m.closure_verified && !m.exact_binding && !m.execution_prevention);
        assert!(!row("windows_installer").closure_verified);
        assert_eq!(row("com_elevation").route, None);
        assert_eq!(row("script_host").route, None);
        assert!(c.surfaces.iter().all(|r| !r.execution_prevention));
        assert!(c
            .surfaces
            .iter()
            .filter(|r| r.evidence == "observed")
            .all(|r| !r.exact_binding));
    }

    #[test]
    fn overrides_turn_routes_off_for_build_ranges() {
        let o = |route, min: Option<&str>, max: Option<&str>| RouteOverride {
            route,
            min_build: min.map(str::to_string),
            max_build: max.map(str::to_string),
            reason: None,
        };
        let state = |overrides: &[RouteOverride]| compute(&candidate(), overrides, TESTED).routes;
        let r = state(&[o(Route::ManagedLaunch, Some("10.0.26200"), Some("10.0.26200"))]);
        assert_eq!(
            (r.managed_launch.state, r.managed_launch.reason.as_deref()),
            (RouteState::Off, Some("override"))
        );
        assert_eq!(r.native_uac.state, RouteState::Certified, "another route is untouched");
        let r = state(&[o(Route::NativeUac, Some("10.0.26200.8000"), None)]);
        assert_eq!(r.native_uac.state, RouteState::Certified, "below the range");
        let r = state(&[o(Route::NativeUac, None, Some("10.0.26100"))]);
        assert_eq!(r.native_uac.state, RouteState::Certified, "above the range");
        let r = state(&[o(Route::NativeUac, Some("not a build"), None)]);
        assert_eq!(r.native_uac.state, RouteState::Off, "an unreadable bound fails closed");
    }

    /// One compare: the report shows a route off by an override exactly where the grant gate refuses it
    /// ([`crate::grant::route_overridden`], whose own tests cover the compare's cases).
    #[test]
    fn the_report_overrides_by_the_grant_gates_compare() {
        let builds = [
            "10.0.26200.7840",
            "10.0.26200",
            "10.0.26100.9",
            "10",
            "",
            "x",
            "10.0.26200.7840.1",
            " 10.0.26200.1 ",
        ];
        let bounds = [
            None,
            Some("10.0.26200"),
            Some("10.0.26200.7840"),
            Some("10.0.26200.7841"),
            Some("10.0.26100"),
            Some("10.0.26300.1"),
            Some("10"),
            Some("11"),
            Some("26200"),
            Some("10.0"),
            Some("x"),
            Some(""),
            Some("1.2.3.4.5"),
        ];
        for build in builds {
            let mut facts = candidate();
            facts.build = build.into();
            for min in bounds {
                for max in bounds {
                    let o = [RouteOverride {
                        route: Route::ManagedLaunch,
                        min_build: min.map(str::to_string),
                        max_build: max.map(str::to_string),
                        reason: None,
                    }];
                    let state = compute(&facts, &o, TESTED).routes.managed_launch.state;
                    assert_eq!(
                        state == RouteState::Off,
                        crate::grant::route_overridden(&o, Route::ManagedLaunch, build),
                        "{build:?} {min:?} {max:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_report_serializes_like_the_sample() {
        let mut c = compute(&candidate(), &[], NATIVE_ROWS);
        // The sample shows a release build; a lab certification build reports the same revision with `-lab`.
        assert_eq!(c.matrix_rev, REPORTED_MATRIX_REV);
        c.matrix_rev = MATRIX_REV.into();
        let sample: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/jit-samples/up-register.json"),
            )
            .unwrap(),
        )
        .unwrap();
        // The sample lists three of the rows; compare those.
        let wanted: Vec<String> = sample["capabilities"]["surfaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["surface"].as_str().unwrap().to_string())
            .collect();
        c.surfaces.retain(|r| wanted.contains(&r.surface));
        let mut ours = serde_json::to_value(&c).unwrap();
        let mut theirs = sample["capabilities"].clone();
        // The sample's packaged-app row predates the matrix's surface table (section 4), which this build follows.
        for v in [&mut ours, &mut theirs] {
            v["surfaces"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["surface"] != "packaged_app");
        }
        assert_eq!(ours, theirs);
    }

    #[test]
    fn detection_reads_this_device() {
        let facts = detect();
        assert!(build_number(&facts.build) > 0, "{}", facts.build);
        assert!(["off", "audit", "enforced", "unknown"].contains(&facts.security.app_control.as_str()));
        assert!(["off", "audit", "enforced", "unknown"].contains(&facts.security.applocker.as_str()));
        assert!(["workgroup", "domain", "entra", "hybrid", "unknown"].contains(&facts.security.join.as_str()));
        assert!(
            ["credential", "credential_secure", "deny", "unknown"].contains(&facts.security.uac.user_prompt.as_str())
        );
        assert!(
            ["allowed", "denied", "unknown"].contains(&facts.security.logon_rights.temp_account_interactive.as_str())
        );
        let others = &facts.security.credential_providers;
        assert!(others.unverified <= others.third_party, "{others:?}");
        assert!(!facts.other_providers_allowed, "no policy, so not allowed");
        let c = compute(&facts, &[], NATIVE_ROWS);
        assert_ne!(c.routes.native_uac.acceptance_tested, Some(true));
        eprintln!("{}", serde_json::to_string_pretty(&c.security).unwrap());
    }
}
