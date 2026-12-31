//! Artifact evidence (D6, D7, contract section 5.1): what file is asked for, whether it can be swapped, and what is
//! known about it. The broker binds approval to this evidence and checks it again right before launch.
//!
//! OWNER: evidence subagent A (this file, `win.rs`, `authenticode.rs`, `parse.rs`, `defender.rs`, and any other
//! file under `evidence/`). The signatures below are the interface the broker codes against; keep them.

mod authenticode;
mod defender;
mod exclusions;
pub mod observed;
pub(crate) mod parse;
pub(crate) mod signer;
pub(crate) mod win;

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::sys::fs::{ensure_private_dir, SDDL_PRIVATE_DIR};
use crate::util::{hex, is_uuid, rfc3339};
use crate::wire::{
    scan_result, ArgumentsEvidence, Evidence, FileIdWire, Location, OriginEvidence, Posture, ScanEvidence,
    SignatureEvidence, VersionEvidence,
};
use win::{ChainError, NoWaitOpen};

/// How long [`collect`] lets the Defender scan run.
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(120);
/// How long an open waits for a cooperating holder (an indexer, a scanner) to let go of the file.
const OPEN_PATIENCE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    Exe,
    Msi,
}

impl FileType {
    pub fn as_str(self) -> &'static str {
        match self {
            FileType::Exe => "exe",
            FileType::Msi => "msi",
        }
    }
}

/// What to collect evidence for.
#[derive(Debug, Clone)]
pub struct EvidenceInput<'a> {
    /// The path exactly as requested.
    pub path: &'a str,
    /// The exact argument string.
    pub arguments: &'a str,
    /// The requested working folder, if any.
    pub working_dir: Option<&'a str>,
    /// Names the staging folder `staging_root\<lease_id>` (a UUID; checked).
    pub lease_id: &'a str,
    /// `%ProgramData%\ITKJ\JIT\staging`.
    pub staging_root: &'a Path,
    /// For catalog packages: the digest policy pins; anything else is refused as `Changed`.
    pub expected_sha256: Option<&'a str>,
    /// Run the Defender scan (D7).
    pub scan: bool,
}

/// File identity on its volume (D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume_serial: u64,
    pub file_id: [u8; 16],
}

/// The result of [`collect`].
#[derive(Debug, Clone)]
pub struct Collected {
    pub evidence: Evidence,
    /// What will run: the staged copy, or the original when it is in a protected location.
    pub launch_path: PathBuf,
    /// The working folder to use: the validated requested one, or the folder of `launch_path`.
    pub launch_dir: PathBuf,
    pub file_type: FileType,
    pub staged: bool,
    /// Identity of `launch_path`.
    pub identity: FileIdentity,
}

/// Why evidence could not be collected. Messages are plain text safe to show the requesting user (no internal
/// paths beyond the one they asked for, no secrets).
#[derive(Debug, Clone)]
pub enum EvidenceError {
    /// The file kind or location is not supported (`unsupported_artifact`).
    Unsupported(String),
    /// The file changed, or is not the one expected (`changed_artifact`).
    Changed(String),
    /// Anything else (`internal`).
    Internal(String),
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvidenceError::Unsupported(m) | EvidenceError::Changed(m) | EvidenceError::Internal(m) => f.write_str(m),
        }
    }
}

/// Collects evidence (contract D6, D7, 5.1):
/// 1. The path: absolute on a drive letter, no `\\?\`, `\\.\`, UNC, `/`, `..`/`.` components, no `:` after the
///    drive (alternate data streams), no trailing dot or space, at most 1024 characters, extension `.exe` or
///    `.msi`. `GetFullPathNameW` gives `path_resolved`.
/// 2. The drive must be fixed (`GetDriveTypeW` = `DRIVE_FIXED`; removable, network, mapped, optical refused).
///    A fixed drive is not enough to run in place (contract D21): see step 5.
/// 3. Every component, from the drive down, opened without following links: a reparse point anywhere (junction,
///    symbolic link, mount point, cloud placeholder) is refused.
/// 4. The file opened without following links, read access, sharing `FILE_SHARE_READ` only (no write or delete
///    sharing), never waiting on someone's oplock (the `NtCreateFile` `FILE_COMPLETE_IF_OPLOCKED` approach of
///    `agent/crates/agent/src/platform/win.rs::open_without_waiting`, copied); `nNumberOfLinks` must be 1;
///    `GetFinalPathNameByHandleW` (`path_final`) must equal `path_resolved` (case-insensitive); size at most
///    4 GiB; file ID and volume serial from `GetFileInformationByHandleEx(FileIdInfo)`; magic bytes must match the
///    extension (`MZ` for exe, the OLE compound header `D0 CF 11 E0 A1 B1 1A E1` for msi); SHA-256 read from that
///    handle.
/// 5. Protected location: every component of the resolved path writable only by SYSTEM, Administrators,
///    TrustedInstaller, or the file's own trusted owner (copy `check_chain`/`untrusted_writer`/
///    `is_administrators_member` from the agent's `win.rs`). Protected: launch in place. Otherwise staged:
///    `staging_root\<lease_id>\<sanitized file name>` (folder created with `sys::fs::SDDL_PRIVATE_DIR`, no
///    inheritance from user-writable places), copied from the held handle (data stream only) while hashing, flushed,
///    closed, reopened without write/delete sharing and hashed again; both digests must equal the original's.
///    `location.reasons` lists why it was not protected (for example `user_writable_parent`, `user_writable_file`,
///    `untrusted_owner`). Contract D21: a file runs in place only from the system volume or an internal disk that is
///    not hot-pluggable (`win::volume_kind`); a file on any other volume (an external USB disk that reports itself
///    as fixed, a virtual disk) is staged with the reason `external_volume`, whatever its access rules.
/// 6. On `launch_path` (now unchangeable by the user): Authenticode (copy and adapt
///    `agent/crates/agent/src/platform/authenticode.rs::inspect`, no network: `WTD_CACHE_ONLY_URL_RETRIEVAL`,
///    revocation not checked; state `trusted | untrusted_root | unsigned | invalid | error`, subject, issuer,
///    thumbprint (SHA-1 hex of the signer certificate, as Windows shows), timestamp when present), the version
///    resource (`GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL)`, `\StringFileInfo` of the first translation), the
///    Defender scan when `scan` is set.
/// 7. `Zone.Identifier` of the original file (at most 8 KiB, read without following links), parsed for `ZoneId`,
///    `HostUrl`, `ReferrerUrl`.
/// 8. Posture.
///
/// Every text from the file (version strings, signer names, URLs, threat names) goes through
/// `util::clean_text`. `arguments.display`, `redacted`, and `truncated` come from `manifest::display_arguments`.
/// `working_dir`, when given, must pass [`working_folder_ok`]: an existing folder in a protected location (same chain
/// check, `FOLDER_CHANGES` rights) on the system volume or an internal disk; a folder the user can write to, or one on
/// a disk that can be carried away, would let them plant DLLs the elevated program loads; otherwise `Unsupported`.
pub fn collect(input: &EvidenceInput) -> Result<Collected, EvidenceError> {
    use EvidenceError::{Changed, Internal, Unsupported};

    // 1. Path syntax, then the resolved form, which must be the same text (nothing for Win32 to rewrite).
    let file_type = parse::check_artifact_path(input.path).map_err(Unsupported)?;
    if !is_uuid(input.lease_id) {
        return Err(Internal("The lease ID is not valid.".into()));
    }
    let resolved =
        win::full_path_name(input.path).map_err(|e| Unsupported(format!("The path could not be resolved: {e}")))?;
    if parse::plain_drive_text(&resolved) != Some(resolved.as_str()) || !parse::same_path(&resolved, input.path) {
        return Err(Unsupported("The path is not in its plain full form.".into()));
    }

    // 2. A fixed local drive.
    if !win::on_fixed_drive(&resolved) {
        return Err(Unsupported(
            "The file must be on a fixed local drive (not a removable, network, or optical drive).".into(),
        ));
    }

    // 4 (opened before the chain check, so the check and everything after it are about this very file). Read
    // sharing only: from here on nobody can write, delete, or rename it.
    let file = open_artifact(Path::new(&resolved))?;
    let facts = win::file_facts(&file).map_err(|e| Internal(format!("The file could not be examined: {e}")))?;
    if !facts.is_plain() {
        return Err(Unsupported(
            "The file is a link or placeholder, or its content is stored elsewhere (for example a cloud file that is \
             not on this device)."
                .into(),
        ));
    }
    if facts.size > parse::MAX_FILE_SIZE {
        return Err(Unsupported("The file is larger than 4 GiB.".into()));
    }
    let path_final = final_path_matching(&file, &resolved)?;

    // 3 and 5. Every component from the drive down, without following links: a link anywhere is refused; anyone
    // but administrators able to change the file or its folders makes it unprotected (and staged).
    let mut reasons = match win::check_chain(Path::new(&resolved), win::FILE_CHANGES, false, Some(&file)) {
        Ok(reasons) => reasons,
        Err(ChainError::Link(name)) => {
            return Err(Unsupported(format!(
                "{name} is a link, junction, or mount point. Use the file's real location."
            )))
        }
        Err(ChainError::WrongKind) => return Err(Unsupported("The path does not name a file.".into())),
        Err(ChainError::Io(e)) => return Err(Internal(format!("The file's location could not be checked: {e}"))),
    };
    // Contract 2 (`location.owner_allowance`, N6): whether D6 passes only because of the file's own trusted owner.
    // When the test without the allowance cannot be run, count the allowance as used (the stricter reading).
    let mut allowance_used = reasons.is_empty()
        && win::check_chain_strict(Path::new(&resolved), win::FILE_CHANGES, false, Some(&file))
            .map_or(true, |strict| !strict.is_empty());
    // D21: only the system volume and internal, non-hot-pluggable disks run programs in place. A disk that can be
    // carried away could have DLLs planted next to the program elsewhere, whatever its access rules say.
    if !win::volume_kind(&resolved).runs_in_place() {
        reasons.push(parse::REASON_EXTERNAL_VOLUME);
    }
    // The name still leads to the file that was opened.
    final_path_matching(&file, &resolved)?;
    // D6: a file with several names runs in place only when it and every one of its names are administrators' alone;
    // it is never staged.
    if facts.links > 1 {
        hard_links(&file, &resolved, facts.links, reasons.is_empty(), false).map_err(Unsupported)?;
        // Security review F14 (delta): when another name passes D6 only because of the trusted-owner allowance, the
        // allowance was used, so `owner_allowance` says so.
        if reasons.is_empty() && !allowance_used && hard_links(&file, &resolved, facts.links, true, true).is_err() {
            allowance_used = true;
        }
    }

    // 4, continued: the content, from the same handle.
    let (digest, head) =
        win::hash_file(&file, facts.size).map_err(|e| Changed(format!("The file could not be read: {e}")))?;
    if !parse::magic_matches(file_type, &head) {
        return Err(Unsupported(format!(
            "The file's content does not match its .{} extension.",
            file_type.as_str()
        )));
    }
    let sha256 = hex(&digest);
    if let Some(expected) = input.expected_sha256 {
        if !expected.eq_ignore_ascii_case(&sha256) {
            return Err(Changed(
                "The file is not the approved package: its content is different.".into(),
            ));
        }
    }

    // 7. Where it came from, read from the original before anything else happens to it.
    let origin = match win::read_zone_identifier(&file, parse::MAX_ZONE_BYTES) {
        Ok(Some(data)) => {
            let zone = parse::parse_zone_identifier(&data);
            OriginEvidence {
                zone_id: zone.zone_id,
                host_url: zone.host_url,
                referrer_url: zone.referrer_url,
            }
        }
        Ok(None) => OriginEvidence::default(),
        Err(e) => {
            log::warn!(target: "evidence", "Zone.Identifier not read: {e}");
            OriginEvidence::default()
        }
    };

    // 5, continued: launch in place, or from a private copy.
    let protected = reasons.is_empty();
    let (launch_path, launch_identity) = if protected {
        (PathBuf::from(&path_final), facts.identity)
    } else {
        let name = path_final.rsplit('\\').next().unwrap_or("");
        stage(input, &file, facts.size, &digest, file_type, name)?
    };

    let working_dir = match input.working_dir {
        Some(dir) => Some(working_folder(dir)?),
        None => None,
    };
    let launch_dir = match &working_dir {
        Some(dir) => PathBuf::from(dir),
        None => launch_path
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| Internal("The program has no folder.".into()))?,
    };

    // 6. What will run, now that nobody but administrators can change it.
    let launch = win::open_without_waiting(&launch_path, NoWaitOpen::read_exclusive(OPEN_PATIENCE))
        .map_err(|e| Internal(format!("The program could not be opened: {e}")))?;
    let launch_facts =
        win::file_facts(&launch).map_err(|e| Internal(format!("The program could not be examined: {e}")))?;
    if launch_facts.identity != launch_identity || launch_facts.size != facts.size {
        return Err(Changed("The file changed while it was examined.".into()));
    }
    let signature = authenticode::inspect(&launch_path, &launch);
    let version = match file_type {
        FileType::Exe => win::version_info(&launch_path),
        FileType::Msi => VersionEvidence::default(),
    };
    // D28: scanned while the handle that denies writing and deleting is still held, so the result is about the
    // content hashed above, and says so.
    let scan = if input.scan {
        scan_bound(
            &launch_path,
            &launch,
            &sha256,
            launch_identity,
            facts.size,
            SCAN_TIMEOUT,
        )
    } else {
        ScanEvidence {
            engine: "none".into(),
            result: scan_result::UNAVAILABLE.into(),
            ..ScanEvidence::default()
        }
    };
    drop(launch);

    let evidence = Evidence {
        path_requested: input.path.to_string(),
        path_resolved: resolved,
        path_final,
        file_id: file_id_wire(facts.identity),
        size: facts.size,
        sha256,
        location: Location {
            protected,
            staged: !protected,
            reasons: reasons.iter().map(|r| r.to_string()).collect(),
            // Contract 2 (D28, N6): whether `protected` rests on the trusted-owner allowance. Always written, so a
            // native request never carries it absent, which is never read as `false` (N14).
            owner_allowance: Some(protected && allowance_used),
        },
        signature: signature.evidence,
        version,
        origin,
        scan,
        // 8.
        posture: posture(),
        arguments: arguments_evidence(input.arguments),
        working_dir,
        file_type: file_type.as_str().into(),
        collected_at: rfc3339(time::OffsetDateTime::now_utc()),
    };
    Ok(Collected {
        evidence,
        launch_path,
        launch_dir,
        file_type,
        staged: !protected,
        identity: launch_identity,
    })
}

/// What the requester hears when the file is missing or SYSTEM cannot open it: one answer for both (B-34), so a
/// request cannot test whether a file exists in a folder the requester cannot read.
pub const NOT_OPENED: &str = "The file was not found or could not be opened.";

/// Opens the requested file for [`collect`]: read access, read sharing only, the file itself when it is a link,
/// never waiting on an oplock.
fn open_artifact(path: &Path) -> Result<File, EvidenceError> {
    win::open_without_waiting(path, NoWaitOpen::read_exclusive(OPEN_PATIENCE)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => EvidenceError::Unsupported(NOT_OPENED.into()),
        io::ErrorKind::WouldBlock => EvidenceError::Unsupported(
            "The file is open in another program (for example still downloading). Close it and try again.".into(),
        ),
        _ => EvidenceError::Internal(format!("The file could not be opened: {e}")),
    })
}

/// The final path of an open file, which must be `expected` (no link, short name, or other alias in between).
fn final_path_matching(file: &File, expected: &str) -> Result<String, EvidenceError> {
    let final_path = win::final_path(file)
        .map_err(|e| EvidenceError::Unsupported(format!("The file's real location could not be read: {e}")))?;
    if !parse::same_path(&final_path, expected) {
        return Err(EvidenceError::Unsupported(
            "The path goes through a link, junction, or short name. Use the file's real full path.".into(),
        ));
    }
    Ok(final_path)
}

/// Copies the held original into `staging_root\<lease_id>\<sanitized name>` (a folder only SYSTEM and
/// Administrators can use), hashing while copying, then reopens the copy without write or delete sharing and hashes
/// it again. Both digests must be `digest`. Returns the copy's path and identity.
fn stage(
    input: &EvidenceInput,
    file: &File,
    size: u64,
    digest: &[u8; 32],
    file_type: FileType,
    name: &str,
) -> Result<(PathBuf, FileIdentity), EvidenceError> {
    use EvidenceError::{Changed, Internal, Unsupported};
    let staged_name = parse::staged_file_name(name, file_type).ok_or_else(|| {
        Unsupported(
            "The file's name cannot be used for the protected copy. Rename the file using letters and digits and \
             try again."
                .into(),
        )
    })?;
    let lease_dir = input.staging_root.join(input.lease_id);
    let prepare = || -> io::Result<()> {
        ensure_private_dir(input.staging_root, SDDL_PRIVATE_DIR)?;
        crate::sys::fs::remove_tree_no_follow(&lease_dir)?;
        ensure_private_dir(&lease_dir, SDDL_PRIVATE_DIR)
    };
    prepare().map_err(|e| Internal(format!("The protected copy could not be prepared: {e}")))?;
    let staged = lease_dir.join(&staged_name);
    let result = (|| {
        let mut out =
            win::create_private_file(&staged).map_err(|e| Internal(format!("The protected copy failed: {e}")))?;
        let copied = win::copy_and_hash(file, size, &mut out)
            .map_err(|e| Internal(format!("The protected copy failed: {e}")))?;
        out.sync_all()
            .map_err(|e| Internal(format!("The protected copy failed: {e}")))?;
        drop(out);
        if &copied != digest {
            return Err(Changed("The file changed while it was copied.".into()));
        }
        let reopened = win::open_without_waiting(&staged, NoWaitOpen::read_exclusive(OPEN_PATIENCE))
            .map_err(|e| Internal(format!("The protected copy could not be opened: {e}")))?;
        let facts = win::file_facts(&reopened).map_err(|e| Internal(format!("The protected copy failed: {e}")))?;
        if !facts.is_plain() || facts.links != 1 || facts.size != size {
            return Err(Changed("The protected copy is not what was copied.".into()));
        }
        let (again, _) =
            win::hash_file(&reopened, size).map_err(|e| Changed(format!("The protected copy failed: {e}")))?;
        if &again != digest {
            return Err(Changed("The protected copy is not what was copied.".into()));
        }
        Ok((staged.clone(), facts.identity))
    })();
    if result.is_err() {
        if let Err(e) = crate::sys::fs::remove_tree_no_follow(&lease_dir) {
            log::warn!(target: "evidence", "a failed staging folder was not removed: {e}");
        }
    }
    result
}

/// `arguments` in evidence (contract 5.1, D21): the exact string, its length in characters, and the display form with
/// how many values were hidden and whether it was cut.
fn arguments_evidence(exact: &str) -> ArgumentsEvidence {
    let shown = crate::manifest::display_arguments(exact);
    ArgumentsEvidence {
        exact: exact.to_string(),
        display: shown.display,
        redacted: shown.redacted,
        truncated: shown.truncated,
        exact_length: exact.chars().count() as u64,
    }
}

/// Validates a working folder for an elevated program (contract D6, D21): plain syntax, resolved to the same text, on
/// a fixed drive that is the system volume or an internal, non-hot-pluggable disk, no link in its path, its real path
/// the same, and nobody but administrators able to add to it, change its rules, or rename or remove it or a folder
/// above it. Returns the resolved path. [`collect`] applies it to a requested working folder; the broker applies it to
/// a folder a rule names for an automatic approval.
#[allow(dead_code)] // For the broker's automatic approvals (D21).
pub fn working_folder_ok(path: &str) -> Result<PathBuf, EvidenceError> {
    working_folder(path).map(PathBuf::from)
}

/// See [`working_folder_ok`].
fn working_folder(dir: &str) -> Result<String, EvidenceError> {
    use EvidenceError::{Internal, Unsupported};
    let trim = |s: &str| {
        if s.len() > 3 {
            s.strip_suffix('\\').unwrap_or(s).to_string()
        } else {
            s.to_string()
        }
    };
    parse::check_folder_path(dir).map_err(|m| Unsupported(format!("Working folder: {m}")))?;
    let resolved = trim(
        &win::full_path_name(dir).map_err(|e| Unsupported(format!("The working folder could not be resolved: {e}")))?,
    );
    if parse::plain_drive_text(&resolved) != Some(resolved.as_str()) || !parse::same_path(&resolved, &trim(dir)) {
        return Err(Unsupported("The working folder is not in its plain full form.".into()));
    }
    if !win::on_fixed_drive(&resolved) {
        return Err(Unsupported("The working folder must be on a fixed local drive.".into()));
    }
    if !win::volume_kind(&resolved).runs_in_place() {
        return Err(Unsupported(
            "The working folder must be on the system drive or an internal disk, not on an external or virtual disk."
                .into(),
        ));
    }
    let reasons = match win::check_chain(Path::new(&resolved), win::FOLDER_CHANGES, true, None) {
        Ok(reasons) => reasons,
        Err(ChainError::Link(name)) => {
            return Err(Unsupported(format!(
                "{name} is a link, junction, or mount point. Use the real folder."
            )))
        }
        Err(ChainError::WrongKind) => return Err(Unsupported("The working folder is not a folder.".into())),
        Err(ChainError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Unsupported("The working folder was not found.".into()))
        }
        Err(ChainError::Io(e)) => return Err(Internal(format!("The working folder could not be checked: {e}"))),
    };
    if !reasons.is_empty() {
        return Err(Unsupported(
            "The working folder can be changed by users who are not administrators, so an elevated program cannot \
             start in it."
                .into(),
        ));
    }
    let folder = win::open_without_waiting(
        Path::new(&resolved),
        NoWaitOpen {
            access: 0,
            share: win::SHARE_ALL,
            folders: true,
            as_itself: true,
            patience: OPEN_PATIENCE,
        },
    )
    .map_err(|e| Internal(format!("The working folder could not be opened: {e}")))?;
    let real = win::final_path(&folder).map_err(|e| Internal(format!("The working folder could not be read: {e}")))?;
    if !parse::same_path(&trim(&real), &resolved) {
        return Err(Unsupported(
            "The working folder path goes through a short name. Use its real full path.".into(),
        ));
    }
    Ok(resolved)
}

/// Keeps the launch file open without write or delete sharing until dropped (after the process started).
pub struct HeldArtifact {
    #[allow(dead_code)] // Used by lab tests or kept for later callers.
    pub file: std::fs::File,
}

/// D6 for a file with several names: it and every one of its names must be administrators' alone.
///
/// `strict` judges the other names without the trusted-owner allowance (`win::check_chain_strict`), as the native
/// route reports `owner_allowance` false only when no name needed it (security review F14).
fn hard_links(
    file: &std::fs::File,
    path: &str,
    links: u32,
    location_protected: bool,
    strict: bool,
) -> Result<(), String> {
    let admin_only = location_protected
        && win::admin_only_file(file).map_err(|e| format!("The file's access rules could not be read: {e}"))?;
    let names = if admin_only {
        win::hard_link_names(path, parse::MAX_LINK_NAMES).ok().flatten()
    } else {
        None
    };
    let protected: Option<Vec<bool>> = names.map(|names| {
        names
            .iter()
            .map(|name| {
                parse::same_path(name, path)
                    || if strict {
                        win::check_chain_strict(Path::new(name), win::FILE_CHANGES, false, None)
                    } else {
                        win::check_chain(Path::new(name), win::FILE_CHANGES, false, None)
                    }
                    .is_ok_and(|r| r.is_empty())
            })
            .collect()
    });
    parse::hard_links_acceptable(links, admin_only, protected.as_deref())
}

/// Right before launch: opens `launch_path` again without write or delete sharing and without following links,
/// checks its file identity and SHA-256 are still those of `c` (and, for an in-place file, that its location is
/// still protected and its volume still the system volume or an internal disk, contract D21), and returns the open
/// handle. Any difference is `Changed`.
pub fn reverify(c: &Collected) -> Result<HeldArtifact, EvidenceError> {
    use EvidenceError::Changed;
    let file = win::open_without_waiting(&c.launch_path, NoWaitOpen::read_exclusive(OPEN_PATIENCE)).map_err(|e| {
        Changed(match e.kind() {
            io::ErrorKind::NotFound => "The file is no longer there.".into(),
            io::ErrorKind::WouldBlock => "The file is open in another program.".into(),
            _ => format!("The file could not be opened again: {e}"),
        })
    })?;
    let facts = win::file_facts(&file).map_err(|e| Changed(format!("The file could not be examined again: {e}")))?;
    // A staged copy always has one name; an in-place file with several names is checked again below.
    if !facts.is_plain()
        || (c.staged && facts.links != 1)
        || facts.identity != c.identity
        || facts.size != c.evidence.size
    {
        return Err(Changed("The file is not the one that was examined.".into()));
    }
    let launch_text = c.launch_path.to_string_lossy();
    match win::final_path(&file) {
        Ok(real) if parse::same_path(&real, &launch_text) => {}
        _ => return Err(Changed("The file is no longer at the path that was examined.".into())),
    }
    let (digest, _) =
        win::hash_file(&file, facts.size).map_err(|e| Changed(format!("The file could not be read again: {e}")))?;
    if hex(&digest) != c.evidence.sha256 {
        return Err(Changed("The file's content changed.".into()));
    }
    if !c.staged {
        match win::check_chain(&c.launch_path, win::FILE_CHANGES, false, Some(&file)) {
            Ok(reasons) if reasons.is_empty() => {}
            _ => return Err(Changed("The file's location is no longer protected.".into())),
        }
        if !win::volume_kind(&launch_text).runs_in_place() {
            return Err(Changed(
                "The file is no longer on the system drive or an internal disk, so it cannot run in place.".into(),
            ));
        }
        if facts.links > 1 {
            hard_links(&file, &launch_text, facts.links, true, false).map_err(Changed)?;
        }
    }
    Ok(HeldArtifact { file })
}

/// For a staged artifact: grants the lease account read and execute on the staging folder and the staged file
/// (by handle, `sys::fs::add_read_execute`). Nothing for an in-place file (it is readable already).
pub fn allow_account(c: &Collected, account_sid: &str) -> io::Result<()> {
    if !c.staged {
        return Ok(());
    }
    if !crate::util::is_sid(account_sid) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
    }
    let folder = c
        .launch_path
        .parent()
        .ok_or_else(|| crate::sys::err("the staged file has no folder"))?;
    crate::sys::fs::add_read_execute(folder, account_sid, true)?;
    crate::sys::fs::add_read_execute(&c.launch_path, account_sid, false)
}

/// Removes `staging_root\<lease_id>` without following links. `Ok` when it does not exist. `lease_id` must be a
/// UUID.
pub fn remove_staging(staging_root: &Path, lease_id: &str) -> io::Result<()> {
    if !is_uuid(lease_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the lease ID is not a UUID",
        ));
    }
    crate::sys::fs::remove_tree_no_follow(&staging_root.join(lease_id))
}

/// The wire form of a file identity.
pub fn file_id_wire(identity: FileIdentity) -> FileIdWire {
    FileIdWire {
        volume_serial: format!("{:016x}", identity.volume_serial),
        file_id: hex(&identity.file_id),
    }
}

/// D28: names the content a completed scan (`no_detection` or `detected`) covered: the SHA-256 and the identity of
/// the file scanned, which the caller held open without write or delete sharing for the whole scan. Any other result
/// covered nothing and names nothing.
pub fn bind_scan(scan: &mut ScanEvidence, sha256: &str, identity: FileIdentity) {
    if scan_completed(&scan.result) {
        scan.sha256 = Some(sha256.to_ascii_lowercase());
        scan.file_id = Some(file_id_wire(identity));
    } else {
        scan.sha256 = None;
        scan.file_id = None;
    }
}

/// Whether a scan result is a completed scan (`no_detection` or `detected`).
pub fn scan_completed(result: &str) -> bool {
    result == scan_result::NO_DETECTION || result == scan_result::DETECTED
}

/// D28: whether `scan` is evidence about this content: a completed scan that names `sha256` and, when `identity` is
/// given, that file. A scan of other content, or one that names nothing, is not.
#[allow(dead_code)] // For the broker's policy check (WS3), see the WS4 hand-over.
pub fn scan_covers(scan: &ScanEvidence, sha256: &str, identity: Option<FileIdentity>) -> bool {
    if !scan_completed(&scan.result) {
        return false;
    }
    let Some(scanned) = scan.sha256.as_deref() else {
        return false;
    };
    if !scanned.eq_ignore_ascii_case(sha256) {
        return false;
    }
    match identity {
        None => true,
        Some(identity) => scan.file_id.as_ref() == Some(&file_id_wire(identity)),
    }
}

/// Scans the launch file of `c` while `held` (from [`reverify`]) keeps it unchangeable, and binds the result to its
/// content (D28). For the broker's rescan right before launch.
#[allow(dead_code)] // For the broker's launch path (WS3), see the WS4 hand-over.
pub fn scan_held(c: &Collected, held: &HeldArtifact, timeout: std::time::Duration) -> ScanEvidence {
    scan_bound(
        &c.launch_path,
        &held.file,
        &c.evidence.sha256,
        c.identity,
        c.evidence.size,
        timeout,
    )
}

/// The one way a scan is bound to content (D28, security review F10): scans `path` while `file`, opened on it
/// without write or delete sharing, is held, and binds the result to `sha256` only when afterwards the handle still
/// names the same file: the same identity and size, and a final path that is still `path` (the scanner opens the
/// file by name). Otherwise the result is `error` and names nothing.
pub(crate) fn scan_bound(
    path: &Path,
    file: &std::fs::File,
    sha256: &str,
    identity: FileIdentity,
    size: u64,
    timeout: std::time::Duration,
) -> ScanEvidence {
    let mut out = scan(path, timeout);
    let same = win::file_facts(file).is_ok_and(|f| f.identity == identity && f.size == size)
        && win::final_path(file).is_ok_and(|p| parse::same_path(&p, &path.to_string_lossy()));
    if same {
        bind_scan(&mut out, sha256, identity);
    } else {
        out.result = scan_result::ERROR.into();
        bind_scan(&mut out, "", identity);
    }
    out
}

/// The signature (embedded or catalog, as D28 reads it) of a file directly in `system32`, and its identity, for the
/// native route's consumer check of the pipe client's image (WS5a item 6, round 4 N2). `path` must be the plain full
/// path of a file directly in `system32`; the file is opened without following a link, through a handle that denies
/// writing and deleting for as long as it is read, and it must be a plain file whose final path is `path`. `None`
/// otherwise.
///
/// This says what file is at that place now; it proves nothing about a process by itself. A running program's image
/// can be renamed, and a copy of another file put under its old name, so the caller must also tie the process to this
/// file: compare the returned identity with the process's own image file (for example from a handle opened on the
/// image the process maps), or refuse.
#[allow(dead_code)] // For the native route (WS5), see the WS4 hand-over.
pub fn system32_signature(path: &str, system32: &Path) -> Option<(SignatureEvidence, FileIdentity)> {
    if !directly_in(path, system32) {
        return None;
    }
    let file = win::open_without_waiting(Path::new(path), NoWaitOpen::read_exclusive(OPEN_PATIENCE)).ok()?;
    let facts = win::file_facts(&file).ok().filter(|f| f.is_plain())?;
    if !win::final_path(&file).is_ok_and(|real| parse::same_path(&real, path)) {
        return None;
    }
    Some((authenticode::inspect(Path::new(path), &file).evidence, facts.identity))
}

/// Whether `path` is the plain full path of a file directly in `folder` (not in a folder below it).
fn directly_in(path: &str, folder: &Path) -> bool {
    let folder = folder.to_string_lossy();
    parse::plain_drive_text(path) == Some(path)
        && path.len() > folder.len() + 1
        && path.is_char_boundary(folder.len())
        && parse::same_path(&path[..folder.len()], &folder)
        && path[folder.len()..].starts_with('\\')
        && !path[folder.len() + 1..].contains('\\')
}

/// Whether `path` is a file Windows itself ships, directly in `system32`: its plain full path, no link, opened
/// without following one, and its signature (embedded or catalog) `trusted` with the signer `CN=Microsoft Windows`,
/// `O=Microsoft Corporation`. Anything that cannot be checked is not Windows'. Tells Windows' own credential providers
/// and filters from others (capability report, section 12.1).
pub fn windows_component(path: &str, system32: &Path) -> bool {
    if !directly_in(path, system32) {
        return false;
    }
    let open = NoWaitOpen {
        access: win::GENERIC_READ_RIGHT,
        // A loaded DLL may be open elsewhere; this check reads a fact for the report, it binds nothing.
        share: win::SHARE_ALL,
        folders: false,
        as_itself: true,
        patience: OPEN_PATIENCE,
    };
    let Ok(file) = win::open_without_waiting(Path::new(path), open) else {
        return false;
    };
    if !win::file_facts(&file).is_ok_and(|f| f.is_plain()) {
        return false;
    }
    if !win::final_path(&file).is_ok_and(|real| parse::same_path(&real, path)) {
        return false;
    }
    let signature = authenticode::inspect(Path::new(path), &file).evidence;
    signer::is_windows_signer(&signature.state, signature.subject.as_deref())
}

/// Whether another product's sign-in add-on may run beside a released credential where the policy allows such add-ons
/// (`native_other_providers`): a plain file on a fixed local drive, reached through no link, which only administrators
/// can change (the file, its folder, and every folder above), with a signature Windows trusts. Returns the signer, or why
/// not. Unlike [`windows_component`] it takes any signer and any protected folder.
pub fn protected_component(path: &str) -> Result<String, String> {
    let open = NoWaitOpen {
        access: win::GENERIC_READ_RIGHT,
        // A loaded DLL may be open elsewhere; the check reads a fact, it binds nothing.
        share: win::SHARE_ALL,
        folders: false,
        as_itself: true,
        patience: OPEN_PATIENCE,
    };
    let target = Path::new(path);
    let file = win::open_without_waiting(target, open).map_err(|e| format!("it could not be opened: {e}"))?;
    if !win::file_facts(&file).is_ok_and(|f| f.is_plain()) {
        return Err("it is not a plain file".into());
    }
    let reasons = win::check_chain(target, win::FILE_CHANGES, false, Some(&file)).map_err(|e| e.to_string())?;
    if !reasons.is_empty() {
        return Err(format!(
            "someone other than an administrator can change it ({})",
            reasons.join(", ")
        ));
    }
    let signature = authenticode::inspect(target, &file).evidence;
    if signature.state != crate::wire::signature_state::TRUSTED {
        return Err(match signature.revocation.as_deref() {
            Some(signer::revocation::REVOKED) => "the certificate it is signed with was revoked".into(),
            _ => format!("its signature is {}", signature.state),
        });
    }
    Ok(signature
        .subject
        .as_deref()
        .and_then(|s| signer::name_attribute(s, "CN"))
        .unwrap_or_else(|| "an unnamed signer".into()))
}

/// Whether Defender can scan one file on demand here (`providers.scan.on_demand`).
pub fn scan_on_demand() -> bool {
    defender::on_demand()
}

/// Defender's custom file scan of one file (D7): `MpCmdRun.exe -Scan -ScanType 3 -File <path>
/// -DisableRemediation`, at most `timeout`. `MpCmdRun.exe` is the newest `%ProgramData%\Microsoft\Windows
/// Defender\Platform\<version>\MpCmdRun.exe`, else `%ProgramFiles%\Windows Defender\MpCmdRun.exe`, and must pass the
/// protected-location check before it runs. Result `unavailable` when Defender is not running or is in passive
/// mode, or when a Defender path or extension exclusion covers the file or the exclusions cannot be read (item 47);
/// exit code 0 `no_detection` (but 0 with no output `error`), 2 `detected` (threat name parsed from the output when present), anything else
/// `error`; killed at the timeout `timeout`. Scans run one at a time: running as SYSTEM, `MpCmdRun` holds a lock file
/// for its whole scan, and one started meanwhile gives up at once with 2 and no output. A scan waits up to ten minutes
/// for the broker's other scans (`timeout` starts when it is its turn); a 2 with no output (another SYSTEM job holds
/// the lock) is tried again, with growing pauses, until `timeout`, and is `error`, never `detected`. Engine and
/// signature versions from `HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates`.
pub fn scan(path: &Path, timeout: std::time::Duration) -> ScanEvidence {
    defender::scan(path, timeout)
}

/// Endpoint posture: Defender service (`WinDefend`) running and not in passive mode; real-time protection not
/// turned off (`DisableRealtimeMonitoring` under both the policy and the regular key); `quarantined` is `None`
/// (unknown, D28: device isolation is not detected in this build).
pub fn posture() -> Posture {
    defender::posture()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEASE: &str = "0b7e3c1a-2f4d-4e6a-9b8c-1d2e3f4a5b6c";

    /// `native_other_providers`: a signed file only administrators can change passes, whoever signed it and wherever it
    /// is; one that is missing, unsigned, a folder, or not on a local drive does not.
    #[test]
    fn another_products_add_on_must_be_signed_and_protected() {
        let system32 = crate::sys::fs::system_dir();
        let own = system32.join("authui.dll");
        let signer = protected_component(&own.to_string_lossy()).expect("a Windows DLL");
        assert!(signer.starts_with("Microsoft"), "{signer}");
        let missing = system32.join("itkj-no-such-provider.dll");
        assert!(protected_component(&missing.to_string_lossy()).is_err());
        assert!(protected_component(&system32.to_string_lossy()).is_err(), "a folder");
        for path in ["authui.dll", r"\\server\share\provider.dll", ""] {
            assert!(protected_component(path).is_err(), "{path:?}");
        }
        let dir = crate::store::test_dir("add-on");
        let unsigned = dir.join("provider.dll");
        std::fs::write(&unsigned, b"MZ not signed").unwrap();
        assert!(protected_component(&unsigned.to_string_lossy()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn input<'a>(path: &'a str, staging_root: &'a Path) -> EvidenceInput<'a> {
        EvidenceInput {
            path,
            arguments: "/S password=hunter2",
            working_dir: None,
            lease_id: LEASE,
            staging_root,
            expected_sha256: None,
            scan: false,
        }
    }

    fn unsupported(r: Result<Collected, EvidenceError>) -> String {
        match r {
            Err(EvidenceError::Unsupported(m)) => m,
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("itkj-jit-evidence-mod-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        PathBuf::from(parse::plain_drive_text(std::fs::canonicalize(&dir).unwrap().to_str().unwrap()).unwrap())
    }

    fn system32(name: &str) -> String {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{windows}\System32\{name}")
    }

    #[test]
    fn bad_paths_are_refused_before_anything_is_opened() {
        let root = Path::new(r"C:\nowhere");
        for p in [
            r"\\server\share\a.exe",
            r"\\?\C:\a.exe",
            r"C:\a\..\b.exe",
            r"C:\a.exe:s",
            r"C:\a.bat",
            "a.exe",
        ] {
            unsupported(collect(&input(p, root)));
        }
        let mut bad_lease = input(r"C:\a.exe", root);
        bad_lease.lease_id = r"..\..\x";
        assert!(matches!(collect(&bad_lease), Err(EvidenceError::Internal(_))));
    }

    #[test]
    fn a_missing_file_is_refused() {
        let dir = scratch("missing");
        let path = format!(r"{}\none.exe", dir.display());
        // The same answer as for a file SYSTEM cannot open (B-34).
        assert_eq!(unsupported(collect(&input(&path, &dir))), NOT_OPENED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn content_must_match_the_extension() {
        let dir = scratch("magic");
        let path = format!(r"{}\fake.msi", dir.display());
        std::fs::write(&path, b"MZ this is an exe").unwrap();
        assert!(unsupported(collect(&input(&path, &dir))).contains(".msi"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pinned_digest_must_match() {
        let dir = scratch("pinned");
        let path = format!(r"{}\pkg.exe", dir.display());
        std::fs::write(&path, b"MZ package").unwrap();
        let mut i = input(&path, &dir);
        let wrong = "0".repeat(64);
        i.expected_sha256 = Some(&wrong);
        assert!(matches!(collect(&i), Err(EvidenceError::Changed(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_held_open_for_writing_is_refused() {
        let dir = scratch("busy");
        let path = format!(r"{}\busy.exe", dir.display());
        std::fs::write(&path, b"MZ").unwrap();
        let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert!(unsupported(collect(&input(&path, &dir))).contains("open in another program"));
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_through_a_junction_is_refused() {
        let dir = scratch("junction");
        let link = dir.join("j");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(system32(""))
            .output()
            .unwrap();
        assert!(made.status.success());
        let path = format!(r"{}\whoami.exe", link.display());
        unsupported(collect(&input(&path, &dir)));
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows' own tools in System32 are hard links into the component store (WinSxS); every name is
    /// administrators' alone, so D6 lets them run in place.
    #[test]
    fn a_hard_linked_windows_tool_runs_in_place() {
        let dir = scratch("hardlink");
        let c = collect(&input(&system32("whoami.exe"), &dir)).expect("whoami.exe is accepted");
        assert!(c.evidence.location.protected && !c.staged);
        assert_eq!(
            c.evidence.location.owner_allowance,
            Some(false),
            "Windows' own files need no allowance"
        );
        assert!(
            c.evidence.location.reasons.is_empty(),
            "the system volume runs in place: {:?}",
            c.evidence.location
        );
        assert!(reverify(&c).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A second name for a user's own file is refused (never staged).
    #[test]
    fn a_hard_linked_user_file_is_refused() {
        let dir = scratch("hardlink-user");
        let a = dir.join("a.exe");
        std::fs::write(&a, b"MZ").unwrap();
        std::fs::hard_link(&a, dir.join("b.exe")).unwrap();
        assert!(unsupported(collect(&input(&a.display().to_string(), &dir))).contains("more than one name"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arguments_evidence_reports_what_the_display_hides() {
        let a = arguments_evidence("/S password=hunter2 --token t");
        assert_eq!(a.exact, "/S password=hunter2 --token t");
        assert_eq!(a.display, "/S password=**** --token ****");
        assert_eq!((a.redacted, a.truncated, a.exact_length), (2, false, 29));
        let long = format!("/S {}", "\u{e9}".repeat(crate::manifest::DISPLAY_MAX_CHARS));
        let a = arguments_evidence(&long);
        assert!(
            a.truncated && a.display.ends_with(" ... 3 more characters not shown"),
            "{}",
            a.display.len()
        );
        assert_eq!(a.exact_length, crate::manifest::DISPLAY_MAX_CHARS as u64 + 3);
    }

    #[test]
    fn working_folders_must_be_protected() {
        assert_eq!(
            working_folder_ok(&system32("")).unwrap(),
            PathBuf::from(system32("").trim_end_matches('\\'))
        );
        assert!(working_folder(&system32("")).is_ok());
        assert!(working_folder(system32("").trim_end_matches('\\')).is_ok());
        let dir = scratch("workdir");
        assert!(matches!(
            working_folder(&dir.display().to_string()),
            Err(EvidenceError::Unsupported(_))
        ));
        assert!(matches!(
            working_folder(r"C:\does\not\exist"),
            Err(EvidenceError::Unsupported(_))
        ));
        assert!(matches!(
            working_folder(r"\\server\share"),
            Err(EvidenceError::Unsupported(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lease_ids_are_checked_before_removal() {
        assert!(remove_staging(Path::new(r"C:\nowhere"), r"..\x").is_err());
        assert!(remove_staging(Path::new(r"C:\nowhere"), "").is_err());
    }

    /// Lab: run on the test VM as SYSTEM (for example `psexec -s`), with `sys::fs` implemented. Stages a user file
    /// into a temporary staging root, checks the evidence, reverifies, grants an account, and removes the copy.
    #[test]
    #[ignore]
    fn lab_a_user_file_is_staged_and_reverified() {
        // A folder users can write to (SYSTEM's temp folder is protected, so nothing there would be staged).
        let public = std::env::var("PUBLIC").unwrap_or_else(|_| r"C:\Users\Public".into());
        let dir = PathBuf::from(format!(r"{public}\itkj-jit-lab-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        crate::sys::fs::set_dacl(&dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)").unwrap();
        let path = format!(r"{}\Setup Tool_1 (x64).exe", dir.display());
        std::fs::copy(system32("whoami.exe"), &path).unwrap();
        std::fs::write(
            format!("{path}:Zone.Identifier"),
            b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/a\r\n",
        )
        .unwrap();
        let root = dir.join("staging");
        let mut i = input(&path, &root);
        i.scan = true;
        let c = collect(&i).unwrap();
        assert!(c.staged && !c.evidence.location.protected, "{:?}", c.evidence.location);
        assert_eq!(c.evidence.location.owner_allowance, Some(false));
        assert!(!c.evidence.location.reasons.is_empty());
        assert_eq!(c.launch_path, root.join(LEASE).join("Setup Tool-1 (x64).exe"));
        assert_eq!(c.evidence.origin.zone_id, Some(3));
        assert_eq!(c.evidence.arguments.display, "/S password=****");
        assert_eq!(c.evidence.file_type, "exe");
        assert_eq!(
            c.evidence.signature.state, "trusted",
            "the copy keeps its catalog signature"
        );
        assert_ne!(c.evidence.scan.result, "error", "{:?}", c.evidence.scan);
        let held = reverify(&c).unwrap();
        assert!(std::fs::OpenOptions::new().write(true).open(&c.launch_path).is_err());
        drop(held);
        allow_account(&c, "S-1-5-32-545").unwrap();
        remove_staging(&root, LEASE).unwrap();
        assert!(!root.join(LEASE).exists());
        assert!(matches!(reverify(&c), Err(EvidenceError::Changed(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lab: run on the test VM. Needs a single-name program in a protected location; set `ITKJ_LAB_PROTECTED_EXE`
    /// to one (for example a copy an administrator placed under `C:\Program Files\ITKJ-Lab\`).
    #[test]
    #[ignore]
    fn lab_a_protected_file_launches_in_place() {
        let path = std::env::var("ITKJ_LAB_PROTECTED_EXE").expect("set ITKJ_LAB_PROTECTED_EXE");
        let mut i = input(&path, Path::new(r"C:\nowhere"));
        let windows = system32("");
        i.working_dir = Some(&windows);
        let c = collect(&i).unwrap();
        assert!(!c.staged && c.evidence.location.protected);
        assert!(parse::same_path(&c.launch_path.to_string_lossy(), &path));
        assert_eq!(c.launch_dir, PathBuf::from(windows.trim_end_matches('\\')));
        let _held = reverify(&c).unwrap();
    }

    /// Round 4 N2: a signature for the consumer check only for a plain file directly in System32.
    #[test]
    fn system32_signatures_are_pinned_to_the_place() {
        let dir = crate::sys::fs::system_dir();
        let (signature, _) = system32_signature(&system32("consent.exe"), &dir).expect("consent.exe is in System32");
        assert_eq!(signature.state, "trusted");
        assert!(signer::is_windows_signer(
            &signature.state,
            signature.subject.as_deref()
        ));
        for elsewhere in [
            system32(r"drivers\etc\hosts"),
            system32("does-not-exist.exe"),
            r"C:\Windows\explorer.exe".to_string(),
            "consent.exe".to_string(),
        ] {
            assert!(system32_signature(&elsewhere, &dir).is_none(), "{elsewhere}");
        }
    }

    /// D28: a completed scan names the content it covered; anything else names nothing and covers nothing.
    #[test]
    fn scans_name_the_content_they_covered() {
        let identity = FileIdentity {
            volume_serial: 0x5e2f_1a0c,
            file_id: [1; 16],
        };
        let other = FileIdentity {
            volume_serial: 0x5e2f_1a0c,
            file_id: [2; 16],
        };
        let digest = "AB".repeat(32);
        for result in [scan_result::NO_DETECTION, scan_result::DETECTED] {
            let mut s = ScanEvidence {
                engine: "defender".into(),
                result: result.into(),
                ..ScanEvidence::default()
            };
            bind_scan(&mut s, &digest, identity);
            assert_eq!(s.sha256.as_deref(), Some(digest.to_ascii_lowercase().as_str()));
            assert_eq!(s.file_id, Some(file_id_wire(identity)));
            assert!(scan_covers(&s, &digest, Some(identity)));
            assert!(scan_covers(&s, &digest.to_ascii_lowercase(), None));
            assert!(!scan_covers(&s, &"cd".repeat(32), Some(identity)), "other content");
            assert!(
                !scan_covers(&s, &digest, Some(other)),
                "another file with the same content"
            );
        }
        for result in [scan_result::ERROR, scan_result::TIMEOUT, scan_result::UNAVAILABLE] {
            let mut s = ScanEvidence {
                engine: "defender".into(),
                result: result.into(),
                sha256: Some(digest.clone()),
                file_id: Some(file_id_wire(identity)),
                ..ScanEvidence::default()
            };
            bind_scan(&mut s, &digest, identity);
            assert_eq!((s.sha256.as_deref(), s.file_id.as_ref()), (None, None), "{result}");
            assert!(!scan_covers(&s, &digest, None), "{result}");
        }
        // A result that claims completion but names nothing is not evidence.
        let unbound = ScanEvidence {
            engine: "defender".into(),
            result: scan_result::NO_DETECTION.into(),
            ..ScanEvidence::default()
        };
        assert!(!scan_covers(&unbound, &digest, None));
        assert_eq!(file_id_wire(identity).volume_serial, "000000005e2f1a0c");
    }
}
