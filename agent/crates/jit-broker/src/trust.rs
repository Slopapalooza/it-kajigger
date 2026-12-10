//! Trust in the data folder (review finding 9): before the broker or the supervisor reads anything from
//! `%ProgramData%\ITKJ\JIT`, every folder from `%ProgramData%\ITKJ` down and every file it reads must be owned by
//! SYSTEM or Administrators and changeable by nobody else. Otherwise the services refuse to start: a key, pin, policy,
//! or journal a user could have written is never trusted.

use std::path::{Path, PathBuf};

use crate::evidence::win::{check_chain, ChainError, FILE_CHANGES, FOLDER_CHANGES};
use crate::paths::Paths;

/// What the services read from the data folder.
pub fn files_read(paths: &Paths) -> Vec<PathBuf> {
    let mut files = vec![
        paths.key_file(),
        paths.pins_file(),
        paths.state_file(),
        paths.policy_file(),
        paths.supervisor_heartbeat(),
        paths.control_file(),
    ];
    for name in [
        crate::journal::BROKER_LOG,
        crate::journal::CLEANUP_LOG,
        crate::journal::SNAPSHOT,
    ] {
        files.push(paths.journal.join(name));
    }
    files
}

fn check(path: &Path, dir: bool) -> Result<(), String> {
    let rights = if dir { FOLDER_CHANGES } else { FILE_CHANGES };
    match check_chain(path, rights, dir, None) {
        Ok(reasons) if reasons.is_empty() => Ok(()),
        Ok(reasons) => Err(format!("{} is not protected ({})", path.display(), reasons.join(", "))),
        Err(ChainError::Link(name)) => Err(format!("{name} is a link or junction")),
        Err(e) => Err(format!("{} could not be checked: {e}", path.display())),
    }
}

/// `Ok` when the data folders and every file the services read are administrators' alone.
pub fn check_data(paths: &Paths) -> Result<(), String> {
    let mut dirs: Vec<&Path> = Vec::new();
    if let Some(parent) = paths.data.parent() {
        dirs.push(parent);
    }
    dirs.extend(paths.all_private_dirs());
    for dir in dirs {
        check(dir, true)?;
    }
    for file in files_read(paths) {
        if file.exists() {
            check(&file, false)?;
        }
    }
    Ok(())
}
