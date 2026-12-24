//! The temporary folder of the programs the service starts as SYSTEM (review B-14).
//!
//! A child started as SYSTEM inherits the service's `TEMP` and `TMP`, which are `C:\Windows\Temp`, where any user may
//! create folders by name and own what they create. Programs that unpack and run files there as SYSTEM (the
//! Chocolatey installer, Chocolatey's package cache, technicians' scripts that download to `$env:TEMP`) could then be
//! handed a user's file. The service gives every SYSTEM child (`RunAs::Agent`) a folder of its own instead:
//! `%ProgramData%\ITKJ\Temp\<8 hex>`, made fresh at each start inside a folder only SYSTEM and Administrators can use,
//! and checked before each start of a child. The path has no spaces, because package scripts often use `$env:TEMP`
//! unquoted. What earlier starts left there is removed at the next start. Children started as a user keep that
//! user's own `TEMP`, and a command that sets `TEMP` or `TMP` itself keeps its own.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use kajigger_common::paths::Paths;

use crate::platform::{self, DirAcl};

struct Folders {
    /// `...\Temp`: SYSTEM and Administrators only.
    root: PathBuf,
    /// This start's folder inside it.
    dir: PathBuf,
    /// The data folder's private `tmp`, used when `dir` fails its check (private too, but its path has a space).
    fallback: PathBuf,
}

static FOLDERS: OnceLock<Folders> = OnceLock::new();

/// Makes this start's folder and gives it to every later SYSTEM child. Only the service running as SYSTEM calls
/// this; anything else leaves children with the inherited environment.
pub fn install(paths: &Paths) {
    let root = paths.system_temp_root();
    let fallback = paths.tmp_dir();
    let dir = match prepare(&root) {
        Ok(dir) => dir,
        Err(e) => {
            log::error!(target: "core", "the SYSTEM temporary folder {} could not be prepared: {e}", root.display());
            fallback.clone()
        }
    };
    log::info!(target: "core", "programs started as SYSTEM use {} as their temporary folder", dir.display());
    let _ = FOLDERS.set(Folders { root, dir, fallback });
}

/// The folder all SYSTEM temporary folders are made in, once [`install`] ran.
pub fn root() -> Option<&'static Path> {
    FOLDERS.get().map(|f| f.root.as_path())
}

/// The folder to give a SYSTEM child now: this start's folder when it still passes the check (made again when someone
/// removed it), else the data folder's `tmp`. `None` before [`install`] or when neither passes.
pub fn current() -> Option<PathBuf> {
    let f = FOLDERS.get()?;
    if f.dir != f.fallback {
        if !f.dir.exists() {
            let _ = std::fs::create_dir(&f.dir).and_then(|_| platform::restrict_dir(&f.dir, DirAcl::Private));
        }
        match platform::check_trusted_folder(&f.dir) {
            Ok(()) => return Some(f.dir.clone()),
            Err(e) => log::warn!(target: "core", "the SYSTEM temporary folder is not used: {e}"),
        }
    }
    match platform::check_trusted_folder(&f.fallback) {
        Ok(()) => Some(f.fallback.clone()),
        Err(e) => {
            log::error!(target: "core", "no private temporary folder for a SYSTEM child: {e}");
            None
        }
    }
}

/// Sets `TEMP` and `TMP` for a SYSTEM child unless the command sets either itself.
pub fn add_to(env: &mut Vec<(String, String)>) {
    if env
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("TEMP") || k.eq_ignore_ascii_case("TMP"))
    {
        return;
    }
    if let Some(dir) = current() {
        let dir = dir.to_string_lossy().into_owned();
        env.push(("TEMP".into(), dir.clone()));
        env.push(("TMP".into(), dir));
    }
}

/// `--cache-location=<folder>` for Chocolatey commands, so its package cache is never in a folder users can prepare.
pub fn choco_cache_arg() -> Option<String> {
    choco_cache().map(|dir| format!("--cache-location={}", dir.display()))
}

/// The folder of [`choco_cache_arg`].
pub fn choco_cache() -> Option<PathBuf> {
    FOLDERS.get()?;
    current().map(|dir| dir.join("chocolatey"))
}

/// Closes `root` to everyone but SYSTEM and Administrators, removes what earlier starts left in it (without following
/// links: a junction is removed as a link), and makes a fresh folder for this start. A user may have created `root`
/// before the agent did, with folders of their own inside: the rules of those folders are their own, so nothing
/// already in `root` is ever used.
fn prepare(root: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(root)?;
    platform::restrict_dir(root, DirAcl::Private)?;
    platform::check_trusted_folder(root)?;
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            let removed = if is_dir {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path).or_else(|_| std::fs::remove_dir(&path))
            };
            if let Err(e) = removed {
                log::warn!(target: "core", "could not remove {} from the SYSTEM temporary folder: {e}", path.display());
            }
        }
    }
    let dir = root.join(&uuid::Uuid::new_v4().as_simple().to_string()[..8]);
    // `create_dir`, not `create_dir_all`: a name that already exists is never adopted.
    std::fs::create_dir(&dir)?;
    platform::restrict_dir(&dir, DirAcl::Private)?;
    platform::check_trusted_folder(&dir)?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_that_sets_its_own_temp_keeps_it() {
        let mut env = vec![("tmp".to_string(), r"C:\x".to_string())];
        add_to(&mut env);
        assert_eq!(env, vec![("tmp".to_string(), r"C:\x".to_string())]);
    }

    #[test]
    fn the_folder_has_no_spaces_and_sits_beside_the_data_folder() {
        let paths = Paths::new(kajigger_common::paths::default_data_dir());
        let root = paths.system_temp_root();
        if cfg!(windows) {
            assert!(root.ends_with(Path::new("ITKJ").join("Temp")), "{}", root.display());
        }
        let dev = Paths::new(r"C:\dev data");
        assert_eq!(dev.system_temp_root(), Path::new(r"C:\dev data").join("systemp"));
    }
}
