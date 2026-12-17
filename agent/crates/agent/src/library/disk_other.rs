//! The file library on other systems: not supported. The IT folder's rules, the checks before use, and the
//! placement all rely on Windows access rules, so nothing is placed and every file fails with the reason.

use std::path::{Path, PathBuf};

use super::manifest::{Stamp, Unpacked};
use crate::platform::DirAcl;

const NEEDS_WINDOWS: &str = "the file library needs Windows";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Made {
    pub created: Vec<PathBuf>,
    pub set_aside: Option<(PathBuf, PathBuf)>,
    pub rules_set: bool,
}

#[derive(Debug, Default)]
pub struct Placed {
    pub stamp: Option<Stamp>,
    pub unpacked: Vec<Unpacked>,
    pub leftover: Option<PathBuf>,
}

pub struct Held;

pub fn make_parents(_path: &Path, _made: &mut Made) -> Result<(), String> {
    Err(NEEDS_WINDOWS.into())
}

pub fn make_folder(_path: &Path, _acl: DirAcl, _set_aside: bool) -> Result<Made, String> {
    Err(NEEDS_WINDOWS.into())
}

pub fn make_staging(_library: &Path) -> Result<PathBuf, String> {
    Err(NEEDS_WINDOWS.into())
}

pub fn stamp_at(_path: &Path) -> std::io::Result<Stamp> {
    Err(std::io::Error::other(NEEDS_WINDOWS))
}

pub fn set_aside_and_delete(_path: &Path, _folder: bool) -> Result<Option<PathBuf>, String> {
    Err(NEEDS_WINDOWS.into())
}

pub fn delete_now_or_later(_path: &Path) -> Option<PathBuf> {
    None
}

pub fn delete_quietly(_path: &Path) -> bool {
    true
}

pub fn place_file(_part: &Path, _dest: &Path, _hidden: bool, _ours: bool) -> Result<Placed, String> {
    Err(NEEDS_WINDOWS.into())
}

pub fn place_archive(
    _zip: &Path,
    _dest: &Path,
    _hidden: bool,
    _ours: bool,
    _min_free: u64,
    _cancel: &dyn Fn() -> bool,
) -> Result<Placed, String> {
    Err(NEEDS_WINDOWS.into())
}

pub fn check_file(_path: &Path, _size: u64, _sha256: &str) -> Result<Held, String> {
    Err(NEEDS_WINDOWS.into())
}

pub fn writable_by_others(_it_folder: &Path, _skip: &[PathBuf], _limit: usize) -> Vec<String> {
    Vec::new()
}

pub fn foreign(
    _it_folder: &Path,
    _library_names: &[String],
    _archives: &[(PathBuf, Vec<String>)],
    _limit: usize,
) -> Vec<String> {
    Vec::new()
}

pub fn signature(_path: &Path) -> Result<Option<serde_json::Value>, ()> {
    Ok(None)
}

pub fn rename(_from: &Path, _to: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other(NEEDS_WINDOWS))
}

pub fn free_space(_path: &Path) -> std::io::Result<u64> {
    Err(std::io::Error::other(NEEDS_WINDOWS))
}
