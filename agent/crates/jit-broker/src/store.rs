//! Private files and sealing, behind a trait so the logic that uses them (keys, pins, outbox, state) is tested
//! without DPAPI or access rules. The service uses [`SystemStore`]; tests use [`MemoryStore`]-like fakes.

use std::io;
use std::path::Path;

pub trait Store: Send + Sync {
    /// Seals a secret for this machine (DPAPI machine scope on Windows).
    fn seal(&self, data: &[u8]) -> io::Result<Vec<u8>>;
    /// Opens a sealed secret. The caller wipes the result.
    fn unseal(&self, data: &[u8]) -> io::Result<Vec<u8>>;
    /// Writes a file atomically and flushed, readable by SYSTEM only (`system_only`) or by SYSTEM and
    /// Administrators.
    fn write(&self, path: &Path, data: &[u8], system_only: bool) -> io::Result<()>;
    /// Reads a whole file; `Ok(None)` when it does not exist.
    fn read(&self, path: &Path, max: usize) -> io::Result<Option<Vec<u8>>> {
        use std::io::Read;
        match std::fs::File::open(path) {
            Ok(f) => {
                let mut buf = Vec::new();
                f.take(max as u64 + 1).read_to_end(&mut buf)?;
                if buf.len() > max {
                    return Err(io::Error::other(format!("{} is too large", path.display())));
                }
                Ok(Some(buf))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// The real store: DPAPI and protected DACLs.
#[cfg(windows)]
pub struct SystemStore;

#[cfg(windows)]
impl Store for SystemStore {
    fn seal(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        crate::sys::fs::dpapi_protect(data)
    }

    fn unseal(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        crate::sys::fs::dpapi_unprotect(data)
    }

    fn write(&self, path: &Path, data: &[u8], system_only: bool) -> io::Result<()> {
        let sddl = if system_only {
            crate::sys::fs::SDDL_SYSTEM_ONLY_FILE
        } else {
            crate::sys::fs::SDDL_PRIVATE_FILE
        };
        crate::sys::fs::write_file_atomic(path, data, sddl)
    }
}

/// A store for tests: plain files, a reversible "seal" that marks the data.
#[cfg(test)]
pub struct TestStore;

#[cfg(test)]
impl Store for TestStore {
    fn seal(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        let mut v = b"SEALED:".to_vec();
        v.extend(data.iter().map(|b| b ^ 0x5a));
        Ok(v)
    }

    fn unseal(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        let rest = data
            .strip_prefix(b"SEALED:")
            .ok_or_else(|| io::Error::other("not sealed on this machine"))?;
        Ok(rest.iter().map(|b| b ^ 0x5a).collect())
    }

    fn write(&self, path: &Path, data: &[u8], _system_only: bool) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, data)?;
        std::fs::rename(tmp, path)
    }
}

/// A fresh empty folder under the system temp folder for one test.
#[cfg(test)]
pub fn test_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("itkj-jit-test-{name}-{}", crate::util::new_uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
