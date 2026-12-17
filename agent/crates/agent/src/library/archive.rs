//! Library archives (protocol section 15.4). Every entry is checked before anything is written, whatever the server
//! said about the archive: a name that could leave the folder or mean another file, a link, encryption, a method
//! other than stored or deflate, two names that differ only by case (a file and a folder included), too many
//! entries, or too many bytes fails the whole archive. While unpacking, an entry that holds more bytes than it
//! declares (or fewer) fails it too.

use std::collections::BTreeSet;
use std::io::{Read, Seek, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use zip::CompressionMethod;

use super::manifest::Unpacked;
use super::rules::{archive_path_problem, archive_relative, MAX_ARCHIVE_ENTRIES, MAX_UNPACKED_BYTES};

/// `S_IFMT`, `S_IFREG`, `S_IFDIR` of a Unix mode.
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;

/// One entry that passed the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    index: usize,
    /// Relative path with `\`.
    pub rel: String,
    pub folder: bool,
    pub size: u64,
}

/// What an archive holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Contents {
    pub entries: Vec<Entry>,
    /// Bytes it unpacks to.
    pub total: u64,
}

/// Opens an archive and checks every entry; nothing is written.
pub fn scan<R: Read + Seek>(reader: R) -> Result<(zip::ZipArchive<R>, Contents), String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("the archive cannot be read: {e}"))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!("the archive has more than {MAX_ARCHIVE_ENTRIES} entries"));
    }
    let mut contents = Contents::default();
    let mut files: BTreeSet<String> = BTreeSet::new();
    let mut folders: BTreeSet<String> = BTreeSet::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .map_err(|e| format!("entry {} of the archive cannot be read: {e}", index + 1))?;
        let name = entry
            .name()
            .map_err(|_| format!("entry {} of the archive has a name that cannot be read", index + 1))?
            .into_owned();
        let shown = kajigger_common::validate::clean_text(&name, 120, false);
        if let Some(problem) = archive_path_problem(&name) {
            return Err(problem);
        }
        if entry.encrypted() {
            return Err(format!("{shown} is encrypted"));
        }
        let method = entry.compression();
        if method != CompressionMethod::Stored && method != CompressionMethod::Deflated {
            return Err(format!(
                "{shown} is compressed with a method other than stored or deflate"
            ));
        }
        let folder = entry.is_dir();
        if let Some(mode) = entry.unix_mode() {
            let kind = mode & S_IFMT;
            if entry.is_symlink() || !(kind == 0 || kind == S_IFREG || kind == S_IFDIR) {
                return Err(format!("{shown} is a link or another special file"));
            }
            if kind == S_IFDIR && !folder {
                return Err(format!("{shown} is marked as a folder but named as a file"));
            }
        }
        let rel = archive_relative(&name);
        let key = rel.to_lowercase();
        if !seen.insert(key.clone()) {
            return Err(format!(
                "{shown} differs from another entry only by case, or is there twice"
            ));
        }
        // Every folder above an entry exists once unpacked: a file may not have the name of one.
        let segments: Vec<&str> = key.split('\\').collect();
        for depth in 1..segments.len() {
            folders.insert(segments[..depth].join("\\"));
        }
        if folder {
            folders.insert(key.clone());
        } else {
            files.insert(key.clone());
            contents.total = contents.total.saturating_add(entry.size());
            if contents.total > MAX_UNPACKED_BYTES {
                return Err("the archive unpacks to more than 16 GiB".to_string());
            }
        }
        contents.entries.push(Entry {
            index,
            rel,
            folder,
            size: if folder { 0 } else { entry.size() },
        });
    }
    if let Some(both) = files.intersection(&folders).next() {
        return Err(format!(
            "{} is both a file and a folder in the archive",
            kajigger_common::validate::clean_text(both, 120, false)
        ));
    }
    Ok((archive, contents))
}

/// Unpacks into `into`, a folder the caller has just made (with its rules) and that nobody else can write to. Files
/// are created new, never opened over something that is there. Returns each file's record.
pub fn unpack<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    contents: &Contents,
    into: &Path,
    cancel: &dyn Fn() -> bool,
) -> Result<Vec<Unpacked>, String> {
    let mut records = Vec::new();
    let mut buf = vec![0u8; 1024 * 1024];
    for entry in &contents.entries {
        if cancel() {
            return Err("the agent is stopping".to_string());
        }
        let path = into.join(&entry.rel);
        if !path.starts_with(into) {
            return Err(format!("{} would leave the folder", entry.rel));
        }
        if entry.folder {
            std::fs::create_dir_all(&path).map_err(|e| format!("could not create {}: {e}", path.display()))?;
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("could not create {}: {e}", path.display()))?;
        let reader = archive
            .by_index(entry.index)
            .map_err(|e| format!("{} cannot be read from the archive: {e}", entry.rel))?;
        // One byte more than declared shows an entry that holds more; the end of the entry checks its CRC.
        let mut limited = reader.take(entry.size.saturating_add(1));
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        loop {
            // The reader itself also stops at the declared size, with an error of its own.
            let n = limited.read(&mut buf).map_err(|e| {
                if e.to_string().contains("larger than its declared") {
                    format!("{} holds more bytes than it declares", entry.rel)
                } else {
                    format!("{} cannot be unpacked: {e}", entry.rel)
                }
            })?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > entry.size {
                return Err(format!("{} holds more bytes than it declares", entry.rel));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| format!("could not write {}: {e}", path.display()))?;
            if cancel() {
                return Err("the agent is stopping".to_string());
            }
        }
        if written != entry.size {
            return Err(format!("{} holds fewer bytes than it declares", entry.rel));
        }
        out.sync_all()
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        records.push(Unpacked {
            rel: entry.rel.clone(),
            size: written,
            sha256: super::hex(&hasher.finalize()),
            stamp: None,
        });
    }
    Ok(records)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Cursor;
    use zip::write::SimpleFileOptions;

    /// A zip with the given (name, content) entries; a name ending in `/` is a folder.
    pub fn zip_of(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(method);
        for (name, data) in entries {
            if name.ends_with('/') {
                writer.add_directory(*name, options).expect("dir");
            } else {
                writer.start_file(*name, options).expect("start");
                writer.write_all(data).expect("write");
            }
        }
        writer.finish().expect("finish").into_inner()
    }

    fn scratch() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-archive-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn scan_bytes(bytes: Vec<u8>) -> Result<Contents, String> {
        scan(Cursor::new(bytes)).map(|(_, c)| c)
    }

    #[test]
    fn a_good_archive_unpacks_with_its_hashes() {
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let bytes = zip_of(
                &[
                    ("bin/", b""),
                    ("bin/tool.exe", b"MZ tool"),
                    ("docs/readme.txt", b"read me"),
                    ("empty.cfg", b""),
                ],
                method,
            );
            let (mut archive, contents) = scan(Cursor::new(bytes)).expect("scan");
            assert_eq!(contents.total, 14);
            assert_eq!(contents.entries.len(), 4);
            let dir = scratch();
            let records = unpack(&mut archive, &contents, &dir, &|| false).expect("unpack");
            let rels: Vec<&str> = records.iter().map(|r| r.rel.as_str()).collect();
            assert_eq!(rels, vec![r"bin\tool.exe", r"docs\readme.txt", "empty.cfg"]);
            assert_eq!(
                std::fs::read(dir.join("bin").join("tool.exe")).expect("read"),
                b"MZ tool"
            );
            assert_eq!(records[0].sha256, crate::library::hex(&Sha256::digest(b"MZ tool")));
            assert_eq!(records[2].size, 0);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn dangerous_entries_fail_the_whole_archive() {
        let stored = CompressionMethod::Stored;
        for (entries, why) in [
            (vec![("../evil.exe", &b"x"[..])], ".."),
            (vec![("/abs.exe", &b"x"[..])], "absolute"),
            (vec![("C:/x.exe", &b"x"[..])], "drive"),
            (vec![("a/CON", &b"x"[..])], "reserved"),
            (vec![("a./b", &b"x"[..])], "dot or a space"),
            (vec![("x.txt:hidden", &b"x"[..])], "stream"),
            (vec![("A.txt", &b"x"[..]), ("a.TXT", &b"y"[..])], "case"),
            (
                vec![("tool", &b"x"[..]), ("TOOL/x.dll", &b"y"[..])],
                "both a file and a folder",
            ),
        ] {
            let err = scan_bytes(zip_of(&entries, stored)).expect_err(why);
            assert!(err.contains(why), "{why}: {err}");
        }
        let long = format!("{}.txt", "a".repeat(210));
        assert!(scan_bytes(zip_of(&[(long.as_str(), b"x")], stored))
            .expect_err("long")
            .contains("longer"));
    }

    #[test]
    fn links_are_refused() {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .add_symlink("link", "C:/Windows", SimpleFileOptions::default())
            .expect("symlink");
        let bytes = writer.finish().expect("finish").into_inner();
        assert!(scan_bytes(bytes).expect_err("link").contains("link"));
    }

    /// Flips general purpose flag bit 0 (encrypted) in every central directory and local header.
    fn mark_encrypted(mut bytes: Vec<u8>) -> Vec<u8> {
        for i in 0..bytes.len().saturating_sub(10) {
            if bytes[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] {
                bytes[i + 8] |= 1;
            }
            if bytes[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] {
                bytes[i + 6] |= 1;
            }
        }
        bytes
    }

    /// Sets the compression method of every entry (local headers and central directory) to `method`.
    fn set_method(mut bytes: Vec<u8>, method: u16) -> Vec<u8> {
        for i in 0..bytes.len().saturating_sub(12) {
            if bytes[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] {
                bytes[i + 10..i + 12].copy_from_slice(&method.to_le_bytes());
            }
            if bytes[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] {
                bytes[i + 8..i + 10].copy_from_slice(&method.to_le_bytes());
            }
        }
        bytes
    }

    /// Lowers the uncompressed size the central directory declares for every entry.
    fn declare_size(mut bytes: Vec<u8>, size: u32) -> Vec<u8> {
        for i in 0..bytes.len().saturating_sub(28) {
            if bytes[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] {
                bytes[i + 24..i + 28].copy_from_slice(&size.to_le_bytes());
            }
            if bytes[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] {
                bytes[i + 22..i + 26].copy_from_slice(&size.to_le_bytes());
            }
        }
        bytes
    }

    #[test]
    fn encryption_and_other_methods_are_refused() {
        let plain = zip_of(&[("a.txt", b"hello")], CompressionMethod::Stored);
        assert!(scan_bytes(mark_encrypted(plain.clone()))
            .expect_err("encrypted")
            .contains("encrypted"));
        // 12 is bzip2, 14 LZMA, 93 zstd.
        for method in [12u16, 14, 93, 99] {
            let err = scan_bytes(set_method(plain.clone(), method)).expect_err("method");
            assert!(
                err.contains("method") || err.contains("encrypted") || err.contains("cannot be read"),
                "{err}"
            );
        }
    }

    #[test]
    fn an_entry_with_more_bytes_than_it_declares_fails_while_unpacking() {
        let data = vec![b'z'; 64 * 1024];
        let bytes = declare_size(zip_of(&[("big.bin", &data)], CompressionMethod::Deflated), 100);
        let (mut archive, contents) = scan(Cursor::new(bytes)).expect("the directory alone looks fine");
        assert_eq!(contents.total, 100);
        let dir = scratch();
        let err = unpack(&mut archive, &contents, &dir, &|| false).expect_err("more bytes");
        assert!(err.contains("more bytes"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_is_written_over_what_is_there() {
        let bytes = zip_of(&[("a.txt", b"new")], CompressionMethod::Stored);
        let (mut archive, contents) = scan(Cursor::new(bytes)).expect("scan");
        let dir = scratch();
        std::fs::write(dir.join("a.txt"), b"old").expect("write");
        assert!(unpack(&mut archive, &contents, &dir, &|| false).is_err());
        assert_eq!(std::fs::read(dir.join("a.txt")).expect("read"), b"old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_many_entries_are_refused() {
        let names: Vec<String> = (0..=MAX_ARCHIVE_ENTRIES).map(|i| format!("f{i}")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
        let err = scan_bytes(zip_of(&entries, CompressionMethod::Stored)).expect_err("too many");
        assert!(err.contains("more than"), "{err}");
    }
}
