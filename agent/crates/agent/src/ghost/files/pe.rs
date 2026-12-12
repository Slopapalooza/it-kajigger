//! The version resource of a Windows program or library, read from bytes the agent already has open.
//!
//! Windows' own `GetFileVersionInfoW` takes a path and opens the file again, which could follow a link a user put in
//! the way in the meantime. This reads the same resource through the handle the Files panel opened without following
//! links: the PE headers, the section table, the resource tree down to `RT_VERSION`, and the `VS_VERSIONINFO` block.

use serde_json::{json, Map, Value};

const RT_VERSION: u32 = 16;
const MAX_VERSION_BLOB: u32 = 64 * 1024;
const MAX_SECTIONS: usize = 96;
const FIXED_SIGNATURE: u32 = 0xFEEF_04BD;

/// Reads `buf.len()` bytes at `offset`, or fails.
pub trait ReadAt {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Option<()>;
}

impl ReadAt for [u8] {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Option<()> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(buf.len())?;
        buf.copy_from_slice(self.get(start..end)?);
        Some(())
    }
}

#[cfg(windows)]
impl ReadAt for std::fs::File {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Option<()> {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            match self.seek_read(&mut buf[done..], offset + done as u64) {
                Ok(0) | Err(_) => return None,
                Ok(n) => done += n,
            }
        }
        Some(())
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_vec(r: &(impl ReadAt + ?Sized), offset: u64, len: usize) -> Option<Vec<u8>> {
    let mut v = vec![0u8; len];
    r.read_exact_at(offset, &mut v)?;
    Some(v)
}

struct Section {
    rva: u32,
    size: u32,
    raw: u32,
    raw_size: u32,
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<u64> {
    sections.iter().find_map(|s| {
        let span = s.size.max(s.raw_size);
        (rva >= s.rva && rva < s.rva.checked_add(span)? && rva - s.rva < s.raw_size).then(|| u64::from(s.raw) + u64::from(rva - s.rva))
    })
}

/// The raw `VS_VERSIONINFO` block, or `None` when the file is not a PE file or has no version resource.
pub fn version_blob(r: &(impl ReadAt + ?Sized), file_size: u64) -> Option<Vec<u8>> {
    let dos = read_vec(r, 0, 64)?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let pe = u64::from(u32_at(&dos, 0x3C)?);
    if pe + 24 > file_size {
        return None;
    }
    let head = read_vec(r, pe, 24)?;
    if &head[..4] != b"PE\0\0" {
        return None;
    }
    let sections_n = usize::from(u16_at(&head, 6)?).min(MAX_SECTIONS);
    let optional_size = usize::from(u16_at(&head, 20)?);
    let optional = read_vec(r, pe + 24, optional_size.min(4096))?;
    let (dirs_at, count_at) = match u16_at(&optional, 0)? {
        0x10b => (96, 92),
        0x20b => (112, 108),
        _ => return None,
    };
    if u32_at(&optional, count_at)? <= 2 {
        return None;
    }
    let res_rva = u32_at(&optional, dirs_at + 16)?;
    if res_rva == 0 {
        return None;
    }
    let table = read_vec(r, pe + 24 + optional_size as u64, sections_n * 40)?;
    let sections: Vec<Section> = (0..sections_n)
        .filter_map(|i| {
            let s = &table[i * 40..i * 40 + 40];
            Some(Section {
                size: u32_at(s, 8)?,
                rva: u32_at(s, 12)?,
                raw_size: u32_at(s, 16)?,
                raw: u32_at(s, 20)?,
            })
        })
        .collect();
    let base = rva_to_offset(&sections, res_rva)?;
    // One level of the resource tree: the entry with this id, or the first one when `id` is None.
    let entry = |dir_off: u64, id: Option<u32>| -> Option<u32> {
        let head = read_vec(r, base + dir_off, 16)?;
        let named = usize::from(u16_at(&head, 12)?);
        let ids = usize::from(u16_at(&head, 14)?);
        let n = (named + ids).min(4096);
        let entries = read_vec(r, base + dir_off + 16, n * 8)?;
        (0..n).find_map(|i| {
            let name = u32_at(&entries, i * 8)?;
            let off = u32_at(&entries, i * 8 + 4)?;
            match id {
                Some(want) if name & 0x8000_0000 == 0 && name == want => Some(off),
                Some(_) => None,
                None => Some(off),
            }
        })
    };
    let types = entry(0, Some(RT_VERSION))?;
    if types & 0x8000_0000 == 0 {
        return None;
    }
    let names = entry(u64::from(types & 0x7FFF_FFFF), None)?;
    if names & 0x8000_0000 == 0 {
        return None;
    }
    let lang = entry(u64::from(names & 0x7FFF_FFFF), None)?;
    if lang & 0x8000_0000 != 0 {
        return None;
    }
    let data = read_vec(r, base + u64::from(lang), 16)?;
    let (data_rva, data_size) = (u32_at(&data, 0)?, u32_at(&data, 4)?);
    if data_size == 0 || data_size > MAX_VERSION_BLOB {
        return None;
    }
    read_vec(r, rva_to_offset(&sections, data_rva)?, data_size as usize)
}

/// One block of a version resource: its key, the bytes of its value, and where its children are.
struct Block<'a> {
    key: String,
    value: &'a [u8],
    children: &'a [u8],
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Reads the block at the start of `b` and returns it with its total length.
fn block(b: &[u8]) -> Option<(Block<'_>, usize)> {
    let len = usize::from(u16_at(b, 0)?);
    let value_len = usize::from(u16_at(b, 2)?);
    let kind = u16_at(b, 4)?;
    if len < 6 || len > b.len() {
        return None;
    }
    let b = &b[..len];
    let mut at = 6;
    let mut key = Vec::new();
    loop {
        let c = u16_at(b, at)?;
        at += 2;
        if c == 0 {
            break;
        }
        key.push(c);
    }
    at = align4(at);
    // Text values count UTF-16 units, binary values bytes.
    let value_bytes = if kind == 1 { value_len * 2 } else { value_len };
    let value_end = (at + value_bytes).min(b.len());
    let value = b.get(at..value_end).unwrap_or(&[]);
    let children = b.get(align4(value_end).min(b.len())..).unwrap_or(&[]);
    Some((
        Block {
            key: String::from_utf16_lossy(&key),
            value,
            children,
        },
        len,
    ))
}

fn blocks(mut b: &[u8]) -> Vec<Block<'_>> {
    let mut out = Vec::new();
    while b.len() >= 6 {
        let Some((blk, len)) = block(b) else { break };
        out.push(blk);
        b = &b[align4(len).min(b.len())..];
    }
    out
}

fn text(value: &[u8]) -> String {
    let units: Vec<u16> = value
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&c| c != 0)
        .collect();
    crate::ghost::clip(String::from_utf16_lossy(&units).trim().to_string(), 300)
}

fn dotted(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
}

/// The version facts a technician looks for, from a `VS_VERSIONINFO` block.
pub fn parse_version(blob: &[u8]) -> Option<Value> {
    let (root, _) = block(blob)?;
    if root.key != "VS_VERSION_INFO" {
        return None;
    }
    let mut out = Map::new();
    if u32_at(root.value, 0) == Some(FIXED_SIGNATURE) {
        let f = root.value;
        out.insert("file_version".into(), json!(dotted(u32_at(f, 8)?, u32_at(f, 12)?)));
        out.insert("product_version".into(), json!(dotted(u32_at(f, 16)?, u32_at(f, 20)?)));
    }
    const KEYS: [(&str, &str); 7] = [
        ("CompanyName", "company"),
        ("FileDescription", "description"),
        ("ProductName", "product"),
        ("OriginalFilename", "original_name"),
        ("LegalCopyright", "copyright"),
        ("FileVersion", "file_version_text"),
        ("ProductVersion", "product_version_text"),
    ];
    if let Some(table) = blocks(root.children)
        .into_iter()
        .find(|b| b.key == "StringFileInfo")
        .and_then(|sfi| blocks(sfi.children).into_iter().next())
    {
        for s in blocks(table.children) {
            if let Some((_, field)) = KEYS.iter().find(|(k, _)| *k == s.key) {
                let v = text(s.value);
                if !v.is_empty() {
                    out.insert((*field).into(), json!(v));
                }
            }
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    /// Builds a block the way resource compilers lay it out.
    fn make_block(key: &str, kind: u16, value: &[u8], value_len: u16, children: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 6];
        b.extend(utf16z(key));
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b.extend_from_slice(value);
        for c in children {
            while b.len() % 4 != 0 {
                b.push(0);
            }
            b.extend_from_slice(c);
        }
        let len = b.len() as u16;
        b[0..2].copy_from_slice(&len.to_le_bytes());
        b[2..4].copy_from_slice(&value_len.to_le_bytes());
        b[4..6].copy_from_slice(&kind.to_le_bytes());
        b
    }

    fn string(key: &str, value: &str) -> Vec<u8> {
        let v = utf16z(value);
        make_block(key, 1, &v, (v.len() / 2) as u16, &[])
    }

    #[test]
    fn a_version_block_reads() {
        let mut fixed = vec![0u8; 52];
        fixed[0..4].copy_from_slice(&FIXED_SIGNATURE.to_le_bytes());
        fixed[8..12].copy_from_slice(&((10u32 << 16) | 0).to_le_bytes());
        fixed[12..16].copy_from_slice(&((26100u32 << 16) | 2454).to_le_bytes());
        fixed[16..20].copy_from_slice(&((10u32 << 16) | 0).to_le_bytes());
        fixed[20..24].copy_from_slice(&((26100u32 << 16) | 1).to_le_bytes());
        let table = make_block(
            "040904B0",
            1,
            &[],
            0,
            &[string("CompanyName", "Contoso Ltd."), string("FileDescription", "Front desk tool"), string("ProductName", "Desk")],
        );
        let sfi = make_block("StringFileInfo", 1, &[], 0, &[table]);
        let blob = make_block("VS_VERSION_INFO", 0, &fixed, 52, &[sfi]);
        let v = parse_version(&blob).expect("version");
        assert_eq!(v["file_version"], "10.0.26100.2454");
        assert_eq!(v["product_version"], "10.0.26100.1");
        assert_eq!(v["company"], "Contoso Ltd.");
        assert_eq!(v["description"], "Front desk tool");
        assert_eq!(v["product"], "Desk");
    }

    #[test]
    fn garbage_is_not_a_version() {
        assert!(parse_version(&[]).is_none());
        assert!(parse_version(&[0xff; 64]).is_none());
        let short: &[u8] = b"MZ";
        assert!(version_blob(short, 2).is_none());
        let not_pe = vec![0u8; 4096];
        assert!(version_blob(&not_pe[..], 4096).is_none());
        // A header that points past the end.
        let mut bad = vec![0u8; 128];
        bad[0..2].copy_from_slice(b"MZ");
        bad[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        assert!(version_blob(&bad[..], 128).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_library_has_its_version() {
        let path = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
        let file = std::fs::File::open(path).expect("kernel32.dll");
        let size = file.metadata().unwrap().len();
        let blob = version_blob(&file, size).expect("version resource");
        let v = parse_version(&blob).expect("parsed");
        assert!(v["file_version"].as_str().is_some_and(|s| s.starts_with("10.0.")), "{v}");
        assert!(v["company"].as_str().is_some_and(|s| s.contains("Microsoft")), "{v}");
    }
}
