//! Pipe framing (`docs/jit-admin.md` section 3): a 4-byte little-endian length, then that many bytes of UTF-8
//! JSON. Pipes are byte-mode (`PIPE_TYPE_BYTE | PIPE_READMODE_BYTE`), so a frame may arrive in pieces.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::Serialize;

/// Writes one frame. Refuses (without writing anything) a body over `max`.
pub fn write_frame<W: Write>(w: &mut W, body: &[u8], max: usize) -> io::Result<()> {
    if body.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let len = u32::try_from(body.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(body);
    w.write_all(&buf)?;
    w.flush()
}

/// Reads one frame. A length over `max` is an error before any of the body is read, so a hostile peer cannot make
/// the reader allocate more than `max`.
pub fn read_frame<R: Read>(r: &mut R, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(body)
}

/// Serializes `msg` and writes it as one frame.
pub fn write_json<W: Write, T: Serialize>(w: &mut W, msg: &T, max: usize) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_frame(w, &body, max)
}

/// Reads one frame and parses it.
pub fn read_json<R: Read, T: DeserializeOwned>(r: &mut R, max: usize) -> io::Result<T> {
    let body = read_frame(r, max)?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{\"a\":1}", 64).unwrap();
        assert_eq!(&buf[..4], &7u32.to_le_bytes());
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r, 64).unwrap(), b"{\"a\":1}");
    }

    #[test]
    fn oversized_frames_are_refused_both_ways() {
        let mut buf = Vec::new();
        assert!(write_frame(&mut buf, &[b'x'; 65], 64).is_err());
        assert!(buf.is_empty());
        let mut hostile = Vec::new();
        hostile.extend_from_slice(&(u32::MAX).to_le_bytes());
        let mut r = &hostile[..];
        assert!(read_frame(&mut r, 64).is_err());
    }

    #[test]
    fn a_short_body_is_an_error() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&10u32.to_le_bytes());
        buf.extend_from_slice(b"abc");
        let mut r = &buf[..];
        assert!(read_frame(&mut r, 64).is_err());
    }
}
