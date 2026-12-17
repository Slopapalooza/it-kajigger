//! Library downloads (protocol section 15.4): `GET /agent/v1/library/{version_id}` with the device key, resumed with
//! `Range` after a dropped connection, checked for size and SHA-256 while the bytes arrive and again at the end.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Longest wait for the next piece of a download before the connection counts as dropped.
const STALL: Duration = Duration::from_secs(60);
/// Pauses between attempts; a download that keeps dropping gives up after the last.
const RETRY_PAUSES: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(60),
    Duration::from_secs(180),
];

/// Why a download failed, and whether trying again later can help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub reason: String,
    /// The server will not give this version to this device (403, 404): asking again does not help.
    pub permanent: bool,
}

impl Failed {
    fn retry(reason: impl Into<String>) -> Failed {
        Failed {
            reason: reason.into(),
            permanent: false,
        }
    }
    fn permanent(reason: impl Into<String>) -> Failed {
        Failed {
            reason: reason.into(),
            permanent: true,
        }
    }
}

/// What to download and how to check it.
pub struct Request<'a> {
    pub http: &'a reqwest::Client,
    pub url: reqwest::Url,
    pub device_key: &'a str,
    pub size: u64,
    pub sha256: &'a str,
}

/// Downloads into `part` (created or resumed), tried again after pauses while the connection drops. On success the
/// file holds exactly `size` bytes with the right SHA-256; on a mismatch the part is deleted.
pub async fn fetch(request: &Request<'_>, part: &Path, stop: &crate::proc::CancelFlag) -> Result<(), Failed> {
    let mut pauses = RETRY_PAUSES.iter();
    loop {
        match attempt(request, part, stop).await {
            Ok(()) => return Ok(()),
            Err(e) if e.permanent => {
                // This version is not to be had: nothing of it is kept to resume.
                let _ = std::fs::remove_file(part);
                return Err(e);
            }
            Err(e) if stop.is_canceled() => return Err(e),
            Err(e) => {
                let Some(pause) = pauses.next() else { return Err(e) };
                log::warn!(target: "library", "download failed ({}); trying again in {} seconds", e.reason, pause.as_secs());
                tokio::select! {
                    _ = tokio::time::sleep(*pause) => {}
                    _ = stop.canceled() => return Err(e),
                }
            }
        }
    }
}

/// The bytes already in `part` and their running hash; a part longer than the file is started over.
fn resume_state(part: &Path, size: u64) -> std::io::Result<(std::fs::File, u64, Sha256)> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(part)?;
    let mut have = file.metadata()?.len();
    let mut hasher = Sha256::new();
    if have > size {
        file.set_len(0)?;
        have = 0;
    }
    if have > 0 {
        file.seek(SeekFrom::Start(0))?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut left = have;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            left -= n as u64;
        }
        have -= left;
    }
    file.seek(SeekFrom::Start(have))?;
    Ok((file, have, hasher))
}

async fn attempt(request: &Request<'_>, part: &Path, stop: &crate::proc::CancelFlag) -> Result<(), Failed> {
    let part_path = part.to_path_buf();
    let size = request.size;
    let (mut file, mut have, mut hasher) = tokio::task::spawn_blocking(move || resume_state(&part_path, size))
        .await
        .map_err(|e| Failed::retry(e.to_string()))?
        .map_err(|e| Failed::retry(format!("could not open the download file: {e}")))?;
    if have < size || size == 0 {
        // A whole download of the largest file at a few MiB a second takes hours; a stalled one is caught below.
        let mut builder = request
            .http
            .get(request.url.clone())
            .bearer_auth(request.device_key)
            .timeout(Duration::from_secs(12 * 3600));
        if have > 0 {
            builder = builder.header(reqwest::header::RANGE, format!("bytes={have}-"));
        }
        let mut response = builder.send().await.map_err(|e| {
            Failed::retry(format!(
                "the download could not be started: {}",
                crate::enroll::describe(&e)
            ))
        })?;
        let status = response.status().as_u16();
        match status {
            200 => {
                // The whole file: what was there is dropped.
                if have > 0 {
                    file.set_len(0).map_err(|e| Failed::retry(e.to_string()))?;
                    file.seek(SeekFrom::Start(0))
                        .map_err(|e| Failed::retry(e.to_string()))?;
                    have = 0;
                    hasher = Sha256::new();
                }
            }
            206 if have > 0 => {
                let range_ok = response
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with(&format!("bytes {have}-")));
                if !range_ok {
                    return Err(Failed::retry("the server answered with another part of the file"));
                }
            }
            403 => return Err(Failed::permanent(
                "the server does not give this file to this device (not in its scope, or the device is not approved)",
            )),
            404 => return Err(Failed::permanent("the server no longer has this version")),
            401 => return Err(Failed::retry("the server did not accept the device key")),
            other => return Err(Failed::retry(format!("the download returned {other}"))),
        }
        if let Some(stated) = response
            .headers()
            .get("X-Kajigger-SHA256")
            .and_then(|v| v.to_str().ok())
        {
            if !stated.trim().eq_ignore_ascii_case(request.sha256) {
                return Err(Failed::permanent(
                    "the server's copy does not have the SHA-256 the version was recorded with",
                ));
            }
        }
        loop {
            let next = tokio::select! {
                chunk = tokio::time::timeout(STALL, response.chunk()) => chunk,
                _ = stop.canceled() => return Err(Failed::retry("the agent is stopping")),
            };
            let chunk = match next {
                Err(_) => return Err(Failed::retry("the download stalled")),
                Ok(Err(e)) => return Err(Failed::retry(format!("the download was interrupted: {e}"))),
                Ok(Ok(None)) => break,
                Ok(Ok(Some(chunk))) => chunk,
            };
            have += chunk.len() as u64;
            if have > size {
                drop(file);
                let _ = std::fs::remove_file(part);
                return Err(Failed::permanent("the download is larger than the version's size"));
            }
            hasher.update(&chunk);
            // Pieces of at most a few hundred KiB; a short blocking write keeps the code plain.
            file.write_all(&chunk)
                .map_err(|e| Failed::retry(format!("could not write the download: {e}")))?;
        }
        file.sync_all()
            .map_err(|e| Failed::retry(format!("could not write the download: {e}")))?;
    }
    if have < size {
        return Err(Failed::retry("the download ended early"));
    }
    let actual = super::hex(&hasher.finalize());
    if !actual.eq_ignore_ascii_case(request.sha256) {
        drop(file);
        let _ = std::fs::remove_file(part);
        return Err(Failed::permanent(
            "the download does not have the SHA-256 the version was recorded with",
        ));
    }
    drop(file);
    // Read once more, from the disk: what was checked on the way in is what is there now.
    let part_path = part.to_path_buf();
    let expected = request.sha256.to_ascii_lowercase();
    let again = tokio::task::spawn_blocking(move || super::sha256_of_path(&part_path))
        .await
        .map_err(|e| Failed::retry(e.to_string()))?
        .map_err(|e| Failed::retry(format!("could not read the download back: {e}")))?;
    if again.0 != size || again.1 != expected {
        let _ = std::fs::remove_file(part);
        return Err(Failed::retry("the download changed after it arrived"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A tiny HTTP server that serves `body`, honoring `Range`, and drops the first connection after `cut` bytes.
    async fn server(body: Vec<u8>, cut: usize, status_for_all: Option<u16>) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let sha = crate::library::hex(&Sha256::digest(&body));
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let mut request = vec![0u8; 4096];
                let read = socket.read(&mut request).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&request[..read]).to_ascii_lowercase();
                assert!(text.contains("authorization: bearer kjd_1_key"), "{text}");
                if let Some(status) = status_for_all {
                    let head = format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                    let _ = socket.write_all(head.as_bytes()).await;
                    continue;
                }
                let start = text
                    .lines()
                    .find_map(|l| l.strip_prefix("range: bytes="))
                    .and_then(|r| r.trim_end_matches('-').parse::<usize>().ok());
                let (status, from) = match start {
                    Some(s) => (206, s),
                    None => (200, 0),
                };
                let part = &body[from..];
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nx-kajigger-sha256: {sha}\r\nconnection: close\r\n",
                    part.len()
                );
                if status == 206 {
                    head.push_str(&format!(
                        "content-range: bytes {from}-{}/{}\r\n",
                        body.len() - 1,
                        body.len()
                    ));
                }
                head.push_str("\r\n");
                let _ = socket.write_all(head.as_bytes()).await;
                let send = if n == 0 { &part[..cut.min(part.len())] } else { part };
                let _ = socket.write_all(send).await;
                let _ = socket.shutdown().await;
            }
        });
        (format!("http://{addr}/agent/v1/library/40"), hits)
    }

    fn part_file() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kajigger-libdl-{}", uuid::Uuid::new_v4().as_simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir.join("v40.part")
    }

    #[tokio::test]
    async fn a_dropped_download_resumes_with_a_range_request() {
        let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let sha = crate::library::hex(&Sha256::digest(&body));
        let (url, hits) = server(body.clone(), 100_000, None).await;
        let http = crate::net::http_client().expect("client");
        let part = part_file();
        let request = Request {
            http: &http,
            url: reqwest::Url::parse(&url).expect("url"),
            device_key: "kjd_1_key",
            size: body.len() as u64,
            sha256: &sha,
        };
        // The first attempt ends early; the second asks for the rest.
        let first = attempt(&request, &part, &crate::proc::CancelFlag::new()).await;
        assert!(first.is_err());
        assert_eq!(std::fs::metadata(&part).expect("part").len(), 100_000);
        attempt(&request, &part, &crate::proc::CancelFlag::new())
            .await
            .expect("resumed");
        assert_eq!(std::fs::read(&part).expect("read"), body);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(part.parent().expect("dir"));
    }

    #[tokio::test]
    async fn a_wrong_hash_or_a_refusal_is_final() {
        let body = b"library file".to_vec();
        let (url, _) = server(body.clone(), usize::MAX, None).await;
        let http = crate::net::http_client().expect("client");
        let part = part_file();
        let wrong = "00".repeat(32);
        let request = Request {
            http: &http,
            url: reqwest::Url::parse(&url).expect("url"),
            device_key: "kjd_1_key",
            size: body.len() as u64,
            sha256: &wrong,
        };
        let err = fetch(&request, &part, &crate::proc::CancelFlag::new())
            .await
            .expect_err("mismatch");
        assert!(err.permanent, "{err:?}");
        assert!(!part.exists(), "a wrong download is not kept");

        for (status, text) in [(403u16, "scope"), (404, "no longer")] {
            let (url, hits) = server(body.clone(), usize::MAX, Some(status)).await;
            let sha = crate::library::hex(&Sha256::digest(&body));
            let request = Request {
                http: &http,
                url: reqwest::Url::parse(&url).expect("url"),
                device_key: "kjd_1_key",
                size: body.len() as u64,
                sha256: &sha,
            };
            let err = fetch(&request, &part, &crate::proc::CancelFlag::new())
                .await
                .expect_err("refused");
            assert!(err.permanent && err.reason.contains(text), "{err:?}");
            assert_eq!(hits.load(Ordering::SeqCst), 1, "not asked again");
        }
        let _ = std::fs::remove_dir_all(part.parent().expect("dir"));
    }

    #[tokio::test]
    async fn more_bytes_than_the_size_are_refused() {
        let body = vec![7u8; 5000];
        let (url, _) = server(body.clone(), usize::MAX, None).await;
        let http = crate::net::http_client().expect("client");
        let part = part_file();
        let sha = crate::library::hex(&Sha256::digest(&body));
        let request = Request {
            http: &http,
            url: reqwest::Url::parse(&url).expect("url"),
            device_key: "kjd_1_key",
            size: 4000,
            sha256: &sha,
        };
        let err = attempt(&request, &part, &crate::proc::CancelFlag::new())
            .await
            .expect_err("too large");
        assert!(err.reason.contains("larger"), "{err:?}");
        let _ = std::fs::remove_dir_all(part.parent().expect("dir"));
    }
}
