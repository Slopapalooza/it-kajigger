//! Enrollment (protocol section 1).

use kajigger_common::protocol::{EnrollResponse, ErrorBody};

use crate::config::{Enrollment, Secret, ServerUrl};

/// Why enrollment did not produce a device key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollError {
    /// The server refused the deployment ID or token, or this device; trying again with it is pointless.
    Rejected { code: String, message: String },
    /// Anything else: the network, a server that is not ready, an odd answer.
    Transient(String),
}

impl std::fmt::Display for EnrollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrollError::Rejected { code, message } => {
                write!(f, "the server refused enrollment ({code}): {message}")
            }
            EnrollError::Transient(m) => write!(f, "{m}"),
        }
    }
}

/// The refusals that trying again does not change. `device_removed`: a technician removed this device, and only
/// an installation enrolls it again.
const REFUSAL_CODES: [&str; 5] = [
    "invalid_deploy_id",
    "device_removed",
    "invalid_token",
    "token_expired",
    "token_exhausted",
];

/// Classifies a non-success answer from `POST /agent/v1/enroll`.
pub fn classify_failure(status: u16, body: &[u8]) -> EnrollError {
    let parsed: ErrorBody = serde_json::from_slice(body).unwrap_or_default();
    let code = parsed.code.unwrap_or_default();
    if (status == 401 || status == 403) && REFUSAL_CODES.contains(&code.as_str()) {
        let message = kajigger_common::validate::clean_text(&parsed.error, 200, false);
        return EnrollError::Rejected { code, message };
    }
    EnrollError::Transient(format!("the server answered {status}"))
}

/// Checks that an enrollment answer is usable.
pub fn validate_response(response: &EnrollResponse) -> Result<(), String> {
    let key = &response.device_key;
    let expected_prefix = format!("kjd_{}_", response.device_id);
    if response.device_id <= 0 {
        return Err("the server sent an invalid device id".to_string());
    }
    if !key.starts_with(&expected_prefix) || key.len() > 256 || key.len() < expected_prefix.len() + 16 {
        return Err("the server sent an invalid device key".to_string());
    }
    if !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
        return Err("the server sent an invalid device key".to_string());
    }
    Ok(())
}

/// What the log, the installer, and `status` say while a technician has to confirm the computer.
pub const CLAIM_NOTE: &str =
    "the server knows this computer already, and this installation could not prove that it is \
the same one; a technician has to accept it on the device's page";

/// Sends the enrollment request once. `reenroll`: the agent enrolls again on its own, not as part of an installation.
/// `proof`: the device keys this computer has or had for this server, newest first.
pub async fn enroll(
    http: &reqwest::Client,
    server: &ServerUrl,
    with: &Enrollment,
    reenroll: bool,
    proof: &[Secret],
) -> Result<EnrollResponse, EnrollError> {
    let mut request = crate::inventory::system::enroll_request().await;
    match with {
        Enrollment::Deploy(id) => request.deploy_id = id.clone(),
        Enrollment::Token(token) => request.token = token.expose().to_string(),
    }
    request.reenroll = reenroll;
    let mut keys = proof.iter().map(|k| k.expose().to_string());
    request.previous_key = keys.next().unwrap_or_default();
    request.earlier_keys = keys.collect();
    if request.machine_id.is_empty() {
        return Err(EnrollError::Transient("this machine has no machine id".to_string()));
    }
    let response = http
        .post(server.agent_endpoint("/enroll"))
        .json(&request)
        .send()
        .await
        .map_err(|e| EnrollError::Transient(format!("could not reach the server: {}", describe(&e))))?;
    let status = response.status();
    let body = crate::net::read_body_limited(response, 64 * 1024)
        .await
        .map_err(|e| EnrollError::Transient(format!("{e:#}")))?;
    if !status.is_success() {
        return Err(classify_failure(status.as_u16(), &body));
    }
    let parsed: EnrollResponse = serde_json::from_slice(&body)
        .map_err(|_| EnrollError::Transient("the server sent an answer this agent does not understand".to_string()))?;
    validate_response(&parsed).map_err(EnrollError::Transient)?;
    Ok(parsed)
}

/// How long an uninstall waits for the server.
const UNINSTALLED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Tells the server that this agent is being uninstalled. The server ends the device's key: from then on it opens
/// nothing, and proves for 30 days, by the server's clock, that a new installation is this device. Returns that key: the
/// one of `keys` (the approved ones, newest first) that the server knows as the device's.
pub async fn uninstalled(http: &reqwest::Client, server: &ServerUrl, keys: &[Secret]) -> Result<Secret, String> {
    let ask = async {
        for key in keys {
            let status = http
                .post(server.agent_endpoint("/uninstalled"))
                .bearer_auth(key.expose())
                .send()
                .await
                .map_err(|e| format!("could not reach the server: {}", describe(&e)))?
                .status();
            match status.as_u16() {
                200 => return Ok(key.clone()),
                401 => continue,
                404 => return Err("the server is older than this agent and cannot end the key".to_string()),
                other => return Err(format!("the server answered {other}")),
            }
        }
        Err("the server does not know this device's key".to_string())
    };
    tokio::time::timeout(UNINSTALLED_TIMEOUT, ask)
        .await
        .unwrap_or_else(|_| {
            Err(format!(
                "the server did not answer within {} seconds",
                UNINSTALLED_TIMEOUT.as_secs()
            ))
        })
}

/// A request error without the URL (which never contains secrets here, but
/// short messages read better in the log).
pub fn describe(e: &reqwest::Error) -> String {
    let mut text = if e.is_timeout() {
        "timed out".to_string()
    } else if e.is_connect() {
        "connection failed".to_string()
    } else {
        "request failed".to_string()
    };
    let mut source = std::error::Error::source(e);
    let mut last = None;
    while let Some(s) = source {
        last = Some(s.to_string());
        source = s.source();
    }
    if let Some(detail) = last {
        text.push_str(&format!(" ({detail})"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use kajigger_common::protocol::Approval;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A server that answers one request after another with these statuses, and returns what it was asked.
    async fn answers(statuses: &'static [u16]) -> (ServerUrl, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://127.0.0.1:{}", listener.local_addr().expect("addr").port());
        let task = tokio::spawn(async move {
            let mut asked = Vec::new();
            for status in statuses {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.expect("read");
                asked.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let reply = format!("HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
                stream.write_all(reply.as_bytes()).await.expect("write");
            }
            asked
        });
        (ServerUrl::parse(&url).expect("url"), task)
    }

    #[tokio::test]
    async fn an_uninstall_ends_the_key_the_server_knows() {
        let http = crate::net::http_client().expect("client");
        let keys = [
            Secret::new("kjd_42_newest"),
            Secret::new("kjd_42_known"),
            Secret::new("kjd_42_older"),
        ];
        // The first one is not the device's key there (a restored server); the next one is, and no other is sent.
        let (server, asked) = answers(&[401, 200]).await;
        let ended = uninstalled(&http, &server, &keys).await.expect("ended");
        assert_eq!(ended.expose(), "kjd_42_known");
        let asked = asked.await.expect("join");
        assert!(asked[0].starts_with("POST /agent/v1/uninstalled ") && asked[0].contains("Bearer kjd_42_newest"));
        assert!(asked[1].contains("Bearer kjd_42_known"), "{asked:?}");
        // Without the server's word there is no key to keep.
        for (statuses, why) in [
            (&[401, 401, 401][..], "does not know"),
            (&[404][..], "older than this agent"),
            (&[403][..], "answered 403"),
            (&[500][..], "answered 500"),
        ] {
            let (server, asked) = answers(statuses).await;
            let e = uninstalled(&http, &server, &keys).await.expect_err(why);
            assert!(e.contains(why), "{e}");
            assert_eq!(asked.await.expect("join").len(), statuses.len());
        }
        let gone = ServerUrl::parse("http://127.0.0.1:1").expect("url");
        let e = uninstalled(&http, &gone, &keys).await.expect_err("nobody there");
        assert!(e.contains("could not reach the server"), "{e}");
    }

    #[test]
    fn refusals_are_permanent() {
        for code in REFUSAL_CODES {
            let body = format!(r#"{{"error":"no good","code":"{code}"}}"#);
            for status in [401, 403] {
                match classify_failure(status, body.as_bytes()) {
                    EnrollError::Rejected { code: c, message } => {
                        assert_eq!(c, code);
                        assert_eq!(message, "no good");
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
    }

    #[test]
    fn everything_else_is_retried() {
        assert!(matches!(
            classify_failure(404, b"404 page not found"),
            EnrollError::Transient(_)
        ));
        assert!(matches!(classify_failure(500, b"{}"), EnrollError::Transient(_)));
        assert!(matches!(
            classify_failure(403, b"<html>blocked by proxy</html>"),
            EnrollError::Transient(_)
        ));
        assert!(matches!(
            classify_failure(401, br#"{"error":"x","code":"something_else"}"#),
            EnrollError::Transient(_)
        ));
        // The right code with the wrong status is not trusted either.
        assert!(matches!(
            classify_failure(500, br#"{"error":"x","code":"invalid_token"}"#),
            EnrollError::Transient(_)
        ));
    }

    #[test]
    fn responses_are_checked() {
        let ok = EnrollResponse {
            device_id: 42,
            device_key: format!("kjd_42_{}", "a".repeat(43)),
            approval: Approval::Pending,
            claim: false,
            server_time: None,
            signing: None,
            it_folder: None,
        };
        assert!(validate_response(&ok).is_ok());
        let mut bad = ok.clone();
        bad.device_key = format!("kjd_43_{}", "a".repeat(43));
        assert!(validate_response(&bad).is_err(), "the key must belong to the device id");
        let mut bad = ok.clone();
        bad.device_key = "kjd_42_short".into();
        assert!(validate_response(&bad).is_err());
        let mut bad = ok.clone();
        bad.device_key = format!("kjd_42_{}\r\nX-Evil: 1", "a".repeat(43));
        assert!(validate_response(&bad).is_err(), "the key is used in a header");
        let mut bad = ok;
        bad.device_id = 0;
        assert!(validate_response(&bad).is_err());
    }
}
