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
