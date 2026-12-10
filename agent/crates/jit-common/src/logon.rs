//! The logon pipe protocol (`docs/jit-admin.md` section 3.2), used only by the Credential Provider inside
//! `LogonUI.exe`. A credential is released once, on the connection that called `begin`.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::ui::ErrorBody;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogonRequest {
    pub id: u64,
    #[serde(flatten)]
    pub op: LogonOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    Logon,
    Unlock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LogonOp {
    Begin { surface: Surface, session_id: u32 },
    Poll { challenge_id: String },
    Cancel { challenge_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeState {
    Pending,
    Approved,
    Denied,
    Expired,
    Unavailable,
    #[serde(other)]
    Failed,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct LogonResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    /// What the QR code encodes: the portal URL of the challenge. Contains no secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ChallengeState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Credential>,
}

/// The temporary account's credential. The password is wiped when the value is dropped and never printed.
#[derive(Serialize, Deserialize)]
pub struct Credential {
    pub username: String,
    pub domain: String,
    pub password: String,
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"****")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_never_print_their_password() {
        let c = Credential {
            username: "itkjjit_0a1b2c3d".into(),
            domain: ".".into(),
            password: "hunter2".into(),
        };
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn begin_uses_the_contract_shape() {
        let r = LogonRequest {
            id: 1,
            op: LogonOp::Begin {
                surface: Surface::Unlock,
                session_id: 3,
            },
        };
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::json!({"id": 1, "op": "begin", "surface": "unlock", "session_id": 3})
        );
    }
}
