//! Agent pipe frames (`docs/jit-admin.md` section 3.3). The agent relays `down` and `up` payloads unchanged; it
//! never interprets them.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum LinkFrame {
    /// Agent to broker, first frame.
    Hello {
        agent_version: String,
        device_id: i64,
        server_url: String,
    },
    /// Agent to broker: whether the agent's WebSocket is connected.
    Link { online: bool },
    /// Agent to broker: a `jit_down` payload.
    Down { payload: serde_json::Value },
    /// Broker to agent: send as `jit_up`.
    Up { payload: serde_json::Value },
}

/// How many `up` frames the agent keeps while offline (the oldest are dropped beyond that).
pub const AGENT_UP_BUFFER: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_use_the_contract_shape() {
        let f = LinkFrame::Link { online: true };
        assert_eq!(
            serde_json::to_value(&f).unwrap(),
            serde_json::json!({"t": "link", "online": true})
        );
        let d: LinkFrame =
            serde_json::from_value(serde_json::json!({"t": "down", "payload": {"kind": "ack"}})).unwrap();
        assert!(matches!(d, LinkFrame::Down { .. }));
    }
}
