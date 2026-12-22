//! `itkj-agent status`: prints enrollment and connection state.

use anyhow::Result;
use kajigger_common::paths::Paths;

use crate::config::{AgentConfig, PolicyState};
use crate::core::RuntimeStatus;

#[cfg(windows)]
fn service_state() -> String {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return "unknown (the service manager is not reachable)".to_string();
    };
    let Ok(service) = manager.open_service(crate::legacy::active_service_name(), ServiceAccess::QUERY_STATUS) else {
        return "not installed".to_string();
    };
    match service.query_status().map(|s| s.current_state) {
        Ok(ServiceState::Running) => "running",
        Ok(ServiceState::Stopped) => "stopped",
        Ok(ServiceState::StartPending) => "starting",
        Ok(ServiceState::StopPending) => "stopping",
        Ok(_) => "paused",
        Err(_) => "unknown",
    }
    .to_string()
}

#[cfg(not(windows))]
fn service_state() -> String {
    crate::platform::UNSUPPORTED.to_string()
}

/// Whether the process that wrote the runtime status is still there.
fn process_alive(pid: u32) -> bool {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    let pid = Pid::from_u32(pid);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing());
    system.process(pid).is_some()
}

/// Builds the report. Secrets are never printed, only whether they exist.
pub fn report(paths: &Paths) -> Vec<String> {
    let mut lines = vec![
        format!("Agent version:    {}", kajigger_common::AGENT_VERSION),
        format!("Data directory:   {}", paths.data_dir.display()),
        format!("Service:          {}", service_state()),
    ];
    match AgentConfig::load(paths) {
        Ok(Some(config)) => {
            lines.push(format!("Server:           {}", config.server.as_str()));
            lines.push(match (config.device_id, config.is_enrolled()) {
                (Some(id), true) => format!("Enrollment:       enrolled as device {id}"),
                (_, true) => "Enrollment:       enrolled".to_string(),
                (_, false) if config.deploy_id.is_some() => {
                    "Enrollment:       not enrolled yet (a deployment ID is stored)".to_string()
                }
                (_, false) if config.enrollment_token.is_some() => {
                    "Enrollment:       not enrolled yet (an enrollment token is stored)".to_string()
                }
                (_, false) => "Enrollment:       not enrolled; install the agent again to enroll it".to_string(),
            });
        }
        Ok(None) => lines.push("Enrollment:       not configured".to_string()),
        Err(e) => lines.push(format!("Enrollment:       unknown ({e:#}); try an elevated prompt")),
    }
    lines.push(format!("Policy version:   {}", PolicyState::load(paths).version));
    lines.push(match crate::signing::pin::Pin::read(&paths.signing_pin_file()) {
        Ok(Some(pin)) => format!(
            "Publisher list:   pinned to key {} (list {})",
            pin.fingerprint(),
            pin.seq
        ),
        Ok(None) => "Publisher list:   not pinned yet (the first signed list is pinned)".to_string(),
        Err(e) => format!("Publisher list:   the pin cannot be read ({e}); lists are refused until it can"),
    });

    let runtime: Option<RuntimeStatus> = std::fs::read_to_string(paths.runtime_status_file())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    match runtime {
        Some(status) if process_alive(status.pid) => {
            lines.push(format!(
                "Process:          running (pid {}, started {})",
                status.pid, status.started_at
            ));
            lines.push(format!(
                "Connection:       {}",
                if status.connected {
                    "connected".to_string()
                } else {
                    "not connected".to_string()
                }
            ));
            if let Some(at) = &status.last_connected_at {
                lines.push(format!("Last connected:   {at}"));
            }
            if let Some(approval) = &status.approval {
                lines.push(format!("Approval:         {approval}"));
            }
            if status.claim {
                lines.push(format!("Waiting:          {}", crate::enroll::CLAIM_NOTE));
            }
            lines.push(format!(
                "Isolated:         {}",
                if status.isolated { "yes" } else { "no" }
            ));
            lines.push(format!(
                "Safe mode:        {}",
                if status.safe_mode { "yes" } else { "no" }
            ));
            if let Some(error) = &status.last_error {
                lines.push(format!("Last problem:     {error}"));
            }
            lines.extend(refused_policy_line(&status));
        }
        Some(status) => {
            lines.push("Process:          not running".to_string());
            if let Some(at) = &status.last_connected_at {
                lines.push(format!("Last connected:   {at}"));
            }
            lines.extend(refused_policy_line(&status));
        }
        None => lines
            .push("Process:          no status recorded (not running, or not readable without elevation)".to_string()),
    }
    lines
}

/// The policy the agent refused last, if it has not applied one as new since.
fn refused_policy_line(status: &RuntimeStatus) -> Option<String> {
    let refused = status.refused_policy.as_ref()?;
    Some(format!(
        "Refused policy:   version {} at {}: {}",
        refused.version, refused.at, refused.reason
    ))
}

pub fn print(paths: &Paths) -> Result<()> {
    for line in report(paths) {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Secret, ServerUrl};

    #[test]
    fn report_never_contains_secrets() {
        let paths =
            Paths::new(std::env::temp_dir().join(format!("kajigger-status-test-{}", uuid::Uuid::new_v4().as_simple())));
        let mut config = AgentConfig::new(
            ServerUrl::parse("http://localhost:8080").expect("url"),
            Some(Secret::new("kje_tokentoken")),
        );
        config.device_id = Some(42);
        config.device_key = Some(Secret::new("kjd_42_keykeykey"));
        config.save(&paths).expect("save");
        let text = report(&paths).join("\n");
        assert!(text.contains("enrolled as device 42"), "{text}");
        assert!(text.contains("http://localhost:8080"));
        assert!(!text.contains("kjd_42_keykeykey") && !text.contains("kje_tokentoken"));
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn a_computer_that_waits_for_a_technician_says_so() {
        let paths =
            Paths::new(std::env::temp_dir().join(format!("kajigger-status-test-{}", uuid::Uuid::new_v4().as_simple())));
        std::fs::create_dir_all(&paths.data_dir).expect("mkdir");
        for claim in [true, false] {
            let status = RuntimeStatus {
                pid: std::process::id(),
                approval: Some("pending".into()),
                claim,
                ..RuntimeStatus::default()
            };
            std::fs::write(
                paths.runtime_status_file(),
                serde_json::to_string(&status).expect("json"),
            )
            .expect("write");
            let text = report(&paths).join("\n");
            assert_eq!(text.contains("a technician has to accept it"), claim, "{text}");
        }
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn unconfigured_agent() {
        let paths =
            Paths::new(std::env::temp_dir().join(format!("kajigger-status-test-{}", uuid::Uuid::new_v4().as_simple())));
        let text = report(&paths).join("\n");
        assert!(text.contains("not configured"));
        assert!(text.contains("no status recorded"));
    }
}
