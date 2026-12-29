//! Inventory collectors, one per protocol section.

pub mod encryption;
pub mod icons;
pub mod metrics;
pub mod software;
pub mod system;

use anyhow::Result;
use kajigger_common::protocol::Section;
use serde_json::Value;

use crate::defender::silence::Answer;

/// Options that change how a collector works.
#[derive(Debug, Clone)]
pub struct Options {
    /// Ask the update service for new updates. When false the patch scan
    /// reads only what Windows Update already knows on this machine.
    pub online_patch_scan: bool,
    /// Ask Chocolatey for third-party updates in the patch scan.
    pub third_party: bool,
    /// The proxy it goes through for that.
    pub choco_proxy: Option<crate::choco_proxy::Proxy>,
    /// Include BitLocker recovery passwords in the `encryption` section.
    pub escrow_recovery_keys: bool,
    /// Outside safe mode, damaged package files of Chocolatey are put right on the way: it lists nothing until then.
    pub safe: crate::safety::SafeMode,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            online_patch_scan: true,
            third_party: true,
            choco_proxy: None,
            escrow_recovery_keys: false,
            safe: crate::safety::SafeMode::new(true),
        }
    }
}

/// Collects one section and returns its `data` document.
pub async fn collect(section: Section, options: Options) -> Result<Value> {
    match section {
        Section::System => system::collect().await,
        // Known only to the running agent, which reports it itself (see `Core::collect_and_send`).
        Section::Remote => anyhow::bail!("the remote section is reported by the running agent"),
        Section::Jit => anyhow::bail!("the jit section is reported by the running agent"),
        Section::Library => anyhow::bail!("the library section is reported by the running agent"),
        Section::Configurations => anyhow::bail!("the configurations section is reported by the running agent"),
        Section::Software => software::collect(options.safe).await,
        Section::Patches => {
            let proxy = options.choco_proxy.as_ref();
            crate::updates::scan(options.online_patch_scan, options.third_party, proxy, options.safe).await
        }
        // The running agent does not come this way: it may hold the report back (see `Core::antivirus_report`).
        Section::Antivirus => Ok(match crate::defender::ask_antivirus().await? {
            Answer::Report(report) | Answer::Off(report) | Answer::Silent { report, .. } => report,
        }),
        Section::Threats => crate::defender::collect_threats().await,
        Section::Encryption => encryption::collect(options.escrow_recovery_keys).await,
    }
}

/// Heartbeat metrics as JSON (for the `collect metrics` developer command).
pub async fn collect_metrics() -> Result<Value> {
    let collector = std::sync::Arc::new(std::sync::Mutex::new(metrics::MetricsCollector::new()));
    let metrics = metrics::sample(&collector)
        .await
        .ok_or_else(|| anyhow::anyhow!("the metrics could not be sampled"))?;
    Ok(serde_json::to_value(metrics)?)
}
