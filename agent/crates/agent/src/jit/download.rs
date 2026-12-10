//! The module's downloads: from the agent's own server only, checked against the SHA-256 the policy states and
//! against the publisher list (protocol section 10), like agent and tray builds. The Credential Provider DLL is
//! checked the same way as the two programs.

use std::path::Path;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use kajigger_common::policy::JitComponent;

use super::host::BuildSource;
use crate::config::ServerUrl;

pub struct ServerBuilds {
    http: reqwest::Client,
    /// Asked at download time: the server can change when the agent is enrolled again.
    server: Box<dyn Fn() -> ServerUrl + Send + Sync>,
    signing: Arc<crate::signing::Service>,
}

impl ServerBuilds {
    pub fn new(
        http: reqwest::Client,
        server: Box<dyn Fn() -> ServerUrl + Send + Sync>,
        signing: Arc<crate::signing::Service>,
    ) -> ServerBuilds {
        ServerBuilds { http, server, signing }
    }
}

impl BuildSource for ServerBuilds {
    fn fetch<'a>(&'a self, component: &'a JitComponent, dest: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // A URL that points anywhere else is refused, as for agent updates.
            let url = (self.server)()
                .resolve_same_origin(&component.url)
                .map_err(|e| format!("{e:#}"))?;
            crate::selfupdate::download_verified(&self.http, url, dest, component.sha256.trim())
                .await
                .map_err(|e| format!("{e:#}"))
        })
    }

    fn verify<'a>(&'a self, component: &'a JitComponent, file: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.signing.check(file, component.signed).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builds_from_another_server_are_refused() {
        let paths = kajigger_common::paths::Paths::new(std::env::temp_dir().join("kajigger-jit-dl-none"));
        let source = ServerBuilds::new(
            crate::net::http_client().expect("client"),
            Box::new(|| ServerUrl::parse("https://rmm.example.com").expect("url")),
            crate::signing::Service::new(
                crate::signing::fake::backends(),
                crate::safety::SafeMode::new(true),
                false,
                &paths,
            ),
        );
        let dest = std::env::temp_dir().join(format!("kajigger-jit-dl-{}", uuid::Uuid::new_v4().as_simple()));
        let component = JitComponent {
            url: "https://downloads.example.net/itkj-jit-broker.exe".into(),
            sha256: "a".repeat(64),
            signed: true,
        };
        let err = source.fetch(&component, &dest).await.expect_err("other origin");
        assert!(err.contains("different server"), "{err}");
        assert!(!dest.exists(), "nothing was downloaded");
    }
}
