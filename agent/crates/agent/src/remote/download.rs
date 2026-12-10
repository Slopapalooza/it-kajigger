//! The package download: from the agent's own server only, checked against
//! the SHA-256 the policy states.

use std::path::Path;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use kajigger_common::policy::RemotePackage;

use super::runner::PackageSource;
use crate::config::ServerUrl;

/// Downloads packages from the server the agent is enrolled with.
pub struct ServerPackages {
    http: reqwest::Client,
    /// Asked at download time: the server can change when the agent is enrolled again.
    server: Box<dyn Fn() -> ServerUrl + Send + Sync>,
    signing: Arc<crate::signing::Service>,
}

impl ServerPackages {
    pub fn new(
        http: reqwest::Client,
        server: Box<dyn Fn() -> ServerUrl + Send + Sync>,
        signing: Arc<crate::signing::Service>,
    ) -> ServerPackages {
        ServerPackages { http, server, signing }
    }
}

impl PackageSource for ServerPackages {
    fn fetch<'a>(&'a self, package: &'a RemotePackage, dest: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // A URL that points anywhere else is refused, as for agent updates.
            let url = (self.server)()
                .resolve_same_origin(&package.url)
                .map_err(|e| format!("{e:#}"))?;
            crate::selfupdate::download_verified(&self.http, url, dest, &package.sha256)
                .await
                .map_err(|e| format!("{e:#}"))
        })
    }

    fn verify<'a>(&'a self, package: &'a RemotePackage, file: &'a Path) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.signing.check(file, package.signed).await })
    }

    fn allows_plain_http(&self) -> bool {
        !(self.server)().is_tls()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packages_from_another_server_are_refused() {
        let paths = kajigger_common::paths::Paths::new(std::env::temp_dir().join("kajigger-remote-dl-none"));
        let source = ServerPackages::new(
            crate::net::http_client().expect("client"),
            Box::new(|| ServerUrl::parse("https://rmm.example.com").expect("url")),
            crate::signing::Service::new(
                crate::signing::fake::backends(),
                crate::safety::SafeMode::new(true),
                false,
                &paths,
            ),
        );
        let dest = std::env::temp_dir().join(format!("kajigger-remote-dl-{}", uuid::Uuid::new_v4().as_simple()));
        let package = RemotePackage {
            version: "1.5.3-itkj.1".into(),
            sha256: "a".repeat(64),
            url: "https://downloads.example.net/ITKJ-Remote.exe".into(),
            signed: false,
            allow_downgrade: false,
        };
        let err = source.fetch(&package, &dest).await.expect_err("other origin");
        assert!(err.contains("different server"), "{err}");
        assert!(!dest.exists(), "nothing was downloaded");
    }
}
