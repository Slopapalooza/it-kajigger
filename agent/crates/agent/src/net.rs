//! TLS and HTTP client setup shared by enrollment, uploads, downloads, and the WebSocket.
//!
//! One rustls configuration (TLS 1.2 and 1.3, the operating system's trusted
//! roots plus the Mozilla set) is used everywhere. Plain `http://` and
//! `ws://` are supported for development servers.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};

pub const USER_AGENT: &str = concat!("kajigger-agent/", env!("CARGO_PKG_VERSION"));

fn build_tls() -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Roots installed on this machine (for example a company CA for a
    // self-hosted server). Certificates the parser rejects are skipped.
    let native = rustls_native_certs::load_native_certs();
    let (added, _ignored) = roots.add_parsable_certificates(native.certs);
    log::debug!(target: "net", "loaded {added} trusted roots from the system store");
    // rustls 0.23.48 deprecated the ring provider because ring has no post-quantum key exchange. It still negotiates
    // TLS 1.2 and 1.3 as before; moving to aws-lc-rs (which needs CMake and NASM to build) is a separate change.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("TLS setup failed")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

/// The shared TLS configuration.
pub fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(c) = CONFIG.get() {
        return Ok(c.clone());
    }
    let built = Arc::new(build_tls()?);
    Ok(CONFIG.get_or_init(|| built).clone())
}

/// Answers with the addresses of a host when they are known without a lookup; empty when they are not.
pub type KnownAddresses = Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

/// Whether the name is one of those reserved for "no such computer" (`.invalid`, RFC 6761). They are not looked up: the
/// question would leave the device.
pub fn never_resolves(host: &str) -> bool {
    host.trim_end_matches('.').to_ascii_lowercase().ends_with(".invalid")
}

/// The client's name lookup: the known addresses first, the operating system's lookup for every other name.
struct Lookup(KnownAddresses);

impl reqwest::dns::Resolve for Lookup {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let known = (self.0)(name.as_str());
        Box::pin(async move {
            let found: Vec<SocketAddr> = if known.is_empty() {
                if never_resolves(name.as_str()) {
                    return Err("the name is reserved for no computer".into());
                }
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect()
            } else {
                known.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect()
            };
            Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// An HTTP client for the agent endpoints.
pub fn http_client() -> Result<reqwest::Client> {
    http_client_knowing(Arc::new(|_| Vec::new()))
}

/// As [`http_client`], reaching a host at its `known` addresses without looking its name up. Only the lookup is
/// replaced: the TLS certificate must still be valid for the name.
pub fn http_client_knowing(known: KnownAddresses) -> Result<reqwest::Client> {
    client_builder(known)?
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(120))
        .build()
        .context("could not build the HTTP client")
}

/// What every HTTP client of the agent has in common, without the time limits.
pub fn client_builder(known: KnownAddresses) -> Result<reqwest::ClientBuilder> {
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls((*tls_config()?).clone())
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(Lookup(known))))
}

/// Reads at most `limit` bytes of a response body.
pub async fn read_body_limited(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.context("the response body could not be read")? {
        if body.len() + chunk.len() > limit {
            anyhow::bail!("the response is larger than {limit} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_configuration_builds() {
        let a = tls_config().expect("tls");
        let b = tls_config().expect("tls again");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(http_client().is_ok());
    }

    #[test]
    fn names_reserved_for_no_computer_are_not_looked_up() {
        for name in ["rmm.invalid", "RMM.Invalid."] {
            assert!(never_resolves(name), "{name}");
        }
        for name in ["rmm.example.com", "invalid", "rmm.invalid.example.com", "notinvalid", "203.0.113.10"] {
            assert!(!never_resolves(name), "{name}");
        }
    }
}
