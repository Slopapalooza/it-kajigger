//! The HTTP proxy a policy sets for Chocolatey (protocol section 4.5).
//!
//! The agent names it in each command that may need the network (`--proxy`). Chocolatey then uses it for the package
//! sources and hands it to the package scripts, for that run only and before a proxy in its own settings. Nothing is
//! written to those settings: a proxy someone set on the device by hand stays as it is, and one the policy no longer
//! has leaves nothing behind.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use kajigger_common::policy::PolicyConfig;

use crate::proc::Command;

/// A checked proxy: made only from an address and a port that name a host and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    /// `http://proxy.example.com:8080`.
    url: String,
    /// The address as the policy has it.
    host: String,
    port: u16,
}

impl Proxy {
    /// The proxy of `policy`; `None` when it has none, or one the server could not have sent.
    pub fn of(policy: &PolicyConfig) -> Option<Proxy> {
        let set = policy.chocolatey.proxy.as_ref()?;
        let Some(url) = set.url() else {
            log::warn!(target: "choco", "the policy's Chocolatey proxy is not an address and a port, and is not used");
            return None;
        };
        Some(Proxy {
            url,
            host: set.address.clone(),
            port: set.port,
        })
    }

    /// The option that makes Chocolatey use it for one run.
    pub fn option(&self) -> String {
        format!("--proxy={}", self.url)
    }

    /// Makes Chocolatey's own installer use it, for its downloads.
    pub fn for_installer(&self, command: Command) -> Command {
        command.env("chocolateyProxyLocation", self.url.as_str())
    }

    /// An HTTP client that goes through it, for the download of that installer.
    pub fn http_client(&self) -> Result<reqwest::Client> {
        let proxy = reqwest::Proxy::all(&self.url).context("the proxy's address cannot be used")?;
        crate::net::client_builder(Arc::new(|_| Vec::new()))?
            .proxy(proxy)
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(120))
            .build()
            .context("could not build the HTTP client")
    }

    /// `proxy.example.com:8080, set in this device's policy`, for messages.
    pub fn label(&self) -> String {
        let shown = self.url.strip_prefix("http://").unwrap_or(&self.url);
        format!("{shown}, set in this device's policy")
    }

    /// Why Chocolatey got nowhere with the proxy, when its output says so. As a sentence without its period.
    pub fn problem(&self, output: &str) -> Option<String> {
        // Before the others: Chocolatey asks for a user name on its console, finds none, and crashes.
        let sign_in = ["(407)", ": 407 (", "Please provide proxy credentials"];
        if sign_in.iter().any(|s| output.contains(s)) {
            return Some(format!(
                "The proxy {} asks for a user name and password, which IT-Kajigger does not send",
                self.label()
            ));
        }
        if output.lines().any(|l| self.names_the_host(l)) {
            return Some(format!(
                "Chocolatey could not find the proxy {}: its name could not be resolved",
                self.label()
            ));
        }
        let in_script = || {
            output.contains(&format!("Using explicit proxy server '{}'", self.url))
                && output.contains("Unable to connect to the remote server")
        };
        (output.lines().any(|l| self.is_refused_at(l)) || in_script())
            .then(|| format!("Chocolatey could not reach the proxy {}", self.label()))
    }

    /// `The proxy name could not be resolved: 'proxy.example.com'`: only that message has the bare name in quotes. The
    /// words before it are in the language of Windows.
    fn names_the_host(&self, line: &str) -> bool {
        self.host.parse::<IpAddr>().is_err()
            && line
                .to_ascii_lowercase()
                .contains(&format!("'{}'", self.host.to_ascii_lowercase()))
    }

    /// `No connection could be made because the target machine actively refused it 10.0.0.5:8080`, and the same address
    /// at the end of the message about no answer at all. The words before it are in the language of Windows. Where the
    /// policy has a name, the port has to do: with a proxy, Chocolatey connects to nothing else.
    fn is_refused_at(&self, line: &str) -> bool {
        let Some(at) = line.split_whitespace().last().and_then(|w| w.parse::<SocketAddr>().ok()) else {
            return false;
        };
        at.port() == self.port && self.host.parse::<IpAddr>().map_or(true, |ip| ip == at.ip())
    }
}

/// Whether a run that ended without an error found none of its packages: `choco upgrade` ends with 0 also when it
/// reached no package source.
pub fn found_nothing(output: &str) -> bool {
    output.contains("was not found with the source(s) listed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn proxy(address: &str, port: u16) -> Proxy {
        let policy = PolicyConfig::from_value(&json!({"chocolatey": {"proxy": {"address": address, "port": port}}}));
        Proxy::of(&policy.expect("policy")).expect("a proxy")
    }

    #[test]
    fn only_a_policy_with_a_proxy_adds_an_option() {
        assert_eq!(Proxy::of(&PolicyConfig::default()), None);
        // The server's tests read the same sample.
        let sent = include_str!("../../../../docs/protocol-samples/policy-chocolatey-proxy.json");
        let sent = PolicyConfig::from_value(&serde_json::from_str(sent).expect("sample")).expect("policy");
        let from_policy = Proxy::of(&sent).expect("a proxy");
        assert_eq!(from_policy.option(), "--proxy=http://proxy.example.com:8080");
        assert_eq!(from_policy, proxy("proxy.example.com", 8080));
        assert_eq!(proxy("fd00::5", 3128).option(), "--proxy=http://[fd00::5]:3128");
        // What the server refuses never gets to a command line either.
        for bad in ["a b", "x --force", "user:pw@proxy", "http://proxy", "-x", "proxy/", "'proxy'", ""] {
            let policy = json!({"chocolatey": {"proxy": {"address": bad, "port": 8080}}});
            let policy = PolicyConfig::from_value(&policy).expect("the rest of the policy");
            assert_eq!(Proxy::of(&policy), None, "{bad}");
        }
    }

    #[test]
    fn the_installer_gets_the_proxy_in_its_environment() {
        let cmd = proxy("proxy.example.com", 8080).for_installer(Command::new("powershell.exe"));
        assert_eq!(
            cmd.env,
            [(
                "chocolateyProxyLocation".to_string(),
                "http://proxy.example.com:8080".to_string()
            )]
        );
    }

    // The outputs below are what Chocolatey 2.6.0 printed with `--proxy`, with the addresses changed.

    #[test]
    fn a_proxy_that_refuses_or_does_not_answer() {
        let refused = "Unable to load the service index for source http://packages.example.test/api/v2/.\r\nNo connection could be made because the target machine actively refused it 10.0.0.5:8080\r\nFor more information on this issue and guidance in resolving the problem, see https://ch0.co/t/svcidx\r\n";
        let silent = "A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond 10.0.0.5:8080\r\n";
        // Windows in another language: the address is what counts.
        let german = "Es konnte keine Verbindung hergestellt werden, da der Zielcomputer die Verbindung verweigerte 10.0.0.5:8080\r\n";
        for output in [refused, silent, german] {
            assert_eq!(
                proxy("10.0.0.5", 8080).problem(output).as_deref(),
                Some("Chocolatey could not reach the proxy 10.0.0.5:8080, set in this device's policy"),
                "{output}"
            );
            assert!(proxy("proxy.example.com", 8080).problem(output).is_some());
            // Another address or port is not the proxy.
            assert_eq!(proxy("10.0.0.6", 8080).problem(output), None);
            assert_eq!(proxy("proxy.example.com", 3128).problem(output), None);
        }
        let v6 = "No connection could be made because the target machine actively refused it [fd00::5]:3128\r\n";
        assert!(proxy("fd00::5", 3128).problem(v6).is_some());
    }

    #[test]
    fn a_proxy_name_that_is_not_known() {
        let output = "Unable to load the service index for source http://packages.example.test/api/v2/.\r\nThe proxy name could not be resolved: 'proxy.example.com'\r\n";
        let why = proxy("Proxy.example.com", 8080).problem(output).expect("a reason");
        assert_eq!(
            why,
            "Chocolatey could not find the proxy Proxy.example.com:8080, set in this device's policy: its name could not be resolved"
        );
        assert_eq!(proxy("other.example.com", 8080).problem(output), None);
    }

    #[test]
    fn a_proxy_that_asks_for_a_sign_in() {
        let feed = " Failed to fetch results from V2 feed at 'http://packages.example.test/api/v2/Packages()' with following message : Response status code does not indicate success: 407 (Proxy Authentication Required).\r\n";
        let script = "Exception calling \"GetResponse\" with \"0\" argument(s): \"The remote server returned an error: (407) Proxy Authentication Required.\"\r\n";
        let crash = "Invalid credentials specified.\r\nPlease provide proxy credentials:\r\nUser name: Password: Chocolatey had an error\r\n";
        for output in [feed, script, crash] {
            let why = proxy("proxy.example.com", 8080).problem(output).expect("a reason");
            assert!(why.contains("asks for a user name and password"), "{why}");
        }
    }

    #[test]
    fn a_package_script_that_cannot_connect() {
        let output = "Using explicit proxy server 'http://10.0.0.5:8080'.\r\nERROR: The remote file either doesn't exist, is unauthorized, or is forbidden for url 'http://files.example.test/x.txt'. Exception calling \"GetResponse\" with \"0\" argument(s): \"Unable to connect to the remote server\"\r\n";
        assert!(proxy("10.0.0.5", 8080).problem(output).is_some());
        // Without the proxy in the script's own words, nothing says the connection was to it.
        assert_eq!(proxy("10.0.0.6", 8080).problem(output), None);
    }

    #[test]
    fn other_failures_are_not_blamed_on_the_proxy() {
        for output in [
            "",
            "Using explicit proxy server 'http://10.0.0.5:8080'.\r\nDownload of x.msi (407 B) completed.\r\n",
            " Failed to fetch results from V2 feed at 'x' with following message : Response status code does not indicate success: 502 (Bad Gateway).\r\n",
            "Failures\r\n - zoom (exited 1603) - Error while running 'C:\\ProgramData\\chocolatey\\lib\\zoom\\tools\\chocolateyInstall.ps1'.\r\n",
        ] {
            assert_eq!(proxy("10.0.0.5", 8080).problem(output), None, "{output}");
        }
    }

    #[test]
    fn an_upgrade_that_reached_no_source() {
        assert!(found_nothing(
            "plainprobe was not found with the source(s) listed.\r\nChocolatey upgraded 0/1 packages.\r\n"
        ));
        assert!(!found_nothing(
            "7zip v26.6.0 is the latest version available based on your source(s).\r\n"
        ));
    }

    /// The download of Chocolatey's installer asks the proxy for a tunnel, and connects to nothing else.
    #[tokio::test]
    async fn the_installer_download_goes_through_the_proxy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("address").port();
        let asked = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("connection");
            let mut buffer = [0u8; 1024];
            let n = stream.read(&mut buffer).await.expect("request");
            let refusal = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(refusal).await.expect("answer");
            String::from_utf8_lossy(&buffer[..n]).into_owned()
        });
        let client = proxy("127.0.0.1", port).http_client().expect("client");
        let answer = client.get("https://chocolatey.invalid/install.ps1").send().await;
        assert!(answer.is_err(), "the proxy refused the tunnel");
        let asked = asked.await.expect("request");
        assert!(asked.starts_with("CONNECT chocolatey.invalid:443 "), "{asked}");
    }
}
