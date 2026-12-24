//! Whether the agent would get through to its server if it had to connect from scratch (16.27).
//!
//! Not the same as being connected: the live connection outlasts a rule that blocks new ones, and Windows remembers the
//! server's address, so a rule that blocks name lookups shows only once that memory runs out.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// How long one attempt may take, and the pause before the next.
const ATTEMPT: Duration = Duration::from_secs(20);
const PAUSE: Duration = Duration::from_secs(5);

/// The device's way to the server; a stand-in in tests.
pub(super) trait Route {
    /// Makes Windows forget the names it looked up.
    async fn forget_names(&self);
    /// One request over a connection of its own.
    async fn contact(&self, timeout: Duration) -> bool;
}

/// Tries to reach the server for up to `within`, each time with a new name lookup and a new connection.
pub(super) async fn reaches(route: &impl Route, within: Duration) -> bool {
    let started = tokio::time::Instant::now();
    loop {
        let left = within.saturating_sub(started.elapsed());
        if left.is_zero() {
            return false;
        }
        route.forget_names().await;
        if route.contact(left.min(ATTEMPT)).await {
            return true;
        }
        tokio::time::sleep(PAUSE.min(within.saturating_sub(started.elapsed()))).await;
    }
}

/// The real one.
pub(super) struct ToServer {
    pub url: String,
    /// Whether each try starts with a new name lookup: not when the server is given by its address, and not while the
    /// device is isolated, since lockdown can block name lookups.
    pub forget: bool,
    /// Where the lockdown knows the server to be; empty unless the device is isolated.
    pub known: Vec<IpAddr>,
}

impl ToServer {
    /// The way the agent's connection takes too (`session::connect`).
    pub fn of(core: &crate::core::Core) -> ToServer {
        let lockdown = &core.lockdown;
        ToServer {
            known: lockdown.server_addresses(),
            ..ToServer::new(&core.config().server, lockdown.is_isolated())
        }
    }

    fn new(server: &crate::config::ServerUrl, isolated: bool) -> ToServer {
        let host = server.host().trim_start_matches('[').trim_end_matches(']');
        ToServer {
            url: format!("{}/", server.as_str()),
            forget: !isolated && host.parse::<IpAddr>().is_err(),
            known: Vec::new(),
        }
    }

    /// No pooled connection is reused. Any HTTP answer means the way to the server is open.
    async fn request(&self, known: Vec<IpAddr>, timeout: Duration) -> bool {
        let client = crate::net::client_builder(Arc::new(move |_| known.clone())).and_then(|b| {
            Ok(b.connect_timeout(timeout).timeout(timeout).pool_max_idle_per_host(0).build()?)
        });
        match client {
            Ok(c) => c.get(&self.url).send().await.is_ok(),
            Err(e) => {
                log::warn!(target: "configs", "could not check the connection to the server: {e:#}");
                false
            }
        }
    }
}

impl Route for ToServer {
    /// With `ipconfig /flushdns`, the documented way. Everything else on the device looks its names up again too, once.
    async fn forget_names(&self) {
        if !self.forget {
            return;
        }
        let cmd = crate::proc::Command::new(crate::platform::system_program("ipconfig.exe"))
            .args(["/flushdns".to_string()])
            .merged();
        match crate::proc::capture(cmd, Duration::from_secs(10), 16 * 1024).await {
            Ok(c) if c.success() => {}
            // Without its cache service Windows remembers no names. The check goes on either way.
            Ok(c) => log::debug!(target: "configs", "ipconfig /flushdns failed: {}", c.stdout_text().trim()),
            Err(e) => log::debug!(target: "configs", "ipconfig /flushdns could not run: {e}"),
        }
    }

    /// The known addresses first, then a lookup of the name. Each gets half the time.
    async fn contact(&self, timeout: Duration) -> bool {
        if self.known.is_empty() {
            return self.request(Vec::new(), timeout).await;
        }
        self.request(self.known.clone(), timeout / 2).await || self.request(Vec::new(), timeout / 2).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A device whose Windows remembers the server's address; `lookups` says for each new lookup whether it is answered.
    struct Device {
        remembered: Cell<bool>,
        lookups: RefCell<Vec<bool>>,
    }

    impl Device {
        fn new(lookups: &[bool]) -> Device {
            Device {
                remembered: Cell::new(true),
                lookups: RefCell::new(lookups.to_vec()),
            }
        }
    }

    impl Route for Device {
        async fn forget_names(&self) {
            self.remembered.set(false);
        }
        async fn contact(&self, _: Duration) -> bool {
            if !self.remembered.get() {
                let mut l = self.lookups.borrow_mut();
                self.remembered.set(if l.len() > 1 { l.remove(0) } else { l[0] });
            }
            self.remembered.get()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_remembered_address_does_not_count_as_reaching_the_server() {
        let within = Duration::from_secs(120);
        assert!(reaches(&Device::new(&[true]), within).await);
        // Lookups are blocked: only the remembered address still leads to the server.
        let started = tokio::time::Instant::now();
        assert!(!reaches(&Device::new(&[false]), within).await);
        assert_eq!(started.elapsed(), within, "tried for the whole time");
        // A lookup that fails now and then is tried again.
        assert!(reaches(&Device::new(&[false, false, true]), within).await);
    }

    #[test]
    fn names_are_looked_up_again_only_for_a_server_with_a_name() {
        let forget = |url: &str, isolated: bool| {
            ToServer::new(&crate::config::ServerUrl::parse(url).expect("a server URL"), isolated).forget
        };
        assert!(forget("https://rmm.example.com", false));
        assert!(forget("https://rmm.example.com:8443", false));
        assert!(!forget("https://192.0.2.10", false));
        assert!(!forget("https://[2001:db8::10]:8443", false));
        assert!(
            !forget("https://rmm.example.com", true),
            "lockdown can block the new lookup"
        );
    }

    /// An isolated device may have no DNS: the check finds the server where its connection does.
    #[tokio::test]
    async fn an_isolated_device_finds_the_server_without_dns() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0u8; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });
        let core = crate::core::testing::core(false);
        core.update_config(|c| {
            c.server = crate::config::ServerUrl::parse(&format!("http://rmm.invalid:{port}")).expect("url");
        });
        let limit = Duration::from_secs(10);
        assert!(!ToServer::of(&core).contact(limit).await, "the name must not resolve in this test");
        core.lockdown.pretend_isolated_with(&["127.0.0.1"]);
        let route = ToServer::of(&core);
        assert!(!route.forget);
        assert!(route.contact(limit).await);
        // The name counts as well when nothing answers at the known addresses.
        let elsewhere = ToServer {
            url: format!("http://localhost:{port}/"),
            forget: false,
            known: vec!["127.0.0.99".parse().expect("an address")],
        };
        assert!(elsewhere.contact(limit).await);
        crate::core::testing::cleanup(&core);
    }
}
