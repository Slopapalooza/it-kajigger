//! The `ITKJ Lockdown` rule group as data.
//!
//! [`RuleSet::build`] is a pure function from the allowed addresses and the
//! two policy switches to the complete list of firewall rules. The Windows
//! implementation only has to create what it is given, and the whole design
//! can be checked in tests without a firewall.
//!
//! There are two kinds of rules:
//!
//! - **Allow** rules for the allowed addresses, DNS, DHCP, and loopback.
//!   They matter because the profile default becomes Block.
//! - **Block** rules for every address outside the allowed set. Windows
//!   Firewall evaluates block rules before allow rules, so these are what
//!   stop rules that already exist on the machine (Remote Desktop, file
//!   sharing, per-application rules) from bypassing isolation.

use serde::Serialize;

use super::ranges::{blocked_ranges, ports_except};

/// Addresses per rule. Windows accepted 2000 ranges in one rule in testing;
/// the limit for rules delivered by Group Policy is 1000, so stay well below.
pub const MAX_ADDRESSES_PER_RULE: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    In,
    Out,
}

/// One firewall rule. Empty lists mean "any".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleSpec {
    pub name: String,
    pub action: Action,
    pub direction: Direction,
    /// `TCP`, `UDP`, `ICMPv4`, `ICMPv6`, or an IP protocol number; `None` is any protocol.
    pub protocol: Option<String>,
    /// Addresses, prefixes, or `start-end` ranges.
    pub remote_addresses: Vec<String>,
    pub remote_ports: Vec<String>,
    pub local_ports: Vec<String>,
    /// A rule Windows may refuse without consequences (loopback is not filtered anyway).
    pub optional: bool,
}

/// Everything the rule group contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleSet {
    /// The allowed addresses and prefixes the rules were built from.
    pub allowed: Vec<String>,
    pub allow_dns: bool,
    pub allow_dhcp: bool,
    pub rules: Vec<RuleSpec>,
}

fn rule(name: &str, action: Action, direction: Direction, protocol: Option<&str>) -> RuleSpec {
    RuleSpec {
        name: format!("ITKJ Lockdown: {name}"),
        action,
        direction,
        protocol: protocol.map(str::to_string),
        remote_addresses: Vec::new(),
        remote_ports: Vec::new(),
        local_ports: Vec::new(),
        optional: false,
    }
}

/// Adds one rule per chunk of addresses, numbering the names when there is more than one.
fn push_chunked(out: &mut Vec<RuleSpec>, template: RuleSpec, addresses: &[String]) {
    let chunks: Vec<&[String]> = addresses.chunks(MAX_ADDRESSES_PER_RULE).collect();
    let total = chunks.len();
    for (index, chunk) in chunks.into_iter().enumerate() {
        let mut spec = template.clone();
        if total > 1 {
            spec.name = format!("{} ({}/{})", spec.name, index + 1, total);
        }
        spec.remote_addresses = chunk.to_vec();
        out.push(spec);
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| s.to_string()).collect()
}

impl RuleSet {
    /// Builds the rule group. `allowed` holds addresses and prefixes in
    /// canonical form (the server's addresses first of all).
    pub fn build(allowed: &[String], allow_dns: bool, allow_dhcp: bool) -> RuleSet {
        use Action::{Allow, Block};
        use Direction::{In, Out};
        let mut rules = Vec::new();
        let blocked = blocked_ranges(allowed);

        // ---- allow ----
        push_chunked(&mut rules, rule("allowed hosts (out)", Allow, Out, None), allowed);
        push_chunked(&mut rules, rule("allowed hosts (in)", Allow, In, None), allowed);
        if allow_dns {
            for protocol in ["UDP", "TCP"] {
                let mut dns = rule(&format!("DNS ({protocol})"), Allow, Out, Some(protocol));
                dns.remote_ports = strings(&["53"]);
                rules.push(dns);
            }
        }
        if allow_dhcp {
            for (name, client, server) in [("DHCP", "68", "67"), ("DHCPv6", "546", "547")] {
                for direction in [Out, In] {
                    let label = if direction == Out { "out" } else { "in" };
                    let mut dhcp = rule(&format!("{name} ({label})"), Allow, direction, Some("UDP"));
                    dhcp.local_ports = strings(&[client]);
                    dhcp.remote_ports = strings(&[server]);
                    rules.push(dhcp);
                }
            }
        }
        if blocked.ipv6_allowed {
            // Without neighbor discovery an allowed IPv6 address is unreachable.
            for (direction, label) in [(Out, "out"), (In, "in")] {
                let mut nd = rule(
                    &format!("IPv6 neighbor discovery ({label})"),
                    Allow,
                    direction,
                    Some("ICMPv6"),
                );
                nd.remote_addresses = strings(&["fe80::/10", "ff00::/8"]);
                rules.push(nd);
            }
        }
        for (direction, label) in [(Out, "out"), (In, "in")] {
            let mut loopback = rule(&format!("loopback ({label})"), Allow, direction, None);
            loopback.remote_addresses = strings(&["127.0.0.0/8", "::1"]);
            loopback.optional = true;
            rules.push(loopback);
        }

        // ---- block everything outside the allowed set ----
        // (family label, ranges, ranges for ICMP, ICMP protocol, DHCP server port, DHCP client port)
        let families = [
            ("IPv4", &blocked.v4, &blocked.v4, "ICMPv4", 67u16, 68u16),
            ("IPv6", &blocked.v6, &blocked.v6_icmp, "ICMPv6", 547, 546),
        ];
        for (family, ranges, icmp_ranges, icmp, dhcp_server, dhcp_client) in families {
            if !ranges.is_empty() {
                let mut tcp_out_exceptions = Vec::new();
                let mut udp_out_exceptions = Vec::new();
                let mut udp_in_exceptions = Vec::new();
                if allow_dns {
                    tcp_out_exceptions.push(53);
                    udp_out_exceptions.push(53);
                }
                if allow_dhcp {
                    udp_out_exceptions.push(dhcp_server);
                    udp_in_exceptions.push(dhcp_client);
                }

                let mut tcp_out = rule(&format!("block {family} TCP (out)"), Block, Out, Some("TCP"));
                tcp_out.remote_ports = ports_except(&tcp_out_exceptions);
                push_chunked(&mut rules, tcp_out, ranges);

                let mut udp_out = rule(&format!("block {family} UDP (out)"), Block, Out, Some("UDP"));
                udp_out.remote_ports = ports_except(&udp_out_exceptions);
                push_chunked(&mut rules, udp_out, ranges);

                push_chunked(
                    &mut rules,
                    rule(&format!("block {family} TCP (in)"), Block, In, Some("TCP")),
                    ranges,
                );

                let mut udp_in = rule(&format!("block {family} UDP (in)"), Block, In, Some("UDP"));
                udp_in.local_ports = ports_except(&udp_in_exceptions);
                push_chunked(&mut rules, udp_in, ranges);

                for (name, protocol) in [("GRE", "47"), ("ESP", "50"), ("AH", "51")] {
                    for (direction, label) in [(Out, "out"), (In, "in")] {
                        let spec = rule(
                            &format!("block {family} {name} ({label})"),
                            Block,
                            direction,
                            Some(protocol),
                        );
                        push_chunked(&mut rules, spec, ranges);
                    }
                }
            }
            if !icmp_ranges.is_empty() {
                for (direction, label) in [(Out, "out"), (In, "in")] {
                    let spec = rule(
                        &format!("block {family} {icmp} ({label})"),
                        Block,
                        direction,
                        Some(icmp),
                    );
                    push_chunked(&mut rules, spec, icmp_ranges);
                }
            }
        }

        RuleSet {
            allowed: allowed.to_vec(),
            allow_dns,
            allow_dhcp,
            rules,
        }
    }

    pub fn allow_rules(&self) -> impl Iterator<Item = &RuleSpec> {
        self.rules.iter().filter(|r| r.action == Action::Allow)
    }

    pub fn block_rules(&self) -> impl Iterator<Item = &RuleSpec> {
        self.rules.iter().filter(|r| r.action == Action::Block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lockdown::ranges::parse_entry;
    use std::net::IpAddr;

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|s| s.to_string()).collect()
    }

    fn in_ranges(ranges: &[String], address: &str) -> bool {
        let value = |text: &str| parse_entry(text).expect("address");
        let (family, target) = value(address);
        let target = target.start;
        ranges.iter().any(|r| match r.split_once('-') {
            Some((start, end)) => {
                let (range_family, first) = value(start);
                range_family == family && first.start <= target && target <= value(end).1.start
            }
            None => {
                let (range_family, span) = value(r);
                range_family == family && span.start <= target && target <= span.end
            }
        })
    }

    fn port_matches(ports: &[String], port: u16) -> bool {
        if ports.is_empty() {
            return true;
        }
        ports.iter().any(|p| match p.split_once('-') {
            Some((a, b)) => a.parse::<u16>().expect("port") <= port && port <= b.parse::<u16>().expect("port"),
            None => p.parse::<u16>().expect("port") == port,
        })
    }

    /// A packet as the firewall sees it.
    #[derive(Clone, Copy)]
    struct Packet<'a> {
        direction: Direction,
        protocol: &'a str,
        remote: &'a str,
        remote_port: u16,
        local_port: u16,
    }

    fn matches(spec: &RuleSpec, p: &Packet<'_>) -> bool {
        spec.direction == p.direction
            && spec.protocol.as_deref().is_none_or(|proto| proto == p.protocol)
            && (spec.remote_addresses.is_empty() || in_ranges(&spec.remote_addresses, p.remote))
            && port_matches(&spec.remote_ports, p.remote_port)
            && port_matches(&spec.local_ports, p.local_port)
    }

    /// Windows Firewall semantics with the lockdown rules, other rules that
    /// already exist on the machine, and default Block: a matching block rule
    /// wins, then a matching allow rule, then the default.
    fn verdict(set: &RuleSet, existing_allow: &[RuleSpec], p: &Packet<'_>) -> bool {
        if set.block_rules().any(|r| matches(r, p)) {
            return false;
        }
        set.allow_rules().chain(existing_allow.iter()).any(|r| matches(r, p))
    }

    /// Rules like the ones a normal Windows installation already has:
    /// anything outbound, and Remote Desktop, file sharing, and ping inbound.
    fn existing_rules() -> Vec<RuleSpec> {
        let mut out = vec![rule("existing: any outbound", Action::Allow, Direction::Out, None)];
        for (protocol, port) in [("TCP", "3389"), ("TCP", "445"), ("TCP", "22"), ("UDP", "3389")] {
            let mut spec = rule(
                "existing: inbound service",
                Action::Allow,
                Direction::In,
                Some(protocol),
            );
            spec.local_ports = vec![port.to_string()];
            out.push(spec);
        }
        out.push(rule("existing: ping", Action::Allow, Direction::In, Some("ICMPv4")));
        out.push(rule("existing: ping6", Action::Allow, Direction::In, Some("ICMPv6")));
        out.push(rule(
            "existing: any inbound GRE",
            Action::Allow,
            Direction::In,
            Some("47"),
        ));
        out
    }

    fn out(protocol: &'static str, remote: &'static str, port: u16) -> Packet<'static> {
        Packet {
            direction: Direction::Out,
            protocol,
            remote,
            remote_port: port,
            local_port: 50000,
        }
    }

    fn inbound(protocol: &'static str, remote: &'static str, local_port: u16) -> Packet<'static> {
        Packet {
            direction: Direction::In,
            protocol,
            remote,
            remote_port: 40000,
            local_port,
        }
    }

    #[test]
    fn existing_allow_rules_cannot_bypass_isolation() {
        let set = RuleSet::build(&list(&["192.168.100.84", "10.20.0.0/16"]), true, true);
        let existing = existing_rules();

        // The server and the allow list stay reachable, both ways, any protocol.
        for p in [
            out("TCP", "192.168.100.84", 8080),
            out("TCP", "10.20.30.40", 443),
            out("UDP", "10.20.0.1", 9999),
            out("ICMPv4", "192.168.100.84", 0),
            inbound("TCP", "192.168.100.84", 22),
            inbound("TCP", "10.20.255.255", 3389),
            inbound("ICMPv4", "192.168.100.84", 0),
        ] {
            assert!(verdict(&set, &existing, &p), "{} {} must pass", p.protocol, p.remote);
        }

        // Everything else is blocked even though the machine has rules that would allow it.
        for p in [
            out("TCP", "93.184.216.34", 443),
            out("TCP", "192.168.100.1", 80),
            out("TCP", "192.168.100.83", 8080),
            out("TCP", "192.168.100.85", 8080),
            out("UDP", "8.8.8.8", 443),
            out("ICMPv4", "192.168.100.1", 0),
            out("47", "192.168.100.1", 0),
            out("50", "8.8.8.8", 0),
            out("51", "8.8.8.8", 0),
            out("TCP", "2606:4700::1111", 443),
            out("ICMPv6", "2606:4700::1111", 0),
            out("ICMPv6", "fe80::1", 0),
            inbound("TCP", "192.168.100.1", 3389),
            inbound("TCP", "192.168.100.50", 22),
            inbound("TCP", "192.168.100.50", 445),
            inbound("UDP", "192.168.100.50", 3389),
            inbound("ICMPv4", "192.168.100.1", 0),
            inbound("47", "192.168.100.1", 0),
            inbound("TCP", "fe80::1234", 3389),
            inbound("ICMPv6", "fe80::1", 0),
        ] {
            assert!(
                !verdict(&set, &existing, &p),
                "{} {} port {}/{} must be blocked",
                p.protocol,
                p.remote,
                p.remote_port,
                p.local_port
            );
        }
    }

    #[test]
    fn dns_and_dhcp_exceptions_follow_the_policy() {
        let existing = existing_rules();
        let dns_udp = out("UDP", "8.8.8.8", 53);
        let dns_tcp = out("TCP", "8.8.8.8", 53);
        let dhcp_out = Packet {
            direction: Direction::Out,
            protocol: "UDP",
            remote: "255.255.255.255",
            remote_port: 67,
            local_port: 68,
        };
        let dhcp_in = Packet {
            direction: Direction::In,
            protocol: "UDP",
            remote: "192.168.100.1",
            remote_port: 67,
            local_port: 68,
        };
        let dhcp6_out = Packet {
            direction: Direction::Out,
            protocol: "UDP",
            remote: "ff02::1:2",
            remote_port: 547,
            local_port: 546,
        };

        let both = RuleSet::build(&list(&["192.168.100.84"]), true, true);
        for p in [&dns_udp, &dns_tcp, &dhcp_out, &dhcp_in, &dhcp6_out] {
            assert!(
                verdict(&both, &existing, p),
                "{} {}:{} allowed with both switches on",
                p.protocol,
                p.remote,
                p.remote_port
            );
        }
        // The exceptions are exactly those ports and nothing next to them.
        for p in [
            out("UDP", "8.8.8.8", 52),
            out("UDP", "8.8.8.8", 54),
            out("TCP", "8.8.8.8", 67),
            out("UDP", "8.8.8.8", 68),
            out("UDP", "8.8.8.8", 0),
            out("TCP", "8.8.8.8", 65535),
        ] {
            assert!(
                !verdict(&both, &existing, &p),
                "{} port {} must be blocked",
                p.protocol,
                p.remote_port
            );
        }
        // An inbound packet to another local port from the DHCP server's address is not DHCP.
        assert!(!verdict(&both, &existing, &inbound("UDP", "192.168.100.1", 3389)));

        let neither = RuleSet::build(&list(&["192.168.100.84"]), false, false);
        for p in [&dns_udp, &dns_tcp, &dhcp_out, &dhcp_in, &dhcp6_out] {
            assert!(
                !verdict(&neither, &existing, p),
                "{} {}:{} blocked with both switches off",
                p.protocol,
                p.remote,
                p.remote_port
            );
        }
        let udp_out = neither
            .block_rules()
            .find(|r| r.name.ends_with("block IPv4 UDP (out)"))
            .expect("rule");
        assert!(udp_out.remote_ports.is_empty(), "no exceptions means all ports");

        let dns_only = RuleSet::build(&list(&["192.168.100.84"]), true, false);
        assert!(verdict(&dns_only, &existing, &dns_udp));
        assert!(!verdict(&dns_only, &existing, &dhcp_out));
    }

    #[test]
    fn loopback_is_never_blocked() {
        let set = RuleSet::build(&list(&["192.168.100.84"]), false, false);
        for p in [
            out("TCP", "127.0.0.1", 8080),
            out("UDP", "127.255.255.254", 53),
            out("TCP", "::1", 443),
            inbound("TCP", "127.0.0.1", 445),
        ] {
            assert!(
                !set.block_rules().any(|r| matches(r, &p)),
                "{} must not match a block rule",
                p.remote
            );
        }
    }

    #[test]
    fn neighbor_discovery_only_stays_open_when_ipv6_is_allowed() {
        let existing = existing_rules();
        let nd_out = out("ICMPv6", "ff02::1:ff00:10", 0);
        let nd_in = inbound("ICMPv6", "fe80::1", 0);

        let v4_only = RuleSet::build(&list(&["192.168.100.84"]), true, true);
        assert!(!verdict(&v4_only, &existing, &nd_out) && !verdict(&v4_only, &existing, &nd_in));

        let with_v6 = RuleSet::build(&list(&["192.168.100.84", "2001:db8::10"]), true, true);
        assert!(verdict(&with_v6, &existing, &nd_out) && verdict(&with_v6, &existing, &nd_in));
        assert!(verdict(&with_v6, &existing, &out("TCP", "2001:db8::10", 443)));
        // Link-local is open for neighbor discovery only, not for TCP or UDP.
        assert!(!verdict(&with_v6, &existing, &out("TCP", "fe80::1", 445)));
        assert!(!verdict(&with_v6, &existing, &inbound("TCP", "fe80::1", 3389)));
        assert!(!verdict(&with_v6, &existing, &out("ICMPv6", "2001:db8::11", 0)));
    }

    #[test]
    fn allowing_everything_creates_no_block_rules_for_that_family() {
        let set = RuleSet::build(&list(&["0.0.0.0/0"]), true, true);
        assert!(!set.block_rules().any(|r| r.name.contains("IPv4")));
        assert!(
            set.block_rules().any(|r| r.name.contains("IPv6")),
            "IPv6 is still closed"
        );
        let all = RuleSet::build(&list(&["0.0.0.0/0", "::/0"]), false, false);
        assert_eq!(all.block_rules().count(), 0);
    }

    #[test]
    fn rule_inventory_for_a_typical_device() {
        let set = RuleSet::build(&list(&["192.168.100.84"]), true, true);
        let names: Vec<&str> = set.rules.iter().map(|r| r.name.as_str()).collect();
        // 2 hosts + 2 DNS + 4 DHCP + 2 loopback, then 12 block rules per family.
        assert_eq!(set.allow_rules().count(), 10, "{names:#?}");
        assert_eq!(set.block_rules().count(), 24, "{names:#?}");
        let unique: std::collections::HashSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len(), "rule names are unique");
        for spec in &set.rules {
            assert!(spec.name.starts_with("ITKJ Lockdown: "));
            assert!(spec.name.len() <= 100);
            // Every block rule is limited to addresses and one protocol:
            // a block rule for "any address" would cut off the server too.
            if spec.action == Action::Block {
                assert!(!spec.remote_addresses.is_empty(), "{}", spec.name);
                assert!(spec.protocol.is_some(), "{}", spec.name);
                assert!(!spec.optional);
            }
        }
        // Only the loopback rules may fail without consequences.
        assert!(set
            .rules
            .iter()
            .filter(|r| r.optional)
            .all(|r| r.name.contains("loopback")));
    }

    #[test]
    fn the_server_is_never_inside_a_block_rule() {
        for allowed in [
            list(&["192.168.100.84"]),
            list(&["0.0.0.1", "255.255.255.254", "192.168.100.84"]),
            list(&["192.168.100.84", "192.168.100.0/24", "192.168.100.84/32"]),
            list(&["2001:db8::10", "192.168.100.84"]),
        ] {
            let set = RuleSet::build(&allowed, true, true);
            for entry in &allowed {
                let address = entry.split('/').next().expect("address");
                if address.parse::<IpAddr>().is_err() {
                    continue;
                }
                for spec in set.block_rules() {
                    assert!(
                        !in_ranges(&spec.remote_addresses, address),
                        "{address} is inside {}",
                        spec.name
                    );
                }
            }
        }
    }

    #[test]
    fn long_address_lists_are_split_across_rules() {
        let allowed: Vec<String> = (0..1200u32).map(|i| format!("10.{}.{}.1", i / 250, i % 250)).collect();
        let set = RuleSet::build(&allowed, false, false);
        for spec in &set.rules {
            assert!(spec.remote_addresses.len() <= MAX_ADDRESSES_PER_RULE, "{}", spec.name);
        }
        let hosts_out: Vec<&RuleSpec> = set
            .rules
            .iter()
            .filter(|r| r.name.contains("allowed hosts (out)"))
            .collect();
        assert_eq!(hosts_out.len(), 3);
        assert!(hosts_out[0].name.ends_with("(1/3)") && hosts_out[2].name.ends_with("(3/3)"));
        let total: usize = hosts_out.iter().map(|r| r.remote_addresses.len()).sum();
        assert_eq!(total, 1200);
        // 1200 separate hosts leave 1201 gaps, plus the split around loopback.
        let tcp_out: Vec<&RuleSpec> = set
            .rules
            .iter()
            .filter(|r| r.name.contains("block IPv4 TCP (out)"))
            .collect();
        assert_eq!(tcp_out.len(), 3);
        assert_eq!(tcp_out.iter().map(|r| r.remote_addresses.len()).sum::<usize>(), 1202);
        // A packet to an address between two allowed hosts is still blocked, whichever chunk holds it.
        let existing = existing_rules();
        assert!(!verdict(&set, &existing, &out("TCP", "10.2.100.2", 443)));
        assert!(verdict(&set, &existing, &out("TCP", "10.2.100.1", 443)));
    }

    #[test]
    fn serialized_form_matches_what_the_script_reads() {
        let set = RuleSet::build(&list(&["192.168.100.84"]), true, false);
        let v = serde_json::to_value(&set).expect("json");
        let first_block = v["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .find(|r| r["action"] == "block")
            .expect("block");
        assert_eq!(first_block["direction"], "out");
        assert_eq!(first_block["protocol"], "TCP");
        assert_eq!(first_block["remote_ports"], serde_json::json!(["0-52", "54-65535"]));
        assert_eq!(first_block["local_ports"], serde_json::json!([]));
        assert_eq!(first_block["optional"], false);
        assert_eq!(v["rules"][0]["protocol"], serde_json::Value::Null);
        assert_eq!(v["rules"][0]["action"], "allow");
    }
}
