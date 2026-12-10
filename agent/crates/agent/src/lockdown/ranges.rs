//! Address arithmetic for lockdown: turning the allowed addresses into the
//! ranges that must be blocked (everything else).
//!
//! Windows Firewall evaluates block rules before allow rules, so the block
//! rules must cover exactly the complement of the allowed set. Addresses are
//! handled as integers (IPv4 in 32 bits, IPv6 in 128 bits, both stored in a
//! `u128`) and every function here is pure.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// The highest address of the family.
    pub fn max(self) -> u128 {
        match self {
            Family::V4 => u128::from(u32::MAX),
            Family::V6 => u128::MAX,
        }
    }

    fn bits(self) -> u32 {
        match self {
            Family::V4 => 32,
            Family::V6 => 128,
        }
    }
}

/// An inclusive range of addresses of one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span {
    pub start: u128,
    pub end: u128,
}

impl Span {
    pub fn single(address: u128) -> Span {
        Span {
            start: address,
            end: address,
        }
    }
}

pub fn to_number(ip: IpAddr) -> (Family, u128) {
    match ip {
        IpAddr::V4(v4) => (Family::V4, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => (Family::V6, u128::from(v6)),
    }
}

/// The range covered by a prefix such as `10.0.0.0/8` (host bits are ignored).
pub fn cidr_span(ip: IpAddr, prefix: u8) -> Option<(Family, Span)> {
    let (family, number) = to_number(ip);
    let bits = family.bits();
    let prefix = u32::from(prefix);
    if prefix > bits {
        return None;
    }
    let host_bits = bits - prefix;
    // A shift by the full width is not defined, so the widest masks are spelled out.
    let host_mask = if host_bits == 0 {
        0
    } else if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    let host_mask = host_mask & family.max();
    let start = number & !host_mask;
    Some((
        family,
        Span {
            start,
            end: start | host_mask,
        },
    ))
}

/// Parses `address` or `address/prefix`.
pub fn parse_entry(entry: &str) -> Option<(Family, Span)> {
    let entry = entry.trim();
    match entry.split_once('/') {
        None => {
            let (family, number) = to_number(entry.parse().ok()?);
            Some((family, Span::single(number)))
        }
        Some((ip, prefix)) => {
            if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            cidr_span(ip.parse().ok()?, prefix.parse().ok()?)
        }
    }
}

/// Sorts ranges and joins the ones that overlap or touch.
pub fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort();
    let mut merged: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            // `saturating_add` keeps "touching" correct at the very top of the address space.
            Some(last) if span.start <= last.end.saturating_add(1) => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }
    merged
}

/// Everything in the family's address space that is not in `allowed`.
pub fn complement(allowed: &[Span], family: Family) -> Vec<Span> {
    let max = family.max();
    let mut out = Vec::new();
    let mut next = 0u128;
    let mut exhausted = false;
    for span in merge(allowed.to_vec()) {
        if span.start > max {
            break;
        }
        if span.start > next {
            out.push(Span {
                start: next,
                end: span.start - 1,
            });
        }
        if span.end >= max {
            exhausted = true;
            break;
        }
        next = span.end + 1;
    }
    if !exhausted {
        out.push(Span { start: next, end: max });
    }
    out
}

fn format_address(family: Family, number: u128) -> String {
    match family {
        Family::V4 => Ipv4Addr::from(number as u32).to_string(),
        Family::V6 => Ipv6Addr::from(number).to_string(),
    }
}

/// `start-end` in the form Windows Firewall accepts, or a single address.
pub fn format_span(family: Family, span: Span) -> String {
    if span.start == span.end {
        format_address(family, span.start)
    } else {
        format!(
            "{}-{}",
            format_address(family, span.start),
            format_address(family, span.end)
        )
    }
}

/// The address ranges the block rules use.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Blocked {
    /// IPv4 ranges outside the allowed set (loopback excluded).
    pub v4: Vec<String>,
    /// IPv6 ranges outside the allowed set (loopback excluded).
    pub v6: Vec<String>,
    /// IPv6 ranges for the ICMPv6 rules. When an IPv6 address is allowed,
    /// link-local and multicast stay out of these so that neighbor discovery
    /// keeps working; otherwise identical to `v6`.
    pub v6_icmp: Vec<String>,
    /// Whether any allowed address is IPv6.
    pub ipv6_allowed: bool,
}

/// Loopback is never blocked.
const LOOPBACK_V4: &str = "127.0.0.0/8";
const LOOPBACK_V6: &str = "::1";
/// Neighbor discovery uses link-local unicast and multicast addresses.
const LINK_LOCAL_V6: &str = "fe80::/10";
const MULTICAST_V6: &str = "ff00::/8";

/// Computes the ranges to block from the allowed addresses and prefixes.
/// Entries that are not addresses are ignored (the caller has already
/// resolved host names and validated the list).
pub fn blocked_ranges(allowed: &[String]) -> Blocked {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for entry in allowed {
        match parse_entry(entry) {
            Some((Family::V4, span)) => v4.push(span),
            Some((Family::V6, span)) => v6.push(span),
            None => {}
        }
    }
    let ipv6_allowed = !v6.is_empty();
    let fixed = |text: &str| parse_entry(text).map(|(_, span)| span);
    v4.extend(fixed(LOOPBACK_V4));
    v6.extend(fixed(LOOPBACK_V6));
    let mut v6_for_icmp = v6.clone();
    if ipv6_allowed {
        v6_for_icmp.extend(fixed(LINK_LOCAL_V6));
        v6_for_icmp.extend(fixed(MULTICAST_V6));
    }
    let render = |spans: &[Span], family: Family| -> Vec<String> {
        complement(spans, family)
            .into_iter()
            .map(|s| format_span(family, s))
            .collect()
    };
    Blocked {
        v4: render(&v4, Family::V4),
        v6: render(&v6, Family::V6),
        v6_icmp: render(&v6_for_icmp, Family::V6),
        ipv6_allowed,
    }
}

/// All ports except the listed ones, as ranges (`0-52`, `54-65535`).
/// With no exceptions the result is empty, which means "any port".
pub fn ports_except(exceptions: &[u16]) -> Vec<String> {
    if exceptions.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<u32> = exceptions.iter().map(|p| u32::from(*p)).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    let mut next = 0u32;
    for port in sorted {
        if port > next {
            out.push(if port - 1 == next {
                next.to_string()
            } else {
                format!("{next}-{}", port - 1)
            });
        }
        next = port + 1;
    }
    if next <= 65535 {
        out.push(if next == 65535 {
            next.to_string()
        } else {
            format!("{next}-65535")
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(text: &str) -> u128 {
        u128::from(u32::from(text.parse::<Ipv4Addr>().expect("ipv4")))
    }

    fn v6(text: &str) -> u128 {
        u128::from(text.parse::<Ipv6Addr>().expect("ipv6"))
    }

    fn spans(entries: &[&str]) -> Vec<Span> {
        entries.iter().map(|e| parse_entry(e).expect("entry").1).collect()
    }

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|s| s.to_string()).collect()
    }

    /// Checks a complement the slow way: every boundary address must be on
    /// the correct side, and the ranges must be sorted, disjoint, and not touching.
    fn check(allowed: &[Span], family: Family) -> Vec<Span> {
        let blocked = complement(allowed, family);
        for pair in blocked.windows(2) {
            assert!(
                pair[0].end + 1 < pair[1].start,
                "ranges must be sorted with a gap between them"
            );
        }
        let is_allowed = |a: u128| allowed.iter().any(|s| s.start <= a && a <= s.end);
        let is_blocked = |a: u128| blocked.iter().any(|s| s.start <= a && a <= s.end);
        let mut probes = vec![0, 1, family.max(), family.max() - 1];
        for s in allowed.iter().chain(blocked.iter()) {
            for p in [s.start.checked_sub(1), Some(s.start), Some(s.end), s.end.checked_add(1)]
                .into_iter()
                .flatten()
            {
                if p <= family.max() {
                    probes.push(p);
                }
            }
        }
        for p in probes {
            assert_ne!(
                is_allowed(p),
                is_blocked(p),
                "address {p} must be exactly one of allowed and blocked"
            );
        }
        blocked
    }

    #[test]
    fn prefixes_become_ranges() {
        assert_eq!(
            parse_entry("10.0.0.0/8"),
            Some((
                Family::V4,
                Span {
                    start: v4("10.0.0.0"),
                    end: v4("10.255.255.255")
                }
            ))
        );
        // Host bits in a prefix are ignored.
        assert_eq!(parse_entry("10.1.2.3/8"), parse_entry("10.0.0.0/8"));
        assert_eq!(
            parse_entry("192.168.1.7"),
            Some((Family::V4, Span::single(v4("192.168.1.7"))))
        );
        assert_eq!(parse_entry("192.168.1.7/32"), parse_entry("192.168.1.7"));
        assert_eq!(
            parse_entry("0.0.0.0/0"),
            Some((
                Family::V4,
                Span {
                    start: 0,
                    end: u128::from(u32::MAX)
                }
            ))
        );
        assert_eq!(
            parse_entry("::/0"),
            Some((
                Family::V6,
                Span {
                    start: 0,
                    end: u128::MAX
                }
            ))
        );
        assert_eq!(
            parse_entry("2001:db8::/32"),
            Some((
                Family::V6,
                Span {
                    start: v6("2001:db8::"),
                    end: v6("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")
                }
            ))
        );
        assert_eq!(parse_entry("::1/128"), Some((Family::V6, Span::single(1))));
        for bad in [
            "",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/8/8",
            "host.example",
            "10.0.0/8",
        ] {
            assert_eq!(parse_entry(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn overlapping_and_adjacent_ranges_merge() {
        let merged = merge(spans(&[
            "10.0.1.0/24",
            "10.0.0.0/24",
            "10.0.0.128/25",
            "10.0.2.5",
            "10.0.2.6",
            "192.168.0.0/16",
        ]));
        assert_eq!(
            merged,
            vec![
                Span {
                    start: v4("10.0.0.0"),
                    end: v4("10.0.1.255")
                },
                Span {
                    start: v4("10.0.2.5"),
                    end: v4("10.0.2.6")
                },
                Span {
                    start: v4("192.168.0.0"),
                    end: v4("192.168.255.255")
                },
            ]
        );
        // A range inside another disappears; identical ranges collapse.
        assert_eq!(merge(spans(&["10.0.0.0/8", "10.20.30.40", "10.0.0.0/8"])).len(), 1);
        // Nothing overflows at the top of the address space.
        assert_eq!(
            merge(vec![
                Span {
                    start: u128::MAX - 1,
                    end: u128::MAX
                },
                Span::single(u128::MAX)
            ])
            .len(),
            1
        );
        assert!(merge(Vec::new()).is_empty());
    }

    #[test]
    fn complement_of_a_single_host() {
        let blocked = check(&spans(&["203.0.113.10"]), Family::V4);
        assert_eq!(
            blocked,
            vec![
                Span {
                    start: 0,
                    end: v4("203.0.113.9")
                },
                Span {
                    start: v4("203.0.113.11"),
                    end: v4("255.255.255.255")
                },
            ]
        );
    }

    #[test]
    fn complement_handles_the_edges_of_the_address_space() {
        assert_eq!(
            check(&[], Family::V4),
            vec![Span {
                start: 0,
                end: u128::from(u32::MAX)
            }]
        );
        assert_eq!(
            check(&[], Family::V6),
            vec![Span {
                start: 0,
                end: u128::MAX
            }]
        );
        assert!(check(&spans(&["0.0.0.0/0"]), Family::V4).is_empty());
        assert!(check(&spans(&["::/0"]), Family::V6).is_empty());
        // Allowed ranges at the very bottom and the very top.
        assert_eq!(
            check(&spans(&["0.0.0.0"]), Family::V4),
            vec![Span {
                start: 1,
                end: u128::from(u32::MAX)
            }]
        );
        assert_eq!(
            check(&spans(&["255.255.255.255"]), Family::V4),
            vec![Span {
                start: 0,
                end: u128::from(u32::MAX) - 1
            }]
        );
        assert_eq!(
            check(&spans(&["0.0.0.0/1", "128.0.0.0/1"]), Family::V4),
            Vec::<Span>::new(),
            "two halves that touch cover everything"
        );
        assert_eq!(
            check(&spans(&["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]), Family::V6).len(),
            1
        );
        assert_eq!(
            check(&spans(&["::"]), Family::V6),
            vec![Span {
                start: 1,
                end: u128::MAX
            }]
        );
    }

    #[test]
    fn complement_of_a_mixed_list() {
        let allowed = spans(&[
            "10.0.0.0/8",
            "10.1.0.0/16",
            "11.0.0.0/8",
            "192.168.100.84",
            "192.168.100.85",
            "172.16.0.0/12",
        ]);
        let blocked = check(&allowed, Family::V4);
        assert_eq!(
            blocked,
            vec![
                Span {
                    start: 0,
                    end: v4("9.255.255.255")
                },
                Span {
                    start: v4("12.0.0.0"),
                    end: v4("172.15.255.255")
                },
                Span {
                    start: v4("172.32.0.0"),
                    end: v4("192.168.100.83")
                },
                Span {
                    start: v4("192.168.100.86"),
                    end: v4("255.255.255.255")
                },
            ]
        );
        let allowed6 = spans(&["2001:db8::10", "2001:db8:1::/48", "fd00::/8"]);
        assert_eq!(check(&allowed6, Family::V6).len(), 4);
    }

    #[test]
    fn many_scattered_hosts() {
        let allowed: Vec<Span> = (0..500u128).map(|i| Span::single(v4("10.0.0.0") + i * 7)).collect();
        let blocked = check(&allowed, Family::V4);
        assert_eq!(blocked.len(), 501);
    }

    #[test]
    fn spans_are_written_the_way_the_firewall_reads_them() {
        assert_eq!(
            format_span(
                Family::V4,
                Span {
                    start: 0,
                    end: v4("9.255.255.255")
                }
            ),
            "0.0.0.0-9.255.255.255"
        );
        assert_eq!(format_span(Family::V4, Span::single(v4("10.0.0.5"))), "10.0.0.5");
        assert_eq!(
            format_span(
                Family::V6,
                Span {
                    start: 2,
                    end: v6("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
                }
            ),
            "::2-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        );
        assert_eq!(format_span(Family::V6, Span::single(0)), "::");
    }

    #[test]
    fn blocked_ranges_for_an_ipv4_only_server() {
        let b = blocked_ranges(&list(&["192.168.100.84"]));
        assert_eq!(
            b.v4,
            vec![
                "0.0.0.0-126.255.255.255",
                "128.0.0.0-192.168.100.83",
                "192.168.100.85-255.255.255.255"
            ],
            "everything except loopback and the server"
        );
        // No IPv6 address is allowed: all of IPv6 is blocked except loopback,
        // including link-local, for ICMPv6 as well.
        assert!(!b.ipv6_allowed);
        assert_eq!(b.v6, vec!["::", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
        assert_eq!(b.v6_icmp, b.v6);
    }

    #[test]
    fn neighbor_discovery_stays_open_when_ipv6_is_allowed() {
        let b = blocked_ranges(&list(&["203.0.113.10", "2001:db8::10"]));
        assert!(b.ipv6_allowed);
        assert_eq!(
            b.v6,
            vec![
                "::",
                "::2-2001:db8::f",
                "2001:db8::11-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            ]
        );
        assert_eq!(
            b.v6_icmp,
            vec![
                "::",
                "::2-2001:db8::f",
                "2001:db8::11-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fec0::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ],
            "link-local (fe80::/10) and multicast (ff00::/8) are not blocked for ICMPv6"
        );
    }

    #[test]
    fn loopback_is_never_blocked() {
        for allowed in [
            list(&[]),
            list(&["10.0.0.0/8"]),
            list(&["126.0.0.0/7"]),
            list(&["::/1"]),
        ] {
            let b = blocked_ranges(&allowed);
            let hits = |ranges: &[String], family: Family, address: u128| {
                ranges.iter().any(|r| {
                    let (start, end) = r.split_once('-').unwrap_or((r, r));
                    let parse = |t: &str| parse_entry(t).expect("address").1.start;
                    let _ = family;
                    parse(start) <= address && address <= parse(end)
                })
            };
            for address in ["127.0.0.1", "127.255.255.255", "127.0.0.0"] {
                assert!(!hits(&b.v4, Family::V4, v4(address)), "{address} with {allowed:?}");
            }
            assert!(!hits(&b.v6, Family::V6, 1), "::1 with {allowed:?}");
            assert!(!hits(&b.v6_icmp, Family::V6, 1));
        }
    }

    #[test]
    fn allowing_everything_blocks_nothing() {
        let b = blocked_ranges(&list(&["0.0.0.0/0", "::/0"]));
        assert!(b.v4.is_empty() && b.v6.is_empty() && b.v6_icmp.is_empty());
    }

    #[test]
    fn entries_that_are_not_addresses_are_ignored() {
        let b = blocked_ranges(&list(&["dc01.corp.local", "10.0.0.0/99", "10.0.0.1"]));
        assert_eq!(b.v4.len(), 3);
    }

    #[test]
    fn port_lists() {
        assert!(ports_except(&[]).is_empty());
        assert_eq!(ports_except(&[53]), vec!["0-52", "54-65535"]);
        assert_eq!(ports_except(&[67, 53]), vec!["0-52", "54-66", "68-65535"]);
        assert_eq!(ports_except(&[53, 53]), vec!["0-52", "54-65535"]);
        assert_eq!(ports_except(&[0]), vec!["1-65535"]);
        assert_eq!(ports_except(&[65535]), vec!["0-65534"]);
        assert_eq!(ports_except(&[1]), vec!["0", "2-65535"]);
        assert_eq!(ports_except(&[65534]), vec!["0-65533", "65535"]);
        assert_eq!(ports_except(&[546, 547]), vec!["0-545", "548-65535"]);
    }
}
