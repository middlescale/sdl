use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::core::PeerInfo;
use crate::DnsProfile;

const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_SOA: u16 = 6;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_SVCB: u16 = 64;
const DNS_TYPE_HTTPS: u16 = 65;
const LOCAL_DNS_NODATA_TTL_SECS: u32 = 30;

pub(crate) enum LocalDnsResolution {
    Answered(Vec<u8>),
    Miss,
    Unsupported,
}

struct ParsedDnsQuery {
    name: String,
    qtype: u16,
    question_end: usize,
}

pub(crate) fn resolve_local_query(
    payload: &[u8],
    profile: Option<&DnsProfile>,
    devices: &HashMap<Ipv4Addr, PeerInfo>,
    self_peer: Option<(&str, Ipv4Addr)>,
) -> LocalDnsResolution {
    let Some(profile) = profile else {
        return LocalDnsResolution::Unsupported;
    };
    let Some(query) = parse_dns_query(payload) else {
        return LocalDnsResolution::Unsupported;
    };
    match query.qtype {
        DNS_TYPE_A => match resolve_forward(&query.name, profile, devices, self_peer) {
            Some(ip) => {
                LocalDnsResolution::Answered(build_a_response(payload, query.question_end, ip))
            }
            None => LocalDnsResolution::Miss,
        },
        DNS_TYPE_PTR => match resolve_reverse(&query.name, profile, devices, self_peer) {
            Some(name) => {
                LocalDnsResolution::Answered(build_ptr_response(payload, query.question_end, &name))
            }
            None => LocalDnsResolution::Miss,
        },
        // Known overlay peers under peer_name_domain only have IPv4 A records.
        // Answer AAAA/SVCB/HTTPS queries locally with RFC 2308 authoritative
        // NOERROR + SOA (NODATA) so dual-stack resolvers do not stall waiting on
        // Control DNS proxy or wake Dormant Control sessions. Other types (e.g.
        // ANY, TXT, SOA) keep upstream fallback behavior.
        DNS_TYPE_AAAA | DNS_TYPE_SVCB | DNS_TYPE_HTTPS => {
            match resolve_forward(&query.name, profile, devices, self_peer) {
                Some(_) => LocalDnsResolution::Answered(build_nodata_response(
                    payload,
                    query.question_end,
                    profile,
                )),
                None => LocalDnsResolution::Unsupported,
            }
        }
        _ => LocalDnsResolution::Unsupported,
    }
}

#[cfg(test)]
fn best_match_domain(name: &str, profile: &DnsProfile) -> Option<String> {
    let name = normalize_name(name)?;
    profile
        .match_domains
        .iter()
        .filter_map(|domain| {
            let domain = normalize_domain(domain)?;
            if name == domain || name.ends_with(&format!(".{domain}")) {
                Some(domain)
            } else {
                None
            }
        })
        .max_by_key(|domain| domain.len())
}

fn parse_dns_query(payload: &[u8]) -> Option<ParsedDnsQuery> {
    if payload.len() < 12 {
        return None;
    }
    let qd_count = u16::from_be_bytes([payload[4], payload[5]]);
    if qd_count != 1 {
        return None;
    }

    let mut pos = 12usize;
    let mut name = String::new();
    loop {
        if pos >= payload.len() {
            return None;
        }
        let len = payload[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) != 0 || pos + 1 + len > payload.len() {
            return None;
        }
        let label = std::str::from_utf8(&payload[pos + 1..pos + 1 + len]).ok()?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        pos += 1 + len;
    }
    if pos + 4 > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    let qclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
    if qclass != DNS_CLASS_IN {
        return None;
    }
    Some(ParsedDnsQuery {
        name,
        qtype,
        question_end: pos + 4,
    })
}

fn resolve_forward(
    name: &str,
    profile: &DnsProfile,
    devices: &HashMap<Ipv4Addr, PeerInfo>,
    self_peer: Option<(&str, Ipv4Addr)>,
) -> Option<Ipv4Addr> {
    let name = normalize_name(name)?;
    // match_domains selects where a DNS query is routed. It must not create
    // peer-name aliases: a broad route such as ms.net must not make
    // node.ms.net resolve as node.default.ms.net.
    let peer_name_domain = canonical_peer_name_domain(profile)?;
    if name == peer_name_domain {
        return None;
    }
    let host = name.strip_suffix(&peer_name_domain)?.strip_suffix('.')?;
    if let Some((self_name, self_ip)) = self_peer {
        if !self_ip.is_unspecified() && normalize_name(self_name).as_deref() == Some(host) {
            return Some(self_ip);
        }
    }
    devices
        .values()
        .find(|device| normalize_name(&device.name).as_deref() == Some(host))
        .map(|device| device.virtual_ip)
}

fn resolve_reverse(
    name: &str,
    profile: &DnsProfile,
    devices: &HashMap<Ipv4Addr, PeerInfo>,
    self_peer: Option<(&str, Ipv4Addr)>,
) -> Option<String> {
    let ip = parse_ptr_name(name)?;
    let suffix = canonical_ptr_suffix(profile)?;
    if let Some((self_name, self_ip)) = self_peer {
        if !self_ip.is_unspecified() && self_ip == ip {
            let host = normalize_name(self_name)?;
            return Some(format!("{host}.{suffix}"));
        }
    }
    let device = devices.get(&ip)?;
    let host = normalize_name(&device.name)?;
    Some(format!("{host}.{suffix}"))
}

fn canonical_ptr_suffix(profile: &DnsProfile) -> Option<String> {
    canonical_peer_name_domain(profile)
}

fn canonical_peer_name_domain(profile: &DnsProfile) -> Option<String> {
    normalize_domain(&profile.peer_name_domain)
}

fn parse_ptr_name(name: &str) -> Option<Ipv4Addr> {
    let name = normalize_name(name)?;
    let suffix = ".in-addr.arpa";
    let head = name.strip_suffix(suffix)?;
    let mut parts = head.split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(d, c, b, a))
}

fn normalize_name(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.').to_lowercase();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn normalize_domain(value: &str) -> Option<String> {
    let value = value.trim().trim_start_matches('~');
    normalize_name(value)
}

fn build_a_response(query: &[u8], question_end: usize, ip: Ipv4Addr) -> Vec<u8> {
    build_response(query, question_end, DNS_TYPE_A, &ip.octets())
}

fn build_ptr_response(query: &[u8], question_end: usize, name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    encode_dns_name(name, &mut encoded);
    build_response(query, question_end, DNS_TYPE_PTR, &encoded)
}

fn build_nodata_response(query: &[u8], question_end: usize, profile: &DnsProfile) -> Vec<u8> {
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let rd = query_flags & 0x0100;
    let opcode = query_flags & 0x7800;
    let resp_flags = 0x8480 | opcode | rd;

    let mut resp = Vec::with_capacity(question_end + 96);
    resp.extend_from_slice(&query[..question_end]);
    resp[2] = (resp_flags >> 8) as u8;
    resp[3] = (resp_flags & 0xFF) as u8;
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;

    if let Some(zone) = canonical_peer_name_domain(profile) {
        let mut soa_rdata = Vec::with_capacity(zone.len() * 2 + 40);
        encode_dns_name(&format!("ns.{zone}"), &mut soa_rdata);
        encode_dns_name(&format!("hostmaster.{zone}"), &mut soa_rdata);
        soa_rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
        soa_rdata.extend_from_slice(&300u32.to_be_bytes()); // refresh
        soa_rdata.extend_from_slice(&60u32.to_be_bytes()); // retry
        soa_rdata.extend_from_slice(&3600u32.to_be_bytes()); // expire
        soa_rdata.extend_from_slice(&LOCAL_DNS_NODATA_TTL_SECS.to_be_bytes()); // minimum (RFC 2308 negative TTL)

        resp[9] = 1; // NSCOUNT = 1
        encode_dns_name(&zone, &mut resp);
        resp.extend_from_slice(&DNS_TYPE_SOA.to_be_bytes());
        resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&LOCAL_DNS_NODATA_TTL_SECS.to_be_bytes());
        resp.extend_from_slice(&(soa_rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&soa_rdata);
    }
    resp
}

fn build_response(query: &[u8], question_end: usize, qtype: u16, rdata: &[u8]) -> Vec<u8> {
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let rd = query_flags & 0x0100;
    let opcode = query_flags & 0x7800;
    let resp_flags = 0x8480 | opcode | rd;

    let mut resp = Vec::with_capacity(question_end + 12 + rdata.len());
    resp.extend_from_slice(&query[..question_end]);
    resp[2] = (resp_flags >> 8) as u8;
    resp[3] = (resp_flags & 0xFF) as u8;
    resp[6] = 0;
    resp[7] = 1;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&qtype.to_be_bytes());
    resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(rdata);
    resp
}

fn encode_dns_name(name: &str, out: &mut Vec<u8>) {
    for label in name.split('.').filter(|label| !label.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(peer_name_domain: &str, domains: &[&str]) -> DnsProfile {
        DnsProfile {
            servers: vec!["10.26.0.53".into()],
            match_domains: domains.iter().map(|item| item.to_string()).collect(),
            peer_name_domain: peer_name_domain.into(),
        }
    }

    fn devices() -> HashMap<Ipv4Addr, PeerInfo> {
        let mut out = HashMap::new();
        out.insert(
            Ipv4Addr::new(10, 26, 0, 3),
            PeerInfo::new(
                Ipv4Addr::new(10, 26, 0, 3),
                "node-a".into(),
                0,
                "dev-a".into(),
                vec![],
                vec![],
                crate::proto::message::ChannelMode::CHANNEL_MODE_AUTO,
                false,
                false,
                false,
            ),
        );
        out
    }

    fn query_with_type(name: &[u8], qtype: u16) -> Vec<u8> {
        let mut payload = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(name);
        payload.extend_from_slice(&qtype.to_be_bytes());
        payload.extend_from_slice(&[0, 1]);
        payload
    }

    fn a_query(name: &[u8]) -> Vec<u8> {
        query_with_type(name, DNS_TYPE_A)
    }

    #[test]
    fn longest_suffix_wins() {
        let profile = profile("sales.ms.net", &["ms.net", "sales.ms.net"]);
        assert_eq!(
            best_match_domain("node-a.sales.ms.net", &profile).as_deref(),
            Some("sales.ms.net")
        );
    }

    #[test]
    fn resolves_a_from_full_name() {
        let query = a_query(&[
            6, b'n', b'o', b'd', b'e', b'-', b'a', 5, b's', b'a', b'l', b'e', b's', 2, b'm', b's',
            3, b'n', b'e', b't', 0,
        ]);
        match resolve_local_query(
            &query,
            Some(&profile("sales.ms.net", &["ms.net", "sales.ms.net"])),
            &devices(),
            None,
        ) {
            LocalDnsResolution::Answered(resp) => {
                assert_eq!(&resp[resp.len() - 4..], &[10, 26, 0, 3]);
            }
            _ => panic!("expected local answer"),
        }
    }

    #[test]
    fn short_name_falls_back() {
        let query = a_query(&[6, b'n', b'o', b'd', b'e', b'-', b'a', 0]);
        assert!(matches!(
            resolve_local_query(
                &query,
                Some(&profile("sales.ms.net", &["sales.ms.net"])),
                &devices(),
                None,
            ),
            LocalDnsResolution::Miss
        ));
    }

    #[test]
    fn misses_on_unknown_local_name() {
        let query = a_query(&[
            7, b'm', b'i', b's', b's', b'i', b'n', b'g', 5, b's', b'a', b'l', b'e', b's', 2, b'm',
            b's', 3, b'n', b'e', b't', 0,
        ]);
        assert!(matches!(
            resolve_local_query(
                &query,
                Some(&profile("sales.ms.net", &["sales.ms.net"])),
                &devices(),
                None,
            ),
            LocalDnsResolution::Miss
        ));
    }

    #[test]
    fn answers_nodata_locally_for_known_peer_non_a_queries() {
        let name = &[
            6, b'n', b'o', b'd', b'e', b'-', b'a', 5, b's', b'a', b'l', b'e', b's', 2, b'm', b's',
            3, b'n', b'e', b't', 0,
        ];
        // AAAA (28), SVCB (64), HTTPS (65) for a known local peer all get NOERROR + 0 answers
        // plus an RFC 2308 Authority-section SOA record with 30s negative cache TTL.
        for qtype in [DNS_TYPE_AAAA, DNS_TYPE_SVCB, DNS_TYPE_HTTPS] {
            let mut query = query_with_type(name, qtype);
            // Append a dummy EDNS0 OPT record (ARCOUNT=1) to verify it is stripped cleanly.
            query[11] = 1;
            let question_end = query.len();
            query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
            match resolve_local_query(
                &query,
                Some(&profile("sales.ms.net", &["sales.ms.net"])),
                &devices(),
                None,
            ) {
                LocalDnsResolution::Answered(resp) => {
                    // QR=1, AA=1, RD=1, RA=1, RCODE=0 (NOERROR)
                    assert_eq!(&resp[0..2], &[0x12, 0x34]);
                    assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0x8580);
                    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=1 (SOA), ARCOUNT=0
                    assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
                    assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
                    assert_eq!(u16::from_be_bytes([resp[8], resp[9]]), 1);
                    assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0);

                    // Parse Authority SOA RR after question_end.
                    let mut pos = question_end;
                    let zone_wire = [5, b's', b'a', b'l', b'e', b's', 2, b'm', b's', 3, b'n', b'e', b't', 0];
                    assert_eq!(&resp[pos..pos + zone_wire.len()], &zone_wire);
                    pos += zone_wire.len();
                    assert_eq!(u16::from_be_bytes([resp[pos], resp[pos + 1]]), DNS_TYPE_SOA);
                    assert_eq!(u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]), DNS_CLASS_IN);
                    assert_eq!(
                        u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]),
                        LOCAL_DNS_NODATA_TTL_SECS
                    );
                    let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
                    pos += 10;
                    assert_eq!(pos + rdlen, resp.len());
                    // Last 4 bytes of SOA RDATA are MINIMUM (negative cache TTL = 30s).
                    let min_offset = resp.len() - 4;
                    assert_eq!(
                        u32::from_be_bytes([
                            resp[min_offset],
                            resp[min_offset + 1],
                            resp[min_offset + 2],
                            resp[min_offset + 3],
                        ]),
                        LOCAL_DNS_NODATA_TTL_SECS
                    );
                }
                _ => panic!("expected local NODATA answer for qtype={qtype}"),
            }
        }
    }

    #[test]
    fn falls_back_for_unsupported_types_including_any_txt_unknown_and_apex() {
        let known = &[
            6, b'n', b'o', b'd', b'e', b'-', b'a', 5, b's', b'a', b'l', b'e', b's', 2, b'm', b's',
            3, b'n', b'e', b't', 0,
        ];
        // ANY (255), TXT (16), SOA (6) for a known peer must NOT return empty NODATA.
        for qtype in [255u16, 16, DNS_TYPE_SOA] {
            let query = query_with_type(known, qtype);
            assert!(
                matches!(
                    resolve_local_query(
                        &query,
                        Some(&profile("sales.ms.net", &["sales.ms.net"])),
                        &devices(),
                        None,
                    ),
                    LocalDnsResolution::Unsupported
                ),
                "qtype={qtype} must fall back instead of returning NODATA"
            );
        }

        let unknown = query_with_type(
            &[
                7, b'm', b'i', b's', b's', b'i', b'n', b'g', 5, b's', b'a', b'l', b'e', b's', 2,
                b'm', b's', 3, b'n', b'e', b't', 0,
            ],
            DNS_TYPE_AAAA,
        );
        assert!(matches!(
            resolve_local_query(
                &unknown,
                Some(&profile("sales.ms.net", &["sales.ms.net"])),
                &devices(),
                None,
            ),
            LocalDnsResolution::Unsupported
        ));

        let apex_soa = query_with_type(
            &[5, b's', b'a', b'l', b'e', b's', 2, b'm', b's', 3, b'n', b'e', b't', 0],
            DNS_TYPE_SOA,
        );
        assert!(matches!(
            resolve_local_query(
                &apex_soa,
                Some(&profile("sales.ms.net", &["sales.ms.net"])),
                &devices(),
                None,
            ),
            LocalDnsResolution::Unsupported
        ));
    }

    #[test]
    fn resolves_self_peer_a_aaaa_and_ptr_locally() {
        let self_peer = Some(("desktop-linux", Ipv4Addr::new(10, 26, 0, 9)));
        let prof = profile("sales.ms.net", &["sales.ms.net"]);
        let self_name = &[
            13, b'd', b'e', b's', b'k', b't', b'o', b'p', b'-', b'l', b'i', b'n', b'u', b'x', 5,
            b's', b'a', b'l', b'e', b's', 2, b'm', b's', 3, b'n', b'e', b't', 0,
        ];

        match resolve_local_query(&a_query(self_name), Some(&prof), &devices(), self_peer) {
            LocalDnsResolution::Answered(resp) => {
                assert_eq!(&resp[resp.len() - 4..], &[10, 26, 0, 9]);
            }
            _ => panic!("expected local A answer for self"),
        }

        match resolve_local_query(
            &query_with_type(self_name, 28),
            Some(&prof),
            &devices(),
            self_peer,
        ) {
            LocalDnsResolution::Answered(resp) => {
                assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
                assert_eq!(resp[3] & 0x0F, 0);
            }
            _ => panic!("expected local NODATA AAAA answer for self"),
        }

        let ptr = query_with_type(
            &[
                1, b'9', 1, b'0', 2, b'2', b'6', 2, b'1', b'0', 7, b'i', b'n', b'-', b'a', b'd',
                b'd', b'r', 4, b'a', b'r', b'p', b'a', 0,
            ],
            DNS_TYPE_PTR,
        );
        match resolve_local_query(&ptr, Some(&prof), &devices(), self_peer) {
            LocalDnsResolution::Answered(resp) => {
                assert!(resp.ends_with(self_name));
            }
            _ => panic!("expected local PTR answer for self"),
        }
    }

    #[test]
    fn resolves_ptr_locally() {
        let mut query = a_query(&[
            1, b'3', 1, b'0', 2, b'2', b'6', 2, b'1', b'0', 7, b'i', b'n', b'-', b'a', b'd', b'd',
            b'r', 4, b'a', b'r', b'p', b'a', 0,
        ]);
        let len = query.len();
        query[len - 4] = 0;
        query[len - 3] = 12;
        match resolve_local_query(
            &query,
            Some(&profile("sales.ms.net", &["ms.net", "sales.ms.net"])),
            &devices(),
            None,
        ) {
            LocalDnsResolution::Answered(resp) => {
                assert!(resp.ends_with(&[
                    6, b'n', b'o', b'd', b'e', b'-', b'a', 5, b's', b'a', b'l', b'e', b's', 2,
                    b'm', b's', 3, b'n', b'e', b't', 0,
                ]));
            }
            _ => panic!("expected ptr answer"),
        }
    }

    #[test]
    fn broad_match_domain_does_not_alias_peer_name() {
        let query = a_query(&[
            6, b'n', b'o', b'd', b'e', b'-', b'a', 2, b'm', b's', 3, b'n', b'e', b't', 0,
        ]);
        assert!(matches!(
            resolve_local_query(
                &query,
                Some(&profile("sales.ms.net", &["ms.net", "sales.ms.net"])),
                &devices(),
                None,
            ),
            LocalDnsResolution::Miss
        ));
    }

    #[test]
    fn legacy_profile_without_canonical_peer_domain_skips_local_answer() {
        let query = a_query(&[
            6, b'n', b'o', b'd', b'e', b'-', b'a', 5, b's', b'a', b'l', b'e', b's', 2, b'm', b's',
            3, b'n', b'e', b't', 0,
        ]);
        assert!(matches!(
            resolve_local_query(&query, Some(&profile("", &["sales.ms.net"])), &devices(), None),
            LocalDnsResolution::Miss
        ));
    }
}
