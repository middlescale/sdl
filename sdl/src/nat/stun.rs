use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::nat::punch::NatType;
use crate::transport::socket::{bind_udp, LocalInterface};
use rand::RngCore;
use std::net::UdpSocket;
use stun_format::Attr;

const STUN_PROBE_ATTEMPTS: usize = 2;
const STUN_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);
const STUN_MIN_TARGETS_FOR_CONE: usize = 2;
const STUN_MAX_SAMPLES_PER_ROUND: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunNatProbe {
    pub nat_type: Option<NatType>,
    pub public_ips: Vec<Ipv4Addr>,
    pub port_range: u16,
}

pub fn stun_test_nat(
    stun_servers: Vec<String>,
    default_interface: &LocalInterface,
) -> anyhow::Result<StunNatProbe> {
    let targets = resolve_ipv4_targets(&stun_servers);
    if targets.is_empty() {
        return Ok(StunNatProbe {
            nat_type: None,
            public_ips: Vec::new(),
            port_range: 0,
        });
    }

    let mut best = StunNatProbe {
        nat_type: None,
        public_ips: Vec::new(),
        port_range: 0,
    };
    let mut public_ips = HashSet::new();

    for round in 0..2 {
        match stun_test_nat0(&targets, default_interface) {
            Ok(probe) => {
                for ip in &probe.public_ips {
                    public_ips.insert(*ip);
                }
                if best.port_range < probe.port_range {
                    best.port_range = probe.port_range;
                }
                if let Some(detected) = probe.nat_type {
                    best.nat_type = Some(detected);
                    // One conclusive round on a single local socket is sufficient
                    // to classify EIM (Cone) vs address/port-dependent (Symmetric).
                    break;
                }
            }
            Err(e) => {
                log::warn!("stun_test_nat round {} error: {:?}", round + 1, e);
            }
        }
    }

    best.public_ips = public_ips.into_iter().collect();
    Ok(best)
}

fn resolve_ipv4_targets(stun_servers: &[String]) -> Vec<SocketAddr> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    for server in stun_servers {
        match server.to_socket_addrs() {
            Ok(addrs) => {
                for addr in addrs {
                    if addr.is_ipv4() && seen.insert(addr) {
                        targets.push(addr);
                    }
                }
            }
            Err(e) => {
                log::warn!("stun resolve {} error {:?}", server, e);
            }
        }
    }
    targets
}

pub fn stun_test_nat0(
    targets: &[SocketAddr],
    default_interface: &LocalInterface,
) -> anyhow::Result<StunNatProbe> {
    let udp = bind_udp("0.0.0.0:0".parse().unwrap(), default_interface)?;
    udp.set_nonblocking(false)?;
    let udp: UdpSocket = udp.into();
    Ok(probe_nat_mapping_on_socket(&udp, targets))
}

fn probe_nat_mapping_on_socket(udp: &UdpSocket, targets: &[SocketAddr]) -> StunNatProbe {
    let mut queue: VecDeque<SocketAddr> = targets
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv4)
        .collect();
    let mut probed_targets = HashSet::new();
    let mut samples: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    let mut mapped_addrs = HashSet::new();

    while let Some(target) = queue.pop_front() {
        if !target.is_ipv4() || !probed_targets.insert(target) {
            continue;
        }
        match query_stun_target(udp, target) {
            Ok((mapped_addr, alt_addr)) => {
                if mapped_addr.is_ipv4() {
                    samples.push((target, mapped_addr));
                    mapped_addrs.insert(mapped_addr);
                }
                if let Some(other) = alt_addr {
                    if other.is_ipv4() && !probed_targets.contains(&other) {
                        queue.push_front(other);
                    }
                }
                log::info!(
                    "stun {} mapped_addr {:?} alt_addr {:?}",
                    target,
                    mapped_addr,
                    alt_addr,
                );
                if samples.len() >= STUN_MAX_SAMPLES_PER_ROUND {
                    break;
                }
            }
            Err(e) => {
                log::warn!("stun {} error {:?}", target, e);
            }
        }
    }

    classify_nat_mapping(&samples)
}

fn classify_nat_mapping(samples: &[(SocketAddr, SocketAddr)]) -> StunNatProbe {
    let mut distinct_targets = HashSet::new();
    let mut mapped_addrs = HashSet::new();
    let mut public_ips = Vec::new();
    let mut min_port = u16::MAX;
    let mut max_port = 0u16;

    for &(target, mapped) in samples {
        if !target.is_ipv4() {
            continue;
        }
        let SocketAddr::V4(mapped_v4) = mapped else {
            continue;
        };
        if !distinct_targets.insert(target) {
            continue;
        }
        mapped_addrs.insert(mapped);
        if !public_ips.contains(mapped_v4.ip()) {
            public_ips.push(*mapped_v4.ip());
        }
        min_port = min_port.min(mapped_v4.port());
        max_port = max_port.max(mapped_v4.port());
    }

    let nat_type = if mapped_addrs.len() > 1 {
        Some(NatType::Symmetric)
    } else if distinct_targets.len() >= STUN_MIN_TARGETS_FOR_CONE && mapped_addrs.len() == 1 {
        Some(NatType::Cone)
    } else {
        None
    };

    let port_range = if min_port <= max_port {
        max_port - min_port
    } else {
        0
    };

    StunNatProbe {
        nat_type,
        public_ips,
        port_range,
    }
}

fn query_stun_target(
    udp: &UdpSocket,
    target: SocketAddr,
) -> io::Result<(SocketAddr, Option<SocketAddr>)> {
    for _ in 0..STUN_PROBE_ATTEMPTS {
        let tid = random_stun_tid();
        let mut req_buf = [0u8; 20];
        let mut msg = stun_format::MsgBuilder::from(req_buf.as_mut_slice());
        msg.typ(stun_format::MsgType::BindingRequest);
        msg.tid(tid);
        udp.send_to(msg.as_bytes(), target)?;

        let deadline = Instant::now() + STUN_ATTEMPT_TIMEOUT;
        let mut resp_buf = [0u8; 2048];
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            udp.set_read_timeout(Some(remaining))?;
            let (len, from) = match udp.recv_from(&mut resp_buf) {
                Ok(rs) => rs,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => return Err(e),
            };
            if from != target {
                continue;
            }
            if !looks_like_stun_response(&resp_buf[..len]) {
                continue;
            }
            let parsed = stun_format::Msg::from(&resp_buf[..len]);
            if parsed.tid() != Some(tid) {
                continue;
            }
            let mut xor_mapped = None;
            let mut mapped = None;
            let mut other_addr = None;
            let mut changed_addr = None;
            for attr in parsed.attrs_iter() {
                match attr {
                    Attr::XorMappedAddress(addr) if xor_mapped.is_none() => {
                        xor_mapped = Some(stun_addr(addr));
                    }
                    Attr::MappedAddress(addr) if mapped.is_none() => {
                        mapped = Some(stun_addr(addr));
                    }
                    Attr::OtherAddress(addr) if other_addr.is_none() => {
                        other_addr = Some(stun_addr(addr));
                    }
                    Attr::ChangedAddress(addr) if changed_addr.is_none() => {
                        changed_addr = Some(stun_addr(addr));
                    }
                    _ => {}
                }
            }
            if let Some(addr) = xor_mapped.or(mapped) {
                return Ok((addr, other_addr.or(changed_addr)));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "stun response timeout",
    ))
}

fn random_stun_tid() -> u128 {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes[4..]);
    u128::from_be_bytes(bytes)
}

fn stun_addr(addr: stun_format::SocketAddr) -> SocketAddr {
    match addr {
        stun_format::SocketAddr::V4(ip, port) => {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))
        }
        stun_format::SocketAddr::V6(ip, port) => {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), port, 0, 0))
        }
    }
}

const TAG: u128 = 1827549368 << 64;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

pub fn send_stun_request() -> (Vec<u8>, u128) {
    let mut buf = [0u8; 20];
    let mut msg = stun_format::MsgBuilder::from(buf.as_mut_slice());
    msg.typ(stun_format::MsgType::BindingRequest);
    let id = rand::thread_rng().next_u64() as u128;
    let tid = id | TAG;
    msg.tid(tid);
    (msg.as_bytes().to_vec(), tid)
}

pub fn looks_like_stun_response(buf: &[u8]) -> bool {
    buf.len() >= 20 && buf[0] == 0x01 && buf[1] == 0x01 && buf[4..8] == STUN_MAGIC_COOKIE
}

pub fn recv_stun_response(buf: &[u8]) -> Option<(u128, SocketAddr)> {
    if !looks_like_stun_response(buf) {
        return None;
    }
    let msg = stun_format::Msg::from(buf);
    let tid = msg.tid()?;
    if tid & TAG != TAG {
        return None;
    }
    let mut mapped = None;
    for x in msg.attrs_iter() {
        match x {
            Attr::XorMappedAddress(addr) => {
                return Some((tid, stun_addr(addr)));
            }
            Attr::MappedAddress(addr) if mapped.is_none() => {
                mapped = Some(stun_addr(addr));
            }
            _ => {}
        }
    }
    mapped.map(|addr| (tid, addr))
}

#[cfg(test)]
mod tests {
    use super::{
        classify_nat_mapping, probe_nat_mapping_on_socket, recv_stun_response, send_stun_request,
    };
    use crate::nat::punch::NatType;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::thread;
    use stun_format::Attr;

    fn mock_stun_server(
        mapped_addr: SocketAddrV4,
        alt_addr: Option<SocketAddrV4>,
        send_stale_tid_first: bool,
    ) -> (SocketAddr, thread::JoinHandle<()>) {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (len, from) = server.recv_from(&mut buf).unwrap();
            let req = stun_format::Msg::from(&buf[..len]);
            let tid = req.tid().unwrap();
            if send_stale_tid_first {
                let mut stale = [0u8; 64];
                let mut b = stun_format::MsgBuilder::from(stale.as_mut_slice());
                b.typ(stun_format::MsgType::BindingResponse);
                b.tid(tid ^ 1);
                b.add_attr(Attr::XorMappedAddress(stun_format::SocketAddr::V4(
                    [1, 2, 3, 4],
                    9999,
                )));
                let _ = server.send_to(b.as_bytes(), from);
            }
            let mut resp = [0u8; 64];
            let mut b = stun_format::MsgBuilder::from(resp.as_mut_slice());
            b.typ(stun_format::MsgType::BindingResponse);
            b.tid(tid);
            b.add_attr(Attr::XorMappedAddress(stun_format::SocketAddr::V4(
                mapped_addr.ip().octets(),
                mapped_addr.port(),
            )));
            if let Some(alt) = alt_addr {
                b.add_attr(Attr::OtherAddress(stun_format::SocketAddr::V4(
                    alt.ip().octets(),
                    alt.port(),
                )));
            }
            let _ = server.send_to(b.as_bytes(), from);
        });
        (addr, handle)
    }

    #[test]
    fn classify_requires_two_distinct_targets_for_cone() {
        let s1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 3478));
        let s2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(2, 2, 2, 2), 3478));
        let mapped1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 40000));
        let mapped2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 40005));

        // 0 or 1 server -> inconclusive (None), never false Cone.
        assert_eq!(classify_nat_mapping(&[]).nat_type, None);
        assert_eq!(classify_nat_mapping(&[(s1, mapped1)]).nat_type, None);
        assert_eq!(
            classify_nat_mapping(&[(s1, mapped1), (s1, mapped1)]).nat_type,
            None
        );

        // 2 distinct targets returning identical mapping -> Cone.
        let cone = classify_nat_mapping(&[(s1, mapped1), (s2, mapped1)]);
        assert_eq!(cone.nat_type, Some(NatType::Cone));
        assert_eq!(cone.port_range, 0);
        assert_eq!(cone.public_ips, vec![Ipv4Addr::new(203, 0, 113, 10)]);

        // 2 distinct targets returning different mappings -> Symmetric with port delta.
        let sym = classify_nat_mapping(&[(s1, mapped1), (s2, mapped2)]);
        assert_eq!(sym.nat_type, Some(NatType::Symmetric));
        assert_eq!(sym.port_range, 5);
    }

    #[test]
    fn probe_follows_other_address_and_ignores_mismatched_tid() {
        let mapped1 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 50000);
        let mapped2 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 50012);
        let (alt_addr, h2) = mock_stun_server(mapped2, None, false);
        let alt_v4 = match alt_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        };
        let (primary_addr, h1) = mock_stun_server(mapped1, Some(alt_v4), true);

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let probe = probe_nat_mapping_on_socket(&client, &[primary_addr]);
        h1.join().unwrap();
        h2.join().unwrap();

        assert_eq!(probe.nat_type, Some(NatType::Symmetric));
        assert_eq!(probe.port_range, 12);
        assert_eq!(probe.public_ips, vec![Ipv4Addr::new(198, 51, 100, 7)]);
    }

    #[test]
    fn send_and_recv_stun_request_roundtrip() {
        let (req, tid) = send_stun_request();
        assert_eq!(req.len(), 20);
        let mut resp = [0u8; 64];
        let mut b = stun_format::MsgBuilder::from(resp.as_mut_slice());
        b.typ(stun_format::MsgType::BindingResponse);
        b.tid(tid);
        b.add_attr(Attr::XorMappedAddress(stun_format::SocketAddr::V4(
            [198, 51, 100, 8],
            45678,
        )));
        let parsed = recv_stun_response(b.as_bytes()).unwrap();
        assert_eq!(
            parsed,
            (
                tid,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), 45678))
            )
        );
    }
}
