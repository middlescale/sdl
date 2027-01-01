use anyhow::{anyhow, Context};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_utils::atomic::AtomicCell;
use parking_lot::{Condvar, Mutex};
use rand::prelude::SliceRandom;
use rand::Rng;

use crate::transport::socket::LocalInterface;
use crate::transport::udp_channel::UdpChannel;
use crate::util::StopManager;
#[cfg(feature = "upnp")]
use crate::util::UPnP;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

pub mod punch;
pub mod punch_workers;
pub(crate) mod observed_addr;
mod stun;
pub(crate) use observed_addr::looks_like_observed_addr_response;
pub(crate) use stun::looks_like_stun_response;

use crate::nat::punch::{NatInfo, NatType, PunchModel};

const MAX_PENDING_OBSERVED_ADDR_REQUESTS: usize = 16;
const OBSERVED_ADDR_REQUEST_TTL: Duration = Duration::from_secs(5);
const OBSERVED_ADDR_AGGREGATE_WINDOW: Duration = Duration::from_millis(250);

struct PendingStunRequest {
    transaction_id: u128,
    server_addr: SocketAddr,
    underlay_generation: u64,
    expires_at: Instant,
}

struct PendingObservedAddrRequest {
    tx_id: [u8; 16],
    server_addr: SocketAddr,
    underlay_generation: u64,
    probe_batch_id: u64,
    expires_at: Instant,
}

#[derive(Default)]
struct ObservedAddrSampleState {
    generation: u64,
    batch_id: u64,
    samples: HashMap<SocketAddr, SocketAddr>, // gateway_addr -> observed_client_addr
    first_sample_at: Option<Instant>,
    dirty: bool,
}

pub fn local_ipv4_() -> io::Result<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("8.8.8.8:80")?;
    let addr = socket.local_addr()?;
    match addr.ip() {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Ok(Ipv4Addr::UNSPECIFIED),
    }
}

pub fn local_ipv4() -> Option<Ipv4Addr> {
    match local_ipv4_() {
        Ok(ipv4) => Some(ipv4),
        Err(e) => {
            log::warn!("获取ipv4失败：{:?}", e);
            None
        }
    }
}

pub fn local_ipv6_() -> io::Result<Ipv6Addr> {
    let socket = UdpSocket::bind("[::]:0")?;
    socket.connect("[2001:4860:4860:0000:0000:0000:0000:8888]:80")?;
    let addr = socket.local_addr()?;
    match addr.ip() {
        IpAddr::V4(_) => Ok(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(ip) => Ok(ip),
    }
}

pub fn local_ipv6() -> Option<Ipv6Addr> {
    match local_ipv6_() {
        Ok(ipv6) => {
            if is_ipv6_global(&ipv6) {
                return Some(ipv6);
            }
        }
        Err(e) => {
            log::warn!("获取ipv6失败：{:?}", e);
        }
    }
    None
}

pub const fn is_ipv4_global(ipv4: &Ipv4Addr) -> bool {
    !(ipv4.octets()[0] == 0 // "This network"
        || ipv4.is_private()
        || ipv4.octets()[0] == 100 && (ipv4.octets()[1] & 0b1100_0000 == 0b0100_0000)//ipv4.is_shared()
        || ipv4.is_loopback()
        || ipv4.is_link_local()
        // addresses reserved for future protocols (`192.0.0.0/24`)
        // .9 and .10 are documented as globally reachable so they're excluded
        || (
        ipv4.octets()[0] == 192 && ipv4.octets()[1] == 0 && ipv4.octets()[2] == 0
            && ipv4.octets()[3] != 9 && ipv4.octets()[3] != 10
    )
        || ipv4.is_documentation()
        || ipv4.octets()[0] == 198 && (ipv4.octets()[1] & 0xfe) == 18//ipv4.is_benchmarking()
        || ipv4.octets()[0] & 240 == 240 && !ipv4.is_broadcast()//ipv4.is_reserved()
        || ipv4.is_broadcast())
}

pub const fn is_ipv6_global(ipv6addr: &Ipv6Addr) -> bool {
    !(ipv6addr.is_unspecified()
        || ipv6addr.is_loopback()
        // IPv4-mapped Address (`::ffff:0:0/96`)
        || matches!(ipv6addr.segments(), [0, 0, 0, 0, 0, 0xffff, _, _])
        // IPv4-IPv6 Translat. (`64:ff9b:1::/48`)
        || matches!(ipv6addr.segments(), [0x64, 0xff9b, 1, _, _, _, _, _])
        // Discard-Only Address Block (`100::/64`)
        || matches!(ipv6addr.segments(), [0x100, 0, 0, 0, _, _, _, _])
        // IETF Protocol Assignments (`2001::/23`)
        || (matches!(ipv6addr.segments(), [0x2001, b, _, _, _, _, _, _] if b < 0x200)
        && !(
        // Port Control Protocol Anycast (`2001:1::1`)
        u128::from_be_bytes(ipv6addr.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0001
            // Traversal Using Relays around NAT Anycast (`2001:1::2`)
            || u128::from_be_bytes(ipv6addr.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0002
            // AMT (`2001:3::/32`)
            || matches!(ipv6addr.segments(), [0x2001, 3, _, _, _, _, _, _])
            // AS112-v6 (`2001:4:112::/48`)
            || matches!(ipv6addr.segments(), [0x2001, 4, 0x112, _, _, _, _, _])
            // ORCHIDv2 (`2001:20::/28`)
            || matches!(ipv6addr.segments(), [0x2001, b, _, _, _, _, _, _] if b >= 0x20 && b <= 0x2F)
    ))
        || (ipv6addr.segments()[0] == 0x2001) && (ipv6addr.segments()[1] == 0xdb8)//ipv6addr.is_documentation()
        || (ipv6addr.segments()[0] & 0xfe00) == 0xfc00//ipv6addr.is_unique_local()
        || (ipv6addr.segments()[0] & 0xffc0) == 0xfe80) //ipv6addr.is_unicast_link_local())
}

#[derive(Clone)]
pub struct NatTest {
    stun_server: Vec<String>,
    default_interface: LocalInterface,
    udp_channel: UdpChannel,
    info: Arc<Mutex<NatInfo>>,
    mapping_ready: Arc<Condvar>,
    mapping_changed: Arc<std::sync::atomic::AtomicBool>,
    underlay_generation: Arc<AtomicU64>,
    candidate_revision: Arc<AtomicU64>,
    time: Arc<AtomicCell<Instant>>,
    pending_stun_requests: Arc<Mutex<Vec<PendingStunRequest>>>,
    pending_observed_addr_requests: Arc<Mutex<Vec<PendingObservedAddrRequest>>>,
    observed_samples: Arc<Mutex<ObservedAddrSampleState>>,
    local_udp_ports: Vec<u16>,
    #[cfg(feature = "upnp")]
    upnp: UPnP,
    pub(crate) update_local_ipv4: bool,
}

impl NatTest {
    pub fn new(
        stun_server: Vec<String>,
        default_interface: LocalInterface,
        udp_channel: UdpChannel,
        local_ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
        local_udp_ports: Vec<u16>,
        update_local_ipv4: bool,
        punch_model: PunchModel,
    ) -> NatTest {
        let ports = vec![0; local_udp_ports.len()];
        let nat_info = NatInfo::new(
            Vec::new(),
            ports,
            Vec::new(),
            0,
            local_ipv4,
            ipv6,
            local_udp_ports.clone(),
            NatType::Cone,
            punch_model,
        );
        let info = Arc::new(Mutex::new(nat_info));
        #[cfg(feature = "upnp")]
        let upnp = UPnP::default();
        #[cfg(feature = "upnp")]
        for port in &local_udp_ports {
            upnp.add_udp_port(*port);
        }
        let instant = Instant::now();
        NatTest {
            stun_server,
            default_interface,
            udp_channel,
            info,
            mapping_ready: Arc::new(Condvar::new()),
            mapping_changed: Default::default(),
            underlay_generation: Arc::new(AtomicU64::new(1)),
            candidate_revision: Arc::new(AtomicU64::new(1)),
            time: Arc::new(AtomicCell::new(
                instant
                    .checked_sub(Duration::from_secs(100))
                    .unwrap_or(instant),
            )),
            pending_stun_requests: Arc::new(Mutex::new(Vec::with_capacity(4))),
            pending_observed_addr_requests: Arc::new(Mutex::new(Vec::with_capacity(4))),
            observed_samples: Arc::new(Mutex::new(ObservedAddrSampleState {
                generation: 1,
                ..Default::default()
            })),
            local_udp_ports,
            #[cfg(feature = "upnp")]
            upnp,
            update_local_ipv4,
        }
    }
    pub fn can_update(&self) -> bool {
        let last = self.time.load();
        last.elapsed() > Duration::from_secs(10)
            && self.time.compare_exchange(last, Instant::now()).is_ok()
    }
    pub fn start_refresh_task(&self, stop_manager: StopManager) -> anyhow::Result<()> {
        let nat_test = self.clone();
        let (stop_sender, stop_receiver) = std::sync::mpsc::channel::<()>();
        let worker = stop_manager.add_listener("natRefresh".into(), move || {
            let _ = stop_sender.send(());
        })?;
        thread::Builder::new()
            .name("natRefresh".into())
            .spawn(move || {
                refresh_nat_type0(nat_test.clone());
                loop {
                    if stop_receiver
                        .recv_timeout(Duration::from_secs(60 * 10))
                        .is_ok()
                    {
                        break;
                    }
                    refresh_nat_type0(nat_test.clone());
                }
                drop(worker);
            })?;
        Ok(())
    }

    pub fn nat_info(&self) -> NatInfo {
        self.info.lock().clone()
    }
    pub fn has_public_udp_endpoints(&self) -> bool {
        let guard = self.info.lock();
        !guard.public_udp_endpoints.is_empty()
    }
    pub fn public_addr_retry_delay(&self) -> Duration {
        let guard = self.info.lock();
        if !guard.public_udp_endpoints.is_empty() {
            if guard.nat_type == NatType::Symmetric {
                Duration::from_secs(600)
            } else {
                Duration::from_secs(19)
            }
        } else {
            Duration::from_secs(3)
        }
    }
    /// Sends Phase 3 `MOA1` `ObservedAddr` requests over the real P2P UDP
    /// listening socket (`self.udp_channel`) to up to 2 approved UDP gateways.
    /// Does NOT increment `underlay_generation` so both gateway responses share
    /// the current underlay generation and can be aggregated cleanly.
    pub fn request_observed_addr(
        &self,
        targets: &[SocketAddr],
        instance_hint: Option<[u8; 16]>,
    ) -> usize {
        let gen = self.underlay_generation();
        let now = Instant::now();
        let batch_id = {
            let mut state = self.observed_samples.lock();
            state.batch_id = state.batch_id.wrapping_add(1).max(1);
            state.batch_id
        };
        let mut sent = 0usize;
        for &target in targets.iter().take(2) {
            let mut tx_id = [0u8; 16];
            rand::thread_rng().fill(&mut tx_id);
            let req = observed_addr::encode_observed_addr_request(tx_id, instance_hint);
            self.track_pending_observed_addr_request(tx_id, target, gen, batch_id, now);
            if self.udp_channel.send_to(&req, target).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    pub fn underlay_generation(&self) -> u64 {
        self.underlay_generation.load(Ordering::Acquire)
    }

    pub fn candidate_revision(&self) -> u64 {
        self.candidate_revision.load(Ordering::Acquire)
    }

    pub fn request_public_addr(&self) -> anyhow::Result<()> {
        let (data, addr, transaction_id) = self.send_data()?;
        self.track_pending_stun_request(transaction_id, addr);
        self.udp_channel.send_to(&data, addr)?;
        Ok(())
    }
    pub fn is_local_udp(&self, ipv4: Ipv4Addr, port: u16) -> bool {
        for x in &self.local_udp_ports {
            if x == &port {
                let guard = self.info.lock();
                if let Some(ip) = guard.local_ipv4 {
                    if ipv4 == ip {
                        return true;
                    }
                }
                break;
            }
        }
        false
    }
    pub fn is_local_address(&self, is_tcp: bool, addr: SocketAddr) -> bool {
        if is_tcp {
            return false;
        }
        let port = addr.port();
        let check_ip = || {
            let guard = self.info.lock();
            match addr.ip() {
                IpAddr::V4(ipv4) => {
                    if let Some(ip) = guard.local_ipv4 {
                        if ipv4 == ip {
                            return true;
                        }
                    }
                }
                IpAddr::V6(ipv6) => {
                    if let Some(ip) = guard.ipv6 {
                        if ipv6 == ip {
                            return true;
                        }
                    }
                }
            }
            false
        };
        for x in &self.local_udp_ports {
            if x == &port {
                return check_ip();
            }
        }
        false
    }
    pub fn update_addr(&self, ip: Ipv4Addr, port: u16) -> bool {
        let mut guard = self.info.lock();
        let updated = guard.update_addr(ip, port);
        if updated && port != 0 && is_ipv4_global(&ip) {
            self.mapping_changed
                .store(true, std::sync::atomic::Ordering::Release);
            self.mapping_ready.notify_all();
        }
        updated
    }

    pub(crate) fn take_mapping_change(&self) -> bool {
        self.mapping_changed
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    pub(crate) fn has_mapping_change(&self) -> bool {
        self.mapping_changed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn mark_mapping_changed(&self) {
        self.mapping_changed
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn wait_for_public_udp_endpoint(&self, timeout: Duration) {
        self.mapping_ready.wait_while_for(
            &mut self.info.lock(),
            |info| info.public_udp_endpoints.is_empty(),
            timeout,
        );
    }
    pub(crate) fn update_local_addresses(
        &self,
        local_ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    ) -> bool {
        let changed = {
            let mut guard = self.info.lock();
            let mut changed = false;
            if self.update_local_ipv4 && guard.local_ipv4 != local_ipv4 {
                guard.local_ipv4 = local_ipv4;
                changed = true;
            }
            if guard.ipv6 != ipv6 {
                guard.ipv6 = ipv6;
                changed = true;
            }
            changed
        };
        if changed {
            self.candidate_revision.fetch_add(1, Ordering::AcqRel);
            self.mapping_changed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        changed
    }

    pub fn re_test(
        &self,
        local_ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
        default_interface: &LocalInterface,
    ) -> anyhow::Result<NatInfo> {
        // Refresh local interface addresses before attempting external STUN so
        // LAN/IPv6 candidate changes and candidate_revision bumps are never
        // blocked when STUN servers are unreachable or omitted (e.g. Gateway
        // ObservedAddr-only / isolated LAN deployments).
        self.update_local_addresses(local_ipv4, ipv6);
        let mut stun_server = self.stun_server.clone();
        if stun_server.len() > 5 {
            stun_server.shuffle(&mut rand::thread_rng());
            stun_server.truncate(5);
            log::info!("stun_server truncate {:?}", stun_server);
        }
        let probe = stun::stun_test_nat(stun_server, default_interface)?;
        if probe.public_ips.is_empty() && probe.nat_type.is_none() {
            Err(anyhow!("stun probe returned no reachable servers"))?
        }
        let nat_info = {
            let mut guard = self.info.lock();
            if let Some(nat_type) = probe.nat_type {
                guard.nat_type = nat_type;
                guard.public_port_range = if nat_type == NatType::Symmetric {
                    probe.port_range
                } else {
                    0
                };
            } else if probe.port_range > 0 {
                guard.public_port_range = probe.port_range;
            }
            for ip in probe.public_ips {
                if is_ipv4_global(&ip) && !guard.public_ips.contains(&ip) {
                    guard.public_ips.push(ip);
                }
            }
            guard.clone()
        };
        // Trigger a STUN probe on the live P2P UDP listener socket so
        // public_udp_endpoints / public_ports reflect the actual punchable port,
        // never the closed ephemeral socket used for NAT mapping classification.
        if let Err(err) = self.request_public_addr() {
            log::debug!("request_public_addr after re_test failed: {:?}", err);
        }

        Ok(nat_info)
    }

    /// Discards endpoints learned on the previous underlay, advances
    /// `underlay_generation` so any late STUN / `ObservedAddr` responses from
    /// the old underlay are strictly dropped, and clears pending probe tables.
    pub(crate) fn invalidate_public_mapping(&self) {
        let next_gen = self.underlay_generation.fetch_add(1, Ordering::AcqRel) + 1;
        {
            let mut pending_stun = self.pending_stun_requests.lock();
            pending_stun.clear();
        }
        {
            let mut pending_obs = self.pending_observed_addr_requests.lock();
            pending_obs.clear();
        }
        {
            let mut samples = self.observed_samples.lock();
            samples.generation = next_gen;
            samples.samples.clear();
            samples.first_sample_at = None;
            samples.dirty = false;
        }
        {
            let mut info = self.info.lock();
            info.public_udp_endpoints.clear();
            info.public_ips.clear();
            info.public_ports.clear();
            info.public_port_range = 0;
            self.take_mapping_change();
        }
    }

    /// Probes the new underlay after the caller has invalidated the old mapping.
    pub(crate) fn probe_after_underlay_change(&self) -> anyhow::Result<NatInfo> {
        let local_ipv4 = if self.update_local_ipv4 {
            local_ipv4()
        } else {
            None
        };
        let local_ipv6 = local_ipv6();
        let result = self.re_test(local_ipv4, local_ipv6, &self.default_interface);
        self.time.store(Instant::now());
        #[cfg(feature = "upnp")]
        self.reset_upnp();
        result
    }
    #[cfg(feature = "upnp")]
    pub fn reset_upnp(&self) {
        let local_ipv4 = self.info.lock().local_ipv4.clone();
        if let Some(local_ipv4) = local_ipv4 {
            self.upnp.reset(local_ipv4)
        }
    }
    pub fn send_data(&self) -> anyhow::Result<(Vec<u8>, SocketAddr, u128)> {
        let len = self.stun_server.len();
        let stun_server = if len == 1 {
            &self.stun_server[0]
        } else {
            let index = rand::thread_rng().gen_range(0..self.stun_server.len());
            &self.stun_server[index]
        };
        let addr = stun_server
            .to_socket_addrs()?
            .next()
            .with_context(|| format!("stun error {:?}", stun_server))?;
        let (data, transaction_id) = stun::send_stun_request();
        Ok((data, addr, transaction_id))
    }
    pub fn recv_data(&self, source_addr: SocketAddr, buf: &[u8]) -> anyhow::Result<bool> {
        if observed_addr::looks_like_observed_addr_response(buf) {
            if let Ok(resp) = observed_addr::decode_observed_addr_response(buf) {
                self.apply_observed_addr_response(resp.tx_id, source_addr, resp.observed, Instant::now());
            }
            return Ok(true);
        }
        if stun::looks_like_stun_response(buf) {
            if let Some((transaction_id, addr)) = stun::recv_stun_response(buf) {
                self.apply_stun_response(transaction_id, source_addr, addr);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn has_pending_stun_server_addr(&self, source_addr: SocketAddr) -> bool {
        let now = Instant::now();
        let mut pending = self.pending_stun_requests.lock();
        pending.retain(|item| item.expires_at > now);
        pending.iter().any(|item| item.server_addr == source_addr)
    }

    fn track_pending_observed_addr_request(
        &self,
        tx_id: [u8; 16],
        server_addr: SocketAddr,
        underlay_generation: u64,
        probe_batch_id: u64,
        now: Instant,
    ) {
        let mut pending = self.pending_observed_addr_requests.lock();
        pending.retain(|item| item.expires_at > now);
        pending.push(PendingObservedAddrRequest {
            tx_id,
            server_addr,
            underlay_generation,
            probe_batch_id,
            expires_at: now + OBSERVED_ADDR_REQUEST_TTL,
        });
        if pending.len() > MAX_PENDING_OBSERVED_ADDR_REQUESTS {
            let drop_count = pending.len() - MAX_PENDING_OBSERVED_ADDR_REQUESTS;
            pending.drain(..drop_count);
        }
    }

    fn apply_observed_addr_response(
        &self,
        tx_id: [u8; 16],
        source_addr: SocketAddr,
        observed: SocketAddr,
        now: Instant,
    ) -> bool {
        // Strictly reject non-global / zero-port addresses BEFORE consuming pending tx_id.
        let is_global = match observed {
            SocketAddr::V4(v4) => is_ipv4_global(v4.ip()) && v4.port() != 0,
            SocketAddr::V6(v6) => is_ipv6_global(v6.ip()) && v6.port() != 0,
        };
        if !is_global {
            return false;
        }
        let current_gen = self.underlay_generation();
        let (matched_gen, matched_batch) = {
            let mut pending = self.pending_observed_addr_requests.lock();
            pending.retain(|item| item.expires_at > now);
            let Some(index) = pending.iter().position(|item| {
                item.tx_id == tx_id
                    && item.server_addr == source_addr
                    && item.underlay_generation == current_gen
            }) else {
                return false;
            };
            let entry = pending.swap_remove(index);
            (entry.underlay_generation, entry.probe_batch_id)
        };
        if matched_gen != self.underlay_generation() {
            return false;
        }
        let sample_count = {
            let mut samples = self.observed_samples.lock();
            if samples.generation != matched_gen || samples.batch_id != matched_batch {
                samples.generation = matched_gen;
                samples.batch_id = matched_batch;
                samples.samples.clear();
                samples.first_sample_at = None;
                samples.dirty = false;
            }
            let prev = samples.samples.insert(source_addr, observed);
            if prev != Some(observed) {
                if samples.first_sample_at.is_none() {
                    samples.first_sample_at = Some(now);
                }
                samples.dirty = true;
            }
            samples.samples.len()
        };
        // Once >= 2 distinct gateways respond in the same underlay_generation,
        // flush immediately; otherwise allow a 250ms aggregation window.
        if sample_count >= 2 {
            let _ = self.flush_candidate_aggregation_at(now, true);
        }
        true
    }

    /// Aggregates `ObservedAddr` samples collected in the current `underlay_generation`
    /// once either >= 2 distinct gateway samples arrived or `OBSERVED_ADDR_AGGREGATE_WINDOW`
    /// (250 ms) elapsed. Bumps `candidate_revision` (never `underlay_generation`) ONLY
    /// when the candidate set or NAT classification actually changed.
    pub fn flush_candidate_aggregation(&self) -> Option<u64> {
        self.flush_candidate_aggregation_at(Instant::now(), false)
    }

    fn flush_candidate_aggregation_at(&self, now: Instant, force: bool) -> Option<u64> {
        let samples_snapshot: Vec<SocketAddr> = {
            let mut state = self.observed_samples.lock();
            if !state.dirty || state.samples.is_empty() {
                return None;
            }
            let ready = force
                || state.samples.len() >= 2
                || state
                    .first_sample_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= OBSERVED_ADDR_AGGREGATE_WINDOW);
            if !ready {
                return None;
            }
            state.dirty = false;
            state.samples.values().copied().collect()
        };

        let mut changed = false;
        {
            let mut info = self.info.lock();
            let v4_samples: Vec<(Ipv4Addr, u16)> = samples_snapshot
                .iter()
                .filter_map(|addr| match addr {
                    SocketAddr::V4(v4) if is_ipv4_global(v4.ip()) && v4.port() != 0 => {
                        Some((*v4.ip(), v4.port()))
                    }
                    _ => None,
                })
                .collect();
            if v4_samples.len() >= 2 {
                let first = v4_samples[0];
                let all_same_mapping = v4_samples.iter().all(|s| *s == first);
                let same_ip_diff_port = v4_samples.iter().all(|(ip, _)| *ip == first.0)
                    && v4_samples.iter().any(|(_, p)| *p != first.1);
                if all_same_mapping {
                    if info.nat_type != NatType::Cone || info.public_port_range != 0 {
                        info.nat_type = NatType::Cone;
                        info.public_port_range = 0;
                        changed = true;
                    }
                } else if same_ip_diff_port {
                    let min_p = v4_samples.iter().map(|(_, p)| *p).min().unwrap_or(0);
                    let max_p = v4_samples.iter().map(|(_, p)| *p).max().unwrap_or(0);
                    let range = max_p.saturating_sub(min_p).min(64);
                    if info.nat_type != NatType::Symmetric || info.public_port_range != range {
                        info.nat_type = NatType::Symmetric;
                        info.public_port_range = range;
                        changed = true;
                    }
                }
            }
            for (ip, port) in v4_samples {
                if info.update_addr(ip, port) {
                    changed = true;
                }
            }
        }
        if changed {
            let rev = self.candidate_revision.fetch_add(1, Ordering::AcqRel) + 1;
            self.mapping_changed.store(true, Ordering::Release);
            self.mapping_ready.notify_all();
            Some(rev)
        } else {
            None
        }
    }

    fn track_pending_stun_request(&self, transaction_id: u128, server_addr: SocketAddr) {
        let now = Instant::now();
        let underlay_generation = self.underlay_generation();
        let mut pending = self.pending_stun_requests.lock();
        pending.retain(|item| item.expires_at > now);
        pending.push(PendingStunRequest {
            transaction_id,
            server_addr,
            underlay_generation,
            expires_at: now + Duration::from_secs(5),
        });
        if pending.len() > 8 {
            let drop_count = pending.len() - 8;
            pending.drain(..drop_count);
        }
    }

    fn apply_stun_response(&self, transaction_id: u128, source_addr: SocketAddr, addr: SocketAddr) {
        let now = Instant::now();
        let current_gen = self.underlay_generation();
        let mut pending = self.pending_stun_requests.lock();
        pending.retain(|item| item.expires_at > now);
        if let Some(index) = pending.iter().position(|item| {
            item.transaction_id == transaction_id
                && item.server_addr == source_addr
                && item.underlay_generation == current_gen
        }) {
            pending.swap_remove(index);
            // Phase 3 §2.2: Gateway ObservedAddr has priority over external STUN
            // within the same underlay_generation; do not let STUN overwrite an
            // active Gateway-observed mapping.
            let has_gateway_observed = {
                let samples = self.observed_samples.lock();
                samples.generation == current_gen && !samples.samples.is_empty()
            };
            if has_gateway_observed {
                log::debug!(
                    "ignoring STUN mapping {:?} from {:?} because Gateway ObservedAddr is active for gen={}",
                    addr,
                    source_addr,
                    current_gen
                );
                return;
            }
            // Keep matching and publication atomic with underlay invalidation.
            let SocketAddr::V4(addr) = addr else { return };
            if is_ipv4_global(addr.ip()) && self.update_addr(*addr.ip(), addr.port()) {
                self.candidate_revision.fetch_add(1, Ordering::AcqRel);
                log::info!("回应地址{:?},来源stun {:?}", addr, source_addr);
            }
        }
    }
}

#[cfg(test)]
mod observed_addr_tests {
    use super::*;
    use crate::data_plane::stats::DataPlaneStats;

    fn make_nat_test() -> NatTest {
        let config = crate::core::Config::with_defaults(
            "dev-nat-test".into(),
            "sales.ms.net".into(),
            "https://127.0.0.1:4242/control".into(),
            None,
            None,
            None,
        )
        .unwrap();
        let udp_channel = UdpChannel::bind(&config, DataPlaneStats::new(false)).unwrap();
        let local_port = udp_channel.local_udp_port().unwrap();
        NatTest::new(
            vec![],
            config.local_interface,
            udp_channel,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            None,
            vec![local_port],
            false,
            PunchModel::All,
        )
    }

    #[test]
    fn underlay_generation_and_candidate_revision_are_separate_for_dual_gateway_sampling() {
        let nat = make_nat_test();
        let gw1: SocketAddr = "198.16.1.1:29950".parse().unwrap();
        let gw2: SocketAddr = "198.16.1.2:29950".parse().unwrap();
        let t0 = Instant::now();

        // Simulate underlay change / router reboot -> bumps underlay_generation (1 -> 2).
        let gen0 = nat.underlay_generation();
        let rev0 = nat.candidate_revision();
        nat.invalidate_public_mapping();
        let gen1 = nat.underlay_generation();
        assert_eq!(gen1, gen0 + 1);
        assert_eq!(nat.candidate_revision(), rev0);

        // Send a dual-gateway probe burst in underlay_generation = gen1.
        let tx_old = [0x01u8; 16];
        let tx1 = [0x11u8; 16];
        let tx2 = [0x22u8; 16];
        nat.track_pending_observed_addr_request(tx_old, gw1, gen0, 1, t0);
        nat.track_pending_observed_addr_request(tx1, gw1, gen1, 2, t0);
        nat.track_pending_observed_addr_request(tx2, gw2, gen1, 2, t0);

        // Late response from old underlay_generation MUST be rejected!
        assert!(!nat.apply_observed_addr_response(
            tx_old,
            gw1,
            "198.16.9.9:11111".parse().unwrap(),
            t0,
        ));
        // Wrong source address or non-global IPv4 MUST be rejected!
        assert!(!nat.apply_observed_addr_response(
            tx1,
            gw2,
            "198.16.10.2:40001".parse().unwrap(),
            t0,
        ));
        assert!(!nat.apply_observed_addr_response(
            tx1,
            gw1,
            "192.168.1.2:40001".parse().unwrap(),
            t0,
        ));

        // First valid sample from gw1 arrives: MUST NOT bump underlay_generation,
        // and waits inside the 250ms aggregation window so gw2 sample is NOT dropped!
        assert!(nat.apply_observed_addr_response(
            tx1,
            gw1,
            "198.16.10.2:40001".parse().unwrap(),
            t0,
        ));
        assert_eq!(
            nat.underlay_generation(),
            gen1,
            "valid sample must NEVER bump underlay_generation"
        );
        assert_eq!(
            nat.flush_candidate_aggregation_at(t0 + Duration::from_millis(50), false),
            None,
            "single sample should wait for 250ms aggregation window"
        );

        // Second valid sample from gw2 in the SAME underlay_generation arrives ->
        // accepted immediately, classifies Cone, and bumps candidate_revision ONCE!
        assert!(nat.apply_observed_addr_response(
            tx2,
            gw2,
            "198.16.10.2:40001".parse().unwrap(),
            t0 + Duration::from_millis(80),
        ));
        assert_eq!(nat.underlay_generation(), gen1);
        assert_eq!(nat.candidate_revision(), rev0 + 1);
        let info = nat.nat_info();
        assert_eq!(info.nat_type, NatType::Cone);
        assert_eq!(
            info.public_udp_endpoints,
            vec!["198.16.10.2:40001".parse::<SocketAddr>().unwrap()]
        );

        // Now simulate Symmetric NAT on next underlay_generation (different ports from gw1 & gw2).
        nat.invalidate_public_mapping();
        let gen2 = nat.underlay_generation();
        assert_eq!(gen2, gen1 + 1);
        let tx3 = [0x33u8; 16];
        let tx4 = [0x44u8; 16];
        nat.track_pending_observed_addr_request(tx3, gw1, gen2, 3, t0);
        nat.track_pending_observed_addr_request(tx4, gw2, gen2, 3, t0);
        assert!(nat.apply_observed_addr_response(
            tx3,
            gw1,
            "198.16.10.2:41000".parse().unwrap(),
            t0,
        ));
        assert!(nat.apply_observed_addr_response(
            tx4,
            gw2,
            "198.16.10.2:41012".parse().unwrap(),
            t0 + Duration::from_millis(10),
        ));
        let info2 = nat.nat_info();
        assert_eq!(info2.nat_type, NatType::Symmetric);
        assert_eq!(info2.public_port_range, 12);
        assert_eq!(nat.candidate_revision(), rev0 + 2);
    }

    #[test]
    fn re_test_updates_local_ipv4_and_candidate_revision_even_without_stun() {
        let config = crate::core::Config::with_defaults(
            "dev-nat-local".into(),
            "sales.ms.net".into(),
            "https://127.0.0.1:4242/control".into(),
            None,
            None,
            None,
        )
        .unwrap();
        let udp_channel = UdpChannel::bind(&config, DataPlaneStats::new(false)).unwrap();
        let local_port = udp_channel.local_udp_port().unwrap();
        let nat = NatTest::new(
            vec![],
            config.local_interface.clone(),
            udp_channel,
            None,
            None,
            vec![local_port],
            true,
            PunchModel::All,
        );
        let rev0 = nat.candidate_revision();
        assert_eq!(nat.nat_info().local_ipv4, None);

        // STUN list is empty so re_test returns Err, but local_ipv4 MUST still
        // update and advance candidate_revision so autonomous punch announces LAN.
        assert!(nat
            .re_test(
                Some(Ipv4Addr::new(10, 99, 10, 11)),
                None,
                &config.local_interface,
            )
            .is_err());
        assert_eq!(
            nat.nat_info().local_ipv4,
            Some(Ipv4Addr::new(10, 99, 10, 11))
        );
        assert_eq!(nat.candidate_revision(), rev0 + 1);

        // Re-applying the same address does not bump candidate_revision again.
        assert!(!nat.update_local_addresses(Some(Ipv4Addr::new(10, 99, 10, 11)), None));
        assert_eq!(nat.candidate_revision(), rev0 + 1);

        // Dropping the default route clears local_ipv4 and advances candidate_revision.
        assert!(nat.update_local_addresses(None, None));
        assert_eq!(nat.nat_info().local_ipv4, None);
        assert_eq!(nat.candidate_revision(), rev0 + 2);
    }
}

fn refresh_nat_type0(nat_test: NatTest) {
    thread::Builder::new()
        .name("natTest".into())
        .spawn(move || {
            if nat_test.can_update() {
                let local_ipv4 = if nat_test.update_local_ipv4 {
                    local_ipv4()
                } else {
                    None
                };
                let local_ipv6 = local_ipv6();
                match nat_test.re_test(local_ipv4, local_ipv6, &nat_test.default_interface) {
                    Ok(nat_info) => {
                        log::info!("当前nat信息:{:?}", nat_info);
                    }
                    Err(e) => {
                        log::warn!("nat re_test {:?}", e);
                    }
                };
                #[cfg(feature = "upnp")]
                nat_test.reset_upnp();
                log::info!("刷新nat结束")
            }
        })
        .expect("natTest");
}
