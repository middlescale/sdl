use std::collections::HashSet;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::cipher::Cipher;
use crate::core::{runtime::PeerSubsystem, Config};
use crate::data_plane::peer_crypto::PeerCryptoManager;
use crate::data_plane::route::Route;
use crate::data_plane::route_state::{RouteKind, RouteState};
use crate::data_plane::route_table::{
    DirectRouteSelection, PathIdentitySnapshot, RouteTable,
};
use crate::data_plane::use_channel_type::UseChannelType;
use crate::handle::CurrentDeviceInfo;
use crate::net::path_classifier::{PathClassificationWorker, SocketEgressConstraint};
use crate::protocol::body::ENCRYPTION_RESERVED;
use crate::protocol::control_packet::PingPacket;
use crate::protocol::{NetPacket, Protocol, HEAD_LEN};
use crate::transport::udp_channel::UdpChannel;
use crate::transport::TransportEndpoint;
use crate::util::{MatchedPingProbe, PeerProbeTracker, ProbeKind, StopManager};
use crossbeam_utils::atomic::AtomicCell;
use parking_lot::{Mutex, RwLock};

mod maintenance;
use maintenance::RouteMaintenance;

const HEARTBEAT_START_DELAY: Duration = Duration::from_secs(3);

type DirectRouteHandler = Arc<dyn Fn(Ipv4Addr) + Send + Sync>;

#[derive(Clone)]
pub struct RouteManager {
    route_table: Arc<RouteTable>,
    peer_crypto: Arc<PeerCryptoManager>,
    peer_probe_tracker: Arc<PeerProbeTracker>,
    started: Arc<AtomicBool>,
    sender: Option<RouteSender>,
    direct_route_timeout_handler: Arc<Mutex<Option<DirectRouteHandler>>>,
    direct_route_update_handler: Arc<Mutex<Option<DirectRouteHandler>>>,
    heartbeat_interval: Duration,
    stale_direct_timeout: Duration,
    maintenance: Arc<Mutex<RouteMaintenance>>,
    pub(crate) peer_table: Option<Arc<RwLock<crate::core::PeerTable>>>,
    local_manifest_version: Arc<RwLock<Option<(u64, u64)>>>,
    path_classifier: PathClassificationWorker,
    sdl_tun_name: Option<String>,
}

#[derive(Clone)]
struct RouteSender {
    udp_channel: UdpChannel,
}

impl RouteManager {
    pub(crate) fn new(config: &Config, udp_channel: UdpChannel, peers: &PeerSubsystem) -> Self {
        let route_table = Arc::new(RouteTable::new(
            config.use_channel_type,
            config.latency_first,
        ));
        let path_classifier = PathClassificationWorker::new(route_table.clone());
        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
        let sdl_tun_name = config.device_name.clone();
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        let sdl_tun_name = None;
        Self {
            route_table,
            peer_crypto: peers.crypto.clone(),
            peer_probe_tracker: peers.probe_tracker.clone(),
            started: Arc::new(AtomicBool::new(false)),
            sender: Some(RouteSender { udp_channel }),
            direct_route_timeout_handler: Arc::new(Mutex::new(None)),
            direct_route_update_handler: Arc::new(Mutex::new(None)),
            heartbeat_interval: Duration::from_secs(config.p2p_heartbeat_interval_sec),
            stale_direct_timeout: Duration::from_secs(config.p2p_route_idle_timeout_sec),
            maintenance: Arc::new(Mutex::new(RouteMaintenance::default())),
            peer_table: Some(peers.table.clone()),
            local_manifest_version: Arc::new(RwLock::new(None)),
            path_classifier,
            sdl_tun_name,
        }
    }

    pub(crate) fn set_local_manifest_version(&self, revision: u64, issuance_seq: u64) {
        if revision == 0 && issuance_seq == 0 {
            *self.local_manifest_version.write() = None;
        } else {
            *self.local_manifest_version.write() = Some((revision, issuance_seq));
        }
    }

    pub(crate) fn local_manifest_version(&self) -> Option<(u64, u64)> {
        *self.local_manifest_version.read()
    }

    /// Start once, after installing route handlers. Clones share the claim.
    /// Startup failure is terminal: stop the associated runtime to cancel any
    /// worker already launched, and keep the claim set to prevent partial retry.
    pub(crate) fn start(
        &self,
        stop_manager: StopManager,
        current_device: Arc<AtomicCell<CurrentDeviceInfo>>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "route manager start already attempted"
        );
        let result = self
            .start_heartbeat_loop(stop_manager.clone(), current_device)
            .and_then(|()| self.start_route_maintenance_loop(stop_manager.clone()))
            .and_then(|()| self.path_classifier.start(stop_manager.clone()));
        if result.is_err() {
            stop_manager.stop();
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn new_detached(route_table: Arc<RouteTable>) -> Self {
        let path_classifier = PathClassificationWorker::new(route_table.clone());
        Self {
            route_table,
            peer_crypto: Arc::new(PeerCryptoManager::new(0)),
            peer_probe_tracker: Arc::new(PeerProbeTracker::new(0)),
            started: Arc::new(AtomicBool::new(false)),
            sender: None,
            direct_route_timeout_handler: Arc::new(Mutex::new(None)),
            direct_route_update_handler: Arc::new(Mutex::new(None)),
            heartbeat_interval: Duration::from_secs(10),
            stale_direct_timeout: Duration::from_secs(30),
            maintenance: Arc::new(Mutex::new(RouteMaintenance::default())),
            peer_table: None,
            local_manifest_version: Arc::new(RwLock::new(None)),
            path_classifier,
            sdl_tun_name: None,
        }
    }

    fn current_egress_constraint(&self) -> SocketEgressConstraint {
        match &self.sender {
            Some(sender) => sender.udp_channel.egress_constraint(self.sdl_tun_name.clone()),
            None => SocketEgressConstraint {
                linux_bound_if_v4: None,
                bound_if_index_v4: None,
                sdl_tun_name: self.sdl_tun_name.clone(),
            },
        }
    }

    fn enqueue_classification(&self, vip: Ipv4Addr, endpoint: TransportEndpoint, path_id: u64) {
        let underlay_gen = self.route_table.underlay_generation();
        let egress = self.current_egress_constraint();
        let _ = self
            .path_classifier
            .enqueue(vip, endpoint, underlay_gen, path_id, &egress);
    }

    pub fn set_direct_route_timeout_handler(&self, handler: DirectRouteHandler) {
        *self.direct_route_timeout_handler.lock() = Some(handler);
    }

    pub fn set_direct_route_update_handler(&self, handler: DirectRouteHandler) {
        *self.direct_route_update_handler.lock() = Some(handler);
    }

    pub fn use_channel_type(&self) -> UseChannelType {
        self.route_table.use_channel_type()
    }

    pub fn set_use_channel_type(&self, use_channel_type: UseChannelType) {
        self.route_table.set_use_channel_type(use_channel_type);
        self.wake_maintenance();
    }

    pub fn latency_first(&self) -> bool {
        self.route_table.latency_first()
    }

    pub fn add_path_if_absent(&self, vip: Ipv4Addr, route: Route) {
        if self.should_suppress_p2p(&vip, &route) {
            return;
        }
        let (new_deadline, path_id) =
            self.route_table
                .discover_direct_path_at(vip, route, Instant::now());
        if new_deadline {
            self.wake_maintenance();
            if route.is_p2p() {
                if let Some(pid) = path_id {
                    self.enqueue_classification(vip, route.endpoint, pid);
                }
            }
        }
        if route.is_p2p() {
            self.notify_direct_route_update(vip);
        }
    }

    pub fn add_path(&self, vip: Ipv4Addr, route: Route) {
        if self.should_suppress_p2p(&vip, &route) {
            return;
        }
        if self.route_table.add_route(vip, route) {
            self.wake_maintenance();
            if route.is_p2p() {
                if let Some(pid) = self
                    .route_table
                    .path_identity_snapshot(&vip, &route.endpoint)
                    .path_id
                {
                    self.enqueue_classification(vip, route.endpoint, pid);
                }
            }
        }
        if route.is_p2p() {
            self.notify_direct_route_update(vip);
        }
    }

    pub(crate) fn path_identity_snapshot(
        &self,
        vip: &Ipv4Addr,
        endpoint: &TransportEndpoint,
    ) -> PathIdentitySnapshot {
        self.route_table.path_identity_snapshot(vip, endpoint)
    }

    pub(crate) fn apply_pong_sample(
        &self,
        vip: Ipv4Addr,
        endpoint: TransportEndpoint,
        kind: RouteKind,
        metric: u8,
        sample: MatchedPingProbe,
        loss_rate: Option<f32>,
    ) -> bool {
        let probe_route = Route::with_kind(endpoint, kind, metric, (sample.raw_rtt_us / 1000) as i64);
        if self.should_suppress_p2p(&vip, &probe_route) {
            return false;
        }
        let (applied, new_deadline, needs_classification, path_id) =
            self.route_table.apply_pong_sample_at(
                vip, endpoint, kind, metric, sample, loss_rate,
            );
        if new_deadline {
            self.wake_maintenance();
        }
        if (new_deadline || needs_classification) && probe_route.is_p2p() {
            if let Some(pid) = path_id {
                self.enqueue_classification(vip, endpoint, pid);
            }
        }
        if applied && probe_route.is_p2p() {
            self.notify_direct_route_update(vip);
        }
        applied
    }

    fn notify_direct_route_update(&self, vip: Ipv4Addr) {
        let handler = self.direct_route_update_handler.lock().clone();
        if let Some(handler) = handler {
            handler(vip);
        }
    }

    fn should_suppress_p2p(&self, vip: &Ipv4Addr, route: &Route) -> bool {
        if !route.is_p2p() {
            return false;
        }
        if let Some(peer_table) = &self.peer_table {
            if let Some(peer) = peer_table.read().get(vip) {
                if peer.preferred_channel_mode
                    == crate::proto::message::ChannelMode::CHANNEL_MODE_RELAY
                {
                    return true;
                }
            }
        }
        false
    }

    fn peer_identity(&self, vip: &Ipv4Addr) -> anyhow::Result<crate::core::PeerIdentity> {
        self.peer_table
            .as_ref()
            .and_then(|peer_table| peer_table.read().identity_for_vip(vip))
            .ok_or_else(|| anyhow::anyhow!("missing peer identity for {}", vip))
    }

    pub fn has_direct_path(&self, vip: &Ipv4Addr, endpoint: &TransportEndpoint) -> bool {
        self.route_table.has_direct_path(vip, endpoint)
    }

    pub fn best_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        self.route_table
            .get_first_live_route(vip, self.stale_direct_timeout)
    }

    pub fn direct_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        self.route_table.get_one_p2p_route(vip)
    }

    pub fn measured_direct_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        self.route_table
            .get_one_measured_p2p_route_live_at(vip, self.stale_direct_timeout, Instant::now())
    }

    pub fn payload_route_read(&self, vip: &Ipv4Addr) -> (Option<Route>, bool) {
        self.route_table
            .payload_route_read(vip, self.stale_direct_timeout)
    }

    pub fn peer_for_direct_route(&self, endpoint: &TransportEndpoint) -> Option<Ipv4Addr> {
        self.route_table.get_one_p2p_ip(endpoint)
    }

    pub fn has_direct_endpoint(&self, endpoint: &TransportEndpoint) -> bool {
        self.route_table.has_direct_endpoint(endpoint)
    }

    pub fn direct_path_count(&self, vip: &Ipv4Addr) -> usize {
        self.route_table.p2p_num(vip)
    }

    pub fn has_enough_direct_paths(&self, vip: &Ipv4Addr) -> bool {
        self.route_table.no_need_punch(vip)
    }

    pub fn snapshot_routes(&self) -> Vec<(Ipv4Addr, Vec<Route>)> {
        self.route_table.snapshot_routes()
    }

    pub fn snapshot_direct_routes(&self) -> Vec<(Ipv4Addr, Route)> {
        self.route_table
            .snapshot_direct_routes(self.stale_direct_timeout)
    }

    /// Records application traffic for the peer activity display. When a peer
    /// transitions back to active, schedules async classification rechecks for
    /// any expired/unqueried direct candidates without blocking the hot path.
    pub fn activate_peer(&self, vip: &Ipv4Addr) -> bool {
        let now = Instant::now();
        let activated = self
            .route_table
            .activate_peer_at(vip, self.stale_direct_timeout, now);
        if activated {
            let candidates = self.route_table.collect_peer_classification_rechecks_at(
                vip,
                self.stale_direct_timeout,
                now,
            );
            if !candidates.is_empty() {
                let egress = self.current_egress_constraint();
                for cand in candidates {
                    let _ = self.path_classifier.enqueue(
                        cand.peer_ip,
                        cand.endpoint,
                        cand.underlay_gen,
                        cand.path_id,
                        &egress,
                    );
                }
            }
        }
        activated
    }

    pub(crate) fn active_peers_at(&self, now: Instant) -> Vec<Ipv4Addr> {
        self.route_table
            .active_peers_at(self.stale_direct_timeout, now)
    }

    pub(crate) fn snapshot_route_states_at(
        &self,
        virtual_gateway: Ipv4Addr,
        now: Instant,
    ) -> Vec<(Ipv4Addr, Vec<RouteState>, Option<DirectRouteSelection>)> {
        self.route_table
            .snapshot_route_states_at(virtual_gateway, self.stale_direct_timeout, now)
    }

    pub fn is_peer_active(&self, vip: &Ipv4Addr) -> bool {
        self.route_table
            .is_peer_active(vip, self.stale_direct_timeout)
    }

    pub fn take_direct_recovery_request(&self, vip: &Ipv4Addr, has_direct_route: bool) -> bool {
        self.route_table
            .take_direct_recovery_request(vip, has_direct_route)
    }

    pub fn has_any_route(&self, vip: &Ipv4Addr) -> bool {
        self.best_route(vip).is_some()
    }

    pub fn heartbeat_targets(&self) -> Vec<(Ipv4Addr, Vec<Route>)> {
        self.snapshot_routes()
            .into_iter()
            .filter_map(|(peer_ip, routes)| {
                let routes: Vec<_> = routes
                    .into_iter()
                    // Include unmeasured routes as well: their immediate
                    // punch-time Ping may be lost, and the maintenance loop
                    // must continue probing until liveness expires.
                    .filter(|route| route.is_p2p())
                    .collect();
                if routes.is_empty() {
                    None
                } else {
                    Some((peer_ip, routes))
                }
            })
            .collect()
    }

    pub fn missing_route_peers<'b, I>(&self, peers: I) -> Vec<Ipv4Addr>
    where
        I: IntoIterator<Item = &'b Ipv4Addr>,
    {
        peers
            .into_iter()
            .filter(|peer_ip| !self.has_any_route(peer_ip))
            .copied()
            .collect()
    }

    pub fn snapshot_route_states(
        &self,
        virtual_gateway: Ipv4Addr,
    ) -> Vec<(Ipv4Addr, Vec<RouteState>)> {
        self.route_table
            .snapshot_route_states_at(virtual_gateway, self.stale_direct_timeout, Instant::now())
            .into_iter()
            .map(|(peer_ip, states, _)| (peer_ip, states))
            .collect()
    }

    pub fn remove_path(&self, vip: &Ipv4Addr, endpoint: TransportEndpoint) {
        self.route_table.remove_route(vip, endpoint);
        self.peer_probe_tracker
            .invalidate_path_at(*vip, endpoint, Instant::now());
        self.wake_maintenance();
    }

    pub fn clear_all_paths(&self) {
        self.route_table.clear_all();
        self.peer_probe_tracker.clear();
        self.wake_maintenance();
    }

    /// Invalidates P2P routes after a suspend/resume or local underlay change.
    /// Relay paths remain available while control coordinates fresh punching.
    /// Clearing routes does not rearm an already claimed recovery request;
    /// learning a direct route starts the next recovery cycle.
    pub fn clear_direct_paths(&self) -> usize {
        let affected_peers = self.route_table.clear_direct_routes();
        self.peer_probe_tracker.clear();
        self.wake_maintenance();
        for peer_ip in &affected_peers {
            self.notify_direct_route_update(*peer_ip);
        }
        affected_peers.len()
    }

    pub fn mark_path_failed(&self, vip: &Ipv4Addr, endpoint: TransportEndpoint) {
        self.peer_probe_tracker
            .invalidate_path_at(*vip, endpoint, Instant::now());
        if self.route_table.remove_route(vip, endpoint) {
            self.notify_direct_route_update(*vip);
            self.fire_direct_route_timeout_if_last(*vip);
        }
        self.wake_maintenance();
    }

    pub fn touch_path(&self, vip: &Ipv4Addr, endpoint: &TransportEndpoint) {
        self.route_table.update_read_time(vip, endpoint)
    }

    pub fn clear_peer(&self, vip: &Ipv4Addr) {
        self.route_table.clear_peer(vip);
        self.peer_probe_tracker
            .invalidate_peer_at(*vip, Instant::now());
        self.wake_maintenance();
    }

    pub fn retain_peers(&self, valid_peers: &HashSet<Ipv4Addr>) {
        self.route_table.retain_peers(valid_peers);
        self.wake_maintenance();
    }

    pub fn send_heartbeats(&self, current_device: CurrentDeviceInfo) {
        self.send_heartbeats_to(current_device, self.heartbeat_targets());
        // Opportunistically recheck OS route classification only for active
        // peers (is_peer_active == true) whose cache is >= 30 s old.
        let now = Instant::now();
        let rechecks = self.route_table.collect_active_classification_rechecks_at(
            self.stale_direct_timeout,
            self.stale_direct_timeout,
            now,
        );
        if !rechecks.is_empty() {
            let egress = self.current_egress_constraint();
            for cand in rechecks {
                let _ = self.path_classifier.enqueue(
                    cand.peer_ip,
                    cand.endpoint,
                    cand.underlay_gen,
                    cand.path_id,
                    &egress,
                );
            }
        }
    }

    fn send_heartbeats_to(
        &self,
        current_device: CurrentDeviceInfo,
        targets: Vec<(Ipv4Addr, Vec<Route>)>,
    ) {
        let Some(sender) = &self.sender else {
            return;
        };
        let src_ip = current_device.virtual_ip;
        let mut any_periodic_sent = false;
        for (dest_ip, routes) in targets {
            if current_device.is_gateway_vip(&dest_ip) {
                continue;
            }
            for route in &routes {
                if !route.is_p2p() {
                    continue;
                }
                let endpoint = route.endpoint;
                let now = Instant::now();
                let snap = self.route_table.path_identity_snapshot(&dest_ip, &endpoint);
                if let Some(path_id) = snap.path_id {
                    if self.peer_probe_tracker.consume_unacked_periodic_probe_missed_at(
                        dest_ip,
                        endpoint,
                        Some(path_id),
                        now,
                    ) {
                        self.route_table
                            .record_periodic_probe_missed_at(dest_ip, endpoint, path_id, now);
                    }
                }
                let Some(token) = self.peer_probe_tracker.allocate_epoch_at(
                    dest_ip,
                    endpoint,
                    ProbeKind::Periodic,
                    snap.underlay_gen,
                    snap.peer_session_id,
                    snap.path_id,
                    now,
                ) else {
                    continue;
                };
                let net_packets =
                    match self.heartbeat_packets_for_peer(src_ip, dest_ip, token.epoch) {
                        Ok(net_packets) if !net_packets.is_empty() => net_packets,
                        Ok(_) => {
                            self.peer_probe_tracker.release_ping_probe(token);
                            continue;
                        }
                        Err(e) => {
                            self.peer_probe_tracker.release_ping_probe(token);
                            log::error!("heartbeat_packet err={:?}", e);
                            continue;
                        }
                    };
                let sent_at = Instant::now();
                if !self.peer_probe_tracker.register_ping_probe(token, sent_at) {
                    continue;
                }
                let mut sent_ok = 0usize;
                for net_packet in &net_packets {
                    match self.send_to_endpoint(sender, net_packet, endpoint) {
                        Ok(()) => {
                            sent_ok += 1;
                            self.peer_probe_tracker.confirm_ping_probe_sent(token);
                        }
                        Err(e) => {
                            log::warn!("heartbeat err={:?}", e);
                        }
                    }
                }
                if sent_ok == 0 {
                    self.peer_probe_tracker.cancel_ping_probe(token);
                } else {
                    any_periodic_sent = true;
                }
            }
        }
        if any_periodic_sent {
            self.wake_maintenance();
        }
    }

    pub fn send_immediate_heartbeat(
        &self,
        current_device: CurrentDeviceInfo,
        dest_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
    ) -> anyhow::Result<()> {
        let Some(sender) = &self.sender else {
            return Ok(());
        };
        if current_device.is_gateway_vip(&dest_ip) {
            return Ok(());
        }
        let now = Instant::now();
        let snap = self.route_table.path_identity_snapshot(&dest_ip, &endpoint);
        let Some(token) = self.peer_probe_tracker.allocate_epoch_at(
            dest_ip,
            endpoint,
            ProbeKind::Immediate,
            snap.underlay_gen,
            snap.peer_session_id,
            snap.path_id,
            now,
        ) else {
            return Ok(());
        };
        let net_packets = match self.heartbeat_packets_for_peer(
            current_device.virtual_ip,
            dest_ip,
            token.epoch,
        ) {
            Ok(net_packets) if !net_packets.is_empty() => net_packets,
            Ok(_) => {
                self.peer_probe_tracker.release_ping_probe(token);
                return Ok(());
            }
            Err(err) => {
                self.peer_probe_tracker.release_ping_probe(token);
                return Err(err);
            }
        };
        let sent_at = Instant::now();
        if !self.peer_probe_tracker.register_ping_probe(token, sent_at) {
            return Ok(());
        }
        let mut sent_ok = 0usize;
        let mut last_err = None;
        for net_packet in &net_packets {
            match self.send_to_endpoint(sender, net_packet, endpoint) {
                Ok(()) => {
                    sent_ok += 1;
                    self.peer_probe_tracker.confirm_ping_probe_sent(token);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        if sent_ok == 0 {
            self.peer_probe_tracker.cancel_ping_probe(token);
            if let Some(err) = last_err {
                return Err(err.into());
            }
        }
        Ok(())
    }

    fn heartbeat_packets_for_peer(
        &self,
        src_ip: Ipv4Addr,
        dest_ip: Ipv4Addr,
        epoch: u16,
    ) -> anyhow::Result<Vec<NetPacket<Vec<u8>>>> {
        let mut packets = Vec::with_capacity(2);
        let peer_identity = match self.peer_identity(&dest_ip) {
            Ok(peer_identity) => peer_identity,
            Err(err) => {
                log::debug!(
                    "skip heartbeat without peer identity for {}: {:?}",
                    dest_ip,
                    err
                );
                return Ok(Vec::new());
            }
        };
        let manifest_hint = self.local_manifest_version();
        match self.peer_crypto.current_cipher(&peer_identity) {
            Ok(cipher) => packets.push(heartbeat_packet_client(
                Some(cipher),
                src_ip,
                dest_ip,
                epoch,
                manifest_hint,
            )?),
            Err(err) if !self.peer_crypto.is_grace_active() => {
                log::debug!(
                    "skip heartbeat without current peer session cipher for {}: {:?}",
                    dest_ip,
                    err
                );
                return Ok(Vec::new());
            }
            Err(err) => {
                log::debug!(
                    "current heartbeat cipher unavailable during grace for {}: {:?}",
                    dest_ip,
                    err
                );
            }
        }
        if self.peer_crypto.is_grace_active() {
            match self.peer_crypto.previous_cipher(&peer_identity) {
                Ok(cipher) => packets.push(heartbeat_packet_client(
                    Some(cipher),
                    src_ip,
                    dest_ip,
                    epoch,
                    manifest_hint,
                )?),
                Err(err) if packets.is_empty() => {
                    log::debug!(
                        "skip heartbeat without grace cipher for {}: {:?}",
                        dest_ip,
                        err
                    );
                    return Ok(Vec::new());
                }
                Err(_) => {}
            }
        }
        Ok(packets)
    }
}

impl RouteManager {
    fn start_heartbeat_loop(
        &self,
        stop_manager: StopManager,
        current_device: Arc<AtomicCell<CurrentDeviceInfo>>,
    ) -> anyhow::Result<()> {
        let (stop_sender, stop_receiver) = mpsc::channel();
        // Register synchronously so start reports listener failures and stop
        // can interrupt even the initial wait, before the thread has started.
        let worker = stop_manager.add_listener("routeHeartbeat".into(), move || {
            let _ = stop_sender.send(());
        })?;
        let route_manager = self.clone();
        thread::Builder::new()
            .name("routeHeartbeat".into())
            .spawn(move || {
                let mut delay = HEARTBEAT_START_DELAY;
                while matches!(
                    stop_receiver.recv_timeout(delay),
                    Err(RecvTimeoutError::Timeout)
                ) {
                    route_manager.send_heartbeats(current_device.load());
                    delay = route_manager.heartbeat_interval;
                }
                worker.stop_self();
            })?;
        Ok(())
    }

    fn send_to_endpoint<B: AsRef<[u8]>>(
        &self,
        sender: &RouteSender,
        buf: &NetPacket<B>,
        endpoint: TransportEndpoint,
    ) -> io::Result<()> {
        sender.udp_channel.send_to_endpoint(buf.buffer(), endpoint)
    }
}

fn heartbeat_packet(
    src: Ipv4Addr,
    dest: Ipv4Addr,
    epoch: u16,
) -> anyhow::Result<NetPacket<Vec<u8>>> {
    let mut net_packet = NetPacket::new(vec![0u8; HEAD_LEN + 4])?;
    net_packet.set_default_version();
    net_packet.set_protocol(Protocol::Control);
    net_packet.set_transport_protocol(crate::protocol::control_packet::Protocol::Ping.into());
    net_packet.set_initial_ttl(5);
    net_packet.set_source(src);
    net_packet.set_destination(dest);
    let mut ping = PingPacket::new(net_packet.payload_mut())?;
    ping.set_time(crate::handle::now_time() as u16);
    ping.set_epoch(epoch);
    Ok(net_packet)
}

fn heartbeat_packet_client(
    cipher: Option<Cipher>,
    src: Ipv4Addr,
    dest: Ipv4Addr,
    epoch: u16,
    manifest_hint: Option<(u64, u64)>,
) -> anyhow::Result<NetPacket<Vec<u8>>> {
    let mut net_packet = if cipher.is_some() {
        let payload_len = if manifest_hint.is_some() {
            4 + crate::protocol::control_packet::PING_MANIFEST_HINT_SUFFIX_LEN
        } else {
            4
        };
        let mut net_packet =
            NetPacket::new_encrypt(vec![0u8; HEAD_LEN + payload_len + ENCRYPTION_RESERVED])?;
        net_packet.set_default_version();
        net_packet.set_protocol(Protocol::Control);
        net_packet.set_transport_protocol(crate::protocol::control_packet::Protocol::Ping.into());
        net_packet.set_initial_ttl(5);
        net_packet.set_source(src);
        net_packet.set_destination(dest);
        let mut ping = PingPacket::new(net_packet.payload_mut())?;
        ping.set_time(crate::handle::now_time() as u16);
        ping.set_epoch(epoch);
        if let Some((rev, seq)) = manifest_hint {
            ping.set_manifest_hint(rev, seq);
        }
        net_packet
    } else {
        heartbeat_packet(src, dest, epoch)?
    };
    if let Some(cipher) = cipher {
        cipher.encrypt_ipv4(&mut net_packet)?;
    }
    Ok(net_packet)
}

#[cfg(test)]
mod tests {
    use super::RouteManager;
    use crate::cipher::Cipher;
    use crate::core::{PeerInfo, PeerTable};
    use crate::data_plane::route::Route;
    use crate::data_plane::route_table::RouteTable;
    use crate::data_plane::use_channel_type::UseChannelType;
    use crate::protocol::Protocol;
    use crate::transport::{ConnectProtocol, TransportEndpoint};
    use parking_lot::Mutex;
    use parking_lot::RwLock;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;

    fn route(metric: u8, port: u16) -> Route {
        Route::new(
            TransportEndpoint::new(
                ConnectProtocol::UDP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            ),
            metric,
            10,
        )
    }

    #[test]
    fn heartbeat_packet_client_reserves_room_for_peer_encryption() {
        let cipher = Cipher::new_key([7; 32]).expect("cipher");
        let mut packet = super::heartbeat_packet_client(
            Some(cipher.clone()),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            7,
            None,
        )
        .expect("heartbeat packet");
        assert!(packet.is_encrypt());
        cipher.decrypt_ipv4(&mut packet).expect("decrypt heartbeat");
        assert_eq!(packet.protocol(), Protocol::Control);
        assert_eq!(
            packet.transport_protocol(),
            Into::<u8>::into(crate::protocol::control_packet::Protocol::Ping)
        );
    }

    #[test]
    fn mark_path_failed_triggers_handler_when_last_direct_route_is_removed() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let manager = RouteManager::new_detached(table.clone());
        let peer = Ipv4Addr::new(10, 0, 0, 16);
        let failed_route = route(1, 2016);
        let timeouts = Arc::new(Mutex::new(Vec::new()));
        {
            let timeouts = timeouts.clone();
            manager.set_direct_route_timeout_handler(Arc::new(move |ip| {
                timeouts.lock().push(ip);
            }));
        }
        table.add_route(peer, failed_route);

        manager.mark_path_failed(&peer, failed_route.endpoint);

        assert!(table.get_routes(&peer).is_none());
        assert_eq!(*timeouts.lock(), vec![peer]);
    }

    #[test]
    fn mark_path_failed_keeps_handler_silent_when_other_direct_route_remains() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, true));
        let manager = RouteManager::new_detached(table.clone());
        let peer = Ipv4Addr::new(10, 0, 0, 17);
        let first_route = route(1, 2017);
        let second_route = route(1, 2018);
        let timeouts = Arc::new(Mutex::new(Vec::new()));
        {
            let timeouts = timeouts.clone();
            manager.set_direct_route_timeout_handler(Arc::new(move |ip| {
                timeouts.lock().push(ip);
            }));
        }
        table.add_route(peer, first_route);
        table.add_route(peer, second_route);

        manager.mark_path_failed(&peer, first_route.endpoint);

        assert_eq!(manager.direct_path_count(&peer), 1);
        assert!(timeouts.lock().is_empty());
    }

    #[test]
    fn heartbeat_targets_keep_idle_p2p_routes_when_relay_route_sorts_first() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, true));
        let manager = RouteManager::new_detached(table.clone());
        let peer = Ipv4Addr::new(10, 0, 0, 9);
        table.add_route(peer, Route::new(route(2, 2010).endpoint, 2, 1));
        table.add_route(peer, route(1, 2011));
        let targets = manager.heartbeat_targets();

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0, peer);
        assert_eq!(targets[0].1.len(), 1);
        assert!(targets[0].1[0].is_p2p());
    }

    #[test]
    fn heartbeat_targets_retry_unmeasured_direct_routes() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let manager = RouteManager::new_detached(table.clone());
        let peer = Ipv4Addr::new(10, 0, 0, 20);
        table.add_route(peer, Route::new(route(1, 2021).endpoint, 1, -1));

        let targets = manager.heartbeat_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0, peer);
        assert_eq!(targets[0].1.len(), 1);
        assert_eq!(targets[0].1[0].rt, -1);
    }

    #[test]
    fn direct_route_status_snapshot_includes_idle_peers() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let manager = RouteManager::new_detached(table.clone());
        let peer = Ipv4Addr::new(10, 0, 0, 19);
        table.add_route(peer, route(1, 2020));

        assert_eq!(manager.snapshot_direct_routes().len(), 1);
    }

    #[test]
    fn heartbeat_packets_include_previous_cipher_during_grace_window() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let mut manager = RouteManager::new_detached(table);
        let peer = Ipv4Addr::new(10, 0, 0, 8);
        let peer_info = PeerInfo::new(
            peer,
            "peer-8".to_string(),
            0,
            "peer-8".to_string(),
            vec![8; 32],
            vec![],
            crate::proto::message::ChannelMode::CHANNEL_MODE_AUTO,
            false,
            false,
            false,
        );
        let peer_identity = peer_info.identity();
        manager.peer_table = Some(Arc::new(RwLock::new(PeerTable::new(
            1,
            std::collections::HashMap::from([(peer, peer_info)]),
        ))));
        manager.peer_crypto.install_peer_session_cipher_with_deadline(
            peer_identity.clone(),
            Cipher::new_key([1; 32]).expect("cipher 1"),
            None,
        );
        manager.peer_crypto.install_peer_session_cipher_with_deadline(
            peer_identity,
            Cipher::new_key([2; 32]).expect("cipher 2"),
            None,
        );

        let packets = manager
            .heartbeat_packets_for_peer(Ipv4Addr::new(10, 0, 0, 1), peer, 9)
            .expect("heartbeat packets");

        assert_eq!(packets.len(), 2);
    }

    #[test]
    fn suppress_p2p_when_peer_is_relay() {
        use crate::core::{PeerInfo, PeerTable};
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let mut manager = RouteManager::new_detached(table.clone());
        let peer = Ipv4Addr::new(10, 0, 0, 10);
        let peer_info = PeerInfo::new(
            peer,
            "peer-10".to_string(),
            0,
            "peer-10".to_string(),
            vec![],
            vec![],
            crate::proto::message::ChannelMode::CHANNEL_MODE_RELAY,
            false,
            false,
            false,
        );
        let peer_table = Arc::new(RwLock::new(PeerTable::new(
            1,
            std::collections::HashMap::from([(peer, peer_info)]),
        )));
        manager.peer_table = Some(peer_table);

        // Try to add a p2p route (metric = 1)
        manager.add_path(peer, route(1, 1010));
        assert!(table.get_first_route(&peer).is_none());

        // Try to add a relay route (metric = 2)
        manager.add_path(peer, route(2, 1011));
        assert!(table.get_first_route(&peer).is_some());
    }

    #[test]
    fn heartbeat_targets_only_existing_p2p_routes_among_ten_members_and_piggybacks_mmh1() {
        use crate::core::{PeerInfo, PeerTable};
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let mut manager = RouteManager::new_detached(table);
        let mut devices = std::collections::HashMap::new();
        for idx in 2u8..12u8 {
            let ip = Ipv4Addr::new(10, 26, 0, idx);
            devices.insert(
                ip,
                PeerInfo::new(
                    ip,
                    format!("peer-{idx}"),
                    0,
                    format!("dev-{idx}"),
                    vec![idx; 32],
                    vec![],
                    crate::proto::message::ChannelMode::CHANNEL_MODE_AUTO,
                    false,
                    false,
                    false,
                ),
            );
        }
        let p2p_peer = Ipv4Addr::new(10, 26, 0, 2);
        let p2p_id = devices[&p2p_peer].identity();
        manager.peer_table = Some(Arc::new(RwLock::new(PeerTable::new(1, devices))));
        // Only peer 10.26.0.2 has an existing P2P route; the other 9 members have no direct route.
        manager.add_path(p2p_peer, route(1, 41002));
        let targets = manager.heartbeat_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0, p2p_peer);

        // Encrypted heartbeat carries 20-byte MMH1 (revision, issuance_seq) suffix.
        let cipher = Cipher::new_key([0x77; 32]).unwrap();
        manager
            .peer_crypto
            .install_peer_session_cipher_with_deadline(p2p_id, cipher.clone(), None);
        manager.set_local_manifest_version(14, 29);
        let mut pkts = manager
            .heartbeat_packets_for_peer(Ipv4Addr::new(10, 26, 0, 100), p2p_peer, 42)
            .unwrap();
        assert_eq!(pkts.len(), 1);
        cipher.decrypt_ipv4(&mut pkts[0]).unwrap();
        let ping = crate::protocol::control_packet::PingPacket::new(pkts[0].payload()).unwrap();
        assert_eq!(ping.epoch(), 42);
        assert_eq!(ping.manifest_hint(), Some((14, 29)));
    }
}
