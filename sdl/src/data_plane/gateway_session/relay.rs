//! Relay delivery, learned ingress gateways, and peer health probes.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::core::PeerIdentity;
use crate::data_plane::peer_crypto::PeerCryptoManager;
use crate::handle::now_time;
use crate::proto::message::GatewayConnectAck;
use crate::protocol::body::ENCRYPTION_RESERVED;
use crate::protocol::control_packet::PingPacket;
use crate::protocol::{NetPacket, Protocol, MAX_TTL};
use crate::transport::TransportEndpoint;

use super::{
    GatewaySession, GatewaySessions, PeerIngressGateway, PeerRelayHealthSummary,
    PEER_INGRESS_GATEWAY_TTL, PEER_RELAY_PROBE_INTERVAL_MS,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedRelayEndpoint {
    pub endpoint: TransportEndpoint,
    pub gateway_id: String,
    pub channel_name: String,
}

fn selected_relay_from_session(session: &GatewaySession) -> SelectedRelayEndpoint {
    let summary = session.summary_readonly();
    SelectedRelayEndpoint {
        endpoint: TransportEndpoint::new(session.transport_protocol(), session.endpoint),
        gateway_id: summary.gateway_id,
        channel_name: summary.channel_name,
    }
}

pub(super) struct RendezvousMaintenancePlan {
    pub(super) allowed_endpoints: Option<HashSet<SocketAddr>>,
    pub(super) probe_notifications: Vec<(Ipv4Addr, SocketAddr)>,
    pub(super) next_wakeup: Option<Duration>,
}

impl GatewaySessions {
    /// Records the gateway that most recently delivered relay traffic for a peer.
    ///
    /// This is only a relay fallback hint. Measured P2P routes remain preferred by
    /// `SdlRuntime`, and the hint expires so a peer can move to another gateway.
    pub fn remember_peer_ingress_gateway(&self, peer: PeerIdentity, endpoint: SocketAddr) {
        if !self.contains_endpoint(endpoint) {
            return;
        }
        self.peer_ingress_gateways.lock().insert(
            peer,
            PeerIngressGateway {
                endpoint,
                expires_at: Instant::now() + PEER_INGRESS_GATEWAY_TTL,
            },
        );
    }

    pub fn retain_peer_ingress_gateways(&self, active_peers: &HashSet<PeerIdentity>) {
        self.peer_ingress_gateways.lock().retain(|peer, ingress| {
            active_peers.contains(peer) && ingress.expires_at > Instant::now()
        });
    }

    pub(super) fn peer_ingress_gateway(&self, peer: &PeerIdentity) -> Option<SocketAddr> {
        let mut ingress_gateways = self.peer_ingress_gateways.lock();
        let ingress = ingress_gateways.get(peer).copied()?;
        if ingress.expires_at <= Instant::now() {
            ingress_gateways.remove(peer);
            return None;
        }
        Some(ingress.endpoint)
    }

    pub(super) fn relay_session_at(&self, endpoint: SocketAddr) -> Option<GatewaySession> {
        let session = self.session_at(endpoint)?;
        session.is_relay_available().then_some(session)
    }

    pub(super) fn peer_ingress_session(&self, peer: &PeerIdentity) -> Option<GatewaySession> {
        self.peer_ingress_gateway(peer)
            .and_then(|endpoint| self.relay_session_at(endpoint))
    }

    /// Pure read-only selection of the preferred relay endpoint for ordinary
    /// unicast traffic to `peer` at `now`.
    ///
    /// Order:
    /// 1. Manual pinned gateway (if set; never bypassed when unavailable).
    /// 2. Unexpired (`expires_at > now`) & relay-available peer ingress gateway
    ///    (expired entries are treated as absent WITHOUT deleting them).
    /// 3. First relay-available regular candidate in standard health order.
    ///
    /// Never refreshes selection, advances switch cooldown, sends probes,
    /// deletes expired ingress entries, or mutates statistics.
    pub fn select_relay_endpoint_for_peer(
        &self,
        peer: Option<&PeerIdentity>,
        now: Instant,
    ) -> Option<SelectedRelayEndpoint> {
        let snapshot = self.session_snapshot();
        if let Some(manual_ep) = snapshot.manual_endpoint {
            let session = snapshot.sessions.iter().find(|s| s.endpoint == manual_ep)?;
            if !session.is_relay_available_readonly() {
                return None;
            }
            return Some(selected_relay_from_session(session));
        }

        let ingress_ep = peer.and_then(|peer| {
            let guard = self.peer_ingress_gateways.lock();
            guard
                .get(peer)
                .filter(|ingress| ingress.expires_at > now)
                .map(|ingress| ingress.endpoint)
        });
        if let Some(ep) = ingress_ep {
            if let Some(session) = snapshot.sessions.iter().find(|s| s.endpoint == ep) {
                if session.is_relay_available_readonly() {
                    return Some(selected_relay_from_session(session));
                }
            }
        }

        let mut candidates: Vec<(&GatewaySession, super::GatewaySessionSummary)> = snapshot
            .sessions
            .iter()
            .filter(|s| s.is_relay_available_readonly())
            .map(|s| (s, s.summary_readonly()))
            .collect();
        candidates.sort_by_key(|(_, summary)| {
            super::selection::gateway_summary_order_key(summary, snapshot.active_endpoint)
        });
        candidates
            .first()
            .map(|(session, _)| selected_relay_from_session(session))
    }

    pub fn send_relay_to<B: AsRef<[u8]>>(
        &self,
        endpoint: SocketAddr,
        packet: &NetPacket<B>,
    ) -> io::Result<()> {
        let session = self.session_at(endpoint).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "requested gateway session is unavailable",
            )
        })?;
        session.send_relay(packet)
    }

    /// Sends a reply through the gateway that delivered the request when it is
    /// still usable; otherwise falls back to normal active-gateway selection.
    ///
    /// A send failure from a usable preferred session is returned directly. Retrying
    /// through another gateway at that point could duplicate a packet already handed
    /// to the transport.
    pub fn send_relay_to_or_active<B: AsRef<[u8]>>(
        &self,
        endpoint: SocketAddr,
        packet: &NetPacket<B>,
    ) -> io::Result<()> {
        if let Some(session) = self.relay_session_at(endpoint) {
            let res = session.send_relay(packet);
            if res.is_ok() && session.note_relay_tx_and_check_probe_wake() {
                self.wake_maintenance();
            }
            return res;
        }
        self.send_relay(packet)
    }

    pub fn send_relay_for_peer<B: AsRef<[u8]>>(
        &self,
        peer: Option<&PeerIdentity>,
        packet: &NetPacket<B>,
    ) -> io::Result<()> {
        if self.registry.lock().manual_endpoint().is_some() {
            return self.send_relay(packet);
        }
        if let Some(session) = peer.and_then(|peer| self.peer_ingress_session(peer)) {
            let res = session.send_relay(packet);
            if res.is_ok() && session.note_relay_tx_and_check_probe_wake() {
                self.wake_maintenance();
            }
            return res;
        }
        self.send_relay(packet)
    }

    pub fn set_rendezvous_scope(&self, issuer: String, instance_id: [u8; 16]) {
        let (changed, had_prev) = self
            .rendezvous_explorer
            .lock()
            .set_scope(issuer, instance_id);
        if changed && had_prev {
            self.peer_ingress_gateways.lock().clear();
        }
        self.wake_maintenance();
    }

    pub fn set_rendezvous_probe_callback(
        &self,
        cb: std::sync::Arc<dyn Fn(Ipv4Addr, SocketAddr) + Send + Sync>,
    ) {
        *self.rendezvous_probe_cb.lock() = Some(cb);
    }

    pub fn register_rendezvous_discovery(&self, peer_vip: Ipv4Addr) {
        self.rendezvous_explorer
            .lock()
            .register_pending_peer(peer_vip, Instant::now());
        self.wake_maintenance();
    }

    pub fn mark_rendezvous_peer_discovered(&self, peer_vip: Ipv4Addr) {
        self.rendezvous_explorer
            .lock()
            .mark_peer_discovered(peer_vip, Instant::now());
    }

    pub(crate) fn rendezvous_peer_status(
        &self,
        peer_vip: Ipv4Addr,
    ) -> super::hrw::RendezvousPeerStatus {
        self.rendezvous_explorer.lock().peer_status(peer_vip)
    }

    /// Returns up to 2 HRW-ordered authorized UDP gateway endpoints that advertise
    /// `gateway_observed_addr_v1` for real P2P UDP socket probing.
    pub fn observed_addr_udp_targets(&self) -> Vec<SocketAddr> {
        let now_ms = self.now_logical_ms();
        let candidates: Vec<_> = self
            .build_rendezvous_candidates(&self.session_snapshot(), Instant::now())
            .into_iter()
            .filter(|c| {
                self.session_at(c.endpoint).is_some_and(|session| {
                    session.is_udp() && {
                        let st = session.state.lock();
                        st.supports_observed_addr
                            && !st.ticket.is_empty()
                            && now_ms <= st.hard_expire_unix_ms()
                    }
                })
            })
            .collect();
        let ordered = self.rendezvous_explorer.lock().order_candidates(&candidates);
        let mut targets = Vec::with_capacity(2);
        for c in ordered {
            if !targets.contains(&c.endpoint) {
                targets.push(c.endpoint);
                if targets.len() >= 2 {
                    break;
                }
            }
        }
        targets
    }

    /// Sends Rendezvous control signaling (`PeerHandshake*`, `PeerPunchOffer/Answer/Cancel`).
    ///
    /// Keeps the peer's cached ingress gateway as the first preference on initial
    /// attempts when the peer is responsive. Once a retransmit occurs
    /// (`bypass_ingress_hint == true`) or the peer has entered rendezvous discovery
    /// after going unanswered, bypasses the single-gateway short-circuit and fans
    /// out across up to `HRW_MAX_CONCURRENT_SLOTS` authenticated HRW/relay
    /// gateways (prioritizing non-stale backups ahead of the cached ingress hint)
    /// so a peer that migrated while the old gateway stayed locally healthy is
    /// still reached.
    pub fn send_rendezvous_for_peer<B: AsRef<[u8]>>(
        &self,
        peer: Option<&PeerIdentity>,
        peer_vip: Ipv4Addr,
        bypass_ingress_hint: bool,
        packet: &NetPacket<B>,
    ) -> io::Result<()> {
        let in_discovery = self
            .rendezvous_explorer
            .lock()
            .is_peer_pending_discovery(peer_vip);
        let preferred_ep = peer.and_then(|peer| self.peer_ingress_gateway(peer));
        if !bypass_ingress_hint && !in_discovery {
            if let Some(session) = preferred_ep.and_then(|ep| self.relay_session_at(ep)) {
                return session.send_relay(packet);
            }
        }
        let snapshot = self.session_snapshot();
        let candidates = self.build_rendezvous_candidates(&snapshot, Instant::now());
        let (has_scope, ordered) = {
            let explorer = self.rendezvous_explorer.lock();
            (
                explorer.scope().is_some(),
                explorer.order_candidates(&candidates),
            )
        };
        let bypass_preferred = (bypass_ingress_hint || in_discovery)
            .then_some(preferred_ep)
            .flatten();
        let mut sessions_to_try: Vec<GatewaySession> = Vec::new();
        let mut deferred_preferred: Option<GatewaySession> = None;
        if has_scope {
            for c in ordered {
                if !c.authenticated {
                    continue;
                }
                if let Some(session) = self.session_at(c.endpoint) {
                    if Some(session.endpoint) == bypass_preferred {
                        deferred_preferred = Some(session);
                    } else {
                        sessions_to_try.push(session);
                    }
                }
            }
        } else {
            for session in self.relay_candidates() {
                if Some(session.endpoint) == bypass_preferred {
                    deferred_preferred = Some(session);
                } else {
                    sessions_to_try.push(session);
                }
            }
        }
        if let Some(pref) = deferred_preferred {
            sessions_to_try.push(pref);
        }

        let mut sent_any = false;
        let mut last_err = None;
        let mut attempts = 0usize;
        for session in sessions_to_try {
            match session.send_relay(packet) {
                Ok(()) => {
                    sent_any = true;
                    attempts += 1;
                    if attempts >= super::hrw::HRW_MAX_CONCURRENT_SLOTS {
                        break;
                    }
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        if sent_any {
            Ok(())
        } else {
            self.send_relay(packet).or_else(|e| Err(last_err.unwrap_or(e)))
        }
    }

    pub(super) fn compute_rendezvous_maintenance_plan(
        &self,
        snapshot: &super::registry::GatewaySessionSnapshot,
    ) -> RendezvousMaintenancePlan {
        let now = Instant::now();
        let mut explorer = self.rendezvous_explorer.lock();
        if explorer.scope().is_none() {
            return RendezvousMaintenancePlan {
                allowed_endpoints: None,
                probe_notifications: Vec::new(),
                next_wakeup: None,
            };
        }
        let candidates = self.build_rendezvous_candidates(snapshot, now);
        let plan = explorer.tick(&candidates, now);
        let allowed: HashSet<SocketAddr> = plan.active_endpoints.into_iter().collect();
        RendezvousMaintenancePlan {
            allowed_endpoints: Some(allowed),
            probe_notifications: plan.probe_notifications,
            next_wakeup: plan.next_wakeup,
        }
    }

    #[cfg(test)]
    pub(super) fn build_rendezvous_candidates_for_test(
        &self,
        snapshot: &super::registry::GatewaySessionSnapshot,
    ) -> Vec<super::hrw::RendezvousGatewayCandidate> {
        self.build_rendezvous_candidates(snapshot, Instant::now())
    }

    fn build_rendezvous_candidates(
        &self,
        snapshot: &super::registry::GatewaySessionSnapshot,
        now: Instant,
    ) -> Vec<super::hrw::RendezvousGatewayCandidate> {
        let manual_endpoint = self.registry.lock().manual_endpoint();
        let ingress_latest: HashMap<SocketAddr, Instant> = {
            let guard = self.peer_ingress_gateways.lock();
            let mut map: HashMap<SocketAddr, Instant> = HashMap::new();
            for ingress in guard.values() {
                if ingress.expires_at > now {
                    // `expires_at` is `seen_at + PEER_INGRESS_GATEWAY_TTL`.
                    let seen_at = ingress
                        .expires_at
                        .checked_sub(super::PEER_INGRESS_GATEWAY_TTL)
                        .unwrap_or(now);
                    map.entry(ingress.endpoint)
                        .and_modify(|prev| {
                            if seen_at > *prev {
                                *prev = seen_at;
                            }
                        })
                        .or_insert(seen_at);
                }
            }
            map
        };
        snapshot
            .sessions
            .iter()
            .map(|session| {
                let st = session.state.lock();
                super::hrw::RendezvousGatewayCandidate {
                    gateway_id: st.gateway_id.clone(),
                    endpoint: session.endpoint,
                    authenticated: st.authenticated,
                    connect_started_at: st.connect_started_at,
                    has_active_relay: Some(session.endpoint) == snapshot.active_endpoint,
                    is_manual_pin: Some(session.endpoint) == manual_endpoint,
                    last_peer_ingress_at: ingress_latest.get(&session.endpoint).copied(),
                }
            })
            .collect()
    }

    pub fn send_relay<B: AsRef<[u8]>>(&self, packet: &NetPacket<B>) -> io::Result<()> {
        let sessions = self.relay_candidates();
        let mut last_err = None;
        for session in sessions {
            match session.send_relay(packet) {
                Ok(()) => {
                    if session.note_relay_tx_and_check_probe_wake() {
                        self.wake_maintenance();
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotConnected => {
                    log::debug!(
                        "gateway relay send skipped endpoint={}: {}",
                        session.endpoint,
                        e
                    );
                    last_err = Some(e);
                }
                Err(e) => {
                    log::warn!(
                        "gateway relay send failed endpoint={}: {:?}",
                        session.endpoint,
                        e
                    );
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "no available gateway session")
        }))
    }

    pub fn handle_connect_ack(&self, from: SocketAddr, ack: &GatewayConnectAck) {
        // session_at returns an owned handle and releases the registry lock;
        // authentication/channel updates and backoff locking happen outside it.
        if let Some(session) = self.session_at(from) {
            session.handle_connect_ack(ack);
            if ack.ok {
                self.udp_rebuild_backoff.lock().remove(&from);
            }
            // Authentication changes are runtime events, not status reads.
            self.refresh_selection();
            self.wake_maintenance();
        } else {
            log::debug!(
                "received gateway connect ack from unknown endpoint={} session_id={} ok={} reason={}",
                from,
                ack.session_id,
                ack.ok,
                ack.reason
            );
        }
    }

    /// Best-effort, rate-limited end-to-end health probe for a peer relay path.
    ///
    /// This is called immediately before normal payload is relayed to `peer_ip`.
    /// When a current peer cipher is available, it emits an encrypted control
    /// Ping through that peer's ingress gateway (or the active gateway fallback)
    /// at most once per [`PEER_RELAY_PROBE_INTERVAL_MS`]. The matching Pong is
    /// consumed by [`Self::handle_peer_relay_probe_pong`] and updates the peer's
    /// relay-health summary.
    ///
    /// Probe construction, encryption, or sending failures are intentionally
    /// non-fatal: they are diagnostic signals and must not prevent the payload
    /// relay attempt that follows this call.
    pub fn maybe_send_peer_relay_probe(
        &self,
        peer_ip: Ipv4Addr,
        peer_identity: Option<&PeerIdentity>,
        peer_crypto: &PeerCryptoManager,
    ) {
        let Some(peer_identity) = peer_identity else {
            return;
        };
        let now_ms = self.now_logical_ms();
        let epoch = {
            let mut probes = self.peer_relay_probes.lock();
            let probe = probes.entry(peer_ip).or_default();
            if probe.last_sent_unix_ms > 0
                && now_ms >= probe.last_sent_unix_ms
                && now_ms - probe.last_sent_unix_ms < PEER_RELAY_PROBE_INTERVAL_MS
            {
                return;
            }
            if probe.last_sent_unix_ms > probe.last_reply_unix_ms {
                probe.consecutive_failures = probe.consecutive_failures.saturating_add(1);
            }
            probe.last_sent_unix_ms = now_ms;
            probe.epoch = probe.epoch.wrapping_add(1).max(1);
            probe.epoch
        };
        let Some(cipher) = peer_crypto.current_cipher(peer_identity).ok() else {
            return;
        };
        let current = self.current_device.load();
        let mut packet = match NetPacket::new_encrypt(vec![0u8; 12 + 4 + ENCRYPTION_RESERVED]) {
            Ok(packet) => packet,
            Err(err) => {
                log::debug!(
                    "failed to create relay peer probe for {}: {:?}",
                    peer_ip,
                    err
                );
                return;
            }
        };
        packet.set_default_version();
        packet.set_protocol(Protocol::Control);
        packet.set_transport_protocol(crate::protocol::control_packet::Protocol::Ping.into());
        packet.set_initial_ttl(MAX_TTL);
        packet.set_source(current.virtual_ip);
        packet.set_destination(peer_ip);
        if let Ok(mut ping) = PingPacket::new(packet.payload_mut()) {
            ping.set_time(now_time() as u16);
            ping.set_epoch(epoch);
        } else {
            return;
        }
        if let Err(err) = cipher.encrypt_ipv4(&mut packet) {
            log::debug!(
                "failed to encrypt relay peer probe for {}: {:?}",
                peer_ip,
                err
            );
            return;
        }
        if let Err(err) = self.send_relay_for_peer(Some(peer_identity), &packet) {
            log::debug!("failed to send relay peer probe for {}: {:?}", peer_ip, err);
        }
    }

    pub fn handle_peer_relay_probe_pong(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        epoch: u16,
    ) -> bool {
        if !self.is_gateway_addr(endpoint.addr) {
            return false;
        }
        let mut probes = self.peer_relay_probes.lock();
        let Some(probe) = probes.get_mut(&peer_ip) else {
            return false;
        };
        if probe.epoch != epoch {
            return false;
        }
        probe.last_reply_unix_ms = self.now_logical_ms();
        probe.consecutive_failures = 0;
        true
    }

    pub fn observe_peer_relay_receive(&self, peer_ip: Ipv4Addr, endpoint: TransportEndpoint) {
        if self.is_gateway_addr(endpoint.addr) {
            self.peer_relay_receives
                .lock()
                .insert(peer_ip, self.now_logical_ms());
        }
    }

    pub fn peer_relay_health_summary(&self, peer_ip: Ipv4Addr) -> PeerRelayHealthSummary {
        let probe = self
            .peer_relay_probes
            .lock()
            .get(&peer_ip)
            .copied()
            .unwrap_or_default();
        PeerRelayHealthSummary {
            last_relay_receive_unix_ms: self
                .peer_relay_receives
                .lock()
                .get(&peer_ip)
                .copied()
                .unwrap_or_default(),
            last_probe_unix_ms: probe.last_reply_unix_ms,
            consecutive_probe_failures: probe.consecutive_failures,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use protobuf::EnumOrUnknown;

    use crate::core::PeerIdentity;
    use crate::data_plane::stats::DataPlaneStats;
    use crate::handle::now_time;
    use crate::proto::message::{GatewayAccessGrant, GatewayChannel, GatewayChannelKind};

    use super::super::{GatewaySession, GatewaySessions, PeerIngressGateway};

    #[test]
    fn peer_ingress_gateway_expiry_is_reclaimed() {
        let sessions = GatewaySessions::default();
        let peer = PeerIdentity::from_device_public_key(b"peer-one");
        let endpoint = "127.0.0.1:29931".parse().unwrap();
        sessions.peer_ingress_gateways.lock().insert(
            peer.clone(),
            PeerIngressGateway {
                endpoint,
                expires_at: Instant::now() - Duration::from_secs(1),
            },
        );

        assert_eq!(sessions.peer_ingress_gateway(&peer), None);
        assert!(sessions.peer_ingress_gateways.lock().is_empty());
    }

    #[test]
    fn peer_ingress_gateways_are_pruned_with_peer_list() {
        let sessions = GatewaySessions::default();
        let retained = PeerIdentity::from_device_public_key(b"peer-retained");
        let removed = PeerIdentity::from_device_public_key(b"peer-removed");
        let endpoint = "127.0.0.1:29931".parse().unwrap();
        let expires_at = Instant::now() + Duration::from_secs(60);
        let mut ingress = sessions.peer_ingress_gateways.lock();
        ingress.insert(
            retained.clone(),
            PeerIngressGateway {
                endpoint,
                expires_at,
            },
        );
        ingress.insert(
            removed.clone(),
            PeerIngressGateway {
                endpoint,
                expires_at,
            },
        );
        drop(ingress);

        sessions.retain_peer_ingress_gateways(&std::collections::HashSet::from([retained]));

        assert!(sessions
            .peer_ingress_gateways
            .lock()
            .contains_key(&PeerIdentity::from_device_public_key(b"peer-retained")));
        assert!(!sessions.peer_ingress_gateways.lock().contains_key(&removed));
    }

    #[test]
    fn peer_ingress_session_prefers_the_learned_gateway() {
        let sessions = GatewaySessions::default();
        let peer = PeerIdentity::from_device_public_key(b"peer-one");
        let ingress_endpoint = "127.0.0.1:29931".parse().unwrap();
        let active_endpoint = "127.0.0.1:29932".parse().unwrap();
        let grant = GatewayAccessGrant {
            session_id: 7,
            ..Default::default()
        };
        let channel_meta = GatewayChannel {
            kind: EnumOrUnknown::new(GatewayChannelKind::GATEWAY_CHANNEL_UDP),
            addr: "udp://127.0.0.1:29931".into(),
            udp_public_key: [7; 32].to_vec(),
            udp_key_id: "key-1".into(),
            ..Default::default()
        };
        let ingress = GatewaySession::new_udp(
            ingress_endpoint,
            &grant,
            &channel_meta,
            DataPlaneStats::new(true),
        )
        .expect("create ingress UDP session");
        let active = GatewaySession::new_udp(
            active_endpoint,
            &grant,
            &channel_meta,
            DataPlaneStats::new(true),
        )
        .expect("create active UDP session");
        for session in [&ingress, &active] {
            session.active.store(true);
            let mut state = session.state.lock();
            state.authenticated = true;
            state.hard_expire_unix_ms = now_time() as i64 + 60_000;
        }
        let mut registry = sessions.registry.lock();
        registry.install_session(ingress);
        registry.install_session(active);
        drop(registry);
        sessions.peer_ingress_gateways.lock().insert(
            peer.clone(),
            PeerIngressGateway {
                endpoint: ingress_endpoint,
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );

        assert_eq!(
            sessions
                .peer_ingress_session(&peer)
                .map(|session| session.endpoint),
            Some(ingress_endpoint)
        );
    }

    #[test]
    fn stale_ingress_gateway_is_preferred_initially_then_bypassed_to_reach_migrated_peer_on_backup() {
        use std::net::{Ipv4Addr, UdpSocket};
        use crate::protocol::{control_packet, NetPacket, Protocol, MAX_TTL};

        let g1_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let g2_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let g1_addr = g1_sink.local_addr().unwrap();
        let g2_addr = g2_sink.local_addr().unwrap();
        g1_sink
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        g2_sink
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let sessions = GatewaySessions::default();
        sessions.set_rendezvous_scope("ctrl.ms.net".into(), [0x44u8; 16]);
        let peer = PeerIdentity::from_device_public_key(b"peer-migrated");
        let peer_vip = Ipv4Addr::new(10, 26, 0, 7);

        let make_udp_session = |gw_id: &str, endpoint: std::net::SocketAddr| {
            let grant = GatewayAccessGrant {
                session_id: 9,
                gateway_id: gw_id.into(),
                ..Default::default()
            };
            let channel_meta = GatewayChannel {
                kind: EnumOrUnknown::new(GatewayChannelKind::GATEWAY_CHANNEL_UDP),
                addr: format!("udp://{endpoint}"),
                udp_public_key: [9; 32].to_vec(),
                udp_key_id: "key-1".into(),
                ..Default::default()
            };
            let s = GatewaySession::new_udp(
                endpoint,
                &grant,
                &channel_meta,
                DataPlaneStats::new(true),
            )
            .expect("create UDP session");
            s.active.store(true);
            {
                let (_tx, rx) = std::sync::mpsc::channel();
                *s.udp_stop_handle.lock() = Some(super::super::UdpStopHandle {
                    stop_sender: None,
                    stopped_receiver: rx,
                    runtime_active: std::sync::Arc::new(crossbeam_utils::atomic::AtomicCell::new(
                        true,
                    )),
                });
            }
            {
                let mut st = s.state.lock();
                st.gateway_id = gw_id.into();
                st.authenticated = true;
                st.hard_expire_unix_ms = now_time() as i64 + 60_000;
            }
            s
        };

        let mut registry = sessions.registry.lock();
        registry.install_session(make_udp_session("gw-1", g1_addr));
        registry.install_session(make_udp_session("gw-2", g2_addr));
        drop(registry);

        // Both G1 and G2 are locally healthy, and G1 is cached as the peer's historical ingress.
        sessions.remember_peer_ingress_gateway(peer.clone(), g1_addr);

        let mut raw = vec![0u8; 24];
        let mut pkt = NetPacket::new(raw.as_mut_slice()).unwrap();
        pkt.set_default_version();
        pkt.set_protocol(Protocol::Control);
        pkt.set_transport_protocol(control_packet::Protocol::PeerPunchOffer.into());
        pkt.set_initial_ttl(MAX_TTL);
        pkt.set_source(Ipv4Addr::new(10, 26, 0, 2));
        pkt.set_destination(peer_vip);
        pkt.set_payload(b"probe-offer!").unwrap();

        let mut buf = [0u8; 512];
        // 1. Initial attempt (bypass=false, not in discovery): prefers cached G1 only.
        sessions
            .send_rendezvous_for_peer(Some(&peer), peer_vip, false, &pkt)
            .unwrap();
        assert!(g1_sink.recv_from(&mut buf).is_ok(), "initial attempt should use preferred G1");
        assert!(g2_sink.recv_from(&mut buf).is_err(), "initial attempt should not fan out to G2");

        // 2. Peer migrated to G2 while G1 remains locally healthy; retransmit (bypass=true) MUST reach G2!
        sessions
            .send_rendezvous_for_peer(Some(&peer), peer_vip, true, &pkt)
            .unwrap();
        assert!(
            g2_sink.recv_from(&mut buf).is_ok(),
            "retransmit bypassing stale ingress hint MUST probe shared backup G2"
        );
        let _ = g1_sink.recv_from(&mut buf);

        // 3. After peer goes unanswered and enters rendezvous discovery, even bypass=false MUST probe G2!
        sessions.register_rendezvous_discovery(peer_vip);
        sessions
            .send_rendezvous_for_peer(Some(&peer), peer_vip, false, &pkt)
            .unwrap();
        assert!(
            g2_sink.recv_from(&mut buf).is_ok(),
            "peer in rendezvous discovery MUST bypass stale G1 hint and reach G2"
        );
        let _ = g1_sink.recv_from(&mut buf);

        // 4. Once peer replies on G2, updating ingress hint + discovered converges future sends onto G2 only.
        sessions.remember_peer_ingress_gateway(peer.clone(), g2_addr);
        sessions.mark_rendezvous_peer_discovered(peer_vip);
        sessions
            .send_rendezvous_for_peer(Some(&peer), peer_vip, false, &pkt)
            .unwrap();
        assert!(g2_sink.recv_from(&mut buf).is_ok(), "fresh attempt should prefer learned G2");
        assert!(g1_sink.recv_from(&mut buf).is_err(), "fresh attempt should stop sending to old G1");
    }

    #[test]
    fn pinned_udp_reconnecting_blocks_business_relay_while_same_id_healthy_transport_serves_rendezvous()
    {
        use crate::protocol::{control_packet, ip_turn_packet, NetPacket, Protocol, MAX_TTL};
        use std::net::{Ipv4Addr, UdpSocket};

        let pinned_udp_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sibling_healthy_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let pinned_udp_addr = pinned_udp_sink.local_addr().unwrap();
        let sibling_healthy_addr = sibling_healthy_sink.local_addr().unwrap();
        pinned_udp_sink
            .set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        sibling_healthy_sink
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let sessions = GatewaySessions::default();
        sessions.set_rendezvous_scope("ctrl.ms.net".into(), [0x66u8; 16]);
        let peer = PeerIdentity::from_device_public_key(b"peer-pinned-dual");
        let peer_vip = Ipv4Addr::new(10, 26, 0, 8);

        let make_session = |endpoint: std::net::SocketAddr, authenticated: bool| {
            let grant = GatewayAccessGrant {
                session_id: 11,
                gateway_id: "gw-dual".into(),
                ..Default::default()
            };
            let channel_meta = GatewayChannel {
                kind: EnumOrUnknown::new(GatewayChannelKind::GATEWAY_CHANNEL_UDP),
                addr: format!("udp://{endpoint}"),
                udp_public_key: [11; 32].to_vec(),
                udp_key_id: "key-1".into(),
                ..Default::default()
            };
            let s = GatewaySession::new_udp(
                endpoint,
                &grant,
                &channel_meta,
                DataPlaneStats::new(true),
            )
            .expect("create session");
            s.active.store(true);
            {
                let (_tx, rx) = std::sync::mpsc::channel();
                *s.udp_stop_handle.lock() = Some(super::super::UdpStopHandle {
                    stop_sender: None,
                    stopped_receiver: rx,
                    runtime_active: std::sync::Arc::new(crossbeam_utils::atomic::AtomicCell::new(
                        true,
                    )),
                });
            }
            {
                let mut st = s.state.lock();
                st.gateway_id = "gw-dual".into();
                st.authenticated = authenticated;
                st.hard_expire_unix_ms = now_time() as i64 + 60_000;
            }
            s
        };

        let mut registry = sessions.registry.lock();
        // Same gateway_id "gw-dual": pinned UDP is reconnecting (unauthenticated),
        // while sibling transport on the same gateway_id is authenticated & healthy.
        registry.install_session(make_session(pinned_udp_addr, false));
        registry.install_session(make_session(sibling_healthy_addr, true));
        drop(registry);
        sessions
            .set_manual_endpoint(Some(pinned_udp_addr))
            .expect("pin UDP endpoint");

        // 1. Business relay MUST NOT cross the manual pin onto the sibling transport!
        let mut biz_raw = vec![0u8; 24];
        let mut biz_pkt = NetPacket::new(biz_raw.as_mut_slice()).unwrap();
        biz_pkt.set_default_version();
        biz_pkt.set_protocol(Protocol::IpTurn);
        biz_pkt.set_transport_protocol(ip_turn_packet::Protocol::Ipv4.into());
        biz_pkt.set_initial_ttl(MAX_TTL);
        biz_pkt.set_source(Ipv4Addr::new(10, 26, 0, 2));
        biz_pkt.set_destination(peer_vip);
        biz_pkt.set_payload(b"business-ip!").unwrap();

        let biz_res = sessions.send_relay_for_peer(Some(&peer), &biz_pkt);
        assert!(
            biz_res.is_err(),
            "business relay must stay strictly pinned and fail while pinned UDP is reconnecting"
        );
        let mut buf = [0u8; 512];
        assert!(
            sibling_healthy_sink.recv_from(&mut buf).is_err(),
            "business relay must NOT leak onto unpinned sibling transport"
        );

        // 2. Rendezvous signaling promotes pinned gateway_id first and succeeds via the
        //    authenticated sibling transport under the same gateway_id!
        let mut rdv_raw = vec![0u8; 24];
        let mut rdv_pkt = NetPacket::new(rdv_raw.as_mut_slice()).unwrap();
        rdv_pkt.set_default_version();
        rdv_pkt.set_protocol(Protocol::Control);
        rdv_pkt.set_transport_protocol(control_packet::Protocol::PeerPunchOffer.into());
        rdv_pkt.set_initial_ttl(MAX_TTL);
        rdv_pkt.set_source(Ipv4Addr::new(10, 26, 0, 2));
        rdv_pkt.set_destination(peer_vip);
        rdv_pkt.set_payload(b"rdv-offer!!!").unwrap();

        sessions
            .send_rendezvous_for_peer(Some(&peer), peer_vip, false, &rdv_pkt)
            .expect("rendezvous must remain reachable via healthy same-ID sibling transport");
        assert!(
            sibling_healthy_sink.recv_from(&mut buf).is_ok(),
            "rendezvous packet must be delivered over the healthy same-ID sibling transport"
        );
        assert!(
            pinned_udp_sink.recv_from(&mut buf).is_err(),
            "unauthenticated pinned UDP should not receive packets while reconnecting"
        );
    }

    #[test]
    fn select_relay_endpoint_readonly_does_not_delete_expired_ingress_and_respects_manual_pin() {
        let g1_sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let g1_addr = g1_sink.local_addr().unwrap();
        let g2_sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let g2_addr = g2_sink.local_addr().unwrap();

        let sessions = GatewaySessions::default();
        let now_ms = crate::handle::now_time() as i64;
        let make_udp = |gw_id: &str, addr: std::net::SocketAddr, rtt: i64| {
            let grant = GatewayAccessGrant {
                session_id: 9,
                gateway_id: gw_id.into(),
                ..Default::default()
            };
            let channel_meta = GatewayChannel {
                kind: EnumOrUnknown::new(GatewayChannelKind::GATEWAY_CHANNEL_UDP),
                addr: format!("udp://{addr}"),
                udp_public_key: [9; 32].to_vec(),
                udp_key_id: "key-1".into(),
                ..Default::default()
            };
            let session = GatewaySession::new_udp(
                addr,
                &grant,
                &channel_meta,
                DataPlaneStats::new(false),
            )
            .expect("create udp session");
            session.active.store(true);
            {
                let mut st = session.state.lock();
                st.gateway_id = gw_id.into();
                st.channel_name = "udp".into();
                st.authenticated = true;
                st.hard_expire_unix_ms = now_ms + 90_000;
                st.lease_expire_unix_ms = now_ms + 60_000;
                st.grace_expire_unix_ms = now_ms + 90_000;
                st.last_rtt_ms = Some(rtt);
                st.last_probe_reply_unix_ms = now_ms;
            }
            session
        };
        let s1 = make_udp("gw-1", g1_addr, 30);
        let s2 = make_udp("gw-2", g2_addr, 10);
        {
            let mut reg = sessions.registry.lock();
            reg.install_session(s1.clone());
            reg.install_session(s2.clone());
            reg.refresh_selection();
        }

        let peer = PeerIdentity::from_device_public_key(b"peer-a");
        let now = Instant::now();
        // Insert an already-expired ingress pointing at gw-1.
        sessions.peer_ingress_gateways.lock().insert(
            peer.clone(),
            PeerIngressGateway {
                endpoint: g1_addr,
                expires_at: now - Duration::from_secs(1),
            },
        );

        // Repeated pure-read queries must treat expired ingress as absent
        // (falling back to healthy regular candidate gw-2) WITHOUT deleting the entry!
        for _ in 0..3 {
            let selected = sessions
                .select_relay_endpoint_for_peer(Some(&peer), now)
                .expect("regular fallback selected");
            assert_eq!(selected.endpoint.addr, g2_addr);
        }
        assert!(
            sessions.peer_ingress_gateways.lock().contains_key(&peer),
            "pure read must not delete expired ingress entry"
        );

        // Valid unexpired ingress pointing at gw-1 takes precedence over regular gw-2.
        sessions.peer_ingress_gateways.lock().insert(
            peer.clone(),
            PeerIngressGateway {
                endpoint: g1_addr,
                expires_at: now + Duration::from_secs(30),
            },
        );
        let selected_ingress = sessions
            .select_relay_endpoint_for_peer(Some(&peer), now)
            .expect("ingress selected");
        assert_eq!(selected_ingress.endpoint.addr, g1_addr);

        // Manual pin to gw-1 when gw-1 is unavailable must return None (never bypass pin!).
        s1.state.lock().authenticated = false;
        sessions.set_manual_endpoint(Some(g1_addr)).unwrap();
        assert_eq!(sessions.select_relay_endpoint_for_peer(Some(&peer), now), None);
    }
}
