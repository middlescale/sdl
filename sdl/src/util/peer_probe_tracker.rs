use crate::transport::TransportEndpoint;
use crossbeam_utils::atomic::AtomicCell;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub const PING_PROBE_TTL: Duration = Duration::from_secs(15);
const PUNCH_PROBE_TTL: Duration = Duration::from_secs(15);
const PROBE_CLEANUP_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PENDING_PINGS_PER_PEER: usize = 8;
const MAX_PENDING_PUNCHES_PER_PEER: usize = 1024;
const MIN_PING_PROBES_FOR_LOSS_RATE: u32 = 5;
const MAX_PING_PROBE_STATS_SAMPLES: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    Periodic,
    Immediate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingProbeToken {
    pub peer_ip: Ipv4Addr,
    pub endpoint: TransportEndpoint,
    pub epoch: u16,
    pub kind: ProbeKind,
    pub underlay_gen: u64,
    pub peer_session_id: u64,
    pub path_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchedPingProbe {
    pub raw_rtt_us: u64,
    pub sent_at: Instant,
    pub received_at: Instant,
    pub kind: ProbeKind,
    pub underlay_gen: u64,
    pub peer_session_id: u64,
    pub path_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingPingState {
    Reserved {
        expires_at: Instant,
    },
    Pending {
        sent_at: Instant,
        expires_at: Instant,
        sent_confirmed: bool,
    },
}

impl PendingPingState {
    fn expires_at(&self) -> Instant {
        match *self {
            Self::Reserved { expires_at } | Self::Pending { expires_at, .. } => expires_at,
        }
    }
}

#[derive(Clone, Debug)]
struct PendingPingProbe {
    endpoint: TransportEndpoint,
    epoch: u16,
    kind: ProbeKind,
    underlay_gen: u64,
    peer_session_id: u64,
    path_id: Option<u64>,
    state: PendingPingState,
    /// Ensures each confirmed periodic probe produces at most ONE missed-sample
    /// event across both next-heartbeat detection and TTL expiry cleanup.
    missed_reported: bool,
}

impl PendingPingProbe {
    fn matches_token(&self, token: &PingProbeToken) -> bool {
        self.endpoint == token.endpoint
            && self.epoch == token.epoch
            && self.kind == token.kind
            && self.underlay_gen == token.underlay_gen
            && self.peer_session_id == token.peer_session_id
            && self.path_id == token.path_id
    }
}

#[derive(Clone, Debug)]
struct PendingPunchProbe {
    addr: SocketAddr,
    expires_at: Instant,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PingProbeCounts {
    pub sent: u32,
    pub acked: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct PingProbeStats {
    sent: u32,
    acked: u32,
}

impl PingProbeStats {
    fn record_sent(&mut self) {
        if self.sent >= MAX_PING_PROBE_STATS_SAMPLES {
            self.sent = (self.sent / 2).max(self.acked);
            self.acked /= 2;
        }
        self.sent = self.sent.saturating_add(1);
    }

    fn record_acked(&mut self) {
        self.acked = self.acked.saturating_add(1).min(self.sent);
    }

    fn record_sent_and_acked(&mut self) {
        self.record_sent();
        self.record_acked();
    }

    fn loss_rate(&self) -> Option<f32> {
        if self.sent < MIN_PING_PROBES_FOR_LOSS_RATE {
            return None;
        }
        Some((self.sent.saturating_sub(self.acked)) as f32 / self.sent as f32)
    }
}

struct PingState {
    next_epoch: u16,
    pending: HashMap<Ipv4Addr, Vec<PendingPingProbe>>,
    /// Epochs that were previously issued for `(peer_ip, endpoint)` and
    /// invalidated (e.g., underlay change, path removal, eviction) before
    /// their TTL elapsed. Keeping them blocked until `expires_at` prevents a
    /// wrapped or newly issued probe from colliding with a late Pong carrying
    /// the same wire `(peer, endpoint, epoch)`.
    blocked_epochs: HashMap<(Ipv4Addr, TransportEndpoint), Vec<(u16, Instant)>>,
    /// Confirmed periodic probes whose TTL expired before matching a Pong and
    /// before being reported by a subsequent periodic send. Buffered here so
    /// ordinary `cleanup_at()` never swallows missing-sample events before
    /// maintenance drains them.
    expired_periodic_events: Vec<(Ipv4Addr, TransportEndpoint, Option<u64>, Instant)>,
    stats: HashMap<(Ipv4Addr, TransportEndpoint), PingProbeStats>,
}

impl PingState {
    fn new(capacity: usize) -> Self {
        Self {
            next_epoch: 1,
            pending: HashMap::with_capacity(capacity),
            blocked_epochs: HashMap::with_capacity(capacity),
            expired_periodic_events: Vec::new(),
            stats: HashMap::with_capacity(capacity),
        }
    }

    fn cleanup_at(&mut self, now: Instant) {
        let expired_events = &mut self.expired_periodic_events;
        self.pending.retain(|peer_ip, probes| {
            probes.retain(|probe| {
                let exp = probe.state.expires_at();
                if exp <= now {
                    if probe.kind == ProbeKind::Periodic
                        && !probe.missed_reported
                        && matches!(
                            probe.state,
                            PendingPingState::Pending {
                                sent_confirmed: true,
                                ..
                            }
                        )
                    {
                        expired_events.push((*peer_ip, probe.endpoint, probe.path_id, exp));
                    }
                    false
                } else {
                    true
                }
            });
            !probes.is_empty()
        });
        self.blocked_epochs.retain(|_, entries| {
            entries.retain(|(_, expires_at)| *expires_at > now);
            !entries.is_empty()
        });
    }

    fn block_epoch(
        &mut self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        epoch: u16,
        expires_at: Instant,
        now: Instant,
    ) {
        if epoch == 0 || expires_at <= now {
            return;
        }
        let entries = self.blocked_epochs.entry((peer_ip, endpoint)).or_default();
        entries.retain(|(existing_epoch, exp)| *exp > now && *existing_epoch != epoch);
        entries.push((epoch, expires_at));
    }

    fn epoch_in_use_for(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        epoch: u16,
        now: Instant,
    ) -> bool {
        if epoch == 0 {
            return true;
        }
        if self.pending.get(&peer_ip).is_some_and(|probes| {
            probes.iter().any(|probe| {
                probe.endpoint == endpoint
                    && probe.epoch == epoch
                    && probe.state.expires_at() > now
            })
        }) {
            return true;
        }
        self.blocked_epochs
            .get(&(peer_ip, endpoint))
            .is_some_and(|entries| {
                entries
                    .iter()
                    .any(|(blocked_epoch, expires_at)| *blocked_epoch == epoch && *expires_at > now)
            })
    }

    fn next_available_epoch(
        &mut self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        now: Instant,
    ) -> u16 {
        let mut candidate = if self.next_epoch == 0 {
            1
        } else {
            self.next_epoch
        };
        for _ in 0..u16::MAX {
            let next = if candidate == u16::MAX {
                1
            } else {
                candidate + 1
            };
            if !self.epoch_in_use_for(peer_ip, endpoint, candidate, now) {
                self.next_epoch = next;
                return candidate;
            }
            candidate = next;
        }
        let chosen = candidate;
        self.next_epoch = if chosen == u16::MAX { 1 } else { chosen + 1 };
        chosen
    }
}

pub struct PeerProbeTracker {
    last_cleanup_at: AtomicCell<Instant>,
    ping_state: Mutex<PingState>,
    pending_punches: Mutex<HashMap<Ipv4Addr, Vec<PendingPunchProbe>>>,
}

impl PeerProbeTracker {
    pub fn new(capacity: usize) -> Self {
        Self {
            last_cleanup_at: AtomicCell::new(Instant::now()),
            ping_state: Mutex::new(PingState::new(capacity)),
            pending_punches: Mutex::new(HashMap::with_capacity(capacity)),
        }
    }

    /// Reserves an epoch and dedup slot (for `ProbeKind::Immediate`) before
    /// building the encrypted Ping payload. Does NOT increment `sent` stats.
    pub fn allocate_epoch(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        kind: ProbeKind,
        underlay_gen: u64,
        peer_session_id: u64,
        path_id: Option<u64>,
    ) -> Option<PingProbeToken> {
        self.allocate_epoch_at(
            peer_ip,
            endpoint,
            kind,
            underlay_gen,
            peer_session_id,
            path_id,
            Instant::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn allocate_epoch_at(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        kind: ProbeKind,
        underlay_gen: u64,
        peer_session_id: u64,
        path_id: Option<u64>,
        now: Instant,
    ) -> Option<PingProbeToken> {
        let mut state = self.ping_state.lock();
        state.cleanup_at(now);
        if kind == ProbeKind::Immediate
            && state.pending.get(&peer_ip).is_some_and(|probes| {
                probes
                    .iter()
                    .any(|probe| probe.endpoint == endpoint && probe.state.expires_at() > now)
            })
        {
            return None;
        }
        let epoch = state.next_available_epoch(peer_ip, endpoint, now);
        let probes = state.pending.entry(peer_ip).or_default();
        probes.push(PendingPingProbe {
            endpoint,
            epoch,
            kind,
            underlay_gen,
            peer_session_id,
            path_id,
            state: PendingPingState::Reserved {
                expires_at: now + PING_PROBE_TTL,
            },
            missed_reported: false,
        });
        if probes.len() > MAX_PENDING_PINGS_PER_PEER {
            let drop_count = probes.len() - MAX_PENDING_PINGS_PER_PEER;
            let evicted: Vec<_> = probes.drain(..drop_count).collect();
            for ev in evicted {
                state.block_epoch(peer_ip, ev.endpoint, ev.epoch, ev.state.expires_at(), now);
            }
        }
        Some(PingProbeToken {
            peer_ip,
            endpoint,
            epoch,
            kind,
            underlay_gen,
            peer_session_id,
            path_id,
        })
    }

    /// Releases a pre-send epoch reservation when packet building produces no
    /// packets or fails. Never increments `sent` or loss counters.
    pub fn release_ping_probe(&self, token: PingProbeToken) {
        let mut state = self.ping_state.lock();
        let Some(probes) = state.pending.get_mut(&token.peer_ip) else {
            return;
        };
        if let Some(index) = probes.iter().position(|probe| {
            probe.matches_token(&token)
                && matches!(probe.state, PendingPingState::Reserved { .. })
        }) {
            probes.swap_remove(index);
            if probes.is_empty() {
                state.pending.remove(&token.peer_ip);
            }
        }
    }

    /// Transitions a reserved probe to `Pending` with its monotonic send
    /// timestamp right before the first packet is handed to the socket.
    /// Returns `false` if the reservation no longer exists (e.g. invalidated).
    pub fn register_ping_probe(&self, token: PingProbeToken, sent_at: Instant) -> bool {
        let mut state = self.ping_state.lock();
        let Some(probes) = state.pending.get_mut(&token.peer_ip) else {
            return false;
        };
        let Some(probe) = probes.iter_mut().find(|probe| {
            probe.matches_token(&token)
                && matches!(probe.state, PendingPingState::Reserved { .. })
        }) else {
            return false;
        };
        probe.state = PendingPingState::Pending {
            sent_at,
            expires_at: sent_at + PING_PROBE_TTL,
            sent_confirmed: false,
        };
        true
    }

    /// Marks the logical probe as sent once the first packet in the send loop
    /// succeeds. Subsequent sends for the same logical probe (e.g. grace
    /// cipher) or a fast Pong that already consumed the probe will not double-
    /// count `sent` or resurrect the consumed entry.
    pub fn confirm_ping_probe_sent(&self, token: PingProbeToken) {
        let mut state = self.ping_state.lock();
        let Some(probes) = state.pending.get_mut(&token.peer_ip) else {
            return;
        };
        let Some(probe) = probes.iter_mut().find(|probe| probe.matches_token(&token)) else {
            return;
        };
        if let PendingPingState::Pending {
            ref mut sent_confirmed,
            ..
        } = probe.state
        {
            if !*sent_confirmed {
                *sent_confirmed = true;
                state
                    .stats
                    .entry((token.peer_ip, token.endpoint))
                    .or_default()
                    .record_sent();
            }
        }
    }

    /// Cancels a pending probe ONLY when every packet send failed and the
    /// probe was not yet confirmed or consumed by an incoming Pong.
    pub fn cancel_ping_probe(&self, token: PingProbeToken) {
        let mut state = self.ping_state.lock();
        let Some(probes) = state.pending.get_mut(&token.peer_ip) else {
            return;
        };
        if let Some(index) = probes.iter().position(|probe| {
            probe.matches_token(&token)
                && matches!(
                    probe.state,
                    PendingPingState::Reserved { .. }
                        | PendingPingState::Pending {
                            sent_confirmed: false,
                            ..
                        }
                )
        }) {
            probes.swap_remove(index);
            if probes.is_empty() {
                state.pending.remove(&token.peer_ip);
            }
        }
    }

    /// Atomically matches and consumes an incoming Pong against a pending
    /// probe, validating `(peer_ip, endpoint, epoch)`, TTL, `underlay_gen`,
    /// `peer_session_id`, and `path_id`.
    ///
    /// - If `probe.path_id` is `Some(pid)`, `current_path_id` must match
    ///   `Some(pid)`.
    /// - If `probe.path_id` is `None` (candidate probe during initial path
    ///   creation), any current path state in the same `underlay_gen` and
    ///   `peer_session_id` is accepted.
    #[allow(clippy::too_many_arguments)]
    pub fn match_ping_response_at(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        epoch: u16,
        received_at: Instant,
        current_underlay_gen: u64,
        current_peer_session_id: u64,
        current_path_id: Option<u64>,
    ) -> Option<MatchedPingProbe> {
        if epoch == 0 {
            return None;
        }
        let mut state = self.ping_state.lock();
        state.cleanup_at(received_at);
        let probes = state.pending.get_mut(&peer_ip)?;
        let index = probes.iter().position(|probe| {
            probe.endpoint == endpoint
                && probe.epoch == epoch
                && matches!(probe.state, PendingPingState::Pending { .. })
                && probe.state.expires_at() > received_at
        })?;
        let probe = probes.swap_remove(index);
        if probes.is_empty() {
            state.pending.remove(&peer_ip);
        }
        let PendingPingState::Pending {
            sent_at,
            expires_at,
            sent_confirmed,
        } = probe.state
        else {
            return None;
        };

        // Keep consumed epoch blocked until its TTL expires so wrapped epochs
        // cannot collide with duplicate/reordered Pongs for the same wire ID.
        state.block_epoch(peer_ip, endpoint, epoch, expires_at, received_at);

        let path_matches = match probe.path_id {
            Some(expected) => current_path_id == Some(expected),
            None => true,
        };
        if probe.underlay_gen != current_underlay_gen
            || probe.peer_session_id != current_peer_session_id
            || !path_matches
        {
            return None;
        }
        let raw_rtt = received_at.checked_duration_since(sent_at)?;
        let raw_rtt_us = raw_rtt.as_micros().min(u64::MAX as u128) as u64;

        let stats = state.stats.entry((peer_ip, endpoint)).or_default();
        if sent_confirmed {
            stats.record_acked();
        } else {
            // Fast Pong arrived before the sender thread called
            // `confirm_ping_probe_sent`: credit both sent and acked once.
            stats.record_sent_and_acked();
        }

        Some(MatchedPingProbe {
            raw_rtt_us,
            sent_at,
            received_at,
            kind: probe.kind,
            underlay_gen: probe.underlay_gen,
            peer_session_id: probe.peer_session_id,
            path_id: probe.path_id,
        })
    }

    /// Checks and consumes any unacked periodic probe (either still pending or
    /// already buffered by TTL cleanup) for `(peer_ip, endpoint, path_id)`.
    /// Marks any still-pending periodic probe as `missed_reported = true` so a
    /// subsequent TTL expiry will NOT emit a duplicate missed-sample event.
    pub fn consume_unacked_periodic_probe_missed_at(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        path_id: Option<u64>,
        now: Instant,
    ) -> bool {
        let mut state = self.ping_state.lock();
        state.cleanup_at(now);
        let mut missed = false;
        let before = state.expired_periodic_events.len();
        state
            .expired_periodic_events
            .retain(|(ip, ep, pid, _)| !(*ip == peer_ip && *ep == endpoint && *pid == path_id));
        if state.expired_periodic_events.len() != before {
            missed = true;
        }
        if let Some(probes) = state.pending.get_mut(&peer_ip) {
            for probe in probes.iter_mut() {
                if probe.endpoint == endpoint
                    && probe.kind == ProbeKind::Periodic
                    && probe.path_id == path_id
                    && !probe.missed_reported
                    && matches!(
                        probe.state,
                        PendingPingState::Pending {
                            sent_confirmed: true,
                            expires_at,
                            ..
                        } if expires_at > now
                    )
                {
                    probe.missed_reported = true;
                    missed = true;
                }
            }
        }
        missed
    }

    /// Drains all confirmed periodic probes whose TTL has expired at `now`
    /// (including any moved into the buffer by earlier `cleanup_at` calls).
    /// Each confirmed periodic probe produces at most one missed-sample event.
    pub fn drain_expired_periodic_probes_at(
        &self,
        now: Instant,
    ) -> Vec<(Ipv4Addr, TransportEndpoint, Option<u64>, Instant)> {
        let mut state = self.ping_state.lock();
        state.cleanup_at(now);
        std::mem::take(&mut state.expired_periodic_events)
    }

    pub fn next_periodic_probe_expiry(&self) -> Option<Instant> {
        let state = self.ping_state.lock();
        let buffered = state
            .expired_periodic_events
            .iter()
            .map(|(_, _, _, exp)| *exp)
            .min();
        let pending = state
            .pending
            .values()
            .flat_map(|probes| probes.iter())
            .filter_map(|probe| match probe.state {
                PendingPingState::Pending {
                    sent_confirmed: true,
                    expires_at,
                    ..
                } if probe.kind == ProbeKind::Periodic && !probe.missed_reported => {
                    Some(expires_at)
                }
                _ => None,
            })
            .min();
        match (buffered, pending) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Invalidates all pending/reserved probes for a specific path (e.g. when
    /// a route is removed or fails), keeping their epochs blocked until TTL.
    pub fn invalidate_path_at(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        now: Instant,
    ) {
        let mut state = self.ping_state.lock();
        let mut to_block = Vec::new();
        if let Some(probes) = state.pending.get_mut(&peer_ip) {
            probes.retain(|probe| {
                if probe.endpoint == endpoint {
                    to_block.push((probe.epoch, probe.state.expires_at()));
                    false
                } else {
                    true
                }
            });
            if probes.is_empty() {
                state.pending.remove(&peer_ip);
            }
        }
        state
            .expired_periodic_events
            .retain(|(ip, ep, _, _)| !(*ip == peer_ip && *ep == endpoint));
        for (epoch, expires_at) in to_block {
            state.block_epoch(peer_ip, endpoint, epoch, expires_at, now);
        }
        state.stats.remove(&(peer_ip, endpoint));
    }

    /// Invalidates all pending/reserved probes for a removed/reset peer.
    pub fn invalidate_peer_at(&self, peer_ip: Ipv4Addr, now: Instant) {
        let mut state = self.ping_state.lock();
        if let Some(probes) = state.pending.remove(&peer_ip) {
            for probe in probes {
                state.block_epoch(
                    peer_ip,
                    probe.endpoint,
                    probe.epoch,
                    probe.state.expires_at(),
                    now,
                );
            }
        }
        state
            .expired_periodic_events
            .retain(|(ip, _, _, _)| *ip != peer_ip);
        state.stats.retain(|(ip, _), _| *ip != peer_ip);
    }

    pub fn ping_loss_rate(&self, peer_ip: Ipv4Addr, endpoint: TransportEndpoint) -> Option<f32> {
        self.ping_state
            .lock()
            .stats
            .get(&(peer_ip, endpoint))
            .and_then(PingProbeStats::loss_rate)
    }

    #[cfg(test)]
    pub fn ping_probe_counts(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
    ) -> PingProbeCounts {
        self.ping_state
            .lock()
            .stats
            .get(&(peer_ip, endpoint))
            .map(|stats| PingProbeCounts {
                sent: stats.sent,
                acked: stats.acked,
            })
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub fn set_next_epoch_for_test(&self, next_epoch: u16) {
        self.ping_state.lock().next_epoch = next_epoch;
    }

    pub fn record_punch_probe(&self, peer_ip: Ipv4Addr, addr: SocketAddr) {
        self.maybe_cleanup();
        let mut pending = self.pending_punches.lock();
        let probes = pending.entry(peer_ip).or_default();
        probes.retain(|probe| probe.expires_at > Instant::now() && probe.addr != addr);
        probes.push(PendingPunchProbe {
            addr,
            expires_at: Instant::now() + PUNCH_PROBE_TTL,
        });
        if probes.len() > MAX_PENDING_PUNCHES_PER_PEER {
            let drop_count = probes.len() - MAX_PENDING_PUNCHES_PER_PEER;
            probes.drain(..drop_count);
        }
    }

    pub fn match_punch_response(&self, peer_ip: Ipv4Addr, addr: SocketAddr) -> bool {
        self.maybe_cleanup();
        let mut pending = self.pending_punches.lock();
        let Some(probes) = pending.get_mut(&peer_ip) else {
            return false;
        };
        probes.retain(|probe| probe.expires_at > Instant::now());
        if let Some(index) = probes.iter().position(|probe| probe.addr == addr) {
            probes.swap_remove(index);
            if probes.is_empty() {
                pending.remove(&peer_ip);
            }
            true
        } else {
            false
        }
    }

    /// Pending probes and their loss samples describe the old underlay. They
    /// must not validate routes after a suspend/resume transition. Previously
    /// issued epochs remain blocked until their TTL expires so post-resume
    /// probes cannot collide with delayed pre-resume Pongs.
    pub fn clear(&self) {
        self.clear_at(Instant::now());
    }

    pub fn clear_at(&self, now: Instant) {
        {
            let mut state = self.ping_state.lock();
            let old_pending = std::mem::take(&mut state.pending);
            for (peer_ip, probes) in old_pending {
                for probe in probes {
                    state.block_epoch(
                        peer_ip,
                        probe.endpoint,
                        probe.epoch,
                        probe.state.expires_at(),
                        now,
                    );
                }
            }
            state.expired_periodic_events.clear();
            state.stats.clear();
            state.cleanup_at(now);
        }
        self.pending_punches.lock().clear();
        self.last_cleanup_at.store(now);
    }

    fn maybe_cleanup(&self) {
        let now = Instant::now();
        let last = self.last_cleanup_at.load();
        if now.saturating_duration_since(last) < PROBE_CLEANUP_INTERVAL {
            return;
        }
        self.last_cleanup_at.store(now);
        self.ping_state.lock().cleanup_at(now);
        self.pending_punches.lock().retain(|_, probes| {
            probes.retain(|probe| probe.expires_at > now);
            !probes.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{PeerProbeTracker, PingProbeCounts, ProbeKind, PING_PROBE_TTL};
    use crate::transport::{ConnectProtocol, TransportEndpoint};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::time::{Duration, Instant};

    fn ep(port: u16) -> TransportEndpoint {
        TransportEndpoint::new(
            ConnectProtocol::UDP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), port)),
        )
    }

    #[test]
    fn ping_probe_must_match_epoch_endpoint_generation_session_and_path() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let other_endpoint = ep(3001);
        let t0 = Instant::now();

        let token = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 10, Some(7), t0)
            .expect("allocate");
        assert!(tracker.register_ping_probe(token, t0));
        tracker.confirm_ping_probe_sent(token);

        // Wrong epoch / wrong endpoint do not consume the real probe.
        assert!(tracker
            .match_ping_response_at(
                peer,
                endpoint,
                token.epoch.wrapping_add(1),
                t0 + Duration::from_millis(5),
                1,
                10,
                Some(7),
            )
            .is_none());
        assert!(tracker
            .match_ping_response_at(
                peer,
                other_endpoint,
                token.epoch,
                t0 + Duration::from_millis(5),
                1,
                10,
                Some(7),
            )
            .is_none());

        let matched = tracker
            .match_ping_response_at(
                peer,
                endpoint,
                token.epoch,
                t0 + Duration::from_micros(12_345),
                1,
                10,
                Some(7),
            )
            .expect("valid pong");
        assert_eq!(matched.raw_rtt_us, 12_345);
        assert_eq!(matched.sent_at, t0);

        // Duplicate pong is rejected.
        assert!(tracker
            .match_ping_response_at(
                peer,
                endpoint,
                token.epoch,
                t0 + Duration::from_millis(20),
                1,
                10,
                Some(7),
            )
            .is_none());
    }

    #[test]
    fn stale_generation_session_or_path_id_rejects_and_consumes_probe() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let t0 = Instant::now();

        for (case, gen, sess, path) in [
            ("old underlay", 2, 10, Some(7)),
            ("old session", 1, 11, Some(7)),
            ("recreated path", 1, 10, Some(8)),
            ("removed path", 1, 10, None),
        ] {
            let token = tracker
                .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 10, Some(7), t0)
                .expect(case);
            assert!(tracker.register_ping_probe(token, t0));
            tracker.confirm_ping_probe_sent(token);
            assert!(
                tracker
                    .match_ping_response_at(
                        peer,
                        endpoint,
                        token.epoch,
                        t0 + Duration::from_millis(3),
                        gen,
                        sess,
                        path,
                    )
                    .is_none(),
                "case={case}"
            );
            // Probe was consumed; even passing original IDs later must fail.
            assert!(tracker
                .match_ping_response_at(
                    peer,
                    endpoint,
                    token.epoch,
                    t0 + Duration::from_millis(4),
                    1,
                    10,
                    Some(7),
                )
                .is_none());
        }
    }

    #[test]
    fn candidate_probe_without_path_id_succeeds_during_initial_route_creation() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let t0 = Instant::now();

        let token = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Immediate, 3, 20, None, t0)
            .expect("allocate");
        assert!(tracker.register_ping_probe(token, t0));
        tracker.confirm_ping_probe_sent(token);

        let matched = tracker
            .match_ping_response_at(
                peer,
                endpoint,
                token.epoch,
                t0 + Duration::from_micros(850),
                3,
                20,
                None,
            )
            .expect("candidate probe matches");
        assert_eq!(matched.raw_rtt_us, 850);
    }

    #[test]
    fn immediate_ping_probe_is_deduplicated_by_peer_and_route() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let t0 = Instant::now();

        let token = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Immediate, 1, 1, Some(1), t0)
            .expect("first");
        assert!(tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Immediate, 1, 1, Some(1), t0)
            .is_none());
        // Releasing reservation frees the dedup slot without touching stats.
        tracker.release_ping_probe(token);
        assert_eq!(
            tracker.ping_probe_counts(peer, endpoint),
            PingProbeCounts { sent: 0, acked: 0 }
        );
        assert!(tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Immediate, 1, 1, Some(1), t0)
            .is_some());
    }

    #[test]
    fn build_failure_all_send_failure_and_fast_pong_accounting() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let t0 = Instant::now();

        // 1. Packet build failure -> 0/0.
        let tok_build_fail = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t0)
            .unwrap();
        tracker.release_ping_probe(tok_build_fail);
        assert_eq!(
            tracker.ping_probe_counts(peer, endpoint),
            PingProbeCounts { sent: 0, acked: 0 }
        );

        // 2. All sends failed -> cancel_ping_probe -> 0/0.
        let tok_send_fail = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t0)
            .unwrap();
        assert!(tracker.register_ping_probe(tok_send_fail, t0));
        tracker.cancel_ping_probe(tok_send_fail);
        assert_eq!(
            tracker.ping_probe_counts(peer, endpoint),
            PingProbeCounts { sent: 0, acked: 0 }
        );
        assert!(tracker
            .match_ping_response_at(
                peer,
                endpoint,
                tok_send_fail.epoch,
                t0 + Duration::from_millis(1),
                1,
                1,
                Some(1),
            )
            .is_none());

        // 3. First send succeeded and Pong beat confirm_ping_probe_sent, then
        //    second grace cipher send failed -> 1/1 without double-counting.
        let tok_fast_pong = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t0)
            .unwrap();
        assert!(tracker.register_ping_probe(tok_fast_pong, t0));
        let matched = tracker
            .match_ping_response_at(
                peer,
                endpoint,
                tok_fast_pong.epoch,
                t0 + Duration::from_micros(420),
                1,
                1,
                Some(1),
            )
            .expect("fast pong matches before confirm");
        assert_eq!(matched.raw_rtt_us, 420);
        // Sender thread now confirms the first packet (and does not cancel
        // because sent_ok_count == 1).
        tracker.confirm_ping_probe_sent(tok_fast_pong);
        // Even an erroneous cancel after consumption must be a no-op.
        tracker.cancel_ping_probe(tok_fast_pong);
        assert_eq!(
            tracker.ping_probe_counts(peer, endpoint),
            PingProbeCounts { sent: 1, acked: 1 }
        );
    }

    #[test]
    fn epoch_wraparound_skips_zero_and_active_or_blocked_epochs() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let t0 = Instant::now();

        tracker.set_next_epoch_for_test(u16::MAX);
        let tok_max = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t0)
            .unwrap();
        assert_eq!(tok_max.epoch, u16::MAX);
        assert!(tracker.register_ping_probe(tok_max, t0));
        tracker.confirm_ping_probe_sent(tok_max);

        // Next wraps to 1 (never 0).
        let tok_one = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t0)
            .unwrap();
        assert_eq!(tok_one.epoch, 1);
        assert!(tracker.register_ping_probe(tok_one, t0));
        tracker.confirm_ping_probe_sent(tok_one);

        // Underlay clear moves epoch 1 and 65535 to blocked_epochs until TTL.
        tracker.clear_at(t0 + Duration::from_secs(1));
        tracker.set_next_epoch_for_test(u16::MAX);
        let tok_after_clear = tracker
            .allocate_epoch_at(
                peer,
                endpoint,
                ProbeKind::Periodic,
                2,
                1,
                Some(1),
                t0 + Duration::from_secs(1),
            )
            .unwrap();
        // Both u16::MAX and 1 are still blocked until TTL expires -> skips to 2.
        assert_eq!(tok_after_clear.epoch, 2);

        // After TTL expires, u16::MAX can be used again.
        tracker.set_next_epoch_for_test(u16::MAX);
        let tok_after_ttl = tracker
            .allocate_epoch_at(
                peer,
                endpoint,
                ProbeKind::Periodic,
                2,
                1,
                Some(1),
                t0 + PING_PROBE_TTL + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(tok_after_ttl.epoch, u16::MAX);
    }

    #[test]
    fn reversed_monotonic_timestamp_and_expired_probe_are_rejected() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let t1 = Instant::now() + Duration::from_secs(20);

        let tok_rev = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t1)
            .unwrap();
        assert!(tracker.register_ping_probe(tok_rev, t1));
        tracker.confirm_ping_probe_sent(tok_rev);
        assert!(tracker
            .match_ping_response_at(
                peer,
                endpoint,
                tok_rev.epoch,
                t1 - Duration::from_millis(1),
                1,
                1,
                Some(1),
            )
            .is_none());

        let tok_exp = tracker
            .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t1)
            .unwrap();
        assert!(tracker.register_ping_probe(tok_exp, t1));
        tracker.confirm_ping_probe_sent(tok_exp);
        assert!(tracker
            .match_ping_response_at(
                peer,
                endpoint,
                tok_exp.epoch,
                t1 + PING_PROBE_TTL,
                1,
                1,
                Some(1),
            )
            .is_none());
    }

    #[test]
    fn ping_loss_rate_uses_recent_ping_probe_results() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let endpoint = ep(3000);
        let t0 = Instant::now();
        for i in 0..5 {
            let token = tracker
                .allocate_epoch_at(peer, endpoint, ProbeKind::Periodic, 1, 1, Some(1), t0)
                .unwrap();
            assert!(tracker.register_ping_probe(token, t0));
            tracker.confirm_ping_probe_sent(token);
            if i < 3 {
                assert!(tracker
                    .match_ping_response_at(
                        peer,
                        endpoint,
                        token.epoch,
                        t0 + Duration::from_millis(5),
                        1,
                        1,
                        Some(1),
                    )
                    .is_some());
            }
        }

        let loss = tracker
            .ping_loss_rate(peer, endpoint)
            .expect("loss rate after enough samples");
        assert!((loss - 0.4).abs() < f32::EPSILON);
    }

    #[test]
    fn punch_probe_must_match_addr() {
        let tracker = PeerProbeTracker::new(4);
        let peer = Ipv4Addr::new(10, 0, 0, 3);
        let addr: SocketAddr = "203.0.113.10:4000".parse().unwrap();
        tracker.record_punch_probe(peer, addr);

        assert!(!tracker.match_punch_response(peer, "203.0.113.10:4001".parse().unwrap()));
        assert!(tracker.match_punch_response(peer, addr));
        assert!(!tracker.match_punch_response(peer, addr));
    }

    #[test]
    fn cleanup_by_other_probe_never_swallows_expired_periodic_missed_event() {
        let tracker = PeerProbeTracker::new(4);
        let peer_a = Ipv4Addr::new(10, 0, 0, 2);
        let peer_b = Ipv4Addr::new(10, 0, 0, 3);
        let ep_a = ep(3000);
        let ep_b = ep(3001);
        let t0 = Instant::now();

        let tok_a = tracker
            .allocate_epoch_at(peer_a, ep_a, ProbeKind::Periodic, 1, 1, Some(10), t0)
            .unwrap();
        assert!(tracker.register_ping_probe(tok_a, t0));
        tracker.confirm_ping_probe_sent(tok_a);

        // After tok_a expires, an unrelated peer operation runs cleanup_at().
        let t_exp = t0 + PING_PROBE_TTL + Duration::from_secs(1);
        let tok_b = tracker
            .allocate_epoch_at(peer_b, ep_b, ProbeKind::Periodic, 1, 1, Some(20), t_exp)
            .unwrap();
        tracker.release_ping_probe(tok_b);

        // Maintenance drain MUST still observe peer_a's expired periodic probe exactly once!
        let drained = tracker.drain_expired_periodic_probes_at(t_exp);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].0, peer_a);
        assert_eq!(drained[0].1, ep_a);
        assert_eq!(drained[0].2, Some(10));
        assert!(tracker.drain_expired_periodic_probes_at(t_exp).is_empty());

        // Conversely, if next periodic send already consumed an unacked probe
        // before TTL expiry, later TTL expiry must NOT emit a duplicate event.
        let tok_a2 = tracker
            .allocate_epoch_at(peer_a, ep_a, ProbeKind::Periodic, 1, 1, Some(10), t_exp)
            .unwrap();
        assert!(tracker.register_ping_probe(tok_a2, t_exp));
        tracker.confirm_ping_probe_sent(tok_a2);
        assert!(tracker.consume_unacked_periodic_probe_missed_at(
            peer_a,
            ep_a,
            Some(10),
            t_exp + Duration::from_secs(10),
        ));
        assert!(tracker
            .drain_expired_periodic_probes_at(t_exp + PING_PROBE_TTL + Duration::from_secs(1))
            .is_empty());
    }
}
