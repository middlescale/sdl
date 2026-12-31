use fnv::{FnvHashMap, FnvHashSet};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossbeam_utils::atomic::AtomicCell;
use parking_lot::RwLock;

use crate::data_plane::route::{canonical_endpoint_key, Route, DEFAULT_RT};
use crate::data_plane::route_state::{PathClass, RouteKind, RouteState, SelectionReason};
use crate::data_plane::use_channel_type::UseChannelType;
use crate::transport::TransportEndpoint;
use crate::util::{MatchedPingProbe, ProbeKind};

type RouteLiveness = AtomicCell<Instant>;
type PeerActivityMap = FnvHashMap<Ipv4Addr, PeerActivity>;

// Payloads can be much more frequent than the idle window needs.  Updating at
// this cadence keeps a busy peer active without serialising every packet on a
// map write lock.
const PEER_ACTIVITY_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Active paths re-check their OS route classification after 30 s.
pub(crate) const PATH_CLASS_RECHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Any cached LAN/routed classification expires hard at 60 s from query start.
pub(crate) const PATH_CLASS_MAX_AGE: Duration = Duration::from_secs(60);

/// Default same-tier hysteresis parameters (SDL-ARCH-005 §4).
pub(crate) const HYSTERESIS_CONSECUTIVE_ROUNDS: u32 = 3;
pub(crate) const HYSTERESIS_MIN_IMPROVEMENT_US: u64 = 2_000;
const HYSTERESIS_IMPROVEMENT_NUM: u64 = 20;
const HYSTERESIS_IMPROVEMENT_DEN: u64 = 100;

#[derive(Clone, Copy, Debug)]
pub(crate) struct DirectRouteSelection {
    pub path_id: u64,
    pub route: Route,
    pub reason: SelectionReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PathIdentitySnapshot {
    pub underlay_gen: u64,
    pub peer_session_id: u64,
    pub path_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClassificationRecheckCandidate {
    pub peer_ip: Ipv4Addr,
    pub endpoint: TransportEndpoint,
    pub underlay_gen: u64,
    pub path_id: u64,
}

#[derive(Clone, Copy, Debug)]
struct ActiveDirectSelection {
    path_id: u64,
    reason: SelectionReason,
    /// Effective tier rank when `active_direct` was chosen (`0` = LAN when
    /// LAN-first is active, `1` = non-LAN). If the cached winner loses LAN
    /// priority (e.g. 60 s classification expiry), it must NOT stay pinned via
    /// hysteresis — re-select immediately by current tier + SRTT (§3.1).
    selected_tier: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChallengerProgress {
    last_winner_seq: u64,
    last_challenger_seq: u64,
    consecutive_wins: u32,
}

#[derive(Clone, Copy, Debug)]
struct PathClassificationState {
    class: PathClass,
    /// Monotonic timestamp when the query producing `class` started.
    /// 60 s hard expiry is computed strictly from this timestamp.
    query_started_at: Option<Instant>,
    /// Monotonic timestamp when the most recent attempt (success or failure)
    /// started, governing the 30 s recheck / retry minimum interval.
    last_attempt_started_at: Option<Instant>,
    last_query_seq: u64,
}

impl PathClassificationState {
    fn new(kind: RouteKind) -> Self {
        Self {
            class: if kind == RouteKind::GatewayRelay {
                PathClass::GatewayRelay
            } else {
                PathClass::Unknown
            },
            query_started_at: None,
            last_attempt_started_at: None,
            last_query_seq: 0,
        }
    }

    fn effective_class_at(&self, kind: RouteKind, now: Instant) -> PathClass {
        if kind == RouteKind::GatewayRelay {
            return PathClass::GatewayRelay;
        }
        match self.class {
            PathClass::Lan | PathClass::Routed => match self.query_started_at {
                Some(started) if now.saturating_duration_since(started) < PATH_CLASS_MAX_AGE => {
                    self.class
                }
                _ => PathClass::Unknown,
            },
            PathClass::Unknown => PathClass::Unknown,
            PathClass::GatewayRelay => PathClass::GatewayRelay,
        }
    }

    fn needs_recheck_at(&self, now: Instant) -> bool {
        match self.last_attempt_started_at {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= PATH_CLASS_RECHECK_INTERVAL,
        }
    }
}

struct PathEntry {
    path_id: u64,
    created_at: Instant,
    route: Route,
    liveness: RouteLiveness,
    last_rtt_us: Option<u64>,
    srtt_us: Option<u64>,
    last_sample_at: Option<Instant>,
    last_accepted_sent_at: Option<Instant>,
    sample_seq: u64,
    /// Advances at most once per valid periodic probe sample (not from
    /// immediate probes or samples from closed/missed rounds).
    hysteresis_sample_seq: u64,
    /// Late periodic Pongs with `sent_at < closed_round_before` belong to a
    /// round already declared missed and must not credit hysteresis rounds.
    closed_round_before: Option<Instant>,
    classification: PathClassificationState,
}

impl PathEntry {
    fn new(path_id: u64, route: Route, now: Instant) -> Self {
        let measured = route.has_measured_rt();
        let last_rtt_us = if measured {
            route.rtt_last_us.or_else(|| Some((route.rt as u64) * 1000))
        } else {
            None
        };
        let srtt_us = if measured {
            route.srtt_us.or(last_rtt_us)
        } else {
            None
        };
        let mut route = route;
        route.rtt_last_us = last_rtt_us;
        route.srtt_us = srtt_us;
        Self {
            path_id,
            created_at: now,
            route,
            liveness: AtomicCell::new(now),
            last_rtt_us,
            srtt_us,
            last_sample_at: measured.then_some(now),
            last_accepted_sent_at: None,
            sample_seq: u64::from(measured),
            hysteresis_sample_seq: 0,
            closed_round_before: None,
            classification: PathClassificationState::new(route.kind),
        }
    }

    fn is_live_at(&self, stale_timeout: Duration, now: Instant) -> bool {
        !self.route.is_p2p() || now.saturating_duration_since(self.liveness.load()) < stale_timeout
    }

    fn is_measured_direct(&self) -> bool {
        self.route.is_p2p()
            && self.route.rt >= 0
            && self.route.rt != DEFAULT_RT
            && self.srtt_us.is_some()
    }

    fn effective_class_at(&self, now: Instant) -> PathClass {
        self.classification.effective_class_at(self.route.kind, now)
    }

    fn materialized_route_at(&self, now: Instant) -> Route {
        let mut route = self.route;
        route.rtt_last_us = self.last_rtt_us;
        route.srtt_us = self.srtt_us;
        route.sample_age_ms = self
            .last_sample_at
            .map(|ts| now.saturating_duration_since(ts).as_millis().min(u64::MAX as u128) as u64);
        route.path_class = self.effective_class_at(now);
        route
    }
}

struct PeerRouteEntry {
    session_id: u64,
    paths: Vec<PathEntry>,
    active_direct: Option<ActiveDirectSelection>,
    hysteresis: HashMap<u64, ChallengerProgress>,
}

impl PeerRouteEntry {
    fn new(session_id: u64) -> Self {
        Self {
            session_id,
            paths: Vec::with_capacity(4),
            active_direct: None,
            hysteresis: HashMap::new(),
        }
    }
}

type RouteMap = FnvHashMap<Ipv4Addr, PeerRouteEntry>;

pub(crate) struct RouteTable {
    routes: RwLock<RouteMap>,
    peer_sessions: RwLock<FnvHashMap<Ipv4Addr, u64>>,
    peer_activity: RwLock<PeerActivityMap>,
    direct_endpoints: RwLock<FnvHashSet<TransportEndpoint>>,
    latency_first: bool,
    lan_first_enabled: bool,
    use_channel_type: AtomicCell<UseChannelType>,
    underlay_gen: AtomicU64,
    next_path_id: AtomicU64,
    next_peer_session_id: AtomicU64,
}

pub(super) struct StaleRouteCandidate {
    pub peer_ip: Ipv4Addr,
    pub route: Route,
    last_read: Instant,
}

pub(super) struct RouteMaintenanceSnapshot {
    pub expired: Vec<StaleRouteCandidate>,
    pub next_deadline: Option<Instant>,
}

struct PeerActivity {
    // A timeout may claim recovery before the peer has ever carried payload.
    // Such a marker must not make the peer appear active in the UI.
    last_payload: AtomicCell<Option<Instant>>,
    direct_recovery_requested: AtomicCell<bool>,
}

impl PeerActivity {
    fn new(last_payload: Option<Instant>) -> Self {
        Self {
            last_payload: AtomicCell::new(last_payload),
            direct_recovery_requested: AtomicCell::new(false),
        }
    }
}

pub(crate) fn hysteresis_threshold_us(current_srtt_us: u64) -> u64 {
    HYSTERESIS_MIN_IMPROVEMENT_US.max(
        current_srtt_us.saturating_mul(HYSTERESIS_IMPROVEMENT_NUM) / HYSTERESIS_IMPROVEMENT_DEN,
    )
}

fn candidate_beats_winner_with_hysteresis(winner_srtt_us: u64, candidate_srtt_us: u64) -> bool {
    let threshold = hysteresis_threshold_us(winner_srtt_us);
    winner_srtt_us.saturating_sub(candidate_srtt_us) >= threshold
}

fn update_srtt_us(previous: Option<u64>, raw_rtt_us: u64) -> u64 {
    match previous {
        None => raw_rtt_us,
        Some(prev) => ((u128::from(prev) * 3 + u128::from(raw_rtt_us)) / 4) as u64,
    }
}

fn tier_rank(class: PathClass, lan_first_enabled: bool, latency_first: bool) -> u8 {
    if !lan_first_enabled || latency_first {
        0
    } else if class == PathClass::Lan {
        0
    } else {
        1
    }
}

impl RouteTable {
    pub(crate) fn new(use_channel_type: UseChannelType, latency_first: bool) -> Self {
        Self::with_policy(use_channel_type, latency_first, true)
    }

    pub(crate) fn with_policy(
        use_channel_type: UseChannelType,
        latency_first: bool,
        lan_first_enabled: bool,
    ) -> Self {
        Self {
            routes: RwLock::new(FnvHashMap::with_capacity_and_hasher(64, Default::default())),
            peer_sessions: RwLock::new(FnvHashMap::with_capacity_and_hasher(64, Default::default())),
            peer_activity: RwLock::new(FnvHashMap::with_capacity_and_hasher(
                64,
                Default::default(),
            )),
            direct_endpoints: RwLock::new(FnvHashSet::with_capacity_and_hasher(
                64,
                Default::default(),
            )),
            use_channel_type: AtomicCell::new(use_channel_type),
            latency_first,
            lan_first_enabled,
            underlay_gen: AtomicU64::new(1),
            next_path_id: AtomicU64::new(1),
            next_peer_session_id: AtomicU64::new(1),
        }
    }

    pub fn use_channel_type(&self) -> UseChannelType {
        self.use_channel_type.load()
    }

    pub fn latency_first(&self) -> bool {
        self.latency_first
    }

    pub fn underlay_generation(&self) -> u64 {
        self.underlay_gen.load(Ordering::Acquire)
    }

    fn alloc_path_id(&self) -> u64 {
        self.next_path_id.fetch_add(1, Ordering::Relaxed)
    }

    fn current_peer_session_id(&self, vip: &Ipv4Addr) -> u64 {
        if let Some(id) = self.peer_sessions.read().get(vip).copied() {
            return id;
        }
        let mut sessions = self.peer_sessions.write();
        *sessions
            .entry(*vip)
            .or_insert_with(|| self.next_peer_session_id.fetch_add(1, Ordering::Relaxed))
    }

    fn bump_peer_session_id(&self, vip: &Ipv4Addr) -> u64 {
        let next = self.next_peer_session_id.fetch_add(1, Ordering::Relaxed);
        self.peer_sessions.write().insert(*vip, next);
        next
    }

    pub(crate) fn path_identity_snapshot(
        &self,
        vip: &Ipv4Addr,
        endpoint: &TransportEndpoint,
    ) -> PathIdentitySnapshot {
        let routes = self.routes.read();
        let underlay_gen = self.underlay_generation();
        let (peer_session_id, path_id) = match routes.get(vip) {
            Some(entry) => {
                let path_id = entry
                    .paths
                    .iter()
                    .find(|p| &p.route.endpoint == endpoint && p.route.is_p2p())
                    .map(|p| p.path_id);
                (entry.session_id, path_id)
            }
            None => (self.current_peer_session_id(vip), None),
        };
        PathIdentitySnapshot {
            underlay_gen,
            peer_session_id,
            path_id,
        }
    }

    pub(super) fn maintenance_snapshot_at(
        &self,
        now: Instant,
        read_idle: Duration,
    ) -> RouteMaintenanceSnapshot {
        let mut expired = Vec::new();
        let mut next_deadline = None;
        let routes = self.routes.read();
        for (ip, peer_entry) in routes.iter() {
            for path in &peer_entry.paths {
                if !path.route.is_p2p() {
                    continue;
                }
                let last_read = path.liveness.load();
                let deadline = last_read + read_idle;
                if deadline <= now {
                    expired.push(StaleRouteCandidate {
                        peer_ip: *ip,
                        route: path.materialized_route_at(now),
                        last_read,
                    });
                }
                next_deadline = Some(
                    next_deadline.map_or(deadline, |previous: Instant| previous.min(deadline)),
                );
            }
        }
        RouteMaintenanceSnapshot {
            expired,
            next_deadline,
        }
    }

    pub fn set_use_channel_type(&self, use_channel_type: UseChannelType) {
        let now = Instant::now();
        let mut route_table = self.routes.write();
        for peer_entry in route_table.values_mut() {
            peer_entry.paths.retain(|path| match use_channel_type {
                UseChannelType::Relay => !path.route.is_p2p(),
                UseChannelType::P2p => path.route.is_p2p(),
                UseChannelType::Auto => true,
            });
            self.reconcile_selection_after_mutation(peer_entry, now);
        }
        route_table.retain(|_, peer_entry| !peer_entry.paths.is_empty());
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        // Admission checks in add_route_/discover/apply hold the same lock.
        // Publish the new mode only after incompatible routes have been removed.
        self.use_channel_type.store(use_channel_type);
    }

    /// Discovers/registers a route only if `(vip, route.endpoint)` is absent.
    /// Existing paths preserve their `path_id`, SRTT, sample_seq, and
    /// classification cache. Returns `(new_direct_deadline, Option<path_id>)`.
    pub(crate) fn discover_direct_path_at(
        &self,
        vip: Ipv4Addr,
        route: Route,
        now: Instant,
    ) -> (bool, Option<u64>) {
        let mut route_table = self.routes.write();
        if !self.admits_route(&route) {
            return (false, None);
        }
        let session_id = self.current_peer_session_id(&vip);
        let peer_entry = route_table
            .entry(vip)
            .or_insert_with(|| PeerRouteEntry::new(session_id));
        for existing in &peer_entry.paths {
            if existing.route.metric < route.metric && !self.latency_first {
                return (false, None);
            }
            if existing.route.endpoint == route.endpoint {
                return (false, Some(existing.path_id));
            }
        }
        if !self.latency_first && route.is_p2p() {
            peer_entry.paths.retain(|p| p.route.is_p2p());
        }
        let path_id = self.alloc_path_id();
        peer_entry.paths.push(PathEntry::new(path_id, route, now));
        self.sort_paths_for_display(peer_entry, now);
        self.reconcile_selection_after_mutation(peer_entry, now);
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        if route.is_p2p() {
            self.reset_direct_recovery_request(&vip);
        }
        (route.is_p2p(), Some(path_id))
    }

    /// Returns whether a new direct-path deadline was introduced. Refreshing
    /// existing liveness only postpones expiry and need not wake maintenance.
    #[cfg(test)]
    pub fn add_route_if_absent(&self, vip: Ipv4Addr, route: Route) -> bool {
        self.discover_direct_path_at(vip, route, Instant::now()).0
    }

    pub fn add_route(&self, vip: Ipv4Addr, route: Route) -> bool {
        self.add_route_at(vip, route, Instant::now())
    }

    pub(crate) fn add_route_at(&self, vip: Ipv4Addr, route: Route, now: Instant) -> bool {
        let mut route_table = self.routes.write();
        if !self.admits_route(&route) {
            return false;
        }
        let session_id = self.current_peer_session_id(&vip);
        let key = route.endpoint;
        let peer_entry = route_table
            .entry(vip)
            .or_insert_with(|| PeerRouteEntry::new(session_id));
        let mut exist = false;
        let mut new_direct_deadline = route.is_p2p();
        for existing in &mut peer_entry.paths {
            if existing.route.metric < route.metric && !self.latency_first {
                return false;
            }
            if existing.route.endpoint == key {
                new_direct_deadline &= !existing.route.is_p2p();
                existing.route.metric = route.metric;
                existing.route.kind = route.kind;
                existing.route.rt = route.rt;
                existing.route.loss_rate = route.loss_rate;
                if route.has_measured_rt() {
                    let raw_us = route.rtt_last_us.unwrap_or((route.rt as u64) * 1000);
                    let srtt_us = route
                        .srtt_us
                        .unwrap_or_else(|| update_srtt_us(existing.srtt_us, raw_us));
                    existing.last_rtt_us = Some(raw_us);
                    existing.srtt_us = Some(srtt_us);
                    existing.last_sample_at = Some(now);
                    existing.sample_seq = existing.sample_seq.saturating_add(1);
                    existing.route.rtt_last_us = existing.last_rtt_us;
                    existing.route.srtt_us = existing.srtt_us;
                } else {
                    existing.last_rtt_us = None;
                    existing.srtt_us = None;
                    existing.last_sample_at = None;
                    existing.route.rtt_last_us = None;
                    existing.route.srtt_us = None;
                }
                existing.liveness.store(now);
                exist = true;
                break;
            }
        }
        if !exist {
            if !self.latency_first && route.is_p2p() {
                peer_entry.paths.retain(|p| p.route.is_p2p());
            }
            let path_id = self.alloc_path_id();
            peer_entry.paths.push(PathEntry::new(path_id, route, now));
        }
        self.sort_paths_for_display(peer_entry, now);
        self.reconcile_selection_after_mutation(peer_entry, now);
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        if route.is_p2p() {
            self.reset_direct_recovery_request(&vip);
        }
        new_direct_deadline
    }

    /// Applies an authenticated, tracker-matched Pong RTT sample to the path.
    /// Enforces underlay generation, peer session ID, path_id lifecycle, and
    /// monotonic `sent_at` ordering before updating SRTT, `sample_seq`, and
    /// hysteresis state. Returns `(applied, new_direct_deadline, needs_classification, Option<path_id>)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_pong_sample_at(
        &self,
        vip: Ipv4Addr,
        endpoint: TransportEndpoint,
        kind: RouteKind,
        metric: u8,
        sample: MatchedPingProbe,
        loss_rate: Option<f32>,
    ) -> (bool, bool, bool, Option<u64>) {
        let candidate_route =
            Route::with_kind(endpoint, kind, metric, (sample.raw_rtt_us / 1000) as i64)
                .with_loss_rate(loss_rate);
        // Validate underlay_gen and peer_session_id strictly while holding the
        // routes write lock so concurrent underlay transitions or peer resets
        // cannot interleave between validation and mutation.
        let mut route_table = self.routes.write();
        if sample.underlay_gen != self.underlay_generation() {
            return (false, false, false, None);
        }
        let session_id = self.current_peer_session_id(&vip);
        if sample.peer_session_id != session_id {
            return (false, false, false, None);
        }
        if !self.admits_route(&candidate_route) {
            return (false, false, false, None);
        }
        let peer_entry = route_table
            .entry(vip)
            .or_insert_with(|| PeerRouteEntry::new(session_id));
        if peer_entry.session_id != sample.peer_session_id {
            return (false, false, false, None);
        }

        let existing_idx = peer_entry
            .paths
            .iter()
            .position(|p| p.route.endpoint == endpoint);
        let (idx, new_direct_deadline) = match (existing_idx, sample.path_id) {
            (Some(idx), Some(expected_id)) => {
                if peer_entry.paths[idx].path_id != expected_id {
                    return (false, false, false, None);
                }
                let was_p2p = peer_entry.paths[idx].route.is_p2p();
                (idx, candidate_route.is_p2p() && !was_p2p)
            }
            (None, Some(_)) => {
                // Path was removed while this probe was in flight.
                return (false, false, false, None);
            }
            (Some(idx), None) => {
                let was_p2p = peer_entry.paths[idx].route.is_p2p();
                (idx, candidate_route.is_p2p() && !was_p2p)
            }
            (None, None) => {
                // Candidate probe during initial route creation: create path.
                for existing in &peer_entry.paths {
                    if existing.route.metric < candidate_route.metric && !self.latency_first {
                        return (false, false, false, None);
                    }
                }
                if !self.latency_first && candidate_route.is_p2p() {
                    peer_entry.paths.retain(|p| p.route.is_p2p());
                }
                let path_id = self.alloc_path_id();
                let mut entry = PathEntry::new(
                    path_id,
                    Route::with_kind(endpoint, kind, metric, DEFAULT_RT),
                    sample.received_at,
                );
                entry.route.loss_rate = loss_rate;
                peer_entry.paths.push(entry);
                (peer_entry.paths.len() - 1, candidate_route.is_p2p())
            }
        };

        let (path_id, needs_classification) = {
            let entry = &mut peer_entry.paths[idx];
            if entry
                .last_accepted_sent_at
                .is_some_and(|prev| sample.sent_at < prev)
            {
                return (false, false, false, Some(entry.path_id));
            }
            entry.route.metric = candidate_route.metric;
            entry.route.kind = candidate_route.kind;
            entry.route.rt = (sample.raw_rtt_us / 1000) as i64;
            entry.route.loss_rate = loss_rate;
            entry.last_accepted_sent_at = Some(sample.sent_at);
            entry.last_sample_at = Some(sample.received_at);
            entry.last_rtt_us = Some(sample.raw_rtt_us);
            entry.srtt_us = Some(update_srtt_us(entry.srtt_us, sample.raw_rtt_us));
            entry.route.rtt_last_us = entry.last_rtt_us;
            entry.route.srtt_us = entry.srtt_us;
            entry.sample_seq = entry.sample_seq.saturating_add(1);
            entry.liveness.store(sample.received_at);

            if sample.kind == ProbeKind::Periodic {
                let from_closed_round = entry
                    .closed_round_before
                    .is_some_and(|cutoff| sample.sent_at < cutoff);
                if !from_closed_round {
                    entry.hysteresis_sample_seq = entry.hysteresis_sample_seq.saturating_add(1);
                }
            }
            let needs_class =
                entry.route.is_p2p() && entry.classification.last_attempt_started_at.is_none();
            (entry.path_id, needs_class)
        };

        self.evaluate_selection_on_sample(peer_entry, path_id, sample.received_at);
        self.sort_paths_for_display(peer_entry, sample.received_at);
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        if candidate_route.is_p2p() {
            self.reset_direct_recovery_request(&vip);
        }
        (true, new_direct_deadline, needs_classification, Some(path_id))
    }

    /// Marks the previous periodic round as missed for `(vip, endpoint, path_id)`
    /// (called on the earlier of: next periodic probe issued while unacked, or
    /// pending periodic probe TTL expiry). Resets affected hysteresis counts and
    /// advances comparison baselines so late Pongs cannot credit closed rounds.
    pub(crate) fn record_periodic_probe_missed_at(
        &self,
        vip: Ipv4Addr,
        endpoint: TransportEndpoint,
        path_id: u64,
        now: Instant,
    ) {
        let mut route_table = self.routes.write();
        let Some(peer_entry) = route_table.get_mut(&vip) else {
            return;
        };
        let Some(path) = peer_entry
            .paths
            .iter_mut()
            .find(|p| p.route.endpoint == endpoint && p.path_id == path_id)
        else {
            return;
        };
        path.closed_round_before = Some(now);
        let winner_id = peer_entry.active_direct.map(|sel| sel.path_id);
        if winner_id == Some(path_id) {
            self.rebuild_all_hysteresis_baselines(peer_entry);
        } else if let Some(winner_seq) = winner_id.and_then(|wid| {
            peer_entry
                .paths
                .iter()
                .find(|p| p.path_id == wid)
                .map(|p| p.hysteresis_sample_seq)
        }) {
            if let Some(challenger_seq) = peer_entry
                .paths
                .iter()
                .find(|p| p.path_id == path_id)
                .map(|p| p.hysteresis_sample_seq)
            {
                peer_entry.hysteresis.insert(
                    path_id,
                    ChallengerProgress {
                        last_winner_seq: winner_seq,
                        last_challenger_seq: challenger_seq,
                        consecutive_wins: 0,
                    },
                );
            }
        }
    }

    /// Applies an asynchronous OS route classification result if and only if
    /// underlay generation, path_id, query_seq, and 60 s validity window still
    /// hold. Returns `true` when the classification state was updated.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_classification_at(
        &self,
        vip: Ipv4Addr,
        endpoint: TransportEndpoint,
        underlay_gen: u64,
        path_id: u64,
        query_seq: u64,
        query_started_at: Instant,
        class: PathClass,
        now: Instant,
    ) -> bool {
        // Expired results must never refresh or extend TTL (§3.1).
        if now.saturating_duration_since(query_started_at) >= PATH_CLASS_MAX_AGE {
            return false;
        }
        // Check underlay_gen strictly under the routes write lock so an
        // underlay transition cannot invalidate between check and commit.
        let mut route_table = self.routes.write();
        if underlay_gen != self.underlay_generation() {
            return false;
        }
        let Some(peer_entry) = route_table.get_mut(&vip) else {
            return false;
        };
        let Some(path) = peer_entry
            .paths
            .iter_mut()
            .find(|p| p.route.endpoint == endpoint && p.path_id == path_id && p.route.is_p2p())
        else {
            return false;
        };
        // A query started before this path instance was created cannot apply
        // to a recreated path even if path_id were somehow attached late.
        if query_started_at < path.created_at {
            return false;
        }
        if query_seq <= path.classification.last_query_seq {
            return false;
        }
        let old_effective = path.effective_class_at(now);
        path.classification.last_query_seq = query_seq;
        path.classification.last_attempt_started_at = Some(query_started_at);
        if class == PathClass::Unknown {
            path.classification.class = PathClass::Unknown;
            path.classification.query_started_at = None;
        } else {
            path.classification.class = class;
            path.classification.query_started_at = Some(query_started_at);
        }
        path.route.path_class = path.effective_class_at(now);
        let new_effective = path.effective_class_at(now);

        if old_effective != new_effective {
            self.rebuild_all_hysteresis_baselines(peer_entry);
            self.reconcile_selection_after_mutation(peer_entry, now);
            self.sort_paths_for_display(peer_entry, now);
        }
        true
    }

    /// Collects live direct candidates belonging to business-active peers whose
    /// classification cache is unqueried or at least 30 s old.
    pub(crate) fn collect_active_classification_rechecks_at(
        &self,
        idle_timeout: Duration,
        stale_timeout: Duration,
        now: Instant,
    ) -> Vec<ClassificationRecheckCandidate> {
        let underlay_gen = self.underlay_generation();
        let active_peers: HashSet<Ipv4Addr> = {
            let activity = self.peer_activity.read();
            activity
                .iter()
                .filter_map(|(vip, act)| {
                    act.last_payload
                        .load()
                        .is_some_and(|last| now.saturating_duration_since(last) < idle_timeout)
                        .then_some(*vip)
                })
                .collect()
        };
        if active_peers.is_empty() {
            return Vec::new();
        }
        let routes = self.routes.read();
        let mut out = Vec::new();
        for vip in active_peers {
            let Some(peer_entry) = routes.get(&vip) else {
                continue;
            };
            for path in &peer_entry.paths {
                if path.route.is_p2p()
                    && path.is_live_at(stale_timeout, now)
                    && path.classification.needs_recheck_at(now)
                {
                    out.push(ClassificationRecheckCandidate {
                        peer_ip: vip,
                        endpoint: path.route.endpoint,
                        underlay_gen,
                        path_id: path.path_id,
                    });
                }
            }
        }
        out
    }

    /// Collects live direct candidates for a specific peer that need an async
    /// classification lookup (e.g. when a peer becomes business-active again
    /// after its cache expired).
    pub(crate) fn collect_peer_classification_rechecks_at(
        &self,
        vip: &Ipv4Addr,
        stale_timeout: Duration,
        now: Instant,
    ) -> Vec<ClassificationRecheckCandidate> {
        let underlay_gen = self.underlay_generation();
        let routes = self.routes.read();
        let Some(peer_entry) = routes.get(vip) else {
            return Vec::new();
        };
        peer_entry
            .paths
            .iter()
            .filter(|path| {
                path.route.is_p2p()
                    && path.is_live_at(stale_timeout, now)
                    && path.classification.needs_recheck_at(now)
            })
            .map(|path| ClassificationRecheckCandidate {
                peer_ip: *vip,
                endpoint: path.route.endpoint,
                underlay_gen,
                path_id: path.path_id,
            })
            .collect()
    }

    fn admits_route(&self, route: &Route) -> bool {
        match self.use_channel_type() {
            UseChannelType::Relay if route.is_p2p() => false,
            UseChannelType::P2p if !route.is_p2p() => false,
            UseChannelType::Relay | UseChannelType::P2p | UseChannelType::Auto => true,
        }
    }

    fn best_direct_candidate_index(
        &self,
        peer_entry: &PeerRouteEntry,
        stale_timeout: Option<Duration>,
        now: Instant,
    ) -> Option<usize> {
        peer_entry
            .paths
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.is_measured_direct()
                    && stale_timeout.is_none_or(|timeout| p.is_live_at(timeout, now))
            })
            .min_by_key(|(_, p)| {
                let class = p.effective_class_at(now);
                let tier = tier_rank(class, self.lan_first_enabled, self.latency_first);
                let srtt = p.srtt_us.unwrap_or(u64::MAX);
                (tier, srtt, canonical_endpoint_key(p.route.endpoint))
            })
            .map(|(idx, _)| idx)
    }

    fn rebuild_all_hysteresis_baselines(&self, peer_entry: &mut PeerRouteEntry) {
        peer_entry.hysteresis.clear();
        let Some(active) = peer_entry.active_direct else {
            return;
        };
        let Some(winner_seq) = peer_entry
            .paths
            .iter()
            .find(|p| p.path_id == active.path_id)
            .map(|p| p.hysteresis_sample_seq)
        else {
            return;
        };
        for path in &peer_entry.paths {
            if path.route.is_p2p() && path.path_id != active.path_id {
                peer_entry.hysteresis.insert(
                    path.path_id,
                    ChallengerProgress {
                        last_winner_seq: winner_seq,
                        last_challenger_seq: path.hysteresis_sample_seq,
                        consecutive_wins: 0,
                    },
                );
            }
        }
    }

    fn reconcile_selection_after_mutation(&self, peer_entry: &mut PeerRouteEntry, now: Instant) {
        let prev_active = peer_entry.active_direct;
        let Some(best_idx) = self.best_direct_candidate_index(peer_entry, None, now) else {
            peer_entry.active_direct = None;
            peer_entry.hysteresis.clear();
            return;
        };
        let best_path = &peer_entry.paths[best_idx];
        let best_class = best_path.effective_class_at(now);
        let best_tier = tier_rank(best_class, self.lan_first_enabled, self.latency_first);
        let best_id = best_path.path_id;
        let best_srtt = best_path.srtt_us.unwrap_or(u64::MAX);

        let Some(prev) = prev_active else {
            let reason = if best_class == PathClass::Lan
                && self.lan_first_enabled
                && !self.latency_first
            {
                SelectionReason::LanFirst
            } else {
                SelectionReason::LowestSrtt
            };
            peer_entry.active_direct = Some(ActiveDirectSelection {
                path_id: best_id,
                reason,
                selected_tier: best_tier,
            });
            self.rebuild_all_hysteresis_baselines(peer_entry);
            return;
        };

        let Some(cur) = peer_entry
            .paths
            .iter()
            .find(|p| p.path_id == prev.path_id && p.is_measured_direct())
        else {
            // Current winner vanished or became unmeasured: immediate failover.
            peer_entry.active_direct = Some(ActiveDirectSelection {
                path_id: best_id,
                reason: SelectionReason::Failover,
                selected_tier: best_tier,
            });
            self.rebuild_all_hysteresis_baselines(peer_entry);
            return;
        };

        let cur_class = cur.effective_class_at(now);
        let cur_tier = tier_rank(cur_class, self.lan_first_enabled, self.latency_first);
        let cur_srtt = cur.srtt_us.unwrap_or(u64::MAX);

        if self.latency_first {
            // latency_first: strictly lower SRTT wins immediately; ties keep current.
            if best_id != prev.path_id && best_srtt < cur_srtt {
                peer_entry.active_direct = Some(ActiveDirectSelection {
                    path_id: best_id,
                    reason: SelectionReason::LowestSrtt,
                    selected_tier: best_tier,
                });
                self.rebuild_all_hysteresis_baselines(peer_entry);
            }
            return;
        }

        if self.lan_first_enabled && best_tier < cur_tier {
            // Verified LAN immediately preempts non-LAN in default mode.
            peer_entry.active_direct = Some(ActiveDirectSelection {
                path_id: best_id,
                reason: SelectionReason::LanPreempt,
                selected_tier: best_tier,
            });
            self.rebuild_all_hysteresis_baselines(peer_entry);
            return;
        }

        if self.lan_first_enabled && cur_tier > prev.selected_tier {
            // Cached winner lost its LAN priority (e.g. 60 s expiry); do not
            // preserve the expired LAN winner via hysteresis (§3.1).
            let reason = if best_class == PathClass::Lan {
                SelectionReason::LanFirst
            } else {
                SelectionReason::LowestSrtt
            };
            peer_entry.active_direct = Some(ActiveDirectSelection {
                path_id: best_id,
                reason,
                selected_tier: best_tier,
            });
            self.rebuild_all_hysteresis_baselines(peer_entry);
            return;
        }

        if self.lan_first_enabled && cur_tier < prev.selected_tier {
            // Cached winner itself just became verified LAN: record tier=0 so
            // subsequent 60 s LAN expiry triggers immediate re-selection.
            peer_entry.active_direct = Some(ActiveDirectSelection {
                path_id: prev.path_id,
                reason: SelectionReason::LanFirst,
                selected_tier: cur_tier,
            });
        }

        // Prune removed challengers and seed newly discovered challengers.
        let winner_seq = cur.hysteresis_sample_seq;
        let valid_ids: HashSet<u64> = peer_entry
            .paths
            .iter()
            .filter(|p| p.route.is_p2p() && p.path_id != prev.path_id)
            .map(|p| p.path_id)
            .collect();
        peer_entry.hysteresis.retain(|id, _| valid_ids.contains(id));
        for path in &peer_entry.paths {
            if path.route.is_p2p() && path.path_id != prev.path_id {
                peer_entry
                    .hysteresis
                    .entry(path.path_id)
                    .or_insert(ChallengerProgress {
                        last_winner_seq: winner_seq,
                        last_challenger_seq: path.hysteresis_sample_seq,
                        consecutive_wins: 0,
                    });
            }
        }
    }

    fn evaluate_selection_on_sample(
        &self,
        peer_entry: &mut PeerRouteEntry,
        _updated_path_id: u64,
        now: Instant,
    ) {
        // First handle initial selection, failover, LAN preemption, and latency_first.
        self.reconcile_selection_after_mutation(peer_entry, now);
        if self.latency_first {
            return;
        }
        let Some(active) = peer_entry.active_direct else {
            return;
        };
        let Some(winner) = peer_entry
            .paths
            .iter()
            .find(|p| p.path_id == active.path_id && p.is_measured_direct())
        else {
            return;
        };
        let winner_tier = tier_rank(
            winner.effective_class_at(now),
            self.lan_first_enabled,
            self.latency_first,
        );
        let winner_srtt = winner.srtt_us.unwrap_or(u64::MAX);
        let winner_seq = winner.hysteresis_sample_seq;

        let mut qualified_challengers: Vec<(u64, u64, (u8, u8, [u8; 16], u16))> = Vec::new();
        for path in &peer_entry.paths {
            if !path.is_measured_direct() || path.path_id == active.path_id {
                continue;
            }
            let cand_tier = tier_rank(
                path.effective_class_at(now),
                self.lan_first_enabled,
                self.latency_first,
            );
            if cand_tier != winner_tier {
                continue;
            }
            let progress = peer_entry
                .hysteresis
                .entry(path.path_id)
                .or_insert(ChallengerProgress {
                    last_winner_seq: winner_seq,
                    last_challenger_seq: path.hysteresis_sample_seq,
                    consecutive_wins: 0,
                });
            if winner_seq > progress.last_winner_seq
                && path.hysteresis_sample_seq > progress.last_challenger_seq
            {
                progress.last_winner_seq = winner_seq;
                progress.last_challenger_seq = path.hysteresis_sample_seq;
                let cand_srtt = path.srtt_us.unwrap_or(u64::MAX);
                if candidate_beats_winner_with_hysteresis(winner_srtt, cand_srtt) {
                    progress.consecutive_wins = progress.consecutive_wins.saturating_add(1);
                } else {
                    progress.consecutive_wins = 0;
                }
            }
            if progress.consecutive_wins >= HYSTERESIS_CONSECUTIVE_ROUNDS {
                qualified_challengers.push((
                    path.path_id,
                    path.srtt_us.unwrap_or(u64::MAX),
                    canonical_endpoint_key(path.route.endpoint),
                ));
            }
        }

        if let Some((new_winner_id, _, _)) = qualified_challengers
            .into_iter()
            .min_by_key(|&(_, srtt, ep_key)| (srtt, ep_key))
        {
            peer_entry.active_direct = Some(ActiveDirectSelection {
                path_id: new_winner_id,
                reason: SelectionReason::HysteresisSwitch,
                selected_tier: winner_tier,
            });
            self.rebuild_all_hysteresis_baselines(peer_entry);
        }
    }

    fn sort_paths_for_display(&self, peer_entry: &mut PeerRouteEntry, now: Instant) {
        let lan_first = self.lan_first_enabled;
        let latency_first = self.latency_first;
        peer_entry.paths.sort_by_key(|p| {
            let unmeasured_rank = u8::from(!p.route.has_measured_rt());
            let tier = if p.route.is_p2p() {
                tier_rank(p.effective_class_at(now), lan_first, latency_first)
            } else {
                2
            };
            let srtt = p.srtt_us.unwrap_or(u64::MAX);
            (
                unmeasured_rank,
                tier,
                srtt,
                canonical_endpoint_key(p.route.endpoint),
            )
        });
    }

    /// Pure read-only direct route selector shared by forwarding, status, and
    /// `sdl route`. Never mutates table state, never advances hysteresis, and
    /// immediately falls back when the cached winner expires or loses LAN class.
    pub(crate) fn select_direct_route_at(
        &self,
        vip: &Ipv4Addr,
        stale_timeout: Duration,
        now: Instant,
    ) -> Option<DirectRouteSelection> {
        let routes = self.routes.read();
        let peer_entry = routes.get(vip)?;
        self.select_direct_from_entry(peer_entry, Some(stale_timeout), now)
    }

    fn select_direct_from_entry(
        &self,
        peer_entry: &PeerRouteEntry,
        stale_timeout: Option<Duration>,
        now: Instant,
    ) -> Option<DirectRouteSelection> {
        let best_idx = self.best_direct_candidate_index(peer_entry, stale_timeout, now)?;
        let best = &peer_entry.paths[best_idx];
        let best_class = best.effective_class_at(now);
        let best_tier = tier_rank(best_class, self.lan_first_enabled, self.latency_first);
        let best_srtt = best.srtt_us.unwrap_or(u64::MAX);

        if let Some(active) = peer_entry.active_direct {
            if let Some(cur) = peer_entry.paths.iter().find(|p| {
                p.path_id == active.path_id
                    && p.is_measured_direct()
                    && stale_timeout.is_none_or(|timeout| p.is_live_at(timeout, now))
            }) {
                let cur_class = cur.effective_class_at(now);
                let cur_tier = tier_rank(cur_class, self.lan_first_enabled, self.latency_first);
                let cur_srtt = cur.srtt_us.unwrap_or(u64::MAX);
                let preempted_by_lan =
                    !self.latency_first && self.lan_first_enabled && best_tier < cur_tier;
                let lost_lan_priority = !self.latency_first
                    && self.lan_first_enabled
                    && cur_tier > active.selected_tier;
                let beaten_in_latency_first =
                    self.latency_first && best.path_id != cur.path_id && best_srtt < cur_srtt;
                if !preempted_by_lan && !lost_lan_priority && !beaten_in_latency_first {
                    let has_faster_same_tier = !self.latency_first
                        && best.path_id != cur.path_id
                        && best_tier == cur_tier
                        && best_srtt < cur_srtt;
                    let reason = if has_faster_same_tier {
                        SelectionReason::HysteresisHold
                    } else {
                        active.reason
                    };
                    return Some(DirectRouteSelection {
                        path_id: cur.path_id,
                        route: cur.materialized_route_at(now),
                        reason,
                    });
                }
                let reason = if preempted_by_lan {
                    SelectionReason::LanPreempt
                } else if best_class == PathClass::Lan
                    && self.lan_first_enabled
                    && !self.latency_first
                {
                    SelectionReason::LanFirst
                } else {
                    SelectionReason::LowestSrtt
                };
                return Some(DirectRouteSelection {
                    path_id: best.path_id,
                    route: best.materialized_route_at(now),
                    reason,
                });
            }
            return Some(DirectRouteSelection {
                path_id: best.path_id,
                route: best.materialized_route_at(now),
                reason: SelectionReason::Failover,
            });
        }

        let reason =
            if best_class == PathClass::Lan && self.lan_first_enabled && !self.latency_first {
                SelectionReason::LanFirst
            } else {
                SelectionReason::LowestSrtt
            };
        Some(DirectRouteSelection {
            path_id: best.path_id,
            route: best.materialized_route_at(now),
            reason,
        })
    }

    #[cfg(test)]
    pub fn get_routes(&self, vip: &Ipv4Addr) -> Option<Vec<Route>> {
        let now = Instant::now();
        self.routes
            .read()
            .get(vip)
            .map(|entry| entry.paths.iter().map(|p| p.materialized_route_at(now)).collect())
    }

    #[cfg(test)]
    pub fn get_first_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        let now = Instant::now();
        let routes = self.routes.read();
        let peer_entry = routes.get(vip)?;
        let direct = self
            .select_direct_from_entry(peer_entry, None, now)
            .map(|sel| sel.route);
        let non_direct = peer_entry
            .paths
            .iter()
            .find(|p| !p.route.is_p2p() && p.route.rt >= 0)
            .map(|p| p.materialized_route_at(now));
        match (direct, non_direct) {
            (Some(d), Some(r)) if self.latency_first => {
                if r.srtt_us.unwrap_or(u64::MAX) < d.srtt_us.unwrap_or(u64::MAX) {
                    Some(r)
                } else {
                    Some(d)
                }
            }
            (Some(d), _) => Some(d),
            (None, Some(r)) => Some(r),
            (None, None) => peer_entry
                .paths
                .iter()
                .find(|p| p.route.rt >= 0)
                .map(|p| p.materialized_route_at(now)),
        }
    }

    /// Like `get_first_route`, but never exposes a direct route whose
    /// liveness has already expired. Direct branch delegates to the unified
    /// `select_direct_route_at`.
    pub fn get_first_live_route(&self, vip: &Ipv4Addr, stale_timeout: Duration) -> Option<Route> {
        self.get_first_live_route_at(vip, stale_timeout, Instant::now())
    }

    pub(crate) fn get_first_live_route_at(
        &self,
        vip: &Ipv4Addr,
        stale_timeout: Duration,
        now: Instant,
    ) -> Option<Route> {
        let routes = self.routes.read();
        let peer_entry = routes.get(vip)?;
        let direct = self
            .select_direct_from_entry(peer_entry, Some(stale_timeout), now)
            .map(|sel| sel.route);
        let non_direct = peer_entry
            .paths
            .iter()
            .find(|p| !p.route.is_p2p() && p.route.rt >= 0)
            .map(|p| p.materialized_route_at(now));
        match (direct, non_direct) {
            (Some(d), Some(r)) if self.latency_first => {
                if r.srtt_us.unwrap_or(u64::MAX) < d.srtt_us.unwrap_or(u64::MAX) {
                    Some(r)
                } else {
                    Some(d)
                }
            }
            (Some(d), _) => Some(d),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        }
    }

    pub fn get_one_p2p_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        let now = Instant::now();
        self.routes.read().get(vip).and_then(|entry| {
            entry
                .paths
                .iter()
                .find(|p| p.route.is_p2p())
                .map(|p| p.materialized_route_at(now))
        })
    }

    #[cfg(test)]
    pub fn get_one_measured_p2p_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        let now = Instant::now();
        self.routes.read().get(vip).and_then(|entry| {
            self.select_direct_from_entry(entry, None, now)
                .map(|sel| sel.route)
        })
    }

    pub(crate) fn get_one_measured_p2p_route_live_at(
        &self,
        vip: &Ipv4Addr,
        stale_timeout: Duration,
        now: Instant,
    ) -> Option<Route> {
        self.select_direct_route_at(vip, stale_timeout, now)
            .map(|sel| sel.route)
    }

    /// Returns the measured, live direct route usable for this payload and
    /// whether a live direct route exists. A route that has outlived the
    /// maintenance window is treated as absent immediately, rather than
    /// waiting for the cleanup worker to remove it.
    pub fn payload_route_read(
        &self,
        vip: &Ipv4Addr,
        stale_timeout: Duration,
    ) -> (Option<Route>, bool) {
        self.payload_route_read_at(vip, stale_timeout, Instant::now())
    }

    pub(crate) fn payload_route_read_at(
        &self,
        vip: &Ipv4Addr,
        stale_timeout: Duration,
        now: Instant,
    ) -> (Option<Route>, bool) {
        let route_table = self.routes.read();
        let Some(peer_entry) = route_table.get(vip) else {
            return (None, false);
        };
        let has_direct = peer_entry
            .paths
            .iter()
            .any(|p| p.route.is_p2p() && p.is_live_at(stale_timeout, now));
        let measured_direct = self
            .select_direct_from_entry(peer_entry, Some(stale_timeout), now)
            .map(|sel| sel.route);
        (measured_direct, has_direct)
    }

    pub fn get_one_p2p_ip(&self, endpoint: &TransportEndpoint) -> Option<Ipv4Addr> {
        let table = self.routes.read();
        for (k, entry) in table.iter() {
            for p in &entry.paths {
                if &p.route.endpoint == endpoint && p.route.is_p2p() {
                    return Some(*k);
                }
            }
        }
        None
    }

    pub fn has_direct_endpoint(&self, endpoint: &TransportEndpoint) -> bool {
        self.direct_endpoints.read().contains(endpoint)
    }

    pub fn has_direct_path(&self, vip: &Ipv4Addr, endpoint: &TransportEndpoint) -> bool {
        self.routes
            .read()
            .get(vip)
            .map(|entry| {
                entry
                    .paths
                    .iter()
                    .any(|p| p.route.is_p2p() && &p.route.endpoint == endpoint)
            })
            .unwrap_or(false)
    }

    pub fn no_need_punch(&self, vip: &Ipv4Addr) -> bool {
        self.routes
            .read()
            .get(vip)
            .map(|entry| entry.paths.iter().any(|p| p.route.is_p2p()))
            .unwrap_or(false)
    }

    pub fn p2p_num(&self, vip: &Ipv4Addr) -> usize {
        self.routes
            .read()
            .get(vip)
            .map(|entry| entry.paths.iter().filter(|p| p.route.is_p2p()).count())
            .unwrap_or(0)
    }

    pub fn snapshot_routes(&self) -> Vec<(Ipv4Addr, Vec<Route>)> {
        let now = Instant::now();
        self.routes
            .read()
            .iter()
            .map(|(k, entry)| {
                (
                    *k,
                    entry
                        .paths
                        .iter()
                        .map(|p| p.materialized_route_at(now))
                        .collect(),
                )
            })
            .collect()
    }

    pub(crate) fn snapshot_route_states_at(
        &self,
        virtual_gateway: Ipv4Addr,
        stale_timeout: Duration,
        now: Instant,
    ) -> Vec<(Ipv4Addr, Vec<RouteState>, Option<DirectRouteSelection>)> {
        let table = self.routes.read();
        table
            .iter()
            .map(|(peer_ip, entry)| {
                let selected = self.select_direct_from_entry(entry, Some(stale_timeout), now);
                let states = entry
                    .paths
                    .iter()
                    .map(|p| {
                        let route = p.materialized_route_at(now);
                        let state = RouteState::from_route(*peer_ip, route, virtual_gateway);
                        if let Some(sel) = selected {
                            if p.path_id == sel.path_id {
                                return state.with_active(true, Some(sel.reason));
                            }
                        }
                        state
                    })
                    .collect();
                (*peer_ip, states, selected)
            })
            .collect()
    }

    pub fn snapshot_direct_routes(&self, stale_timeout: Duration) -> Vec<(Ipv4Addr, Route)> {
        self.snapshot_direct_routes_at(stale_timeout, Instant::now())
    }

    pub(crate) fn snapshot_direct_routes_at(
        &self,
        stale_timeout: Duration,
        now: Instant,
    ) -> Vec<(Ipv4Addr, Route)> {
        let table = self.routes.read();
        let mut list = Vec::with_capacity(8);
        for (ip, entry) in table.iter() {
            if let Some(sel) = self.select_direct_from_entry(entry, Some(stale_timeout), now) {
                list.push((*ip, sel.route));
            } else if let Some(first_p2p) = entry
                .paths
                .iter()
                .find(|p| p.route.is_p2p() && p.is_live_at(stale_timeout, now))
            {
                list.push((*ip, first_p2p.materialized_route_at(now)));
            }
        }
        list
    }

    /// Returns all currently business-active peers (`is_peer_active == true`).
    pub(crate) fn active_peers_at(&self, idle_timeout: Duration, now: Instant) -> Vec<Ipv4Addr> {
        self.peer_activity
            .read()
            .iter()
            .filter_map(|(vip, activity)| {
                activity
                    .last_payload
                    .load()
                    .is_some_and(|last| now.saturating_duration_since(last) < idle_timeout)
                    .then_some(*vip)
            })
            .collect()
    }

    /// Records application payload traffic for the UI activity state. Route
    /// health is maintained independently by the route heartbeat and stale
    /// cleanup loops.
    #[cfg(test)]
    pub fn activate_peer(&self, vip: &Ipv4Addr, idle_timeout: Duration) -> bool {
        self.activate_peer_at(vip, idle_timeout, Instant::now())
    }

    pub(crate) fn activate_peer_at(
        &self,
        vip: &Ipv4Addr,
        idle_timeout: Duration,
        now: Instant,
    ) -> bool {
        if let Some(activity) = self.peer_activity.read().get(vip) {
            let previous = activity.last_payload.load();
            let elapsed = previous.map(|previous| now.saturating_duration_since(previous));
            if elapsed.is_none_or(|elapsed| elapsed >= idle_timeout) {
                if activity
                    .last_payload
                    .compare_exchange(previous, Some(now))
                    .is_ok()
                {
                    return true;
                }
                return false;
            }
            if elapsed.is_some_and(|elapsed| elapsed >= PEER_ACTIVITY_REFRESH_INTERVAL) {
                let _ = activity.last_payload.compare_exchange(previous, Some(now));
            }
            return false;
        }

        // Only the thread that inserts this first activity marker reports the
        // first activation. Concurrent payload handlers see the marker.
        let mut activity = self.peer_activity.write();
        if let Some(activity) = activity.get(vip) {
            // Timeout recovery can insert an idle-only marker between our
            // read and write guards. Record this first payload even in that
            // race; an actual concurrent payload activation already has Some.
            return activity
                .last_payload
                .compare_exchange(None, Some(now))
                .is_ok();
        }
        activity.insert(*vip, PeerActivity::new(Some(now)));
        drop(activity);
        true
    }

    pub fn is_peer_active(&self, vip: &Ipv4Addr, idle_timeout: Duration) -> bool {
        self.is_peer_active_at(vip, idle_timeout, Instant::now())
    }

    pub(crate) fn is_peer_active_at(
        &self,
        vip: &Ipv4Addr,
        idle_timeout: Duration,
        now: Instant,
    ) -> bool {
        self.peer_activity.read().get(vip).is_some_and(|activity| {
            activity
                .last_payload
                .load()
                .is_some_and(|last| now.saturating_duration_since(last) < idle_timeout)
        })
    }

    /// Claims the one immediate control-plane recovery request permitted while
    /// a peer has traffic but no direct route. A new direct route resets it.
    pub fn take_direct_recovery_request(&self, vip: &Ipv4Addr, has_direct_route: bool) -> bool {
        if has_direct_route {
            return false;
        }
        self.peer_activity.read().get(vip).is_some_and(|activity| {
            activity
                .direct_recovery_requested
                .compare_exchange(false, true)
                .is_ok()
        })
    }

    /// Shares the payload recovery latch. Holding the route read guard through
    /// the claim serializes it with insertion/reset without invoking callbacks
    /// under either table lock. A timeout alone does not count as payload.
    pub(super) fn take_direct_timeout_request(&self, vip: &Ipv4Addr) -> bool {
        let routes = self.routes.read();
        if routes
            .get(vip)
            .is_some_and(|entry| entry.paths.iter().any(|p| p.route.is_p2p()))
        {
            return false;
        }
        if let Some(activity) = self.peer_activity.read().get(vip) {
            return activity
                .direct_recovery_requested
                .compare_exchange(false, true)
                .is_ok();
        }
        self.peer_activity
            .write()
            .entry(*vip)
            .or_insert_with(|| PeerActivity::new(None))
            .direct_recovery_requested
            .compare_exchange(false, true)
            .is_ok()
    }

    fn reset_direct_recovery_request(&self, vip: &Ipv4Addr) {
        if let Some(activity) = self.peer_activity.read().get(vip) {
            activity.direct_recovery_requested.store(false);
        }
    }

    pub fn remove_route(&self, vip: &Ipv4Addr, endpoint: TransportEndpoint) -> bool {
        self.remove_route_if(vip, endpoint, |_, _| true)
    }

    fn remove_route_if(
        &self,
        vip: &Ipv4Addr,
        endpoint: TransportEndpoint,
        should_remove: impl Fn(&Route, Instant) -> bool,
    ) -> bool {
        let now = Instant::now();
        let mut write_guard = self.routes.write();
        let mut removed_direct = false;
        if let Some(peer_entry) = write_guard.get_mut(vip) {
            peer_entry.paths.retain(|path| {
                if path.route.endpoint == endpoint
                    && should_remove(&path.route, path.liveness.load())
                {
                    removed_direct |= path.route.is_p2p();
                    false
                } else {
                    true
                }
            });
            if peer_entry.paths.is_empty() {
                write_guard.remove(vip);
            } else if removed_direct {
                self.reconcile_selection_after_mutation(peer_entry, now);
            }
        }
        Self::rebuild_direct_endpoints(&write_guard, &mut self.direct_endpoints.write());
        // Removing paths never rearms recovery. Only learning a direct route
        // begins a new recovery cycle; concurrent expiry sources share one claim.
        removed_direct
    }

    pub fn update_read_time(&self, vip: &Ipv4Addr, endpoint: &TransportEndpoint) {
        self.update_read_time_at(vip, endpoint, Instant::now());
    }

    /// Updates ONLY path liveness. Ordinary payload traffic must never refresh
    /// RTT measurement timestamps (`last_sample_at`) or classification TTL.
    pub(super) fn update_read_time_at(
        &self,
        vip: &Ipv4Addr,
        endpoint: &TransportEndpoint,
        now: Instant,
    ) {
        if let Some(peer_entry) = self.routes.read().get(vip) {
            for path in &peer_entry.paths {
                if &path.route.endpoint == endpoint {
                    path.liveness.store(now);
                    break;
                }
            }
        }
    }

    /// Keeps direct endpoints across a local suspend/resume, bumps
    /// `underlay_gen`, clears old RTT/SRTT/classification/hysteresis state, and
    /// makes them ineligible for payload selection until a fresh Pong arrives.
    #[cfg(test)]
    pub fn invalidate_direct_routes_for_revalidation(&self) -> Vec<(Ipv4Addr, Route)> {
        self.invalidate_direct_routes_for_revalidation_at(Instant::now())
    }

    pub(super) fn invalidate_direct_routes_for_revalidation_at(
        &self,
        now: Instant,
    ) -> Vec<(Ipv4Addr, Route)> {
        let mut route_table = self.routes.write();
        self.underlay_gen.fetch_add(1, Ordering::AcqRel);
        let mut routes_to_probe = Vec::new();
        for (vip, peer_entry) in route_table.iter_mut() {
            let mut changed = false;
            for path in &mut peer_entry.paths {
                if path.route.is_p2p() {
                    path.route.rt = -1;
                    path.route.loss_rate = None;
                    path.route.rtt_last_us = None;
                    path.route.srtt_us = None;
                    path.route.path_class = PathClass::Unknown;
                    path.last_rtt_us = None;
                    path.srtt_us = None;
                    path.last_sample_at = None;
                    path.last_accepted_sent_at = None;
                    path.closed_round_before = None;
                    path.classification = PathClassificationState::new(RouteKind::P2p);
                    path.liveness.store(now);
                    routes_to_probe.push((*vip, path.materialized_route_at(now)));
                    changed = true;
                }
            }
            if changed {
                peer_entry.active_direct = None;
                peer_entry.hysteresis.clear();
                self.sort_paths_for_display(peer_entry, now);
            }
        }
        routes_to_probe
    }

    /// Removes a direct route only when it is still awaiting a post-resume
    /// measurement. A Pong may have refreshed it while its grace timer was
    /// pending, in which case the route is preserved.
    #[cfg(test)]
    pub fn remove_unmeasured_direct_route(
        &self,
        vip: &Ipv4Addr,
        endpoint: TransportEndpoint,
    ) -> bool {
        self.remove_route_if(vip, endpoint, |route, _| route.is_p2p() && route.rt < 0)
    }

    pub(super) fn remove_revalidation_route(
        &self,
        vip: &Ipv4Addr,
        endpoint: TransportEndpoint,
        started_at: Instant,
    ) -> bool {
        self.remove_route_if(vip, endpoint, |route, last_read| {
            route.is_p2p() && route.rt < 0 && last_read == started_at
        })
    }

    /// Scan results are hints. Recheck the observed liveness under the write
    /// guard so a Pong or a new underlay generation wins over an old scan.
    pub(super) fn remove_stale_direct_route_at(
        &self,
        candidate: &StaleRouteCandidate,
        now: Instant,
        read_idle: Duration,
    ) -> bool {
        self.remove_route_if(
            &candidate.peer_ip,
            candidate.route.endpoint,
            |route, last_read| {
                route.is_p2p() && last_read == candidate.last_read && last_read + read_idle <= now
            },
        )
    }

    pub fn clear_peer(&self, vip: &Ipv4Addr) {
        let mut route_table = self.routes.write();
        route_table.remove(vip);
        // Bump session_id while still holding the routes write lock so
        // concurrent apply_pong_sample_at cannot observe the stale session.
        self.bump_peer_session_id(vip);
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        drop(route_table);
        self.peer_activity.write().remove(vip);
    }

    pub fn clear_all(&self) {
        let mut route_table = self.routes.write();
        let mut vips_to_bump: HashSet<Ipv4Addr> = route_table.keys().copied().collect();
        vips_to_bump.extend(self.peer_sessions.read().keys().copied());
        route_table.clear();
        for vip in vips_to_bump {
            self.bump_peer_session_id(&vip);
        }
        self.direct_endpoints.write().clear();
        drop(route_table);
        self.peer_activity.write().clear();
    }

    /// Drops only direct P2P paths while retaining relay paths as an immediate
    /// fallback after the local underlay has changed.
    pub fn clear_direct_routes(&self) -> Vec<Ipv4Addr> {
        let mut route_table = self.routes.write();
        self.underlay_gen.fetch_add(1, Ordering::AcqRel);
        let mut affected_peers = Vec::new();
        route_table.retain(|vip, peer_entry| {
            let before = peer_entry.paths.len();
            peer_entry.paths.retain(|p| !p.route.is_p2p());
            if peer_entry.paths.len() != before {
                peer_entry.active_direct = None;
                peer_entry.hysteresis.clear();
                affected_peers.push(*vip);
            }
            !peer_entry.paths.is_empty()
        });
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        affected_peers
    }

    pub fn retain_peers(&self, valid_peers: &HashSet<Ipv4Addr>) {
        let mut route_table = self.routes.write();
        let mut removed: HashSet<Ipv4Addr> = route_table
            .keys()
            .filter(|vip| !valid_peers.contains(vip))
            .copied()
            .collect();
        removed.extend(
            self.peer_sessions
                .read()
                .keys()
                .filter(|vip| !valid_peers.contains(vip))
                .copied(),
        );
        route_table.retain(|vip, _| valid_peers.contains(vip));
        for vip in &removed {
            self.bump_peer_session_id(vip);
        }
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        drop(route_table);
        self.peer_activity
            .write()
            .retain(|vip, _| valid_peers.contains(vip));
    }

    fn rebuild_direct_endpoints(
        route_table: &RouteMap,
        direct_endpoints: &mut FnvHashSet<TransportEndpoint>,
    ) {
        direct_endpoints.clear();
        for peer_entry in route_table.values() {
            for p in &peer_entry.paths {
                if p.route.is_p2p() {
                    direct_endpoints.insert(p.route.endpoint);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        RouteTable, HYSTERESIS_CONSECUTIVE_ROUNDS, PATH_CLASS_MAX_AGE, PATH_CLASS_RECHECK_INTERVAL,
    };
    use crate::data_plane::route::Route;
    use crate::data_plane::route_state::{PathClass, RouteKind, SelectionReason};
    use crate::data_plane::use_channel_type::UseChannelType;
    use crate::transport::{ConnectProtocol, TransportEndpoint};
    use crate::util::{MatchedPingProbe, ProbeKind};
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    fn endpoint(port: u16) -> TransportEndpoint {
        TransportEndpoint::new(
            ConnectProtocol::UDP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port)),
        )
    }

    fn endpoint_v4(ip: [u8; 4], port: u16) -> TransportEndpoint {
        TransportEndpoint::new(
            ConnectProtocol::UDP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port)),
        )
    }

    fn endpoint_v6(ip: Ipv6Addr, port: u16) -> TransportEndpoint {
        TransportEndpoint::new(
            ConnectProtocol::UDP,
            SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)),
        )
    }

    fn sample(
        raw_rtt_us: u64,
        sent_at: Instant,
        kind: ProbeKind,
        underlay_gen: u64,
        peer_session_id: u64,
        path_id: Option<u64>,
    ) -> MatchedPingProbe {
        MatchedPingProbe {
            raw_rtt_us,
            sent_at,
            received_at: sent_at + Duration::from_micros(raw_rtt_us),
            kind,
            underlay_gen,
            peer_session_id,
            path_id,
        }
    }

    #[test]
    fn relay_mode_rejects_direct_routes() {
        let table = RouteTable::new(UseChannelType::Relay, false);
        let vip = Ipv4Addr::new(10, 0, 0, 2);
        table.add_route(vip, Route::with_default_rt(endpoint(1000), 1));
        assert!(table.get_first_route(&vip).is_none());
    }

    #[test]
    fn p2p_mode_rejects_relay_routes() {
        let table = RouteTable::new(UseChannelType::P2p, false);
        let vip = Ipv4Addr::new(10, 0, 0, 3);
        table.add_route(vip, Route::with_default_rt(endpoint(1001), 2));
        assert!(table.get_first_route(&vip).is_none());
    }

    #[test]
    fn direct_routes_replace_relay_routes_when_not_latency_first() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 4);
        table.add_route(vip, Route::with_default_rt(endpoint(1002), 2));
        table.add_route(vip, Route::with_default_rt(endpoint(1003), 1));

        let routes = table.get_routes(&vip).unwrap();
        assert_eq!(routes.len(), 1);
        assert!(routes[0].is_p2p());
    }

    #[test]
    fn measured_p2p_route_excludes_default_rt_routes() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 4);
        let default_rt = endpoint(1003);
        table.add_route(vip, Route::with_default_rt(default_rt, 1));
        assert!(table.get_one_p2p_route(&vip).is_some());
        assert!(table.get_one_measured_p2p_route(&vip).is_none());

        table.add_route(vip, Route::new(default_rt, 1, 42));
        assert_eq!(table.get_one_measured_p2p_route(&vip).unwrap().rt, 42);
    }

    #[test]
    fn payload_route_read_treats_stale_direct_routes_as_absent() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 22);
        table.add_route(vip, Route::new(endpoint(2022), 1, 7));

        assert!(table
            .payload_route_read(&vip, Duration::from_secs(1))
            .0
            .is_some());
        thread::sleep(Duration::from_millis(5));
        let (route, has_direct) = table.payload_route_read(&vip, Duration::from_millis(1));
        assert!(route.is_none());
        assert!(!has_direct);
    }

    #[test]
    fn gateway_relay_with_unchanged_ttl_does_not_displace_direct_route() {
        let vip = Ipv4Addr::new(10, 0, 0, 23);
        let direct = Route::new(endpoint(2023), 1, 50);
        let relay = Route::with_kind(endpoint(2024), RouteKind::GatewayRelay, 1, 5);
        let table = RouteTable::new(UseChannelType::Auto, false);
        assert!(table.add_route(vip, direct));
        assert!(!table.add_route(vip, relay));
        assert_eq!(
            table
                .get_first_live_route(&vip, Duration::from_secs(30))
                .unwrap()
                .endpoint,
            direct.endpoint
        );
    }

    #[test]
    fn live_route_view_falls_back_when_direct_route_is_stale() {
        let table = RouteTable::new(UseChannelType::Auto, true);
        let vip = Ipv4Addr::new(10, 0, 0, 23);
        let direct = Route::new(endpoint(2023), 1, 1);
        let relay = Route::new(
            TransportEndpoint::new(
                ConnectProtocol::TCP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2024)),
            ),
            2,
            10,
        );
        table.add_route(vip, direct);
        table.add_route(vip, relay);

        thread::sleep(Duration::from_millis(5));
        assert_eq!(
            table
                .get_first_live_route(&vip, Duration::from_millis(1))
                .unwrap()
                .endpoint,
            relay.endpoint
        );
    }

    #[test]
    fn retain_peers_drops_stale_routes() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip1 = Ipv4Addr::new(10, 0, 0, 4);
        let vip2 = Ipv4Addr::new(10, 0, 0, 5);
        table.add_route(vip1, Route::with_default_rt(endpoint(1002), 2));
        table.add_route(vip2, Route::with_default_rt(endpoint(1003), 2));

        table.retain_peers(&HashSet::from([vip2]));

        assert!(table.get_first_route(&vip1).is_none());
        assert!(table.get_first_route(&vip2).is_some());
    }

    #[test]
    fn direct_endpoint_index_tracks_route_lifecycle() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 6);
        let direct = endpoint(1006);
        let relay = TransportEndpoint::new(
            ConnectProtocol::TCP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 2006)),
        );

        table.add_route(vip, Route::with_default_rt(direct, 1));
        table.add_route(vip, Route::with_default_rt(relay, 2));
        assert!(table.has_direct_endpoint(&direct));
        assert!(!table.has_direct_endpoint(&relay));

        table.set_use_channel_type(UseChannelType::Relay);
        assert!(!table.has_direct_endpoint(&direct));

        table.set_use_channel_type(UseChannelType::Auto);
        table.add_route(vip, Route::with_default_rt(direct, 1));
        assert!(table.has_direct_endpoint(&direct));

        table.remove_route(&vip, direct);
        assert!(!table.has_direct_endpoint(&direct));
    }

    #[test]
    fn channel_mode_is_published_only_after_route_pruning() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 0, 0, 24);
        let direct = endpoint(1024);
        table.add_route(vip, Route::with_default_rt(direct, 1));

        let write_guard = table.routes.write();
        let start = Arc::new(Barrier::new(2));
        let setter = {
            let table = table.clone();
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                table.set_use_channel_type(UseChannelType::Relay);
            })
        };
        start.wait();
        thread::sleep(Duration::from_millis(10));
        assert_eq!(table.use_channel_type(), UseChannelType::Auto);
        drop(write_guard);
        setter.join().unwrap();

        assert_eq!(table.use_channel_type(), UseChannelType::Relay);
        assert!(!table.has_direct_endpoint(&direct));
        table.add_route(vip, Route::with_default_rt(direct, 1));
        assert!(!table.has_direct_endpoint(&direct));
    }

    #[test]
    fn concurrent_mode_switch_and_route_add_leave_no_disallowed_route() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 0, 0, 25);
        let direct = endpoint(1025);
        let start = Arc::new(Barrier::new(3));
        let setter = {
            let table = table.clone();
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                table.set_use_channel_type(UseChannelType::Relay);
            })
        };
        let adder = {
            let table = table.clone();
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                table.add_route(vip, Route::with_default_rt(direct, 1));
            })
        };
        start.wait();
        setter.join().unwrap();
        adder.join().unwrap();

        assert_eq!(table.use_channel_type(), UseChannelType::Relay);
        assert!(!table.has_direct_endpoint(&direct));
        assert!(table.get_routes(&vip).is_none());
    }

    #[test]
    fn clear_all_drops_routes_and_direct_route_index() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 7);
        let direct = endpoint(1007);

        table.add_route(vip, Route::with_default_rt(direct, 1));
        assert!(table.get_first_route(&vip).is_some());
        assert!(table.has_direct_endpoint(&direct));

        table.clear_all();

        assert!(table.get_first_route(&vip).is_none());
        assert!(!table.has_direct_endpoint(&direct));
        assert!(table.snapshot_routes().is_empty());
    }

    #[test]
    fn clear_direct_routes_preserves_relay_fallback() {
        let table = RouteTable::new(UseChannelType::Auto, true);
        let vip = Ipv4Addr::new(10, 0, 0, 8);
        let direct = endpoint(1008);
        let relay = TransportEndpoint::new(
            ConnectProtocol::TCP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 2008)),
        );
        table.add_route(vip, Route::with_default_rt(direct, 1));
        table.add_route(vip, Route::with_default_rt(relay, 2));

        assert_eq!(table.clear_direct_routes(), vec![vip]);

        assert!(table.get_one_p2p_route(&vip).is_none());
        assert_eq!(table.get_first_route(&vip).unwrap().endpoint, relay);
        assert!(!table.has_direct_endpoint(&direct));
    }

    #[test]
    fn unmeasured_direct_route_does_not_outrank_relay() {
        let table = RouteTable::new(UseChannelType::Auto, true);
        let vip = Ipv4Addr::new(10, 0, 0, 13);
        let direct = Route::new(endpoint(1013), 1, -1);
        let relay = Route::new(
            TransportEndpoint::new(
                ConnectProtocol::TCP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2013)),
            ),
            2,
            10,
        );
        table.add_route(vip, direct);
        table.add_route(vip, relay);

        assert_eq!(
            table.get_first_route(&vip).unwrap().endpoint,
            relay.endpoint
        );
    }

    #[test]
    fn underlay_revalidation_keeps_the_direct_endpoint_but_requires_a_new_measurement() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 14);
        let direct = Route::new(endpoint(1014), 1, 42).with_loss_rate(Some(0.2));
        table.add_route(vip, direct);

        let routes_to_probe = table.invalidate_direct_routes_for_revalidation();
        assert_eq!(routes_to_probe.len(), 1);
        assert_eq!(routes_to_probe[0].0, vip);
        assert_eq!(routes_to_probe[0].1.endpoint, direct.endpoint);
        let (measured, has_direct) = table.payload_route_read(&vip, Duration::from_secs(1));
        assert!(measured.is_none());
        assert!(has_direct);
        let route = table
            .get_one_p2p_route(&vip)
            .expect("preserved direct route");
        assert_eq!(route.rt, -1);
        assert_eq!(route.loss_rate, None);
    }

    #[test]
    fn revalidation_expiry_never_removes_a_route_that_a_pong_refreshed() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 15);
        let key = endpoint(1015);
        table.add_route(vip, Route::new(key, 1, 42));
        table.invalidate_direct_routes_for_revalidation();
        table.add_route(vip, Route::new(key, 1, 12));

        assert!(!table.remove_unmeasured_direct_route(&vip, key));
        assert_eq!(table.get_one_measured_p2p_route(&vip).unwrap().rt, 12);
    }

    #[test]
    fn learning_a_direct_route_does_not_mark_the_peer_active() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 9);
        table.add_route(vip, Route::with_default_rt(endpoint(1009), 1));

        assert!(!table.is_peer_active(&vip, Duration::from_secs(30)));
    }

    #[test]
    fn peer_activity_reactivation_preserves_route_measurement() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 10);
        let direct = Route::new(endpoint(1010), 1, 42);
        table.add_route(vip, direct);
        assert!(table.get_one_measured_p2p_route(&vip).is_some());

        assert!(table.activate_peer(&vip, Duration::from_secs(1)));
        assert!(table.get_one_measured_p2p_route(&vip).is_some());
        assert!(table.is_peer_active(&vip, Duration::from_secs(1)));
        assert!(!table.activate_peer(&vip, Duration::from_secs(1)));

        thread::sleep(Duration::from_millis(5));
        assert!(!table.is_peer_active(&vip, Duration::from_millis(1)));
        assert!(table.activate_peer(&vip, Duration::from_millis(1)));
        assert_eq!(
            table.get_one_measured_p2p_route(&vip).unwrap().endpoint,
            direct.endpoint
        );
    }

    #[test]
    fn concurrent_peer_activity_reactivation_reports_one_activation() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 0, 0, 11);
        table.add_route(vip, Route::with_default_rt(endpoint(1011), 1));
        let _ = table.activate_peer(&vip, Duration::from_millis(1));
        thread::sleep(Duration::from_millis(5));

        let barrier = Arc::new(Barrier::new(3));
        let workers = (0..2)
            .map(|_| {
                let table = table.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    usize::from(table.activate_peer(&vip, Duration::from_millis(1)))
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();

        assert_eq!(
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum::<usize>(),
            1
        );
    }

    #[test]
    fn traffic_after_direct_routes_are_cleared_requests_one_recovery() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 12);
        let direct = Route::with_default_rt(endpoint(1012), 1);
        table.add_route(vip, direct);
        let _ = table.activate_peer(&vip, Duration::from_secs(30));

        assert!(!table.take_direct_recovery_request(&vip, true));
        assert_eq!(table.clear_direct_routes(), vec![vip]);
        assert!(table.take_direct_recovery_request(&vip, false));
        assert!(!table.take_direct_recovery_request(&vip, false));

        table.add_route(vip, direct);
        table.remove_route(&vip, direct.endpoint);
        assert!(table.take_direct_recovery_request(&vip, false));
    }

    #[test]
    fn srtt_smoothing_out_of_order_rejection_and_liveness_separation() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 26, 0, 2);
        let ep = endpoint_v4([192, 168, 1, 20], 29873);
        let t0 = Instant::now();
        let (_, path_id) = table.discover_direct_path_at(vip, Route::with_default_rt(ep, 1), t0);
        let snap = table.path_identity_snapshot(&vip, &ep);
        assert_eq!(snap.path_id, path_id);

        // First sample initializes SRTT directly (20 ms = 20_000 us).
        let (ok, _, _, _) = table.apply_pong_sample_at(
            vip,
            ep,
            RouteKind::P2p,
            1,
            sample(20_000, t0 + Duration::from_secs(1), ProbeKind::Periodic, snap.underlay_gen, snap.peer_session_id, path_id),
            None,
        );
        assert!(ok);
        let sel = table
            .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(2))
            .unwrap();
        assert_eq!(sel.route.rtt_last_us, Some(20_000));
        assert_eq!(sel.route.srtt_us, Some(20_000));

        // Out-of-order sample (sent_at earlier than t0+1s) must be rejected.
        let (ok_ooo, _, _, _) = table.apply_pong_sample_at(
            vip,
            ep,
            RouteKind::P2p,
            1,
            sample(5_000, t0 + Duration::from_millis(500), ProbeKind::Periodic, snap.underlay_gen, snap.peer_session_id, path_id),
            None,
        );
        assert!(!ok_ooo);

        // Second sample (40 ms): SRTT = (3 * 20_000 + 40_000) / 4 = 25_000 us.
        let t2 = t0 + Duration::from_secs(10);
        let (ok2, _, _, _) = table.apply_pong_sample_at(
            vip,
            ep,
            RouteKind::P2p,
            1,
            sample(40_000, t2, ProbeKind::Periodic, snap.underlay_gen, snap.peer_session_id, path_id),
            None,
        );
        assert!(ok2);
        // Ordinary traffic touch_path at t2+5s refreshes liveness, NOT sample_age_ms!
        let t3 = t2 + Duration::from_secs(5);
        table.update_read_time_at(&vip, &ep, t3);
        let sel2 = table
            .select_direct_route_at(&vip, Duration::from_secs(30), t3)
            .unwrap();
        assert_eq!(sel2.route.rtt_last_us, Some(40_000));
        assert_eq!(sel2.route.srtt_us, Some(25_000));
        assert_eq!(sel2.route.rt, 40);
        assert!(sel2.route.sample_age_ms.unwrap() >= 4_900);
    }

    #[test]
    fn three_path_lan_first_and_latency_first_behavior() {
        let vip = Ipv4Addr::new(10, 26, 0, 5);
        let lan_v4 = endpoint_v4([192, 168, 1, 50], 29873);
        let lan_v6 = endpoint_v6("2001:db8::50".parse().unwrap(), 29873);
        let routed_v4 = endpoint_v4([203, 0, 113, 50], 29873);
        let t0 = Instant::now();

        for latency_first in [false, true] {
            let table = RouteTable::new(UseChannelType::Auto, latency_first);
            let (_, id_v4) = table.discover_direct_path_at(vip, Route::with_default_rt(lan_v4, 1), t0);
            let (_, id_v6) = table.discover_direct_path_at(vip, Route::with_default_rt(lan_v6, 1), t0);
            let (_, id_routed) =
                table.discover_direct_path_at(vip, Route::with_default_rt(routed_v4, 1), t0);
            let snap = table.path_identity_snapshot(&vip, &lan_v4);
            let g = snap.underlay_gen;
            let s = snap.peer_session_id;

            assert!(table.apply_classification_at(vip, lan_v4, g, id_v4.unwrap(), 1, t0, PathClass::Lan, t0));
            assert!(table.apply_classification_at(vip, lan_v6, g, id_v6.unwrap(), 1, t0, PathClass::Lan, t0));
            assert!(table.apply_classification_at(vip, routed_v4, g, id_routed.unwrap(), 1, t0, PathClass::Routed, t0));

            // Initial equal 12ms LAN v4/v6 and 15ms routed v4.
            for (ep, id, rtt) in [(lan_v6, id_v6, 12_000), (lan_v4, id_v4, 12_000), (routed_v4, id_routed, 15_000)] {
                table.apply_pong_sample_at(vip, ep, RouteKind::P2p, 1, sample(rtt, t0, ProbeKind::Periodic, g, s, id), None);
            }
            let first = table
                .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_millis(20))
                .unwrap();
            // Because lan_v6 arrived first it became the sticky winner at 12ms;
            // lan_v4 tied at 12ms so current LAN stays pinned.
            assert_eq!(first.route.endpoint, lan_v6);

            // Drop routed_v4 down to 5ms for 4 rounds.
            for r in 1..=4u64 {
                let ts = t0 + Duration::from_secs(r * 10);
                table.apply_pong_sample_at(vip, lan_v4, RouteKind::P2p, 1, sample(12_000, ts, ProbeKind::Periodic, g, s, id_v4), None);
                table.apply_pong_sample_at(vip, lan_v6, RouteKind::P2p, 1, sample(12_000, ts, ProbeKind::Periodic, g, s, id_v6), None);
                table.apply_pong_sample_at(vip, routed_v4, RouteKind::P2p, 1, sample(5_000, ts, ProbeKind::Periodic, g, s, id_routed), None);
            }
            let after = table
                .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(41))
                .unwrap();
            if latency_first {
                assert_eq!(after.route.endpoint, routed_v4);
            } else {
                // Default mode keeps LAN even when routed is faster!
                assert_eq!(after.route.endpoint, lan_v6);
            }
        }
    }

    #[test]
    fn async_paired_hysteresis_requires_three_rounds_and_resets_on_missing_sample() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 26, 0, 6);
        let ep_a = endpoint_v4([192, 168, 1, 10], 29873);
        let ep_b = endpoint_v4([192, 168, 1, 11], 29873);
        let t0 = Instant::now();

        let (_, id_a) = table.discover_direct_path_at(vip, Route::with_default_rt(ep_a, 1), t0);
        let (_, id_b) = table.discover_direct_path_at(vip, Route::with_default_rt(ep_b, 1), t0);
        let snap = table.path_identity_snapshot(&vip, &ep_a);
        let g = snap.underlay_gen;
        let s = snap.peer_session_id;
        assert!(table.apply_classification_at(vip, ep_a, g, id_a.unwrap(), 1, t0, PathClass::Lan, t0));
        assert!(table.apply_classification_at(vip, ep_b, g, id_b.unwrap(), 1, t0, PathClass::Lan, t0));

        // Seed winner A at 20ms, challenger B at 4ms (both start with 1 periodic sample).
        table.apply_pong_sample_at(vip, ep_a, RouteKind::P2p, 1, sample(20_000, t0, ProbeKind::Periodic, g, s, id_a), None);
        table.apply_pong_sample_at(vip, ep_b, RouteKind::P2p, 1, sample(4_000, t0 + Duration::from_millis(100), ProbeKind::Periodic, g, s, id_b), None);
        assert_eq!(table.select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(1)).unwrap().route.endpoint, ep_a);

        // Immediate probes must NOT earn hysteresis rounds.
        for i in 1..=5u64 {
            let ts = t0 + Duration::from_secs(1) + Duration::from_millis(i * 50);
            table.apply_pong_sample_at(vip, ep_a, RouteKind::P2p, 1, sample(20_000, ts, ProbeKind::Immediate, g, s, id_a), None);
            table.apply_pong_sample_at(vip, ep_b, RouteKind::P2p, 1, sample(4_000, ts, ProbeKind::Immediate, g, s, id_b), None);
        }
        assert_eq!(table.select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(2)).unwrap().route.endpoint, ep_a);

        // 2 paired periodic rounds with alternating 100ms arrival order -> still A.
        let r1 = t0 + Duration::from_secs(10);
        table.apply_pong_sample_at(vip, ep_a, RouteKind::P2p, 1, sample(20_000, r1, ProbeKind::Periodic, g, s, id_a), None);
        table.apply_pong_sample_at(vip, ep_b, RouteKind::P2p, 1, sample(4_000, r1 + Duration::from_millis(100), ProbeKind::Periodic, g, s, id_b), None);
        assert_eq!(table.select_direct_route_at(&vip, Duration::from_secs(30), r1 + Duration::from_secs(1)).unwrap().route.endpoint, ep_a);

        let r2 = t0 + Duration::from_secs(20);
        table.apply_pong_sample_at(vip, ep_b, RouteKind::P2p, 1, sample(4_000, r2, ProbeKind::Periodic, g, s, id_b), None);
        table.apply_pong_sample_at(vip, ep_a, RouteKind::P2p, 1, sample(20_000, r2 + Duration::from_millis(100), ProbeKind::Periodic, g, s, id_a), None);
        assert_eq!(table.select_direct_route_at(&vip, Duration::from_secs(30), r2 + Duration::from_secs(1)).unwrap().route.endpoint, ep_a);

        // Repeated read queries must NOT advance hysteresis.
        for _ in 0..10 {
            assert_eq!(table.select_direct_route_at(&vip, Duration::from_secs(30), r2 + Duration::from_secs(2)).unwrap().route.endpoint, ep_a);
        }

        // Missing sample on B resets consecutive wins back to 0!
        // Refresh active-path LAN classifications at t0+30s (matching the 30s
        // active recheck cadence) so both paths remain verified LAN through t0+60s.
        let t30 = t0 + Duration::from_secs(30);
        assert!(table.apply_classification_at(vip, ep_a, g, id_a.unwrap(), 2, t30, PathClass::Lan, t30));
        assert!(table.apply_classification_at(vip, ep_b, g, id_b.unwrap(), 2, t30, PathClass::Lan, t30));
        table.record_periodic_probe_missed_at(vip, ep_b, id_b.unwrap(), t30);

        // Now B needs a full 3 fresh consecutive paired rounds to win.
        for round in 1..=HYSTERESIS_CONSECUTIVE_ROUNDS {
            let ts = t0 + Duration::from_secs(30 + u64::from(round) * 10);
            if round % 2 == 1 {
                table.apply_pong_sample_at(vip, ep_a, RouteKind::P2p, 1, sample(20_000, ts, ProbeKind::Periodic, g, s, id_a), None);
                table.apply_pong_sample_at(vip, ep_b, RouteKind::P2p, 1, sample(4_000, ts + Duration::from_millis(100), ProbeKind::Periodic, g, s, id_b), None);
            } else {
                table.apply_pong_sample_at(vip, ep_b, RouteKind::P2p, 1, sample(4_000, ts, ProbeKind::Periodic, g, s, id_b), None);
                table.apply_pong_sample_at(vip, ep_a, RouteKind::P2p, 1, sample(20_000, ts + Duration::from_millis(100), ProbeKind::Periodic, g, s, id_a), None);
            }
            let sel = table
                .select_direct_route_at(&vip, Duration::from_secs(30), ts + Duration::from_secs(1))
                .unwrap();
            if round < HYSTERESIS_CONSECUTIVE_ROUNDS {
                assert_eq!(sel.route.endpoint, ep_a, "must stay on A at round {round}");
            } else {
                assert_eq!(sel.route.endpoint, ep_b, "must switch to B on round 3");
                assert_eq!(sel.reason, SelectionReason::HysteresisSwitch);
            }
        }
    }

    #[test]
    fn classification_cache_rechecks_at_30s_and_hard_expires_at_60s() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 26, 0, 7);
        let ep_lan = endpoint_v4([192, 168, 1, 70], 29873);
        let ep_fast_routed = endpoint_v4([203, 0, 113, 70], 29873);
        let t0 = Instant::now();

        let (_, id_lan) = table.discover_direct_path_at(vip, Route::with_default_rt(ep_lan, 1), t0);
        let (_, id_routed) =
            table.discover_direct_path_at(vip, Route::with_default_rt(ep_fast_routed, 1), t0);
        let snap = table.path_identity_snapshot(&vip, &ep_lan);
        let g = snap.underlay_gen;
        let s = snap.peer_session_id;

        table.apply_pong_sample_at(vip, ep_lan, RouteKind::P2p, 1, sample(12_000, t0, ProbeKind::Periodic, g, s, id_lan), None);
        table.apply_pong_sample_at(vip, ep_fast_routed, RouteKind::P2p, 1, sample(5_000, t0, ProbeKind::Periodic, g, s, id_routed), None);
        assert!(table.apply_classification_at(vip, ep_lan, g, id_lan.unwrap(), 1, t0, PathClass::Lan, t0));
        assert!(table.apply_classification_at(vip, ep_fast_routed, g, id_routed.unwrap(), 1, t0, PathClass::Routed, t0));

        // Idle peer -> NO active rechecks even after 30s!
        assert!(table
            .collect_active_classification_rechecks_at(
                Duration::from_secs(30),
                Duration::from_secs(120),
                t0 + PATH_CLASS_RECHECK_INTERVAL,
            )
            .is_empty());

        // Active peer -> rechecks become due at 30s, not at 29s.
        table.activate_peer_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(20));
        assert!(table
            .collect_active_classification_rechecks_at(
                Duration::from_secs(30),
                Duration::from_secs(120),
                t0 + Duration::from_secs(29),
            )
            .is_empty());
        assert_eq!(
            table
                .collect_active_classification_rechecks_at(
                    Duration::from_secs(30),
                    Duration::from_secs(120),
                    t0 + PATH_CLASS_RECHECK_INTERVAL,
                )
                .len(),
            2
        );

        // At 59s LAN is still valid (12ms LAN beats 5ms routed); at 60s LAN
        // hard-expires to Unknown and MUST NOT retain cached winner status via
        // hysteresis — selection immediately re-evaluates by SRTT to 5ms routed!
        let sel_59 = table
            .select_direct_route_at(&vip, Duration::from_secs(120), t0 + Duration::from_secs(59))
            .unwrap();
        assert_eq!(sel_59.route.endpoint, ep_lan);
        assert_eq!(sel_59.route.path_class, PathClass::Lan);

        let sel_60 = table
            .select_direct_route_at(&vip, Duration::from_secs(120), t0 + PATH_CLASS_MAX_AGE)
            .unwrap();
        assert_eq!(sel_60.route.endpoint, ep_fast_routed);
        assert_eq!(sel_60.route.path_class, PathClass::Unknown);
        assert_eq!(sel_60.reason, SelectionReason::LowestSrtt);
        assert!(!table.apply_classification_at(
            vip,
            ep_lan,
            g,
            id_lan.unwrap(),
            2,
            t0,
            PathClass::Lan,
            t0 + PATH_CLASS_MAX_AGE,
        ));
    }

    #[test]
    fn lan_preempts_non_lan_and_failover_is_immediate() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 26, 0, 8);
        let ep_routed = endpoint_v4([203, 0, 113, 80], 29873);
        let ep_lan = endpoint_v4([192, 168, 1, 80], 29873);
        let t0 = Instant::now();

        let (_, id_r) = table.discover_direct_path_at(vip, Route::with_default_rt(ep_routed, 1), t0);
        let (_, id_l) = table.discover_direct_path_at(vip, Route::with_default_rt(ep_lan, 1), t0);
        let snap = table.path_identity_snapshot(&vip, &ep_routed);
        let g = snap.underlay_gen;
        let s = snap.peer_session_id;

        table.apply_pong_sample_at(vip, ep_routed, RouteKind::P2p, 1, sample(4_000, t0, ProbeKind::Periodic, g, s, id_r), None);
        table.apply_pong_sample_at(vip, ep_lan, RouteKind::P2p, 1, sample(12_000, t0, ProbeKind::Periodic, g, s, id_l), None);
        // Before LAN classification completes, routed (4ms) is selected.
        assert_eq!(
            table.select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_millis(20)).unwrap().route.endpoint,
            ep_routed
        );

        // Once ep_lan is verified as LAN, it preempts immediately!
        assert!(table.apply_classification_at(vip, ep_lan, g, id_l.unwrap(), 1, t0, PathClass::Lan, t0 + Duration::from_millis(25)));
        let sel = table
            .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_millis(30))
            .unwrap();
        assert_eq!(sel.route.endpoint, ep_lan);
        assert_eq!(sel.reason, SelectionReason::LanPreempt);

        // If ep_lan expires (liveness stale) while ep_routed is still live,
        // read immediately fails over to ep_routed without waiting for cleanup!
        table.update_read_time_at(&vip, &ep_routed, t0 + Duration::from_secs(25));
        let sel_failover = table
            .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(35))
            .unwrap();
        assert_eq!(sel_failover.route.endpoint, ep_routed);
        assert_eq!(sel_failover.reason, SelectionReason::Failover);
    }

    #[test]
    fn sleep_resume_event_before_vs_after_pong() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 26, 0, 9);
        let ep = endpoint_v4([192, 168, 1, 90], 29873);
        let t0 = Instant::now();
        let (_, path_id) = table.discover_direct_path_at(vip, Route::with_default_rt(ep, 1), t0);
        let snap0 = table.path_identity_snapshot(&vip, &ep);
        assert!(table.apply_classification_at(
            vip,
            ep,
            snap0.underlay_gen,
            path_id.unwrap(),
            1,
            t0,
            PathClass::Lan,
            t0,
        ));
        table.apply_pong_sample_at(
            vip,
            ep,
            RouteKind::P2p,
            1,
            sample(10_000, t0, ProbeKind::Periodic, snap0.underlay_gen, snap0.peer_session_id, path_id),
            None,
        );

        // Case A: Pong arrives BEFORE sleep/resume event (e.g. inflated 5s sample),
        // accepted briefly with smoothing, then wiped cleanly when event arrives.
        let (ok_before, _, _, _) = table.apply_pong_sample_at(
            vip,
            ep,
            RouteKind::P2p,
            1,
            sample(5_000_000, t0 + Duration::from_secs(10), ProbeKind::Periodic, snap0.underlay_gen, snap0.peer_session_id, path_id),
            None,
        );
        assert!(ok_before);
        let inflated = table
            .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(16))
            .unwrap();
        assert_eq!(inflated.route.srtt_us, Some((3 * 10_000 + 5_000_000) / 4));

        // Sleep/resume event arrives -> invalidates old samples, classification, and bumps gen.
        table.invalidate_direct_routes_for_revalidation_at(t0 + Duration::from_secs(17));
        assert!(table
            .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(17))
            .is_none());

        // Case B: Event arrived FIRST; late pre-sleep Pong (old underlay_gen) is rejected.
        let (ok_after, _, _, _) = table.apply_pong_sample_at(
            vip,
            ep,
            RouteKind::P2p,
            1,
            sample(8_000, t0 + Duration::from_secs(18), ProbeKind::Periodic, snap0.underlay_gen, snap0.peer_session_id, path_id),
            None,
        );
        assert!(!ok_after);

        // Fresh post-resume Pong in new generation re-initializes SRTT cleanly without inflation.
        let snap1 = table.path_identity_snapshot(&vip, &ep);
        assert_eq!(snap1.underlay_gen, snap0.underlay_gen + 1);
        let (ok_fresh, _, needs_class, _) = table.apply_pong_sample_at(
            vip,
            ep,
            RouteKind::P2p,
            1,
            sample(9_000, t0 + Duration::from_secs(19), ProbeKind::Periodic, snap1.underlay_gen, snap1.peer_session_id, path_id),
            None,
        );
        assert!(ok_fresh);
        assert!(needs_class, "post-revalidation path must re-trigger classification");
        let recovered = table
            .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(20))
            .unwrap();
        assert_eq!(recovered.route.srtt_us, Some(9_000));
        assert_eq!(recovered.route.path_class, PathClass::Unknown);
    }

    #[test]
    fn all_read_entry_points_agree_after_inserting_better_path_regardless_of_order() {
        let table = RouteTable::new(UseChannelType::Auto, true);
        let vip = Ipv4Addr::new(10, 26, 0, 10);
        let gw = Ipv4Addr::new(10, 26, 0, 1);
        let slow = endpoint_v4([203, 0, 113, 10], 29873);
        let fast = endpoint_v4([203, 0, 113, 11], 29873);
        let t0 = Instant::now();

        table.add_route_at(vip, Route::new(slow, 1, 50), t0);
        table.add_route_at(vip, Route::new(fast, 1, 5), t0);

        let now = t0 + Duration::from_millis(10);
        let stale = Duration::from_secs(30);
        let sel = table.select_direct_route_at(&vip, stale, now).unwrap();
        let (payload_r, has_direct) = table.payload_route_read_at(&vip, stale, now);
        let first_live = table.get_first_live_route_at(&vip, stale, now).unwrap();
        let measured = table.get_one_measured_p2p_route_live_at(&vip, stale, now).unwrap();
        let snap_direct = table.snapshot_direct_routes_at(stale, now);
        let states = table.snapshot_route_states_at(gw, stale, now);

        assert!(has_direct);
        assert_eq!(sel.route.endpoint, fast);
        assert_eq!(payload_r.unwrap().endpoint, fast);
        assert_eq!(first_live.endpoint, fast);
        assert_eq!(measured.endpoint, fast);
        assert_eq!(snap_direct[0].1.endpoint, fast);
        let active_states: Vec<_> = states[0]
            .1
            .iter()
            .filter(|s| s.active)
            .map(|s| s.endpoint)
            .collect();
        assert_eq!(active_states, vec![fast]);
    }

    #[test]
    fn idle_peer_with_heartbeats_expires_lan_at_60s_with_zero_rechecks_and_reactivation_recovers() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 26, 0, 11);
        let ep_lan = endpoint_v4([192, 168, 1, 111], 29873);
        let ep_routed = endpoint_v4([203, 0, 113, 111], 29873);
        let t0 = Instant::now();

        let (_, id_lan) = table.discover_direct_path_at(vip, Route::with_default_rt(ep_lan, 1), t0);
        let (_, id_routed) =
            table.discover_direct_path_at(vip, Route::with_default_rt(ep_routed, 1), t0);
        let snap = table.path_identity_snapshot(&vip, &ep_lan);
        let g = snap.underlay_gen;
        let s = snap.peer_session_id;

        assert!(table.apply_classification_at(vip, ep_lan, g, id_lan.unwrap(), 1, t0, PathClass::Lan, t0));
        assert!(table.apply_classification_at(vip, ep_routed, g, id_routed.unwrap(), 1, t0, PathClass::Routed, t0));
        table.apply_pong_sample_at(vip, ep_lan, RouteKind::P2p, 1, sample(12_000, t0, ProbeKind::Periodic, g, s, id_lan), None);
        table.apply_pong_sample_at(vip, ep_routed, RouteKind::P2p, 1, sample(5_000, t0, ProbeKind::Periodic, g, s, id_routed), None);

        // Peer stays idle (never activated), receives periodic heartbeats for 70s.
        for step in 1..=7u64 {
            let ts = t0 + Duration::from_secs(step * 10);
            table.apply_pong_sample_at(vip, ep_lan, RouteKind::P2p, 1, sample(12_000, ts, ProbeKind::Periodic, g, s, id_lan), None);
            table.apply_pong_sample_at(vip, ep_routed, RouteKind::P2p, 1, sample(5_000, ts, ProbeKind::Periodic, g, s, id_routed), None);
            // Zero active classification rechecks while idle!
            assert!(table
                .collect_active_classification_rechecks_at(
                    Duration::from_secs(30),
                    Duration::from_secs(30),
                    ts,
                )
                .is_empty());
        }

        // At t0+70s, LAN weight has hard-expired to Unknown (heartbeats did NOT
        // extend classification TTL) and cached LAN winner is NOT preserved —
        // selection re-evaluates by SRTT to faster ep_routed (5ms < 12ms).
        let t70 = t0 + Duration::from_secs(70);
        let sel = table
            .select_direct_route_at(&vip, Duration::from_secs(30), t70)
            .unwrap();
        assert_eq!(sel.route.endpoint, ep_routed);
        assert_eq!(sel.route.path_class, PathClass::Unknown);

        // Business resumes -> activate_peer returns true and peer recheck queue includes both paths!
        assert!(table.activate_peer_at(&vip, Duration::from_secs(30), t70));
        assert_eq!(
            table
                .collect_peer_classification_rechecks_at(&vip, Duration::from_secs(30), t70)
                .len(),
            2
        );
    }

    #[test]
    fn canonical_tie_break_is_independent_of_insertion_and_pong_order() {
        let vip = Ipv4Addr::new(10, 26, 0, 12);
        let ep1 = endpoint_v4([192, 168, 1, 10], 29873);
        let ep2 = endpoint_v4([192, 168, 1, 20], 29873);
        let ep3 = endpoint_v6("2001:db8::10".parse().unwrap(), 29873);
        let t0 = Instant::now();

        let run_order = |order: [TransportEndpoint; 3]| {
            let table = RouteTable::new(UseChannelType::Auto, false);
            for ep in order {
                table.discover_direct_path_at(vip, Route::new(ep, 1, 12), t0);
            }
            // Clear sticky active_direct by invalidating nothing? Actually discover sets active_direct on first measured insert;
            // to test tie-break with NO current path, remove & re-evaluate via fresh table with unmeasured discover + single-shot snapshot?
            // Better: verify canonical_endpoint_key directly & best_direct_candidate_index when all 3 are inserted simultaneously!
            table.routes.write().get_mut(&vip).unwrap().active_direct = None;
            table
                .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_millis(1))
                .unwrap()
                .route
                .endpoint
        };

        let w1 = run_order([ep1, ep2, ep3]);
        let w2 = run_order([ep3, ep2, ep1]);
        let w3 = run_order([ep2, ep3, ep1]);
        assert_eq!(w1, ep1);
        assert_eq!(w1, w2);
        assert_eq!(w2, w3);
    }

    #[test]
    fn concurrent_underlay_revalidation_blocks_stale_pong_and_stale_classification() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 26, 0, 41);
        let ep = endpoint_v4([192, 168, 1, 41], 29873);
        let t0 = Instant::now();
        let (_, path_id) = table.discover_direct_path_at(vip, Route::new(ep, 1, 15), t0);
        let path_id = path_id.unwrap();
        let snap0 = table.path_identity_snapshot(&vip, &ep);

        // Hold the routes write lock, bump underlay_gen and invalidate routes
        // while two racing threads are blocked attempting to commit stale gen-1
        // Pong and classification results.
        let barrier = Arc::new(Barrier::new(3));
        let pong_thread = {
            let table = table.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                table
                    .apply_pong_sample_at(
                        vip,
                        ep,
                        RouteKind::P2p,
                        1,
                        sample(
                            7_000,
                            t0 + Duration::from_millis(10),
                            ProbeKind::Periodic,
                            snap0.underlay_gen,
                            snap0.peer_session_id,
                            Some(path_id),
                        ),
                        None,
                    )
                    .0
            })
        };
        let class_thread = {
            let table = table.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                table.apply_classification_at(
                    vip,
                    ep,
                    snap0.underlay_gen,
                    path_id,
                    1,
                    t0 + Duration::from_millis(5),
                    PathClass::Lan,
                    t0 + Duration::from_millis(10),
                )
            })
        };

        {
            let mut guard = table.routes.write();
            barrier.wait();
            // Give both racing threads time to reach `self.routes.write()`.
            thread::sleep(Duration::from_millis(15));
            // Perform underlay transition atomically while holding the write lock.
            table
                .underlay_gen
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if let Some(peer_entry) = guard.get_mut(&vip) {
                for p in &mut peer_entry.paths {
                    p.route.rt = -1;
                    p.last_rtt_us = None;
                    p.srtt_us = None;
                    p.route.rtt_last_us = None;
                    p.route.srtt_us = None;
                    p.route.path_class = PathClass::Unknown;
                    p.classification = super::PathClassificationState::new(RouteKind::P2p);
                }
                peer_entry.active_direct = None;
            }
        }

        assert!(
            !pong_thread.join().unwrap(),
            "stale Pong must be rejected after underlay transition under write lock"
        );
        assert!(
            !class_thread.join().unwrap(),
            "stale classification must be rejected after underlay transition under write lock"
        );
        assert!(table
            .select_direct_route_at(&vip, Duration::from_secs(30), t0 + Duration::from_secs(1))
            .is_none());
        let p = table.get_one_p2p_route(&vip).unwrap();
        assert_eq!(p.rt, -1);
        assert_eq!(p.path_class, PathClass::Unknown);
    }

    #[test]
    fn concurrent_clear_peer_blocks_stale_pong_with_old_session_id() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 26, 0, 42);
        let ep = endpoint_v4([192, 168, 1, 42], 29873);
        let t0 = Instant::now();
        let snap0 = table.path_identity_snapshot(&vip, &ep);

        let barrier = Arc::new(Barrier::new(2));
        let pong_thread = {
            let table = table.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                // Candidate probe (path_id = None) racing with clear_peer.
                table
                    .apply_pong_sample_at(
                        vip,
                        ep,
                        RouteKind::P2p,
                        1,
                        sample(
                            5_000,
                            t0 + Duration::from_millis(5),
                            ProbeKind::Immediate,
                            snap0.underlay_gen,
                            snap0.peer_session_id,
                            None,
                        ),
                        None,
                    )
                    .0
            })
        };

        {
            let mut guard = table.routes.write();
            barrier.wait();
            thread::sleep(Duration::from_millis(15));
            guard.remove(&vip);
            table.bump_peer_session_id(&vip);
        }

        assert!(
            !pong_thread.join().unwrap(),
            "stale candidate Pong from cleared peer session must be rejected"
        );
        assert!(table.get_routes(&vip).is_none());
    }

    #[test]
    fn apply_classification_rejects_query_started_before_path_creation() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 26, 0, 43);
        let ep = endpoint_v4([192, 168, 1, 43], 29873);
        let t0 = Instant::now();
        let t_create = t0 + Duration::from_secs(5);
        let (_, id) = table.discover_direct_path_at(vip, Route::new(ep, 1, 10), t_create);
        let g = table.underlay_generation();

        assert!(!table.apply_classification_at(
            vip,
            ep,
            g,
            id.unwrap(),
            1,
            t0, // started BEFORE path creation!
            PathClass::Lan,
            t_create + Duration::from_millis(10),
        ));
        assert_eq!(
            table
                .select_direct_route_at(&vip, Duration::from_secs(30), t_create + Duration::from_millis(20))
                .unwrap()
                .route
                .path_class,
            PathClass::Unknown
        );
    }
}
