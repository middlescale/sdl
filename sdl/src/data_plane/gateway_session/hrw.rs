//! Phase 3 HRW deterministic rendezvous selection and global 4-slot bounded
//! exploration scheduler (2 Anchor slots + 2 Exploration slots).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use rand::Rng;
use sha2::{Digest, Sha256};

pub(crate) const HRW_RENDEZVOUS_CAPABILITY: &str = "hrw_rendezvous_v1";
pub(crate) const HRW_RENDEZVOUS_DOMAIN: &[u8] = b"sdl-hrw-rendezvous-v1\0";
pub(crate) const HRW_ANCHOR_SLOTS: usize = 2;
pub(crate) const HRW_EXPLORE_SLOTS: usize = 2;
pub(crate) const HRW_MAX_CONCURRENT_SLOTS: usize = HRW_ANCHOR_SLOTS + HRW_EXPLORE_SLOTS;
/// Explicit per-pass caps for protected non-rendezvous endpoints retained
/// alongside the 4 rendezvous slots so business relay, manual pin reconnects,
/// and fresh peer ingress paths are never starved by exploration while the
/// per-pass maintained endpoint set stays bounded (`<= HRW_MAX_TOTAL_MAINTAINED_ENDPOINTS`).
pub(crate) const HRW_MAX_PROTECTED_PIN_EXTRAS: usize = 1;
pub(crate) const HRW_MAX_PROTECTED_RELAY_EXTRAS: usize = 1;
pub(crate) const HRW_MAX_PROTECTED_INGRESS_EXTRAS: usize = 2;
pub(crate) const HRW_MAX_PROTECTED_EXTRA_ENDPOINTS: usize =
    HRW_MAX_PROTECTED_PIN_EXTRAS + HRW_MAX_PROTECTED_RELAY_EXTRAS + HRW_MAX_PROTECTED_INGRESS_EXTRAS;
#[cfg(test)]
pub(crate) const HRW_MAX_TOTAL_MAINTAINED_ENDPOINTS: usize =
    HRW_MAX_CONCURRENT_SLOTS + HRW_MAX_PROTECTED_EXTRA_ENDPOINTS;
pub(crate) const HRW_MAX_SCAN_DEPTH: usize = 8;

pub(crate) const RENDEZVOUS_FAILOVER_DELAY: Duration = Duration::from_secs(3);
pub(crate) const RENDEZVOUS_PEER_FALLBACK_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const RENDEZVOUS_BASE_EXPLORE_DWELL: Duration = Duration::from_secs(6);
pub(crate) const RENDEZVOUS_EXPLORE_DWELL_JITTER_MS: u64 = 3_000;
pub(crate) const RENDEZVOUS_EXPLORE_CONNECT_FAIL_FAST: Duration = Duration::from_secs(3);
pub(crate) const RENDEZVOUS_EXPLORE_IDLE_TEARDOWN: Duration = Duration::from_secs(30);
pub(crate) const RENDEZVOUS_INGRESS_PROTECT_TTL: Duration = Duration::from_secs(30);
pub(crate) const RENDEZVOUS_BUDGET_BACKOFF_INITIAL: Duration = Duration::from_secs(30);
pub(crate) const RENDEZVOUS_BUDGET_BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HrwGatewayScore {
    pub gateway_id: String,
    pub score: u64,
    pub digest: [u8; 32],
}

/// Computes the canonical Phase 3 HRW score for `(issuer, network_instance_id[16], gateway_id)`.
///
/// Canonical input bytes:
///   b"sdl-hrw-rendezvous-v1\0"
///   || u32_be(len(issuer_utf8))      || issuer_utf8
///   || network_instance_id[16]
///   || u32_be(len(gateway_id_utf8))  || gateway_id_utf8
pub(crate) fn compute_hrw_gateway_score(
    issuer: &str,
    network_instance_id: &[u8],
    gateway_id: &str,
) -> Result<HrwGatewayScore, &'static str> {
    let trimmed_issuer = issuer.trim();
    let trimmed_gw = gateway_id.trim();
    if trimmed_issuer.is_empty() {
        return Err("hrw: empty issuer");
    }
    if network_instance_id.len() != 16 {
        return Err("hrw: network_instance_id must be 16 bytes");
    }
    if trimmed_gw.is_empty() {
        return Err("hrw: empty gateway_id");
    }
    let mut hasher = Sha256::new();
    hasher.update(HRW_RENDEZVOUS_DOMAIN);
    hasher.update((trimmed_issuer.len() as u32).to_be_bytes());
    hasher.update(trimmed_issuer.as_bytes());
    hasher.update(network_instance_id);
    hasher.update((trimmed_gw.len() as u32).to_be_bytes());
    hasher.update(trimmed_gw.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let score = u64::from_be_bytes(digest[..8].try_into().unwrap());
    Ok(HrwGatewayScore {
        gateway_id: trimmed_gw.to_string(),
        score,
        digest,
    })
}

/// Deterministic total order matching Go `CompareHRWEntries`:
/// 1. `score` descending (higher u64 wins)
/// 2. Full 32-byte `digest` descending (lexicographical)
/// 3. `gateway_id` UTF-8 bytes ascending
pub(crate) fn compare_hrw_entries(a: &HrwGatewayScore, b: &HrwGatewayScore) -> Ordering {
    b.score
        .cmp(&a.score)
        .then_with(|| b.digest.cmp(&a.digest))
        .then_with(|| a.gateway_id.as_bytes().cmp(b.gateway_id.as_bytes()))
}

/// Deduplicates `gateway_ids` (ignoring empty/whitespace entries) and ranks them
/// in canonical HRW rendezvous priority order.
pub(crate) fn rank_gateways_hrw<'a, I>(
    issuer: &str,
    network_instance_id: &[u8],
    gateway_ids: I,
) -> Result<Vec<HrwGatewayScore>, &'static str>
where
    I: IntoIterator<Item = &'a str>,
{
    let trimmed_issuer = issuer.trim();
    if trimmed_issuer.is_empty() {
        return Err("hrw: empty issuer");
    }
    if network_instance_id.len() != 16 {
        return Err("hrw: network_instance_id must be 16 bytes");
    }
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for raw in gateway_ids {
        let gid = raw.trim();
        if gid.is_empty() || !seen.insert(gid.to_string()) {
            continue;
        }
        entries.push(compute_hrw_gateway_score(
            trimmed_issuer,
            network_instance_id,
            gid,
        )?);
    }
    entries.sort_by(compare_hrw_entries);
    Ok(entries)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RendezvousPeerStatus {
    Ready,
    Discovering,
    BudgetExhausted,
    NoReachableGateway,
}

impl RendezvousPeerStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Discovering => "discovering",
            Self::BudgetExhausted => "rendezvous_budget_exhausted",
            Self::NoReachableGateway => "no_reachable_gateway",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RendezvousGatewayCandidate {
    pub gateway_id: String,
    pub endpoint: SocketAddr,
    pub authenticated: bool,
    pub connect_started_at: Option<Instant>,
    pub has_active_relay: bool,
    pub is_manual_pin: bool,
    pub last_peer_ingress_at: Option<Instant>,
}

#[derive(Clone, Debug)]
struct ExploreSlotState {
    endpoint: SocketAddr,
    assigned_at: Instant,
    authenticated_at: Option<Instant>,
    dwell: Duration,
    notified_peers: HashSet<Ipv4Addr>,
}

#[derive(Clone, Debug)]
struct PendingPeerDiscovery {
    registered_at: Instant,
    scanned_endpoints: HashSet<SocketAddr>,
    exhausted_at: Option<Instant>,
    backoff: Duration,
    status: RendezvousPeerStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RendezvousTickPlan {
    /// Up to 2 Anchor endpoints (highest HRW locally reachable/connecting gateways).
    pub anchor_endpoints: Vec<SocketAddr>,
    /// Up to 2 Exploration endpoints (bounded global scan across remaining HRW candidates).
    pub explore_endpoints: Vec<SocketAddr>,
    /// Endpoints allowed to be actively maintained (probed/kept-alive/reconnected)
    /// during this maintenance pass: up to 4 rendezvous slots (2 Anchor + 2
    /// Exploration) plus explicitly bounded protected exceptions (up to 1 manual
    /// pin + 1 active business relay + 2 freshest 30 s peer-ingress endpoints,
    /// <= 8 maintained endpoints per pass). Endpoints outside this set are not
    /// ticked; previously established transports are left to expire naturally
    /// rather than forcibly torn down mid-rotation.
    pub active_endpoints: Vec<SocketAddr>,
    /// Pairs `(peer_vip, endpoint)` that should immediately emit a discovery probe
    /// because an exploration slot just authenticated on `endpoint`.
    pub probe_notifications: Vec<(Ipv4Addr, SocketAddr)>,
    /// Earliest strictly positive duration until a time-driven rendezvous
    /// transition (exploration dwell rotation, connect fail-fast, budget
    /// backoff expiry, anchor failover, or idle slot teardown).
    pub next_wakeup: Option<Duration>,
}

/// Node-global HRW Rendezvous scheduler managing 2 Anchor slots + 2 Exploration slots
/// (strict cap of 4 concurrent rendezvous slots; bounded best-effort scan up to
/// `HRW_MAX_SCAN_DEPTH = 8` candidates; shared across all recovering peers).
#[derive(Default)]
pub(crate) struct RendezvousExplorer {
    hrw_scope: Option<(String, [u8; 16])>,
    explore_slots: Vec<ExploreSlotState>,
    explore_cursor: usize,
    pending_peers: HashMap<Ipv4Addr, PendingPeerDiscovery>,
    idle_since: Option<Instant>,
    /// Deterministic test override for jitter (`None` uses OS RNG `0..=3000ms`).
    #[cfg(test)]
    fixed_jitter_ms: Option<u64>,
}

impl RendezvousExplorer {
    /// Sets the active `(issuer, network_instance_id)` scope.
    /// Returns `(changed, had_previous_scope)` so callers can also clear
    /// instance-scoped caches when switching from one network instance to another.
    pub(crate) fn set_scope(&mut self, issuer: String, instance_id: [u8; 16]) -> (bool, bool) {
        let next = (issuer.trim().to_string(), instance_id);
        if self.hrw_scope.as_ref() != Some(&next) {
            let had_prev = self.hrw_scope.is_some();
            self.hrw_scope = Some(next);
            self.explore_slots.clear();
            self.explore_cursor = 0;
            self.pending_peers.clear();
            self.idle_since = None;
            return (true, had_prev);
        }
        (false, false)
    }

    pub(crate) fn scope(&self) -> Option<(&str, &[u8; 16])> {
        self.hrw_scope
            .as_ref()
            .map(|(issuer, id)| (issuer.as_str(), id))
    }

    /// Registers a peer that has no direct route and received no handshake/punch
    /// reply on current gateways within `RENDEZVOUS_PEER_FALLBACK_TIMEOUT`.
    pub(crate) fn register_pending_peer(&mut self, peer_vip: Ipv4Addr, now: Instant) {
        self.idle_since = None;
        match self.pending_peers.get_mut(&peer_vip) {
            Some(entry) => {
                if let Some(exhausted_at) = entry.exhausted_at {
                    if now.saturating_duration_since(exhausted_at) >= entry.backoff {
                        entry.exhausted_at = None;
                        entry.scanned_endpoints.clear();
                        entry.status = RendezvousPeerStatus::Discovering;
                    }
                }
            }
            None => {
                self.pending_peers.insert(
                    peer_vip,
                    PendingPeerDiscovery {
                        registered_at: now,
                        scanned_endpoints: HashSet::new(),
                        exhausted_at: None,
                        backoff: RENDEZVOUS_BUDGET_BACKOFF_INITIAL,
                        status: RendezvousPeerStatus::Discovering,
                    },
                );
            }
        }
    }

    /// Marks a peer as discovered (received authenticated reply on `endpoint`),
    /// removing it from `pending_discovery_peers` so exploration stops once all
    /// pending peers are found.
    pub(crate) fn mark_peer_discovered(&mut self, peer_vip: Ipv4Addr, now: Instant) {
        self.pending_peers.remove(&peer_vip);
        for slot in &mut self.explore_slots {
            slot.notified_peers.remove(&peer_vip);
        }
        if self.pending_peers.is_empty() && self.idle_since.is_none() {
            self.idle_since = Some(now);
        }
    }

    pub(crate) fn peer_status(&self, peer_vip: Ipv4Addr) -> RendezvousPeerStatus {
        self.pending_peers
            .get(&peer_vip)
            .map(|p| p.status)
            .unwrap_or(RendezvousPeerStatus::Ready)
    }

    pub(crate) fn is_peer_pending_discovery(&self, peer_vip: Ipv4Addr) -> bool {
        self.pending_peers.contains_key(&peer_vip)
    }

    #[allow(dead_code)]
    pub(crate) fn has_pending_peers(&self) -> bool {
        !self.pending_peers.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn set_fixed_jitter_ms_for_test(&mut self, ms: u64) {
        self.fixed_jitter_ms = Some(ms);
    }

    fn next_explore_dwell(&self) -> Duration {
        #[cfg(test)]
        let jitter_ms = self
            .fixed_jitter_ms
            .unwrap_or_else(|| rand::thread_rng().gen_range(0..=RENDEZVOUS_EXPLORE_DWELL_JITTER_MS));
        #[cfg(not(test))]
        let jitter_ms = rand::thread_rng().gen_range(0..=RENDEZVOUS_EXPLORE_DWELL_JITTER_MS);
        RENDEZVOUS_BASE_EXPLORE_DWELL + Duration::from_millis(jitter_ms)
    }

    /// Orders candidates by HRW (if scope is configured) or `gateway_id` fallback,
    /// promoting the manually pinned `gateway_id` to index 0 for rendezvous.
    ///
    /// When multiple transport endpoints share the same `gateway_id` (e.g. UDP +
    /// QUIC/HTTPS), deduplicates deterministically regardless of input order:
    /// authenticated > explicit manual pin > active relay > freshest peer ingress
    /// > canonical endpoint order. That way business relay stays strictly pinned to
    /// the manually selected endpoint while rendezvous promotes the pinned
    /// `gateway_id` first and can still fall back to an authenticated sibling
    /// transport while the pinned transport is reconnecting.
    pub(crate) fn order_candidates(
        &self,
        candidates: &[RendezvousGatewayCandidate],
    ) -> Vec<RendezvousGatewayCandidate> {
        let mut by_id: HashMap<&str, RendezvousGatewayCandidate> = HashMap::new();
        let mut pinned_gateway_id: Option<&str> = None;
        for c in candidates {
            let key = c.gateway_id.trim();
            if c.is_manual_pin {
                pinned_gateway_id = Some(key);
            }
            match by_id.get_mut(key) {
                Some(existing) => {
                    if same_gateway_preference_key(c) > same_gateway_preference_key(existing) {
                        *existing = c.clone();
                    }
                }
                None => {
                    by_id.insert(key, c.clone());
                }
            }
        }
        let mut ordered: Vec<RendezvousGatewayCandidate> =
            if let Some((issuer, instance_id)) = &self.hrw_scope {
                match rank_gateways_hrw(
                    issuer,
                    instance_id,
                    by_id.keys().copied(),
                ) {
                    Ok(ranked) => ranked
                        .into_iter()
                        .filter_map(|e| by_id.remove(e.gateway_id.as_str()))
                        .collect(),
                    Err(_) => {
                        let mut v: Vec<_> = by_id.into_values().collect();
                        v.sort_by(|a, b| a.gateway_id.cmp(&b.gateway_id));
                        v
                    }
                }
            } else {
                let mut v: Vec<_> = by_id.into_values().collect();
                v.sort_by(|a, b| a.gateway_id.cmp(&b.gateway_id));
                v
            };

        if let Some(pin_id) = pinned_gateway_id {
            if let Some(pin_idx) = ordered
                .iter()
                .position(|c| c.gateway_id.trim() == pin_id)
            {
                let pinned = ordered.remove(pin_idx);
                ordered.insert(0, pinned);
            }
        }
        ordered
    }

    /// Reconciles the global 2 Anchor + 2 Exploration slots against current
    /// candidate health and active `pending_discovery_peers`.
    pub(crate) fn tick(
        &mut self,
        candidates: &[RendezvousGatewayCandidate],
        now: Instant,
    ) -> RendezvousTickPlan {
        let ordered = self.order_candidates(candidates);
        let candidate_map: HashMap<SocketAddr, &RendezvousGatewayCandidate> =
            ordered.iter().map(|c| (c.endpoint, c)).collect();

        // Check whether any gateway is reachable/authenticated at all.
        let any_authenticated = ordered.iter().any(|c| c.authenticated);
        let any_candidate = !ordered.is_empty();

        // 1. Select up to 2 Anchor slots:
        //    First take up to 2 authenticated highest-HRW candidates (manual pin
        //    is already index 0); if fewer than 2 are authenticated, fill remaining
        //    anchor slots with the highest-HRW candidates not stuck past failover delay.
        let mut anchors: Vec<SocketAddr> = Vec::with_capacity(HRW_ANCHOR_SLOTS);
        for c in &ordered {
            if anchors.len() >= HRW_ANCHOR_SLOTS {
                break;
            }
            if c.authenticated {
                anchors.push(c.endpoint);
            }
        }
        if anchors.len() < HRW_ANCHOR_SLOTS {
            for c in &ordered {
                if anchors.len() >= HRW_ANCHOR_SLOTS {
                    break;
                }
                if anchors.contains(&c.endpoint) {
                    continue;
                }
                let stalled = c
                    .connect_started_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= RENDEZVOUS_FAILOVER_DELAY);
                if !stalled {
                    anchors.push(c.endpoint);
                }
            }
        }
        if anchors.len() < HRW_ANCHOR_SLOTS {
            for c in &ordered {
                if anchors.len() >= HRW_ANCHOR_SLOTS {
                    break;
                }
                if !anchors.contains(&c.endpoint) {
                    anchors.push(c.endpoint);
                }
            }
        }

        // Remove exploration slots whose endpoints vanished or got promoted to anchors.
        self.explore_slots
            .retain(|slot| candidate_map.contains_key(&slot.endpoint) && !anchors.contains(&slot.endpoint));

        // Update authenticated timestamps on existing exploration slots.
        for slot in &mut self.explore_slots {
            if let Some(c) = candidate_map.get(&slot.endpoint) {
                if c.authenticated && slot.authenticated_at.is_none() {
                    slot.authenticated_at = Some(now);
                } else if !c.authenticated {
                    slot.authenticated_at = None;
                }
            }
        }

        // Record authenticated anchors as scanned for all actively discovering peers.
        let auth_anchors: Vec<SocketAddr> = anchors
            .iter()
            .copied()
            .filter(|ep| candidate_map.get(ep).is_some_and(|c| c.authenticated))
            .collect();
        for peer in self.pending_peers.values_mut() {
            if peer.exhausted_at.is_none() {
                for ep in &auth_anchors {
                    peer.scanned_endpoints.insert(*ep);
                }
            }
        }

        // Re-activate peers whose budget backoff elapsed.
        let mut active_discovering_peers: Vec<Ipv4Addr> = Vec::new();
        for (&vip, peer) in &mut self.pending_peers {
            if let Some(exhausted_at) = peer.exhausted_at {
                if now.saturating_duration_since(exhausted_at) >= peer.backoff {
                    peer.exhausted_at = None;
                    peer.scanned_endpoints.clear();
                    peer.status = RendezvousPeerStatus::Discovering;
                }
            }
            if !any_candidate || (!any_authenticated && ordered.iter().all(|c| {
                c.connect_started_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= RENDEZVOUS_FAILOVER_DELAY)
            })) {
                if peer.status != RendezvousPeerStatus::NoReachableGateway {
                    log::info!(
                        "rendezvous peer={} status={}",
                        vip,
                        RendezvousPeerStatus::NoReachableGateway.as_str()
                    );
                    peer.status = RendezvousPeerStatus::NoReachableGateway;
                }
            } else if peer.exhausted_at.is_none() {
                peer.status = RendezvousPeerStatus::Discovering;
                active_discovering_peers.push(vip);
            }
        }
        active_discovering_peers.sort();

        // 2. If no peers need discovery, tear down idle exploration slots after 30s.
        if active_discovering_peers.is_empty() {
            if self.pending_peers.is_empty() {
                let idle_since = *self.idle_since.get_or_insert(now);
                if now.saturating_duration_since(idle_since) >= RENDEZVOUS_EXPLORE_IDLE_TEARDOWN {
                    self.explore_slots.retain(|slot| {
                        candidate_map
                            .get(&slot.endpoint)
                            .is_some_and(|c| is_protected_from_eviction(c, now))
                    });
                }
            }
            let next_wakeup = compute_next_wakeup(
                candidates,
                &ordered,
                &anchors,
                &self.explore_slots,
                &self.pending_peers,
                self.idle_since,
                now,
            );
            return build_tick_plan(
                candidates,
                &anchors,
                &self.explore_slots,
                Vec::new(),
                next_wakeup,
                now,
            );
        }
        self.idle_since = None;

        // 3. Emit shared probe notifications for every authenticated exploration slot
        //    to all actively discovering peers that haven't probed it yet.
        let mut probe_notifications = Vec::new();
        for slot in &mut self.explore_slots {
            if slot.authenticated_at.is_some() {
                for &vip in &active_discovering_peers {
                    if slot.notified_peers.insert(vip) {
                        probe_notifications.push((vip, slot.endpoint));
                    }
                    if let Some(peer) = self.pending_peers.get_mut(&vip) {
                        peer.scanned_endpoints.insert(slot.endpoint);
                    }
                }
            }
        }

        // 4. Build bounded scan pool (up to HRW_MAX_SCAN_DEPTH, excluding anchors).
        let scan_pool: Vec<SocketAddr> = ordered
            .iter()
            .take(HRW_MAX_SCAN_DEPTH)
            .map(|c| c.endpoint)
            .filter(|ep| !anchors.contains(ep))
            .collect();

        // Check for expired or fast-failed exploration slots and evict only unprotected ones.
        let mut evict_indices = Vec::new();
        for (idx, slot) in self.explore_slots.iter().enumerate() {
            let protected = candidate_map
                .get(&slot.endpoint)
                .is_some_and(|c| is_protected_from_eviction(c, now));
            if protected {
                continue;
            }
            let failed_fast = slot.authenticated_at.is_none()
                && now.saturating_duration_since(slot.assigned_at)
                    >= RENDEZVOUS_EXPLORE_CONNECT_FAIL_FAST;
            let dwell_expired = slot
                .authenticated_at
                .is_some_and(|t| now.saturating_duration_since(t) >= slot.dwell);
            if failed_fast || dwell_expired {
                // Mark failed-fast endpoint as scanned so peers don't loop infinitely on dead nodes.
                if failed_fast {
                    for &vip in &active_discovering_peers {
                        if let Some(peer) = self.pending_peers.get_mut(&vip) {
                            peer.scanned_endpoints.insert(slot.endpoint);
                        }
                    }
                }
                evict_indices.push(idx);
            }
        }
        // Evict oldest expired slot(s) first (reverse index order to preserve indices).
        for idx in evict_indices.into_iter().rev() {
            self.explore_slots.remove(idx);
        }

        // Fill up to HRW_EXPLORE_SLOTS (2) from `scan_pool` using the global round-robin cursor.
        if !scan_pool.is_empty() {
            let mut tried = 0;
            while self.explore_slots.len() < HRW_EXPLORE_SLOTS && tried < scan_pool.len() {
                let candidate_ep = scan_pool[self.explore_cursor % scan_pool.len()];
                self.explore_cursor = (self.explore_cursor + 1) % scan_pool.len();
                tried += 1;
                if self.explore_slots.iter().any(|s| s.endpoint == candidate_ep) {
                    continue;
                }
                let is_auth = candidate_map
                    .get(&candidate_ep)
                    .is_some_and(|c| c.authenticated);
                let mut slot = ExploreSlotState {
                    endpoint: candidate_ep,
                    assigned_at: now,
                    authenticated_at: is_auth.then_some(now),
                    dwell: self.next_explore_dwell(),
                    notified_peers: HashSet::new(),
                };
                if is_auth {
                    for &vip in &active_discovering_peers {
                        if slot.notified_peers.insert(vip) {
                            probe_notifications.push((vip, candidate_ep));
                        }
                        if let Some(peer) = self.pending_peers.get_mut(&vip) {
                            peer.scanned_endpoints.insert(candidate_ep);
                        }
                    }
                }
                self.explore_slots.push(slot);
            }
        }

        // 5. Evaluate budget exhaustion per active peer:
        //    If a peer has scanned all candidates within `min(N, HRW_MAX_SCAN_DEPTH)`
        //    (and none of those remain in-flight in explore slots), mark `BudgetExhausted`
        //    with exponential backoff (30s -> 60s), distinct from `NoReachableGateway`.
        let bounded_targets: HashSet<SocketAddr> = ordered
            .iter()
            .take(HRW_MAX_SCAN_DEPTH)
            .map(|c| c.endpoint)
            .collect();
        let active_explore_set: HashSet<SocketAddr> =
            self.explore_slots.iter().map(|s| s.endpoint).collect();
        for &vip in &active_discovering_peers {
            if let Some(peer) = self.pending_peers.get_mut(&vip) {
                let all_scanned = !bounded_targets.is_empty()
                    && bounded_targets
                        .iter()
                        .all(|ep| peer.scanned_endpoints.contains(ep));
                let wait_active_slot = bounded_targets
                    .iter()
                    .any(|ep| active_explore_set.contains(ep) && !peer.scanned_endpoints.contains(ep));
                if all_scanned
                    && !wait_active_slot
                    && any_authenticated
                    && now.saturating_duration_since(peer.registered_at)
                        >= RENDEZVOUS_PEER_FALLBACK_TIMEOUT
                {
                    log::info!(
                        "rendezvous peer={} status={}",
                        vip,
                        RendezvousPeerStatus::BudgetExhausted.as_str()
                    );
                    peer.status = RendezvousPeerStatus::BudgetExhausted;
                    peer.exhausted_at = Some(now);
                    peer.backoff = (peer.backoff * 2).min(RENDEZVOUS_BUDGET_BACKOFF_MAX);
                }
            }
        }

        let next_wakeup = compute_next_wakeup(
            candidates,
            &ordered,
            &anchors,
            &self.explore_slots,
            &self.pending_peers,
            self.idle_since,
            now,
        );
        build_tick_plan(
            candidates,
            &anchors,
            &self.explore_slots,
            probe_notifications,
            next_wakeup,
            now,
        )
    }
}

fn compute_next_wakeup(
    candidates: &[RendezvousGatewayCandidate],
    ordered: &[RendezvousGatewayCandidate],
    anchors: &[SocketAddr],
    explore_slots: &[ExploreSlotState],
    pending_peers: &HashMap<Ipv4Addr, PendingPeerDiscovery>,
    idle_since: Option<Instant>,
    now: Instant,
) -> Option<Duration> {
    let mut min_delay: Option<Duration> = None;
    let mut consider = |d: Duration| {
        if d > Duration::ZERO {
            min_delay = Some(match min_delay {
                Some(cur) => cur.min(d),
                None => d,
            });
        }
    };

    let candidate_map: HashMap<SocketAddr, &RendezvousGatewayCandidate> =
        candidates.iter().map(|c| (c.endpoint, c)).collect();
    let any_authenticated = ordered.iter().any(|c| c.authenticated);

    // 1. Anchor failover delay & NoReachableGateway transition delay (3 s).
    for c in ordered {
        if !c.authenticated {
            if let Some(started) = c.connect_started_at {
                let elapsed = now.saturating_duration_since(started);
                if elapsed < RENDEZVOUS_FAILOVER_DELAY
                    && (anchors.contains(&c.endpoint)
                        || (!any_authenticated && !pending_peers.is_empty()))
                {
                    consider(RENDEZVOUS_FAILOVER_DELAY - elapsed);
                }
            }
        }
    }

    // 2. Budget backoff expiry (30 s / 60 s) and fallback timeout (2 s) for pending peers.
    let mut has_active_discovering = false;
    let bounded_targets: HashSet<SocketAddr> = ordered
        .iter()
        .take(HRW_MAX_SCAN_DEPTH)
        .map(|c| c.endpoint)
        .collect();
    let active_explore_set: HashSet<SocketAddr> =
        explore_slots.iter().map(|s| s.endpoint).collect();
    for peer in pending_peers.values() {
        if let Some(ex) = peer.exhausted_at {
            let elapsed = now.saturating_duration_since(ex);
            if elapsed < peer.backoff {
                consider(peer.backoff - elapsed);
            }
        } else {
            has_active_discovering = true;
            let all_scanned = !bounded_targets.is_empty()
                && bounded_targets
                    .iter()
                    .all(|ep| peer.scanned_endpoints.contains(ep));
            let wait_active_slot = bounded_targets
                .iter()
                .any(|ep| active_explore_set.contains(ep) && !peer.scanned_endpoints.contains(ep));
            if all_scanned && !wait_active_slot && any_authenticated {
                let elapsed = now.saturating_duration_since(peer.registered_at);
                if elapsed < RENDEZVOUS_PEER_FALLBACK_TIMEOUT {
                    consider(RENDEZVOUS_PEER_FALLBACK_TIMEOUT - elapsed);
                }
            }
        }
    }

    // 3. Exploration slot dwell (6-9 s) and connect fail-fast (3 s) rotation deadlines.
    if has_active_discovering {
        for slot in explore_slots {
            let cand = candidate_map.get(&slot.endpoint).copied();
            if cand.is_some_and(|c| c.has_active_relay || c.is_manual_pin) {
                continue;
            }
            let base_rem = if let Some(auth_at) = slot.authenticated_at {
                slot.dwell
                    .saturating_sub(now.saturating_duration_since(auth_at))
            } else {
                RENDEZVOUS_EXPLORE_CONNECT_FAIL_FAST
                    .saturating_sub(now.saturating_duration_since(slot.assigned_at))
            };
            let ingress_rem = cand
                .and_then(|c| c.last_peer_ingress_at)
                .map(|t| {
                    RENDEZVOUS_INGRESS_PROTECT_TTL.saturating_sub(now.saturating_duration_since(t))
                })
                .unwrap_or(Duration::ZERO);
            let rem = base_rem.max(ingress_rem);
            if rem > Duration::ZERO {
                consider(rem);
            }
        }
    } else if pending_peers.is_empty() && !explore_slots.is_empty() {
        // 4. Idle exploration slot teardown (30 s).
        if let Some(idle) = idle_since {
            let elapsed = now.saturating_duration_since(idle);
            if elapsed < RENDEZVOUS_EXPLORE_IDLE_TEARDOWN {
                consider(RENDEZVOUS_EXPLORE_IDLE_TEARDOWN - elapsed);
            }
        }
    }

    min_delay
}

fn same_gateway_preference_key(
    c: &RendezvousGatewayCandidate,
) -> (bool, bool, bool, Option<Instant>, std::cmp::Reverse<SocketAddr>) {
    (
        c.authenticated,
        c.is_manual_pin,
        c.has_active_relay,
        c.last_peer_ingress_at,
        std::cmp::Reverse(c.endpoint),
    )
}

fn is_protected_from_eviction(candidate: &RendezvousGatewayCandidate, now: Instant) -> bool {
    candidate.has_active_relay
        || candidate.is_manual_pin
        || candidate
            .last_peer_ingress_at
            .is_some_and(|t| now.saturating_duration_since(t) < RENDEZVOUS_INGRESS_PROTECT_TTL)
}

fn build_tick_plan(
    candidates: &[RendezvousGatewayCandidate],
    anchors: &[SocketAddr],
    explore_slots: &[ExploreSlotState],
    probe_notifications: Vec<(Ipv4Addr, SocketAddr)>,
    next_wakeup: Option<Duration>,
    now: Instant,
) -> RendezvousTickPlan {
    let explore_endpoints: Vec<SocketAddr> = explore_slots.iter().map(|s| s.endpoint).collect();
    let mut active_endpoints =
        Vec::with_capacity(HRW_MAX_CONCURRENT_SLOTS + HRW_MAX_PROTECTED_EXTRA_ENDPOINTS);
    for &ep in anchors {
        if !active_endpoints.contains(&ep) {
            active_endpoints.push(ep);
        }
    }
    for &ep in &explore_endpoints {
        if !active_endpoints.contains(&ep) {
            active_endpoints.push(ep);
        }
    }
    // Retain protected non-rendezvous exceptions with explicit per-category caps
    // so business relay / manual pin reconnect / fresh peer ingress never starve
    // rendezvous slots AND the per-pass maintained endpoint set stays bounded.
    let mut pin_extras: Vec<SocketAddr> = candidates
        .iter()
        .filter(|c| c.is_manual_pin && !active_endpoints.contains(&c.endpoint))
        .map(|c| c.endpoint)
        .collect();
    pin_extras.sort();
    pin_extras.dedup();
    for ep in pin_extras.into_iter().take(HRW_MAX_PROTECTED_PIN_EXTRAS) {
        active_endpoints.push(ep);
    }

    let mut relay_extras: Vec<SocketAddr> = candidates
        .iter()
        .filter(|c| c.has_active_relay && !active_endpoints.contains(&c.endpoint))
        .map(|c| c.endpoint)
        .collect();
    relay_extras.sort();
    relay_extras.dedup();
    for ep in relay_extras.into_iter().take(HRW_MAX_PROTECTED_RELAY_EXTRAS) {
        active_endpoints.push(ep);
    }

    let mut ingress_extras: Vec<(Instant, SocketAddr)> = candidates
        .iter()
        .filter_map(|c| {
            let t = c.last_peer_ingress_at?;
            if now.saturating_duration_since(t) < RENDEZVOUS_INGRESS_PROTECT_TTL
                && !active_endpoints.contains(&c.endpoint)
            {
                Some((t, c.endpoint))
            } else {
                None
            }
        })
        .collect();
    // Freshest peer ingress first; canonical SocketAddr ascending tie-breaker.
    ingress_extras.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut added_ingress = 0usize;
    for (_, ep) in ingress_extras {
        if added_ingress >= HRW_MAX_PROTECTED_INGRESS_EXTRAS {
            break;
        }
        if !active_endpoints.contains(&ep) {
            active_endpoints.push(ep);
            added_ingress += 1;
        }
    }

    RendezvousTickPlan {
        anchor_endpoints: anchors.to_vec(),
        explore_endpoints,
        active_endpoints,
        probe_notifications,
        next_wakeup,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn decode_hex_16(s: &str) -> [u8; 16] {
        assert_eq!(s.len(), 32);
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hrw_shared_go_rust_vectors_match_byte_for_byte() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/hrw_rendezvous_vectors.json");
        let raw = std::fs::read_to_string(&path).expect("HRW shared vector file must exist");
        let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(doc["version"].as_u64(), Some(1));
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let issuer = case["issuer"].as_str().unwrap();
            let inst = decode_hex_16(case["network_instance_id_hex"].as_str().unwrap());
            let inputs: Vec<&str> = case["input_gateway_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            let ranked = rank_gateways_hrw(issuer, &inst, inputs)
                .unwrap_or_else(|e| panic!("case {name} failed: {e}"));
            let expected_entries = case["expected_entries"].as_array().unwrap();
            assert_eq!(ranked.len(), expected_entries.len(), "case {name} len");
            for (i, got) in ranked.iter().enumerate() {
                let want = &expected_entries[i];
                assert_eq!(
                    got.gateway_id,
                    want["gateway_id"].as_str().unwrap(),
                    "case {name} idx {i} gw"
                );
                assert_eq!(
                    got.score,
                    want["score_u64"].as_u64().unwrap(),
                    "case {name} idx {i} score"
                );
                assert_eq!(
                    encode_hex(&got.digest),
                    want["sha256_hex"].as_str().unwrap(),
                    "case {name} idx {i} digest"
                );
            }
        }
    }

    #[test]
    fn hrw_tie_breaking_is_total_and_deterministic() {
        let mut d_low = [0u8; 32];
        d_low[0] = 0x10;
        d_low[31] = 0x01;
        let mut d_high = [0u8; 32];
        d_high[0] = 0x10;
        d_high[31] = 0x02;

        let a = HrwGatewayScore {
            gateway_id: "gw-a".into(),
            score: 42,
            digest: d_low,
        };
        let b = HrwGatewayScore {
            gateway_id: "gw-b".into(),
            score: 42,
            digest: d_high,
        };
        let c = HrwGatewayScore {
            gateway_id: "gw-c".into(),
            score: 42,
            digest: d_low,
        };
        assert_eq!(compare_hrw_entries(&b, &a), Ordering::Less);
        assert_eq!(compare_hrw_entries(&a, &c), Ordering::Less);
    }

    fn mk_candidate(id: &str, port: u16, auth: bool) -> RendezvousGatewayCandidate {
        RendezvousGatewayCandidate {
            gateway_id: id.to_string(),
            endpoint: format!("198.16.0.1:{port}").parse().unwrap(),
            authenticated: auth,
            connect_started_at: None,
            has_active_relay: false,
            is_manual_pin: false,
            last_peer_ingress_at: None,
        }
    }

    #[test]
    fn global_explorer_shares_slots_across_multiple_peers_without_dwell_conflict() {
        let t0 = Instant::now();
        let mut explorer = RendezvousExplorer::default();
        explorer.fixed_jitter_ms = Some(0);
        // Use gateway_id ordering (no scope) so G0..G4 order is deterministic: gw-0..gw-4.
        let candidates = vec![
            mk_candidate("gw-0", 1000, true),
            mk_candidate("gw-1", 1001, true),
            mk_candidate("gw-2", 1002, true),
            mk_candidate("gw-3", 1003, true),
            mk_candidate("gw-4", 1004, true),
        ];

        let peer_a = Ipv4Addr::new(10, 26, 0, 3);
        let peer_b = Ipv4Addr::new(10, 26, 0, 4);
        explorer.register_pending_peer(peer_a, t0);
        explorer.register_pending_peer(peer_b, t0);

        let plan = explorer.tick(&candidates, t0);
        assert_eq!(plan.anchor_endpoints.len(), 2);
        assert_eq!(plan.explore_endpoints.len(), 2);
        assert!(plan.active_endpoints.len() <= HRW_MAX_CONCURRENT_SLOTS);
        // Both peer_a and peer_b share the newly opened exploration slots (gw-2, gw-3)!
        let gw2 = candidates[2].endpoint;
        let gw3 = candidates[3].endpoint;
        assert!(plan.probe_notifications.contains(&(peer_a, gw2)));
        assert!(plan.probe_notifications.contains(&(peer_b, gw2)));
        assert!(plan.probe_notifications.contains(&(peer_a, gw3)));
        assert!(plan.probe_notifications.contains(&(peer_b, gw3)));

        // peer_a succeeds on gw-2; peer_b still needs gw-4 -> after dwell, slot rotates to gw-4!
        explorer.mark_peer_discovered(peer_a, t0 + Duration::from_secs(1));
        assert_eq!(explorer.peer_status(peer_a), RendezvousPeerStatus::Ready);
        let plan2 = explorer.tick(&candidates, t0 + Duration::from_secs(7));
        let gw4 = candidates[4].endpoint;
        assert!(plan2.explore_endpoints.contains(&gw4));
        assert!(plan2.probe_notifications.contains(&(peer_b, gw4)));
        assert!(!plan2.probe_notifications.iter().any(|(vip, _)| *vip == peer_a));

        // Once peer_b is discovered, exploration stops and idle slots recycle after 30s.
        explorer.mark_peer_discovered(peer_b, t0 + Duration::from_secs(8));
        let plan3 = explorer.tick(&candidates, t0 + Duration::from_secs(40));
        assert!(plan3.explore_endpoints.is_empty());
        assert_eq!(plan3.anchor_endpoints.len(), 2);
    }

    #[test]
    fn rank5_common_gateway_converges_under_staggered_start_and_auth_latency() {
        // Test BOTH:
        // (1) Single-side outage: A reaches gw-0..gw-4, B reaches ONLY gw-4 -> B anchors on gw-4,
        //     A's global exploration slot rotates within 4-slot cap and meets B on gw-4.
        // (2) Disjoint prefixes + staggered startup phase + differentiated auth latencies:
        //     A reaches {gw-a0..gw-a3, gw-common}, B reaches {gw-b0..gw-b3, gw-common} where
        //     gw-common ranks #5 on BOTH sides; A starts at t=0s with 1s auth latency & 6s dwell,
        //     B starts at t=3s with 2s auth latency & 8s dwell -> verify bounded overlap on gw-common!
        let t0 = Instant::now();

        // Case (1): Single-side outage where B only reaches Rank-5 gw-4.
        let mut exp_a = RendezvousExplorer::default();
        exp_a.fixed_jitter_ms = Some(0);
        let mut exp_b = RendezvousExplorer::default();
        exp_b.fixed_jitter_ms = Some(1_000);
        let cands_a = vec![
            mk_candidate("gw-0", 2000, true),
            mk_candidate("gw-1", 2001, true),
            mk_candidate("gw-2", 2002, true),
            mk_candidate("gw-3", 2003, true),
            mk_candidate("gw-4", 2004, true),
        ];
        let mut cands_b = vec![
            mk_candidate("gw-0", 2000, false),
            mk_candidate("gw-1", 2001, false),
            mk_candidate("gw-2", 2002, false),
            mk_candidate("gw-3", 2003, false),
            mk_candidate("gw-4", 2004, true),
        ];
        for c in &mut cands_b[..4] {
            c.connect_started_at = Some(t0);
        }
        let peer_b_vip = Ipv4Addr::new(10, 26, 0, 3);
        let peer_a_vip = Ipv4Addr::new(10, 26, 0, 2);
        exp_a.register_pending_peer(peer_b_vip, t0);
        exp_b.register_pending_peer(peer_a_vip, t0);

        let plan_b = exp_b.tick(&cands_b, t0 + Duration::from_secs(4));
        assert!(
            plan_b.anchor_endpoints.contains(&cands_b[4].endpoint),
            "B must anchor on its only reachable Rank-5 gateway gw-4"
        );
        let _ = exp_a.tick(&cands_a, t0);
        let plan_a2 = exp_a.tick(&cands_a, t0 + Duration::from_secs(7));
        assert!(plan_a2.active_endpoints.len() <= HRW_MAX_CONCURRENT_SLOTS);
        assert!(
            plan_a2.active_endpoints.contains(&cands_a[4].endpoint),
            "A must rotate exploration slot to Rank-5 gw-4 and meet anchored B"
        );

        // Case (2): Disjoint healthy prefixes on both sides, common gateway is Rank #5 on both,
        //           staggered startup phase (B starts 3s later) & different auth latencies (1s vs 2s).
        let mut sim_a = RendezvousExplorer::default();
        sim_a.fixed_jitter_ms = Some(0); // 6s dwell
        let mut sim_b = RendezvousExplorer::default();
        sim_b.fixed_jitter_ms = Some(2_000); // 8s dwell

        let gw_common_ep: SocketAddr = "198.16.0.99:2999".parse().unwrap();
        let make_cands = |prefix: &str, base_port: u16, auth_set: &HashMap<SocketAddr, Instant>, now: Instant| {
            let mut list = Vec::new();
            for i in 0..4u16 {
                let ep: SocketAddr = format!("198.16.0.1:{}", base_port + i).parse().unwrap();
                let mut c = mk_candidate(&format!("gw-{prefix}-{i}"), base_port + i, false);
                c.endpoint = ep;
                c.authenticated = auth_set.get(&ep).is_some_and(|ready_at| now >= *ready_at);
                list.push(c);
            }
            let mut common = mk_candidate("gw-z-common", 2999, false);
            common.endpoint = gw_common_ep;
            common.authenticated = auth_set
                .get(&gw_common_ep)
                .is_some_and(|ready_at| now >= *ready_at);
            list.push(common);
            list
        };

        let mut auth_ready_a: HashMap<SocketAddr, Instant> = HashMap::new();
        let mut auth_ready_b: HashMap<SocketAddr, Instant> = HashMap::new();
        sim_a.register_pending_peer(peer_b_vip, t0);
        let b_start = t0 + Duration::from_secs(3);
        let mut overlapped_secs = 0u32;

        for sec in 0..=45u64 {
            let now = t0 + Duration::from_secs(sec);
            // Keep peers registered across passes.
            if now >= b_start && !sim_b.has_pending_peers() {
                sim_b.register_pending_peer(peer_a_vip, now);
            }
            let ca = make_cands("a", 3000, &auth_ready_a, now);
            let pa = sim_a.tick(&ca, now);
            assert!(pa.active_endpoints.len() <= HRW_MAX_CONCURRENT_SLOTS);
            for ep in &pa.active_endpoints {
                auth_ready_a
                    .entry(*ep)
                    .or_insert(now + Duration::from_secs(1)); // A auth latency = 1s
            }

            let mut b_on_common = false;
            if now >= b_start {
                let cb = make_cands("b", 4000, &auth_ready_b, now);
                let pb = sim_b.tick(&cb, now);
                assert!(pb.active_endpoints.len() <= HRW_MAX_CONCURRENT_SLOTS);
                for ep in &pb.active_endpoints {
                    auth_ready_b
                        .entry(*ep)
                        .or_insert(now + Duration::from_secs(2)); // B auth latency = 2s
                }
                b_on_common = pb.active_endpoints.contains(&gw_common_ep)
                    && auth_ready_b.get(&gw_common_ep).is_some_and(|r| now >= *r);
            }
            let a_on_common = pa.active_endpoints.contains(&gw_common_ep)
                && auth_ready_a.get(&gw_common_ep).is_some_and(|r| now >= *r);
            if a_on_common && b_on_common {
                overlapped_secs += 1;
            }
        }
        assert!(
            overlapped_secs >= 2,
            "staggered blind scan with differentiated auth latencies should overlap on Rank-5 common gateway (got {overlapped_secs}s)"
        );
    }

    #[test]
    fn scan_depth_exhaustion_reports_budget_exhausted_distinct_from_no_reachable_gateway() {
        let t0 = Instant::now();
        let mut explorer = RendezvousExplorer::default();
        explorer.fixed_jitter_ms = Some(0);
        // 9 healthy gateways (> HRW_MAX_SCAN_DEPTH = 8), peer never responds on any of them.
        let candidates: Vec<_> = (0..9u16)
            .map(|i| mk_candidate(&format!("gw-{i:02}"), 5000 + i, true))
            .collect();
        let peer = Ipv4Addr::new(10, 26, 0, 9);
        explorer.register_pending_peer(peer, t0);

        // Advance time across the 8-candidate scan depth (2 anchors + 6 explored in pairs of 2).
        for step in [0u64, 7, 14, 21] {
            let _ = explorer.tick(&candidates, t0 + Duration::from_secs(step));
        }
        assert_eq!(
            explorer.peer_status(peer),
            RendezvousPeerStatus::BudgetExhausted
        );
        assert_eq!(
            explorer.peer_status(peer).as_str(),
            "rendezvous_budget_exhausted"
        );

        // Contrast with zero reachable gateways -> NoReachableGateway.
        let mut explorer2 = RendezvousExplorer::default();
        let mut dead: Vec<_> = (0..2u16)
            .map(|i| mk_candidate(&format!("gw-dead-{i}"), 6000 + i, false))
            .collect();
        for c in &mut dead {
            c.connect_started_at = Some(t0);
        }
        explorer2.register_pending_peer(peer, t0);
        let _ = explorer2.tick(&dead, t0 + Duration::from_secs(5));
        assert_eq!(
            explorer2.peer_status(peer),
            RendezvousPeerStatus::NoReachableGateway
        );
    }

    #[test]
    fn switching_network_instance_clears_pending_peer_state_for_reused_vip() {
        let t0 = Instant::now();
        let mut explorer = RendezvousExplorer::default();
        explorer.fixed_jitter_ms = Some(0);
        let inst_a = [0x11u8; 16];
        let inst_b = [0x22u8; 16];
        assert_eq!(explorer.set_scope("ctrl.ms.net".into(), inst_a), (true, false));

        // Drive VIP 10.26.0.9 to BudgetExhausted with backed-off state in instance A.
        let candidates_a: Vec<_> = (0..9u16)
            .map(|i| mk_candidate(&format!("gw-a-{i:02}"), 7000 + i, true))
            .collect();
        let reused_vip = Ipv4Addr::new(10, 26, 0, 9);
        explorer.register_pending_peer(reused_vip, t0);
        for step in [0u64, 7, 14, 21] {
            let _ = explorer.tick(&candidates_a, t0 + Duration::from_secs(step));
        }
        assert_eq!(
            explorer.peer_status(reused_vip),
            RendezvousPeerStatus::BudgetExhausted
        );
        assert!(explorer.is_peer_pending_discovery(reused_vip));

        // Same scope is a no-op and preserves active pending state.
        assert_eq!(explorer.set_scope("ctrl.ms.net".into(), inst_a), (false, false));
        assert_eq!(
            explorer.peer_status(reused_vip),
            RendezvousPeerStatus::BudgetExhausted
        );

        // Switching to instance B MUST clear all pending_peers, backoff, and Unreachable diagnostics.
        assert_eq!(explorer.set_scope("ctrl.ms.net".into(), inst_b), (true, true));
        assert_eq!(explorer.peer_status(reused_vip), RendezvousPeerStatus::Ready);
        assert!(!explorer.is_peer_pending_discovery(reused_vip));

        // Re-registering the same VIP in instance B starts cleanly at Discovering with fresh backoff.
        let t1 = t0 + Duration::from_secs(22);
        explorer.register_pending_peer(reused_vip, t1);
        assert_eq!(
            explorer.peer_status(reused_vip),
            RendezvousPeerStatus::Discovering
        );
        let entry = explorer.pending_peers.get(&reused_vip).unwrap();
        assert!(entry.scanned_endpoints.is_empty());
        assert!(entry.exhausted_at.is_none());
        assert_eq!(entry.backoff, RENDEZVOUS_BUDGET_BACKOFF_INITIAL);
    }

    #[test]
    fn same_gateway_id_multi_transport_prefers_pin_then_authenticated_independent_of_input_order() {
        let mut explorer = RendezvousExplorer::default();
        explorer.set_scope("ctrl.ms.net".into(), [0x55u8; 16]);

        let udp_ep: SocketAddr = "198.16.240.10:29872".parse().unwrap();
        let https_ep: SocketAddr = "198.16.240.10:443".parse().unwrap();
        let other_ep: SocketAddr = "198.16.240.11:29872".parse().unwrap();

        let make = |id: &str, ep: SocketAddr, auth: bool, pin: bool| RendezvousGatewayCandidate {
            gateway_id: id.into(),
            endpoint: ep,
            authenticated: auth,
            connect_started_at: None,
            has_active_relay: false,
            is_manual_pin: pin,
            last_peer_ingress_at: None,
        };

        // 1. Same gateway_id: UDP unauthenticated + HTTPS authenticated -> HTTPS wins in BOTH input orders.
        let udp_unauth = make("gw-dual", udp_ep, false, false);
        let https_auth = make("gw-dual", https_ep, true, false);
        let other_gw = make("gw-other", other_ep, true, false);

        let ord_a = explorer.order_candidates(&[
            udp_unauth.clone(),
            https_auth.clone(),
            other_gw.clone(),
        ]);
        let ord_b = explorer.order_candidates(&[
            other_gw.clone(),
            https_auth.clone(),
            udp_unauth.clone(),
        ]);
        let pick_a = ord_a.iter().find(|c| c.gateway_id == "gw-dual").unwrap();
        let pick_b = ord_b.iter().find(|c| c.gateway_id == "gw-dual").unwrap();
        assert_eq!(pick_a.endpoint, https_ep);
        assert!(pick_a.authenticated);
        assert_eq!(pick_b.endpoint, https_ep);
        assert!(pick_b.authenticated);

        // 2. Manual pin on UDP reconnecting (unauthenticated) + same-ID HTTPS authenticated:
        //    pinned gateway_id STILL moves to index 0, rendezvous uses authenticated HTTPS,
        //    AND tick() keeps the pinned UDP endpoint in active_endpoints so it keeps reconnecting.
        let udp_pinned_reconnecting = make("gw-dual", udp_ep, false, true);
        let ord_pin_reconn_a = explorer.order_candidates(&[
            https_auth.clone(),
            udp_pinned_reconnecting.clone(),
            other_gw.clone(),
        ]);
        let ord_pin_reconn_b = explorer.order_candidates(&[
            other_gw.clone(),
            udp_pinned_reconnecting.clone(),
            https_auth.clone(),
        ]);
        assert_eq!(ord_pin_reconn_a[0].gateway_id, "gw-dual");
        assert_eq!(ord_pin_reconn_a[0].endpoint, https_ep);
        assert!(ord_pin_reconn_a[0].authenticated);
        assert_eq!(ord_pin_reconn_b[0].gateway_id, "gw-dual");
        assert_eq!(ord_pin_reconn_b[0].endpoint, https_ep);
        assert!(ord_pin_reconn_b[0].authenticated);

        let plan = explorer.tick(
            &[udp_pinned_reconnecting, https_auth.clone(), other_gw.clone()],
            Instant::now(),
        );
        assert!(plan.anchor_endpoints.contains(&https_ep));
        assert!(
            plan.active_endpoints.contains(&udp_ep),
            "pinned UDP endpoint must stay in active_endpoints to keep reconnecting"
        );

        // 3. When the pinned UDP endpoint IS authenticated alongside same-ID HTTPS, pinned UDP wins at index 0.
        let udp_pinned_auth = make("gw-dual", udp_ep, true, true);
        let ord_pin_auth_a = explorer.order_candidates(&[
            https_auth.clone(),
            udp_pinned_auth.clone(),
            other_gw.clone(),
        ]);
        let ord_pin_auth_b = explorer.order_candidates(&[
            other_gw,
            udp_pinned_auth,
            https_auth.clone(),
        ]);
        assert_eq!(ord_pin_auth_a[0].gateway_id, "gw-dual");
        assert_eq!(ord_pin_auth_a[0].endpoint, udp_ep);
        assert_eq!(ord_pin_auth_b[0].gateway_id, "gw-dual");
        assert_eq!(ord_pin_auth_b[0].endpoint, udp_ep);

        // 4. Both authenticated and neither pinned -> deterministic canonical endpoint tie-breaker in BOTH orders.
        let udp_auth = make("gw-dual", udp_ep, true, false);
        let ord_tie_a = explorer.order_candidates(&[udp_auth.clone(), https_auth.clone()]);
        let ord_tie_b = explorer.order_candidates(&[https_auth, udp_auth]);
        assert_eq!(ord_tie_a.len(), 1);
        assert_eq!(ord_tie_b.len(), 1);
        assert_eq!(ord_tie_a[0].endpoint, https_ep); // port 443 < port 29872
        assert_eq!(ord_tie_b[0].endpoint, https_ep);
    }

    #[test]
    fn rendezvous_slots_capped_at_four_and_protected_exceptions_are_bounded_when_explore_full() {
        let t0 = Instant::now();
        let mut explorer = RendezvousExplorer::default();
        explorer.fixed_jitter_ms = Some(0);
        explorer.set_scope("ctrl.ms.net".into(), [0x77u8; 16]);

        let make = |id: &str,
                    port: u16,
                    auth: bool,
                    pin: bool,
                    relay: bool,
                    ingress: Option<Instant>| RendezvousGatewayCandidate {
            gateway_id: id.into(),
            endpoint: SocketAddr::from(([198, 16, 240, 20], port)),
            authenticated: auth,
            connect_started_at: Some(t0),
            has_active_relay: relay,
            is_manual_pin: pin,
            last_peer_ingress_at: ingress,
        };

        // 10 distinct gateways so anchors (2) + explore (2) are all full, PLUS:
        // - gw-00 has a reconnecting pinned UDP endpoint (port 5000) alongside its healthy HTTPS anchor (port 5001)
        // - 5 non-anchor/non-explore gateways carry active relay + 4 recent peer-ingress timestamps.
        let mut candidates: Vec<RendezvousGatewayCandidate> = vec![
            make("gw-00", 5000, false, true, false, None),
            make("gw-00", 5001, true, false, false, None),
        ];
        for i in 1..10u16 {
            candidates.push(make(&format!("gw-{i:02}"), 5100 + i, true, false, false, None));
        }

        // First compute HRW order to tag gateways OUTSIDE the first 4 rendezvous slots (anchors + explore).
        let ordered = explorer.order_candidates(&candidates);
        assert!(ordered.len() >= 10);
        let relay_ep = ordered[4].endpoint;
        let ingress_eps: Vec<SocketAddr> = ordered[5..9].iter().map(|c| c.endpoint).collect();
        for c in &mut candidates {
            if c.endpoint == relay_ep {
                c.has_active_relay = true;
            } else if let Some(idx) = ingress_eps.iter().position(|&ep| ep == c.endpoint) {
                // idx 0 oldest (t0+1s) .. idx 3 freshest (t0+4s)
                c.last_peer_ingress_at = Some(t0 + Duration::from_secs(1 + idx as u64));
            }
        }

        let peer = Ipv4Addr::new(10, 26, 0, 9);
        explorer.register_pending_peer(peer, t0);
        let plan = explorer.tick(&candidates, t0 + Duration::from_secs(5));

        // 1. Rendezvous slots are strictly capped at 4 (2 Anchor + 2 Explore).
        assert_eq!(plan.anchor_endpoints.len(), HRW_ANCHOR_SLOTS);
        assert_eq!(plan.explore_endpoints.len(), HRW_EXPLORE_SLOTS);
        assert_eq!(
            plan.anchor_endpoints.len() + plan.explore_endpoints.len(),
            HRW_MAX_CONCURRENT_SLOTS
        );

        // 2. Pinned reconnecting UDP + active business relay + ONLY the 2 freshest recent-ingress
        //    exceptions are retained beyond the 4 rendezvous slots!
        let pinned_udp_ep = SocketAddr::from(([198, 16, 240, 20], 5000));
        assert!(plan.active_endpoints.contains(&pinned_udp_ep));
        assert!(plan.active_endpoints.contains(&relay_ep));
        assert!(plan.active_endpoints.contains(&ingress_eps[3])); // freshest (t0+4s)
        assert!(plan.active_endpoints.contains(&ingress_eps[2])); // 2nd freshest (t0+3s)
        assert!(!plan.active_endpoints.contains(&ingress_eps[1])); // older (t0+2s) trimmed by cap
        assert!(!plan.active_endpoints.contains(&ingress_eps[0])); // oldest (t0+1s) trimmed by cap
        assert_eq!(plan.active_endpoints.len(), HRW_MAX_TOTAL_MAINTAINED_ENDPOINTS);
    }

    #[test]
    fn explorer_next_wakeup_covers_dwell_fail_fast_and_backoff_expiry() {
        let t0 = Instant::now();
        let mut explorer = RendezvousExplorer::default();
        explorer.fixed_jitter_ms = Some(0);
        explorer.set_scope("ctrl.ms.net".into(), [0x88u8; 16]);

        let peer = Ipv4Addr::new(10, 26, 0, 11);
        let mut candidates: Vec<_> = (0..5u16)
            .map(|i| mk_candidate(&format!("gw-{i:02}"), 8000 + i, true))
            .collect();
        let ordered = explorer.order_candidates(&candidates);
        let first_explore_ep = ordered[2].endpoint;

        // 1. Authenticated explore slot -> next_wakeup == dwell (6 s).
        explorer.register_pending_peer(peer, t0);
        let plan_dwell = explorer.tick(&candidates, t0);
        assert_eq!(plan_dwell.next_wakeup, Some(RENDEZVOUS_BASE_EXPLORE_DWELL));

        // 2. Unauthenticated explore slot -> next_wakeup == fail-fast (3 s).
        let mut explorer_ff = RendezvousExplorer::default();
        explorer_ff.fixed_jitter_ms = Some(0);
        explorer_ff.set_scope("ctrl.ms.net".into(), [0x88u8; 16]);
        for c in &mut candidates {
            if c.endpoint == first_explore_ep {
                c.authenticated = false;
            }
        }
        explorer_ff.register_pending_peer(peer, t0);
        let plan_ff = explorer_ff.tick(&candidates, t0);
        assert_eq!(
            plan_ff.next_wakeup,
            Some(RENDEZVOUS_EXPLORE_CONNECT_FAIL_FAST)
        );

        // 3. BudgetExhausted peer -> next_wakeup == backoff remaining (60 s after 1st exhaustion).
        let mut explorer_bo = RendezvousExplorer::default();
        explorer_bo.fixed_jitter_ms = Some(0);
        explorer_bo.set_scope("ctrl.ms.net".into(), [0x88u8; 16]);
        let two_gws: Vec<_> = (0..2u16)
            .map(|i| mk_candidate(&format!("gw-bo-{i}"), 8100 + i, true))
            .collect();
        explorer_bo.register_pending_peer(peer, t0);
        let plan_ex = explorer_bo.tick(&two_gws, t0 + Duration::from_secs(3));
        assert_eq!(
            explorer_bo.peer_status(peer),
            RendezvousPeerStatus::BudgetExhausted
        );
        assert_eq!(plan_ex.next_wakeup, Some(RENDEZVOUS_BUDGET_BACKOFF_MAX));
    }
}
