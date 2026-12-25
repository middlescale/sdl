//! Phase 4 (`P4-01` / `P4-02`) multi-source manifest version & policy wakeup
//! coordinator (`ManifestSyncCoordinator`) and authenticated Peer manifest
//! chunk sync (`PeerManifestSyncRequest = 15` / `PeerManifestSyncChunk = 16`).
//!
//! Security & timing invariants:
//! - Strictly filters all hints to the pinned `(issuer, network_instance_id)`.
//! - NEVER persists any unverified hint (`revision`, `issuance_seq`, `policy_epoch`).
//! - Three strictly isolated lanes:
//!   1. Policy wakeup (`policy_epoch > local_sync_policy_epoch`) -> direct Control urgent bucket
//!   2. High-priority `revision > local_revision` -> preempts low-priority renewal;
//!      1.5s total Peer budget ONLY if an authenticated non-blacklisted Peer has
//!      explicitly advertised `(peer_rev, peer_seq) >= target`, otherwise 0s Peer wait
//!      and direct Control urgent bucket
//!   3. Low-priority pure renewal (`revision == local_revision && issuance_seq > local_seq`)
//!      -> independent 30s cooldown & 4s/peer timeout; NEVER consumes urgent dial bucket
//! - Per-instance urgent Control dial token bucket (1 burst, 10s refill) and
//!   per-instance failure backoff (10s -> 30s -> 2m -> 10m -> 30m) are NEVER reset
//!   by arriving unverified hints (even with ever-increasing versions).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::data_plane::manifest_reassembly::{
    split_envelope_into_chunks, ManifestChunkFrame, ManifestReassembler, ReassemblyChannelKey,
    MAX_ENVELOPE_BYTES,
};

pub const MANIFEST_NOTIFY_CAPABILITY: &str = "manifest_notify_v1";
pub const PEER_MANIFEST_SYNC_CAPABILITY: &str = "peer_manifest_sync_v1";
pub const ONDEMAND_CONTROL_CAPABILITY: &str = "ondemand_control_v1";

pub const URGENT_CONTROL_DIAL_MIN_INTERVAL: Duration = Duration::from_secs(10);
pub const URGENT_PEER_PULL_TOTAL_BUDGET: Duration = Duration::from_millis(1_500);
pub const LOW_PRIORITY_PEER_TIMEOUT: Duration = Duration::from_secs(4);
pub const LOW_PRIORITY_CONTROL_COOLDOWN: Duration = Duration::from_secs(30);
pub const PEER_BLACKLIST_DURATION: Duration = Duration::from_secs(600); // 10 min
pub const PEER_SYNC_RESPOND_MIN_INTERVAL: Duration = Duration::from_secs(5);
pub const MAX_PEER_SYNC_CANDIDATES: usize = 2;
pub const MAX_PEER_SYNC_REQUEST_BYTES: usize = 256;
pub const MAX_PEER_SYNC_CHUNK_WIRE_BYTES: usize = 1_200;

const URGENT_BACKOFF_STEPS_SECS: [u64; 5] = [10, 30, 120, 600, 1800];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintSource {
    GatewayPush,
    GatewayConnectAck,
    PeerSummary(Ipv4Addr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncLane {
    UrgentRevision,
    LowPriorityRenewal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestSyncAction {
    /// Send authenticated `PeerManifestSyncRequest` to `peer_vip`.
    SendPeerSyncRequest {
        peer_vip: Ipv4Addr,
        transfer_id: u64,
        issuer: String,
        network_instance_id: [u8; 16],
        known_revision: u64,
        known_issuance_seq: u64,
    },
    /// Wake Control (if Dormant) and pull `ManifestShadowPull` / confirm policy.
    TriggerControlSync {
        urgent: bool,
        policy_wakeup: bool,
        target_revision: u64,
        target_issuance_seq: u64,
        target_policy_epoch: u64,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestSyncStatsSnapshot {
    pub gateway_hints_received: u64,
    pub peer_sync_requests_sent: u64,
    pub peer_sync_chunks_sent: u64,
    pub peer_sync_chunks_received: u64,
    pub peer_sync_bytes_sent: u64,
    pub peer_sync_bytes_received: u64,
    pub peer_sync_success: u64,
    pub control_fallback_pulls: u64,
    pub inflated_hints_suppressed: u64,
}

impl ManifestSyncStatsSnapshot {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "gateway_hints_received": self.gateway_hints_received,
            "peer_sync_requests_sent": self.peer_sync_requests_sent,
            "peer_sync_chunks_sent": self.peer_sync_chunks_sent,
            "peer_sync_chunks_received": self.peer_sync_chunks_received,
            "peer_sync_bytes_sent": self.peer_sync_bytes_sent,
            "peer_sync_bytes_received": self.peer_sync_bytes_received,
            "peer_sync_success": self.peer_sync_success,
            "control_fallback_pulls": self.control_fallback_pulls,
            "inflated_hints_suppressed": self.inflated_hints_suppressed,
        })
    }
}

#[derive(Clone, Debug)]
struct PeerAdvertisedSummary {
    revision: u64,
    issuance_seq: u64,
    supports_sync: bool,
    updated_at: Instant,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct ActivePeerPull {
    lane: SyncLane,
    target_rev: u64,
    target_seq: u64,
    candidates: Vec<Ipv4Addr>,
    candidate_index: usize,
    transfer_id: u64,
    current_peer: Ipv4Addr,
    started_at: Instant,
    step_deadline: Instant,
    total_deadline: Instant,
}

#[derive(Clone, Debug)]
struct SuppressedHint {
    source_peer: Option<Ipv4Addr>,
    max_rev: u64,
    max_seq: u64,
    until: Instant,
}

pub struct ManifestSyncCoordinator {
    pinned_issuer: String,
    pinned_instance_id: [u8; 16],
    scope_set: bool,

    local_revision: u64,
    local_issuance_seq: u64,
    local_policy_epoch: u64,

    // Lane 1: policy wakeup (independent of revision/issuance_seq).
    pending_policy_epoch: Option<u64>,
    // Lane 2: high-priority revision > local_revision.
    pending_urgent_target: Option<(u64, u64)>,
    pending_urgent_since: Option<Instant>,
    // Lane 3: low-priority pure renewal (revision == local_revision, seq > local_seq).
    pending_renewal_seq: Option<u64>,

    // Single in-flight pull slot per network instance.
    active_peer_pull: Option<ActivePeerPull>,
    next_transfer_id: u64,

    // Per-instance urgent Control dial token bucket (1 burst, 10s refill)
    // and per-instance failure backoff (never reset by unverified hints).
    last_urgent_control_dial: Option<Instant>,
    urgent_consecutive_failures: u32,
    urgent_backoff_until: Option<Instant>,

    // Independent low-priority Control cooldown (never touches urgent bucket).
    last_low_control_dial: Option<Instant>,

    // Known peer advertised versions, blacklist, responder rate limit, and suppressed inflated hints.
    peer_summaries: HashMap<Ipv4Addr, PeerAdvertisedSummary>,
    blacklisted_peers: HashMap<Ipv4Addr, Instant>,
    responder_last_sent: HashMap<Ipv4Addr, Instant>,
    suppressed_inflated: Vec<SuppressedHint>,

    // §7.1 bounded chunk reassembler for authenticated PeerManifestSyncChunk (16).
    reassembler: ManifestReassembler,

    stats: ManifestSyncStatsSnapshot,
}

impl Default for ManifestSyncCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ManifestSyncCoordinator {
    pub fn new() -> Self {
        Self {
            pinned_issuer: String::new(),
            pinned_instance_id: [0u8; 16],
            scope_set: false,
            local_revision: 0,
            local_issuance_seq: 0,
            local_policy_epoch: 0,
            pending_policy_epoch: None,
            pending_urgent_target: None,
            pending_urgent_since: None,
            pending_renewal_seq: None,
            active_peer_pull: None,
            next_transfer_id: 1,
            last_urgent_control_dial: None,
            urgent_consecutive_failures: 0,
            urgent_backoff_until: None,
            last_low_control_dial: None,
            peer_summaries: HashMap::new(),
            blacklisted_peers: HashMap::new(),
            responder_last_sent: HashMap::new(),
            suppressed_inflated: Vec::new(),
            reassembler: ManifestReassembler::default(),
            stats: ManifestSyncStatsSnapshot::default(),
        }
    }

    pub fn stats(&self) -> ManifestSyncStatsSnapshot {
        self.stats.clone()
    }

    pub fn set_scope(&mut self, issuer: &str, instance_id: [u8; 16]) {
        if self.scope_set
            && self.pinned_issuer == issuer
            && self.pinned_instance_id == instance_id
        {
            return;
        }
        self.pinned_issuer = issuer.to_string();
        self.pinned_instance_id = instance_id;
        self.scope_set = !issuer.is_empty();
        self.local_revision = 0;
        self.local_issuance_seq = 0;
        self.local_policy_epoch = 0;
        self.pending_policy_epoch = None;
        self.pending_urgent_target = None;
        self.pending_urgent_since = None;
        self.pending_renewal_seq = None;
        self.active_peer_pull = None;
        self.last_urgent_control_dial = None;
        self.urgent_consecutive_failures = 0;
        self.urgent_backoff_until = None;
        self.last_low_control_dial = None;
        self.peer_summaries.clear();
        self.blacklisted_peers.clear();
        self.responder_last_sent.clear();
        self.suppressed_inflated.clear();
        self.reassembler = ManifestReassembler::default();
    }

    #[cfg(test)]
    pub fn active_pull_lane(&self) -> Option<SyncLane> {
        self.active_peer_pull.as_ref().map(|p| p.lane)
    }

    pub fn local_version(&self) -> (u64, u64) {
        (self.local_revision, self.local_issuance_seq)
    }

    pub fn is_peer_blacklisted(&self, peer_vip: Ipv4Addr, now: Instant) -> bool {
        self.blacklisted_peers
            .get(&peer_vip)
            .is_some_and(|until| now < *until)
    }

    /// Updates the local verified manifest version after §4 verification and
    /// application succeeded. Clears urgent backoff (verified progress!) and
    /// retires any pending targets already satisfied.
    pub fn on_verified_manifest_applied(
        &mut self,
        issuer: &str,
        instance_id: [u8; 16],
        revision: u64,
        issuance_seq: u64,
        from_peer: Option<Ipv4Addr>,
    ) {
        if !self.scope_set {
            self.set_scope(issuer, instance_id);
        }
        if self.pinned_issuer != issuer || self.pinned_instance_id != instance_id {
            return;
        }
        if (revision, issuance_seq) > (self.local_revision, self.local_issuance_seq) {
            self.local_revision = revision;
            self.local_issuance_seq = issuance_seq;
            // Real verified progress resets Control failure backoff.
            self.urgent_consecutive_failures = 0;
            self.urgent_backoff_until = None;
        }
        if from_peer.is_some() {
            self.stats.peer_sync_success = self.stats.peer_sync_success.saturating_add(1);
        }
        if let Some((t_rev, t_seq)) = self.pending_urgent_target {
            if (self.local_revision, self.local_issuance_seq) >= (t_rev, t_seq) {
                self.pending_urgent_target = None;
                self.pending_urgent_since = None;
            }
        }
        if let Some(r_seq) = self.pending_renewal_seq {
            if self.local_revision > revision
                || (self.local_revision == revision && self.local_issuance_seq >= r_seq)
            {
                self.pending_renewal_seq = None;
            }
        }
        if let Some(active) = &self.active_peer_pull {
            if (self.local_revision, self.local_issuance_seq)
                >= (active.target_rev, active.target_seq)
            {
                self.abort_active_peer_pull();
            }
        }
    }

    /// Called ONLY when online Control returns an authoritative sync_policy_epoch
    /// (RegistrationResponse / DeviceList).
    pub fn on_authoritative_policy_epoch(&mut self, policy_epoch: u64) {
        if policy_epoch > self.local_policy_epoch {
            self.local_policy_epoch = policy_epoch;
        }
        if let Some(pending) = self.pending_policy_epoch {
            if pending <= self.local_policy_epoch {
                self.pending_policy_epoch = None;
            }
        }
        self.urgent_consecutive_failures = 0;
        self.urgent_backoff_until = None;
    }

    /// Called when an online Control pull/check-in completes and returns the
    /// authoritative real latest `(real_rev, real_seq)` and `real_policy_epoch`.
    /// Suppresses any inflated pending hints higher than what Control holds,
    /// blacklists any Peer that advertised an inflated version, and resets
    /// failure backoff without blocking future real higher versions.
    pub fn on_control_sync_completed(
        &mut self,
        real_rev: u64,
        real_seq: u64,
        real_policy_epoch: u64,
        now: Instant,
    ) {
        self.urgent_consecutive_failures = 0;
        self.urgent_backoff_until = None;

        if real_policy_epoch > self.local_policy_epoch {
            self.local_policy_epoch = real_policy_epoch;
        }
        if let Some(pending_ep) = self.pending_policy_epoch {
            if pending_ep > self.local_policy_epoch {
                // Inflated policy_epoch hint: clear so we don't spin.
                self.stats.inflated_hints_suppressed =
                    self.stats.inflated_hints_suppressed.saturating_add(1);
            }
            self.pending_policy_epoch = None;
        }

        if let Some((t_rev, t_seq)) = self.pending_urgent_target {
            if (t_rev, t_seq) > (real_rev, real_seq) {
                self.stats.inflated_hints_suppressed =
                    self.stats.inflated_hints_suppressed.saturating_add(1);
                // Blacklist any Peer that advertised above Control's real version.
                let offenders: Vec<Ipv4Addr> = self
                    .peer_summaries
                    .iter()
                    .filter_map(|(&vip, summary)| {
                        ((summary.revision, summary.issuance_seq) > (real_rev, real_seq))
                            .then_some(vip)
                    })
                    .collect();
                for vip in offenders {
                    self.blacklist_peer(vip, now);
                    self.peer_summaries.remove(&vip);
                    self.suppressed_inflated.push(SuppressedHint {
                        source_peer: Some(vip),
                        max_rev: t_rev,
                        max_seq: t_seq,
                        until: now + PEER_BLACKLIST_DURATION,
                    });
                }
                self.pending_urgent_target = None;
                self.pending_urgent_since = None;
            }
        }
        if let Some(r_seq) = self.pending_renewal_seq {
            if real_rev > self.local_revision || r_seq > real_seq {
                self.pending_renewal_seq = None;
            }
        }
        self.abort_active_peer_pull();
    }

    /// Records a Control urgent dial failure and advances the per-instance
    /// exponential backoff (`10s -> 30s -> 2m -> 10m -> 30m`).
    pub fn on_control_dial_failed(&mut self, now: Instant) {
        let idx = (self.urgent_consecutive_failures as usize)
            .min(URGENT_BACKOFF_STEPS_SECS.len() - 1);
        let delay = Duration::from_secs(URGENT_BACKOFF_STEPS_SECS[idx]);
        self.urgent_consecutive_failures = self.urgent_consecutive_failures.saturating_add(1);
        self.urgent_backoff_until = Some(now + delay);
    }

    pub fn blacklist_peer(&mut self, peer_vip: Ipv4Addr, now: Instant) {
        self.blacklisted_peers
            .insert(peer_vip, now + PEER_BLACKLIST_DURATION);
    }

    /// Records a peer's advertised manifest summary from an authenticated
    /// channel (`Noise_XX`, encrypted `Ping`/`Pong` `MMH1`, `PeerPunchOffer`/`Answer`).
    pub fn record_peer_summary(
        &mut self,
        peer_vip: Ipv4Addr,
        revision: u64,
        issuance_seq: u64,
        supports_sync: bool,
        now: Instant,
    ) -> Vec<ManifestSyncAction> {
        if !self.scope_set || (revision == 0 && issuance_seq == 0) {
            return Vec::new();
        }
        if self.is_peer_blacklisted(peer_vip, now) {
            return Vec::new();
        }
        let entry = self
            .peer_summaries
            .entry(peer_vip)
            .or_insert(PeerAdvertisedSummary {
                revision: 0,
                issuance_seq: 0,
                supports_sync,
                updated_at: now,
            });
        if (revision, issuance_seq) >= (entry.revision, entry.issuance_seq) {
            entry.revision = revision;
            entry.issuance_seq = issuance_seq;
        }
        entry.supports_sync |= supports_sync;
        entry.updated_at = now;

        let issuer = self.pinned_issuer.clone();
        let inst = self.pinned_instance_id;
        self.observe_hint(
            HintSource::PeerSummary(peer_vip),
            &issuer,
            &inst,
            revision,
            issuance_seq,
            0,
            now,
        )
    }

    /// Unified entry point for Gateway push, GatewayConnectAck, and Peer summary hints.
    /// Returns immediate actions to execute (if any).
    #[allow(clippy::too_many_arguments)]
    pub fn observe_hint(
        &mut self,
        source: HintSource,
        issuer: &str,
        network_instance_id: &[u8],
        revision: u64,
        issuance_seq: u64,
        policy_epoch: u64,
        now: Instant,
    ) -> Vec<ManifestSyncAction> {
        if !self.scope_set || network_instance_id.len() != 16 {
            return Vec::new();
        }
        if issuer != self.pinned_issuer || network_instance_id != self.pinned_instance_id.as_slice()
        {
            // Cross-instance hint: drop silently with zero side effects.
            return Vec::new();
        }
        if matches!(source, HintSource::GatewayPush | HintSource::GatewayConnectAck) {
            self.stats.gateway_hints_received =
                self.stats.gateway_hints_received.saturating_add(1);
        }
        self.prune_expired_state(now);

        // Suppress hints from blacklisted peers or previously identified inflated peer hints.
        if let HintSource::PeerSummary(vip) = source {
            if self.is_peer_blacklisted(vip, now) {
                return Vec::new();
            }
            if self.suppressed_inflated.iter().any(|s| {
                s.source_peer == Some(vip)
                    && now < s.until
                    && (revision, issuance_seq) <= (s.max_rev, s.max_seq)
            }) {
                return Vec::new();
            }
        }

        // Lane 1: policy_epoch wakeup (only from Gateway hints; peers never set policy_epoch).
        if matches!(source, HintSource::GatewayPush | HintSource::GatewayConnectAck)
            && policy_epoch > self.local_policy_epoch
        {
            let next_ep = self
                .pending_policy_epoch
                .map_or(policy_epoch, |cur| cur.max(policy_epoch));
            self.pending_policy_epoch = Some(next_ep);
        }

        // Lane 2 vs Lane 3: revision > local_revision (urgent) vs pure renewal (low-priority).
        if revision > self.local_revision {
            let new_target = match self.pending_urgent_target {
                Some((cur_r, cur_s)) if (cur_r, cur_s) >= (revision, issuance_seq) => {
                    (cur_r, cur_s)
                }
                _ => (revision, issuance_seq),
            };
            self.pending_urgent_target = Some(new_target);
            if self.pending_urgent_since.is_none() {
                self.pending_urgent_since = Some(now);
            }
            // High-priority preemption: immediately cancel any in-flight low-priority pure renewal!
            if self
                .active_peer_pull
                .as_ref()
                .is_some_and(|p| p.lane == SyncLane::LowPriorityRenewal)
            {
                self.abort_active_peer_pull();
            }
        } else if revision == self.local_revision && issuance_seq > self.local_issuance_seq {
            let next_seq = self
                .pending_renewal_seq
                .map_or(issuance_seq, |cur| cur.max(issuance_seq));
            self.pending_renewal_seq = Some(next_seq);
        }

        self.poll(now, false)
    }

    /// Advances active pull deadlines, peer budget cutoffs, and token-bucket/backoff
    /// timers. `control_connected` indicates an already-reusable active Control session.
    pub fn poll(&mut self, now: Instant, control_connected: bool) -> Vec<ManifestSyncAction> {
        if !self.scope_set {
            return Vec::new();
        }
        self.prune_expired_state(now);
        let mut actions = Vec::new();

        // 1. Check active in-flight peer pull timeouts / total 1.5s urgent budget.
        if let Some(active) = self.active_peer_pull.clone() {
            if now >= active.total_deadline {
                self.abort_active_peer_pull();
                if active.lane == SyncLane::UrgentRevision {
                    if let Some(act) = self.try_emit_urgent_control_sync(now, control_connected) {
                        actions.push(act);
                    }
                    return actions;
                } else {
                    if let Some(act) = self.try_emit_low_control_sync(now, control_connected) {
                        actions.push(act);
                    }
                    return actions;
                }
            } else if now >= active.step_deadline {
                // Advance to next peer candidate within remaining budget.
                if let Some(act) = self.advance_peer_pull_candidate(now) {
                    actions.push(act);
                    return actions;
                } else {
                    self.abort_active_peer_pull();
                    if active.lane == SyncLane::UrgentRevision {
                        if let Some(act) = self.try_emit_urgent_control_sync(now, control_connected)
                        {
                            actions.push(act);
                        }
                        return actions;
                    } else {
                        if let Some(act) = self.try_emit_low_control_sync(now, control_connected) {
                            actions.push(act);
                        }
                        return actions;
                    }
                }
            } else {
                // Still within current peer pull budget. If a policy wakeup is
                // also pending and urgent Control budget allows, emit it independently.
                if self.pending_policy_epoch.is_some() {
                    if let Some(act) = self.try_emit_urgent_control_sync(now, control_connected) {
                        actions.push(act);
                    }
                }
                return actions;
            }
        }

        // 2. Lane 2 (Urgent revision > local_revision) takes strict priority over Lane 3.
        if let Some((target_rev, target_seq)) = self.pending_urgent_target {
            if (target_rev, target_seq) <= (self.local_revision, self.local_issuance_seq) {
                self.pending_urgent_target = None;
                self.pending_urgent_since = None;
            } else {
                let candidates = self.select_peer_candidates(target_rev, target_seq, now);
                let urgent_since = self.pending_urgent_since.unwrap_or(now);
                let total_deadline = urgent_since + URGENT_PEER_PULL_TOTAL_BUDGET;
                if !candidates.is_empty() && now < total_deadline {
                    if let Some(act) = self.start_peer_pull(
                        SyncLane::UrgentRevision,
                        target_rev,
                        target_seq,
                        candidates,
                        now,
                        total_deadline,
                    ) {
                        actions.push(act);
                        return actions;
                    }
                }
                // Either NO peer advertised >= target (0s peer wait!) OR 1.5s budget exhausted:
                // fall back directly to Control via per-instance urgent dial bucket.
                if let Some(act) = self.try_emit_urgent_control_sync(now, control_connected) {
                    actions.push(act);
                }
                return actions;
            }
        }

        // 3. Lane 1 (Policy wakeup without revision change): direct to Control urgent bucket.
        if self.pending_policy_epoch.is_some() {
            if let Some(act) = self.try_emit_urgent_control_sync(now, control_connected) {
                actions.push(act);
            }
            return actions;
        }

        // 4. Lane 3 (Low-priority pure renewal): Peer first (4s/peer), else low-priority Control cooldown.
        if let Some(target_seq) = self.pending_renewal_seq {
            if target_seq <= self.local_issuance_seq {
                self.pending_renewal_seq = None;
            } else {
                let target_rev = self.local_revision;
                let candidates = self.select_peer_candidates(target_rev, target_seq, now);
                if !candidates.is_empty() {
                    let total_deadline =
                        now + LOW_PRIORITY_PEER_TIMEOUT * (candidates.len() as u32);
                    if let Some(act) = self.start_peer_pull(
                        SyncLane::LowPriorityRenewal,
                        target_rev,
                        target_seq,
                        candidates,
                        now,
                        total_deadline,
                    ) {
                        actions.push(act);
                        return actions;
                    }
                }
                if let Some(act) = self.try_emit_low_control_sync(now, control_connected) {
                    actions.push(act);
                }
            }
        }

        actions
    }

    /// Handles an incoming authenticated `PeerManifestSyncChunk` (protocol 16)
    /// from `peer_vip`. Returns `Ok(Some((peer_vip, raw_envelope)))` when complete.
    pub fn handle_incoming_sync_chunk(
        &mut self,
        peer_vip: Ipv4Addr,
        chunk: &crate::proto::message::PeerManifestSyncChunk,
        now: Instant,
    ) -> Result<Option<(Ipv4Addr, Vec<u8>)>, &'static str> {
        if !self.scope_set {
            return Err("scope_not_set");
        }
        if chunk.issuer != self.pinned_issuer
            || chunk.network_instance_id.as_slice() != self.pinned_instance_id
        {
            return Err("scope_mismatch");
        }
        let Some(active) = self.active_peer_pull.as_ref() else {
            return Err("no_active_peer_pull");
        };
        if active.current_peer != peer_vip || active.transfer_id != chunk.transfer_id {
            return Err("unexpected_peer_or_transfer_id");
        }
        if chunk.total_chunks == 0
            || chunk.total_chunks > u16::MAX as u32
            || chunk.chunk_index >= chunk.total_chunks
            || chunk.total_bytes as usize > MAX_ENVELOPE_BYTES
        {
            return Err("chunk_bounds_invalid");
        }
        self.stats.peer_sync_chunks_received =
            self.stats.peer_sync_chunks_received.saturating_add(1);
        self.stats.peer_sync_bytes_received = self
            .stats
            .peer_sync_bytes_received
            .saturating_add(chunk.data.len() as u64);

        let frame = ManifestChunkFrame {
            network_instance_id: self.pinned_instance_id,
            handshake_id: u32::from(peer_vip) as u64,
            transfer_id: chunk.transfer_id,
            total_len: chunk.total_bytes,
            chunk_index: chunk.chunk_index as u16,
            total_chunks: chunk.total_chunks as u16,
            data: chunk.data.clone(),
        };
        match self.reassembler.push_chunk(
            &self.pinned_instance_id,
            u32::from(peer_vip) as u64,
            frame,
            now,
        ) {
            Ok(Some(envelope)) => {
                // Transfer complete — keep active_peer_pull cleared so verification
                // failure can cleanly fall back via `on_peer_envelope_rejected`.
                Ok(Some((peer_vip, envelope)))
            }
            Ok(None) => Ok(None),
            Err(err) => {
                self.blacklist_peer(peer_vip, now);
                self.abort_active_peer_pull();
                Err(err)
            }
        }
    }

    /// Called if a reassembled envelope from `peer_vip` fails §4 verification.
    /// Blacklists `peer_vip` for 10 min and immediately switches to the next
    /// candidate within remaining budget or falls back to Control.
    pub fn on_peer_envelope_rejected(
        &mut self,
        peer_vip: Ipv4Addr,
        now: Instant,
        control_connected: bool,
    ) -> Vec<ManifestSyncAction> {
        self.blacklist_peer(peer_vip, now);
        self.peer_summaries.remove(&peer_vip);
        let lane = self.active_peer_pull.as_ref().map(|p| p.lane);
        if let Some(act) = self.advance_peer_pull_candidate(now) {
            return vec![act];
        }
        self.abort_active_peer_pull();
        match lane {
            Some(SyncLane::UrgentRevision) => self
                .try_emit_urgent_control_sync(now, control_connected)
                .into_iter()
                .collect(),
            Some(SyncLane::LowPriorityRenewal) => self
                .try_emit_low_control_sync(now, control_connected)
                .into_iter()
                .collect(),
            None => Vec::new(),
        }
    }

    /// Builds rate-limited `PeerManifestSyncChunk` responses for an incoming
    /// authenticated `PeerManifestSyncRequest` (protocol 15).
    /// Caller MUST verify requester is an authorized unexpired member in the
    /// local verified manifest and local manifest itself is unexpired.
    pub fn build_sync_response_chunks(
        &mut self,
        requester_vip: Ipv4Addr,
        req: &crate::proto::message::PeerManifestSyncRequest,
        local_raw_signed_manifest: &[u8],
        now: Instant,
    ) -> Vec<crate::proto::message::PeerManifestSyncChunk> {
        if !self.scope_set
            || req.issuer != self.pinned_issuer
            || req.network_instance_id.as_slice() != self.pinned_instance_id
            || local_raw_signed_manifest.is_empty()
        {
            return Vec::new();
        }
        if (self.local_revision, self.local_issuance_seq)
            <= (req.known_revision, req.known_issuance_seq)
        {
            return Vec::new();
        }
        if let Some(last) = self.responder_last_sent.get(&requester_vip) {
            if now.saturating_duration_since(*last) < PEER_SYNC_RESPOND_MIN_INTERVAL {
                return Vec::new();
            }
        }
        let Ok(frames) = split_envelope_into_chunks(
            self.pinned_instance_id,
            u32::from(requester_vip) as u64,
            req.transfer_id,
            local_raw_signed_manifest,
        ) else {
            return Vec::new();
        };
        self.responder_last_sent.insert(requester_vip, now);
        let mut out = Vec::with_capacity(frames.len());
        for f in frames {
            self.stats.peer_sync_chunks_sent = self.stats.peer_sync_chunks_sent.saturating_add(1);
            self.stats.peer_sync_bytes_sent = self
                .stats
                .peer_sync_bytes_sent
                .saturating_add(f.data.len() as u64);
            let mut chunk = crate::proto::message::PeerManifestSyncChunk::new();
            chunk.transfer_id = f.transfer_id;
            chunk.issuer = self.pinned_issuer.clone();
            chunk.network_instance_id = self.pinned_instance_id.to_vec();
            chunk.chunk_index = f.chunk_index as u32;
            chunk.total_chunks = f.total_chunks as u32;
            chunk.total_bytes = f.total_len;
            chunk.data = f.data;
            out.push(chunk);
        }
        out
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn next_poll_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };
        if let Some(active) = &self.active_peer_pull {
            consider(active.step_deadline.min(active.total_deadline));
        }
        if self.pending_urgent_target.is_some() || self.pending_policy_epoch.is_some() {
            if let Some(last) = self.last_urgent_control_dial {
                consider(last + URGENT_CONTROL_DIAL_MIN_INTERVAL);
            }
            if let Some(backoff) = self.urgent_backoff_until {
                consider(backoff);
            }
        }
        if self.pending_renewal_seq.is_some() {
            if let Some(last) = self.last_low_control_dial {
                consider(last + LOW_PRIORITY_CONTROL_COOLDOWN);
            }
        }
        earliest
    }

    fn select_peer_candidates(
        &self,
        target_rev: u64,
        target_seq: u64,
        now: Instant,
    ) -> Vec<Ipv4Addr> {
        let mut matching: Vec<(Ipv4Addr, u64, u64)> = self
            .peer_summaries
            .iter()
            .filter_map(|(&vip, s)| {
                if !s.supports_sync || self.is_peer_blacklisted(vip, now) {
                    return None;
                }
                if (s.revision, s.issuance_seq) >= (target_rev, target_seq) {
                    Some((vip, s.revision, s.issuance_seq))
                } else {
                    None
                }
            })
            .collect();
        matching.sort_by(|a, b| (b.1, b.2, a.0).cmp(&(a.1, a.2, b.0)));
        matching.truncate(MAX_PEER_SYNC_CANDIDATES);
        matching.into_iter().map(|(vip, _, _)| vip).collect()
    }

    fn start_peer_pull(
        &mut self,
        lane: SyncLane,
        target_rev: u64,
        target_seq: u64,
        candidates: Vec<Ipv4Addr>,
        now: Instant,
        total_deadline: Instant,
    ) -> Option<ManifestSyncAction> {
        let first_peer = *candidates.first()?;
        let remaining = total_deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return None;
        }
        let per_step = match lane {
            SyncLane::UrgentRevision => remaining / (candidates.len() as u32).max(1),
            SyncLane::LowPriorityRenewal => LOW_PRIORITY_PEER_TIMEOUT.min(remaining),
        };
        let transfer_id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        self.active_peer_pull = Some(ActivePeerPull {
            lane,
            target_rev,
            target_seq,
            candidates,
            candidate_index: 0,
            transfer_id,
            current_peer: first_peer,
            started_at: now,
            step_deadline: (now + per_step).min(total_deadline),
            total_deadline,
        });
        self.stats.peer_sync_requests_sent = self.stats.peer_sync_requests_sent.saturating_add(1);
        Some(ManifestSyncAction::SendPeerSyncRequest {
            peer_vip: first_peer,
            transfer_id,
            issuer: self.pinned_issuer.clone(),
            network_instance_id: self.pinned_instance_id,
            known_revision: self.local_revision,
            known_issuance_seq: self.local_issuance_seq,
        })
    }

    fn advance_peer_pull_candidate(&mut self, now: Instant) -> Option<ManifestSyncAction> {
        let mut active = self.active_peer_pull.take()?;
        self.reassembler.abort_channel(&ReassemblyChannelKey {
            network_instance_id: self.pinned_instance_id,
            handshake_id: u32::from(active.current_peer) as u64,
        });
        active.candidate_index += 1;
        while active.candidate_index < active.candidates.len() {
            let next_peer = active.candidates[active.candidate_index];
            if !self.is_peer_blacklisted(next_peer, now) && now < active.total_deadline {
                let remaining = active.total_deadline.saturating_duration_since(now);
                let left = (active.candidates.len() - active.candidate_index) as u32;
                let per_step = match active.lane {
                    SyncLane::UrgentRevision => remaining / left.max(1),
                    SyncLane::LowPriorityRenewal => LOW_PRIORITY_PEER_TIMEOUT.min(remaining),
                };
                let transfer_id = self.next_transfer_id;
                self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
                active.transfer_id = transfer_id;
                active.current_peer = next_peer;
                active.step_deadline = (now + per_step).min(active.total_deadline);
                self.active_peer_pull = Some(active);
                self.stats.peer_sync_requests_sent =
                    self.stats.peer_sync_requests_sent.saturating_add(1);
                return Some(ManifestSyncAction::SendPeerSyncRequest {
                    peer_vip: next_peer,
                    transfer_id,
                    issuer: self.pinned_issuer.clone(),
                    network_instance_id: self.pinned_instance_id,
                    known_revision: self.local_revision,
                    known_issuance_seq: self.local_issuance_seq,
                });
            }
            active.candidate_index += 1;
        }
        None
    }

    fn abort_active_peer_pull(&mut self) {
        if let Some(active) = self.active_peer_pull.take() {
            self.reassembler.abort_channel(&ReassemblyChannelKey {
                network_instance_id: self.pinned_instance_id,
                handshake_id: u32::from(active.current_peer) as u64,
            });
        }
    }

    fn can_emit_urgent_control_dial(&self, now: Instant, control_connected: bool) -> bool {
        if let Some(backoff_until) = self.urgent_backoff_until {
            if now < backoff_until {
                return false;
            }
        }
        if control_connected {
            // Even when Control is already connected, throttle duplicate pulls to 1s.
            if let Some(last) = self.last_urgent_control_dial {
                if now.saturating_duration_since(last) < Duration::from_secs(1) {
                    return false;
                }
            }
            return true;
        }
        match self.last_urgent_control_dial {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= URGENT_CONTROL_DIAL_MIN_INTERVAL,
        }
    }

    fn try_emit_urgent_control_sync(
        &mut self,
        now: Instant,
        control_connected: bool,
    ) -> Option<ManifestSyncAction> {
        if self.pending_urgent_target.is_none() && self.pending_policy_epoch.is_none() {
            return None;
        }
        if !self.can_emit_urgent_control_dial(now, control_connected) {
            return None;
        }
        self.last_urgent_control_dial = Some(now);
        self.stats.control_fallback_pulls = self.stats.control_fallback_pulls.saturating_add(1);
        let (target_revision, target_issuance_seq) = self
            .pending_urgent_target
            .unwrap_or((self.local_revision, self.local_issuance_seq));
        let target_policy_epoch = self.pending_policy_epoch.unwrap_or(self.local_policy_epoch);
        Some(ManifestSyncAction::TriggerControlSync {
            urgent: true,
            policy_wakeup: self.pending_policy_epoch.is_some(),
            target_revision,
            target_issuance_seq,
            target_policy_epoch,
        })
    }

    fn try_emit_low_control_sync(
        &mut self,
        now: Instant,
        control_connected: bool,
    ) -> Option<ManifestSyncAction> {
        let target_seq = self.pending_renewal_seq?;
        let min_gap = if control_connected {
            Duration::from_secs(2)
        } else {
            LOW_PRIORITY_CONTROL_COOLDOWN
        };
        if let Some(last) = self.last_low_control_dial {
            if now.saturating_duration_since(last) < min_gap {
                return None;
            }
        }
        self.last_low_control_dial = Some(now);
        self.stats.control_fallback_pulls = self.stats.control_fallback_pulls.saturating_add(1);
        Some(ManifestSyncAction::TriggerControlSync {
            urgent: false,
            policy_wakeup: false,
            target_revision: self.local_revision,
            target_issuance_seq: target_seq,
            target_policy_epoch: self.local_policy_epoch,
        })
    }

    fn prune_expired_state(&mut self, now: Instant) {
        self.blacklisted_peers.retain(|_, until| now < *until);
        self.suppressed_inflated.retain(|s| now < s.until);
        self.reassembler.prune_expired(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_coord() -> (ManifestSyncCoordinator, [u8; 16], Instant) {
        let mut coord = ManifestSyncCoordinator::new();
        let inst = [0x11u8; 16];
        coord.set_scope("issuer.test", inst);
        coord.on_verified_manifest_applied("issuer.test", inst, 10, 10, None);
        coord.on_authoritative_policy_epoch(1);
        (coord, inst, Instant::now())
    }

    #[test]
    fn cross_instance_hint_is_silently_dropped_with_zero_side_effects() {
        let (mut coord, _inst, now) = new_coord();
        let other = [0x99u8; 16];
        let actions = coord.observe_hint(
            HintSource::GatewayPush,
            "issuer.test",
            &other,
            99,
            99,
            99,
            now,
        );
        assert!(actions.is_empty());
        assert_eq!(coord.stats().gateway_hints_received, 0);
        assert_eq!(coord.stats().control_fallback_pulls, 0);
    }

    #[test]
    fn urgent_revision_preempts_in_flight_low_priority_renewal() {
        let (mut coord, inst, t0) = new_coord();
        let peer_a = Ipv4Addr::new(10, 26, 0, 2);
        // Peer A advertises pure renewal (rev=10, seq=11) -> starts low-priority Peer pull.
        let act1 = coord.record_peer_summary(peer_a, 10, 11, true, t0);
        assert!(matches!(
            act1.as_slice(),
            [ManifestSyncAction::SendPeerSyncRequest { peer_vip, .. }] if *peer_vip == peer_a
        ));
        assert_eq!(coord.active_pull_lane(), Some(SyncLane::LowPriorityRenewal));

        // Urgent Gateway hint arrives for rev=11 (no Peer advertised rev=11):
        // must immediately preempt low-priority pull and hit Control with 0s Peer wait!
        let act2 = coord.observe_hint(
            HintSource::GatewayPush,
            "issuer.test",
            &inst,
            11,
            12,
            1,
            t0 + Duration::from_millis(100),
        );
        assert_eq!(coord.active_pull_lane(), None);
        assert!(matches!(
            act2.as_slice(),
            [ManifestSyncAction::TriggerControlSync { urgent: true, target_revision: 11, .. }]
        ));
    }

    #[test]
    fn urgent_peer_pull_respects_1500ms_total_budget_then_falls_back_to_control() {
        let (mut coord, inst, t0) = new_coord();
        let p1 = Ipv4Addr::new(10, 26, 0, 2);
        let p2 = Ipv4Addr::new(10, 26, 0, 3);
        let _ = coord.record_peer_summary(p1, 11, 12, true, t0);
        // Second peer also advertises rev=11; let's reset & test Gateway hint with both silent peers.
        let mut coord = ManifestSyncCoordinator::new();
        coord.set_scope("issuer.test", inst);
        coord.on_verified_manifest_applied("issuer.test", inst, 10, 10, None);
        coord.peer_summaries.insert(
            p1,
            PeerAdvertisedSummary {
                revision: 11,
                issuance_seq: 12,
                supports_sync: true,
                updated_at: t0,
            },
        );
        coord.peer_summaries.insert(
            p2,
            PeerAdvertisedSummary {
                revision: 11,
                issuance_seq: 12,
                supports_sync: true,
                updated_at: t0,
            },
        );

        let a1 = coord.observe_hint(HintSource::GatewayPush, "issuer.test", &inst, 11, 12, 1, t0);
        assert!(matches!(
            a1.as_slice(),
            [ManifestSyncAction::SendPeerSyncRequest { peer_vip, .. }] if *peer_vip == p1
        ));

        // After 750ms (half of 1.5s budget), switches to p2.
        let a2 = coord.poll(t0 + Duration::from_millis(750), false);
        assert!(matches!(
            a2.as_slice(),
            [ManifestSyncAction::SendPeerSyncRequest { peer_vip, .. }] if *peer_vip == p2
        ));

        // At 1500ms total budget exhausted -> immediately falls back to Control!
        let a3 = coord.poll(t0 + Duration::from_millis(1500), false);
        assert!(matches!(
            a3.as_slice(),
            [ManifestSyncAction::TriggerControlSync { urgent: true, target_revision: 11, .. }]
        ));
    }

    #[test]
    fn urgent_10s_token_bucket_coalesces_back_to_back_notifications_without_bypass() {
        let (mut coord, inst, t0) = new_coord();
        // First real urgent notification consumes the 1 burst token.
        let a1 = coord.observe_hint(HintSource::GatewayPush, "issuer.test", &inst, 11, 11, 1, t0);
        assert_eq!(a1.len(), 1);
        assert_eq!(coord.stats().control_fallback_pulls, 1);

        // Second real notification (rev=12, policy_epoch=2) 3s later MUST NOT bypass the 10s bucket!
        let a2 = coord.observe_hint(
            HintSource::GatewayPush,
            "issuer.test",
            &inst,
            12,
            12,
            2,
            t0 + Duration::from_secs(3),
        );
        assert!(a2.is_empty(), "must not bypass 10s urgent dial bucket");

        // At t0 + 10s, token refills -> single coalesced dial carries BOTH rev=12 AND policy_epoch=2!
        let a3 = coord.poll(t0 + Duration::from_secs(10), false);
        assert!(matches!(
            a3.as_slice(),
            [ManifestSyncAction::TriggerControlSync {
                urgent: true,
                policy_wakeup: true,
                target_revision: 12,
                target_policy_epoch: 2,
                ..
            }]
        ));
    }

    #[test]
    fn control_offline_increasing_unverified_hints_never_reset_instance_backoff() {
        let (mut coord, inst, t0) = new_coord();
        // Initial urgent dial at t0 fails -> 10s backoff.
        let a0 = coord.observe_hint(HintSource::GatewayPush, "issuer.test", &inst, 11, 11, 2, t0);
        assert_eq!(a0.len(), 1);
        coord.on_control_dial_failed(t0);

        // Flood ever-increasing unverified hints (rev 12..20, policy_epoch 3..11) during backoff:
        // must NEVER trigger extra dials or reset backoff!
        for i in 1..=9u64 {
            let act = coord.observe_hint(
                HintSource::GatewayPush,
                "issuer.test",
                &inst,
                11 + i,
                11 + i,
                2 + i,
                t0 + Duration::from_secs(i), // t+1s .. t+9s (all inside 10s backoff)
            );
            assert!(act.is_empty(), "hint {} must not reset backoff", i);
        }
        assert_eq!(coord.stats().control_fallback_pulls, 1);

        // At t+10s, second attempt allowed -> fails -> 30s backoff (until t+40s).
        let a1 = coord.poll(t0 + Duration::from_secs(10), false);
        assert_eq!(a1.len(), 1);
        coord.on_control_dial_failed(t0 + Duration::from_secs(10));

        // More increasing hints at t+20s and t+35s still blocked by 30s backoff!
        assert!(coord
            .observe_hint(
                HintSource::GatewayPush,
                "issuer.test",
                &inst,
                50,
                50,
                50,
                t0 + Duration::from_secs(20)
            )
            .is_empty());
        assert!(coord.poll(t0 + Duration::from_secs(35), false).is_empty());

        // Verified real rev=11 applied immediately even while in Control backoff!
        coord.on_verified_manifest_applied("issuer.test", inst, 11, 11, None);
        assert_eq!(coord.local_version(), (11, 11));
        assert_eq!(coord.urgent_consecutive_failures, 0);
    }

    #[test]
    fn inflated_peer_hint_is_suppressed_and_peer_blacklisted_without_blocking_future_versions() {
        let (mut coord, inst, t0) = new_coord();
        let rogue = Ipv4Addr::new(10, 26, 0, 9);
        // Rogue peer advertises inflated rev=999.
        let a1 = coord.record_peer_summary(rogue, 999, 999, true, t0);
        assert!(matches!(
            a1.as_slice(),
            [ManifestSyncAction::SendPeerSyncRequest { peer_vip, .. }] if *peer_vip == rogue
        ));
        // Rogue returns corrupted envelope -> blacklisted and falls back to Control.
        let a2 = coord.on_peer_envelope_rejected(rogue, t0 + Duration::from_millis(100), false);
        assert!(coord.is_peer_blacklisted(rogue, t0 + Duration::from_secs(1)));
        assert!(matches!(
            a2.as_slice(),
            [ManifestSyncAction::TriggerControlSync { urgent: true, .. }]
        ));
        // Control returns real rev=11 -> client applies rev=11 and suppresses inflated rev=999.
        coord.on_verified_manifest_applied("issuer.test", inst, 11, 11, None);
        coord.on_control_sync_completed(11, 11, 1, t0 + Duration::from_millis(200));
        assert_eq!(coord.local_version(), (11, 11));
        assert_eq!(coord.stats().inflated_hints_suppressed, 1);

        // Future real rev=12 from Gateway still triggers normally after 10s bucket refill!
        let a3 = coord.observe_hint(
            HintSource::GatewayPush,
            "issuer.test",
            &inst,
            12,
            12,
            1,
            t0 + Duration::from_secs(11),
        );
        assert!(matches!(
            a3.as_slice(),
            [ManifestSyncAction::TriggerControlSync { urgent: true, target_revision: 12, .. }]
        ));
    }

    #[test]
    fn authenticated_peer_sync_chunks_split_and_reassemble_with_rate_limit() {
        let (mut responder, inst, t0) = new_coord();
        responder.on_verified_manifest_applied("issuer.test", inst, 12, 15, None);
        let (mut requester, _, _) = new_coord();

        let peer_resp = Ipv4Addr::new(10, 26, 0, 2);
        let peer_req = Ipv4Addr::new(10, 26, 0, 3);
        let acts = requester.record_peer_summary(peer_resp, 12, 15, true, t0);
        let ManifestSyncAction::SendPeerSyncRequest { transfer_id, .. } = acts[0] else {
            panic!("expected peer sync request");
        };

        let mut req = crate::proto::message::PeerManifestSyncRequest::new();
        req.transfer_id = transfer_id;
        req.issuer = "issuer.test".into();
        req.network_instance_id = inst.to_vec();
        req.known_revision = 10;
        req.known_issuance_seq = 10;

        let envelope = vec![0x5Au8; 3_000]; // 3 chunks
        let chunks = responder.build_sync_response_chunks(peer_req, &req, &envelope, t0);
        assert_eq!(chunks.len(), 3);
        // Second immediate request from same peer is rate-limited (5s).
        assert!(responder
            .build_sync_response_chunks(peer_req, &req, &envelope, t0 + Duration::from_secs(2))
            .is_empty());

        // Deliver chunks out of order + duplicate chunk 1.
        assert!(requester
            .handle_incoming_sync_chunk(peer_resp, &chunks[2], t0)
            .unwrap()
            .is_none());
        assert!(requester
            .handle_incoming_sync_chunk(peer_resp, &chunks[1], t0)
            .unwrap()
            .is_none());
        assert!(requester
            .handle_incoming_sync_chunk(peer_resp, &chunks[1], t0)
            .unwrap()
            .is_none());
        let done = requester
            .handle_incoming_sync_chunk(peer_resp, &chunks[0], t0)
            .unwrap()
            .expect("reassembly must complete");
        assert_eq!(done.0, peer_resp);
        assert_eq!(done.1, envelope);
    }
}
