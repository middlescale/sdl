//! Phase 4 (`P4-03`) low-frequency on-demand Control synchronization scheduler
//! (`ControlSyncScheduler`), injectable `SyncClock`, atomic `Dormant` transition
//! guard, independent `hard_deadline_timer`, and `control-sync-state.json`
//! (`0600`) persistence.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::util::private_files::{read_private_bytes, write_private};

pub const DEFAULT_SYNC_MIN_SECS: u32 = 21_600; // 6h
pub const DEFAULT_SYNC_MAX_SECS: u32 = 43_200; // 12h
pub const DEFAULT_IDLE_DISCONNECT_GRACE_SECS: u32 = 5;
pub const RENEWAL_RPC_MARGIN_MS: i64 = 15_000;
pub const MIN_TIGHTENED_RETRY_MS: i64 = 5_000;
pub const GRANT_COALESCE_WINDOW_MS: i64 = 3_600_000; // 1h
pub const PROACTIVE_REKEY_MAX_LEAD_MS: i64 = 5 * 60 * 1_000; // 5 min

const BACKOFF_STEPS_SECS: [i64; 7] = [30, 60, 120, 300, 900, 1800, 3600];

pub trait SyncClock: Send + Sync {
    fn now_unix_ms(&self) -> i64;
    fn now_mono_ms(&self) -> u64;
}

#[allow(dead_code)]
pub struct SystemSyncClock {
    boot: Instant,
}

impl Default for SystemSyncClock {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(dead_code)]
impl SystemSyncClock {
    pub fn new() -> Self {
        Self {
            boot: Instant::now(),
        }
    }
}

impl SyncClock for SystemSyncClock {
    fn now_unix_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn now_mono_ms(&self) -> u64 {
        self.boot.elapsed().as_millis() as u64
    }
}

/// Production `SyncClock` backed by SDL's authenticated logical clock
/// (`TrustedTimeState`) for Unix deadlines and platform sleep-inclusive
/// `ContinuousInstant` for monotonic timers.
pub(crate) struct TrustedSyncClock {
    trusted_time: std::sync::Arc<crate::control::trusted_time::TrustedTimeState>,
    boot: crate::control::trusted_time::ContinuousInstant,
}

impl TrustedSyncClock {
    pub(crate) fn new(
        trusted_time: std::sync::Arc<crate::control::trusted_time::TrustedTimeState>,
    ) -> Self {
        Self {
            trusted_time,
            boot: crate::control::trusted_time::ContinuousInstant::now(),
        }
    }
}

impl SyncClock for TrustedSyncClock {
    fn now_unix_ms(&self) -> i64 {
        self.trusted_time.now_unix_ms()
    }

    fn now_mono_ms(&self) -> u64 {
        self.boot.elapsed().as_millis() as u64
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct FakeSyncClock {
    unix_ms: AtomicI64,
    mono_ms: AtomicU64,
}

#[cfg(test)]
impl FakeSyncClock {
    pub fn new(start_unix_ms: i64) -> Self {
        Self {
            unix_ms: AtomicI64::new(start_unix_ms),
            mono_ms: AtomicU64::new(0),
        }
    }

    pub fn advance_ms(&self, delta_ms: i64) {
        self.unix_ms.fetch_add(delta_ms, Ordering::SeqCst);
        if delta_ms > 0 {
            self.mono_ms.fetch_add(delta_ms as u64, Ordering::SeqCst);
        }
    }

    pub fn advance_secs(&self, secs: i64) {
        self.advance_ms(secs * 1_000);
    }

    pub fn rollback_wall_clock_ms(&self, delta_ms: i64) {
        if delta_ms > 0 {
            self.unix_ms.fetch_sub(delta_ms, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
impl SyncClock for FakeSyncClock {
    fn now_unix_ms(&self) -> i64 {
        self.unix_ms.load(Ordering::SeqCst)
    }

    fn now_mono_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlSyncMode {
    Persistent,
    OnDemand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlConnectionState {
    Connected,
    Dormant,
    Reconnecting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardDeadlineSource {
    NetworkManifest,
    MemberAuthorization,
    GatewayTicket,
    GatewayAuthorization,
}

impl HardDeadlineSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetworkManifest => "network_manifest",
            Self::MemberAuthorization => "member_authorization",
            Self::GatewayTicket => "gateway_ticket",
            Self::GatewayAuthorization => "gateway_authorization",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardDeadlineImpact {
    FullDataPlane,
    RelayOnly,
}

impl HardDeadlineImpact {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullDataPlane => "full_data_plane",
            Self::RelayOnly => "relay_only",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EarliestDeadlineSummary {
    pub earliest_hard_deadline_unix_ms: i64,
    pub earliest_hard_deadline_source: HardDeadlineSource,
    pub earliest_hard_deadline_impact: HardDeadlineImpact,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiredGatewayTicket {
    pub gateway_id: String,
    pub hard_expire_unix_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiredManifestWindow {
    pub revision: u64,
    pub issuance_seq: u64,
    pub hard_deadline_unix_ms: i64,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HardDeadlineEvent {
    GatewayTicketsExpired(Vec<ExpiredGatewayTicket>),
    ManifestHardDeadlineReached(ExpiredManifestWindow),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InteractiveDispatch {
    ReuseActiveConnection,
    WakeAndQueue,
}

#[derive(Clone, Debug)]
pub struct GrantScheduleEntry {
    pub gateway_id: String,
    pub soft_refresh_after_unix_ms: i64,
    pub hard_expire_unix_ms: i64,
}

#[derive(Clone, Debug, Default)]
pub struct SchedulerPolicyUpdate {
    pub ondemand_control_effective: bool,
    pub sync_policy_epoch: u64,
    pub sync_min_interval_secs: u32,
    pub sync_max_interval_secs: u32,
    pub idle_disconnect_grace_secs: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ControlSyncStatusSnapshot {
    pub control_sync_mode: &'static str,
    pub control_connection_state: &'static str,
    pub last_control_sync_unix_ms: i64,
    pub next_control_sync_unix_ms: i64,
    pub control_checkins_total: u64,
    pub control_connected_ms_total: u64,
    pub local_sync_policy_epoch: u64,
    pub manifest_expires_at_unix_ms: i64,
    pub member_authorized_until_unix_ms: i64,
    pub earliest_gateway_ticket_hard_expire_unix_ms: i64,
    pub earliest_hard_deadline_unix_ms: i64,
    pub earliest_hard_deadline_source: Option<HardDeadlineSource>,
    pub earliest_hard_deadline_impact: Option<HardDeadlineImpact>,
}

/// Computes the proactive `Noise_XX` rekey trigger timestamp before an active
/// peer session's original `hard_deadline_unix_ms` (Phase 4 §3.2(5)):
/// `lead = min(5 min, 10% * original_session_lifetime)`.
pub fn proactive_rekey_trigger_ms(established_at_ms: i64, hard_deadline_ms: i64) -> i64 {
    if hard_deadline_ms <= established_at_ms {
        return hard_deadline_ms;
    }
    let lifetime = hard_deadline_ms - established_at_ms;
    let lead = (lifetime / 10).min(PROACTIVE_REKEY_MAX_LEAD_MS);
    hard_deadline_ms - lead
}

#[derive(Clone, Debug)]
struct AnchoredGrantSchedule {
    entry: GrantScheduleEntry,
    hard_expire_mono_ms: Option<u64>,
}

fn anchor_mono_deadline(deadline_unix_ms: i64, now_unix_ms: i64, now_mono_ms: u64) -> Option<u64> {
    if deadline_unix_ms <= 0 {
        return None;
    }
    let remaining_ms = deadline_unix_ms.saturating_sub(now_unix_ms).max(0) as u64;
    Some(now_mono_ms.saturating_add(remaining_ms))
}

fn update_anchored_mono_deadline(
    prev_unix_ms: i64,
    prev_mono_ms: Option<u64>,
    new_unix_ms: i64,
    now_unix_ms: i64,
    now_mono_ms: u64,
) -> Option<u64> {
    if new_unix_ms <= 0 {
        return None;
    }
    if prev_unix_ms > 0 && new_unix_ms == prev_unix_ms {
        // Exact same wall deadline: preserve existing monotonic anchor so a
        // wall-clock rollback followed by a non-extending revision bump
        // (e.g., device rename) can NEVER extend credential lifetime!
        return prev_mono_ms.or_else(|| anchor_mono_deadline(new_unix_ms, now_unix_ms, now_mono_ms));
    }
    let fresh = anchor_mono_deadline(new_unix_ms, now_unix_ms, now_mono_ms);
    if prev_unix_ms > 0 && new_unix_ms < prev_unix_ms {
        // Tightened deadline: never allow the monotonic deadline to move later.
        return match (prev_mono_ms, fresh) {
            (Some(old), Some(new)) => Some(old.min(new)),
            (Some(old), None) => Some(old),
            (None, new) => new,
        };
    }
    fresh
}

pub struct ControlSyncScheduler {
    state_path: Option<PathBuf>,
    device_phase_seed: u64,

    mode: ControlSyncMode,
    conn_state: ControlConnectionState,

    sync_min_secs: u32,
    sync_max_secs: u32,
    idle_disconnect_grace_secs: u32,
    local_sync_policy_epoch: u64,

    last_sync_unix_ms: i64,
    next_version_check_unix_ms: i64,
    consecutive_failures: u32,
    next_retry_at_unix_ms: Option<i64>,
    last_final_attempt_unix_ms: Option<i64>,

    // Manifest & member authorization validity tracking (separate monotonic
    // anchors so a non-extending revision bump never extends member expiry!).
    manifest_revision: u64,
    manifest_issuance_seq: u64,
    manifest_issued_at_unix_ms: i64,
    manifest_expires_at_unix_ms: i64,
    member_authorized_until_unix_ms: i64,
    manifest_expires_mono_ms: Option<u64>,
    member_authorized_until_mono_ms: Option<u64>,
    manifest_renewal_pending: bool,
    manifest_hard_expired_emitted: bool,

    // Active Gateway grants (independent monotonic/wall hard_expire + soft_refresh).
    grants: BTreeMap<String, AnchoredGrantSchedule>,
    expired_grants_emitted: BTreeMap<String, i64>,

    // Activity & sleep-vs-request race tracking.
    connected_since_mono_ms: Option<u64>,
    last_activity_mono_ms: u64,
    pending_interactive_requests: usize,
    urgent_wakeup_pending: bool,

    // Metrics
    checkins_total: u64,
    connected_ms_total: u64,
    round_counter: u64,
}

impl ControlSyncScheduler {
    pub fn new(state_path: Option<PathBuf>, device_id: &str, now_mono_ms: u64) -> Self {
        let mut seed: u64 = 0xcbf29ce484222325;
        for b in device_id.as_bytes() {
            seed ^= u64::from(*b);
            seed = seed.wrapping_mul(0x100000001b3);
        }
        let mut sched = Self {
            state_path,
            device_phase_seed: seed,
            mode: ControlSyncMode::Persistent,
            conn_state: ControlConnectionState::Reconnecting,
            sync_min_secs: DEFAULT_SYNC_MIN_SECS,
            sync_max_secs: DEFAULT_SYNC_MAX_SECS,
            idle_disconnect_grace_secs: DEFAULT_IDLE_DISCONNECT_GRACE_SECS,
            local_sync_policy_epoch: 1,
            last_sync_unix_ms: 0,
            next_version_check_unix_ms: 0,
            consecutive_failures: 0,
            next_retry_at_unix_ms: None,
            last_final_attempt_unix_ms: None,
            manifest_revision: 0,
            manifest_issuance_seq: 0,
            manifest_issued_at_unix_ms: 0,
            manifest_expires_at_unix_ms: 0,
            member_authorized_until_unix_ms: 0,
            manifest_expires_mono_ms: None,
            member_authorized_until_mono_ms: None,
            manifest_renewal_pending: false,
            manifest_hard_expired_emitted: false,
            grants: BTreeMap::new(),
            expired_grants_emitted: BTreeMap::new(),
            connected_since_mono_ms: None,
            last_activity_mono_ms: now_mono_ms,
            pending_interactive_requests: 0,
            urgent_wakeup_pending: false,
            checkins_total: 0,
            connected_ms_total: 0,
            round_counter: 0,
        };
        sched.load_persisted_state();
        sched
    }

    fn load_persisted_state(&mut self) {
        let Some(path) = self.state_path.as_deref() else {
            return;
        };
        let Ok(raw) = read_private_bytes(path, 64 * 1024) else {
            return;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return;
        };
        self.last_sync_unix_ms = val
            .get("last_sync_unix_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        self.next_version_check_unix_ms = val
            .get("next_version_check_unix_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let ep = val
            .get("local_sync_policy_epoch")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if ep > self.local_sync_policy_epoch {
            self.local_sync_policy_epoch = ep;
        }
        self.consecutive_failures = val
            .get("consecutive_failures")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
    }

    fn persist_state(&self) {
        let Some(path) = self.state_path.as_deref() else {
            return;
        };
        let state = serde_json::json!({
            "version": 1,
            "last_sync_unix_ms": self.last_sync_unix_ms,
            "next_version_check_unix_ms": self.next_version_check_unix_ms,
            "local_sync_policy_epoch": self.local_sync_policy_epoch,
            "consecutive_failures": self.consecutive_failures,
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&state) {
            if let Err(err) = write_private(path, &bytes) {
                log::warn!(
                    "failed to persist control-sync-state {}: {:?}",
                    path.display(),
                    err
                );
            }
        }
    }

    pub fn mode(&self) -> ControlSyncMode {
        self.mode
    }

    pub fn connection_state(&self) -> ControlConnectionState {
        self.conn_state
    }

    pub fn is_dormant(&self) -> bool {
        self.conn_state == ControlConnectionState::Dormant
    }

    pub fn apply_policy_update(&mut self, update: SchedulerPolicyUpdate, now_mono_ms: u64) {
        if update.sync_policy_epoch >= self.local_sync_policy_epoch {
            self.local_sync_policy_epoch = update.sync_policy_epoch.max(1);
        }
        if update.sync_min_interval_secs > 0 {
            self.sync_min_secs = update.sync_min_interval_secs;
        }
        if update.sync_max_interval_secs >= self.sync_min_secs && update.sync_max_interval_secs > 0
        {
            self.sync_max_secs = update.sync_max_interval_secs;
        } else if self.sync_max_secs < self.sync_min_secs {
            self.sync_max_secs = self.sync_min_secs;
        }
        if update.idle_disconnect_grace_secs > 0 {
            self.idle_disconnect_grace_secs = update.idle_disconnect_grace_secs;
        }
        let next_mode = if update.ondemand_control_effective {
            ControlSyncMode::OnDemand
        } else {
            ControlSyncMode::Persistent
        };
        if self.mode != next_mode {
            self.mode = next_mode;
            if next_mode == ControlSyncMode::Persistent
                && self.conn_state == ControlConnectionState::Dormant
            {
                self.urgent_wakeup_pending = true;
            }
        }
        self.last_activity_mono_ms = now_mono_ms;
        self.persist_state();
    }

    /// Updates manifest validity metadata from a verified `SignedNetworkManifest`
    /// and anchors its monotonic hard deadline so wall-clock rollbacks cannot
    /// defer expiration. Never resets half-life renewal timer on restart or
    /// identical envelope!
    #[allow(clippy::too_many_arguments)]
    pub fn on_verified_manifest_window(
        &mut self,
        revision: u64,
        issuance_seq: u64,
        issued_at_unix_ms: i64,
        expires_at_unix_ms: i64,
        member_authorized_until_unix_ms: i64,
        now_unix_ms: i64,
        now_mono_ms: u64,
    ) {
        let advanced = (revision > self.manifest_revision
            || (revision == self.manifest_revision && issuance_seq > self.manifest_issuance_seq))
            && expires_at_unix_ms > self.manifest_expires_at_unix_ms;
        let first_load = self.manifest_expires_at_unix_ms == 0;
        if first_load
            || revision > self.manifest_revision
            || (revision == self.manifest_revision && issuance_seq > self.manifest_issuance_seq)
        {
            let prev_manifest_exp = self.manifest_expires_at_unix_ms;
            let prev_member_exp = self.member_authorized_until_unix_ms;
            let prev_manifest_mono = self.manifest_expires_mono_ms;
            let prev_member_mono = self.member_authorized_until_mono_ms;

            self.manifest_revision = revision;
            self.manifest_issuance_seq = issuance_seq;
            self.manifest_issued_at_unix_ms = issued_at_unix_ms;
            self.manifest_expires_at_unix_ms = expires_at_unix_ms;
            self.member_authorized_until_unix_ms = member_authorized_until_unix_ms;
            self.manifest_expires_mono_ms = update_anchored_mono_deadline(
                prev_manifest_exp,
                prev_manifest_mono,
                expires_at_unix_ms,
                now_unix_ms,
                now_mono_ms,
            );
            self.member_authorized_until_mono_ms = update_anchored_mono_deadline(
                prev_member_exp,
                prev_member_mono,
                member_authorized_until_unix_ms,
                now_unix_ms,
                now_mono_ms,
            );
            // Only clear expired-emitted flag if the effective hard deadline
            // actually moved forward or we have not yet expired under the new window.
            let still_expired = self.is_manifest_expired_now(now_unix_ms, now_mono_ms);
            if !still_expired {
                self.manifest_hard_expired_emitted = false;
            }
        }
        if advanced {
            // Only an actual expiry-advancing renewal clears renewal pending!
            self.manifest_renewal_pending = false;
            self.consecutive_failures = 0;
            self.next_retry_at_unix_ms = None;
            self.last_final_attempt_unix_ms = None;
        }
    }

    pub fn is_gateway_grant_stale_expired(
        &self,
        gateway_id: &str,
        hard_expire_unix_ms: i64,
    ) -> bool {
        hard_expire_unix_ms > 0
            && self
                .expired_grants_emitted
                .get(gateway_id)
                .is_some_and(|&expired_exp| hard_expire_unix_ms <= expired_exp)
    }

    pub fn update_gateway_grants(
        &mut self,
        grants: Vec<GrantScheduleEntry>,
        now_unix_ms: i64,
        now_mono_ms: u64,
    ) {
        let prev = std::mem::take(&mut self.grants);
        for g in grants {
            // Never resurrect a stale grant that already naturally expired
            // (e.g. if re-delivered after a wall-clock rollback); only a
            // genuinely renewed grant with strictly later hard_expire_unix_ms
            // clears the expired marker and enters the active grant schedule.
            if let Some(&expired_exp) = self.expired_grants_emitted.get(&g.gateway_id) {
                if g.hard_expire_unix_ms > 0 && g.hard_expire_unix_ms <= expired_exp {
                    continue;
                }
                self.expired_grants_emitted.remove(&g.gateway_id);
            }
            // If the exact same gateway grant deadline is re-installed (e.g. after
            // wall-clock rollback), keep the earlier monotonic anchor so a rollback
            // can never extend an already-accepted grant's lifetime.
            let hard_expire_mono_ms = match prev.get(&g.gateway_id) {
                Some(old) if old.entry.hard_expire_unix_ms == g.hard_expire_unix_ms => {
                    old.hard_expire_mono_ms
                }
                _ => anchor_mono_deadline(g.hard_expire_unix_ms, now_unix_ms, now_mono_ms),
            };
            self.grants.insert(
                g.gateway_id.clone(),
                AnchoredGrantSchedule {
                    entry: g,
                    hard_expire_mono_ms,
                },
            );
        }
    }

    pub fn on_control_connected(&mut self, now_unix_ms: i64, now_mono_ms: u64) {
        self.conn_state = ControlConnectionState::Connected;
        if self.connected_since_mono_ms.is_none() {
            self.connected_since_mono_ms = Some(now_mono_ms);
        }
        self.last_activity_mono_ms = now_mono_ms;
        self.urgent_wakeup_pending = false;
        self.checkins_total = self.checkins_total.saturating_add(1);
        let _ = now_unix_ms;
    }

    /// Called after a Check-in completes.
    /// `manifest_expiry_advanced` MUST be true ONLY if the Check-in obtained a
    /// verified manifest with strictly higher `issuance_seq` AND strictly later
    /// `expires_at_unix_ms` (returning the same old envelope or `NO_CHANGE` in
    /// the half-life window MUST pass `false`!).
    pub fn on_checkin_completed(
        &mut self,
        now_unix_ms: i64,
        now_mono_ms: u64,
        manifest_expiry_advanced: bool,
    ) {
        self.last_sync_unix_ms = now_unix_ms;
        self.last_activity_mono_ms = now_mono_ms;
        self.urgent_wakeup_pending = false;

        let in_half_life = self.is_in_manifest_half_life_window(now_unix_ms);
        if in_half_life && !manifest_expiry_advanced {
            // Same old envelope or NO_CHANGE during half-life renewal window:
            // keep renewal pending, DO NOT reset renewal timer, DO NOT spin-dial;
            // schedule bounded retry via checkin_retry_timer!
            self.manifest_renewal_pending = true;
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.schedule_retry_after_failure(now_unix_ms);
        } else {
            self.manifest_renewal_pending = false;
            self.consecutive_failures = 0;
            self.next_retry_at_unix_ms = None;
            self.last_final_attempt_unix_ms = None;
            let interval_ms = self.compute_jittered_check_interval_ms();
            self.next_version_check_unix_ms = now_unix_ms + interval_ms;
        }
        self.persist_state();
    }

    pub fn on_control_attempt_failed(&mut self, now_unix_ms: i64, now_mono_ms: u64) {
        self.flush_connected_duration(now_mono_ms);
        self.conn_state = ControlConnectionState::Reconnecting;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.schedule_retry_after_failure(now_unix_ms);
        self.persist_state();
    }

    pub fn on_control_disconnected(&mut self, now_mono_ms: u64) {
        if self.conn_state == ControlConnectionState::Connected {
            self.flush_connected_duration(now_mono_ms);
            self.conn_state = ControlConnectionState::Reconnecting;
        }
    }

    pub fn request_urgent_wakeup(&mut self, now_mono_ms: u64) {
        self.urgent_wakeup_pending = true;
        self.last_activity_mono_ms = now_mono_ms;
    }

    /// Transitions `Dormant -> Reconnecting` once the Control worker starts a
    /// wakeup dial so in-flight handshake/registration packets are not spammed
    /// on subsequent wakeup signals before `on_control_connected` runs.
    pub fn begin_wakeup_dial(&mut self, now_mono_ms: u64) {
        if self.conn_state == ControlConnectionState::Dormant {
            self.conn_state = ControlConnectionState::Reconnecting;
        }
        self.last_activity_mono_ms = now_mono_ms;
    }

    pub fn on_interactive_request(&mut self, now_mono_ms: u64) -> InteractiveDispatch {
        self.pending_interactive_requests = self.pending_interactive_requests.saturating_add(1);
        self.last_activity_mono_ms = now_mono_ms;
        if self.conn_state == ControlConnectionState::Connected {
            InteractiveDispatch::ReuseActiveConnection
        } else {
            self.urgent_wakeup_pending = true;
            InteractiveDispatch::WakeAndQueue
        }
    }

    pub fn on_interactive_request_done(&mut self, now_mono_ms: u64) {
        self.pending_interactive_requests = self.pending_interactive_requests.saturating_sub(1);
        self.last_activity_mono_ms = now_mono_ms;
    }

    pub fn touch_activity(&mut self, now_mono_ms: u64) {
        self.last_activity_mono_ms = now_mono_ms;
    }

    /// Returns whether any active Gateway grant is within 1h of soft_refresh
    /// (so an active Check-in should coalesce a `RefreshGatewayGrantRequest`).
    pub fn should_coalesce_grant_refresh(&self, now_unix_ms: i64) -> bool {
        self.grants.values().any(|g| {
            g.entry.soft_refresh_after_unix_ms > 0
                && now_unix_ms + GRANT_COALESCE_WINDOW_MS >= g.entry.soft_refresh_after_unix_ms
        })
    }

    /// Atomically checks if the client may transition `Connected -> Dormant`.
    /// Refuses Dormant if:
    /// - mode != OnDemand
    /// - not currently Connected
    /// - any peer is still in `CONTROL` punch coordinator mode (`!all_peers_autonomous`)
    /// - no active Gateway grant is installed (`self.grants.is_empty()`, e.g. right after
    ///   Control restarts while Gateways are still reconnecting — entering Dormant would
    ///   strand the client without any Gateway grant or Gateway wakeup path)
    /// - no verified NetworkManifest has been installed yet (`self.manifest_revision == 0`,
    ///   e.g. a node booting into a fresh network moments before its peer finishes first
    ///   registration — entering Dormant would strand the node with an empty peer table
    ///   until the next 6-12h check-in)
    /// - any interactive request or urgent wakeup is pending
    /// - idle grace period (`idle_disconnect_grace_secs`) has not elapsed
    pub fn try_enter_dormant(
        &mut self,
        now_mono_ms: u64,
        all_peers_autonomous: bool,
    ) -> bool {
        if self.mode != ControlSyncMode::OnDemand
            || self.conn_state != ControlConnectionState::Connected
            || !all_peers_autonomous
            || self.grants.is_empty()
            || self.manifest_revision == 0
            || self.pending_interactive_requests > 0
            || self.urgent_wakeup_pending
        {
            return false;
        }
        let grace_ms = u64::from(self.idle_disconnect_grace_secs) * 1_000;
        if now_mono_ms.saturating_sub(self.last_activity_mono_ms) < grace_ms {
            return false;
        }
        self.flush_connected_duration(now_mono_ms);
        self.conn_state = ControlConnectionState::Dormant;
        true
    }

    pub fn has_active_gateway_grants(&self) -> bool {
        !self.grants.is_empty()
    }

    pub fn has_verified_manifest(&self) -> bool {
        self.manifest_revision > 0
    }

    /// Independent Timer A (`hard_deadline_timer`): enforces exact credential
    /// hard deadlines completely decoupled from `checkin_retry_timer` backoff,
    /// firing when EITHER wall clock OR anchored monotonic clock reaches expiry
    /// so wall-clock rollbacks can never extend credential lifetime!
    pub fn check_gateway_hard_deadlines(
        &mut self,
        now_unix_ms: i64,
        now_mono_ms: u64,
    ) -> Vec<ExpiredGatewayTicket> {
        let mut expired_gws = Vec::new();
        for (gw_id, grant) in &self.grants {
            let wall_expired = grant.entry.hard_expire_unix_ms > 0
                && now_unix_ms >= grant.entry.hard_expire_unix_ms;
            let mono_expired = grant
                .hard_expire_mono_ms
                .is_some_and(|mono_dl| now_mono_ms >= mono_dl);
            if wall_expired || mono_expired {
                let already = self
                    .expired_grants_emitted
                    .get(gw_id)
                    .is_some_and(|exp| *exp == grant.entry.hard_expire_unix_ms);
                if !already {
                    expired_gws.push(ExpiredGatewayTicket {
                        gateway_id: gw_id.clone(),
                        hard_expire_unix_ms: grant.entry.hard_expire_unix_ms,
                    });
                }
            }
        }
        if !expired_gws.is_empty() {
            for item in &expired_gws {
                // Record the expired deadline so stale re-installation cannot
                // resurrect it, AND remove the retired grant from active
                // scheduling/status reporting immediately.
                let entry = self
                    .expired_grants_emitted
                    .entry(item.gateway_id.clone())
                    .or_insert(0);
                if item.hard_expire_unix_ms > *entry {
                    *entry = item.hard_expire_unix_ms;
                }
                self.grants.remove(&item.gateway_id);
            }
        }
        expired_gws
    }

    pub fn check_manifest_hard_deadline(
        &mut self,
        now_unix_ms: i64,
        now_mono_ms: u64,
    ) -> Option<ExpiredManifestWindow> {
        if self.is_manifest_expired_now(now_unix_ms, now_mono_ms)
            && !self.manifest_hard_expired_emitted
        {
            self.manifest_hard_expired_emitted = true;
            return Some(ExpiredManifestWindow {
                revision: self.manifest_revision,
                issuance_seq: self.manifest_issuance_seq,
                hard_deadline_unix_ms: self.manifest_hard_deadline_ms().unwrap_or(0),
            });
        }
        None
    }

    #[cfg(test)]
    pub fn check_hard_deadlines(
        &mut self,
        now_unix_ms: i64,
        now_mono_ms: u64,
    ) -> Vec<HardDeadlineEvent> {
        let mut events = Vec::new();
        let expired_gws = self.check_gateway_hard_deadlines(now_unix_ms, now_mono_ms);
        if !expired_gws.is_empty() {
            events.push(HardDeadlineEvent::GatewayTicketsExpired(expired_gws));
        }
        if let Some(expired_manifest) = self.check_manifest_hard_deadline(now_unix_ms, now_mono_ms)
        {
            events.push(HardDeadlineEvent::ManifestHardDeadlineReached(
                expired_manifest,
            ));
        }
        events
    }

    fn is_manifest_expired_now(&self, now_unix_ms: i64, now_mono_ms: u64) -> bool {
        let manifest_wall_expired =
            self.manifest_expires_at_unix_ms > 0 && now_unix_ms >= self.manifest_expires_at_unix_ms;
        let member_wall_expired = self.member_authorized_until_unix_ms > 0
            && now_unix_ms >= self.member_authorized_until_unix_ms;
        let manifest_mono_expired = self
            .manifest_expires_mono_ms
            .is_some_and(|mono_dl| now_mono_ms >= mono_dl);
        let member_mono_expired = self
            .member_authorized_until_mono_ms
            .is_some_and(|mono_dl| now_mono_ms >= mono_dl);
        manifest_wall_expired
            || member_wall_expired
            || manifest_mono_expired
            || member_mono_expired
    }

    /// Re-verifies under lock whether a previously emitted `ExpiredManifestWindow`
    /// is still expired (not superseded by a concurrent renewal that advanced
    /// `(revision, issuance_seq)` and extended the hard deadline).
    pub fn is_manifest_deadline_still_expired(
        &self,
        expired: &ExpiredManifestWindow,
        now_unix_ms: i64,
        now_mono_ms: u64,
    ) -> bool {
        if !self.is_manifest_expired_now(now_unix_ms, now_mono_ms) {
            return false;
        }
        let current_hard = self.manifest_hard_deadline_ms().unwrap_or(0);
        (self.manifest_revision, self.manifest_issuance_seq)
            <= (expired.revision, expired.issuance_seq)
            || (expired.hard_deadline_unix_ms > 0 && current_hard <= expired.hard_deadline_unix_ms)
    }

    /// Independent Timer B (`checkin_retry_timer`): returns the next scheduled
    /// Check-in timestamp in unix ms (or `now_unix_ms` if due immediately).
    pub fn next_checkin_at_unix_ms(&self, now_unix_ms: i64) -> i64 {
        if self.urgent_wakeup_pending || self.pending_interactive_requests > 0 {
            return now_unix_ms;
        }
        if self.mode == ControlSyncMode::Persistent
            && self.conn_state != ControlConnectionState::Connected
        {
            return self.next_retry_at_unix_ms.unwrap_or(now_unix_ms);
        }
        if let Some(retry_at) = self.next_retry_at_unix_ms {
            return retry_at;
        }

        let mut earliest = if self.next_version_check_unix_ms > 0 {
            self.next_version_check_unix_ms
        } else {
            now_unix_ms
        };
        if let Some(half_life) = self.manifest_half_life_unix_ms() {
            if half_life < earliest {
                earliest = half_life;
            }
        }
        for grant in self.grants.values() {
            if grant.entry.soft_refresh_after_unix_ms > 0
                && grant.entry.hard_expire_unix_ms > now_unix_ms
                && grant.entry.soft_refresh_after_unix_ms < earliest
            {
                earliest = grant.entry.soft_refresh_after_unix_ms;
            }
        }
        earliest
    }

    pub fn is_checkin_due(&self, now_unix_ms: i64) -> bool {
        if self.conn_state == ControlConnectionState::Connected {
            return false;
        }
        now_unix_ms >= self.next_checkin_at_unix_ms(now_unix_ms)
    }

    pub fn earliest_deadline_summary(&self) -> Option<EarliestDeadlineSummary> {
        let mut best: Option<EarliestDeadlineSummary> = None;
        let mut consider = |ts: i64, src: HardDeadlineSource, impact: HardDeadlineImpact| {
            if ts <= 0 {
                return;
            }
            if best
                .as_ref()
                .is_none_or(|cur| ts < cur.earliest_hard_deadline_unix_ms)
            {
                best = Some(EarliestDeadlineSummary {
                    earliest_hard_deadline_unix_ms: ts,
                    earliest_hard_deadline_source: src,
                    earliest_hard_deadline_impact: impact,
                });
            }
        };
        consider(
            self.manifest_expires_at_unix_ms,
            HardDeadlineSource::NetworkManifest,
            HardDeadlineImpact::FullDataPlane,
        );
        consider(
            self.member_authorized_until_unix_ms,
            HardDeadlineSource::MemberAuthorization,
            HardDeadlineImpact::FullDataPlane,
        );
        for g in self.grants.values() {
            consider(
                g.entry.hard_expire_unix_ms,
                HardDeadlineSource::GatewayTicket,
                HardDeadlineImpact::RelayOnly,
            );
        }
        best
    }

    pub fn status_snapshot(&self, now_unix_ms: i64, now_mono_ms: u64) -> ControlSyncStatusSnapshot {
        let live_connected = self
            .connected_since_mono_ms
            .map_or(0, |s| now_mono_ms.saturating_sub(s));
        let earliest_gw = self
            .grants
            .values()
            .filter(|g| g.entry.hard_expire_unix_ms > 0)
            .map(|g| g.entry.hard_expire_unix_ms)
            .min()
            .unwrap_or(0);
        let summary = self.earliest_deadline_summary();
        ControlSyncStatusSnapshot {
            control_sync_mode: match self.mode {
                ControlSyncMode::Persistent => "persistent",
                ControlSyncMode::OnDemand => "on_demand",
            },
            control_connection_state: match self.conn_state {
                ControlConnectionState::Connected => "connected",
                ControlConnectionState::Dormant => "dormant",
                ControlConnectionState::Reconnecting => "reconnecting",
            },
            last_control_sync_unix_ms: self.last_sync_unix_ms,
            next_control_sync_unix_ms: self.next_checkin_at_unix_ms(now_unix_ms),
            control_checkins_total: self.checkins_total,
            control_connected_ms_total: self.connected_ms_total.saturating_add(live_connected),
            local_sync_policy_epoch: self.local_sync_policy_epoch,
            manifest_expires_at_unix_ms: self.manifest_expires_at_unix_ms,
            member_authorized_until_unix_ms: self.member_authorized_until_unix_ms,
            earliest_gateway_ticket_hard_expire_unix_ms: earliest_gw,
            earliest_hard_deadline_unix_ms: summary
                .as_ref()
                .map_or(0, |s| s.earliest_hard_deadline_unix_ms),
            earliest_hard_deadline_source: summary
                .as_ref()
                .map(|s| s.earliest_hard_deadline_source),
            earliest_hard_deadline_impact: summary
                .as_ref()
                .map(|s| s.earliest_hard_deadline_impact),
        }
    }

    fn manifest_hard_deadline_ms(&self) -> Option<i64> {
        let mut best: Option<i64> = None;
        for ts in [
            self.manifest_expires_at_unix_ms,
            self.member_authorized_until_unix_ms,
        ] {
            if ts > 0 {
                best = Some(best.map_or(ts, |cur| cur.min(ts)));
            }
        }
        best
    }

    fn manifest_half_life_unix_ms(&self) -> Option<i64> {
        if self.manifest_issued_at_unix_ms <= 0
            || self.manifest_expires_at_unix_ms <= self.manifest_issued_at_unix_ms
        {
            return None;
        }
        Some(
            self.manifest_issued_at_unix_ms
                + (self.manifest_expires_at_unix_ms - self.manifest_issued_at_unix_ms) / 2,
        )
    }

    fn is_in_manifest_half_life_window(&self, now_unix_ms: i64) -> bool {
        self.manifest_half_life_unix_ms()
            .is_some_and(|half| now_unix_ms >= half)
    }

    fn flush_connected_duration(&mut self, now_mono_ms: u64) {
        if let Some(start) = self.connected_since_mono_ms.take() {
            self.connected_ms_total = self
                .connected_ms_total
                .saturating_add(now_mono_ms.saturating_sub(start));
        }
    }

    fn compute_jittered_check_interval_ms(&mut self) -> i64 {
        let min_s = u64::from(self.sync_min_secs.max(1));
        let max_s = u64::from(self.sync_max_secs.max(self.sync_min_secs).max(1));
        if max_s <= min_s {
            return (min_s as i64) * 1_000;
        }
        self.round_counter = self.round_counter.wrapping_add(1);
        // Deterministic well-distributed mixing of device seed + round counter
        // so both production and unit simulations spread load evenly across [min_s, max_s].
        let mixed = self
            .device_phase_seed
            .wrapping_add(self.round_counter.wrapping_mul(0x9e3779b97f4a7c15))
            .rotate_left(17)
            .wrapping_mul(0xbf58476d1ce4e5b9);
        let span = max_s - min_s + 1;
        let chosen_s = min_s + (mixed % span);
        (chosen_s as i64) * 1_000
    }

    fn schedule_retry_after_failure(&mut self, now_unix_ms: i64) {
        let step_idx = ((self.consecutive_failures.saturating_sub(1)) as usize)
            .min(BACKOFF_STEPS_SECS.len() - 1);
        let backoff_ms = BACKOFF_STEPS_SECS[step_idx] * 1_000;

        // Apply RENEWAL_RPC_MARGIN = 15s tightening strictly before the earliest
        // active (not-yet-expired) hard deadline so backoff NEVER crosses it!
        let active_hard = self.earliest_unexpired_hard_deadline_ms(now_unix_ms);
        let wait_ms = if let Some(hard_ms) = active_hard {
            let latest_retry_at = hard_ms - RENEWAL_RPC_MARGIN_MS;
            let rem_to_margin = latest_retry_at - now_unix_ms;
            if rem_to_margin > 0 {
                if rem_to_margin < 2 * backoff_ms {
                    rem_to_margin.min((rem_to_margin / 4).max(MIN_TIGHTENED_RETRY_MS))
                } else {
                    backoff_ms
                }
            } else {
                // Inside the final 15s margin before hard deadline:
                let rem_hard = hard_ms - now_unix_ms;
                let can_try_once = rem_hard > MIN_TIGHTENED_RETRY_MS
                    && self
                        .last_final_attempt_unix_ms
                        .is_none_or(|last| now_unix_ms - last >= MIN_TIGHTENED_RETRY_MS);
                if can_try_once {
                    self.last_final_attempt_unix_ms = Some(now_unix_ms);
                    MIN_TIGHTENED_RETRY_MS.min((rem_hard - 1_000).max(1_000))
                } else {
                    // Let independent hard_deadline_timer enforce R == 0; next
                    // recovery check occurs after hard deadline at normal backoff.
                    backoff_ms
                }
            }
        } else {
            backoff_ms
        };
        self.next_retry_at_unix_ms = Some(now_unix_ms + wait_ms);
    }

    fn earliest_unexpired_hard_deadline_ms(&self, now_unix_ms: i64) -> Option<i64> {
        let mut best: Option<i64> = None;
        let mut consider = |ts: i64| {
            if ts > now_unix_ms {
                best = Some(best.map_or(ts, |cur| cur.min(ts)));
            }
        };
        consider(self.manifest_expires_at_unix_ms);
        consider(self.member_authorized_until_unix_ms);
        for g in self.grants.values() {
            consider(g.entry.hard_expire_unix_ms);
        }
        best
    }
}

pub fn default_sync_state_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join("control-sync-state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY_MS: i64 = 86_400_000;
    const HOUR_MS: i64 = 3_600_000;
    const SEC_MS: i64 = 1_000;

    #[test]
    fn fifteen_day_simulation_steady_state_checkins_restarts_and_short_ticket() {
        let tmp = std::env::temp_dir().join(format!(
            "sdl-p4-sched-sim-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        let state_file = default_sync_state_path(&tmp);

        let t0: i64 = 1_760_000_000_000;
        let clock = FakeSyncClock::new(t0);
        let mut sched = ControlSyncScheduler::new(Some(state_file.clone()), "dev-sim-1", 0);
        sched.apply_policy_update(
            SchedulerPolicyUpdate {
                ondemand_control_effective: true,
                sync_policy_epoch: 2,
                sync_min_interval_secs: DEFAULT_SYNC_MIN_SECS, // 6h
                sync_max_interval_secs: DEFAULT_SYNC_MAX_SECS, // 12h
                idle_disconnect_grace_secs: 5,
            },
            clock.now_mono_ms(),
        );

        let mut rev = 1u64;
        let mut seq = 1u64;
        let mut m_issued = t0;
        let mut m_expires = t0 + 7 * DAY_MS;
        let member_until = t0 + 30 * DAY_MS;
        sched.on_verified_manifest_window(
            rev,
            seq,
            m_issued,
            m_expires,
            member_until,
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );
        sched.update_gateway_grants(
            vec![GrantScheduleEntry {
                gateway_id: "gw-1".into(),
                soft_refresh_after_unix_ms: t0 + 36 * HOUR_MS,
                hard_expire_unix_ms: t0 + 72 * HOUR_MS,
            }],
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );
        sched.on_control_connected(clock.now_unix_ms(), clock.now_mono_ms());
        sched.on_checkin_completed(clock.now_unix_ms(), clock.now_mono_ms(), true);
        clock.advance_secs(5);
        assert!(sched.try_enter_dormant(clock.now_mono_ms(), true));

        let mut total_checkins = 0u64;
        let mut renewals = 0u64;
        let mut grant_refreshes = 0u64;
        let end_time = t0 + 15 * DAY_MS;
        let mut restart_done = false;

        // Simulate 15 full days in 1-minute steps (>2 complete 7-day manifest windows!).
        while clock.now_unix_ms() < end_time {
            clock.advance_secs(60);
            let now_ms = clock.now_unix_ms();
            let mono_ms = clock.now_mono_ms();

            // Simulate a process restart on Day 2 (must NOT reset half-life renewal timer!).
            if !restart_done && now_ms >= t0 + 2 * DAY_MS {
                restart_done = true;
                sched = ControlSyncScheduler::new(Some(state_file.clone()), "dev-sim-1", mono_ms);
                sched.apply_policy_update(
                    SchedulerPolicyUpdate {
                        ondemand_control_effective: true,
                        sync_policy_epoch: 2,
                        sync_min_interval_secs: DEFAULT_SYNC_MIN_SECS,
                        sync_max_interval_secs: DEFAULT_SYNC_MAX_SECS,
                        idle_disconnect_grace_secs: 5,
                    },
                    mono_ms,
                );
                sched.on_verified_manifest_window(
                    rev,
                    seq,
                    m_issued,
                    m_expires,
                    member_until,
                    now_ms,
                    mono_ms,
                );
                sched.update_gateway_grants(
                    vec![GrantScheduleEntry {
                        gateway_id: "gw-1".into(),
                        soft_refresh_after_unix_ms: t0 + 36 * HOUR_MS,
                        hard_expire_unix_ms: t0 + 72 * HOUR_MS,
                    }],
                    now_ms,
                    mono_ms,
                );
                // Enter dormant directly after offline cold start.
                sched.conn_state = ControlConnectionState::Dormant;
            }

            // Hard deadlines must NEVER fire during healthy 15-day run!
            assert!(
                sched.check_hard_deadlines(now_ms, mono_ms).is_empty(),
                "no credential should expire during healthy 15-day simulation"
            );

            if sched.is_checkin_due(now_ms) {
                total_checkins += 1;
                sched.on_control_connected(now_ms, mono_ms);
                let mut advanced = false;
                if now_ms >= m_issued + (m_expires - m_issued) / 2 {
                    seq += 1;
                    m_issued = now_ms;
                    m_expires = now_ms + 7 * DAY_MS;
                    sched.on_verified_manifest_window(
                        rev,
                        seq,
                        m_issued,
                        m_expires,
                        member_until,
                        now_ms,
                        mono_ms,
                    );
                    renewals += 1;
                    advanced = true;
                }
                if sched.should_coalesce_grant_refresh(now_ms) {
                    grant_refreshes += 1;
                    // Switch to a 24h short ticket on Day 10 to prove independent early preemption.
                    let ttl = if now_ms >= t0 + 10 * DAY_MS {
                        24 * HOUR_MS
                    } else {
                        72 * HOUR_MS
                    };
                    sched.update_gateway_grants(
                        vec![GrantScheduleEntry {
                            gateway_id: "gw-1".into(),
                            soft_refresh_after_unix_ms: now_ms + ttl / 2,
                            hard_expire_unix_ms: now_ms + ttl,
                        }],
                        now_ms,
                        mono_ms,
                    );
                }
                sched.on_checkin_completed(now_ms, mono_ms, advanced);
                clock.advance_secs(5);
                assert!(sched.try_enter_dormant(clock.now_mono_ms(), true));
            }
            let _ = &mut rev;
        }

        let per_day = (total_checkins as f64) / 15.0;
        assert!(
            (2.0..=4.0).contains(&per_day),
            "expected steady-state 2-4 check-ins/day across 15 days, got {:.2}/day (total={})",
            per_day,
            total_checkins
        );
        assert!(
            renewals >= 4,
            "expected >= 4 half-life renewals across 15 days (every ~3.5d), got {}",
            renewals
        );
        assert!(grant_refreshes >= 6);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn same_envelope_or_no_change_in_half_life_keeps_renewal_pending_with_bounded_retry() {
        let t0: i64 = 1_760_000_000_000;
        let mut sched = ControlSyncScheduler::new(None, "dev-same-env", 0);
        sched.apply_policy_update(
            SchedulerPolicyUpdate {
                ondemand_control_effective: true,
                sync_policy_epoch: 1,
                sync_min_interval_secs: DEFAULT_SYNC_MIN_SECS,
                sync_max_interval_secs: DEFAULT_SYNC_MAX_SECS,
                idle_disconnect_grace_secs: 5,
            },
            0,
        );
        sched.on_verified_manifest_window(
            1,
            1,
            t0,
            t0 + 7 * DAY_MS,
            t0 + 30 * DAY_MS,
            t0,
            0,
        );

        // Arrive at half-life (3.5 days). Check-in returns SAME old envelope -> manifest_expiry_advanced=false.
        let half = t0 + (7 * DAY_MS) / 2;
        sched.on_control_connected(half, 100);
        sched.on_checkin_completed(half, 100, false);
        assert!(sched.manifest_renewal_pending);
        let next = sched.next_checkin_at_unix_ms(half);
        // Must NOT immediately spin (wait >= 30s) AND must NOT push out 6-12h!
        assert_eq!(next - half, 30 * SEC_MS);

        // Second same-envelope response backs off to 60s.
        sched.on_checkin_completed(next, 30_100, false);
        assert!(sched.manifest_renewal_pending);
        assert_eq!(sched.next_checkin_at_unix_ms(next) - next, 60 * SEC_MS);

        // Real renewed envelope arrives (seq=2, expires advanced) -> clears pending & schedules 6-12h.
        sched.on_verified_manifest_window(
            1,
            2,
            next,
            next + 7 * DAY_MS,
            t0 + 30 * DAY_MS,
            next,
            30_200,
        );
        sched.on_checkin_completed(next, 30_200, true);
        assert!(!sched.manifest_renewal_pending);
        let normal_next = sched.next_checkin_at_unix_ms(next) - next;
        assert!(normal_next >= 6 * HOUR_MS && normal_next <= 12 * HOUR_MS);
    }

    #[test]
    fn near_expiry_r_20s_and_r_10s_never_crosses_hard_deadline_and_hard_timer_fires_at_zero() {
        let t0: i64 = 1_760_000_000_000;
        let hard = t0 + 100 * SEC_MS;
        let mut sched = ControlSyncScheduler::new(None, "dev-near-exp", 0);
        sched.on_verified_manifest_window(1, 1, t0, hard, hard + DAY_MS, t0, 0);

        // Drive consecutive_failures high so raw backoff >= 30s (e.g., 120s).
        sched.on_control_attempt_failed(t0, 0);
        sched.on_control_attempt_failed(t0 + 1_000, 1_000);
        sched.on_control_attempt_failed(t0 + 2_000, 2_000);

        // At R = 20s (hard - 20s): latest_retry_at = hard - 15s -> rem_to_margin = 5s.
        // Backoff MUST tighten to 5s (<= rem_to_margin), NEVER 30s!
        let t_r20 = hard - 20 * SEC_MS;
        sched.on_control_attempt_failed(t_r20, 80_000);
        let retry_at = sched.next_checkin_at_unix_ms(t_r20);
        assert_eq!(retry_at - t_r20, 5 * SEC_MS);
        assert!(retry_at <= hard - RENEWAL_RPC_MARGIN_MS);

        // At R = 10s (inside 15s margin): allows one bounded final try, then
        // independent hard_deadline_timer enforces exact expiry at R == 0!
        let t_r10 = hard - 10 * SEC_MS;
        sched.on_control_attempt_failed(t_r10, 90_000);
        assert!(sched.check_hard_deadlines(hard - 1, 99_999).is_empty());
        assert_eq!(
            sched.check_hard_deadlines(hard, 100_000),
            vec![HardDeadlineEvent::ManifestHardDeadlineReached(
                ExpiredManifestWindow {
                    revision: 1,
                    issuance_seq: 1,
                    hard_deadline_unix_ms: hard,
                }
            )]
        );
    }

    #[test]
    fn hard_deadlines_fire_on_monotonic_clock_despite_wall_clock_rollback() {
        let t0: i64 = 1_760_000_000_000;
        let clock = FakeSyncClock::new(t0);
        let mut sched = ControlSyncScheduler::new(None, "dev-rollback", clock.now_mono_ms());

        let gw1_exp = t0 + 30 * SEC_MS;
        let manifest_exp = t0 + 60 * SEC_MS;
        let gw2_exp = t0 + 120 * SEC_MS;

        sched.on_verified_manifest_window(
            1,
            1,
            t0,
            manifest_exp,
            t0 + DAY_MS,
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );
        sched.update_gateway_grants(
            vec![
                GrantScheduleEntry {
                    gateway_id: "gw-1".into(),
                    soft_refresh_after_unix_ms: t0 + 15 * SEC_MS,
                    hard_expire_unix_ms: gw1_exp,
                },
                GrantScheduleEntry {
                    gateway_id: "gw-2".into(),
                    soft_refresh_after_unix_ms: t0 + 60 * SEC_MS,
                    hard_expire_unix_ms: gw2_exp,
                },
            ],
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );

        // Roll wall clock BACK by 1 hour while monotonic clock keeps ticking forward.
        clock.rollback_wall_clock_ms(HOUR_MS);
        assert!(clock.now_unix_ms() < t0);

        // Re-installing the exact same gw-2 grant after wall rollback MUST NOT extend its monotonic anchor!
        sched.update_gateway_grants(
            vec![
                GrantScheduleEntry {
                    gateway_id: "gw-1".into(),
                    soft_refresh_after_unix_ms: t0 + 15 * SEC_MS,
                    hard_expire_unix_ms: gw1_exp,
                },
                GrantScheduleEntry {
                    gateway_id: "gw-2".into(),
                    soft_refresh_after_unix_ms: t0 + 60 * SEC_MS,
                    hard_expire_unix_ms: gw2_exp,
                },
            ],
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );

        // Advance 29s: nothing expired yet.
        clock.advance_secs(29);
        assert!(sched
            .check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms())
            .is_empty());

        // Advance 1s (mono = 30s): wall clock is STILL ~59m30s behind gw1_exp,
        // yet gw-1 MUST expire strictly via monotonic deadline while gw-2 & manifest remain valid!
        clock.advance_secs(1);
        assert!(clock.now_unix_ms() < gw1_exp);
        assert_eq!(
            sched.check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms()),
            vec![HardDeadlineEvent::GatewayTicketsExpired(vec![
                ExpiredGatewayTicket {
                    gateway_id: "gw-1".into(),
                    hard_expire_unix_ms: gw1_exp,
                }
            ])]
        );

        // Advance 30s (mono = 60s): wall clock is STILL ~59m behind manifest_exp,
        // yet Manifest hard deadline MUST fire strictly via monotonic deadline!
        clock.advance_secs(30);
        assert!(clock.now_unix_ms() < manifest_exp);
        assert_eq!(
            sched.check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms()),
            vec![HardDeadlineEvent::ManifestHardDeadlineReached(
                ExpiredManifestWindow {
                    revision: 1,
                    issuance_seq: 1,
                    hard_deadline_unix_ms: manifest_exp,
                }
            )]
        );

        // Advance 60s (mono = 120s): gw-2's preserved monotonic anchor fires despite rollback & re-install!
        clock.advance_secs(60);
        assert!(clock.now_unix_ms() < gw2_exp);
        assert_eq!(
            sched.check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms()),
            vec![HardDeadlineEvent::GatewayTicketsExpired(vec![
                ExpiredGatewayTicket {
                    gateway_id: "gw-2".into(),
                    hard_expire_unix_ms: gw2_exp,
                }
            ])]
        );
    }

    #[test]
    fn sleep_vs_interactive_request_race_is_atomic() {
        let mut sched = ControlSyncScheduler::new(None, "dev-race", 0);
        sched.apply_policy_update(
            SchedulerPolicyUpdate {
                ondemand_control_effective: true,
                sync_policy_epoch: 1,
                sync_min_interval_secs: DEFAULT_SYNC_MIN_SECS,
                sync_max_interval_secs: DEFAULT_SYNC_MAX_SECS,
                idle_disconnect_grace_secs: 5,
            },
            0,
        );
        sched.on_control_connected(1_760_000_000_000, 0);

        // Guard: refuse Dormant when no active Gateway grant is installed yet.
        assert!(!sched.try_enter_dormant(10_000, true));
        sched.update_gateway_grants(
            vec![GrantScheduleEntry {
                gateway_id: "gw-1".into(),
                hard_expire_unix_ms: 1_760_000_000_000 + 24 * 3_600_000,
                soft_refresh_after_unix_ms: 1_760_000_000_000 + 12 * 3_600_000,
            }],
            1_760_000_000_000,
            0,
        );
        // Guard: refuse Dormant until at least one verified NetworkManifest (rev >= 1) is installed.
        assert!(!sched.try_enter_dormant(10_000, true));
        sched.on_verified_manifest_window(
            1,
            1,
            1_760_000_000_000,
            1_760_000_000_000 + 7 * 86_400_000,
            1_760_000_000_000 + 7 * 86_400_000,
            1_760_000_000_000,
            0,
        );

        // Case 1: Request arrives right BEFORE Dormant transition -> cancels sleep & reuses active conn!
        assert_eq!(
            sched.on_interactive_request(4_900),
            InteractiveDispatch::ReuseActiveConnection
        );
        assert!(!sched.try_enter_dormant(5_100, true));
        sched.on_interactive_request_done(5_200);

        // After 5s of true silence -> transitions atomically to Dormant.
        assert!(!sched.try_enter_dormant(9_900, true));
        assert!(sched.try_enter_dormant(10_200, true));
        assert!(sched.is_dormant());

        // Case 2: Request arrives AFTER Dormant transition -> NEVER reuses old conn; wakes & queues!
        assert_eq!(
            sched.on_interactive_request(10_201),
            InteractiveDispatch::WakeAndQueue
        );
        assert!(sched.is_checkin_due(1_760_000_010_201));

        // Double guard: refuse Dormant if any peer is still in CONTROL punch mode.
        sched.on_interactive_request_done(10_250);
        sched.on_control_connected(1_760_000_010_300, 10_300);
        assert!(!sched.try_enter_dormant(20_000, false));
        assert!(sched.try_enter_dormant(20_000, true));
    }

    #[test]
    fn proactive_rekey_trigger_respects_min_5m_or_10_percent() {
        // 100s session -> 10% = 10s lead -> trigger at t + 90s.
        assert_eq!(proactive_rekey_trigger_ms(1_000, 101_000), 91_000);
        // 7-day session -> capped at 5 min (300_000 ms) before hard deadline.
        let t0 = 1_760_000_000_000;
        let hard = t0 + 7 * DAY_MS;
        assert_eq!(
            proactive_rekey_trigger_ms(t0, hard),
            hard - PROACTIVE_REKEY_MAX_LEAD_MS
        );
    }

    #[test]
    fn manifest_revision_bump_without_member_extension_preserves_member_monotonic_deadline() {
        let t0: i64 = 1_760_000_000_000;
        let clock = FakeSyncClock::new(t0);
        let mut sched = ControlSyncScheduler::new(None, "dev-member-mono", clock.now_mono_ms());

        let member_exp = t0 + 60 * SEC_MS;
        let manifest_exp = t0 + 7 * DAY_MS;

        // Initial rev=1: member expires in 60s, manifest expires in 7 days.
        sched.on_verified_manifest_window(
            1,
            1,
            t0,
            manifest_exp,
            member_exp,
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );

        // Roll wall clock BACK by 1 hour.
        clock.rollback_wall_clock_ms(HOUR_MS);
        clock.advance_secs(10); // mono = 10s

        // Receive rev=2 (e.g. device rename): manifest expires later, but member_exp is UNCHANGED!
        sched.on_verified_manifest_window(
            2,
            2,
            t0 + 10 * SEC_MS,
            manifest_exp + HOUR_MS,
            member_exp,
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );

        // Advance another 49s (mono = 59s): still 1s before original member_exp mono anchor.
        clock.advance_secs(49);
        assert!(sched
            .check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms())
            .is_empty());

        // Advance 1s (mono = 60s): wall clock is STILL ~59m behind member_exp,
        // yet member_exp MUST fire strictly at mono=60s (NOT extended by rev=2!).
        clock.advance_secs(1);
        assert!(clock.now_unix_ms() < member_exp);
        assert_eq!(
            sched.check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms()),
            vec![HardDeadlineEvent::ManifestHardDeadlineReached(
                ExpiredManifestWindow {
                    revision: 2,
                    issuance_seq: 2,
                    hard_deadline_unix_ms: member_exp,
                }
            )]
        );
    }

    #[test]
    fn manifest_hard_deadline_event_skips_cleanup_after_concurrent_renewal() {
        let t0: i64 = 1_760_000_000_000;
        let clock = FakeSyncClock::new(t0);
        let mut sched = ControlSyncScheduler::new(None, "dev-man-race", clock.now_mono_ms());

        let exp1 = t0 + 60 * SEC_MS;
        sched.on_verified_manifest_window(
            1,
            1,
            t0,
            exp1,
            t0 + 30 * DAY_MS,
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );

        // Advance to expiry: scheduler emits ExpiredManifestWindow for (rev=1, seq=1).
        clock.advance_secs(60);
        let events = sched.check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms());
        let expired = match events.as_slice() {
            [HardDeadlineEvent::ManifestHardDeadlineReached(w)] => w.clone(),
            other => panic!("expected manifest expiry event, got {other:?}"),
        };
        assert!(sched.is_manifest_deadline_still_expired(
            &expired,
            clock.now_unix_ms(),
            clock.now_mono_ms()
        ));

        // Before worker executes cleanup, concurrent renewal applies (rev=1, seq=2, exp2=now+7d).
        let now_ms = clock.now_unix_ms();
        sched.on_verified_manifest_window(
            1,
            2,
            now_ms,
            now_ms + 7 * DAY_MS,
            t0 + 30 * DAY_MS,
            now_ms,
            clock.now_mono_ms(),
        );

        // Re-check under lock MUST report false so stale expiry event does NOT wipe data plane!
        assert!(!sched.is_manifest_deadline_still_expired(
            &expired,
            clock.now_unix_ms(),
            clock.now_mono_ms()
        ));
    }

    #[test]
    fn clearing_gateway_grants_removes_stale_deadlines_and_checkins() {
        let t0: i64 = 1_760_000_000_000;
        let mut sched = ControlSyncScheduler::new(None, "dev-clear-gw", 0);
        sched.apply_policy_update(
            SchedulerPolicyUpdate {
                ondemand_control_effective: true,
                sync_policy_epoch: 1,
                sync_min_interval_secs: DEFAULT_SYNC_MIN_SECS,
                sync_max_interval_secs: DEFAULT_SYNC_MAX_SECS,
                idle_disconnect_grace_secs: 5,
            },
            0,
        );
        sched.on_verified_manifest_window(1, 1, t0, t0 + 7 * DAY_MS, t0 + 30 * DAY_MS, t0, 0);
        sched.update_gateway_grants(
            vec![GrantScheduleEntry {
                gateway_id: "gw-short".into(),
                soft_refresh_after_unix_ms: t0 + 60 * SEC_MS,
                hard_expire_unix_ms: t0 + 120 * SEC_MS,
            }],
            t0,
            0,
        );
        sched.on_control_connected(t0, 0);
        sched.on_checkin_completed(t0, 0, true);
        assert_eq!(
            sched
                .earliest_deadline_summary()
                .unwrap()
                .earliest_hard_deadline_source,
            HardDeadlineSource::GatewayTicket
        );
        assert!(sched.should_coalesce_grant_refresh(t0));
        assert_eq!(sched.next_checkin_at_unix_ms(t0), t0 + 60 * SEC_MS);

        // Explicitly clear gateway grants -> scheduler must drop stale gateway deadlines immediately!
        sched.update_gateway_grants(Vec::new(), t0, 10);
        assert_eq!(
            sched
                .earliest_deadline_summary()
                .unwrap()
                .earliest_hard_deadline_source,
            HardDeadlineSource::NetworkManifest
        );
        assert!(!sched.should_coalesce_grant_refresh(t0));
        assert!(sched.next_checkin_at_unix_ms(t0) >= t0 + 6 * HOUR_MS);
    }

    #[test]
    fn natural_gateway_expiry_removes_from_active_schedule_and_blocks_stale_reinstall() {
        let t0: i64 = 1_760_000_000_000;
        let clock = FakeSyncClock::new(t0);
        let mut sched = ControlSyncScheduler::new(None, "dev-nat-exp", clock.now_mono_ms());

        let gw1_exp = t0 + 30 * SEC_MS;
        let gw2_exp = t0 + 10 * HOUR_MS;
        sched.on_verified_manifest_window(
            1,
            1,
            t0,
            t0 + 7 * DAY_MS,
            t0 + 30 * DAY_MS,
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );
        sched.update_gateway_grants(
            vec![
                GrantScheduleEntry {
                    gateway_id: "gw-1".into(),
                    soft_refresh_after_unix_ms: t0 + 15 * SEC_MS,
                    hard_expire_unix_ms: gw1_exp,
                },
                GrantScheduleEntry {
                    gateway_id: "gw-2".into(),
                    soft_refresh_after_unix_ms: t0 + 5 * HOUR_MS,
                    hard_expire_unix_ms: gw2_exp,
                },
            ],
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );
        assert_eq!(
            sched
                .earliest_deadline_summary()
                .unwrap()
                .earliest_hard_deadline_unix_ms,
            gw1_exp
        );
        assert!(sched.should_coalesce_grant_refresh(t0));

        // Advance to gw-1 expiry: gw-1 is emitted and removed from active schedule!
        clock.advance_secs(30);
        assert_eq!(
            sched.check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms()),
            vec![HardDeadlineEvent::GatewayTicketsExpired(vec![
                ExpiredGatewayTicket {
                    gateway_id: "gw-1".into(),
                    hard_expire_unix_ms: gw1_exp,
                }
            ])]
        );

        // Active status & refresh coalescing MUST immediately reflect only unexpired gw-2!
        let snap = sched.status_snapshot(clock.now_unix_ms(), clock.now_mono_ms());
        assert_eq!(snap.earliest_gateway_ticket_hard_expire_unix_ms, gw2_exp);
        assert_eq!(snap.earliest_hard_deadline_unix_ms, gw2_exp);
        assert!(!sched.should_coalesce_grant_refresh(clock.now_unix_ms()));

        // Re-delivering the exact same stale expired gw-1 (even after wall-clock rollback)
        // MUST NOT resurrect gw-1 into active scheduling or status!
        clock.rollback_wall_clock_ms(HOUR_MS);
        sched.update_gateway_grants(
            vec![
                GrantScheduleEntry {
                    gateway_id: "gw-1".into(),
                    soft_refresh_after_unix_ms: t0 + 15 * SEC_MS,
                    hard_expire_unix_ms: gw1_exp,
                },
                GrantScheduleEntry {
                    gateway_id: "gw-2".into(),
                    soft_refresh_after_unix_ms: t0 + 5 * HOUR_MS,
                    hard_expire_unix_ms: gw2_exp,
                },
            ],
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );
        let snap_after_stale = sched.status_snapshot(clock.now_unix_ms(), clock.now_mono_ms());
        assert_eq!(
            snap_after_stale.earliest_gateway_ticket_hard_expire_unix_ms,
            gw2_exp
        );
        assert!(sched
            .check_hard_deadlines(clock.now_unix_ms(), clock.now_mono_ms())
            .is_empty());

        // Installing a genuinely renewed gw-1 with later expiry IS accepted cleanly.
        let gw1_renewed = t0 + 12 * HOUR_MS;
        sched.update_gateway_grants(
            vec![
                GrantScheduleEntry {
                    gateway_id: "gw-1".into(),
                    soft_refresh_after_unix_ms: t0 + 6 * HOUR_MS,
                    hard_expire_unix_ms: gw1_renewed,
                },
                GrantScheduleEntry {
                    gateway_id: "gw-2".into(),
                    soft_refresh_after_unix_ms: t0 + 5 * HOUR_MS,
                    hard_expire_unix_ms: gw2_exp,
                },
            ],
            clock.now_unix_ms(),
            clock.now_mono_ms(),
        );
        assert_eq!(sched.grants.len(), 2);
        assert_eq!(
            sched
                .status_snapshot(clock.now_unix_ms(), clock.now_mono_ms())
                .earliest_gateway_ticket_hard_expire_unix_ms,
            gw2_exp
        );
    }
}
