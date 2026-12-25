//! Phase 3 end-to-end encrypted autonomous punch coordination (`P3-03`) and
//! Control-authoritative per-pair scheduling (`AuthoritativePunchSchedule`).
//!
//! Security & convergence invariants (see `sdl-design/roadmap/phase-3-rendezvous.md` §3):
//! 1. Only Control (`RegistrationResponse` / `PushDeviceList`) may mutate
//!    `AuthoritativePunchSchedule`, ordered monotonically by
//!    `(punch_policy_epoch, session_schedule_seq)`.
//! 2. Peer `PeerPunchAnswer` / `PeerPunchCancel` messages carry NO authoritative
//!    epoch; a peer rollback/control-online hint ONLY cancels the current
//!    in-flight session and pauses autonomous retries for `PEER_ROLLBACK_HINT_PAUSE`
//!    (30 s), NEVER poisoning the node's authoritative Control schedule.
//! 3. Receiving Control `PunchStart(peer)` ALWAYS cancels any in-flight autonomous
//!    session for `peer` (emitting `PeerPunchCancel(control_superseded)`) BEFORE
//!    executing `PunchStart`, guaranteeing a single client NEVER runs two punch
//!    tasks concurrently for the same peer.
//! 4. All `PeerPunchOffer` / `PeerPunchAnswer` / `PeerPunchCancel` messages travel
//!    in `Protocol::Control` (sub-protocols 12/13/14) strictly AFTER `decrypt_by_route`
//!    (i.e. `BusinessAuthorized` sessions only).

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use protobuf::{EnumOrUnknown, Message};

use crate::data_plane::use_channel_type::UseChannelType;
use crate::nat::punch::{NatInfo, NatType, PunchModel};
use crate::proto::message::{
    ChannelMode, DeviceInfo, PeerPunchAnswer, PeerPunchCancel, PeerPunchOffer, PunchCoordinatorMode,
    PunchEndpoint, PunchNatModel, PunchNatType,
};

pub const CAPABILITY_PEER_PUNCH_COORD_V1: &str = "peer_punch_coord_v1";

pub const DEFAULT_CANDIDATE_TTL_MS: u32 = 10_000;
pub const MIN_CANDIDATE_TTL_MS: u32 = 1_000;
pub const MAX_CANDIDATE_TTL_MS: u32 = 15_000;
pub const MAX_OFFER_ENDPOINTS: usize = 8;
pub const MAX_PUBLIC_PORT_RANGE: u32 = 64;

pub const OFFER_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(600);
pub const OFFER_MAX_RETRANSMITS: u32 = 2;
pub const PUNCHING_TIMEOUT: Duration = Duration::from_secs(5);
pub const COOLDOWN_SCHEDULE: [Duration; 3] = [
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
pub const FORCED_RELAY_COOLDOWN: Duration = Duration::from_secs(60);
pub const PEER_ROLLBACK_HINT_PAUSE: Duration = Duration::from_secs(30);
pub const RENDEZVOUS_FALLBACK_NO_REPLY_AFTER: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritativePunchSchedule {
    pub has_control_update: bool,
    pub punch_policy_epoch: u64,
    pub session_schedule_seq: u64,
    pub default_mode: PunchCoordinatorMode,
    pub per_peer_mode: HashMap<Ipv4Addr, PunchCoordinatorMode>,
    /// True once Control has explicitly rolled back to CONTROL (either transitioned
    /// `PEER -> CONTROL` or delivered `CONTROL` at `punch_policy_epoch >= 2`).
    /// Prevents an offline client from silently re-enabling autonomous punch after
    /// an admin rollback.
    pub explicitly_rolled_back: bool,
}

impl Default for AuthoritativePunchSchedule {
    fn default() -> Self {
        Self {
            has_control_update: false,
            punch_policy_epoch: 0,
            session_schedule_seq: 0,
            default_mode: PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL,
            per_peer_mode: HashMap::new(),
            explicitly_rolled_back: false,
        }
    }
}

#[derive(Clone, Debug)]
pub enum OutboundAutonomousPunch {
    Offer {
        dst_vip: Ipv4Addr,
        payload: Vec<u8>,
        bypass_ingress_hint: bool,
    },
    Answer {
        dst_vip: Ipv4Addr,
        payload: Vec<u8>,
    },
    Cancel {
        dst_vip: Ipv4Addr,
        payload: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
pub struct AutonomousPunchSubmit {
    pub peer_vip: Ipv4Addr,
    pub session_id: u64,
    pub ownership_token: u64,
    pub peer_nat: NatInfo,
}

#[derive(Default, Debug)]
pub struct AutonomousPunchActions {
    pub outbound: Vec<OutboundAutonomousPunch>,
    pub submit_punch: Vec<AutonomousPunchSubmit>,
    pub cancel_worker_sessions: Vec<(Ipv4Addr, u64)>,
    pub rendezvous_fallback_peers: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug)]
enum PeerPunchState {
    Idle,
    Offering {
        session_id: u64,
        attempt: u32,
        started_at: Instant,
        last_sent_at: Instant,
        retransmit_count: u32,
        offer_payload: Vec<u8>,
        rendezvous_fallback_triggered: bool,
        force_reannounce: bool,
    },
    Punching {
        session_id: u64,
        deadline: Instant,
        candidate_expires_at: Instant,
        peer_candidate_revision: u64,
        cached_answer_payload: Option<Vec<u8>>,
    },
    Cooldown {
        until: Instant,
    },
}

#[derive(Clone, Debug)]
struct PeerPunchSlot {
    state: PeerPunchState,
    consecutive_failures: u32,
}

impl Default for PeerPunchSlot {
    fn default() -> Self {
        Self {
            state: PeerPunchState::Idle,
            consecutive_failures: 0,
        }
    }
}

struct Inner {
    schedule: AuthoritativePunchSchedule,
    peers: HashMap<Ipv4Addr, PeerPunchSlot>,
    /// Monotonic per-peer ownership token. Every autonomous `submit_punch` action
    /// captures the token minted when its `Punching` state was entered; Control
    /// takeover (`on_control_punch_start`), rollback (`apply_control_schedule`),
    /// cancellation, or timeout bumps this token so any stale autonomous action
    /// queued after takeover is rejected atomically at enqueue time.
    ownership_tokens: HashMap<Ipv4Addr, u64>,
    /// Session-local temporary pause triggered by peer rollback/control-online hints.
    /// NEVER mutates `schedule`.
    peer_hint_pause_until: HashMap<Ipv4Addr, Instant>,
    last_local_candidate_revision: u64,
}

pub struct AutonomousPunchManager {
    inner: Mutex<Inner>,
    next_session_id: AtomicU64,
    next_ownership_token: AtomicU64,
}

impl AutonomousPunchManager {
    pub fn new() -> Self {
        let seed = (crate::handle::now_time() as u64).max(1) << 16;
        Self {
            inner: Mutex::new(Inner {
                schedule: AuthoritativePunchSchedule::default(),
                peers: HashMap::new(),
                ownership_tokens: HashMap::new(),
                peer_hint_pause_until: HashMap::new(),
                last_local_candidate_revision: 0,
            }),
            next_session_id: AtomicU64::new(seed),
            next_ownership_token: AtomicU64::new(1),
        }
    }

    fn alloc_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn bump_ownership_token(&self, guard: &mut Inner, peer_vip: Ipv4Addr) -> u64 {
        let token = self.next_ownership_token.fetch_add(1, Ordering::AcqRel);
        guard.ownership_tokens.insert(peer_vip, token);
        token
    }

    /// Returns `true` iff `token` is still the current ownership token for `peer_vip`
    /// AND `peer_vip` is still in `Punching` for `session_id` (i.e. neither Control
    /// takeover, rollback, nor a newer session has superseded this action).
    pub fn is_autonomous_token_valid(&self, peer_vip: Ipv4Addr, session_id: u64, token: u64) -> bool {
        let guard = self.inner.lock();
        if guard.ownership_tokens.get(&peer_vip).copied() != Some(token) {
            return false;
        }
        guard.peers.get(&peer_vip).is_some_and(|slot| {
            matches!(
                slot.state,
                PeerPunchState::Punching {
                    session_id: active_sid,
                    ..
                } if active_sid == session_id
            )
        })
    }

    pub fn schedule_snapshot(&self) -> AuthoritativePunchSchedule {
        self.inner.lock().schedule.clone()
    }

    pub fn is_peer_hint_paused(&self, peer_vip: Ipv4Addr, now: Instant) -> bool {
        self.inner
            .lock()
            .peer_hint_pause_until
            .get(&peer_vip)
            .is_some_and(|&until| now < until)
    }

    pub fn has_in_flight_session(&self, peer_vip: Ipv4Addr) -> bool {
        self.inner.lock().peers.get(&peer_vip).is_some_and(|slot| {
            matches!(
                slot.state,
                PeerPunchState::Offering { .. } | PeerPunchState::Punching { .. }
            )
        })
    }

    /// Applies an authoritative schedule update from Control (`RegistrationResponse`
    /// with `is_registration = true`, or `PushDeviceList` with `is_registration = false`).
    ///
    /// Returns `(outbound_cancels, cancelled_worker_peers)` for any peers that
    /// transition out of `PEER` mode so callers both notify the peer and abort any
    /// queued/in-flight autonomous punch worker task.
    /// Client-side double guard for Phase 4 Dormant mode: returns true ONLY if
    /// default coordinator is PEER and NO peer in the authoritative schedule is
    /// assigned to CONTROL.
    pub fn all_peers_autonomous(&self) -> bool {
        let guard = self.inner.lock();
        guard.schedule.default_mode == PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
            && !guard
                .schedule
                .per_peer_mode
                .values()
                .any(|&mode| mode != PunchCoordinatorMode::PUNCH_COORDINATOR_PEER)
    }

    pub fn apply_control_schedule(
        &self,
        is_registration: bool,
        incoming_epoch: u64,
        incoming_seq: u64,
        default_mode: PunchCoordinatorMode,
        devices: &[DeviceInfo],
    ) -> (Vec<OutboundAutonomousPunch>, Vec<Ipv4Addr>) {
        let mut guard = self.inner.lock();
        if incoming_epoch == 0 {
            // Legacy Control that does not populate Phase 3 fields: stay in CONTROL
            // without corrupting a previously learned newer epoch.
            if guard.schedule.punch_policy_epoch > 0 {
                return (Vec::new(), Vec::new());
            }
            guard.schedule.has_control_update = true;
            guard.schedule.default_mode = PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL;
            guard.schedule.per_peer_mode.clear();
            let all_peers: Vec<Ipv4Addr> = guard.ownership_tokens.keys().copied().collect();
            for vip in all_peers {
                self.bump_ownership_token(&mut guard, vip);
            }
            return cancel_all_in_flight_locked(&mut guard.peers, "coordinator_rollback");
        }

        if incoming_epoch < guard.schedule.punch_policy_epoch {
            return (Vec::new(), Vec::new());
        }
        if incoming_epoch == guard.schedule.punch_policy_epoch
            && !is_registration
            && incoming_seq <= guard.schedule.session_schedule_seq
        {
            return (Vec::new(), Vec::new());
        }

        let effective_default = match default_mode {
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER => {
                PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
            }
            _ => PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL,
        };
        let was_peer_default =
            guard.schedule.default_mode == PunchCoordinatorMode::PUNCH_COORDINATOR_PEER;
        let rolled_back = effective_default == PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL
            && (was_peer_default
                || guard.schedule.explicitly_rolled_back
                || incoming_epoch >= 2);

        let mut next_per_peer = HashMap::with_capacity(devices.len());
        for dev in devices {
            let vip = Ipv4Addr::from(dev.virtual_ip);
            let mode = match dev.punch_coordinator.enum_value_or_default() {
                PunchCoordinatorMode::PUNCH_COORDINATOR_PEER => {
                    PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
                }
                _ => PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL,
            };
            next_per_peer.insert(vip, mode);
        }

        guard.schedule.has_control_update = true;
        guard.schedule.punch_policy_epoch = incoming_epoch;
        guard.schedule.session_schedule_seq = incoming_seq;
        guard.schedule.default_mode = effective_default;
        guard.schedule.per_peer_mode = next_per_peer;
        guard.schedule.explicitly_rolled_back =
            if effective_default == PunchCoordinatorMode::PUNCH_COORDINATOR_PEER {
                false
            } else {
                rolled_back
            };

        // Clear temporary peer rollback hints for peers now authoritatively in PEER mode.
        let schedule_default = guard.schedule.default_mode;
        let per_peer = guard.schedule.per_peer_mode.clone();
        guard.peer_hint_pause_until.retain(|vip, _| {
            let mode = per_peer.get(vip).copied().unwrap_or(schedule_default);
            mode != PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
        });

        // Deterministically cancel any in-flight autonomous session whose peer is
        // now scheduled by CONTROL, and invalidate any pending ownership tokens.
        let mut cancels = Vec::new();
        let mut cancelled_peers = Vec::new();
        let peer_ips: Vec<Ipv4Addr> = guard
            .peers
            .keys()
            .chain(guard.ownership_tokens.keys())
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        for vip in peer_ips {
            let peer_mode = guard
                .schedule
                .per_peer_mode
                .get(&vip)
                .copied()
                .unwrap_or(guard.schedule.default_mode);
            if peer_mode != PunchCoordinatorMode::PUNCH_COORDINATOR_PEER {
                self.bump_ownership_token(&mut guard, vip);
                if let Some(cancel) =
                    cancel_peer_in_flight_locked(&mut guard.peers, vip, "coordinator_rollback")
                {
                    cancels.push(cancel);
                    cancelled_peers.push(vip);
                }
            }
        }
        (cancels, cancelled_peers)
    }

    /// Computes effective coordinator mode for `peer_vip` following §3.3 cases A–D.
    pub fn effective_mode_for_peer(
        &self,
        peer_vip: Ipv4Addr,
        control_online: bool,
        peer_has_business_session: bool,
        peer_supports_punch_coord: bool,
    ) -> PunchCoordinatorMode {
        let guard = self.inner.lock();
        effective_mode_locked(
            &guard.schedule,
            peer_vip,
            control_online,
            peer_has_business_session,
            peer_supports_punch_coord,
        )
    }

    /// Called immediately on receipt of Control `PunchStart(peer_vip)` BEFORE
    /// executing `PunchStart`. Cancels any local in-flight autonomous session for
    /// `peer_vip` and invalidates any previously issued autonomous ownership token
    /// so a late pre-takeover action cannot overwrite Control's task.
    pub fn on_control_punch_start(&self, peer_vip: Ipv4Addr) -> Option<OutboundAutonomousPunch> {
        let mut guard = self.inner.lock();
        self.bump_ownership_token(&mut guard, peer_vip);
        cancel_peer_in_flight_locked(&mut guard.peers, peer_vip, "control_superseded")
    }

    /// Clears backoff cooldowns and abandons stale in-flight Offering/Punching
    /// sessions when local `candidate_revision` advances so the node immediately
    /// re-announces its newest candidate set, while preserving any active peer
    /// rollback hint pause.
    pub fn on_local_candidate_revision_changed(&self, new_revision: u64, now: Instant) -> bool {
        let mut guard = self.inner.lock();
        if new_revision == 0 || new_revision <= guard.last_local_candidate_revision {
            return false;
        }
        guard.last_local_candidate_revision = new_revision;
        let paused: HashMap<Ipv4Addr, Instant> = guard.peer_hint_pause_until.clone();
        let mut bumped_peers = Vec::new();
        for (&vip, slot) in guard.peers.iter_mut() {
            if paused.get(&vip).is_some_and(|&until| now < until) {
                continue;
            }
            slot.consecutive_failures = 0;
            if matches!(
                slot.state,
                PeerPunchState::Offering { .. }
                    | PeerPunchState::Cooldown { .. }
                    | PeerPunchState::Punching { .. }
            ) {
                slot.state = PeerPunchState::Idle;
                bumped_peers.push(vip);
            }
        }
        for vip in bumped_peers {
            self.bump_ownership_token(&mut guard, vip);
        }
        true
    }

    /// Initiates a `PeerPunchOffer` to `peer_vip` if allowed by mode, channel policy,
    /// hint pause, cooldown, and candidate availability.
    #[allow(clippy::too_many_arguments)]
    pub fn maybe_initiate_offer(
        &self,
        peer_vip: Ipv4Addr,
        control_online: bool,
        peer_has_business_session: bool,
        peer_supports_punch_coord: bool,
        local_channel_type: UseChannelType,
        peer_channel_mode: Option<ChannelMode>,
        local_nat: &NatInfo,
        candidate_revision: u64,
        now_ms: i64,
        now: Instant,
    ) -> Option<OutboundAutonomousPunch> {
        self.maybe_initiate_offer_with_options(
            peer_vip,
            control_online,
            peer_has_business_session,
            peer_supports_punch_coord,
            local_channel_type,
            peer_channel_mode,
            local_nat,
            candidate_revision,
            now_ms,
            now,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn maybe_initiate_offer_with_options(
        &self,
        peer_vip: Ipv4Addr,
        control_online: bool,
        peer_has_business_session: bool,
        peer_supports_punch_coord: bool,
        local_channel_type: UseChannelType,
        peer_channel_mode: Option<ChannelMode>,
        local_nat: &NatInfo,
        candidate_revision: u64,
        now_ms: i64,
        now: Instant,
        force_reannounce: bool,
    ) -> Option<OutboundAutonomousPunch> {
        if local_channel_type.is_only_relay()
            || peer_channel_mode == Some(ChannelMode::CHANNEL_MODE_RELAY)
            || !peer_has_business_session
        {
            return None;
        }
        let mut guard = self.inner.lock();
        let mode = effective_mode_locked(
            &guard.schedule,
            peer_vip,
            control_online,
            peer_has_business_session,
            peer_supports_punch_coord,
        );
        if mode != PunchCoordinatorMode::PUNCH_COORDINATOR_PEER {
            return None;
        }
        if guard
            .peer_hint_pause_until
            .get(&peer_vip)
            .is_some_and(|&until| now < until)
        {
            return None;
        }
        let slot = guard.peers.entry(peer_vip).or_default();
        match slot.state {
            PeerPunchState::Idle => {}
            PeerPunchState::Cooldown { until } if now >= until => {
                slot.state = PeerPunchState::Idle;
            }
            _ => return None,
        }
        let session_id = self.alloc_session_id();
        let offer = build_peer_punch_offer(
            session_id,
            1,
            local_nat,
            local_channel_type,
            candidate_revision,
            now_ms,
        )?;
        let payload = offer.write_to_bytes().ok()?;
        slot.state = PeerPunchState::Offering {
            session_id,
            attempt: 1,
            started_at: now,
            last_sent_at: now,
            retransmit_count: 0,
            offer_payload: payload.clone(),
            rendezvous_fallback_triggered: false,
            force_reannounce,
        };
        Some(OutboundAutonomousPunch::Offer {
            dst_vip: peer_vip,
            payload,
            bypass_ingress_hint: false,
        })
    }

    /// Handles an authenticated, decrypted `PeerPunchOffer` from `peer_vip`.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_offer(
        &self,
        self_device_id: &str,
        self_vip: Ipv4Addr,
        peer_device_id: &str,
        peer_vip: Ipv4Addr,
        payload: &[u8],
        control_online: bool,
        peer_has_business_session: bool,
        peer_supports_punch_coord: bool,
        local_channel_type: UseChannelType,
        peer_channel_mode: Option<ChannelMode>,
        local_nat: &NatInfo,
        local_candidate_revision: u64,
        now: Instant,
    ) -> AutonomousPunchActions {
        let mut actions = AutonomousPunchActions::default();
        let Ok(offer) = PeerPunchOffer::parse_from_bytes(payload) else {
            return actions;
        };
        if offer.session_id == 0 {
            return actions;
        }
        if local_channel_type.is_only_relay()
            || peer_channel_mode == Some(ChannelMode::CHANNEL_MODE_RELAY)
            || offer.preferred_channel_mode.enum_value_or_default()
                == ChannelMode::CHANNEL_MODE_RELAY
        {
            if let Some(pkt) = build_reject_answer(peer_vip, offer.session_id, offer.attempt, "forced_relay") {
                actions.outbound.push(pkt);
            }
            return actions;
        }

        let mut guard = self.inner.lock();
        let mode = effective_mode_locked(
            &guard.schedule,
            peer_vip,
            control_online,
            peer_has_business_session,
            peer_supports_punch_coord,
        );
        if mode != PunchCoordinatorMode::PUNCH_COORDINATOR_PEER {
            let reason = if control_online && !guard.schedule.explicitly_rolled_back {
                "coordinator_control_online"
            } else {
                "coordinator_rollback"
            };
            if let Some(pkt) = build_reject_answer(peer_vip, offer.session_id, offer.attempt, reason) {
                actions.outbound.push(pkt);
            }
            return actions;
        }

        if guard
            .peer_hint_pause_until
            .get(&peer_vip)
            .is_some_and(|&until| now < until)
        {
            if let Some(pkt) = build_reject_answer(peer_vip, offer.session_id, offer.attempt, "cooldown") {
                actions.outbound.push(pkt);
            }
            return actions;
        }

        let Some(peer_nat) = parse_nat_info_from_endpoints(
            &offer.public_udp_endpoints,
            &offer.local_udp_endpoints,
            offer.public_port_range,
            offer.nat_type.enum_value_or_default(),
            offer.punch_model.enum_value_or_default(),
        ) else {
            if let Some(pkt) =
                build_reject_answer(peer_vip, offer.session_id, offer.attempt, "no_candidates")
            {
                actions.outbound.push(pkt);
            }
            return actions;
        };

        let ttl_ms = clamp_candidate_ttl_ms(offer.candidate_ttl_ms);
        let candidate_expires_at = now + Duration::from_millis(u64::from(ttl_ms));

        let slot = guard.peers.entry(peer_vip).or_default();
        match &slot.state {
            PeerPunchState::Offering { .. } => {
                // Simultaneous glare tie-breaker: lexicographically smaller
                // (device_id, virtual_ip) wins as Initiator.
                if is_glare_winner(self_device_id, self_vip, peer_device_id, peer_vip) {
                    // Winner keeps its own outbound session_id and waits for loser's Answer.
                    return actions;
                }
                // Loser abandons its own outbound offer and adopts winner's session_id.
            }
            PeerPunchState::Punching {
                session_id: active_sid,
                peer_candidate_revision,
                cached_answer_payload,
                ..
            } => {
                if *active_sid == offer.session_id {
                    // Idempotent retransmit reply without duplicating PunchCoordinator work.
                    if let Some(cached) = cached_answer_payload {
                        actions.outbound.push(OutboundAutonomousPunch::Answer {
                            dst_vip: peer_vip,
                            payload: cached.clone(),
                        });
                    }
                    return actions;
                }
                if offer.candidate_revision <= *peer_candidate_revision {
                    if let Some(pkt) =
                        build_reject_answer(peer_vip, offer.session_id, offer.attempt, "busy")
                    {
                        actions.outbound.push(pkt);
                    }
                    return actions;
                }
                // Higher candidate_revision: refresh candidates once.
            }
            PeerPunchState::Idle | PeerPunchState::Cooldown { .. } => {}
        }

        let Some(answer) = build_accept_answer(
            offer.session_id,
            offer.attempt,
            local_nat,
            local_channel_type,
            local_candidate_revision,
        ) else {
            if let Some(pkt) =
                build_reject_answer(peer_vip, offer.session_id, offer.attempt, "no_candidates")
            {
                actions.outbound.push(pkt);
            }
            return actions;
        };
        let Ok(answer_payload) = answer.write_to_bytes() else {
            return actions;
        };

        slot.state = PeerPunchState::Punching {
            session_id: offer.session_id,
            deadline: now + PUNCHING_TIMEOUT,
            candidate_expires_at,
            peer_candidate_revision: offer.candidate_revision,
            cached_answer_payload: Some(answer_payload.clone()),
        };
        let ownership_token = self.bump_ownership_token(&mut guard, peer_vip);
        actions.outbound.push(OutboundAutonomousPunch::Answer {
            dst_vip: peer_vip,
            payload: answer_payload,
        });
        actions.submit_punch.push(AutonomousPunchSubmit {
            peer_vip,
            session_id: offer.session_id,
            ownership_token,
            peer_nat,
        });
        actions
    }

    /// Handles an authenticated, decrypted `PeerPunchAnswer` from `peer_vip`.
    pub fn handle_answer(
        &self,
        peer_vip: Ipv4Addr,
        payload: &[u8],
        local_channel_type: UseChannelType,
        now: Instant,
    ) -> AutonomousPunchActions {
        let mut actions = AutonomousPunchActions::default();
        let Ok(answer) = PeerPunchAnswer::parse_from_bytes(payload) else {
            return actions;
        };
        if answer.session_id == 0 {
            return actions;
        }
        let mut guard = self.inner.lock();

        // Always verify `session_id` matches the peer's current in-flight session
        // BEFORE honoring any rollback/control-online hint or pausing retries, so
        // late answers from an older session cannot interrupt a newer session.
        let matches_active = guard.peers.get(&peer_vip).is_some_and(|slot| {
            matches!(
                slot.state,
                PeerPunchState::Offering { session_id, .. }
                    | PeerPunchState::Punching { session_id, .. }
                    if session_id == answer.session_id
            )
        });
        if !matches_active {
            return actions;
        }

        if !answer.accepted {
            let reason = answer.reason.as_str();
            self.bump_ownership_token(&mut guard, peer_vip);
            if reason == "coordinator_rollback" || reason == "coordinator_control_online" {
                // CRITICAL SECURITY INVARIANT: Peer rollback/control-online hint
                // ONLY cancels the matching in-flight session and pauses retries
                // for 30 s; it NEVER mutates `guard.schedule`!
                let _ = cancel_peer_in_flight_locked(&mut guard.peers, peer_vip, reason);
                actions.cancel_worker_sessions.push((peer_vip, answer.session_id));
                guard
                    .peer_hint_pause_until
                    .insert(peer_vip, now + PEER_ROLLBACK_HINT_PAUSE);
                return actions;
            }
            if let Some(slot) = guard.peers.get_mut(&peer_vip) {
                actions.cancel_worker_sessions.push((peer_vip, answer.session_id));
                if reason == "forced_relay" {
                    slot.state = PeerPunchState::Cooldown {
                        until: now + FORCED_RELAY_COOLDOWN,
                    };
                } else {
                    enter_backoff_cooldown(slot, now);
                }
            }
            return actions;
        }

        if local_channel_type.is_only_relay()
            || answer.preferred_channel_mode.enum_value_or_default()
                == ChannelMode::CHANNEL_MODE_RELAY
        {
            self.bump_ownership_token(&mut guard, peer_vip);
            if let Some(slot) = guard.peers.get_mut(&peer_vip) {
                actions.cancel_worker_sessions.push((peer_vip, answer.session_id));
                slot.state = PeerPunchState::Cooldown {
                    until: now + FORCED_RELAY_COOLDOWN,
                };
            }
            return actions;
        }

        let Some(slot) = guard.peers.get_mut(&peer_vip) else {
            return actions;
        };
        let PeerPunchState::Offering { session_id, .. } = slot.state else {
            return actions;
        };
        if session_id != answer.session_id {
            return actions;
        }

        let Some(peer_nat) = parse_nat_info_from_endpoints(
            &answer.public_udp_endpoints,
            &answer.local_udp_endpoints,
            answer.public_port_range,
            answer.nat_type.enum_value_or_default(),
            answer.punch_model.enum_value_or_default(),
        ) else {
            enter_backoff_cooldown(slot, now);
            return actions;
        };

        let ttl_ms = clamp_candidate_ttl_ms(answer.candidate_ttl_ms);
        let candidate_expires_at = now + Duration::from_millis(u64::from(ttl_ms));
        slot.state = PeerPunchState::Punching {
            session_id,
            deadline: now + PUNCHING_TIMEOUT,
            candidate_expires_at,
            peer_candidate_revision: answer.candidate_revision,
            cached_answer_payload: None,
        };
        let ownership_token = self.bump_ownership_token(&mut guard, peer_vip);
        actions.submit_punch.push(AutonomousPunchSubmit {
            peer_vip,
            session_id,
            ownership_token,
            peer_nat,
        });
        actions
    }

    /// Handles an authenticated, decrypted `PeerPunchCancel` from `peer_vip`.
    /// Returns the matched session ID for worker cancellation.
    pub fn handle_cancel(&self, peer_vip: Ipv4Addr, payload: &[u8], now: Instant) -> Option<u64> {
        let Ok(cancel) = PeerPunchCancel::parse_from_bytes(payload) else {
            return None;
        };
        if cancel.session_id == 0 {
            return None;
        }
        let mut guard = self.inner.lock();
        // Always require an exact `session_id` match before cancelling or refreshing
        // the 30 s hint pause, so late cancels from older sessions are ignored.
        let matches_active = guard.peers.get(&peer_vip).is_some_and(|slot| {
            matches!(
                slot.state,
                PeerPunchState::Offering { session_id, .. }
                    | PeerPunchState::Punching { session_id, .. }
                    if session_id == cancel.session_id
            )
        });
        if !matches_active {
            return None;
        }
        self.bump_ownership_token(&mut guard, peer_vip);
        let reason = cancel.reason.as_str();
        if reason == "coordinator_rollback" || reason == "control_superseded" {
            // Peer hint ONLY cancels the matching in-flight session and pauses
            // retries for 30 s; NEVER mutates `guard.schedule`.
            let _ = cancel_peer_in_flight_locked(&mut guard.peers, peer_vip, reason);
            guard
                .peer_hint_pause_until
                .insert(peer_vip, now + PEER_ROLLBACK_HINT_PAUSE);
            return Some(cancel.session_id);
        }
        if let Some(slot) = guard.peers.get_mut(&peer_vip) {
            if reason == "forced_relay" {
                slot.state = PeerPunchState::Cooldown {
                    until: now + FORCED_RELAY_COOLDOWN,
                };
            } else {
                slot.state = PeerPunchState::Idle;
            }
            return Some(cancel.session_id);
        }
        None
    }

    /// Advances retransmits, 2 s Rendezvous fallback triggers, 5 s punch timeouts,
    /// direct-route completion, and cooldown expiry.
    pub fn poll_tick<F>(&self, now: Instant, has_direct_route: F) -> AutonomousPunchActions
    where
        F: Fn(Ipv4Addr) -> bool,
    {
        let mut actions = AutonomousPunchActions::default();
        let mut guard = self.inner.lock();
        guard.peer_hint_pause_until.retain(|_, until| now < *until);

        let mut expired_or_completed_peers = Vec::new();
        for (&peer_vip, slot) in guard.peers.iter_mut() {
            match &mut slot.state {
                PeerPunchState::Idle => {}
                PeerPunchState::Offering {
                    session_id,
                    attempt,
                    started_at,
                    last_sent_at,
                    retransmit_count,
                    offer_payload,
                    rendezvous_fallback_triggered,
                    force_reannounce,
                } => {
                    if !*force_reannounce && has_direct_route(peer_vip) {
                        slot.state = PeerPunchState::Idle;
                        slot.consecutive_failures = 0;
                        continue;
                    }
                    if !*rendezvous_fallback_triggered
                        && now.saturating_duration_since(*started_at)
                            >= RENDEZVOUS_FALLBACK_NO_REPLY_AFTER
                    {
                        *rendezvous_fallback_triggered = true;
                        actions.rendezvous_fallback_peers.push(peer_vip);
                    }
                    if now.saturating_duration_since(*last_sent_at) >= OFFER_RETRANSMIT_INTERVAL {
                        if *retransmit_count < OFFER_MAX_RETRANSMITS {
                            *retransmit_count += 1;
                            *attempt += 1;
                            *last_sent_at = now;
                            let payload =
                                bump_offer_attempt(offer_payload, *session_id, *attempt)
                                    .unwrap_or_else(|| offer_payload.clone());
                            *offer_payload = payload.clone();
                            actions.outbound.push(OutboundAutonomousPunch::Offer {
                                dst_vip: peer_vip,
                                payload,
                                bypass_ingress_hint: true,
                            });
                        } else {
                            // Offer timed out after 1.8 s without reply; also trigger
                            // rendezvous discovery if not yet triggered.
                            if !*rendezvous_fallback_triggered {
                                actions.rendezvous_fallback_peers.push(peer_vip);
                            }
                            enter_backoff_cooldown(slot, now);
                        }
                    }
                }
                PeerPunchState::Punching {
                    deadline,
                    candidate_expires_at,
                    ..
                } => {
                    if has_direct_route(peer_vip) {
                        slot.state = PeerPunchState::Idle;
                        slot.consecutive_failures = 0;
                        expired_or_completed_peers.push(peer_vip);
                    } else if now >= *deadline || now >= *candidate_expires_at {
                        enter_backoff_cooldown(slot, now);
                        expired_or_completed_peers.push(peer_vip);
                    }
                }
                PeerPunchState::Cooldown { until } => {
                    if now >= *until {
                        slot.state = PeerPunchState::Idle;
                    }
                }
            }
        }
        for peer_vip in expired_or_completed_peers {
            self.bump_ownership_token(&mut guard, peer_vip);
        }
        actions
    }

    /// Returns any in-flight `PeerPunchOffer` for `peer_vip` so a newly opened
    /// Rendezvous exploration Gateway can re-probe immediately without creating a
    /// duplicate session.
    pub fn pending_offer_for_peer(&self, peer_vip: Ipv4Addr) -> Option<OutboundAutonomousPunch> {
        let guard = self.inner.lock();
        match guard.peers.get(&peer_vip).map(|s| &s.state) {
            Some(PeerPunchState::Offering { offer_payload, .. }) => {
                Some(OutboundAutonomousPunch::Offer {
                    dst_vip: peer_vip,
                    payload: offer_payload.clone(),
                    bypass_ingress_hint: true,
                })
            }
            _ => None,
        }
    }
}

impl Default for AutonomousPunchManager {
    fn default() -> Self {
        Self::new()
    }
}

fn effective_mode_locked(
    schedule: &AuthoritativePunchSchedule,
    peer_vip: Ipv4Addr,
    control_online: bool,
    peer_has_business_session: bool,
    peer_supports_punch_coord: bool,
) -> PunchCoordinatorMode {
    if control_online {
        if let Some(&mode) = schedule.per_peer_mode.get(&peer_vip) {
            if mode != PunchCoordinatorMode::PUNCH_COORDINATOR_UNSPECIFIED {
                return mode;
            }
        }
        // Scenario C: A reconnected to Control (which is in PEER mode) while B
        // has not reconnected yet, but A and B already hold a BusinessAuthorized
        // session with peer_punch_coord_v1 negotiated via Noise_XX.
        if schedule.default_mode == PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
            && peer_has_business_session
            && peer_supports_punch_coord
        {
            return PunchCoordinatorMode::PUNCH_COORDINATOR_PEER;
        }
        return PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL;
    }

    // Control is offline (Scenarios A & D).
    if schedule.explicitly_rolled_back {
        return PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL;
    }
    if peer_has_business_session && peer_supports_punch_coord {
        return PunchCoordinatorMode::PUNCH_COORDINATOR_PEER;
    }
    if schedule.per_peer_mode.get(&peer_vip).copied()
        == Some(PunchCoordinatorMode::PUNCH_COORDINATOR_PEER)
        && peer_has_business_session
    {
        return PunchCoordinatorMode::PUNCH_COORDINATOR_PEER;
    }
    PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL
}

fn cancel_all_in_flight_locked(
    peers: &mut HashMap<Ipv4Addr, PeerPunchSlot>,
    reason: &str,
) -> (Vec<OutboundAutonomousPunch>, Vec<Ipv4Addr>) {
    let vips: Vec<Ipv4Addr> = peers.keys().copied().collect();
    let mut out = Vec::new();
    let mut cancelled_peers = Vec::new();
    for vip in vips {
        if let Some(pkt) = cancel_peer_in_flight_locked(peers, vip, reason) {
            out.push(pkt);
            cancelled_peers.push(vip);
        }
    }
    (out, cancelled_peers)
}

fn cancel_peer_in_flight_locked(
    peers: &mut HashMap<Ipv4Addr, PeerPunchSlot>,
    peer_vip: Ipv4Addr,
    reason: &str,
) -> Option<OutboundAutonomousPunch> {
    let slot = peers.get_mut(&peer_vip)?;
    let session_id = match slot.state {
        PeerPunchState::Offering { session_id, .. }
        | PeerPunchState::Punching { session_id, .. } => session_id,
        PeerPunchState::Idle | PeerPunchState::Cooldown { .. } => return None,
    };
    slot.state = PeerPunchState::Idle;
    let mut cancel = PeerPunchCancel::new();
    cancel.session_id = session_id;
    cancel.reason = reason.to_string();
    let payload = cancel.write_to_bytes().ok()?;
    Some(OutboundAutonomousPunch::Cancel {
        dst_vip: peer_vip,
        payload,
    })
}

fn enter_backoff_cooldown(slot: &mut PeerPunchSlot, now: Instant) {
    let idx = (slot.consecutive_failures as usize).min(COOLDOWN_SCHEDULE.len() - 1);
    slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);
    slot.state = PeerPunchState::Cooldown {
        until: now + COOLDOWN_SCHEDULE[idx],
    };
}

pub fn is_glare_winner(
    self_device_id: &str,
    self_vip: Ipv4Addr,
    peer_device_id: &str,
    peer_vip: Ipv4Addr,
) -> bool {
    (self_device_id, u32::from(self_vip)) < (peer_device_id, u32::from(peer_vip))
}

pub fn clamp_candidate_ttl_ms(raw_ttl_ms: u32) -> u32 {
    if raw_ttl_ms == 0 {
        DEFAULT_CANDIDATE_TTL_MS
    } else {
        raw_ttl_ms.clamp(MIN_CANDIDATE_TTL_MS, MAX_CANDIDATE_TTL_MS)
    }
}

fn encode_endpoints(addrs: &[SocketAddr]) -> Vec<PunchEndpoint> {
    addrs
        .iter()
        .filter(|addr| addr.port() != 0)
        .take(MAX_OFFER_ENDPOINTS)
        .map(|addr| {
            let mut ep = PunchEndpoint::new();
            ep.port = u32::from(addr.port());
            match addr {
                SocketAddr::V4(v4) => {
                    ep.ip = u32::from(*v4.ip());
                }
                SocketAddr::V6(v6) => {
                    ep.ipv6 = v6.ip().octets().to_vec();
                }
            }
            ep
        })
        .collect()
}

fn decode_endpoints(endpoints: &[PunchEndpoint]) -> Vec<SocketAddr> {
    endpoints
        .iter()
        .take(MAX_OFFER_ENDPOINTS)
        .filter_map(|ep| {
            if ep.port == 0 || ep.port > u32::from(u16::MAX) {
                return None;
            }
            let port = ep.port as u16;
            if ep.ip != 0 {
                return Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(ep.ip),
                    port,
                )));
            }
            if ep.ipv6.len() == 16 {
                let bytes: [u8; 16] = ep.ipv6.as_slice().try_into().ok()?;
                return Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(bytes),
                    port,
                    0,
                    0,
                )));
            }
            None
        })
        .collect()
}

fn parse_nat_info_from_endpoints(
    public_eps: &[PunchEndpoint],
    local_eps: &[PunchEndpoint],
    public_port_range: u32,
    nat_type: PunchNatType,
    punch_model: PunchNatModel,
) -> Option<NatInfo> {
    let public_udp_endpoints = decode_endpoints(public_eps);
    let local_udp_endpoints = decode_endpoints(local_eps);
    if public_udp_endpoints.is_empty() && local_udp_endpoints.is_empty() {
        return None;
    }
    let public_ips = public_udp_endpoints
        .iter()
        .filter_map(|addr| match addr {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
        .collect();
    let public_ports = public_udp_endpoints.iter().map(SocketAddr::port).collect();
    let local_ipv4 = local_udp_endpoints.iter().find_map(|addr| match addr {
        SocketAddr::V4(v4) => Some(*v4.ip()),
        SocketAddr::V6(_) => None,
    });
    let ipv6 = local_udp_endpoints.iter().find_map(|addr| match addr {
        SocketAddr::V4(_) => None,
        SocketAddr::V6(v6) => Some(*v6.ip()),
    });
    let local_udp_ports = local_udp_endpoints.iter().map(SocketAddr::port).collect();
    let clamped_range = public_port_range.min(MAX_PUBLIC_PORT_RANGE) as u16;
    let parsed_nat_type: NatType = nat_type.into();
    let parsed_model: PunchModel = punch_model.into();
    Some(NatInfo::new(
        public_ips,
        public_ports,
        public_udp_endpoints,
        clamped_range,
        local_ipv4,
        ipv6,
        local_udp_ports,
        parsed_nat_type,
        parsed_model,
    ))
}

fn channel_mode_from_use_channel_type(mode: UseChannelType) -> ChannelMode {
    match mode {
        UseChannelType::Auto => ChannelMode::CHANNEL_MODE_AUTO,
        UseChannelType::P2p => ChannelMode::CHANNEL_MODE_DIRECT,
        UseChannelType::Relay => ChannelMode::CHANNEL_MODE_RELAY,
    }
}

fn build_peer_punch_offer(
    session_id: u64,
    attempt: u32,
    local_nat: &NatInfo,
    local_channel_type: UseChannelType,
    candidate_revision: u64,
    now_ms: i64,
) -> Option<PeerPunchOffer> {
    let public_eps = encode_endpoints(&local_nat.public_udp_endpoints);
    let local_eps = encode_endpoints(&local_nat.local_udp_endpoints());
    if public_eps.is_empty() && local_eps.is_empty() {
        return None;
    }
    let mut offer = PeerPunchOffer::new();
    offer.session_id = session_id;
    offer.attempt = attempt;
    offer.issued_at_unix_ms = now_ms;
    offer.candidate_ttl_ms = DEFAULT_CANDIDATE_TTL_MS;
    offer.nat_type = EnumOrUnknown::new(local_nat.nat_type.into());
    offer.public_port_range = u32::from(local_nat.public_port_range).min(MAX_PUBLIC_PORT_RANGE);
    offer.punch_model = EnumOrUnknown::new(local_nat.punch_model.into());
    offer.preferred_channel_mode =
        EnumOrUnknown::new(channel_mode_from_use_channel_type(local_channel_type));
    offer.public_udp_endpoints = public_eps;
    offer.local_udp_endpoints = local_eps;
    offer.candidate_revision = candidate_revision;
    Some(offer)
}

fn build_accept_answer(
    session_id: u64,
    attempt: u32,
    local_nat: &NatInfo,
    local_channel_type: UseChannelType,
    candidate_revision: u64,
) -> Option<PeerPunchAnswer> {
    let public_eps = encode_endpoints(&local_nat.public_udp_endpoints);
    let local_eps = encode_endpoints(&local_nat.local_udp_endpoints());
    if public_eps.is_empty() && local_eps.is_empty() {
        return None;
    }
    let mut answer = PeerPunchAnswer::new();
    answer.session_id = session_id;
    answer.attempt = attempt;
    answer.accepted = true;
    answer.candidate_ttl_ms = DEFAULT_CANDIDATE_TTL_MS;
    answer.nat_type = EnumOrUnknown::new(local_nat.nat_type.into());
    answer.public_port_range = u32::from(local_nat.public_port_range).min(MAX_PUBLIC_PORT_RANGE);
    answer.punch_model = EnumOrUnknown::new(local_nat.punch_model.into());
    answer.preferred_channel_mode =
        EnumOrUnknown::new(channel_mode_from_use_channel_type(local_channel_type));
    answer.public_udp_endpoints = public_eps;
    answer.local_udp_endpoints = local_eps;
    answer.candidate_revision = candidate_revision;
    Some(answer)
}

fn build_reject_answer(
    peer_vip: Ipv4Addr,
    session_id: u64,
    attempt: u32,
    reason: &str,
) -> Option<OutboundAutonomousPunch> {
    let mut answer = PeerPunchAnswer::new();
    answer.session_id = session_id;
    answer.attempt = attempt;
    answer.accepted = false;
    answer.reason = reason.to_string();
    let payload = answer.write_to_bytes().ok()?;
    Some(OutboundAutonomousPunch::Answer {
        dst_vip: peer_vip,
        payload,
    })
}

fn bump_offer_attempt(payload: &[u8], session_id: u64, attempt: u32) -> Option<Vec<u8>> {
    let mut offer = PeerPunchOffer::parse_from_bytes(payload).ok()?;
    offer.session_id = session_id;
    offer.attempt = attempt;
    offer.write_to_bytes().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_nat(public_port: u16, local_port: u16) -> NatInfo {
        NatInfo::new(
            vec![Ipv4Addr::new(198, 51, 100, 10)],
            vec![public_port],
            vec![SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(198, 51, 100, 10),
                public_port,
            ))],
            0,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            None,
            vec![local_port],
            NatType::Cone,
            PunchModel::All,
        )
    }

    fn device_with_mode(vip: Ipv4Addr, mode: PunchCoordinatorMode) -> DeviceInfo {
        let mut d = DeviceInfo::new();
        d.virtual_ip = u32::from(vip);
        d.punch_coordinator = EnumOrUnknown::new(mode);
        d
    }

    #[test]
    fn mixed_legacy_new_peers_and_same_epoch_out_of_order_seq_dropped() {
        let mgr = AutonomousPunchManager::new();
        let peer_b = Ipv4Addr::new(10, 26, 0, 2);
        let peer_c = Ipv4Addr::new(10, 26, 0, 3);

        // RegistrationResponse epoch=2 seq=1: B=PEER, C=CONTROL (legacy).
        let (cancels, _) = mgr.apply_control_schedule(
            true,
            2,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[
                device_with_mode(peer_b, PunchCoordinatorMode::PUNCH_COORDINATOR_PEER),
                device_with_mode(peer_c, PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL),
            ],
        );
        assert!(cancels.is_empty());
        assert_eq!(
            mgr.effective_mode_for_peer(peer_b, true, true, true),
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
        );
        assert_eq!(
            mgr.effective_mode_for_peer(peer_c, true, true, false),
            PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL
        );

        // Same epoch=2, higher seq=3: C upgrades to PEER.
        mgr.apply_control_schedule(
            false,
            2,
            3,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[
                device_with_mode(peer_b, PunchCoordinatorMode::PUNCH_COORDINATOR_PEER),
                device_with_mode(peer_c, PunchCoordinatorMode::PUNCH_COORDINATOR_PEER),
            ],
        );
        assert_eq!(
            mgr.effective_mode_for_peer(peer_c, true, true, true),
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
        );

        // Out-of-order stale PushDeviceList at same epoch=2, lower seq=2 (C=CONTROL) MUST be dropped.
        mgr.apply_control_schedule(
            false,
            2,
            2,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[
                device_with_mode(peer_b, PunchCoordinatorMode::PUNCH_COORDINATOR_PEER),
                device_with_mode(peer_c, PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL),
            ],
        );
        assert_eq!(
            mgr.effective_mode_for_peer(peer_c, true, true, true),
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
        );
        assert_eq!(mgr.schedule_snapshot().session_schedule_seq, 3);
    }

    #[test]
    fn rogue_peer_rollback_hint_pauses_session_without_poisoning_authoritative_epoch() {
        let mgr = AutonomousPunchManager::new();
        let peer_b = Ipv4Addr::new(10, 26, 0, 2);
        let now = Instant::now();
        let nat = sample_nat(41000, 41000);

        mgr.apply_control_schedule(
            true,
            2,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[device_with_mode(
                peer_b,
                PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            )],
        );
        let offer_pkt = mgr
            .maybe_initiate_offer(
                peer_b,
                true,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat,
                1,
                1000,
                now,
            )
            .expect("initial offer");
        let OutboundAutonomousPunch::Offer { payload, .. } = offer_pkt else {
            panic!("expected offer");
        };
        let offer = PeerPunchOffer::parse_from_bytes(&payload).unwrap();

        // Rogue peer replies coordinator_rollback.
        let mut fake_ans = PeerPunchAnswer::new();
        fake_ans.session_id = offer.session_id;
        fake_ans.attempt = 1;
        fake_ans.accepted = false;
        fake_ans.reason = "coordinator_rollback".into();
        mgr.handle_answer(
            peer_b,
            &fake_ans.write_to_bytes().unwrap(),
            UseChannelType::Auto,
            now + Duration::from_millis(50),
        );

        // In-flight session cancelled & paused for 30 s, BUT authoritative epoch is UNCHANGED!
        assert!(!mgr.has_in_flight_session(peer_b));
        assert!(mgr.is_peer_hint_paused(peer_b, now + Duration::from_secs(10)));
        assert_eq!(mgr.schedule_snapshot().punch_policy_epoch, 2);
        assert_eq!(
            mgr.effective_mode_for_peer(peer_b, true, true, true),
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
        );
        // During pause window, no new offer is initiated even on candidate_revision bump.
        mgr.on_local_candidate_revision_changed(2, now + Duration::from_secs(10));
        assert!(mgr
            .maybe_initiate_offer(
                peer_b,
                true,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat,
                2,
                11_000,
                now + Duration::from_secs(10),
            )
            .is_none());

        // Real Control update at epoch=3 STILL applies cleanly (never poisoned by peer!).
        mgr.apply_control_schedule(
            false,
            3,
            2,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[device_with_mode(
                peer_b,
                PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            )],
        );
        assert_eq!(mgr.schedule_snapshot().punch_policy_epoch, 3);
        assert!(!mgr.is_peer_hint_paused(peer_b, now + Duration::from_secs(11)));
    }

    #[test]
    fn online_rollback_and_control_punch_start_cancel_in_flight_autonomous_task() {
        let mgr = AutonomousPunchManager::new();
        let peer_b = Ipv4Addr::new(10, 26, 0, 2);
        let now = Instant::now();
        let nat = sample_nat(41001, 41001);

        mgr.apply_control_schedule(
            true,
            2,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[device_with_mode(
                peer_b,
                PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            )],
        );
        assert!(mgr
            .maybe_initiate_offer(
                peer_b,
                true,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat,
                1,
                1000,
                now,
            )
            .is_some());
        assert!(mgr.has_in_flight_session(peer_b));

        // Control PunchStart preempts in-flight autonomous session before executing.
        let preempt = mgr
            .on_control_punch_start(peer_b)
            .expect("must emit control_superseded cancel");
        let OutboundAutonomousPunch::Cancel { payload, .. } = preempt else {
            panic!("expected cancel");
        };
        let cancel = PeerPunchCancel::parse_from_bytes(&payload).unwrap();
        assert_eq!(cancel.reason, "control_superseded");
        assert!(!mgr.has_in_flight_session(peer_b));

        // Start another offer, then perform Control rollback (epoch 2 -> 3, CONTROL).
        assert!(mgr
            .maybe_initiate_offer(
                peer_b,
                true,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat,
                1,
                2000,
                now + Duration::from_secs(1),
            )
            .is_some());
        let (cancels, cancelled_peers) = mgr.apply_control_schedule(
            false,
            3,
            2,
            PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL,
            &[device_with_mode(
                peer_b,
                PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL,
            )],
        );
        assert_eq!(cancels.len(), 1);
        assert_eq!(cancelled_peers, vec![peer_b]);
        let OutboundAutonomousPunch::Cancel { payload, .. } = &cancels[0] else {
            panic!("expected cancel");
        };
        let cancel = PeerPunchCancel::parse_from_bytes(payload).unwrap();
        assert_eq!(cancel.reason, "coordinator_rollback");
        assert!(!mgr.has_in_flight_session(peer_b));
        // Even if Control subsequently goes offline, rolled-back node does NOT bypass rollback.
        assert_eq!(
            mgr.effective_mode_for_peer(peer_b, false, true, true),
            PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL
        );
    }

    #[test]
    fn simultaneous_glare_converges_to_unique_winner_session_id() {
        let mgr_a = AutonomousPunchManager::new();
        let mgr_b = AutonomousPunchManager::new();
        let vip_a = Ipv4Addr::new(10, 26, 0, 2);
        let vip_b = Ipv4Addr::new(10, 26, 0, 3);
        let nat_a = sample_nat(42001, 42001);
        let nat_b = sample_nat(42002, 42002);
        let now = Instant::now();

        // Both offline with BusinessAuthorized + peer_punch_coord_v1 (Case D).
        let OutboundAutonomousPunch::Offer { payload: offer_a, .. } = mgr_a
            .maybe_initiate_offer(
                vip_b,
                false,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat_a,
                1,
                1000,
                now,
            )
            .unwrap()
        else {
            panic!("offer_a");
        };
        let OutboundAutonomousPunch::Offer { payload: offer_b, .. } = mgr_b
            .maybe_initiate_offer(
                vip_a,
                false,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat_b,
                1,
                1000,
                now,
            )
            .unwrap()
        else {
            panic!("offer_b");
        };
        let parsed_a = PeerPunchOffer::parse_from_bytes(&offer_a).unwrap();

        // A ("dev-a") < B ("dev-b"), so A wins glare and ignores B's concurrent offer.
        let act_a = mgr_a.handle_offer(
            "dev-a",
            vip_a,
            "dev-b",
            vip_b,
            &offer_b,
            false,
            true,
            true,
            UseChannelType::Auto,
            None,
            &nat_a,
            1,
            now + Duration::from_millis(10),
        );
        assert!(act_a.outbound.is_empty());
        assert!(act_a.submit_punch.is_empty());

        // B loses glare, adopts A's session_id, replies Answer(A.session_id), and submits punch.
        let act_b = mgr_b.handle_offer(
            "dev-b",
            vip_b,
            "dev-a",
            vip_a,
            &offer_a,
            false,
            true,
            true,
            UseChannelType::Auto,
            None,
            &nat_b,
            1,
            now + Duration::from_millis(10),
        );
        assert_eq!(act_b.outbound.len(), 1);
        assert_eq!(act_b.submit_punch.len(), 1);
        let OutboundAutonomousPunch::Answer { payload: ans_b, .. } = &act_b.outbound[0] else {
            panic!("expected answer");
        };
        let parsed_ans_b = PeerPunchAnswer::parse_from_bytes(ans_b).unwrap();
        assert!(parsed_ans_b.accepted);
        assert_eq!(parsed_ans_b.session_id, parsed_a.session_id);

        // A receives B's Answer matching A.session_id and submits punch.
        let act_a2 = mgr_a.handle_answer(
            vip_b,
            ans_b,
            UseChannelType::Auto,
            now + Duration::from_millis(20),
        );
        assert_eq!(act_a2.submit_punch.len(), 1);
    }

    #[test]
    fn forced_relay_rejected_and_expired_candidates_stop_punching() {
        let mgr = AutonomousPunchManager::new();
        let vip_a = Ipv4Addr::new(10, 26, 0, 2);
        let vip_b = Ipv4Addr::new(10, 26, 0, 3);
        let nat_a = sample_nat(43001, 43001);
        let nat_b = sample_nat(43002, 43002);
        let now = Instant::now();

        let offer_payload = build_peer_punch_offer(99, 1, &nat_a, UseChannelType::Auto, 1, 1000)
            .unwrap()
            .write_to_bytes()
            .unwrap();

        // Forced relay rejects immediately with reason="forced_relay" and submits zero punch tasks.
        let act = mgr.handle_offer(
            "dev-b",
            vip_b,
            "dev-a",
            vip_a,
            &offer_payload,
            false,
            true,
            true,
            UseChannelType::Relay,
            None,
            &nat_b,
            1,
            now,
        );
        assert!(act.submit_punch.is_empty());
        assert_eq!(act.outbound.len(), 1);
        let OutboundAutonomousPunch::Answer { payload, .. } = &act.outbound[0] else {
            panic!("expected reject answer");
        };
        let ans = PeerPunchAnswer::parse_from_bytes(payload).unwrap();
        assert!(!ans.accepted);
        assert_eq!(ans.reason, "forced_relay");

        // Short candidate_ttl_ms (1000 ms) expires punching before 5 s timeout when no direct route arrives.
        let mut short_offer = build_peer_punch_offer(100, 1, &nat_a, UseChannelType::Auto, 1, 1000).unwrap();
        short_offer.candidate_ttl_ms = 500; // clamped to MIN_CANDIDATE_TTL_MS = 1000 ms
        let act2 = mgr.handle_offer(
            "dev-b",
            vip_b,
            "dev-a",
            vip_a,
            &short_offer.write_to_bytes().unwrap(),
            false,
            true,
            true,
            UseChannelType::Auto,
            None,
            &nat_b,
            1,
            now,
        );
        assert_eq!(act2.submit_punch.len(), 1);
        assert!(mgr.has_in_flight_session(vip_a));
        mgr.poll_tick(now + Duration::from_millis(1_050), |_| false);
        assert!(!mgr.has_in_flight_session(vip_a));
    }

    #[test]
    fn asymmetric_disconnect_case_b_and_case_c_converge_without_bypassing_rollback() {
        let mgr_a = AutonomousPunchManager::new();
        let mgr_b = AutonomousPunchManager::new();
        let vip_a = Ipv4Addr::new(10, 26, 0, 2);
        let vip_b = Ipv4Addr::new(10, 26, 0, 3);
        let nat_a = sample_nat(44001, 44001);
        let nat_b = sample_nat(44002, 44002);
        let now = Instant::now();

        // Case B: B is online with Control in CONTROL mode; A is offline (cold-started) and offers.
        mgr_b.apply_control_schedule(
            true,
            2,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL,
            &[device_with_mode(
                vip_a,
                PunchCoordinatorMode::PUNCH_COORDINATOR_CONTROL,
            )],
        );
        let OutboundAutonomousPunch::Offer { payload: offer_a, .. } = mgr_a
            .maybe_initiate_offer(
                vip_b,
                false,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat_a,
                1,
                1000,
                now,
            )
            .unwrap()
        else {
            panic!("offer_a");
        };
        let act_b = mgr_b.handle_offer(
            "dev-b",
            vip_b,
            "dev-a",
            vip_a,
            &offer_a,
            true,
            true,
            true,
            UseChannelType::Auto,
            None,
            &nat_b,
            1,
            now + Duration::from_millis(10),
        );
        assert!(act_b.submit_punch.is_empty());
        let OutboundAutonomousPunch::Answer { payload: ans_b, .. } = &act_b.outbound[0] else {
            panic!("expected reject");
        };
        let parsed = PeerPunchAnswer::parse_from_bytes(ans_b).unwrap();
        assert!(!parsed.accepted);
        assert_eq!(parsed.reason, "coordinator_rollback");
        // A handles B's rejection -> cancels and pauses 30 s.
        mgr_a.handle_answer(vip_b, ans_b, UseChannelType::Auto, now + Duration::from_millis(20));
        assert!(!mgr_a.has_in_flight_session(vip_b));
        assert!(mgr_a.is_peer_hint_paused(vip_b, now + Duration::from_secs(5)));

        // Case C (PEER): A reconnects to Control (PEER mode) while B hasn't reconnected yet
        // (so B is absent from DeviceList), yet A & B already have BusinessAuthorized + peer_punch_coord_v1.
        let mgr_c = AutonomousPunchManager::new();
        mgr_c.apply_control_schedule(
            true,
            4,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[],
        );
        assert_eq!(
            mgr_c.effective_mode_for_peer(vip_b, true, true, true),
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER
        );
    }

    #[test]
    fn stale_rollback_answer_and_cancel_do_not_interrupt_newer_session_or_refresh_pause() {
        let mgr = AutonomousPunchManager::new();
        let peer_b = Ipv4Addr::new(10, 26, 0, 2);
        let nat = sample_nat(45001, 45001);
        let now = Instant::now();

        mgr.apply_control_schedule(
            true,
            2,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[device_with_mode(
                peer_b,
                PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            )],
        );

        // Session 1 starts and is later replaced after timeout + candidate_revision bump by Session 2.
        let OutboundAutonomousPunch::Offer { payload: p1, .. } = mgr
            .maybe_initiate_offer(
                peer_b,
                true,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat,
                1,
                1000,
                now,
            )
            .unwrap()
        else {
            panic!("offer 1");
        };
        let sid1 = PeerPunchOffer::parse_from_bytes(&p1).unwrap().session_id;

        // Advance past offer timeout -> Cooldown, then bump candidate_revision to start Session 2.
        mgr.poll_tick(now + Duration::from_millis(650), |_| false);
        mgr.poll_tick(now + Duration::from_millis(1300), |_| false);
        mgr.poll_tick(now + Duration::from_millis(1950), |_| false);
        assert!(!mgr.has_in_flight_session(peer_b));
        mgr.on_local_candidate_revision_changed(2, now + Duration::from_secs(2));

        let OutboundAutonomousPunch::Offer { payload: p2, .. } = mgr
            .maybe_initiate_offer(
                peer_b,
                true,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat,
                2,
                3000,
                now + Duration::from_secs(2),
            )
            .unwrap()
        else {
            panic!("offer 2");
        };
        let sid2 = PeerPunchOffer::parse_from_bytes(&p2).unwrap().session_id;
        assert_ne!(sid1, sid2);

        // Late rollback Answer from Session 1 MUST NOT cancel Session 2 or set pause timer.
        let mut stale_ans = PeerPunchAnswer::new();
        stale_ans.session_id = sid1;
        stale_ans.attempt = 1;
        stale_ans.accepted = false;
        stale_ans.reason = "coordinator_rollback".into();
        let act = mgr.handle_answer(
            peer_b,
            &stale_ans.write_to_bytes().unwrap(),
            UseChannelType::Auto,
            now + Duration::from_secs(3),
        );
        assert!(act.cancel_worker_sessions.is_empty());
        assert!(mgr.has_in_flight_session(peer_b));
        assert!(!mgr.is_peer_hint_paused(peer_b, now + Duration::from_secs(3)));

        // Late rollback Cancel from Session 1 and session_id=0 MUST NOT cancel Session 2 or pause.
        for bad_sid in [sid1, 0] {
            let mut stale_cancel = PeerPunchCancel::new();
            stale_cancel.session_id = bad_sid;
            stale_cancel.reason = "coordinator_rollback".into();
            assert!(mgr
                .handle_cancel(
                    peer_b,
                    &stale_cancel.write_to_bytes().unwrap(),
                    now + Duration::from_secs(3),
                )
                .is_none());
            assert!(mgr.has_in_flight_session(peer_b));
            assert!(!mgr.is_peer_hint_paused(peer_b, now + Duration::from_secs(3)));
        }

        // Matching Cancel for Session 2 DOES cancel Session 2 and sets 30 s pause.
        let mut valid_cancel = PeerPunchCancel::new();
        valid_cancel.session_id = sid2;
        valid_cancel.reason = "coordinator_rollback".into();
        assert_eq!(
            mgr.handle_cancel(
                peer_b,
                &valid_cancel.write_to_bytes().unwrap(),
                now + Duration::from_secs(3),
            ),
            Some(sid2)
        );
        assert!(!mgr.has_in_flight_session(peer_b));
        assert!(mgr.is_peer_hint_paused(peer_b, now + Duration::from_secs(10)));
    }

    #[test]
    fn candidate_reannounce_offer_survives_local_direct_route_and_retransmits_via_gateway() {
        let mgr = AutonomousPunchManager::new();
        let now = Instant::now();
        let peer_b = Ipv4Addr::new(10, 26, 0, 3);
        let nat = sample_nat(29873, 29873);

        mgr.apply_control_schedule(
            true,
            2,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[],
        );

        // Initiate force_reannounce offer after local IP/candidate change even though
        // local outbound direct route to peer_b still looks valid.
        let offer = mgr
            .maybe_initiate_offer_with_options(
                peer_b,
                false,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat,
                2,
                1_760_000_000_000,
                now,
                true,
            )
            .expect("reannounce offer must be emitted");
        assert!(matches!(
            offer,
            OutboundAutonomousPunch::Offer {
                bypass_ingress_hint: false,
                ..
            }
        ));

        // On poll_tick with has_direct_route(peer_b) == true: MUST NOT abort early;
        // at retransmit interval it MUST retransmit with bypass_ingress_hint=true (via Gateway)!
        let tick1 = mgr.poll_tick(now + Duration::from_millis(250), |_| true);
        assert!(tick1.outbound.is_empty());
        assert!(mgr.has_in_flight_session(peer_b));

        let tick2 = mgr.poll_tick(now + OFFER_RETRANSMIT_INTERVAL + Duration::from_millis(10), |_| {
            true
        });
        assert!(
            tick2.outbound.iter().any(|p| matches!(
                p,
                OutboundAutonomousPunch::Offer {
                    dst_vip,
                    bypass_ingress_hint: true,
                    ..
                } if *dst_vip == peer_b
            )),
            "reannounce offer must retransmit via Gateway while local outbound direct route still exists"
        );
    }

    #[test]
    fn candidate_revision_change_aborts_in_flight_offering_and_reoffers_with_new_candidates() {
        let mgr = AutonomousPunchManager::new();
        let now = Instant::now();
        let peer_b = Ipv4Addr::new(10, 26, 0, 3);
        let nat_old = NatInfo::new(
            vec![Ipv4Addr::new(198, 16, 240, 10)],
            vec![29873],
            vec![SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(198, 16, 240, 10),
                29873,
            ))],
            0,
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            None,
            vec![29873],
            NatType::Cone,
            PunchModel::All,
        );
        let nat_new = NatInfo::new(
            vec![Ipv4Addr::new(198, 16, 240, 250)],
            vec![41234],
            vec![SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(198, 16, 240, 250),
                41234,
            ))],
            0,
            Some(Ipv4Addr::new(192, 168, 1, 250)),
            None,
            vec![41234],
            NatType::Cone,
            PunchModel::All,
        );

        mgr.apply_control_schedule(
            true,
            2,
            1,
            PunchCoordinatorMode::PUNCH_COORDINATOR_PEER,
            &[],
        );

        // Start an Offering session with old candidate_revision=1 (port 29873).
        let OutboundAutonomousPunch::Offer {
            payload: old_payload,
            ..
        } = mgr
            .maybe_initiate_offer(
                peer_b,
                false,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat_old,
                1,
                1_760_000_000_000,
                now,
            )
            .expect("initial offer must be emitted")
        else {
            panic!("expected Offer");
        };
        let old_offer = PeerPunchOffer::parse_from_bytes(&old_payload).unwrap();
        assert_eq!(old_offer.candidate_revision, 1);

        // Before Answer arrives (and right before retransmit fires), local candidate
        // revision advances to 2 -> in-flight Offering MUST be abandoned immediately!
        let t_change = now + Duration::from_millis(300);
        assert!(mgr.on_local_candidate_revision_changed(2, t_change));
        assert!(!mgr.has_in_flight_session(peer_b));

        // Even past the old retransmit interval, the abandoned rev=1 Offer MUST NOT retransmit!
        let stale_tick = mgr.poll_tick(now + OFFER_RETRANSMIT_INTERVAL + Duration::from_millis(50), |_| {
            false
        });
        assert!(stale_tick.outbound.is_empty());

        // Immediately re-offering with rev=2 MUST succeed with a fresh session_id & new port 41234.
        let OutboundAutonomousPunch::Offer {
            payload: new_payload,
            ..
        } = mgr
            .maybe_initiate_offer_with_options(
                peer_b,
                false,
                true,
                true,
                UseChannelType::Auto,
                None,
                &nat_new,
                2,
                1_760_000_000_300,
                t_change,
                true,
            )
            .expect("new rev=2 offer must not be blocked by abandoned rev=1 Offering")
        else {
            panic!("expected new Offer");
        };
        let new_offer = PeerPunchOffer::parse_from_bytes(&new_payload).unwrap();
        assert_ne!(new_offer.session_id, old_offer.session_id);
        assert_eq!(new_offer.candidate_revision, 2);
        assert!(new_offer
            .public_udp_endpoints
            .iter()
            .any(|ep| ep.port == 41234));

        // A late Answer for the abandoned rev=1 session MUST NOT disrupt the new rev=2 Offering.
        let mut late_ans = PeerPunchAnswer::new();
        late_ans.session_id = old_offer.session_id;
        late_ans.attempt = 1;
        late_ans.accepted = true;
        let act = mgr.handle_answer(
            peer_b,
            &late_ans.write_to_bytes().unwrap(),
            UseChannelType::Auto,
            t_change + Duration::from_millis(20),
        );
        assert!(act.submit_punch.is_empty());
        assert!(mgr.has_in_flight_session(peer_b));
    }
}
