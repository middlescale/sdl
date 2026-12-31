use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use crossbeam_utils::atomic::AtomicCell;
use protobuf::Message;
use std::collections::HashSet;
use std::sync::Arc;

use crate::core::runtime::{AuthRequestConfig, RuntimeConfig};
use crate::core::ExitNodeLocalState;
use crate::data_plane::gateway_session::GatewaySessions;
use crate::data_plane::peer_crypto::PeerCryptoManager;
use crate::data_plane::route_manager::RouteManager;
use crate::data_plane::stats::DataPlaneStats;
use crate::handle::callback::{ConnectInfo, ErrorType};
use crate::handle::registrar;
use crate::handle::{ConnectStatus, CurrentDeviceInfo, CONTROL_VIP};
use crate::nat::NatTest;
use crate::proto::message::{
    ClientStatusInfo, DeviceAuthChallenge, HandshakeRequest, PunchEndpoint, PunchNatType,
    PunchTriggerReason, RefreshGatewayGrantRequest, RouteItem,
};
use crate::protocol::control_packet::PingPacket;
use crate::protocol::{service_packet, NetPacket, Protocol, HEAD_LEN, MAX_TTL};
use crate::transport::control_addr::parse_control_address;
use crate::transport::http3_channel::Http3Channel;
use crate::util::{address_choose, dns_query_all, sign_device_payload, StopManager};
use crate::{ErrorInfo, SdlCallback};
use crate::control::sync_scheduler::{
    ControlConnectionState, ControlSyncMode, ControlSyncScheduler, ControlSyncStatusSnapshot,
    GrantScheduleEntry, InteractiveDispatch, SchedulerPolicyUpdate, SyncClock, TrustedSyncClock,
};
use crate::control::trusted_time::{ContinuousInstant, TrustedTimeState};
use parking_lot::{Mutex, RwLock};

const CAPABILITY_UDP_ENDPOINT_REPORT_V1: &str = "udp_endpoint_report_v1";
const HANDSHAKE_SOURCE_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(0, 0, 0, 2);
const RELAY_REPUNCH_INTERVAL: Duration = Duration::from_secs(60);
const REGISTRATION_REJECT_HANDSHAKE_COOLDOWN: Duration = Duration::from_secs(3);
const DEVICE_AUTH_CHALLENGE_EXPIRED_RETRY_COOLDOWN: Duration = Duration::from_secs(3);
const GATEWAY_GRANT_REFRESH_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
const CONTROL_RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(5);
const CONTROL_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);
const UPGRADE_REQUIRED_INITIAL_BACKOFF: Duration = Duration::from_secs(300);
const UPGRADE_REQUIRED_MAX_BACKOFF: Duration = Duration::from_secs(1800);
const CONTROL_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const CONTROL_UNANSWERED_HEARTBEATS_BEFORE_RECONNECT: u32 = 5;
const HANDSHAKE_IN_FLIGHT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum HandshakeFlightPhase {
    #[default]
    Idle,
    AwaitingHandshake {
        seq: u64,
        sent_at: Instant,
    },
    AwaitingRegistration {
        seq: u64,
        sent_at: Instant,
    },
    ApplyingRegistration {
        seq: u64,
    },
}

#[derive(Debug, Default)]
struct HandshakeFlightState {
    seq: u64,
    phase: HandshakeFlightPhase,
}

impl HandshakeFlightState {
    /// Claims the single in-flight handshake/registration slot for the current
    /// Control connection. Returns `Ok((seq, timed_out))` when a new handshake
    /// may be sent, or `Err(active_seq)` while an earlier handshake round is
    /// still within `timeout` or actively applying a `RegistrationResponse`.
    fn try_begin(&mut self, now: Instant, timeout: Duration) -> Result<(u64, bool), u64> {
        let timed_out = match self.phase {
            HandshakeFlightPhase::Idle => false,
            HandshakeFlightPhase::AwaitingHandshake { seq, sent_at }
            | HandshakeFlightPhase::AwaitingRegistration { seq, sent_at } => {
                if now.saturating_duration_since(sent_at) < timeout {
                    return Err(seq);
                }
                true
            }
            HandshakeFlightPhase::ApplyingRegistration { seq } => {
                // Once a RegistrationResponse has entered synchronous application,
                // never preempt it on the original handshake timeout; wait until
                // application finishes or fails and releases the slot.
                return Err(seq);
            }
        };
        self.seq = self.seq.wrapping_add(1).max(1);
        self.phase = HandshakeFlightPhase::AwaitingHandshake {
            seq: self.seq,
            sent_at: now,
        };
        Ok((self.seq, timed_out))
    }

    fn try_accept_handshake_response(&mut self, now: Instant) -> Option<u64> {
        match self.phase {
            HandshakeFlightPhase::AwaitingHandshake { seq, .. } => {
                self.phase = HandshakeFlightPhase::AwaitingRegistration { seq, sent_at: now };
                Some(seq)
            }
            HandshakeFlightPhase::Idle
            | HandshakeFlightPhase::AwaitingRegistration { .. }
            | HandshakeFlightPhase::ApplyingRegistration { .. } => None,
        }
    }

    fn try_enter_applying_registration(&mut self) -> Option<u64> {
        match self.phase {
            HandshakeFlightPhase::AwaitingRegistration { seq, .. } => {
                self.phase = HandshakeFlightPhase::ApplyingRegistration { seq };
                Some(seq)
            }
            HandshakeFlightPhase::Idle => {
                let seq = self.seq;
                self.phase = HandshakeFlightPhase::ApplyingRegistration { seq };
                Some(seq)
            }
            HandshakeFlightPhase::AwaitingHandshake { .. }
            | HandshakeFlightPhase::ApplyingRegistration { .. } => None,
        }
    }

    fn finish_applying_registration(&mut self, seq: u64) {
        if matches!(
            self.phase,
            HandshakeFlightPhase::ApplyingRegistration { seq: active } if active == seq
        ) {
            self.phase = HandshakeFlightPhase::Idle;
        }
    }

    fn accept_registration_error(&mut self) -> bool {
        if matches!(self.phase, HandshakeFlightPhase::AwaitingHandshake { .. }) {
            return false;
        }
        self.phase = HandshakeFlightPhase::Idle;
        true
    }

    fn cancel(&mut self, seq: u64) {
        match self.phase {
            HandshakeFlightPhase::AwaitingHandshake { seq: active, .. }
            | HandshakeFlightPhase::AwaitingRegistration { seq: active, .. }
            | HandshakeFlightPhase::ApplyingRegistration { seq: active }
                if active == seq =>
            {
                self.phase = HandshakeFlightPhase::Idle;
            }
            _ => {}
        }
    }

    fn clear(&mut self) {
        self.phase = HandshakeFlightPhase::Idle;
    }
}

pub(crate) struct RegistrationApplyGuard {
    handshake_flight: Arc<Mutex<HandshakeFlightState>>,
    seq: u64,
}

impl Drop for RegistrationApplyGuard {
    fn drop(&mut self) {
        self.handshake_flight
            .lock()
            .finish_applying_registration(self.seq);
    }
}

pub(crate) fn nonce_prefix_hex(nonce: &[u8]) -> String {
    if nonce.is_empty() {
        return "none".to_string();
    }
    let mut out = String::with_capacity(8);
    for b in nonce.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Shared data-plane objects that are owned jointly by the control session and
/// the packet-handling / routing layer.  Everything here is `Clone` via `Arc`.
#[derive(Clone)]
pub struct SharedDataPlane {
    pub(crate) current_device: Arc<AtomicCell<CurrentDeviceInfo>>,
    #[allow(dead_code)]
    pub(crate) peer_crypto: Arc<PeerCryptoManager>,
    pub(crate) peer_table: Arc<RwLock<crate::core::PeerTable>>,
    pub(crate) gateway_sessions: GatewaySessions,
    pub(crate) gateway_grant_policy_rev: Arc<AtomicU64>,
    pub(crate) route_manager: RouteManager,
}

impl SharedDataPlane {
    fn current_device(&self) -> CurrentDeviceInfo {
        self.current_device.load()
    }

    fn change_connection_status(&self, status: ConnectStatus) -> CurrentDeviceInfo {
        crate::handle::change_status(&self.current_device, status)
    }

    fn reset_peer_epoch(&self) {
        self.peer_table.write().reset_epoch();
    }

    fn peer_epoch(&self) -> u16 {
        self.peer_table.read().epoch()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlClockSampleKind {
    Handshake,
    Registration,
    RefreshGatewayGrant,
    PullDeviceList,
}

const PENDING_CLOCK_RTT_STALE_MS: u64 =
    crate::control::trusted_time::MAX_CLOCK_SAMPLE_RTT_MS * 2;

#[derive(Default)]
struct PendingClockRttSlot {
    in_flight: u32,
    sent_at: Option<ContinuousInstant>,
    last_sent_at: Option<ContinuousInstant>,
}

impl PendingClockRttSlot {
    fn on_send(&mut self, now: ContinuousInstant) {
        if self.in_flight > 0 {
            let stale = self.last_sent_at.is_some_and(|prev| {
                now.saturating_duration_since(prev)
                    >= Duration::from_millis(PENDING_CLOCK_RTT_STALE_MS)
            });
            if stale {
                self.in_flight = 1;
                self.sent_at = Some(now);
                self.last_sent_at = Some(now);
                return;
            }
            // Overlapping same-kind request in flight: invalidate RTT sampling
            // for this entire overlapping batch until in_flight drains back to 0.
            self.in_flight = self.in_flight.saturating_add(1);
            self.sent_at = None;
            self.last_sent_at = Some(now);
        } else {
            self.in_flight = 1;
            self.sent_at = Some(now);
            self.last_sent_at = Some(now);
        }
    }

    fn on_send_failed(&mut self) {
        if self.in_flight > 0 {
            self.in_flight -= 1;
        }
        if self.in_flight == 0 {
            self.sent_at = None;
            self.last_sent_at = None;
        }
    }

    fn on_response(&mut self) -> Option<ContinuousInstant> {
        if self.in_flight == 0 {
            self.sent_at = None;
            self.last_sent_at = None;
            return None;
        }
        self.in_flight -= 1;
        if self.in_flight == 0 {
            self.last_sent_at = None;
            self.sent_at.take()
        } else {
            // Still draining an ambiguous overlapping batch: discard sample.
            self.sent_at = None;
            None
        }
    }

    fn clear(&mut self) {
        self.in_flight = 0;
        self.sent_at = None;
        self.last_sent_at = None;
    }
}

#[derive(Default)]
struct PendingControlClockRtt {
    handshake: PendingClockRttSlot,
    registration: PendingClockRttSlot,
    refresh_grant: PendingClockRttSlot,
    pull_device_list: PendingClockRttSlot,
}

impl PendingControlClockRtt {
    fn clear(&mut self) {
        self.handshake.clear();
        self.registration.clear();
        self.refresh_grant.clear();
        self.pull_device_list.clear();
    }

    fn slot_mut(&mut self, kind: ControlClockSampleKind) -> &mut PendingClockRttSlot {
        match kind {
            ControlClockSampleKind::Handshake => &mut self.handshake,
            ControlClockSampleKind::Registration => &mut self.registration,
            ControlClockSampleKind::RefreshGatewayGrant => &mut self.refresh_grant,
            ControlClockSampleKind::PullDeviceList => &mut self.pull_device_list,
        }
    }
}

#[derive(Clone, Debug)]
struct DormantQueuedPacket {
    raw: Vec<u8>,
    protocol: Protocol,
    transport_protocol: u8,
    request_id: Option<u64>,
    deadline: Option<Instant>,
}

#[derive(Clone)]
pub struct ControlSession {
    shadow: super::manifest_shadow::ShadowCoordinator,
    pub(crate) traffic: Arc<super::traffic::ControlTraffic>,
    channel: Http3Channel,
    config: Arc<RuntimeConfig>,
    auth_request: Arc<RwLock<AuthRequestConfig>>,
    exit_node_state: Arc<RwLock<ExitNodeLocalState>>,
    data_plane: SharedDataPlane,
    data_plane_stats: DataPlaneStats,
    nat_test: NatTest,
    negotiated_capabilities: Arc<RwLock<HashSet<String>>>,
    registration_nonce: Arc<RwLock<Option<Vec<u8>>>>,
    handshake_flight: Arc<Mutex<HandshakeFlightState>>,
    last_control_packet_at_ms: Arc<AtomicU64>,
    unanswered_heartbeats: Arc<std::sync::atomic::AtomicU32>,
    reconnect_failure_count: Arc<std::sync::atomic::AtomicU32>,
    last_registration_reject_handshake_at_ms: Arc<AtomicU64>,
    last_device_auth_retry_at_ms: Arc<AtomicU64>,
    control_online: Arc<AtomicBool>,
    offline_data_plane_active: Arc<AtomicBool>,
    autonomous_recovery_handler: Arc<RwLock<Option<Arc<dyn Fn(Ipv4Addr) -> bool + Send + Sync>>>>,
    trusted_time: Arc<TrustedTimeState>,
    pending_clock_rtt: Arc<Mutex<PendingControlClockRtt>>,
    sync_clock: Arc<TrustedSyncClock>,
    sync_scheduler: Arc<Mutex<ControlSyncScheduler>>,
    dormant_queue: Arc<Mutex<Vec<DormantQueuedPacket>>>,
    all_peers_autonomous_check: Arc<RwLock<Option<Arc<dyn Fn() -> bool + Send + Sync>>>>,
    on_control_dial_failed: Arc<RwLock<Option<Arc<dyn Fn() + Send + Sync>>>>,
    wake_tx: Arc<Mutex<Option<mpsc::Sender<()>>>>,
    pending_manifest_pull_after_connect: Arc<AtomicBool>,
    upgrade_required_reason: Arc<RwLock<Option<String>>>,
    upgrade_required_attempts: Arc<std::sync::atomic::AtomicU32>,
    upgrade_required_backoff_until_ms: Arc<AtomicU64>,
}

impl ControlSession {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        channel: Http3Channel,
        config: Arc<RuntimeConfig>,
        auth_request: Arc<RwLock<AuthRequestConfig>>,
        exit_node_state: Arc<RwLock<ExitNodeLocalState>>,
        data_plane: SharedDataPlane,
        data_plane_stats: DataPlaneStats,
        nat_test: NatTest,
        negotiated_capabilities: Arc<RwLock<HashSet<String>>>,
        trusted_time: Arc<TrustedTimeState>,
    ) -> Self {
        let traffic = Arc::new(super::traffic::ControlTraffic::default());
        let account_scope = {
            let auth = auth_request.read();
            format!(
                "{}|{}|{}",
                auth.user_id.as_deref().unwrap_or(""),
                config.token,
                config.device_id
            )
        };
        let pull_channel = channel.clone();
        let pull_traffic = traffic.clone();
        let pull_device = data_plane.current_device.clone();
        let shadow = super::manifest_shadow::ShadowCoordinator::new(
            config.server_addr.clone(),
            account_scope,
            Arc::new(move || {
                let Ok(mut packet) = NetPacket::new(vec![0u8; HEAD_LEN]) else {
                    return false;
                };
                packet.set_source(pull_device.load().virtual_ip);
                packet.set_destination(CONTROL_VIP);
                packet.set_default_version();
                packet.set_initial_ttl(MAX_TTL);
                packet.set_protocol(Protocol::Service);
                packet.set_transport_protocol(service_packet::Protocol::ManifestShadowPull.into());
                let ok = pull_channel.send_packet(&packet).is_ok();
                pull_traffic.record_send(&packet, ok);
                ok
            }),
            trusted_time.clone(),
        );
        let sync_clock = Arc::new(TrustedSyncClock::new(trusted_time.clone()));
        let sync_state_path = std::env::var("SDL_MANIFEST_CACHE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var("SDL_MANIFEST_SHADOW_CACHE_DIR")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .map(|dir| {
                super::sync_scheduler::default_sync_state_path(std::path::Path::new(dir.trim()))
            });
        let sync_scheduler = Arc::new(Mutex::new(ControlSyncScheduler::new(
            sync_state_path,
            &config.device_id,
            sync_clock.now_mono_ms(),
        )));
        Self {
            channel,
            shadow,
            traffic,
            config,
            auth_request,
            exit_node_state,
            data_plane,
            data_plane_stats,
            nat_test,
            negotiated_capabilities,
            registration_nonce: Arc::new(RwLock::new(None)),
            handshake_flight: Arc::new(Mutex::new(HandshakeFlightState::default())),
            last_control_packet_at_ms: Arc::new(AtomicU64::new(0)),
            unanswered_heartbeats: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            reconnect_failure_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            last_registration_reject_handshake_at_ms: Arc::new(AtomicU64::new(0)),
            last_device_auth_retry_at_ms: Arc::new(AtomicU64::new(0)),
            control_online: Arc::new(AtomicBool::new(false)),
            offline_data_plane_active: Arc::new(AtomicBool::new(false)),
            autonomous_recovery_handler: Arc::new(RwLock::new(None)),
            trusted_time,
            pending_clock_rtt: Arc::new(Mutex::new(PendingControlClockRtt::default())),
            sync_clock,
            sync_scheduler,
            dormant_queue: Arc::new(Mutex::new(Vec::new())),
            all_peers_autonomous_check: Arc::new(RwLock::new(None)),
            on_control_dial_failed: Arc::new(RwLock::new(None)),
            wake_tx: Arc::new(Mutex::new(None)),
            pending_manifest_pull_after_connect: Arc::new(AtomicBool::new(false)),
            upgrade_required_reason: Arc::new(RwLock::new(None)),
            upgrade_required_attempts: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            upgrade_required_backoff_until_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn discard_control_response_time(&self, kind: ControlClockSampleKind) {
        let _ = self.pending_clock_rtt.lock().slot_mut(kind).on_response();
    }

    pub(crate) fn observe_control_response_time(
        &self,
        kind: ControlClockSampleKind,
        server_time_unix_ms: i64,
    ) -> bool {
        let sent_at = self.pending_clock_rtt.lock().slot_mut(kind).on_response();
        if server_time_unix_ms <= 0 {
            return false;
        }
        let Some(sent_at) = sent_at else {
            return false;
        };
        let rtt = ContinuousInstant::now().saturating_duration_since(sent_at);
        let prev_source = self.trusted_time.diagnostics().source;
        let accepted = self
            .trusted_time
            .observe_control_time(server_time_unix_ms, rtt);
        if accepted && prev_source != crate::control::ClockSource::Control {
            // Wake gateway maintenance immediately so any session that hit
            // client_clock_skew during pre-anchor cold start retries Hello at once.
            self.data_plane.gateway_sessions.wake_maintenance();
        }
        accepted
    }

    pub(crate) fn set_all_peers_autonomous_check(
        &self,
        check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) {
        *self.all_peers_autonomous_check.write() = Some(check);
    }

    pub(crate) fn set_on_control_dial_failed(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.on_control_dial_failed.write() = Some(cb);
    }

    pub(crate) fn wake_scheduler(&self) {
        if let Some(tx) = self.wake_tx.lock().as_ref() {
            let _ = tx.send(());
        }
    }

    pub(crate) fn is_dormant(&self) -> bool {
        self.sync_scheduler.lock().is_dormant()
    }

    pub(crate) fn apply_sync_policy_update(&self, update: SchedulerPolicyUpdate) {
        let now_mono = self.sync_clock.now_mono_ms();
        let should_wake = {
            let mut sched = self.sync_scheduler.lock();
            sched.apply_policy_update(update, now_mono);
            sched.mode() == ControlSyncMode::Persistent && sched.is_dormant()
        };
        if should_wake {
            self.wake_scheduler();
        }
    }

    pub(crate) fn on_verified_manifest_window(
        &self,
        revision: u64,
        issuance_seq: u64,
        issued_at_unix_ms: i64,
        expires_at_unix_ms: i64,
        member_authorized_until_unix_ms: i64,
    ) {
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler.lock().on_verified_manifest_window(
            revision,
            issuance_seq,
            issued_at_unix_ms,
            expires_at_unix_ms,
            member_authorized_until_unix_ms,
            now_unix,
            now_mono,
        );
    }

    pub(crate) fn filter_non_expired_gateway_grants(
        &self,
        grants: Vec<crate::proto::message::GatewayAccessGrant>,
    ) -> Vec<crate::proto::message::GatewayAccessGrant> {
        let sched = self.sync_scheduler.lock();
        grants
            .into_iter()
            .filter(|g| {
                let hard_exp = if g.hard_expire_unix_ms > 0 {
                    g.hard_expire_unix_ms
                } else {
                    g.ticket_expire_unix_ms
                };
                if sched.is_gateway_grant_stale_expired(&g.gateway_id, hard_exp) {
                    log::warn!(
                        "rejecting stale already-expired gateway grant gateway_id={} hard_expire_unix_ms={}",
                        g.gateway_id,
                        hard_exp
                    );
                    false
                } else {
                    true
                }
            })
            .collect()
    }

    pub(crate) fn update_scheduler_gateway_grants(&self, grants: Vec<GrantScheduleEntry>) {
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler
            .lock()
            .update_gateway_grants(grants, now_unix, now_mono);
    }

    pub(crate) fn on_checkin_completed(&self, manifest_expiry_advanced: bool) {
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler
            .lock()
            .on_checkin_completed(now_unix, now_mono, manifest_expiry_advanced);
    }

    pub(crate) fn trigger_ondemand_sync(&self, pull_manifest: bool) {
        let now_mono = self.sync_clock.now_mono_ms();
        let connected = {
            let mut sched = self.sync_scheduler.lock();
            let is_connected = sched.connection_state() == ControlConnectionState::Connected
                && self.is_control_online();
            if is_connected {
                sched.touch_activity(now_mono);
            } else {
                if pull_manifest {
                    self.pending_manifest_pull_after_connect
                        .store(true, Ordering::SeqCst);
                }
                sched.request_urgent_wakeup(now_mono);
            }
            is_connected
        };
        if connected && pull_manifest {
            let _ = self.send_service_header_only(service_packet::Protocol::ManifestShadowPull);
        } else if !connected {
            self.wake_scheduler();
        }
    }

    pub(crate) fn poll_gateway_hard_deadlines(
        &self,
    ) -> Vec<crate::control::sync_scheduler::ExpiredGatewayTicket> {
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler
            .lock()
            .check_gateway_hard_deadlines(now_unix, now_mono)
    }

    pub(crate) fn poll_manifest_hard_deadline(
        &self,
    ) -> Option<crate::control::sync_scheduler::ExpiredManifestWindow> {
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler
            .lock()
            .check_manifest_hard_deadline(now_unix, now_mono)
    }

    #[cfg(test)]
    pub(crate) fn check_hard_deadlines_at(
        &self,
        now_unix_ms: i64,
        now_mono_ms: u64,
    ) -> Vec<crate::control::sync_scheduler::HardDeadlineEvent> {
        self.sync_scheduler
            .lock()
            .check_hard_deadlines(now_unix_ms, now_mono_ms)
    }

    pub(crate) fn is_manifest_deadline_still_expired(
        &self,
        expired: &crate::control::sync_scheduler::ExpiredManifestWindow,
    ) -> bool {
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler
            .lock()
            .is_manifest_deadline_still_expired(expired, now_unix, now_mono)
    }

    pub fn control_sync_status_snapshot(&self) -> ControlSyncStatusSnapshot {
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler
            .lock()
            .status_snapshot(now_unix, now_mono)
    }

    fn flush_dormant_queue(&self) {
        let queued: Vec<DormantQueuedPacket> = {
            let mut q = self.dormant_queue.lock();
            std::mem::take(&mut *q)
        };
        let mut sent_status = false;
        for entry in queued {
            let expired = entry.deadline.is_some_and(|dl| Instant::now() >= dl);
            if !expired {
                if let Ok(pkt) = NetPacket::new(entry.raw) {
                    if pkt.protocol() == Protocol::Service
                        && service_packet::Protocol::from(pkt.transport_protocol())
                            == service_packet::Protocol::ClientStatusInfo
                    {
                        sent_status = true;
                    }
                    let _ = self.send_packet_direct(&pkt);
                }
            }
            self.sync_scheduler
                .lock()
                .on_interactive_request_done(self.sync_clock.now_mono_ms());
        }
        if !sent_status && self.exit_node_state.read().enabled {
            let _ = self.send_client_status_report_packet();
        }
        if self
            .pending_manifest_pull_after_connect
            .swap(false, Ordering::SeqCst)
        {
            let _ = self.send_service_header_only(service_packet::Protocol::ManifestShadowPull);
        }
        let now_unix = self.sync_clock.now_unix_ms();
        if self
            .sync_scheduler
            .lock()
            .should_coalesce_grant_refresh(now_unix)
        {
            let _ = self.send_refresh_gateway_grant_request(&self.data_plane.gateway_sessions, false);
        }
    }

    fn exit_node_requires_live_control(&self) -> bool {
        exit_node_state_requires_live_control(&self.exit_node_state.read())
    }

    pub fn wake_for_interactive_control(&self) {
        let now_mono = self.sync_clock.now_mono_ms();
        let mut sched = self.sync_scheduler.lock();
        if sched.is_dormant() {
            sched.request_urgent_wakeup(now_mono);
            drop(sched);
            self.wake_scheduler();
        } else {
            sched.touch_activity(now_mono);
        }
    }

    fn try_enter_dormant_atomic(&self) -> bool {
        if self.exit_node_requires_live_control() {
            return false;
        }
        let all_autonomous = self
            .all_peers_autonomous_check
            .read()
            .as_ref()
            .map_or(false, |f| f());
        let now_mono = self.sync_clock.now_mono_ms();
        let mut sched = self.sync_scheduler.lock();
        if !sched.try_enter_dormant(now_mono, all_autonomous) {
            return false;
        }
        // Atomic state transition under sync_scheduler lock:
        // mark transport unavailable, close HTTP/3 stream, clear CONTROL_VIP route
        // and old in-flight state, NEVER emit ErrorType::Disconnect, keep full data plane!
        self.control_online.store(false, Ordering::SeqCst);
        self.offline_data_plane_active.store(true, Ordering::SeqCst);
        self.last_control_packet_at_ms.store(0, Ordering::Relaxed);
        self.unanswered_heartbeats.store(0, Ordering::Relaxed);
        self.pending_clock_rtt.lock().clear();
        self.clear_in_flight_handshake();
        self.channel.reset_connection();
        self.clear_negotiated_capabilities();
        self.data_plane.route_manager.clear_peer(&CONTROL_VIP);
        drop(sched);
        log::info!(
            "control session entered Dormant mode (HTTP/3 closed; verified authority and data plane preserved)"
        );
        true
    }

    pub(crate) fn set_autonomous_recovery_handler(
        &self,
        handler: Arc<dyn Fn(Ipv4Addr) -> bool + Send + Sync>,
    ) {
        *self.autonomous_recovery_handler.write() = Some(handler);
    }

    pub(crate) fn mark_control_online(&self) {
        {
            let mut flight = self.handshake_flight.lock();
            self.control_online.store(true, Ordering::SeqCst);
            flight.clear();
        }
        self.reset_reconnect_backoff();
        self.offline_data_plane_active
            .store(false, Ordering::Relaxed);
        let now_unix = self.sync_clock.now_unix_ms();
        let now_mono = self.sync_clock.now_mono_ms();
        self.sync_scheduler
            .lock()
            .on_control_connected(now_unix, now_mono);
        self.flush_dormant_queue();
    }

    pub(crate) fn mark_control_offline(&self) {
        self.control_online.store(false, Ordering::Relaxed);
        self.sync_scheduler
            .lock()
            .on_control_disconnected(self.sync_clock.now_mono_ms());
    }

    pub(crate) fn mark_offline_cold_start_active(&self) {
        self.offline_data_plane_active
            .store(true, Ordering::Relaxed);
    }

    pub(crate) fn clear_offline_cold_start_active(&self) {
        self.offline_data_plane_active
            .store(false, Ordering::Relaxed);
    }

    pub(crate) fn is_control_online(&self) -> bool {
        self.control_online.load(Ordering::Relaxed)
    }

    pub fn current_device(&self) -> CurrentDeviceInfo {
        self.data_plane.current_device()
    }

    pub(crate) fn cancel_dormant_request(
        &self,
        protocol: Protocol,
        transport_protocol: u8,
        request_id: u64,
    ) -> usize {
        let now_mono = self.sync_clock.now_mono_ms();
        let mut sched = self.sync_scheduler.lock();
        let mut q = self.dormant_queue.lock();
        let before = q.len();
        q.retain(|entry| {
            !(entry.protocol == protocol
                && entry.transport_protocol == transport_protocol
                && entry.request_id == Some(request_id))
        });
        let removed = before.saturating_sub(q.len());
        for _ in 0..removed {
            sched.on_interactive_request_done(now_mono);
        }
        removed
    }

    pub fn send_packet<B: AsRef<[u8]>>(&self, packet: &NetPacket<B>) -> io::Result<()> {
        self.send_packet_with_interactive_meta(packet, false, None, None)
    }

    fn send_packet_with_interactive<B: AsRef<[u8]>>(
        &self,
        packet: &NetPacket<B>,
        force_interactive: bool,
    ) -> io::Result<()> {
        self.send_packet_with_interactive_meta(packet, force_interactive, None, None)
    }

    fn send_packet_with_interactive_meta<B: AsRef<[u8]>>(
        &self,
        packet: &NetPacket<B>,
        force_interactive: bool,
        request_id: Option<u64>,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let is_bootstrap = packet.protocol() == Protocol::Service
            && matches!(
                service_packet::Protocol::from(packet.transport_protocol()),
                service_packet::Protocol::HandshakeRequest
                    | service_packet::Protocol::RegistrationRequest
                    | service_packet::Protocol::DeviceAuthRequest
                    | service_packet::Protocol::DeviceAuthProof
            );
        if !is_bootstrap {
            let is_interactive = packet_is_interactive_for_dormant(
                packet.protocol(),
                packet.transport_protocol(),
                force_interactive,
            );
            let now_mono = self.sync_clock.now_mono_ms();
            let mut sched = self.sync_scheduler.lock();
            let defer_for_offline_or_dormant = sched.is_dormant() || !self.is_control_online();
            if defer_for_offline_or_dormant {
                if !is_interactive {
                    // Never wake Dormant or write to closed stream for background status/ping.
                    return Ok(());
                }
                let mut q = self.dormant_queue.lock();
                // Prune any already-expired queued interactive entries so timed-out
                // requests never occupy queue slots or leak pending_interactive_requests.
                let now = Instant::now();
                let before_prune = q.len();
                q.retain(|entry| entry.deadline.is_none_or(|dl| now < dl));
                for _ in 0..before_prune.saturating_sub(q.len()) {
                    sched.on_interactive_request_done(now_mono);
                }
                if q.len() < 32 {
                    let dispatch = sched.on_interactive_request(now_mono);
                    if dispatch == InteractiveDispatch::WakeAndQueue {
                        q.push(DormantQueuedPacket {
                            raw: packet.buffer().as_ref().to_vec(),
                            protocol: packet.protocol(),
                            transport_protocol: packet.transport_protocol(),
                            request_id,
                            deadline,
                        });
                        drop(q);
                        drop(sched);
                        self.wake_scheduler();
                        return Ok(());
                    }
                } else {
                    drop(q);
                    drop(sched);
                    self.wake_scheduler();
                    return Ok(());
                }
            } else if is_interactive {
                sched.touch_activity(now_mono);
            }
        }
        self.send_packet_direct(packet)
    }

    fn send_packet_direct<B: AsRef<[u8]>>(&self, packet: &NetPacket<B>) -> io::Result<()> {
        if let Ok(control_addr) = parse_control_address(&self.config.server_addr) {
            self.channel
                .update_server_name(control_addr.server_name().to_string());
        }
        let clock_sample_kind = if packet.protocol() == Protocol::Service {
            match service_packet::Protocol::from(packet.transport_protocol()) {
                service_packet::Protocol::HandshakeRequest => {
                    Some(ControlClockSampleKind::Handshake)
                }
                service_packet::Protocol::RegistrationRequest => {
                    Some(ControlClockSampleKind::Registration)
                }
                service_packet::Protocol::RefreshGatewayGrantRequest => {
                    Some(ControlClockSampleKind::RefreshGatewayGrant)
                }
                service_packet::Protocol::PullDeviceList => {
                    Some(ControlClockSampleKind::PullDeviceList)
                }
                _ => None,
            }
        } else {
            None
        };
        let sent_at = clock_sample_kind.map(|_| ContinuousInstant::now());
        if let (Some(kind), Some(ts)) = (clock_sample_kind, sent_at) {
            self.pending_clock_rtt.lock().slot_mut(kind).on_send(ts);
        }
        let result = self.channel.send_packet(packet);
        self.traffic.record_send(packet, result.is_ok());
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                if let Some(kind) = clock_sample_kind {
                    self.pending_clock_rtt
                        .lock()
                        .slot_mut(kind)
                        .on_send_failed();
                }
                if e.kind() == io::ErrorKind::NotConnected {
                    self.force_reconnect_without_callback(format!(
                        "control packet enqueue failed: {:?}",
                        e
                    ));
                }
                Err(e)
            }
        }
    }

    pub fn current_handshake_seq(&self) -> u64 {
        self.handshake_flight.lock().seq
    }

    pub fn current_registration_nonce_prefix(&self) -> String {
        let guard = self.registration_nonce.read();
        guard
            .as_deref()
            .map(nonce_prefix_hex)
            .unwrap_or_else(|| "none".to_string())
    }

    pub fn clear_in_flight_handshake(&self) {
        self.handshake_flight.lock().clear();
    }

    pub(crate) fn try_accept_handshake_response(&self) -> Option<u64> {
        self.handshake_flight
            .lock()
            .try_accept_handshake_response(Instant::now())
    }

    pub(crate) fn cancel_in_flight_handshake(&self, seq: u64) {
        self.handshake_flight.lock().cancel(seq);
    }

    pub(crate) fn try_enter_applying_registration(&self) -> Option<RegistrationApplyGuard> {
        let seq = self
            .handshake_flight
            .lock()
            .try_enter_applying_registration()?;
        Some(RegistrationApplyGuard {
            handshake_flight: self.handshake_flight.clone(),
            seq,
        })
    }

    pub(crate) fn accept_registration_error_response(&self) -> bool {
        self.handshake_flight.lock().accept_registration_error()
    }

    #[cfg(test)]
    pub(crate) fn channel_for_test(&self) -> &Http3Channel {
        &self.channel
    }

    pub fn try_send_handshake(&self) -> io::Result<Option<u64>> {
        self.try_send_handshake_at(Instant::now())
    }

    pub(crate) fn try_send_handshake_at(&self, now: Instant) -> io::Result<Option<u64>> {
        let (seq, timed_out) = {
            let mut flight = self.handshake_flight.lock();
            if self.control_online.load(Ordering::SeqCst) {
                log::debug!(
                    "suppressing control handshake because control session is already online"
                );
                return Ok(None);
            }
            match flight.try_begin(now, HANDSHAKE_IN_FLIGHT_TIMEOUT) {
                Ok(v) => v,
                Err(active_seq) => {
                    log::debug!(
                        "suppressing duplicate control handshake while handshake_seq={} is still in flight",
                        active_seq
                    );
                    return Ok(None);
                }
            }
        };
        if timed_out {
            self.record_reconnect_failure();
            self.pending_clock_rtt.lock().clear();
            self.registration_nonce.write().take();
            // Tear down the old Control HTTP/3 connection before starting a new
            // handshake so a late HandshakeResponse from the timed-out attempt
            // cannot arrive and trigger a RegistrationRequest signed with a
            // superseded nonce.
            self.channel.reset_connection();
            log::warn!(
                "previous control handshake timed out without completing registration; reset control connection and starting handshake_seq={}",
                seq
            );
        }
        self.clear_negotiated_capabilities();
        let request_packet = match handshake_request_packet() {
            Ok(pkt) => pkt,
            Err(err) => {
                self.handshake_flight.lock().cancel(seq);
                return Err(err);
            }
        };
        if let Err(err) = self.send_packet(&request_packet) {
            self.handshake_flight.lock().cancel(seq);
            return Err(err);
        }
        Ok(Some(seq))
    }

    pub fn send_handshake(&self) -> io::Result<()> {
        let _ = self.try_send_handshake()?;
        Ok(())
    }

    pub fn try_send_registration_reject_recovery_handshake(&self) -> io::Result<bool> {
        let now_ms = crate::handle::now_time() as u64;
        if !retry_cooldown_elapsed(
            self.last_registration_reject_handshake_at_ms
                .load(Ordering::Relaxed),
            now_ms,
            REGISTRATION_REJECT_HANDSHAKE_COOLDOWN,
        ) {
            return Ok(false);
        }
        loop {
            let last_attempt_at = self
                .last_registration_reject_handshake_at_ms
                .load(Ordering::Relaxed);
            if !retry_cooldown_elapsed(
                last_attempt_at,
                now_ms,
                REGISTRATION_REJECT_HANDSHAKE_COOLDOWN,
            ) {
                return Ok(false);
            }
            if self
                .last_registration_reject_handshake_at_ms
                .compare_exchange(
                    last_attempt_at,
                    now_ms,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                break;
            }
        }
        match self.try_send_handshake() {
            Ok(Some(seq)) => {
                log::info!("发送注册拒绝恢复握手请求, handshake_seq={}", seq);
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(err) => {
                self.last_registration_reject_handshake_at_ms
                    .store(0, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    pub fn try_retry_device_auth_after_challenge_expired(&self) -> anyhow::Result<bool> {
        let now_ms = crate::handle::now_time() as u64;
        if !retry_cooldown_elapsed(
            self.last_device_auth_retry_at_ms.load(Ordering::Relaxed),
            now_ms,
            DEVICE_AUTH_CHALLENGE_EXPIRED_RETRY_COOLDOWN,
        ) {
            return Ok(false);
        }
        loop {
            let last_attempt_at = self.last_device_auth_retry_at_ms.load(Ordering::Relaxed);
            if !retry_cooldown_elapsed(
                last_attempt_at,
                now_ms,
                DEVICE_AUTH_CHALLENGE_EXPIRED_RETRY_COOLDOWN,
            ) {
                return Ok(false);
            }
            if self
                .last_device_auth_retry_at_ms
                .compare_exchange(
                    last_attempt_at,
                    now_ms,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                break;
            }
        }
        if let Err(err) = self.send_device_auth_request() {
            self.last_device_auth_retry_at_ms
                .store(0, Ordering::Relaxed);
            return Err(err);
        }
        Ok(true)
    }

    pub fn start<Call: SdlCallback, F>(
        &self,
        stop_manager: StopManager,
        call: Call,
        on_packet: F,
    ) -> anyhow::Result<()>
    where
        F: Fn(Vec<u8>, crate::transport::TransportEndpoint) + Send + Sync + 'static,
    {
        // Wrap on_packet so every packet received on the control channel
        // automatically updates the liveness timestamp — no address-based
        // detection needed at the call site.
        let last_ts = self.last_control_packet_at_ms.clone();
        let unanswered = self.unanswered_heartbeats.clone();
        let wrapped = move |data: Vec<u8>, endpoint: crate::transport::TransportEndpoint| {
            last_ts.store(crate::handle::now_time() as u64, Ordering::Relaxed);
            unanswered.store(0, Ordering::Relaxed);
            on_packet(data, endpoint);
        };
        let control_session = self.clone();
        self.channel
            .start(stop_manager.clone(), wrapped, move |reason| {
                if control_session.is_dormant() {
                    // Expected clean HTTP/3 close after entering Dormant mode.
                    return;
                }
                control_session.record_reconnect_failure();
                control_session.force_reconnect_without_callback(reason);
            })?;
        let (stop_sender, stop_receiver) = mpsc::channel::<()>();
        let (wake_sender, wake_receiver) = mpsc::channel::<()>();
        *self.wake_tx.lock() = Some(wake_sender.clone());
        let worker = stop_manager.add_listener("controlSession".into(), move || {
            let _ = stop_sender.send(());
            let _ = wake_sender.send(());
        })?;
        let control_session = self.clone();
        thread::Builder::new()
            .name("controlSession".into())
            .spawn(move || {
                control_session.run(call, stop_receiver, wake_receiver);
                drop(worker);
            })?;
        Ok(())
    }

    fn maintain_connection<Call: SdlCallback>(
        &self,
        call: &Call,
        connect_count: &mut usize,
    ) -> io::Result<()> {
        if !self.is_control_online() {
            *connect_count += 1;
            self.resolve_and_update_server_addr();
            let server_addr = self.channel.server_addr();
            if server_addr.ip().is_unspecified() || server_addr.port() == 0 {
                self.record_reconnect_failure();
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "control address {} is currently unresolved",
                        self.config.server_addr
                    ),
                ));
            }
            call.connect(ConnectInfo::new(*connect_count, server_addr));
            match self.try_send_handshake() {
                Ok(Some(seq)) => {
                    log::info!("发送握手请求, handshake_seq={}, {:?}", seq, self.config);
                }
                Ok(None) => {}
                Err(e) => {
                    log::warn!("{:?}", e);
                    self.record_reconnect_failure();
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn record_reconnect_failure(&self) {
        self.reconnect_failure_count.fetch_add(1, Ordering::Relaxed);
    }

    fn reset_reconnect_backoff(&self) {
        self.reconnect_failure_count.store(0, Ordering::Relaxed);
    }

    fn reconnect_delay(&self) -> Duration {
        let now_mono = self.sync_clock.now_mono_ms();
        let upgrade_until = self
            .upgrade_required_backoff_until_ms
            .load(Ordering::Relaxed);
        if upgrade_until > now_mono {
            let remaining_ms = upgrade_until
                .saturating_sub(now_mono)
                .min(UPGRADE_REQUIRED_MAX_BACKOFF.as_millis() as u64);
            return Duration::from_millis(remaining_ms);
        }
        control_reconnect_delay(
            self.reconnect_failure_count.load(Ordering::Relaxed),
            CONTROL_RECONNECT_INITIAL_DELAY,
            CONTROL_RECONNECT_MAX_DELAY,
        )
    }

    pub(crate) fn record_upgrade_required(&self, detail: String) {
        let attempt = self
            .upgrade_required_attempts
            .fetch_add(1, Ordering::Relaxed);
        let backoff = control_reconnect_delay(
            attempt,
            UPGRADE_REQUIRED_INITIAL_BACKOFF,
            UPGRADE_REQUIRED_MAX_BACKOFF,
        );
        let now_mono = self.sync_clock.now_mono_ms();
        self.upgrade_required_backoff_until_ms.store(
            now_mono.saturating_add(backoff.as_millis() as u64),
            Ordering::Relaxed,
        );
        *self.upgrade_required_reason.write() = Some(detail);
        // Drop the rejected control connection so the run loop sleeps for the
        // long upgrade-required backoff instead of keeping an unusable stream.
        let _ = self.force_reconnect_without_callback(format!(
            "control registration requires client upgrade; deferring next check by {}s",
            backoff.as_secs()
        ));
    }

    pub(crate) fn clear_upgrade_required(&self) {
        self.upgrade_required_attempts.store(0, Ordering::Relaxed);
        self.upgrade_required_backoff_until_ms
            .store(0, Ordering::Relaxed);
        *self.upgrade_required_reason.write() = None;
    }

    pub fn upgrade_required_status(&self) -> Option<String> {
        self.upgrade_required_reason.read().clone()
    }

    fn mark_control_disconnected<Call: SdlCallback>(&self, call: &Call, reason: String) {
        if !self.force_reconnect_without_callback(reason.clone()) {
            return;
        }
        call.error(ErrorInfo::new_msg(
            ErrorType::Disconnect,
            format!("{reason}; existing gateway/p2p data plane is kept"),
        ));
    }

    fn force_reconnect_without_callback(&self, reason: String) -> bool {
        let was_online = self.control_online.swap(false, Ordering::Relaxed);
        self.sync_scheduler
            .lock()
            .on_control_disconnected(self.sync_clock.now_mono_ms());
        let offline_data_plane = self.offline_data_plane_active.load(Ordering::Relaxed);
        if !was_online && (offline_data_plane || self.current_device().status.offline()) {
            return false;
        }
        self.last_control_packet_at_ms.store(0, Ordering::Relaxed);
        self.unanswered_heartbeats.store(0, Ordering::Relaxed);
        self.pending_clock_rtt.lock().clear();
        self.clear_in_flight_handshake();
        self.channel.reset_connection();
        if !offline_data_plane {
            self.data_plane
                .change_connection_status(ConnectStatus::Connecting);
            self.data_plane.reset_peer_epoch();
            self.data_plane
                .gateway_grant_policy_rev
                .store(0, Ordering::Relaxed);
        }
        self.clear_negotiated_capabilities();
        self.data_plane.route_manager.clear_peer(&CONTROL_VIP);
        log::warn!("{reason}");
        true
    }

    fn run<Call: SdlCallback>(
        &self,
        call: Call,
        stop_receiver: mpsc::Receiver<()>,
        wake_receiver: mpsc::Receiver<()>,
    ) {
        let mut connect_count = 0usize;
        let mut last_connect_at = Instant::now()
            .checked_sub(CONTROL_RECONNECT_INITIAL_DELAY)
            .unwrap_or_else(Instant::now);
        let mut last_heartbeat_at = Instant::now()
            .checked_sub(CONTROL_HEARTBEAT_INTERVAL)
            .unwrap_or_else(Instant::now);
        let mut last_status_report_at = Instant::now();
        let mut status_report_delay = Duration::from_secs(60);
        let mut last_public_addr_at = Instant::now()
            .checked_sub(Duration::from_secs(3))
            .unwrap_or_else(Instant::now);
        let mut public_addr_delay = Duration::from_secs(3);
        let mut last_relay_repunch_at = Instant::now();
        let mut last_periodic_repunch_target = None;
        let mut last_mapping_report_at: Option<Instant> = None;
        let mut last_initial_manifest_pull_at = Instant::now()
            .checked_sub(Duration::from_secs(2))
            .unwrap_or_else(Instant::now);
        loop {
            if stop_receiver.try_recv().is_ok() {
                break;
            }
            if !self.is_control_online() {
                // Dormant mode: sleep silently without dialing Control until
                // scheduled Check-in, urgent wakeup, or interactive request.
                if self.is_dormant() {
                    let now_unix = self.sync_clock.now_unix_ms();
                    let now_mono = self.sync_clock.now_mono_ms();
                    let (due, wait_ms) = {
                        let mut sched = self.sync_scheduler.lock();
                        let next_at = sched.next_checkin_at_unix_ms(now_unix);
                        let due = sched.is_checkin_due(now_unix);
                        if due {
                            sched.begin_wakeup_dial(now_mono);
                        }
                        (due, (next_at - now_unix).max(0) as u64)
                    };
                    if !due {
                        let sleep_dur = Duration::from_millis(wait_ms.min(500));
                        let _ = wake_receiver.recv_timeout(sleep_dur);
                        continue;
                    }
                    // Wake up for Check-in!
                    last_connect_at = Instant::now()
                        .checked_sub(CONTROL_RECONNECT_INITIAL_DELAY)
                        .unwrap_or_else(Instant::now);
                }

                let reconnect_delay = self.reconnect_delay();
                if last_connect_at.elapsed() >= reconnect_delay {
                    last_connect_at = Instant::now();
                    if let Err(e) = self.maintain_connection(&call, &mut connect_count) {
                        let now_unix = self.sync_clock.now_unix_ms();
                        let now_mono = self.sync_clock.now_mono_ms();
                        self.sync_scheduler
                            .lock()
                            .on_control_attempt_failed(now_unix, now_mono);
                        if let Some(cb) = self.on_control_dial_failed.read().clone() {
                            cb();
                        }
                        if !self.offline_data_plane_active.load(Ordering::Relaxed) {
                            call.error(ErrorInfo::new_msg(
                                ErrorType::Disconnect,
                                format!("connect:{},error:{:?}", self.channel.server_addr(), e),
                            ));
                        } else {
                            log::debug!(
                                "control reconnect deferred during offline/dormant data plane: {:?}",
                                e
                            );
                        }
                    }
                }
                let sleep_dur = remaining_interval(last_connect_at, reconnect_delay)
                    .min(Duration::from_millis(500));
                let _ = wake_receiver.recv_timeout(sleep_dur);
                continue;
            }
            let (ondemand_mode, has_active_grants, has_verified_manifest) = {
                let sched = self.sync_scheduler.lock();
                (
                    sched.mode() == ControlSyncMode::OnDemand,
                    sched.has_active_gateway_grants(),
                    sched.has_verified_manifest(),
                )
            };
            if ondemand_mode
                && has_active_grants
                && has_verified_manifest
                && !self.exit_node_requires_live_control()
            {
                if self.try_enter_dormant_atomic() {
                    continue;
                }
                // In OnDemand mode with active Gateway grants and verified Manifest,
                // suppress 10s Control heartbeats and periodic ClientStatusInfo reports
                // while waiting for the short 5s grace window.
                let _ = wake_receiver.recv_timeout(Duration::from_millis(250));
                continue;
            }
            if ondemand_mode
                && !has_verified_manifest
                && last_initial_manifest_pull_at.elapsed() >= Duration::from_secs(2)
            {
                last_initial_manifest_pull_at = Instant::now();
                // Request a DeviceList snapshot so Control returns the full
                // ManifestShadowHint (including network_key + instance_id scope)
                // once all initial members finish binding and rev=1 is published.
                let _ = self.send_service_header_only(service_packet::Protocol::PullDeviceList);
            }
            let unanswered = self.unanswered_heartbeats.load(Ordering::Relaxed);
            if unanswered >= CONTROL_UNANSWERED_HEARTBEATS_BEFORE_RECONNECT {
                self.mark_control_disconnected(
                    &call,
                    format!(
                        "control session idle with {} unanswered heartbeats ({}s), reconnecting",
                        unanswered,
                        u64::from(unanswered) * CONTROL_HEARTBEAT_INTERVAL.as_secs()
                    ),
                );
                continue;
            }
            if last_heartbeat_at.elapsed() >= CONTROL_HEARTBEAT_INTERVAL {
                last_heartbeat_at = Instant::now();
                let unanswered = self.unanswered_heartbeats.fetch_add(1, Ordering::Relaxed) + 1;
                if unanswered == CONTROL_UNANSWERED_HEARTBEATS_BEFORE_RECONNECT - 1 {
                    log::warn!(
                        "control session idle: {} unanswered heartbeats ({}s), keeping session active",
                        unanswered,
                        u64::from(unanswered) * CONTROL_HEARTBEAT_INTERVAL.as_secs()
                    );
                } else {
                    log::debug!("sending control heartbeat ping, unanswered={}", unanswered);
                }
                match self.send_server_heartbeat(self.data_plane.peer_epoch()) {
                    Ok(_) => self.reset_reconnect_backoff(),
                    Err(e) => log::warn!("heartbeat err={:?}", e),
                }
                try_refresh_gateway_grant(self, &self.data_plane.gateway_sessions);
            }
            if last_status_report_at.elapsed() >= status_report_delay {
                if let Err(e) = self.send_client_status_report_packet() {
                    log::warn!("{:?}", e)
                }
                last_status_report_at = Instant::now();
                status_report_delay = Duration::from_secs(10 * 60);
            }
            let direct_routes_enabled = !self
                .data_plane
                .route_manager
                .use_channel_type()
                .is_only_relay();
            if direct_routes_enabled
                && last_mapping_report_at.is_none_or(|at| at.elapsed() >= Duration::from_secs(5))
                && self.nat_test.has_mapping_change()
            {
                last_mapping_report_at = Some(Instant::now());
                if let Err(err) =
                    self.send_status_report_packet(PunchTriggerReason::StatusReportOnly)
                {
                    log::debug!("could not advertise updated UDP mapping: {err}");
                }
            }
            if direct_routes_enabled && last_public_addr_at.elapsed() >= public_addr_delay {
                if let Err(e) = self.nat_test.request_public_addr() {
                    log::warn!("{:?}", e);
                }
                last_public_addr_at = Instant::now();
                public_addr_delay = self.nat_test.public_addr_retry_delay();
            }
            if direct_routes_enabled && last_relay_repunch_at.elapsed() >= RELAY_REPUNCH_INTERVAL {
                let peers_missing_direct_route = self.peers_missing_direct_route();
                if let Some(target) = next_periodic_repunch_target(
                    &peers_missing_direct_route,
                    last_periodic_repunch_target,
                ) {
                    log::info!(
                        "periodic repunch requested for peer without direct route: {} ({} candidates)",
                        target,
                        peers_missing_direct_route.len()
                    );
                    // A target-less ManualRequest fan-outs to every online peer in control.
                    // Periodic recovery must stay bounded; payload-triggered recovery remains
                    // immediate and targeted for the peer that needs it.
                    self.request_direct_recovery_for(target);
                    last_periodic_repunch_target = Some(target);
                }
                last_relay_repunch_at = Instant::now();
            }
            let mut next_delay =
                remaining_interval(last_heartbeat_at, CONTROL_HEARTBEAT_INTERVAL).min(
                    remaining_interval(last_status_report_at, status_report_delay),
                );
            if direct_routes_enabled {
                next_delay = next_delay
                    .min(remaining_interval(last_public_addr_at, public_addr_delay))
                    .min(remaining_interval(
                        last_relay_repunch_at,
                        RELAY_REPUNCH_INTERVAL,
                    ));
            }
            if stop_receiver.recv_timeout(next_delay).is_ok() {
                break;
            }
        }
    }

    fn peers_missing_direct_route(&self) -> Vec<std::net::Ipv4Addr> {
        self.data_plane
            .peer_table
            .read()
            .values()
            .filter(|info| info.status.is_online())
            // Idle peers intentionally do not drive periodic coordination;
            // their next payload claims a one-shot recovery request instead.
            .filter(|info| {
                self.data_plane
                    .route_manager
                    .is_peer_active(&info.virtual_ip)
            })
            .filter_map(|info| {
                (self
                    .data_plane
                    .route_manager
                    .direct_path_count(&info.virtual_ip)
                    == 0)
                    .then_some(info.virtual_ip)
            })
            .collect()
    }

    pub fn send_server_heartbeat(&self, epoch: u16) -> anyhow::Result<()> {
        let mut packet = NetPacket::new(vec![0u8; HEAD_LEN + 4])?;
        let current_device = self.current_device();
        packet.set_default_version();
        packet.set_protocol(Protocol::Control);
        packet.set_transport_protocol(crate::protocol::control_packet::Protocol::Ping.into());
        packet.set_initial_ttl(5);
        packet.set_source(current_device.virtual_ip);
        packet.set_destination(CONTROL_VIP);
        let mut ping = PingPacket::new(packet.payload_mut())?;
        ping.set_time(crate::handle::now_time() as u16);
        ping.set_epoch(epoch);
        self.send_packet(&packet)?;
        Ok(())
    }

    pub fn send_service_payload(
        &self,
        transport: service_packet::Protocol,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        self.send_service_payload_with_interactive(transport, payload, false)
    }

    fn send_service_payload_with_interactive(
        &self,
        transport: service_packet::Protocol,
        payload: &[u8],
        force_interactive: bool,
    ) -> anyhow::Result<()> {
        let mut packet = NetPacket::new(vec![0u8; HEAD_LEN + payload.len()])?;
        let current_device = self.current_device();
        packet.set_source(current_device.virtual_ip);
        packet.set_destination(CONTROL_VIP);
        packet.set_default_version();
        packet.set_initial_ttl(MAX_TTL);
        packet.set_protocol(Protocol::Service);
        packet.set_transport_protocol(transport.into());
        packet.set_payload(payload)?;
        self.send_packet_with_interactive(&packet, force_interactive)?;
        Ok(())
    }

    pub fn send_service_header_only(
        &self,
        transport: service_packet::Protocol,
    ) -> anyhow::Result<()> {
        self.send_service_payload(transport, &[])
    }

    /// Sends a registration request with the caller's explicit IP change policy.
    /// SDL's own reconnect path uses `register_with_configured_ip_policy` instead.
    pub fn send_registration_request(
        &self,
        is_fast: bool,
        allow_ip_change: bool,
    ) -> anyhow::Result<()> {
        let ip = self
            .config
            .ip
            .or_else(|| Some(self.current_device().virtual_ip));
        self.send_registration_request_for_ip(ip, is_fast, allow_ip_change)
    }

    pub(crate) fn register_with_configured_ip_policy(&self) -> anyhow::Result<()> {
        let (ip, allow_ip_change) =
            registration_ip_policy(self.config.ip, self.current_device().virtual_ip);
        self.send_registration_request_for_ip(ip, false, allow_ip_change)
    }

    fn send_registration_request_for_ip(
        &self,
        ip: Option<Ipv4Addr>,
        is_fast: bool,
        allow_ip_change: bool,
    ) -> anyhow::Result<()> {
        // P5-03: peer keys are established exclusively via Noise_XX. Populate
        // field 11 (`online_kx_pub`) with 32 ephemeral random non-key placeholder
        // bytes solely to preserve `sdl-registration-proof-v1` wire compatibility.
        let mut online_kx_placeholder = vec![0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut online_kx_placeholder);
        let Some(nonce) = self
            .registration_nonce
            .read()
            .clone()
            .filter(|nonce| !nonce.is_empty())
        else {
            anyhow::bail!(
                "control handshake did not provide registration_nonce; refusing unsigned registration (P5-03)"
            );
        };
        let registration_signature = build_registration_signature(
            &self.config.device_id,
            &self.config.device_pub_key,
            &self.config.token,
            &online_kx_placeholder,
            &nonce,
        )?;
        let packet = registrar::registration_request_packet(
            self.config.token.clone(),
            self.config.device_id.clone(),
            self.config.device_pub_key.clone(),
            online_kx_placeholder,
            registration_signature,
            self.config.name.clone(),
            ip,
            is_fast,
            allow_ip_change,
        )?;
        self.send_packet(&packet)?;
        Ok(())
    }

    pub fn send_device_auth_request(&self) -> anyhow::Result<()> {
        let auth_request = self.auth_request.read();
        let (Some(user_id), Some(group), Some(ticket)) = (
            auth_request.user_id.as_ref(),
            auth_request.group.as_ref(),
            auth_request.ticket.as_ref(),
        ) else {
            anyhow::bail!("auth-device requires user/group/ticket");
        };
        let packet = registrar::device_auth_request_packet(
            user_id.clone(),
            group.clone(),
            self.config.device_id.clone(),
            ticket.clone(),
            self.config.device_pub_key.clone(),
        )?;
        self.send_packet(&packet)?;
        Ok(())
    }

    pub fn send_device_auth_proof(&self, challenge: &DeviceAuthChallenge) -> anyhow::Result<()> {
        let signature = build_device_auth_signature(
            &self.config.device_id,
            &self.config.device_pub_key,
            &challenge.challenge_id,
            &challenge.nonce,
        )?;
        let packet = registrar::device_auth_proof_packet(
            challenge.challenge_id.clone(),
            self.config.device_id.clone(),
            self.config.device_pub_key.clone(),
            signature,
        )?;
        self.send_packet(&packet)?;
        Ok(())
    }

    pub fn send_device_rename_request(
        &self,
        request_id: u64,
        new_name: String,
        timeout: Option<Duration>,
    ) -> anyhow::Result<()> {
        let current_device = self.current_device();
        if current_device.virtual_ip.is_unspecified() {
            anyhow::bail!("cannot rename device before registration");
        }
        let packet = registrar::device_rename_request_packet(
            request_id,
            current_device.virtual_ip,
            self.config.device_id.clone(),
            new_name,
        )?;
        let deadline = timeout.map(|dur| Instant::now() + dur);
        self.send_packet_with_interactive_meta(&packet, true, Some(request_id), deadline)?;
        Ok(())
    }

    pub fn send_refresh_gateway_grant_request(
        &self,
        gateway_sessions: &GatewaySessions,
        force_reissue: bool,
    ) -> anyhow::Result<()> {
        let current_device = self.current_device();
        let virtual_ip = u32::from(current_device.virtual_ip);
        if virtual_ip == 0 {
            anyhow::bail!("cannot refresh gateway grant before registration");
        }
        let snapshot = gateway_sessions.current_grant_snapshot();
        let request = RefreshGatewayGrantRequest {
            virtual_ip,
            device_id: self.config.device_id.clone(),
            last_session_id: snapshot.as_ref().map(|v| v.session_id).unwrap_or(0),
            last_policy_rev: self
                .data_plane
                .gateway_grant_policy_rev
                .load(Ordering::Relaxed),
            force_reissue,
            ..Default::default()
        };
        let payload = request.write_to_bytes()?;
        self.send_service_payload(
            service_packet::Protocol::RefreshGatewayGrantRequest,
            &payload,
        )
    }

    pub fn report_client_status(&self) {
        if let Err(e) = self.send_client_status_report_packet() {
            log::warn!("{:?}", e)
        }
    }

    pub fn report_interactive_client_status(&self) {
        if let Err(e) = self.send_status_report_packet_for_target_internal(
            PunchTriggerReason::StatusReportOnly,
            None,
            true,
        ) {
            log::warn!("{:?}", e)
        }
    }

    pub fn supports_udp_endpoint_report_v1(&self) -> bool {
        self.has_capability(CAPABILITY_UDP_ENDPOINT_REPORT_V1)
    }

    pub fn set_negotiated_capabilities(&self, capabilities: &[String]) {
        let mut negotiated = self.negotiated_capabilities.write();
        negotiated.clear();
        negotiated.extend(capabilities.iter().cloned());
        let shadow_ok = negotiated.contains(super::manifest_shadow::MANIFEST_SHADOW_CAPABILITY);
        drop(negotiated);
        self.shadow.set_negotiated(shadow_ok);
    }

    pub fn set_registration_nonce(&self, nonce: Vec<u8>) {
        *self.registration_nonce.write() = (!nonce.is_empty()).then_some(nonce);
    }

    pub(crate) fn record_manifest_trust_roots(
        &self,
        issuer: &str,
        keys: &[crate::proto::message::ManifestTrustKey],
    ) {
        if let Err(err) = self
            .shadow
            .record_control_manifest_trust_roots(issuer, keys)
        {
            log::warn!("manifest trust root update rejected: {}", err);
        }
    }

    fn clear_negotiated_capabilities(&self) {
        self.shadow.set_negotiated(false);
        self.negotiated_capabilities.write().clear();
        *self.registration_nonce.write() = None;
    }

    fn has_capability(&self, capability: &str) -> bool {
        self.negotiated_capabilities.read().contains(capability)
    }

    pub(crate) fn shadow_enabled(&self) -> bool {
        super::manifest_shadow::pilot_enabled()
            && self.has_capability(super::manifest_shadow::MANIFEST_SHADOW_CAPABILITY)
    }

    pub(crate) fn manifest_authority_negotiated(&self) -> bool {
        self.shadow_enabled()
            && self.has_capability(super::manifest_authority::MANIFEST_AUTHORITY_CAPABILITY)
    }

    #[allow(dead_code)]
    pub(crate) fn peer_handshake_noise_xx_negotiated(&self) -> bool {
        self.has_capability(crate::data_plane::peer_handshake::PEER_HANDSHAKE_NOISE_XX_CAPABILITY)
    }

    #[allow(dead_code)]
    pub(crate) fn noise_only_peer_crypto_negotiated(&self) -> bool {
        self.has_capability(crate::data_plane::peer_handshake::NOISE_ONLY_PEER_CRYPTO_CAPABILITY)
    }

    pub(crate) fn set_on_verified_manifest(
        &self,
        cb: super::manifest_shadow::VerifiedManifestCallback,
    ) {
        self.shadow.set_on_verified_manifest(cb);
    }

    pub(crate) fn observe_shadow_hint(
        &self,
        hint: Option<crate::proto::message::ManifestShadowHint>,
    ) {
        if self.shadow_enabled() {
            self.shadow.observe_hint(hint);
        }
    }

    pub(crate) fn receive_control_shadow_manifest(&self, wire: &[u8]) {
        if super::manifest_shadow::pilot_enabled() {
            self.shadow.receive_envelope(
                wire.to_vec(),
                super::manifest_shadow::ManifestEnvelopeSource::OnlineControl,
                None,
            );
        }
    }

    pub(crate) fn receive_peer_catchup_manifest(
        &self,
        wire: &[u8],
        on_complete: super::manifest_shadow::EnvelopeCompleteCallback,
    ) {
        if super::manifest_shadow::pilot_enabled() {
            self.shadow.receive_envelope(
                wire.to_vec(),
                super::manifest_shadow::ManifestEnvelopeSource::PeerCatchup,
                Some(on_complete),
            );
        } else {
            on_complete(super::manifest_shadow::VerifiedManifestApplyOutcome::RetryableFailure);
        }
    }

    pub(crate) fn seed_offline_manifest_scope(&self, network_key: String, instance_id: [u8; 16]) {
        self.shadow.seed_offline_scope(network_key, instance_id);
    }

    pub(crate) fn load_persisted_manifest_for_cold_start(
        &self,
        issuer: &str,
        network_key: &str,
        instance_id: &[u8; 16],
        now_ms: i64,
    ) -> Result<Option<super::manifest_shadow::StagedShadowManifest>, super::manifest_shadow::ShadowVerifyError>
    {
        self.shadow
            .load_persisted_for_cold_start(issuer, network_key, instance_id, now_ms)
    }

    pub fn manifest_shadow_snapshot(&self) -> Option<serde_json::Value> {
        self.shadow.diagnostics_json()
    }

    pub fn request_punch_status_report_with_nat_ready(&self, reason: PunchTriggerReason) {
        self.spawn_status_report_with_nat_ready(reason);
    }

    /// Requests direct-route recovery for the peer that just carried payload.
    /// The target keeps control from selecting an unrelated online peer when
    /// several peers are present in the virtual network.
    pub fn request_direct_recovery_for(&self, target: std::net::Ipv4Addr) {
        if let Some(handler) = self.autonomous_recovery_handler.read().clone() {
            if handler(target) {
                return;
            }
        }
        self.spawn_status_report_with_nat_ready_for_target(
            PunchTriggerReason::PunchTriggerManualRequest,
            Some(target),
        );
    }

    /// Re-advertises connectivity after a local suspend/resume transition.
    /// Unlike the normal status path, this deliberately discards and refreshes
    /// a previously known NAT mapping before control sees the report.
    pub fn refresh_nat_and_report_punch_status(&self, reason: PunchTriggerReason) {
        self.nat_test.invalidate_public_mapping();
        let control_session = self.clone();
        thread::Builder::new()
            .name("underlayRecovery".into())
            .spawn(move || {
                if let Err(err) = control_session.nat_test.probe_after_underlay_change() {
                    log::warn!("underlay NAT refresh failed: {:?}", err);
                }
                if !control_session.nat_test.has_public_udp_endpoints() {
                    let _ = control_session.nat_test.request_public_addr();
                    control_session
                        .nat_test
                        .wait_for_public_udp_endpoint(Duration::from_secs(2));
                }
                if let Err(err) = control_session.send_status_report_packet(reason) {
                    log::warn!("underlay status report failed: {:?}", err);
                }
            })
            .expect("underlay recovery");
    }

    fn spawn_status_report_with_nat_ready(&self, reason: PunchTriggerReason) {
        self.spawn_status_report_with_nat_ready_for_target(reason, None);
    }

    fn spawn_status_report_with_nat_ready_for_target(
        &self,
        reason: PunchTriggerReason,
        recovery_punch_target: Option<std::net::Ipv4Addr>,
    ) {
        let control_session = self.clone();
        thread::Builder::new()
            .name("statusReport".into())
            .spawn(move || {
                if !control_session.nat_test.has_public_udp_endpoints() {
                    if let Err(e) = control_session.nat_test.request_public_addr() {
                        log::warn!("{:?}", e);
                    }
                    control_session
                        .nat_test
                        .wait_for_public_udp_endpoint(Duration::from_secs(2));
                }
                if let Err(e) = control_session
                    .send_status_report_packet_for_target(reason, recovery_punch_target)
                {
                    log::warn!("{:?}", e)
                }
            })
            .expect("statusReport");
    }

    pub fn send_client_status_report_packet(&self) -> io::Result<()> {
        self.send_status_report_packet(PunchTriggerReason::StatusReportOnly)
    }

    fn send_status_report_packet(&self, reason: PunchTriggerReason) -> io::Result<()> {
        self.send_status_report_packet_for_target(reason, None)
    }

    fn send_status_report_packet_for_target(
        &self,
        reason: PunchTriggerReason,
        recovery_punch_target: Option<std::net::Ipv4Addr>,
    ) -> io::Result<()> {
        self.send_status_report_packet_for_target_internal(reason, recovery_punch_target, false)
    }

    fn send_status_report_packet_for_target_internal(
        &self,
        reason: PunchTriggerReason,
        recovery_punch_target: Option<std::net::Ipv4Addr>,
        force_interactive: bool,
    ) -> io::Result<()> {
        let device_info = self.current_device();
        if device_info.status.offline() {
            return Ok(());
        }
        // Direct-route health is independent of the peer activity display, so
        // maintained P2P routes remain visible to control while a peer is idle.
        let routes = self.data_plane.route_manager.snapshot_direct_routes();
        let mut message = ClientStatusInfo::new();
        message.source = device_info.virtual_ip.into();
        message.recovery_punch_target = recovery_punch_target.map(u32::from).unwrap_or_default();
        let mode = self.data_plane.route_manager.use_channel_type();
        message.preferred_channel_mode = protobuf::EnumOrUnknown::new(match mode {
            crate::data_plane::use_channel_type::UseChannelType::Auto => {
                crate::proto::message::ChannelMode::CHANNEL_MODE_AUTO
            }
            crate::data_plane::use_channel_type::UseChannelType::P2p => {
                crate::proto::message::ChannelMode::CHANNEL_MODE_DIRECT
            }
            crate::data_plane::use_channel_type::UseChannelType::Relay => {
                crate::proto::message::ChannelMode::CHANNEL_MODE_RELAY
            }
        });
        let exit_node_state = self.exit_node_state.read().clone();
        message.exit_node_advertised = exit_node_state.enabled;
        message.exit_node_local_ready = exit_node_state.enabled && exit_node_state.local_ready;
        for (ip, _) in routes {
            let mut item = RouteItem::new();
            item.next_ip = ip.into();
            message.p2p_list.push(item);
        }
        message.up_stream = self.data_plane_stats.up_traffic_total();
        message.down_stream = self.data_plane_stats.down_traffic_total();
        let mapping_changed = self.nat_test.take_mapping_change();
        let nat_info = self.nat_test.nat_info();
        message.nat_type = protobuf::EnumOrUnknown::new(if nat_info.nat_type.is_cone() {
            PunchNatType::Cone
        } else {
            PunchNatType::Symmetric
        });
        message.public_udp_endpoints = nat_info
            .public_udp_endpoints
            .iter()
            .map(|addr| {
                let mut endpoint = PunchEndpoint::new();
                endpoint.port = u32::from(addr.port());
                match addr {
                    std::net::SocketAddr::V4(addr) => {
                        endpoint.ip = u32::from(*addr.ip());
                    }
                    std::net::SocketAddr::V6(addr) => {
                        endpoint.ipv6 = addr.ip().octets().to_vec();
                    }
                }
                endpoint
            })
            .collect();
        message.local_udp_endpoints = nat_info
            .local_udp_endpoints()
            .into_iter()
            .map(|addr| {
                let mut endpoint = PunchEndpoint::new();
                endpoint.port = u32::from(addr.port());
                match addr {
                    std::net::SocketAddr::V4(addr) => {
                        endpoint.ip = u32::from(*addr.ip());
                    }
                    std::net::SocketAddr::V6(addr) => {
                        endpoint.ipv6 = addr.ip().octets().to_vec();
                    }
                }
                endpoint
            })
            .collect();
        message.punch_trigger_reason = protobuf::EnumOrUnknown::new(reason);
        let result = message
            .write_to_bytes()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("up_status_packet {:?}", e)))
            .and_then(|buf| {
                self.send_service_payload_with_interactive(
                    service_packet::Protocol::ClientStatusInfo,
                    &buf,
                    force_interactive,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
            });
        if result.is_err() && mapping_changed {
            self.nat_test.mark_mapping_changed();
        }
        result
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.channel.server_addr()
    }

    pub fn is_control_addr(&self, addr: SocketAddr) -> bool {
        let server = self.channel.server_addr();
        if server == addr {
            return true;
        }
        // Handle IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)
        match (server.ip(), addr.ip()) {
            (IpAddr::V4(s), IpAddr::V6(a)) => {
                if let Some(v4) = a.to_ipv4_mapped() {
                    return s == v4 && server.port() == addr.port();
                }
            }
            (IpAddr::V6(s), IpAddr::V4(a)) => {
                if let Some(v4) = s.to_ipv4_mapped() {
                    return v4 == a && server.port() == addr.port();
                }
            }
            _ => {}
        }
        false
    }

    fn resolve_and_update_server_addr(&self) {
        let control_addr = match parse_control_address(&self.config.server_addr) {
            Ok(control_addr) => control_addr,
            Err(e) => {
                log::error!("控制地址解析失败:{:?},addr={}", e, self.config.server_addr);
                return;
            }
        };
        match dns_query_all(control_addr.authority()) {
            Ok(addrs) => {
                log::info!("domain {} addr {:?}", control_addr.authority(), addrs);
                match address_choose(addrs) {
                    Ok(addr) => {
                        let old = self.channel.server_addr();
                        if addr != old {
                            log::info!("服务端地址变化,旧地址:{}，新地址:{}", old, addr);
                            self.channel.update_server_addr(addr);
                        }
                    }
                    Err(e) => {
                        log::error!(
                            "域名地址选择失败:{:?},domain={}",
                            e,
                            control_addr.authority()
                        );
                    }
                }
            }
            Err(e) => {
                log::error!("域名解析失败:{:?},domain={}", e, control_addr.authority());
            }
        }
    }
}

const REGISTRATION_PROOF_DOMAIN: &[u8] = b"sdl-registration-proof-v1";

pub(crate) fn build_registration_signed_payload(
    nonce: &[u8],
    group: &str,
    device_id: &str,
    device_pub_key: &[u8],
    online_kx_pub: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(
        REGISTRATION_PROOF_DOMAIN.len()
            + nonce.len()
            + group.len()
            + device_id.len()
            + device_pub_key.len()
            + online_kx_pub.len()
            + 24,
    );
    append_len_prefixed(&mut payload, REGISTRATION_PROOF_DOMAIN);
    append_len_prefixed(&mut payload, nonce);
    append_len_prefixed(&mut payload, group.as_bytes());
    append_len_prefixed(&mut payload, device_id.as_bytes());
    append_len_prefixed(&mut payload, device_pub_key);
    append_len_prefixed(&mut payload, online_kx_pub);
    payload
}

fn build_registration_signature(
    device_id: &str,
    device_pub_key: &[u8],
    group: &str,
    online_kx_pub: &[u8],
    nonce: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let payload =
        build_registration_signed_payload(nonce, group, device_id, device_pub_key, online_kx_pub);
    sign_device_payload(device_id, &payload)
}

fn build_device_auth_signature(
    device_id: &str,
    device_pub_key: &[u8],
    challenge_id: &str,
    nonce: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(
        challenge_id.len() + device_id.len() + nonce.len() + device_pub_key.len() + 16,
    );
    append_len_prefixed(&mut payload, challenge_id.as_bytes());
    append_len_prefixed(&mut payload, nonce);
    append_len_prefixed(&mut payload, device_id.as_bytes());
    append_len_prefixed(&mut payload, device_pub_key);
    sign_device_payload(device_id, &payload)
}

fn append_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn handshake_request_packet() -> io::Result<NetPacket<Vec<u8>>> {
    let mut request = HandshakeRequest::new();
    request.version = crate::build_version_string();
    if super::manifest_shadow::pilot_enabled() {
        request
            .capabilities
            .push(super::manifest_shadow::MANIFEST_SHADOW_CAPABILITY.into());
        request
            .capabilities
            .push(super::manifest_authority::MANIFEST_AUTHORITY_CAPABILITY.into());
        request
            .capabilities
            .push(super::manifest_authority::OFFLINE_COLD_START_CAPABILITY.into());
        request
            .capabilities
            .push(crate::data_plane::peer_handshake::PEER_HANDSHAKE_NOISE_XX_CAPABILITY.into());
        let disable_noise_only_cap = std::env::var("SDL_TEST_DISABLE_NOISE_ONLY_CRYPTO_CAP")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if !disable_noise_only_cap {
            request
                .capabilities
                .push(crate::data_plane::peer_handshake::NOISE_ONLY_PEER_CRYPTO_CAPABILITY.into());
        }
    }
    let legacy_caps_override = std::env::var("SDL_TEST_DISABLE_ONDEMAND_CAP")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let legacy_punch_override = std::env::var("SDL_TEST_DISABLE_AUTONOMOUS_PUNCH_CAP")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    request
        .capabilities
        .push(crate::data_plane::gateway_session::hrw::HRW_RENDEZVOUS_CAPABILITY.into());
    if !legacy_punch_override {
        request
            .capabilities
            .push(crate::data_plane::autonomous_punch::CAPABILITY_PEER_PUNCH_COORD_V1.into());
    }
    if super::manifest_shadow::pilot_enabled() {
        request
            .capabilities
            .push(super::manifest_sync::PEER_MANIFEST_SYNC_CAPABILITY.into());
        if !legacy_caps_override && !legacy_punch_override {
            request
                .capabilities
                .push(super::manifest_sync::ONDEMAND_CONTROL_CAPABILITY.into());
        }
    }
    request
        .capabilities
        .push(CAPABILITY_UDP_ENDPOINT_REPORT_V1.to_string());
    request
        .capabilities
        .push(super::manifest_authority::GATEWAY_TICKET_V2_CAPABILITY.to_string());
    request
        .capabilities
        .push(crate::transport::gateway_udp_envelope::CAPABILITY_GATEWAY_UDP_V2.to_string());
    let bytes = request
        .write_to_bytes()
        .map_err(|e| io::Error::other(format!("handshake_request_packet {:?}", e)))?;
    let buf = vec![0u8; HEAD_LEN + bytes.len()];
    let mut net_packet = NetPacket::new(buf)?;
    net_packet.set_default_version();
    net_packet.set_destination(CONTROL_VIP);
    net_packet.set_source(HANDSHAKE_SOURCE_IP);
    net_packet.set_protocol(Protocol::Service);
    net_packet.set_transport_protocol(service_packet::Protocol::HandshakeRequest.into());
    net_packet.set_initial_ttl(MAX_TTL);
    net_packet.set_payload(&bytes)?;
    Ok(net_packet)
}

fn next_periodic_repunch_target(
    peers: &[std::net::Ipv4Addr],
    last_target: Option<std::net::Ipv4Addr>,
) -> Option<std::net::Ipv4Addr> {
    let mut peers = peers.to_vec();
    peers.sort_unstable();
    last_target
        .and_then(|last| peers.iter().copied().find(|peer| *peer > last))
        .or_else(|| peers.first().copied())
}

fn try_refresh_gateway_grant(control_session: &ControlSession, gateway_sessions: &GatewaySessions) {
    if !control_session.is_control_online() {
        return;
    }
    let current_device = control_session.current_device();
    if !current_device.status.online() {
        return;
    }
    let Some(snapshot) = gateway_sessions.current_grant_snapshot() else {
        return;
    };
    let now_ms = crate::handle::now_time() as i64;
    let Some(force_reissue) = gateway_grant_refresh_mode(
        snapshot.soft_refresh_after_unix_ms,
        snapshot.hard_expire_unix_ms,
        snapshot.ticket_expire_unix_ms,
        gateway_sessions.last_refresh_requested_at_ms(),
        now_ms,
    ) else {
        return;
    };
    match control_session.send_refresh_gateway_grant_request(gateway_sessions, force_reissue) {
        Err(e) => {
            log::warn!("gateway grant refresh send failed: {:?}", e);
        }
        Ok(_) => {
            gateway_sessions.mark_refresh_requested();
            if force_reissue {
                log::warn!(
                    "gateway grant ticket missing or expired, requested force reissue refresh"
                );
            } else {
                log::info!("gateway grant nearing expiration, requested dedicated refresh");
            }
        }
    }
}

fn gateway_grant_refresh_mode(
    soft_refresh_after_unix_ms: i64,
    hard_expire_unix_ms: i64,
    ticket_expire_unix_ms: i64,
    last_refresh_requested_at_ms: i64,
    now_ms: i64,
) -> Option<bool> {
    if last_refresh_requested_at_ms > 0
        && now_ms.saturating_sub(last_refresh_requested_at_ms)
            < GATEWAY_GRANT_REFRESH_RETRY_COOLDOWN.as_millis() as i64
    {
        return None;
    }
    let hard_expire_unix_ms = hard_expire_unix_ms.max(ticket_expire_unix_ms);
    if hard_expire_unix_ms <= 0 {
        return Some(true);
    }
    if now_ms >= hard_expire_unix_ms {
        return Some(true);
    }
    let refresh_after_unix_ms = if soft_refresh_after_unix_ms > 0 {
        soft_refresh_after_unix_ms
    } else {
        hard_expire_unix_ms.saturating_sub(30_000)
    };
    if now_ms < refresh_after_unix_ms {
        return None;
    }
    Some(false)
}

fn retry_cooldown_elapsed(last_attempt_at_ms: u64, now_ms: u64, cooldown: Duration) -> bool {
    last_attempt_at_ms == 0
        || now_ms.saturating_sub(last_attempt_at_ms) >= cooldown.as_millis() as u64
}

fn registration_ip_policy(
    configured_ip: Option<Ipv4Addr>,
    current_ip: Ipv4Addr,
) -> (Option<Ipv4Addr>, bool) {
    match configured_ip {
        Some(ip) => (Some(ip), false),
        // A resumed client prefers its last address, but Control may have
        // reclaimed it while the device was offline.
        None => ((!current_ip.is_unspecified()).then_some(current_ip), true),
    }
}

fn remaining_interval(last_run: Instant, interval: Duration) -> Duration {
    interval.saturating_sub(last_run.elapsed())
}

fn control_reconnect_delay(
    failure_count: u32,
    initial_delay: Duration,
    max_delay: Duration,
) -> Duration {
    if failure_count == 0 {
        return initial_delay;
    }
    let multiplier = 1u32 << failure_count.saturating_sub(1).min(3);
    initial_delay.saturating_mul(multiplier).min(max_delay)
}

fn exit_node_state_requires_live_control(state: &ExitNodeLocalState) -> bool {
    state.enabled || state.selected_identity.is_some()
}

fn packet_is_interactive_for_dormant(
    protocol: Protocol,
    transport_protocol: u8,
    force_interactive: bool,
) -> bool {
    force_interactive
        || (protocol == Protocol::Service
            && matches!(
                service_packet::Protocol::from(transport_protocol),
                service_packet::Protocol::DeviceRenameRequest
                    | service_packet::Protocol::DnsQueryRequest
                    | service_packet::Protocol::ManifestShadowPull
                    | service_packet::Protocol::RefreshGatewayGrantRequest
                    | service_packet::Protocol::DebugCollectResponse
            ))
}

#[cfg(test)]
mod tests {
    use super::{
        control_reconnect_delay, exit_node_state_requires_live_control,
        gateway_grant_refresh_mode, next_periodic_repunch_target,
        packet_is_interactive_for_dormant, registration_ip_policy, remaining_interval,
        retry_cooldown_elapsed,
    };
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use std::time::Instant;

    #[test]
    fn automatic_registration_prefers_previous_ip_but_allows_reassignment() {
        let previous_ip = Ipv4Addr::new(10, 26, 0, 7);
        assert_eq!(
            registration_ip_policy(None, previous_ip),
            (Some(previous_ip), true)
        );
        assert_eq!(
            registration_ip_policy(None, Ipv4Addr::UNSPECIFIED),
            (None, true)
        );
    }

    #[test]
    fn fixed_registration_never_allows_reassignment() {
        let fixed_ip = Ipv4Addr::new(10, 26, 0, 7);
        let previous_ip = Ipv4Addr::new(10, 26, 0, 8);
        assert_eq!(
            registration_ip_policy(Some(fixed_ip), previous_ip),
            (Some(fixed_ip), false)
        );
    }

    #[test]
    fn remaining_interval_sleeps_only_until_the_actual_deadline() {
        let last_run = Instant::now().checked_sub(Duration::from_secs(4)).unwrap();
        let remaining = remaining_interval(last_run, Duration::from_secs(10));
        assert!((Duration::from_secs(5)..=Duration::from_secs(6)).contains(&remaining));
    }

    #[test]
    fn periodic_repunch_rotates_one_target_at_a_time() {
        let peers = [
            Ipv4Addr::new(10, 26, 0, 10),
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(10, 26, 0, 7),
        ];

        assert_eq!(
            next_periodic_repunch_target(&peers, None),
            Some(Ipv4Addr::new(10, 26, 0, 2))
        );
        assert_eq!(
            next_periodic_repunch_target(&peers, Some(Ipv4Addr::new(10, 26, 0, 2))),
            Some(Ipv4Addr::new(10, 26, 0, 7))
        );
        assert_eq!(
            next_periodic_repunch_target(&peers, Some(Ipv4Addr::new(10, 26, 0, 7))),
            Some(Ipv4Addr::new(10, 26, 0, 10))
        );
        assert_eq!(
            next_periodic_repunch_target(&peers, Some(Ipv4Addr::new(10, 26, 0, 10))),
            Some(Ipv4Addr::new(10, 26, 0, 2))
        );
    }

    #[test]
    fn retry_cooldown_elapsed_allows_first_attempt() {
        assert!(retry_cooldown_elapsed(0, 1_000, Duration::from_secs(3)));
    }

    #[test]
    fn retry_cooldown_elapsed_blocks_attempt_inside_window() {
        assert!(!retry_cooldown_elapsed(
            1_000,
            3_999,
            Duration::from_secs(3)
        ));
    }

    #[test]
    fn retry_cooldown_elapsed_allows_attempt_at_boundary() {
        assert!(retry_cooldown_elapsed(1_000, 4_000, Duration::from_secs(3)));
    }

    #[test]
    fn control_reconnect_delay_uses_mild_capped_backoff() {
        let initial = Duration::from_secs(5);
        let max = Duration::from_secs(30);
        assert_eq!(
            control_reconnect_delay(0, initial, max),
            Duration::from_secs(5)
        );
        assert_eq!(
            control_reconnect_delay(1, initial, max),
            Duration::from_secs(5)
        );
        assert_eq!(
            control_reconnect_delay(2, initial, max),
            Duration::from_secs(10)
        );
        assert_eq!(
            control_reconnect_delay(3, initial, max),
            Duration::from_secs(20)
        );
        assert_eq!(
            control_reconnect_delay(4, initial, max),
            Duration::from_secs(30)
        );
        assert_eq!(
            control_reconnect_delay(100, initial, max),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn gateway_grant_refresh_mode_requests_refresh_near_expiry() {
        assert_eq!(
            gateway_grant_refresh_mode(25_000, 120_000, 120_000, 0, 25_000),
            Some(false)
        );
    }

    #[test]
    fn gateway_grant_refresh_mode_forces_reissue_when_ticket_missing() {
        assert_eq!(gateway_grant_refresh_mode(0, 0, 0, 0, 10_000), Some(true));
    }

    #[test]
    fn gateway_grant_refresh_mode_respects_retry_cooldown() {
        assert_eq!(
            gateway_grant_refresh_mode(5_000, 120_000, 120_000, 6_000, 10_000),
            None
        );
    }

    #[test]
    fn gateway_grant_refresh_mode_waits_until_soft_refresh_boundary() {
        assert_eq!(
            gateway_grant_refresh_mode(50_000, 120_000, 120_000, 0, 49_999),
            None
        );
        assert_eq!(
            gateway_grant_refresh_mode(50_000, 120_000, 120_000, 0, 50_000),
            Some(false)
        );
    }

    #[test]
    fn pending_clock_rtt_discards_overlapping_same_kind_requests_and_recovers() {
        use super::{ContinuousInstant, ControlClockSampleKind, PendingControlClockRtt};
        let mut tracker = PendingControlClockRtt::default();
        let t0 = ContinuousInstant::from_millis_for_test(10_000);
        let t3 = t0.saturating_add(Duration::from_secs(3));
        let t5 = t0.saturating_add(Duration::from_secs(5));

        // Request A at 0s, overlapping Request B at 3s -> BOTH responses MUST be discarded!
        tracker
            .slot_mut(ControlClockSampleKind::RefreshGatewayGrant)
            .on_send(t0);
        tracker
            .slot_mut(ControlClockSampleKind::RefreshGatewayGrant)
            .on_send(t3);
        assert_eq!(
            tracker
                .slot_mut(ControlClockSampleKind::RefreshGatewayGrant)
                .on_response(),
            None,
            "response A in overlapping batch must be discarded"
        );
        assert_eq!(
            tracker
                .slot_mut(ControlClockSampleKind::RefreshGatewayGrant)
                .on_response(),
            None,
            "response B in overlapping batch must also be discarded"
        );

        // Next non-overlapping Request C at 5s succeeds cleanly.
        tracker
            .slot_mut(ControlClockSampleKind::RefreshGatewayGrant)
            .on_send(t5);
        assert_eq!(
            tracker
                .slot_mut(ControlClockSampleKind::RefreshGatewayGrant)
                .on_response(),
            Some(t5)
        );

        // A stale unresponded request (> 20s old) must not permanently wedge future samples.
        let t10 = t0.saturating_add(Duration::from_secs(10));
        let t40 = t0.saturating_add(Duration::from_secs(40));
        tracker
            .slot_mut(ControlClockSampleKind::PullDeviceList)
            .on_send(t10);
        tracker
            .slot_mut(ControlClockSampleKind::PullDeviceList)
            .on_send(t40);
        assert_eq!(
            tracker
                .slot_mut(ControlClockSampleKind::PullDeviceList)
                .on_response(),
            Some(t40)
        );
    }

    #[test]
    fn exit_node_requires_live_control_for_provider_or_consumer_only() {
        use crate::core::ExitNodeLocalState;

        let idle = ExitNodeLocalState::default();
        assert!(!exit_node_state_requires_live_control(&idle));

        let provider = ExitNodeLocalState {
            enabled: true,
            ..Default::default()
        };
        assert!(exit_node_state_requires_live_control(&provider));

        let consumer = ExitNodeLocalState {
            selected_identity: Some(crate::core::PeerIdentity::from_device_public_key(
                b"exit-peer-1",
            )),
            ..Default::default()
        };
        assert!(exit_node_state_requires_live_control(&consumer));
    }

    #[test]
    fn interactive_client_status_wakes_dormant_but_background_status_does_not() {
        use crate::protocol::{service_packet, Protocol};

        assert!(!packet_is_interactive_for_dormant(
            Protocol::Service,
            service_packet::Protocol::ClientStatusInfo.into(),
            false,
        ));
        assert!(packet_is_interactive_for_dormant(
            Protocol::Service,
            service_packet::Protocol::ClientStatusInfo.into(),
            true,
        ));
        assert!(packet_is_interactive_for_dormant(
            Protocol::Service,
            service_packet::Protocol::DeviceRenameRequest.into(),
            false,
        ));
    }

    #[test]
    fn urgent_wakeup_from_dormant_allows_redormant_after_reconnect() {
        use crate::control::sync_scheduler::{
            ControlConnectionState, ControlSyncScheduler, GrantScheduleEntry, SchedulerPolicyUpdate,
        };

        let mut sched = ControlSyncScheduler::new(None, "dev-exit-node", 1_000);
        sched.apply_policy_update(
            SchedulerPolicyUpdate {
                ondemand_control_effective: true,
                sync_policy_epoch: 2,
                sync_min_interval_secs: 60,
                sync_max_interval_secs: 120,
                idle_disconnect_grace_secs: 5,
            },
            1_000,
        );
        sched.update_gateway_grants(
            vec![GrantScheduleEntry {
                gateway_id: "gw-1".to_string(),
                soft_refresh_after_unix_ms: 1_000_000,
                hard_expire_unix_ms: 2_000_000,
            }],
            10_000,
            1_000,
        );
        sched.on_verified_manifest_window(
            1,
            1,
            10_000,
            2_000_000,
            2_000_000,
            10_000,
            1_000,
        );
        sched.on_control_connected(10_000, 1_000);
        assert!(sched.try_enter_dormant(7_000, true));
        assert_eq!(sched.connection_state(), ControlConnectionState::Dormant);

        // Consumer wake_for_interactive_control uses request_urgent_wakeup (does not
        // leak pending_interactive_requests).
        sched.request_urgent_wakeup(8_000);
        assert_eq!(sched.next_checkin_at_unix_ms(20_000), 20_000);
        sched.begin_wakeup_dial(8_001);
        assert_eq!(
            sched.connection_state(),
            ControlConnectionState::Reconnecting
        );
        assert!(!sched.is_dormant());

        sched.on_control_connected(21_000, 9_000);
        // After exit node is cleared and idle grace elapses, client can enter Dormant again.
        assert!(sched.try_enter_dormant(15_000, true));
        assert_eq!(sched.connection_state(), ControlConnectionState::Dormant);
    }

    #[test]
    fn control_disconnect_transitions_scheduler_to_reconnecting_for_interactive_queueing() {
        use crate::control::sync_scheduler::{
            ControlConnectionState, ControlSyncScheduler, InteractiveDispatch,
        };

        let mut sched = ControlSyncScheduler::new(None, "dev-disconnect", 0);
        sched.on_control_connected(10_000, 1_000);
        assert_eq!(sched.connection_state(), ControlConnectionState::Connected);

        sched.on_control_disconnected(2_000);
        assert_eq!(
            sched.connection_state(),
            ControlConnectionState::Reconnecting
        );
        assert_eq!(
            sched.on_interactive_request(2_100),
            InteractiveDispatch::WakeAndQueue
        );
    }

    #[test]
    fn ondemand_sync_while_connected_does_not_block_dormant_transition() {
        use crate::control::sync_scheduler::{
            ControlConnectionState, ControlSyncScheduler, GrantScheduleEntry,
            SchedulerPolicyUpdate,
        };

        let mut sched = ControlSyncScheduler::new(None, "dev-sync-connected", 0);
        sched.apply_policy_update(
            SchedulerPolicyUpdate {
                ondemand_control_effective: true,
                sync_policy_epoch: 2,
                sync_min_interval_secs: 60,
                sync_max_interval_secs: 120,
                idle_disconnect_grace_secs: 5,
            },
            1_000,
        );
        sched.update_gateway_grants(
            vec![GrantScheduleEntry {
                gateway_id: "gw-1".to_string(),
                soft_refresh_after_unix_ms: 1_000_000,
                hard_expire_unix_ms: 2_000_000,
            }],
            10_000,
            1_000,
        );
        sched.on_verified_manifest_window(
            2,
            2,
            10_000,
            2_000_000,
            2_000_000,
            10_000,
            1_000,
        );
        sched.on_control_connected(10_000, 1_000);
        // Simulate receiving a GatewayManifestHint while already Connected:
        // touch_activity resets grace without sticking urgent_wakeup_pending=true.
        sched.touch_activity(3_000);
        assert!(!sched.try_enter_dormant(7_999, true));
        assert!(sched.try_enter_dormant(8_000, true));
        assert_eq!(sched.connection_state(), ControlConnectionState::Dormant);
    }

    #[test]
    fn handshake_flight_deduplicates_in_flight_requests_until_cleared_or_timed_out() {
        let mut flight = super::HandshakeFlightState::default();
        let t0 = Instant::now();
        let timeout = Duration::from_secs(10);

        assert_eq!(flight.try_begin(t0, timeout), Ok((1, false)));
        // Duplicate attempts while seq=1 is still within timeout are suppressed.
        assert_eq!(
            flight.try_begin(t0 + Duration::from_millis(500), timeout),
            Err(1)
        );
        assert_eq!(
            flight.try_begin(t0 + Duration::from_secs(9), timeout),
            Err(1)
        );

        // Send failure cancels only the matching sequence.
        flight.cancel(99);
        assert_eq!(
            flight.try_begin(t0 + Duration::from_secs(9), timeout),
            Err(1)
        );
        flight.cancel(1);
        assert_eq!(
            flight.try_begin(t0 + Duration::from_secs(9), timeout),
            Ok((2, false))
        );

        // Timeout allows a retry and flags timed_out=true so caller increments backoff.
        assert_eq!(
            flight.try_begin(t0 + Duration::from_secs(19), timeout),
            Ok((3, true))
        );

        // Explicit clear (e.g. registration succeeded/rejected or connection reset) unlocks immediately.
        flight.clear();
        assert_eq!(
            flight.try_begin(t0 + Duration::from_secs(19), timeout),
            Ok((4, false))
        );

        // HandshakeResponse starts a fresh registration timeout window so a slow
        // handshake (e.g. 9.8s) does not starve registration with only 200ms left.
        let hs_resp_at = t0 + Duration::from_secs(28) + Duration::from_millis(800);
        assert_eq!(flight.try_accept_handshake_response(hs_resp_at), Some(4));
        assert_eq!(
            flight.try_begin(t0 + Duration::from_secs(30), timeout),
            Err(4)
        );
        assert_eq!(
            flight.try_begin(hs_resp_at + Duration::from_secs(9), timeout),
            Err(4)
        );
        assert_eq!(
            flight.try_begin(hs_resp_at + Duration::from_secs(10), timeout),
            Ok((5, true))
        );
    }
}
