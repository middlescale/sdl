//! Phase 4 (`P4-04`) local three-state peer reachability tracker
//! (`Online` | `Offline` | `Unknown`) decoupled from Control presence and from
//! business traffic `idle` state (Architecture §8.1).
//!
//! Invariants:
//! - Read-only queries (`sdl list`) NEVER send any network packet or trigger probes.
//! - `Online` requires an authenticated peer packet (`decrypt_by_route` success
//!   or `Noise_XX` `BusinessAuthorized`) within `REACHABILITY_ONLINE_TTL = 45s`.
//!   Gateway connection alone or Control `DeviceList` NEVER sets `Online`.
//! - `Offline` requires non-list-triggered probe failures covering ALL channel-policy
//!   allowed paths (`Auto`: direct + relay; `P2p`: direct; `Relay`: relay) with
//!   `>= 3` consecutive failures within `REACHABILITY_OFFLINE_TTL = 90s`, AND local
//!   network / gateways must be reachable.
//! - Expired `Online`/`Offline` evidence, unprobed peers, partial path failure,
//!   or local `no_reachable_gateway` / `rendezvous_budget_exhausted` all resolve
//!   to `Unknown` (with `rendezvous_status` reported independently).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::data_plane::use_channel_type::UseChannelType;

pub const REACHABILITY_ONLINE_TTL: Duration = Duration::from_secs(45);
pub const REACHABILITY_OFFLINE_TTL: Duration = Duration::from_secs(90);
pub const OFFLINE_FAILURE_THRESHOLD: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerReachabilityStatus {
    Online,
    Offline,
    Unknown,
}

impl PeerReachabilityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "Online",
            Self::Offline => "Offline",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct PeerReachabilityEntry {
    last_authenticated_rx_at: Option<Instant>,
    direct_failures: u32,
    relay_failures: u32,
    last_direct_failure_at: Option<Instant>,
    last_relay_failure_at: Option<Instant>,
}

#[derive(Default)]
pub struct PeerReachabilityTracker {
    peers: HashMap<Ipv4Addr, PeerReachabilityEntry>,
}

impl PeerReachabilityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a verified, authenticated packet from `peer_vip` (decrypted via
    /// `decrypt_by_route` or `Noise_XX` `BusinessAuthorized` establishment).
    /// Immediately promotes the peer to `Online` and resets failure counters.
    pub fn record_authenticated_rx(&mut self, peer_vip: Ipv4Addr, now: Instant) {
        let entry = self.peers.entry(peer_vip).or_default();
        entry.last_authenticated_rx_at = Some(now);
        entry.direct_failures = 0;
        entry.relay_failures = 0;
        entry.last_direct_failure_at = None;
        entry.last_relay_failure_at = None;
    }

    /// Records a non-list-triggered direct-path probe failure (e.g., direct P2P
    /// heartbeat timeout or direct punch timeout).
    pub fn record_direct_probe_failure(&mut self, peer_vip: Ipv4Addr, now: Instant) {
        let entry = self.peers.entry(peer_vip).or_default();
        if entry
            .last_direct_failure_at
            .is_some_and(|t| now.saturating_duration_since(t) > REACHABILITY_OFFLINE_TTL)
        {
            entry.direct_failures = 0;
        }
        entry.direct_failures = entry.direct_failures.saturating_add(1);
        entry.last_direct_failure_at = Some(now);
    }

    /// Records a non-list-triggered relay/rendezvous probe failure while at least
    /// one Gateway is locally healthy.
    pub fn record_relay_probe_failure(&mut self, peer_vip: Ipv4Addr, now: Instant) {
        let entry = self.peers.entry(peer_vip).or_default();
        if entry
            .last_relay_failure_at
            .is_some_and(|t| now.saturating_duration_since(t) > REACHABILITY_OFFLINE_TTL)
        {
            entry.relay_failures = 0;
        }
        entry.relay_failures = entry.relay_failures.saturating_add(1);
        entry.last_relay_failure_at = Some(now);
    }

    pub fn remove_peer(&mut self, peer_vip: Ipv4Addr) {
        self.peers.remove(&peer_vip);
    }

    pub fn retain_peers(&mut self, allowed: &std::collections::HashSet<Ipv4Addr>) {
        self.peers.retain(|ip, _| allowed.contains(ip));
    }

    /// Pure read-only evaluation of local three-state reachability.
    /// Sends ZERO packets and mutates ZERO state.
    pub fn evaluate(
        &self,
        peer_vip: Ipv4Addr,
        channel_mode: UseChannelType,
        local_gateway_unavailable: bool,
        now: Instant,
    ) -> PeerReachabilityStatus {
        let Some(entry) = self.peers.get(&peer_vip) else {
            return PeerReachabilityStatus::Unknown;
        };

        // 1. Fresh authenticated RX within 45s => Online (independent of business `idle`).
        if let Some(rx_at) = entry.last_authenticated_rx_at {
            if now.saturating_duration_since(rx_at) <= REACHABILITY_ONLINE_TTL {
                return PeerReachabilityStatus::Online;
            }
        }

        // 2. If local side has no reachable gateway (e.g., no_reachable_gateway /
        //    rendezvous_budget_exhausted) and policy permits relay, local failure
        //    evidence is insufficient to claim the remote peer is Offline -> Unknown.
        if local_gateway_unavailable && !channel_mode.is_only_p2p() {
            return PeerReachabilityStatus::Unknown;
        }

        // 3. Check fresh failure evidence within 90s covering ALL allowed paths.
        let direct_failed = entry.direct_failures >= OFFLINE_FAILURE_THRESHOLD
            && entry
                .last_direct_failure_at
                .is_some_and(|t| now.saturating_duration_since(t) <= REACHABILITY_OFFLINE_TTL);
        let relay_failed = entry.relay_failures >= OFFLINE_FAILURE_THRESHOLD
            && entry
                .last_relay_failure_at
                .is_some_and(|t| now.saturating_duration_since(t) <= REACHABILITY_OFFLINE_TTL);

        let all_allowed_paths_failed = match channel_mode {
            UseChannelType::P2p => direct_failed,
            UseChannelType::Relay => relay_failed,
            UseChannelType::Auto => direct_failed && relay_failed,
        };
        if all_allowed_paths_failed {
            PeerReachabilityStatus::Offline
        } else {
            PeerReachabilityStatus::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_state_transitions_ttl_expiry_and_path_coverage() {
        let mut tracker = PeerReachabilityTracker::new();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let t0 = Instant::now();

        // Unprobed peer starts as Unknown (never Online or Offline).
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::Auto, false, t0),
            PeerReachabilityStatus::Unknown
        );

        // Authenticated RX -> Online for 45s, then decays back to Unknown (NOT Offline).
        tracker.record_authenticated_rx(peer, t0);
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::Auto, false, t0 + Duration::from_secs(44)),
            PeerReachabilityStatus::Online
        );
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::Auto, false, t0 + Duration::from_secs(46)),
            PeerReachabilityStatus::Unknown
        );

        // Under Auto (`All`), failing ONLY direct path (3x) is insufficient -> remains Unknown!
        let t1 = t0 + Duration::from_secs(50);
        for i in 0..3 {
            tracker.record_direct_probe_failure(peer, t1 + Duration::from_secs(i));
        }
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::Auto, false, t1 + Duration::from_secs(3)),
            PeerReachabilityStatus::Unknown
        );
        // Under P2p-only, 3 direct failures IS full coverage -> Offline!
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::P2p, false, t1 + Duration::from_secs(3)),
            PeerReachabilityStatus::Offline
        );

        // Failing relay path (3x) as well gives full coverage under Auto -> Offline!
        for i in 0..3 {
            tracker.record_relay_probe_failure(peer, t1 + Duration::from_secs(i));
        }
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::Auto, false, t1 + Duration::from_secs(3)),
            PeerReachabilityStatus::Offline
        );

        // If local gateways are unavailable -> cannot assert remote is Offline -> Unknown!
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::Auto, true, t1 + Duration::from_secs(3)),
            PeerReachabilityStatus::Unknown
        );

        // Offline evidence expires after 90s -> returns to Unknown.
        assert_eq!(
            tracker.evaluate(peer, UseChannelType::Auto, false, t1 + Duration::from_secs(95)),
            PeerReachabilityStatus::Unknown
        );
    }
}
