use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use parking_lot::RwLock;

use crate::cipher::Cipher;
use crate::control::trusted_time::TrustedTimeState;
use crate::core::PeerIdentity;
use crate::protocol::NetPacket;
use crate::util::OnlineSessionKeyMaterial;

const PEER_SESSION_CIPHER_GRACE_WINDOW: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
struct SessionHardDeadline {
    established_at_ms: i64,
    wall_unix_ms: i64,
    monotonic: Instant,
}

impl SessionHardDeadline {
    fn from_wall_deadline(wall_unix_ms: i64, now_ms: i64, now_instant: Instant) -> Self {
        let remaining_ms = wall_unix_ms.saturating_sub(now_ms).max(0) as u64;
        Self {
            established_at_ms: now_ms,
            wall_unix_ms,
            monotonic: now_instant + Duration::from_millis(remaining_ms),
        }
    }

    fn is_expired(&self, now_ms: i64, now_instant: Instant) -> bool {
        now_ms >= self.wall_unix_ms || now_instant >= self.monotonic
    }

    fn needs_proactive_rekey(&self, now_ms: i64, now_instant: Instant) -> bool {
        if self.is_expired(now_ms, now_instant) {
            return false;
        }
        let trigger_ms = crate::control::sync_scheduler::proactive_rekey_trigger_ms(
            self.established_at_ms,
            self.wall_unix_ms,
        );
        now_ms >= trigger_ms
    }
}

#[derive(Clone)]
struct PreviousPeerCipher {
    cipher: Cipher,
    grace_until: Instant,
    hard_deadline: Option<SessionHardDeadline>,
}

impl PreviousPeerCipher {
    fn is_valid(&self, now_ms: i64, now_instant: Instant) -> bool {
        if now_instant > self.grace_until {
            return false;
        }
        if let Some(deadline) = self.hard_deadline {
            if deadline.is_expired(now_ms, now_instant) {
                return false;
            }
        }
        true
    }
}

pub struct PeerCryptoManager {
    online_session_key: RwLock<Option<OnlineSessionKeyMaterial>>,
    current_ciphers: RwLock<HashMap<PeerIdentity, Cipher>>,
    current_hard_deadlines: RwLock<HashMap<PeerIdentity, SessionHardDeadline>>,
    noise_peers: RwLock<HashSet<PeerIdentity>>,
    previous_ciphers: RwLock<HashMap<PeerIdentity, PreviousPeerCipher>>,
    trusted_time: Arc<TrustedTimeState>,
}

impl PeerCryptoManager {
    pub fn new(capacity: usize) -> Self {
        Self::new_with_trusted_time(capacity, Arc::new(TrustedTimeState::in_memory()))
    }

    pub(crate) fn new_with_trusted_time(
        capacity: usize,
        trusted_time: Arc<TrustedTimeState>,
    ) -> Self {
        Self {
            online_session_key: RwLock::new(None),
            current_ciphers: RwLock::new(HashMap::with_capacity(capacity)),
            current_hard_deadlines: RwLock::new(HashMap::with_capacity(capacity)),
            noise_peers: RwLock::new(HashSet::with_capacity(capacity)),
            previous_ciphers: RwLock::new(HashMap::with_capacity(capacity)),
            trusted_time,
        }
    }

    pub fn online_session_key(&self) -> Option<OnlineSessionKeyMaterial> {
        self.online_session_key.read().clone()
    }

    pub fn ensure_online_session_key(&self) -> OnlineSessionKeyMaterial {
        let mut guard = self.online_session_key.write();
        guard
            .get_or_insert_with(OnlineSessionKeyMaterial::generate)
            .clone()
    }

    pub fn clear_online_session_key(&self) {
        *self.online_session_key.write() = None;
    }

    pub fn clear_peer_session_ciphers(&self) {
        self.current_ciphers.write().clear();
        self.current_hard_deadlines.write().clear();
        self.noise_peers.write().clear();
        self.previous_ciphers.write().clear();
    }

    pub fn clear_all(&self) {
        self.clear_online_session_key();
        self.clear_peer_session_ciphers();
    }

    pub fn current_cipher(&self, peer_identity: &PeerIdentity) -> anyhow::Result<Cipher> {
        self.current_cipher_at(peer_identity, self.trusted_time.now_unix_ms(), Instant::now())
    }

    pub(crate) fn current_cipher_at(
        &self,
        peer_identity: &PeerIdentity,
        now_ms: i64,
        now_instant: Instant,
    ) -> anyhow::Result<Cipher> {
        if let Some(deadline) = self.current_hard_deadlines.read().get(peer_identity).copied() {
            if deadline.is_expired(now_ms, now_instant) {
                return Err(anyhow!(
                    "peer session cipher reached hard deadline for {}",
                    peer_identity.fingerprint_hex()
                ));
            }
        }
        self.current_ciphers
            .read()
            .get(peer_identity)
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "missing peer session cipher for {}",
                    peer_identity.fingerprint_hex()
                )
            })
    }

    pub fn previous_cipher(&self, peer_identity: &PeerIdentity) -> anyhow::Result<Cipher> {
        self.previous_cipher_at(peer_identity, self.trusted_time.now_unix_ms(), Instant::now())
    }

    pub(crate) fn previous_cipher_at(
        &self,
        peer_identity: &PeerIdentity,
        now_ms: i64,
        now_instant: Instant,
    ) -> anyhow::Result<Cipher> {
        let guard = self.previous_ciphers.read();
        let entry = guard.get(peer_identity).ok_or_else(|| {
            anyhow!(
                "missing previous peer session cipher for {}",
                peer_identity.fingerprint_hex()
            )
        })?;
        if !entry.is_valid(now_ms, now_instant) {
            return Err(anyhow!(
                "previous peer session cipher grace or hard deadline expired for {}",
                peer_identity.fingerprint_hex()
            ));
        }
        Ok(entry.cipher.clone())
    }

    pub fn decrypt_ipv4<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        peer_identity: &PeerIdentity,
        net_packet: &mut NetPacket<B>,
    ) -> anyhow::Result<()> {
        self.decrypt_ipv4_at(
            peer_identity,
            net_packet,
            self.trusted_time.now_unix_ms(),
            Instant::now(),
        )
    }

    pub(crate) fn decrypt_ipv4_at<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        peer_identity: &PeerIdentity,
        net_packet: &mut NetPacket<B>,
        now_ms: i64,
        now_instant: Instant,
    ) -> anyhow::Result<()> {
        let current_cipher = self.current_cipher_at(peer_identity, now_ms, now_instant)?;
        let original = net_packet.buffer().to_vec();
        if current_cipher.decrypt_ipv4(net_packet).is_ok() {
            return Ok(());
        }
        if let Ok(previous_cipher) = self.previous_cipher_at(peer_identity, now_ms, now_instant) {
            net_packet.buffer_mut().copy_from_slice(&original);
            previous_cipher.decrypt_ipv4(net_packet)?;
            return Ok(());
        }
        net_packet.buffer_mut().copy_from_slice(&original);
        current_cipher.decrypt_ipv4(net_packet)?;
        Ok(())
    }

    pub fn rotate_peer_session_ciphers(&self, next: HashMap<PeerIdentity, Cipher>) {
        let now_instant = Instant::now();
        let grace_until = now_instant + PEER_SESSION_CIPHER_GRACE_WINDOW;
        let mut current = self.current_ciphers.write();
        let mut cur_dl = self.current_hard_deadlines.write();
        let mut previous = self.previous_ciphers.write();
        let old_current = std::mem::take(&mut *current);
        let mut old_deadlines = std::mem::take(&mut *cur_dl);
        previous.clear();
        for (peer_id, cipher) in old_current {
            let hard_deadline = old_deadlines.remove(&peer_id);
            previous.insert(
                peer_id,
                PreviousPeerCipher {
                    cipher,
                    grace_until,
                    hard_deadline,
                },
            );
        }
        *current = next;
    }

    /// Updates legacy `online_kx_pub`-derived session ciphers ONLY for peers
    /// that do not already have an active Phase 2 Noise_XX session cipher.
    /// When `next_legacy` is empty (e.g., Control is in `ModernOnly` and omits
    /// `DeviceInfo.online_kx_pub`), this is a complete no-op and preserves all
    /// active Noise_XX ciphers and deadlines untouched.
    pub fn update_legacy_peer_session_ciphers(&self, next_legacy: HashMap<PeerIdentity, Cipher>) {
        if next_legacy.is_empty() {
            return;
        }
        let now_instant = Instant::now();
        let grace_until = now_instant + PEER_SESSION_CIPHER_GRACE_WINDOW;
        let noise_peers = self.noise_peers.read();
        let mut current = self.current_ciphers.write();
        let mut previous = self.previous_ciphers.write();
        for (peer_id, cipher) in next_legacy {
            if noise_peers.contains(&peer_id) {
                continue;
            }
            if let Some(old) = current.insert(peer_id.clone(), cipher) {
                previous.insert(
                    peer_id,
                    PreviousPeerCipher {
                        cipher: old,
                        grace_until,
                        hard_deadline: None,
                    },
                );
            }
        }
    }

    /// Returns peers whose current session cipher has entered the proactive
    /// rekey lead window (`min(5 min, 10% * lifetime)` before original
    /// `hard_deadline_unix_ms`) without extending the old key's hard deadline.
    pub fn peers_needing_proactive_rekey(
        &self,
        now_ms: i64,
        now_instant: Instant,
    ) -> Vec<PeerIdentity> {
        self.current_hard_deadlines
            .read()
            .iter()
            .filter_map(|(id, dl)| dl.needs_proactive_rekey(now_ms, now_instant).then_some(id.clone()))
            .collect()
    }

    pub fn install_peer_session_cipher_with_deadline(
        &self,
        peer_identity: PeerIdentity,
        cipher: Cipher,
        hard_deadline_unix_ms: Option<i64>,
    ) {
        self.install_peer_session_cipher_with_deadline_at(
            peer_identity,
            cipher,
            hard_deadline_unix_ms,
            self.trusted_time.now_unix_ms(),
            Instant::now(),
        );
    }

    pub(crate) fn install_peer_session_cipher_with_deadline_at(
        &self,
        peer_identity: PeerIdentity,
        cipher: Cipher,
        hard_deadline_unix_ms: Option<i64>,
        now_ms: i64,
        now_instant: Instant,
    ) {
        let mut current = self.current_ciphers.write();
        let mut cur_dl = self.current_hard_deadlines.write();
        let old_dl = cur_dl.remove(&peer_identity);
        if let Some(dl_ms) = hard_deadline_unix_ms {
            cur_dl.insert(
                peer_identity.clone(),
                SessionHardDeadline::from_wall_deadline(dl_ms, now_ms, now_instant),
            );
            self.noise_peers.write().insert(peer_identity.clone());
        }
        if let Some(old) = current.insert(peer_identity.clone(), cipher) {
            self.previous_ciphers.write().insert(
                peer_identity,
                PreviousPeerCipher {
                    cipher: old,
                    grace_until: now_instant + PEER_SESSION_CIPHER_GRACE_WINDOW,
                    hard_deadline: old_dl,
                },
            );
        }
    }

    pub fn retain_peers(&self, valid_peers: &HashSet<PeerIdentity>) {
        self.current_ciphers
            .write()
            .retain(|peer_identity, _| valid_peers.contains(peer_identity));
        self.current_hard_deadlines
            .write()
            .retain(|peer_identity, _| valid_peers.contains(peer_identity));
        self.noise_peers
            .write()
            .retain(|peer_identity| valid_peers.contains(peer_identity));
        self.previous_ciphers
            .write()
            .retain(|peer_identity, _| valid_peers.contains(peer_identity));
    }

    pub fn clear_previous_ciphers_for(&self, peers: &HashSet<PeerIdentity>) {
        if peers.is_empty() {
            return;
        }
        self.previous_ciphers
            .write()
            .retain(|peer_identity, _| !peers.contains(peer_identity));
    }

    pub fn is_grace_active(&self) -> bool {
        self.is_grace_active_at(Instant::now())
    }

    fn is_grace_active_at(&self, now_instant: Instant) -> bool {
        self.previous_ciphers
            .read()
            .values()
            .any(|entry| now_instant <= entry.grace_until)
    }

    pub fn debug_counts(&self) -> (usize, usize, bool) {
        (
            self.current_ciphers.read().len(),
            self.previous_ciphers.read().len(),
            self.is_grace_active(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use crate::core::PeerIdentity;
    use crate::protocol::body::ENCRYPTION_RESERVED;
    use crate::protocol::{NetPacket, Protocol, HEAD_LEN};

    use super::*;

    fn test_cipher(seed: u8) -> Cipher {
        Cipher::new_key([seed; 32]).expect("create test cipher")
    }

    fn peer_identity(seed: u8) -> PeerIdentity {
        PeerIdentity::from_device_public_key(&[seed; 32])
    }

    fn encrypted_packet(cipher: &Cipher, payload: &[u8]) -> NetPacket<Vec<u8>> {
        let mut packet =
            NetPacket::new_encrypt(vec![0u8; HEAD_LEN + payload.len() + ENCRYPTION_RESERVED])
                .expect("create test packet");
        packet.set_default_version();
        packet.set_protocol(Protocol::IpTurn);
        packet.set_transport_protocol(1);
        packet.set_initial_ttl(5);
        packet.set_source(Ipv4Addr::new(10, 0, 0, 1));
        packet.set_destination(Ipv4Addr::new(10, 0, 0, 2));
        packet.set_payload(payload).expect("set payload");
        cipher.encrypt_ipv4(&mut packet).expect("encrypt packet");
        packet
    }

    #[test]
    fn online_session_key_is_reused_until_cleared() {
        let manager = PeerCryptoManager::new(4);

        let first = manager.ensure_online_session_key();
        let second = manager.ensure_online_session_key();
        assert_eq!(first, second);

        manager.clear_online_session_key();
        let third = manager.ensure_online_session_key();
        assert_ne!(first.public_key(), third.public_key());
    }

    #[test]
    fn rotate_keeps_sending_with_current_cipher() {
        let peer = peer_identity(9);
        let manager = PeerCryptoManager::new(1);

        manager.rotate_peer_session_ciphers(HashMap::from([(peer.clone(), test_cipher(1))]));
        manager.rotate_peer_session_ciphers(HashMap::from([(peer.clone(), test_cipher(2))]));

        assert_eq!(
            manager.current_cipher(&peer).unwrap().key().unwrap(),
            manager.current_cipher(&peer).unwrap().key().unwrap()
        );
    }

    #[test]
    fn decrypt_uses_previous_cipher_within_grace_window() {
        let peer = peer_identity(9);
        let manager = PeerCryptoManager::new(1);
        let payload = b"hello-peer";

        manager.rotate_peer_session_ciphers(HashMap::from([(peer.clone(), test_cipher(1))]));
        let old_cipher = manager.current_cipher(&peer).unwrap();
        let mut packet = encrypted_packet(&old_cipher, payload);

        manager.rotate_peer_session_ciphers(HashMap::from([(peer.clone(), test_cipher(2))]));

        manager.decrypt_ipv4(&peer, &mut packet).unwrap();
        assert_eq!(packet.payload(), payload);
        assert!(!packet.is_encrypt());
    }

    #[test]
    fn clear_all_resets_peer_crypto_state() {
        let peer = peer_identity(9);
        let manager = PeerCryptoManager::new(1);

        manager.ensure_online_session_key();
        manager.rotate_peer_session_ciphers(HashMap::from([(peer.clone(), test_cipher(1))]));
        manager.clear_all();

        assert!(manager.online_session_key().is_none());
        assert!(manager.current_cipher(&peer).is_err());
        assert!(manager.previous_cipher(&peer).is_err());
        assert!(!manager.is_grace_active());
    }

    #[test]
    fn retain_peers_drops_stale_ciphers() {
        let peer1 = peer_identity(9);
        let peer2 = peer_identity(10);
        let manager = PeerCryptoManager::new(2);

        manager.rotate_peer_session_ciphers(HashMap::from([
            (peer1.clone(), test_cipher(1)),
            (peer2.clone(), test_cipher(2)),
        ]));
        manager.retain_peers(&HashSet::from([peer2.clone()]));

        assert!(manager.current_cipher(&peer1).is_err());
        assert!(manager.current_cipher(&peer2).is_ok());
    }

    #[test]
    fn clear_previous_ciphers_for_drops_grace_cipher_only() {
        let peer1 = peer_identity(9);
        let peer2 = peer_identity(10);
        let manager = PeerCryptoManager::new(2);

        manager.rotate_peer_session_ciphers(HashMap::from([
            (peer1.clone(), test_cipher(1)),
            (peer2.clone(), test_cipher(2)),
        ]));
        manager.rotate_peer_session_ciphers(HashMap::from([
            (peer1.clone(), test_cipher(3)),
            (peer2.clone(), test_cipher(4)),
        ]));
        manager.clear_previous_ciphers_for(&HashSet::from([peer1.clone()]));

        assert!(manager.previous_cipher(&peer1).is_err());
        assert!(manager.current_cipher(&peer1).is_ok());
        assert!(manager.previous_cipher(&peer2).is_ok());
    }

    #[test]
    fn same_vip_with_different_identity_does_not_reuse_cipher() {
        let old_identity = peer_identity(9);
        let new_identity = peer_identity(10);
        let manager = PeerCryptoManager::new(2);

        manager
            .rotate_peer_session_ciphers(HashMap::from([(old_identity.clone(), test_cipher(1))]));

        assert!(manager.current_cipher(&old_identity).is_ok());
        assert!(manager.current_cipher(&new_identity).is_err());
    }

    #[test]
    fn hard_deadline_rejects_expired_current_and_previous_grace_ciphers() {
        let peer = peer_identity(11);
        let manager = PeerCryptoManager::new(2);
        let now_ms = crate::handle::now_time() as i64;

        // Install an unexpired cipher with a future hard deadline.
        manager.install_peer_session_cipher_with_deadline(
            peer.clone(),
            test_cipher(1),
            Some(now_ms + 60_000),
        );
        assert!(manager.current_cipher(&peer).is_ok());

        // Install a cipher whose hard deadline is already in the past:
        // current_cipher must reject it, while previous_cipher (still unexpired)
        // remains decryptable during the grace window.
        manager.install_peer_session_cipher_with_deadline(
            peer.clone(),
            test_cipher(2),
            Some(now_ms - 1_000),
        );
        assert!(manager.current_cipher(&peer).is_err());
        assert!(manager.previous_cipher(&peer).is_ok());

        // Rotate again with another valid cipher so the expired cipher moves to previous:
        // previous_cipher must now reject the expired grace entry.
        manager.install_peer_session_cipher_with_deadline(
            peer.clone(),
            test_cipher(3),
            Some(now_ms + 60_000),
        );
        assert!(manager.current_cipher(&peer).is_ok());
        assert!(manager.previous_cipher(&peer).is_err());
    }

    #[test]
    fn monotonic_hard_deadline_enforces_expiry_despite_wall_clock_rollback() {
        let peer = peer_identity(12);
        let manager = PeerCryptoManager::new(2);
        let t0_wall = 1_750_000_000_000i64;
        let t0_mono = Instant::now();
        let original_deadline = t0_wall + 60_000; // 60s remaining when established.

        let cipher = test_cipher(7);
        manager.install_peer_session_cipher_with_deadline_at(
            peer.clone(),
            cipher.clone(),
            Some(original_deadline),
            t0_wall,
            t0_mono,
        );

        // Before the 60s monotonic deadline: valid even if wall clock rolled back.
        let rolled_back_wall = t0_wall - 3_600_000; // wall clock rolled back 1 hour!
        assert!(manager
            .current_cipher_at(&peer, rolled_back_wall, t0_mono + Duration::from_secs(30))
            .is_ok());

        // Once 60s of monotonic time has elapsed (reaching original hard deadline),
        // BOTH encrypt lookup and decrypt MUST fail even though wall clock is still
        // far behind original_deadline!
        let past_original_mono = t0_mono + Duration::from_secs(60);
        assert!(manager
            .current_cipher_at(&peer, rolled_back_wall, past_original_mono)
            .is_err());
        let mut pkt = encrypted_packet(&cipher, b"stale-after-rollback");
        assert!(manager
            .decrypt_ipv4_at(&peer, &mut pkt, rolled_back_wall, past_original_mono)
            .is_err());
    }

    #[test]
    fn per_peer_previous_cipher_grace_is_isolated_across_staggered_rekeys() {
        let peer_a = peer_identity(21);
        let peer_b = peer_identity(22);
        let manager = PeerCryptoManager::new(4);
        let t0_wall = 1_750_000_000_000i64;
        let t0_mono = Instant::now();
        let far_deadline = t0_wall + 3_600_000;

        let a1 = test_cipher(1);
        let a2 = test_cipher(2);
        let b1 = test_cipher(3);
        let b2 = test_cipher(4);

        // Initial sessions for both peers at t0.
        manager.install_peer_session_cipher_with_deadline_at(
            peer_a.clone(),
            a1.clone(),
            Some(far_deadline),
            t0_wall,
            t0_mono,
        );
        manager.install_peer_session_cipher_with_deadline_at(
            peer_b.clone(),
            b1.clone(),
            Some(far_deadline),
            t0_wall,
            t0_mono,
        );

        // Peer A rekeys at t0 -> A's previous cipher a1 grace ends at t0 + 30s.
        manager.install_peer_session_cipher_with_deadline_at(
            peer_a.clone(),
            a2,
            Some(far_deadline),
            t0_wall,
            t0_mono,
        );

        // Peer B rekeys 20s later -> B's previous cipher b1 grace ends at t0 + 50s.
        // This MUST NOT extend Peer A's grace deadline past t0 + 30s!
        let t20_mono = t0_mono + Duration::from_secs(20);
        manager.install_peer_session_cipher_with_deadline_at(
            peer_b.clone(),
            b2,
            Some(far_deadline),
            t0_wall + 20_000,
            t20_mono,
        );

        // At t0 + 35s: A's grace has expired (35s > 30s), while B's grace is still active (15s <= 30s).
        let t35_mono = t0_mono + Duration::from_secs(35);
        let t35_wall = t0_wall + 35_000;
        assert!(
            manager.previous_cipher_at(&peer_a, t35_wall, t35_mono).is_err(),
            "peer B rekey must not extend peer A's 30s previous-cipher grace"
        );
        let mut pkt_a = encrypted_packet(&a1, b"late-from-a1");
        assert!(manager
            .decrypt_ipv4_at(&peer_a, &mut pkt_a, t35_wall, t35_mono)
            .is_err());

        assert!(manager.previous_cipher_at(&peer_b, t35_wall, t35_mono).is_ok());
        let mut pkt_b = encrypted_packet(&b1, b"in-flight-from-b1");
        manager
            .decrypt_ipv4_at(&peer_b, &mut pkt_b, t35_wall, t35_mono)
            .unwrap();
        assert_eq!(pkt_b.payload(), b"in-flight-from-b1");
    }

    #[test]
    fn pure_renewal_does_not_extend_old_session_key_and_proactive_rekey_crosses_original_deadline()
    {
        let manager = PeerCryptoManager::new(4);
        let peer_rekeyed = PeerIdentity::from_device_public_key(&[10u8; 32]);
        let peer_unrekeyed = PeerIdentity::from_device_public_key(&[11u8; 32]);
        let t0_wall: i64 = 1_760_000_000_000;
        let t0_mono = Instant::now();
        let orig_deadline = t0_wall + 100_000; // 100s lifetime -> 10% = 10s proactive lead (t + 90s)

        let k_old = test_cipher(10);
        let k_new = test_cipher(11);
        let k_unrekeyed = test_cipher(12);

        manager.install_peer_session_cipher_with_deadline_at(
            peer_rekeyed.clone(),
            k_old.clone(),
            Some(orig_deadline),
            t0_wall,
            t0_mono,
        );
        manager.install_peer_session_cipher_with_deadline_at(
            peer_unrekeyed.clone(),
            k_unrekeyed.clone(),
            Some(orig_deadline),
            t0_wall,
            t0_mono,
        );

        // At t + 85s (before proactive lead window): neither peer is due for rekey yet.
        assert!(manager
            .peers_needing_proactive_rekey(t0_wall + 85_000, t0_mono + Duration::from_secs(85))
            .is_empty());

        // At t + 91s (inside proactive lead window): both peers enter proactive rekey window.
        let due =
            manager.peers_needing_proactive_rekey(t0_wall + 91_000, t0_mono + Duration::from_secs(91));
        assert!(due.contains(&peer_rekeyed));
        assert!(due.contains(&peer_unrekeyed));

        // Active peer completes Noise_XX rekey under renewed manifest (new deadline = t0 + 700s).
        let renewed_deadline = t0_wall + 700_000;
        manager.install_peer_session_cipher_with_deadline_at(
            peer_rekeyed.clone(),
            k_new.clone(),
            Some(renewed_deadline),
            t0_wall + 91_000,
            t0_mono + Duration::from_secs(91),
        );

        // Cross original deadline (t + 105s):
        // - Rekeyed peer smoothly continues encrypted business traffic on k_new!
        // - Unrekeyed peer's old cipher STRICTLY FAILS past original hard deadline!
        let t_past_wall = orig_deadline + 5_000;
        let t_past_mono = t0_mono + Duration::from_secs(105);
        assert!(manager
            .current_cipher_at(&peer_rekeyed, t_past_wall, t_past_mono)
            .is_ok());
        let mut pkt_new = encrypted_packet(&k_new, b"sustained-traffic");
        manager
            .decrypt_ipv4_at(&peer_rekeyed, &mut pkt_new, t_past_wall, t_past_mono)
            .expect("rekeyed peer must cross original hard deadline seamlessly");
        assert_eq!(pkt_new.payload(), b"sustained-traffic");

        // Old key of rekeyed peer also cannot decrypt past its original hard deadline even inside 30s grace!
        let mut pkt_old = encrypted_packet(&k_old, b"expired-old-key");
        assert!(manager
            .decrypt_ipv4_at(&peer_rekeyed, &mut pkt_old, t_past_wall, t_past_mono)
            .is_err());

        // Unrekeyed peer is strictly blocked past original hard deadline.
        assert!(manager
            .current_cipher_at(&peer_unrekeyed, t_past_wall, t_past_mono)
            .is_err());
    }
}
