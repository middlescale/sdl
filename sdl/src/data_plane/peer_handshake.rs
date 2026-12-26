//! Phase 2 standard Noise_XX_25519_AESGCM_SHA256 peer handshake (via `snow`)
//! with long-term Ed25519 identity binding, strict two-state isolation
//! (`RestrictedCatchup` vs `BusinessAuthorized`), simultaneous-initiation (glare)
//! tie-breaking, bounded retransmission, Make-Before-Break key confirmation,
//! and §6.3 unidirectional manifest catch-up over Noise TransportState.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::core::PeerIdentity;
use crate::data_plane::manifest_reassembly::{
    split_envelope_into_chunks, ManifestChunkFrame, ManifestReassembler, ReassemblyChannelKey,
};
use crate::proto::message::ManifestMember;

pub const PEER_HANDSHAKE_NOISE_XX_CAPABILITY: &str = "peer_handshake_noise_xx_v1";
pub const NOISE_ONLY_PEER_CRYPTO_CAPABILITY: &str = "noise_only_peer_crypto_v1";
pub const PEER_CAP_PUNCH_COORD_V1: u32 = 1 << 0;
pub const PEER_CAP_MANIFEST_SYNC_V1: u32 = 1 << 1;
const LOCAL_PEER_CAPABILITIES: u32 = PEER_CAP_PUNCH_COORD_V1 | PEER_CAP_MANIFEST_SYNC_V1;
const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const HANDSHAKE_WIRE_VERSION: u8 = 1;
const HANDSHAKE_DOMAIN: &[u8] = b"sdl-peer-noise-xx-v1\0";
const SESSION_HKDF_INFO: &[u8] = b"sdl-noise-xx-session-v1";
const ACK_PAYLOAD_PREFIX: &[u8] = b"sdl-noise-ack-v1";

pub const MAX_HANDSHAKE_INIT_BYTES: usize = 512;
pub const MAX_HANDSHAKE_RESP_BYTES: usize = 768;
pub const MAX_HANDSHAKE_CONFIRM_BYTES: usize = 512;
pub const MAX_HANDSHAKE_ACK_BYTES: usize = 256;
pub const MAX_HANDSHAKE_CHUNK_WIRE_BYTES: usize = 1_180;

const MAX_PENDING_HANDSHAKES: usize = 64;
const HANDSHAKE_TTL: Duration = Duration::from_secs(15);
const INITIATE_COOLDOWN: Duration = Duration::from_millis(400);
const RETRANSMIT_SCHEDULE_MS: [u64; 3] = [300, 600, 1200];
const INBOUND_RATE_WINDOW: Duration = Duration::from_secs(1);
const INBOUND_MAX_PACKETS_PER_PEER_SEC: u32 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeAccessState {
    /// Restricted catch-up / unauthenticated handshake state: can ONLY advance
    /// handshake state or receive §7.1 encrypted manifest chunks. NEVER installs
    /// a business cipher, writes TUN, forwards business traffic, or publishes routes.
    RestrictedCatchup,
    /// Mutual Noise XX + Ed25519 verification and bidirectional key confirmation complete.
    BusinessAuthorized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HandshakeRespStatus {
    Ok = 0,
    OfferCatchup = 1,
    NeedCatchup = 2,
    Rejected = 3,
}

impl HandshakeRespStatus {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::OfferCatchup),
            2 => Some(Self::NeedCatchup),
            3 => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HandshakeManifestContext {
    pub issuer: String,
    pub network_instance_id: [u8; 16],
    pub revision: u64,
    pub issuance_seq: u64,
    pub manifest_expires_at_unix_ms: i64,
    pub self_device_id: String,
    pub self_vip: Ipv4Addr,
    pub self_authorized_until_unix_ms: i64,
    pub raw_signed_manifest: Vec<u8>,
    pub members: Vec<ManifestMember>,
}

impl HandshakeManifestContext {
    fn find_valid_member(
        &self,
        device_id: &str,
        vip: Ipv4Addr,
        now_ms: i64,
    ) -> Option<&ManifestMember> {
        let vip_u32 = u32::from(vip);
        self.members.iter().find(|m| {
            m.device_id == device_id
                && m.virtual_ip == vip_u32
                && m.device_pub_key.len() == 32
                && m.authorized_until_unix_ms > now_ms
        })
    }

    fn session_hard_deadline(&self, peer_authorized_until_ms: i64) -> i64 {
        self.manifest_expires_at_unix_ms
            .min(self.self_authorized_until_unix_ms)
            .min(peer_authorized_until_ms)
    }
}

#[derive(Clone, Debug)]
pub enum OutboundHandshakePacket {
    Init { dst_vip: Ipv4Addr, payload: Vec<u8> },
    Resp { dst_vip: Ipv4Addr, payload: Vec<u8> },
    Confirm { dst_vip: Ipv4Addr, payload: Vec<u8> },
    Ack { dst_vip: Ipv4Addr, payload: Vec<u8> },
    ManifestChunk { dst_vip: Ipv4Addr, payload: Vec<u8> },
}

#[derive(Clone, Debug)]
pub struct EstablishedPeerSession {
    pub peer_vip: Ipv4Addr,
    pub peer_identity: PeerIdentity,
    pub session_key: [u8; 32],
    pub hard_deadline_unix_ms: i64,
    pub peer_capabilities: u32,
    pub peer_manifest_revision: u64,
    pub peer_manifest_issuance_seq: u64,
}

#[derive(Default, Debug)]
pub struct HandshakeStepOutcome {
    pub access_state: Option<HandshakeAccessState>,
    pub outbound: Vec<OutboundHandshakePacket>,
    pub established: Option<EstablishedPeerSession>,
    pub reassembled_manifest: Option<(Ipv4Addr, Vec<u8>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

enum NoiseChannel {
    Handshake(Box<snow::HandshakeState>),
    Transport(Box<snow::StatelessTransportState>),
}

struct PendingHandshake {
    role: Role,
    access_state: HandshakeAccessState,
    issuer: String,
    network_instance_id: [u8; 16],
    peer_vip: Ipv4Addr,
    peer_device_id: String,
    peer_manifest_revision: u64,
    peer_manifest_issuance_seq: u64,
    local_noise_static_pub: [u8; 32],
    h_after_m1: Option<Vec<u8>>,
    h_after_m2: Option<Vec<u8>>,
    seed_b: [u8; 32],
    pending_session: Option<EstablishedPeerSession>,
    noise: NoiseChannel,
    expect_catchup: bool,
    offer_catchup: bool,
    catchup_sent: bool,
    cached_reply: Option<OutboundHandshakePacket>,
    retransmit_pkt: Option<OutboundHandshakePacket>,
    retransmit_count: usize,
    last_sent_at: Instant,
    created_at: Instant,
}

struct PeerRateWindow {
    window_start: Instant,
    count: u32,
}

struct HandshakeInner {
    pending: HashMap<u64, PendingHandshake>,
    last_initiate: HashMap<Ipv4Addr, Instant>,
    inbound_rate: HashMap<Ipv4Addr, PeerRateWindow>,
    peer_capabilities: HashMap<Ipv4Addr, u32>,
    reassembler: ManifestReassembler,
    next_transfer_id: u64,
}

pub struct PeerHandshakeManager {
    signing_key: Arc<SigningKey>,
    inner: Mutex<HandshakeInner>,
}

impl PeerHandshakeManager {
    pub fn new(signing_key: Arc<SigningKey>) -> Self {
        Self {
            signing_key,
            inner: Mutex::new(HandshakeInner {
                pending: HashMap::new(),
                last_initiate: HashMap::new(),
                inbound_rate: HashMap::new(),
                peer_capabilities: HashMap::new(),
                reassembler: ManifestReassembler::default(),
                next_transfer_id: 1,
            }),
        }
    }

    pub fn clear_all(&self) {
        let mut guard = self.inner.lock();
        guard.pending.clear();
        guard.last_initiate.clear();
        guard.inbound_rate.clear();
        guard.peer_capabilities.clear();
        guard.reassembler = ManifestReassembler::default();
    }

    pub fn peer_supports_punch_coord(&self, peer_vip: Ipv4Addr) -> bool {
        self.inner
            .lock()
            .peer_capabilities
            .get(&peer_vip)
            .is_some_and(|&caps| (caps & PEER_CAP_PUNCH_COORD_V1) != 0)
    }

    pub fn peer_supports_manifest_sync(&self, peer_vip: Ipv4Addr) -> bool {
        self.inner
            .lock()
            .peer_capabilities
            .get(&peer_vip)
            .is_some_and(|&caps| (caps & PEER_CAP_MANIFEST_SYNC_V1) != 0)
    }

    /// Initiates a standard `Noise_XX_25519_AESGCM_SHA256` handshake with `target_vip`.
    pub fn initiate(
        &self,
        ctx: &HandshakeManifestContext,
        target_vip: Ipv4Addr,
        force: bool,
        now: Instant,
    ) -> Option<OutboundHandshakePacket> {
        let mut guard = self.inner.lock();
        prune_pending(&mut guard.pending, now);
        if !force {
            if let Some(last) = guard.last_initiate.get(&target_vip) {
                if now.saturating_duration_since(*last) < INITIATE_COOLDOWN {
                    return None;
                }
            }
        }
        if guard.pending.len() >= MAX_PENDING_HANDSHAKES {
            return None;
        }
        let mut hs_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut hs_bytes);
        let handshake_id = u64::from_be_bytes(hs_bytes).max(1);

        let prologue = build_noise_prologue(&ctx.issuer, &ctx.network_instance_id, handshake_id);
        let builder = snow::Builder::new(NOISE_PATTERN.parse().ok()?);
        let kp = builder.generate_keypair().ok()?;
        let local_static_pub: [u8; 32] = kp.public.as_slice().try_into().ok()?;
        let mut hs = builder
            .local_private_key(&kp.private)
            .prologue(&prologue)
            .build_initiator()
            .ok()?;

        let mut noise_buf = [0u8; 256];
        let noise_len = hs.write_message(&[], &mut noise_buf).ok()?;
        let h_after_m1 = hs.get_handshake_hash().to_vec();

        let payload = encode_init_msg(
            handshake_id,
            &ctx.issuer,
            &ctx.network_instance_id,
            ctx.self_vip,
            target_vip,
            ctx.revision,
            ctx.issuance_seq,
            &ctx.self_device_id,
            &noise_buf[..noise_len],
        )
        .ok()?;

        let pkt = OutboundHandshakePacket::Init {
            dst_vip: target_vip,
            payload,
        };
        guard.last_initiate.insert(target_vip, now);
        guard.pending.insert(
            handshake_id,
            PendingHandshake {
                role: Role::Initiator,
                access_state: HandshakeAccessState::RestrictedCatchup,
                issuer: ctx.issuer.clone(),
                network_instance_id: ctx.network_instance_id,
                peer_vip: target_vip,
                peer_device_id: String::new(),
                peer_manifest_revision: 0,
                peer_manifest_issuance_seq: 0,
                local_noise_static_pub: local_static_pub,
                h_after_m1: Some(h_after_m1),
                h_after_m2: None,
                seed_b: [0u8; 32],
                pending_session: None,
                noise: NoiseChannel::Handshake(Box::new(hs)),
                expect_catchup: false,
                offer_catchup: false,
                catchup_sent: false,
                cached_reply: None,
                retransmit_pkt: Some(pkt.clone()),
                retransmit_count: 0,
                last_sent_at: now,
                created_at: now,
            },
        );
        Some(pkt)
    }

    /// Collects bounded retransmissions (`300ms / 600ms / 1200ms`, max 3 retries)
    /// for in-flight Initiator `Init` or `Confirm` packets.
    pub fn poll_retransmits(&self, now: Instant) -> Vec<OutboundHandshakePacket> {
        let mut guard = self.inner.lock();
        prune_pending(&mut guard.pending, now);
        let mut out = Vec::new();
        for entry in guard.pending.values_mut() {
            if entry.role != Role::Initiator {
                continue;
            }
            if entry.retransmit_count >= RETRANSMIT_SCHEDULE_MS.len() {
                continue;
            }
            let wait = Duration::from_millis(RETRANSMIT_SCHEDULE_MS[entry.retransmit_count]);
            if now.saturating_duration_since(entry.last_sent_at) >= wait {
                if let Some(pkt) = entry.retransmit_pkt.clone() {
                    entry.retransmit_count += 1;
                    entry.last_sent_at = now;
                    out.push(pkt);
                }
            }
        }
        out
    }

    pub fn handle_init(
        &self,
        ctx: &HandshakeManifestContext,
        src_vip: Ipv4Addr,
        payload: &[u8],
        now_ms: i64,
        now: Instant,
    ) -> Result<HandshakeStepOutcome, &'static str> {
        let mut guard = self.inner.lock();
        if !allow_inbound(&mut guard.inbound_rate, src_vip, now) {
            return Err("handshake_rate_limited");
        }
        prune_pending(&mut guard.pending, now);
        let init = decode_init_msg(payload)?;
        if init.issuer != ctx.issuer || init.network_instance_id != ctx.network_instance_id {
            return Err("handshake_instance_mismatch");
        }
        if init.sender_vip != src_vip || init.target_vip != ctx.self_vip {
            return Err("handshake_vip_mismatch");
        }
        if init.sender_device_id.is_empty() || init.sender_device_id == ctx.self_device_id {
            return Err("handshake_invalid_sender_device_id");
        }

        // Idempotent replay of cached Resp if Init is retransmitted.
        if let Some(existing) = guard.pending.get(&init.handshake_id) {
            if existing.role == Role::Responder && existing.peer_vip == src_vip {
                if let Some(reply) = existing.cached_reply.clone() {
                    return Ok(HandshakeStepOutcome {
                        access_state: Some(existing.access_state),
                        outbound: vec![reply],
                        established: None,
                        reassembled_manifest: None,
                    });
                }
            }
            return Err("handshake_duplicate_id");
        }

        // Simultaneous initiation (glare) deterministic tie-breaker:
        // lexicographically smaller (device_id, vip) wins as Initiator.
        let conflicting_init_id = guard
            .pending
            .iter()
            .find(|(_, e)| {
                e.role == Role::Initiator
                    && e.peer_vip == src_vip
                    && e.access_state == HandshakeAccessState::RestrictedCatchup
                    && e.pending_session.is_none()
            })
            .map(|(id, _)| *id);
        if let Some(local_hs_id) = conflicting_init_id {
            let incoming_wins =
                (&init.sender_device_id, init.sender_vip) < (&ctx.self_device_id, ctx.self_vip);
            if !incoming_wins {
                return Err("handshake_glare_local_initiator_wins");
            }
            // Local loses glare: abandon local outbound Init and respond to winner.
            guard.pending.remove(&local_hs_id);
        }

        if guard.pending.len() >= MAX_PENDING_HANDSHAKES {
            return Err("handshake_pending_slots_full");
        }

        let peer_known = ctx
            .find_valid_member(&init.sender_device_id, src_vip, now_ms)
            .is_some();
        let peer_is_newer = init.manifest_revision > ctx.revision
            || (init.manifest_revision == ctx.revision
                && init.manifest_issuance_seq > ctx.issuance_seq);
        let local_is_newer = ctx.revision > init.manifest_revision
            || (ctx.revision == init.manifest_revision
                && ctx.issuance_seq > init.manifest_issuance_seq);

        let status = if peer_known && local_is_newer && !ctx.raw_signed_manifest.is_empty() {
            HandshakeRespStatus::OfferCatchup
        } else if peer_is_newer {
            HandshakeRespStatus::NeedCatchup
        } else if peer_known {
            HandshakeRespStatus::Ok
        } else {
            return Err("handshake_unknown_peer_no_newer_manifest");
        };

        let prologue =
            build_noise_prologue(&ctx.issuer, &ctx.network_instance_id, init.handshake_id);
        let builder = snow::Builder::new(
            NOISE_PATTERN
                .parse()
                .map_err(|_| "noise_pattern_parse_failed")?,
        );
        let kp = builder
            .generate_keypair()
            .map_err(|_| "noise_keypair_failed")?;
        let local_static_pub: [u8; 32] = kp
            .public
            .as_slice()
            .try_into()
            .map_err(|_| "noise_pub_len")?;
        let mut hs = builder
            .local_private_key(&kp.private)
            .prologue(&prologue)
            .build_responder()
            .map_err(|_| "noise_build_responder_failed")?;

        let mut m1_plain = [0u8; 256];
        hs.read_message(&init.noise_msg1, &mut m1_plain)
            .map_err(|_| "noise_read_m1_failed")?;
        let h_after_m1 = hs.get_handshake_hash().to_vec();

        let mut seed_b = [0u8; 32];
        if status == HandshakeRespStatus::Ok {
            OsRng.fill_bytes(&mut seed_b);
        }
        let sig_b = sign_identity_binding(
            &self.signing_key,
            b"responder",
            &ctx.issuer,
            &ctx.network_instance_id,
            init.handshake_id,
            &h_after_m1,
            &local_static_pub,
            ctx.self_vip,
            &ctx.self_device_id,
        );
        let resp_inner = encode_resp_inner(
            status,
            ctx.revision,
            ctx.issuance_seq,
            ctx.self_vip,
            &ctx.self_device_id,
            &seed_b,
            &sig_b,
        )?;
        let mut noise_m2 = [0u8; MAX_HANDSHAKE_RESP_BYTES];
        let noise_m2_len = hs
            .write_message(&resp_inner, &mut noise_m2)
            .map_err(|_| "noise_write_m2_failed")?;
        let h_after_m2 = hs.get_handshake_hash().to_vec();

        let resp_wire = encode_outer_noise_frame(init.handshake_id, &noise_m2[..noise_m2_len])?;
        let reply = OutboundHandshakePacket::Resp {
            dst_vip: src_vip,
            payload: resp_wire,
        };

        guard.pending.insert(
            init.handshake_id,
            PendingHandshake {
                role: Role::Responder,
                access_state: HandshakeAccessState::RestrictedCatchup,
                issuer: ctx.issuer.clone(),
                network_instance_id: ctx.network_instance_id,
                peer_vip: src_vip,
                peer_device_id: init.sender_device_id,
                peer_manifest_revision: init.manifest_revision,
                peer_manifest_issuance_seq: init.manifest_issuance_seq,
                local_noise_static_pub: local_static_pub,
                h_after_m1: Some(h_after_m1),
                h_after_m2: Some(h_after_m2),
                seed_b,
                pending_session: None,
                noise: NoiseChannel::Handshake(Box::new(hs)),
                expect_catchup: status == HandshakeRespStatus::NeedCatchup,
                offer_catchup: status == HandshakeRespStatus::OfferCatchup,
                catchup_sent: false,
                cached_reply: Some(reply.clone()),
                retransmit_pkt: None,
                retransmit_count: 0,
                last_sent_at: now,
                created_at: now,
            },
        );

        Ok(HandshakeStepOutcome {
            access_state: Some(HandshakeAccessState::RestrictedCatchup),
            outbound: vec![reply],
            established: None,
            reassembled_manifest: None,
        })
    }

    pub fn handle_resp(
        &self,
        ctx: &HandshakeManifestContext,
        src_vip: Ipv4Addr,
        payload: &[u8],
        now_ms: i64,
        now: Instant,
    ) -> Result<HandshakeStepOutcome, &'static str> {
        let mut guard = self.inner.lock();
        if !allow_inbound(&mut guard.inbound_rate, src_vip, now) {
            return Err("handshake_rate_limited");
        }
        prune_pending(&mut guard.pending, now);
        let (handshake_id, noise_m2) = decode_outer_noise_frame(payload, MAX_HANDSHAKE_RESP_BYTES)?;
        let Some(entry) = guard.pending.get_mut(&handshake_id) else {
            return Err("handshake_unknown_id");
        };
        if entry.role != Role::Initiator
            || entry.peer_vip != src_vip
            || entry.issuer != ctx.issuer
            || entry.network_instance_id != ctx.network_instance_id
        {
            return Err("handshake_resp_scope_mismatch");
        }
        let NoiseChannel::Handshake(hs) = &mut entry.noise else {
            // Already moved to transport (duplicate/out-of-order Resp); ignore cleanly.
            return Ok(HandshakeStepOutcome::default());
        };
        let mut plain_buf = [0u8; MAX_HANDSHAKE_RESP_BYTES];
        let plain_len = hs
            .read_message(noise_m2, &mut plain_buf)
            .map_err(|_| "noise_read_m2_failed")?;
        let remote_s: [u8; 32] = hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or("noise_missing_remote_static")?;
        let h_after_m1 = entry.h_after_m1.clone().ok_or("missing_h_after_m1")?;
        let h_after_m2 = hs.get_handshake_hash().to_vec();
        let resp = decode_resp_inner(&plain_buf[..plain_len])?;
        if resp.sender_vip != src_vip || resp.sender_device_id.is_empty() {
            guard.pending.remove(&handshake_id);
            return Err("handshake_resp_sender_mismatch");
        }

        entry.peer_device_id = resp.sender_device_id.clone();
        entry.h_after_m2 = Some(h_after_m2.clone());
        entry.seed_b = resp.seed_b;

        match resp.status {
            HandshakeRespStatus::Rejected => {
                guard.pending.remove(&handshake_id);
                return Err("handshake_rejected_by_peer");
            }
            HandshakeRespStatus::NeedCatchup => {
                // Verify Responder is active & authorized in OUR verified manifest
                // before sending ANY manifest bytes!
                let Some(member) = ctx.find_valid_member(&resp.sender_device_id, src_vip, now_ms)
                else {
                    guard.pending.remove(&handshake_id);
                    return Err("catchup_denied_peer_not_authorized");
                };
                verify_identity_binding(
                    &member.device_pub_key,
                    b"responder",
                    &ctx.issuer,
                    &ctx.network_instance_id,
                    handshake_id,
                    &h_after_m1,
                    &remote_s,
                    src_vip,
                    &resp.sender_device_id,
                    &resp.sig_b,
                )?;
                if ctx.raw_signed_manifest.is_empty() || entry.catchup_sent {
                    guard.pending.remove(&handshake_id);
                    return Err("catchup_unavailable_or_already_sent");
                }
                let sig_a = sign_identity_binding(
                    &self.signing_key,
                    b"initiator",
                    &ctx.issuer,
                    &ctx.network_instance_id,
                    handshake_id,
                    &h_after_m2,
                    &entry.local_noise_static_pub,
                    ctx.self_vip,
                    &ctx.self_device_id,
                );
                let confirm_inner = encode_confirm_inner(&[0u8; 32], &sig_a)?;
                let mut noise_m3 = [0u8; MAX_HANDSHAKE_CONFIRM_BYTES];
                let noise_m3_len = hs
                    .write_message(&confirm_inner, &mut noise_m3)
                    .map_err(|_| "noise_write_m3_failed")?;
                let confirm_wire = encode_outer_noise_frame(handshake_id, &noise_m3[..noise_m3_len])?;

                // Transition to Noise TransportState in RestrictedCatchup ONLY to stream chunks,
                // then destroy catch-up state completely (no business session installed!).
                let owned = guard.pending.remove(&handshake_id).unwrap();
                let NoiseChannel::Handshake(hs_box) = owned.noise else {
                    return Err("unexpected_noise_state");
                };
                let transport = hs_box
                    .into_stateless_transport_mode()
                    .map_err(|_| "noise_into_transport_failed")?;
                let transfer_id = guard.next_transfer_id;
                guard.next_transfer_id = guard.next_transfer_id.wrapping_add(1).max(1);
                let chunk_pkts = encrypt_manifest_chunks_noise(
                    ctx.network_instance_id,
                    handshake_id,
                    transfer_id,
                    &transport,
                    &ctx.raw_signed_manifest,
                    src_vip,
                )?;
                let mut outbound = Vec::with_capacity(1 + chunk_pkts.len());
                outbound.push(OutboundHandshakePacket::Confirm {
                    dst_vip: src_vip,
                    payload: confirm_wire,
                });
                outbound.extend(chunk_pkts);
                return Ok(HandshakeStepOutcome {
                    access_state: Some(HandshakeAccessState::RestrictedCatchup),
                    outbound,
                    established: None,
                    reassembled_manifest: None,
                });
            }
            HandshakeRespStatus::OfferCatchup => {
                // Responder has a newer manifest. Prove our identity inside Noise Msg 3
                // WITHOUT trusting Responder or granting access, and await encrypted chunks.
                let sig_a = sign_identity_binding(
                    &self.signing_key,
                    b"initiator",
                    &ctx.issuer,
                    &ctx.network_instance_id,
                    handshake_id,
                    &h_after_m2,
                    &entry.local_noise_static_pub,
                    ctx.self_vip,
                    &ctx.self_device_id,
                );
                let confirm_inner = encode_confirm_inner(&[0u8; 32], &sig_a)?;
                let mut noise_m3 = [0u8; MAX_HANDSHAKE_CONFIRM_BYTES];
                let noise_m3_len = hs
                    .write_message(&confirm_inner, &mut noise_m3)
                    .map_err(|_| "noise_write_m3_failed")?;
                let confirm_wire = encode_outer_noise_frame(handshake_id, &noise_m3[..noise_m3_len])?;

                let mut owned = guard.pending.remove(&handshake_id).unwrap();
                let NoiseChannel::Handshake(hs_box) = owned.noise else {
                    return Err("unexpected_noise_state");
                };
                let transport = hs_box
                    .into_stateless_transport_mode()
                    .map_err(|_| "noise_into_transport_failed")?;
                owned.noise = NoiseChannel::Transport(Box::new(transport));
                owned.access_state = HandshakeAccessState::RestrictedCatchup;
                owned.expect_catchup = true;
                let pkt = OutboundHandshakePacket::Confirm {
                    dst_vip: src_vip,
                    payload: confirm_wire,
                };
                owned.retransmit_pkt = Some(pkt.clone());
                owned.retransmit_count = 0;
                owned.last_sent_at = now;
                guard.pending.insert(handshake_id, owned);
                return Ok(HandshakeStepOutcome {
                    access_state: Some(HandshakeAccessState::RestrictedCatchup),
                    outbound: vec![pkt],
                    established: None,
                    reassembled_manifest: None,
                });
            }
            HandshakeRespStatus::Ok => {
                let Some(member) = ctx.find_valid_member(&resp.sender_device_id, src_vip, now_ms)
                else {
                    guard.pending.remove(&handshake_id);
                    return Err("handshake_responder_not_authorized");
                };
                verify_identity_binding(
                    &member.device_pub_key,
                    b"responder",
                    &ctx.issuer,
                    &ctx.network_instance_id,
                    handshake_id,
                    &h_after_m1,
                    &remote_s,
                    src_vip,
                    &resp.sender_device_id,
                    &resp.sig_b,
                )?;
                let peer_identity = PeerIdentity::from_device_public_key(&member.device_pub_key);
                let hard_deadline_unix_ms = ctx.session_hard_deadline(member.authorized_until_unix_ms);
                let mut seed_a = [0u8; 32];
                OsRng.fill_bytes(&mut seed_a);
                let sig_a = sign_identity_binding(
                    &self.signing_key,
                    b"initiator",
                    &ctx.issuer,
                    &ctx.network_instance_id,
                    handshake_id,
                    &h_after_m2,
                    &entry.local_noise_static_pub,
                    ctx.self_vip,
                    &ctx.self_device_id,
                );
                let confirm_inner = encode_confirm_inner(&seed_a, &sig_a)?;
                let mut noise_m3 = [0u8; MAX_HANDSHAKE_CONFIRM_BYTES];
                let noise_m3_len = hs
                    .write_message(&confirm_inner, &mut noise_m3)
                    .map_err(|_| "noise_write_m3_failed")?;
                let final_h = hs.get_handshake_hash().to_vec();
                let session_key = derive_session_key(&final_h, &seed_a, &resp.seed_b);
                let confirm_wire = encode_outer_noise_frame(handshake_id, &noise_m3[..noise_m3_len])?;

                // Make-Before-Break: Initiator stages `pending_session` and keeps sending
                // on any existing valid old session until Responder's encrypted `Ack` confirms!
                let mut owned = guard.pending.remove(&handshake_id).unwrap();
                let NoiseChannel::Handshake(hs_box) = owned.noise else {
                    return Err("unexpected_noise_state");
                };
                let transport = hs_box
                    .into_stateless_transport_mode()
                    .map_err(|_| "noise_into_transport_failed")?;
                owned.noise = NoiseChannel::Transport(Box::new(transport));
                owned.pending_session = Some(EstablishedPeerSession {
                    peer_vip: src_vip,
                    peer_identity,
                    session_key,
                    hard_deadline_unix_ms,
                    peer_capabilities: resp.peer_capabilities,
                    peer_manifest_revision: resp.manifest_revision,
                    peer_manifest_issuance_seq: resp.manifest_issuance_seq,
                });
                let pkt = OutboundHandshakePacket::Confirm {
                    dst_vip: src_vip,
                    payload: confirm_wire,
                };
                owned.retransmit_pkt = Some(pkt.clone());
                owned.retransmit_count = 0;
                owned.last_sent_at = now;
                guard.pending.insert(handshake_id, owned);
                Ok(HandshakeStepOutcome {
                    access_state: Some(HandshakeAccessState::RestrictedCatchup),
                    outbound: vec![pkt],
                    established: None,
                    reassembled_manifest: None,
                })
            }
        }
    }

    pub fn handle_confirm(
        &self,
        ctx: &HandshakeManifestContext,
        src_vip: Ipv4Addr,
        payload: &[u8],
        now_ms: i64,
        now: Instant,
    ) -> Result<HandshakeStepOutcome, &'static str> {
        let mut guard = self.inner.lock();
        if !allow_inbound(&mut guard.inbound_rate, src_vip, now) {
            return Err("handshake_rate_limited");
        }
        prune_pending(&mut guard.pending, now);
        let (handshake_id, noise_m3) =
            decode_outer_noise_frame(payload, MAX_HANDSHAKE_CONFIRM_BYTES)?;
        let Some(existing) = guard.pending.get(&handshake_id) else {
            return Err("handshake_unknown_id");
        };
        if existing.role != Role::Responder
            || existing.peer_vip != src_vip
            || existing.issuer != ctx.issuer
            || existing.network_instance_id != ctx.network_instance_id
        {
            return Err("handshake_confirm_scope_mismatch");
        }
        // Idempotent replay of Ack if Confirm was retransmitted after Responder finished!
        if matches!(existing.noise, NoiseChannel::Transport(_)) {
            if let Some(ack) = existing.cached_reply.clone() {
                return Ok(HandshakeStepOutcome {
                    access_state: Some(existing.access_state),
                    outbound: vec![ack],
                    established: None,
                    reassembled_manifest: None,
                });
            }
            return Ok(HandshakeStepOutcome::default());
        }

        let mut owned = guard.pending.remove(&handshake_id).unwrap();
        let NoiseChannel::Handshake(mut hs) = owned.noise else {
            return Err("unexpected_noise_state");
        };
        let mut plain_buf = [0u8; MAX_HANDSHAKE_CONFIRM_BYTES];
        let plain_len = hs
            .read_message(noise_m3, &mut plain_buf)
            .map_err(|_| "noise_read_m3_failed")?;
        let remote_s: [u8; 32] = hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or("noise_missing_remote_static")?;
        let h_after_m2 = owned.h_after_m2.clone().ok_or("missing_h_after_m2")?;
        let final_h = hs.get_handshake_hash().to_vec();
        let (seed_a, sig_a, peer_capabilities) = decode_confirm_inner(&plain_buf[..plain_len])?;

        // If Responder is in NeedCatchup (old rev 10 waiting for newer rev 11 chunks),
        // transition to RestrictedCatchup TransportState to decrypt incoming chunks!
        // Zero business access is granted!
        if owned.expect_catchup {
            let transport = hs
                .into_stateless_transport_mode()
                .map_err(|_| "noise_into_transport_failed")?;
            owned.noise = NoiseChannel::Transport(Box::new(transport));
            owned.access_state = HandshakeAccessState::RestrictedCatchup;
            owned.cached_reply = None;
            guard.pending.insert(handshake_id, owned);
            return Ok(HandshakeStepOutcome {
                access_state: Some(HandshakeAccessState::RestrictedCatchup),
                outbound: Vec::new(),
                established: None,
                reassembled_manifest: None,
            });
        }

        // Otherwise Responder MUST verify Initiator against Responder's verified manifest!
        let Some(member) = ctx.find_valid_member(&owned.peer_device_id, src_vip, now_ms) else {
            return Err("handshake_initiator_not_authorized");
        };
        verify_identity_binding(
            &member.device_pub_key,
            b"initiator",
            &ctx.issuer,
            &ctx.network_instance_id,
            handshake_id,
            &h_after_m2,
            &remote_s,
            src_vip,
            &owned.peer_device_id,
            &sig_a,
        )?;

        let transport = hs
            .into_stateless_transport_mode()
            .map_err(|_| "noise_into_transport_failed")?;

        if owned.offer_catchup {
            if ctx.raw_signed_manifest.is_empty() || owned.catchup_sent {
                return Err("catchup_unavailable_or_already_sent");
            }
            let transfer_id = guard.next_transfer_id;
            guard.next_transfer_id = guard.next_transfer_id.wrapping_add(1).max(1);
            let chunk_pkts = encrypt_manifest_chunks_noise(
                ctx.network_instance_id,
                handshake_id,
                transfer_id,
                &transport,
                &ctx.raw_signed_manifest,
                src_vip,
            )?;
            // Destroy catch-up Noise state immediately; NO business cipher installed!
            return Ok(HandshakeStepOutcome {
                access_state: Some(HandshakeAccessState::RestrictedCatchup),
                outbound: chunk_pkts,
                established: None,
                reassembled_manifest: None,
            });
        }

        // Normal BusinessAuthorized completion on Responder:
        let peer_identity = PeerIdentity::from_device_public_key(&member.device_pub_key);
        let session_key = derive_session_key(&final_h, &seed_a, &owned.seed_b);
        let hard_deadline_unix_ms = ctx.session_hard_deadline(member.authorized_until_unix_ms);

        let mut ack_plain = Vec::with_capacity(ACK_PAYLOAD_PREFIX.len() + 8);
        ack_plain.extend_from_slice(ACK_PAYLOAD_PREFIX);
        ack_plain.extend_from_slice(&handshake_id.to_be_bytes());
        let mut ack_ct = [0u8; MAX_HANDSHAKE_ACK_BYTES];
        let ack_ct_len = transport
            .write_message(0, &ack_plain, &mut ack_ct)
            .map_err(|_| "noise_write_ack_failed")?;
        let ack_wire = encode_outer_noise_frame(handshake_id, &ack_ct[..ack_ct_len])?;
        let ack_pkt = OutboundHandshakePacket::Ack {
            dst_vip: src_vip,
            payload: ack_wire,
        };

        let peer_manifest_revision = owned.peer_manifest_revision;
        let peer_manifest_issuance_seq = owned.peer_manifest_issuance_seq;
        // Keep TransportState + cached Ack briefly (until TTL) so retransmitted Confirm
        // gets an idempotent Ack reply!
        owned.noise = NoiseChannel::Transport(Box::new(transport));
        owned.access_state = HandshakeAccessState::BusinessAuthorized;
        owned.cached_reply = Some(ack_pkt.clone());
        guard.pending.insert(handshake_id, owned);
        guard.peer_capabilities.insert(src_vip, peer_capabilities);

        Ok(HandshakeStepOutcome {
            access_state: Some(HandshakeAccessState::BusinessAuthorized),
            outbound: vec![ack_pkt],
            established: Some(EstablishedPeerSession {
                peer_vip: src_vip,
                peer_identity,
                session_key,
                hard_deadline_unix_ms,
                peer_capabilities,
                peer_manifest_revision,
                peer_manifest_issuance_seq,
            }),
            reassembled_manifest: None,
        })
    }

    pub fn handle_ack(
        &self,
        ctx: &HandshakeManifestContext,
        src_vip: Ipv4Addr,
        payload: &[u8],
        now: Instant,
    ) -> Result<HandshakeStepOutcome, &'static str> {
        let mut guard = self.inner.lock();
        if !allow_inbound(&mut guard.inbound_rate, src_vip, now) {
            return Err("handshake_rate_limited");
        }
        prune_pending(&mut guard.pending, now);
        let (handshake_id, noise_ack) =
            decode_outer_noise_frame(payload, MAX_HANDSHAKE_ACK_BYTES)?;
        let Some(entry) = guard.pending.get_mut(&handshake_id) else {
            return Err("handshake_unknown_id");
        };
        if entry.role != Role::Initiator
            || entry.peer_vip != src_vip
            || entry.issuer != ctx.issuer
            || entry.network_instance_id != ctx.network_instance_id
        {
            return Err("handshake_ack_scope_mismatch");
        }
        let NoiseChannel::Transport(transport) = &mut entry.noise else {
            return Err("handshake_ack_out_of_order");
        };
        let mut plain = [0u8; MAX_HANDSHAKE_ACK_BYTES];
        let plain_len = transport
            .read_message(0, noise_ack, &mut plain)
            .map_err(|_| "noise_read_ack_failed")?;
        if plain_len != ACK_PAYLOAD_PREFIX.len() + 8
            || &plain[..ACK_PAYLOAD_PREFIX.len()] != ACK_PAYLOAD_PREFIX
            || u64::from_be_bytes(plain[ACK_PAYLOAD_PREFIX.len()..plain_len].try_into().unwrap())
                != handshake_id
        {
            return Err("handshake_ack_payload_mismatch");
        }
        let owned = guard.pending.remove(&handshake_id).unwrap();
        let established = owned.pending_session.ok_or("handshake_missing_pending_session")?;
        guard
            .peer_capabilities
            .insert(established.peer_vip, established.peer_capabilities);
        Ok(HandshakeStepOutcome {
            access_state: Some(HandshakeAccessState::BusinessAuthorized),
            outbound: Vec::new(),
            established: Some(established),
            reassembled_manifest: None,
        })
    }

    pub fn handle_manifest_chunk(
        &self,
        ctx: &HandshakeManifestContext,
        src_vip: Ipv4Addr,
        payload: &[u8],
        now: Instant,
    ) -> Result<HandshakeStepOutcome, &'static str> {
        let mut guard = self.inner.lock();
        if !allow_inbound(&mut guard.inbound_rate, src_vip, now) {
            return Err("handshake_rate_limited");
        }
        prune_pending(&mut guard.pending, now);
        let (handshake_id, chunk_nonce, noise_ct) = decode_chunk_outer_frame(payload)?;
        let Some(entry) = guard.pending.get_mut(&handshake_id) else {
            return Err("manifest_chunk_unknown_handshake");
        };
        if !entry.expect_catchup
            || entry.access_state != HandshakeAccessState::RestrictedCatchup
            || entry.peer_vip != src_vip
            || entry.issuer != ctx.issuer
            || entry.network_instance_id != ctx.network_instance_id
        {
            return Err("manifest_chunk_not_expected");
        }
        let NoiseChannel::Transport(transport) = &mut entry.noise else {
            return Err("manifest_chunk_before_transport");
        };
        // Use explicit Noise nonce (supports out-of-order UDP delivery cleanly!).
        let mut plain = vec![0u8; noise_ct.len()];
        let plain_len = transport
            .read_message(chunk_nonce, noise_ct, &mut plain)
            .map_err(|_| "noise_chunk_decrypt_failed")?;
        let frame = ManifestChunkFrame::decode(&plain[..plain_len])?;
        let inst = ctx.network_instance_id;
        let assembled = guard
            .reassembler
            .push_chunk(&inst, handshake_id, frame, now)?;
        if let Some(envelope_wire) = assembled {
            // Destroy RestrictedCatchup handshake state completely once assembled;
            // caller MUST verify against pinned Control keys (§4) and start a fresh handshake!
            guard.pending.remove(&handshake_id);
            guard.reassembler.abort_channel(&ReassemblyChannelKey {
                network_instance_id: inst,
                handshake_id,
            });
            return Ok(HandshakeStepOutcome {
                access_state: Some(HandshakeAccessState::RestrictedCatchup),
                outbound: Vec::new(),
                established: None,
                reassembled_manifest: Some((src_vip, envelope_wire)),
            });
        }
        Ok(HandshakeStepOutcome {
            access_state: Some(HandshakeAccessState::RestrictedCatchup),
            ..Default::default()
        })
    }
}

fn encrypt_manifest_chunks_noise(
    instance_id: [u8; 16],
    handshake_id: u64,
    transfer_id: u64,
    transport: &snow::StatelessTransportState,
    envelope: &[u8],
    dst_vip: Ipv4Addr,
) -> Result<Vec<OutboundHandshakePacket>, &'static str> {
    let frames = split_envelope_into_chunks(instance_id, handshake_id, transfer_id, envelope)?;
    let mut out = Vec::with_capacity(frames.len());
    let mut ct_buf = vec![0u8; MAX_HANDSHAKE_CHUNK_WIRE_BYTES];
    for (idx, frame) in frames.into_iter().enumerate() {
        let plain = frame.encode();
        let nonce = idx as u64;
        let ct_len = transport
            .write_message(nonce, &plain, &mut ct_buf)
            .map_err(|_| "noise_chunk_encrypt_failed")?;
        let wire = encode_chunk_outer_frame(handshake_id, nonce, &ct_buf[..ct_len])?;
        out.push(OutboundHandshakePacket::ManifestChunk {
            dst_vip,
            payload: wire,
        });
    }
    Ok(out)
}

fn build_noise_prologue(issuer: &str, instance_id: &[u8; 16], handshake_id: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(HANDSHAKE_DOMAIN.len() + 2 + issuer.len() + 16 + 8);
    out.extend_from_slice(HANDSHAKE_DOMAIN);
    out.extend_from_slice(&(issuer.len() as u16).to_be_bytes());
    out.extend_from_slice(issuer.as_bytes());
    out.extend_from_slice(instance_id);
    out.extend_from_slice(&handshake_id.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn build_identity_binding_msg(
    role_tag: &[u8],
    issuer: &str,
    instance_id: &[u8; 16],
    handshake_id: u64,
    noise_h: &[u8],
    noise_static_pub: &[u8; 32],
    vip: Ipv4Addr,
    device_id: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        HANDSHAKE_DOMAIN.len() + role_tag.len() + issuer.len() + 16 + 8 + noise_h.len() + 32 + 4 + device_id.len() + 12,
    );
    msg.extend_from_slice(HANDSHAKE_DOMAIN);
    msg.extend_from_slice(&(role_tag.len() as u16).to_be_bytes());
    msg.extend_from_slice(role_tag);
    msg.extend_from_slice(&(issuer.len() as u16).to_be_bytes());
    msg.extend_from_slice(issuer.as_bytes());
    msg.extend_from_slice(instance_id);
    msg.extend_from_slice(&handshake_id.to_be_bytes());
    msg.extend_from_slice(&(noise_h.len() as u16).to_be_bytes());
    msg.extend_from_slice(noise_h);
    msg.extend_from_slice(noise_static_pub);
    msg.extend_from_slice(&vip.octets());
    msg.extend_from_slice(&(device_id.len() as u16).to_be_bytes());
    msg.extend_from_slice(device_id.as_bytes());
    msg
}

#[allow(clippy::too_many_arguments)]
fn sign_identity_binding(
    key: &SigningKey,
    role_tag: &[u8],
    issuer: &str,
    instance_id: &[u8; 16],
    handshake_id: u64,
    noise_h: &[u8],
    noise_static_pub: &[u8; 32],
    vip: Ipv4Addr,
    device_id: &str,
) -> [u8; 64] {
    let msg = build_identity_binding_msg(
        role_tag,
        issuer,
        instance_id,
        handshake_id,
        noise_h,
        noise_static_pub,
        vip,
        device_id,
    );
    key.sign(&msg).to_bytes()
}

#[allow(clippy::too_many_arguments)]
fn verify_identity_binding(
    pub_key_bytes: &[u8],
    role_tag: &[u8],
    issuer: &str,
    instance_id: &[u8; 16],
    handshake_id: u64,
    noise_h: &[u8],
    noise_static_pub: &[u8; 32],
    vip: Ipv4Addr,
    device_id: &str,
    sig_bytes: &[u8; 64],
) -> Result<(), &'static str> {
    let pk_arr: [u8; 32] = pub_key_bytes
        .try_into()
        .map_err(|_| "invalid_peer_pub_key_len")?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "invalid_peer_pub_key")?;
    let sig = Signature::from_bytes(sig_bytes);
    let msg = build_identity_binding_msg(
        role_tag,
        issuer,
        instance_id,
        handshake_id,
        noise_h,
        noise_static_pub,
        vip,
        device_id,
    );
    vk.verify(&msg, &sig)
        .map_err(|_| "handshake_signature_invalid")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize().into()
}

fn derive_session_key(final_noise_h: &[u8], seed_a: &[u8; 32], seed_b: &[u8; 32]) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(seed_a);
    ikm[32..].copy_from_slice(seed_b);
    let prk = hmac_sha256(final_noise_h, &ikm);
    let mut info = Vec::with_capacity(SESSION_HKDF_INFO.len() + 1);
    info.extend_from_slice(SESSION_HKDF_INFO);
    info.push(1);
    hmac_sha256(&prk, &info)
}

struct DecodedInit {
    handshake_id: u64,
    issuer: String,
    network_instance_id: [u8; 16],
    sender_vip: Ipv4Addr,
    target_vip: Ipv4Addr,
    manifest_revision: u64,
    manifest_issuance_seq: u64,
    sender_device_id: String,
    noise_msg1: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn encode_init_msg(
    handshake_id: u64,
    issuer: &str,
    instance_id: &[u8; 16],
    sender_vip: Ipv4Addr,
    target_vip: Ipv4Addr,
    rev: u64,
    seq: u64,
    sender_device_id: &str,
    noise_msg1: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let issuer_b = issuer.as_bytes();
    let dev_b = sender_device_id.as_bytes();
    let total = 1 + 8 + 2 + issuer_b.len() + 16 + 4 + 4 + 8 + 8 + 2 + dev_b.len() + 2 + noise_msg1.len();
    if total > MAX_HANDSHAKE_INIT_BYTES {
        return Err("handshake_init_too_large");
    }
    let mut out = Vec::with_capacity(total);
    out.push(HANDSHAKE_WIRE_VERSION);
    out.extend_from_slice(&handshake_id.to_be_bytes());
    out.extend_from_slice(&(issuer_b.len() as u16).to_be_bytes());
    out.extend_from_slice(issuer_b);
    out.extend_from_slice(instance_id);
    out.extend_from_slice(&sender_vip.octets());
    out.extend_from_slice(&target_vip.octets());
    out.extend_from_slice(&rev.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&(dev_b.len() as u16).to_be_bytes());
    out.extend_from_slice(dev_b);
    out.extend_from_slice(&(noise_msg1.len() as u16).to_be_bytes());
    out.extend_from_slice(noise_msg1);
    Ok(out)
}

fn decode_init_msg(bytes: &[u8]) -> Result<DecodedInit, &'static str> {
    if bytes.len() > MAX_HANDSHAKE_INIT_BYTES || bytes.len() < 11 {
        return Err("handshake_init_bad_len");
    }
    if bytes[0] != HANDSHAKE_WIRE_VERSION {
        return Err("handshake_bad_version");
    }
    let mut pos = 1usize;
    let handshake_id = read_u64(bytes, &mut pos)?;
    let issuer = read_str(bytes, &mut pos)?;
    let network_instance_id = read_arr::<16>(bytes, &mut pos)?;
    let sender_vip = Ipv4Addr::from(read_arr::<4>(bytes, &mut pos)?);
    let target_vip = Ipv4Addr::from(read_arr::<4>(bytes, &mut pos)?);
    let manifest_revision = read_u64(bytes, &mut pos)?;
    let manifest_issuance_seq = read_u64(bytes, &mut pos)?;
    let sender_device_id = read_str(bytes, &mut pos)?;
    let noise_msg1 = read_bytes(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err("handshake_init_trailing_bytes");
    }
    Ok(DecodedInit {
        handshake_id,
        issuer,
        network_instance_id,
        sender_vip,
        target_vip,
        manifest_revision,
        manifest_issuance_seq,
        sender_device_id,
        noise_msg1,
    })
}

struct DecodedRespInner {
    status: HandshakeRespStatus,
    manifest_revision: u64,
    manifest_issuance_seq: u64,
    sender_vip: Ipv4Addr,
    sender_device_id: String,
    seed_b: [u8; 32],
    sig_b: [u8; 64],
    peer_capabilities: u32,
}

fn encode_resp_inner(
    status: HandshakeRespStatus,
    rev: u64,
    seq: u64,
    sender_vip: Ipv4Addr,
    sender_device_id: &str,
    seed_b: &[u8; 32],
    sig_b: &[u8; 64],
) -> Result<Vec<u8>, &'static str> {
    let dev_b = sender_device_id.as_bytes();
    let mut out = Vec::with_capacity(1 + 8 + 8 + 4 + 2 + dev_b.len() + 32 + 64 + 4);
    out.push(status as u8);
    out.extend_from_slice(&rev.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&sender_vip.octets());
    out.extend_from_slice(&(dev_b.len() as u16).to_be_bytes());
    out.extend_from_slice(dev_b);
    out.extend_from_slice(seed_b);
    out.extend_from_slice(sig_b);
    out.extend_from_slice(&LOCAL_PEER_CAPABILITIES.to_be_bytes());
    Ok(out)
}

fn decode_resp_inner(bytes: &[u8]) -> Result<DecodedRespInner, &'static str> {
    let mut pos = 0usize;
    let status = HandshakeRespStatus::from_u8(read_u8(bytes, &mut pos)?)
        .ok_or("handshake_resp_bad_status")?;
    let manifest_revision = read_u64(bytes, &mut pos)?;
    let manifest_issuance_seq = read_u64(bytes, &mut pos)?;
    let sender_vip = Ipv4Addr::from(read_arr::<4>(bytes, &mut pos)?);
    let sender_device_id = read_str(bytes, &mut pos)?;
    let seed_b = read_arr::<32>(bytes, &mut pos)?;
    let sig_b = read_arr::<64>(bytes, &mut pos)?;
    let peer_capabilities = if pos == bytes.len() {
        0
    } else if bytes.len() - pos == 4 {
        u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?)
    } else {
        return Err("handshake_resp_inner_trailing");
    };
    Ok(DecodedRespInner {
        status,
        manifest_revision,
        manifest_issuance_seq,
        sender_vip,
        sender_device_id,
        seed_b,
        sig_b,
        peer_capabilities,
    })
}

fn encode_confirm_inner(seed_a: &[u8; 32], sig_a: &[u8; 64]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(100);
    out.extend_from_slice(seed_a);
    out.extend_from_slice(sig_a);
    out.extend_from_slice(&LOCAL_PEER_CAPABILITIES.to_be_bytes());
    Ok(out)
}

fn decode_confirm_inner(bytes: &[u8]) -> Result<([u8; 32], [u8; 64], u32), &'static str> {
    if bytes.len() != 96 && bytes.len() != 100 {
        return Err("handshake_confirm_inner_bad_len");
    }
    let mut pos = 0usize;
    let seed_a = read_arr::<32>(bytes, &mut pos)?;
    let sig_a = read_arr::<64>(bytes, &mut pos)?;
    let peer_capabilities = if bytes.len() == 100 {
        u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?)
    } else {
        0
    };
    Ok((seed_a, sig_a, peer_capabilities))
}

fn encode_outer_noise_frame(handshake_id: u64, noise_bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(1 + 8 + 2 + noise_bytes.len());
    out.push(HANDSHAKE_WIRE_VERSION);
    out.extend_from_slice(&handshake_id.to_be_bytes());
    out.extend_from_slice(&(noise_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(noise_bytes);
    Ok(out)
}

fn decode_outer_noise_frame(bytes: &[u8], max_len: usize) -> Result<(u64, &[u8]), &'static str> {
    if bytes.len() > max_len || bytes.len() < 11 {
        return Err("handshake_frame_bad_len");
    }
    if bytes[0] != HANDSHAKE_WIRE_VERSION {
        return Err("handshake_bad_version");
    }
    let handshake_id = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
    let len = u16::from_be_bytes([bytes[9], bytes[10]]) as usize;
    if 11 + len != bytes.len() {
        return Err("handshake_frame_len_mismatch");
    }
    Ok((handshake_id, &bytes[11..]))
}

fn encode_chunk_outer_frame(
    handshake_id: u64,
    nonce: u64,
    ct: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let total = 1 + 8 + 8 + 2 + ct.len();
    if total > MAX_HANDSHAKE_CHUNK_WIRE_BYTES {
        return Err("manifest_chunk_wire_too_large");
    }
    let mut out = Vec::with_capacity(total);
    out.push(HANDSHAKE_WIRE_VERSION);
    out.extend_from_slice(&handshake_id.to_be_bytes());
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    out.extend_from_slice(ct);
    Ok(out)
}

fn decode_chunk_outer_frame(bytes: &[u8]) -> Result<(u64, u64, &[u8]), &'static str> {
    if bytes.len() > MAX_HANDSHAKE_CHUNK_WIRE_BYTES || bytes.len() < 19 {
        return Err("manifest_chunk_wire_bad_len");
    }
    if bytes[0] != HANDSHAKE_WIRE_VERSION {
        return Err("handshake_bad_version");
    }
    let handshake_id = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
    let nonce = u64::from_be_bytes(bytes[9..17].try_into().unwrap());
    let len = u16::from_be_bytes([bytes[17], bytes[18]]) as usize;
    if 19 + len != bytes.len() {
        return Err("manifest_chunk_len_mismatch");
    }
    Ok((handshake_id, nonce, &bytes[19..]))
}

fn prune_pending(pending: &mut HashMap<u64, PendingHandshake>, now: Instant) {
    pending.retain(|_, v| now.saturating_duration_since(v.created_at) < HANDSHAKE_TTL);
}

fn allow_inbound(
    rates: &mut HashMap<Ipv4Addr, PeerRateWindow>,
    src: Ipv4Addr,
    now: Instant,
) -> bool {
    let entry = rates.entry(src).or_insert(PeerRateWindow {
        window_start: now,
        count: 0,
    });
    if now.saturating_duration_since(entry.window_start) >= INBOUND_RATE_WINDOW {
        entry.window_start = now;
        entry.count = 0;
    }
    if entry.count >= INBOUND_MAX_PACKETS_PER_PEER_SEC {
        return false;
    }
    entry.count += 1;
    true
}

fn read_u8(b: &[u8], pos: &mut usize) -> Result<u8, &'static str> {
    if *pos + 1 > b.len() {
        return Err("unexpected_eof");
    }
    let v = b[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u16(b: &[u8], pos: &mut usize) -> Result<u16, &'static str> {
    if *pos + 2 > b.len() {
        return Err("unexpected_eof");
    }
    let v = u16::from_be_bytes([b[*pos], b[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u64(b: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    if *pos + 8 > b.len() {
        return Err("unexpected_eof");
    }
    let v = u64::from_be_bytes(b[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn read_arr<const N: usize>(b: &[u8], pos: &mut usize) -> Result<[u8; N], &'static str> {
    if *pos + N > b.len() {
        return Err("unexpected_eof");
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&b[*pos..*pos + N]);
    *pos += N;
    Ok(out)
}

fn read_bytes(b: &[u8], pos: &mut usize) -> Result<Vec<u8>, &'static str> {
    let len = read_u16(b, pos)? as usize;
    if *pos + len > b.len() {
        return Err("unexpected_eof");
    }
    let out = b[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn read_str(b: &[u8], pos: &mut usize) -> Result<String, &'static str> {
    let raw = read_bytes(b, pos)?;
    String::from_utf8(raw).map_err(|_| "invalid_utf8")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_member(id: &str, vip: Ipv4Addr, key: &SigningKey, until: i64) -> ManifestMember {
        ManifestMember {
            device_id: id.into(),
            name: id.into(),
            virtual_ip: u32::from(vip),
            device_pub_key: key.verifying_key().to_bytes().to_vec(),
            authorized_until_unix_ms: until,
            ..Default::default()
        }
    }

    #[test]
    fn noise_xx_handshake_make_before_break_ack_and_forgery_rejection() {
        let now_ms = 1_750_000_000_000i64;
        let t0 = Instant::now();
        let inst = [0xAAu8; 16];
        let sk_a = Arc::new(SigningKey::from_bytes(&[0x11; 32]));
        let sk_b = Arc::new(SigningKey::from_bytes(&[0x22; 32]));
        let vip_a = Ipv4Addr::new(10, 26, 0, 2);
        let vip_b = Ipv4Addr::new(10, 26, 0, 3);
        let members = vec![
            mk_member("dev-a", vip_a, &sk_a, now_ms + 60_000),
            mk_member("dev-b", vip_b, &sk_b, now_ms + 50_000),
        ];
        let ctx_a = HandshakeManifestContext {
            issuer: "ctrl.test".into(),
            network_instance_id: inst,
            revision: 10,
            issuance_seq: 10,
            manifest_expires_at_unix_ms: now_ms + 90_000,
            self_device_id: "dev-a".into(),
            self_vip: vip_a,
            self_authorized_until_unix_ms: now_ms + 60_000,
            raw_signed_manifest: vec![1, 2, 3],
            members: members.clone(),
        };
        let ctx_b = HandshakeManifestContext {
            issuer: "ctrl.test".into(),
            network_instance_id: inst,
            revision: 10,
            issuance_seq: 10,
            manifest_expires_at_unix_ms: now_ms + 90_000,
            self_device_id: "dev-b".into(),
            self_vip: vip_b,
            self_authorized_until_unix_ms: now_ms + 50_000,
            raw_signed_manifest: vec![1, 2, 3],
            members,
        };

        let mgr_a = PeerHandshakeManager::new(sk_a);
        let mgr_b = PeerHandshakeManager::new(sk_b);

        // 1. A -> B Init
        let OutboundHandshakePacket::Init { payload: init_p, .. } =
            mgr_a.initiate(&ctx_a, vip_b, true, t0).unwrap()
        else {
            panic!();
        };
        // Cross-instance rejected
        let mut wrong_inst_b = ctx_b.clone();
        wrong_inst_b.network_instance_id = [0xBB; 16];
        assert_eq!(
            mgr_b.handle_init(&wrong_inst_b, vip_a, &init_p, now_ms, t0).unwrap_err(),
            "handshake_instance_mismatch"
        );

        // 2. B -> A Resp (plus idempotent replay if Init is retransmitted!)
        let resp_out = mgr_b.handle_init(&ctx_b, vip_a, &init_p, now_ms, t0).unwrap();
        assert_eq!(resp_out.access_state, Some(HandshakeAccessState::RestrictedCatchup));
        assert!(resp_out.established.is_none());
        let resp_replay = mgr_b.handle_init(&ctx_b, vip_a, &init_p, now_ms, t0).unwrap();
        assert_eq!(resp_replay.outbound.len(), 1);
        let OutboundHandshakePacket::Resp { payload: resp_p, .. } = &resp_out.outbound[0] else {
            panic!();
        };

        // 3. A handles Resp -> sends Confirm, Make-Before-Break holds off establishing until Ack!
        let conf_out = mgr_a.handle_resp(&ctx_a, vip_b, resp_p, now_ms, t0).unwrap();
        assert!(
            conf_out.established.is_none(),
            "Initiator must wait for Responder Ack before switching send key (Make-Before-Break)"
        );
        let OutboundHandshakePacket::Confirm { payload: conf_p, .. } = &conf_out.outbound[0] else {
            panic!();
        };

        // 4. B handles Confirm -> establishes BusinessAuthorized session + sends encrypted Ack!
        let fin_b = mgr_b.handle_confirm(&ctx_b, vip_a, conf_p, now_ms, t0).unwrap();
        assert_eq!(fin_b.access_state, Some(HandshakeAccessState::BusinessAuthorized));
        let est_b = fin_b.established.expect("Responder must establish session");
        assert_eq!(est_b.hard_deadline_unix_ms, now_ms + 50_000);
        // Retransmitted Confirm gets idempotent Ack replay without error!
        let ack_replay = mgr_b.handle_confirm(&ctx_b, vip_a, conf_p, now_ms, t0).unwrap();
        assert_eq!(ack_replay.outbound.len(), 1);
        let OutboundHandshakePacket::Ack { payload: ack_p, .. } = &fin_b.outbound[0] else {
            panic!();
        };

        // 5. A handles Ack -> switches to BusinessAuthorized with identical session key!
        let fin_a = mgr_a.handle_ack(&ctx_a, vip_b, ack_p, t0).unwrap();
        assert_eq!(fin_a.access_state, Some(HandshakeAccessState::BusinessAuthorized));
        let est_a = fin_a.established.expect("Initiator must establish session on Ack");
        assert_eq!(est_a.session_key, est_b.session_key);
        assert_eq!(est_a.hard_deadline_unix_ms, now_ms + 50_000);

        // Forged key on Initiator is rejected by Responder on Confirm.
        let fake_a = PeerHandshakeManager::new(Arc::new(SigningKey::from_bytes(&[0x99; 32])));
        let OutboundHandshakePacket::Init { payload: init2, .. } =
            fake_a.initiate(&ctx_a, vip_b, true, t0).unwrap()
        else {
            panic!();
        };
        let resp2 = mgr_b.handle_init(&ctx_b, vip_a, &init2, now_ms, t0).unwrap();
        let OutboundHandshakePacket::Resp { payload: resp2_p, .. } = &resp2.outbound[0] else {
            panic!();
        };
        let conf2 = fake_a.handle_resp(&ctx_a, vip_b, resp2_p, now_ms, t0).unwrap();
        let OutboundHandshakePacket::Confirm { payload: conf2_p, .. } = &conf2.outbound[0] else {
            panic!();
        };
        assert_eq!(
            mgr_b.handle_confirm(&ctx_b, vip_a, conf2_p, now_ms, t0).unwrap_err(),
            "handshake_signature_invalid"
        );
    }

    #[test]
    fn simultaneous_initiation_glare_and_packet_loss_retransmit_converge() {
        let now_ms = 1_750_000_000_000i64;
        let t0 = Instant::now();
        let inst = [0xDDu8; 16];
        let sk_a = Arc::new(SigningKey::from_bytes(&[0x11; 32]));
        let sk_b = Arc::new(SigningKey::from_bytes(&[0x22; 32]));
        let vip_a = Ipv4Addr::new(10, 26, 0, 2);
        let vip_b = Ipv4Addr::new(10, 26, 0, 3);
        let members = vec![
            mk_member("dev-a", vip_a, &sk_a, now_ms + 60_000),
            mk_member("dev-b", vip_b, &sk_b, now_ms + 60_000),
        ];
        let ctx_a = HandshakeManifestContext {
            issuer: "ctrl.test".into(),
            network_instance_id: inst,
            revision: 1,
            issuance_seq: 1,
            manifest_expires_at_unix_ms: now_ms + 60_000,
            self_device_id: "dev-a".into(),
            self_vip: vip_a,
            self_authorized_until_unix_ms: now_ms + 60_000,
            raw_signed_manifest: vec![1],
            members: members.clone(),
        };
        let ctx_b = HandshakeManifestContext {
            self_device_id: "dev-b".into(),
            self_vip: vip_b,
            ..ctx_a.clone()
        };
        let mgr_a = PeerHandshakeManager::new(sk_a);
        let mgr_b = PeerHandshakeManager::new(sk_b);

        // Both A ("dev-a") and B ("dev-b") initiate simultaneously!
        let OutboundHandshakePacket::Init { payload: init_a, .. } =
            mgr_a.initiate(&ctx_a, vip_b, true, t0).unwrap()
        else {
            panic!();
        };
        let OutboundHandshakePacket::Init { payload: init_b, .. } =
            mgr_b.initiate(&ctx_b, vip_a, true, t0).unwrap()
        else {
            panic!();
        };

        // A ("dev-a" < "dev-b") wins glare -> ignores B's Init.
        assert_eq!(
            mgr_a.handle_init(&ctx_a, vip_b, &init_b, now_ms, t0).unwrap_err(),
            "handshake_glare_local_initiator_wins"
        );
        // B loses glare -> drops its outbound Init and responds as Responder to A!
        let resp_b = mgr_b.handle_init(&ctx_b, vip_a, &init_a, now_ms, t0).unwrap();
        let OutboundHandshakePacket::Resp { payload: resp_p, .. } = &resp_b.outbound[0] else {
            panic!();
        };
        let conf_a = mgr_a.handle_resp(&ctx_a, vip_b, resp_p, now_ms, t0).unwrap();
        // Simulate first Confirm dropped! After 350ms, poll_retransmits re-emits Confirm!
        assert!(mgr_a.poll_retransmits(t0 + Duration::from_millis(100)).is_empty());
        let retrans = mgr_a.poll_retransmits(t0 + Duration::from_millis(350));
        assert_eq!(retrans.len(), 1);
        let OutboundHandshakePacket::Confirm { payload: conf_retrans, .. } = &retrans[0] else {
            panic!();
        };
        let _ = conf_a;
        let fin_b = mgr_b
            .handle_confirm(&ctx_b, vip_a, conf_retrans, now_ms, t0 + Duration::from_millis(350))
            .unwrap();
        let OutboundHandshakePacket::Ack { payload: ack_p, .. } = &fin_b.outbound[0] else {
            panic!();
        };
        let fin_a = mgr_a
            .handle_ack(&ctx_a, vip_b, ack_p, t0 + Duration::from_millis(360))
            .unwrap();
        assert_eq!(
            fin_a.established.unwrap().session_key,
            fin_b.established.unwrap().session_key
        );
    }

    #[test]
    fn section_6_3_noise_catchup_out_of_order_chunks_and_revoked_denied() {
        let now_ms = 1_750_000_000_000i64;
        let t0 = Instant::now();
        let inst = [0xCCu8; 16];
        let sk_a = Arc::new(SigningKey::from_bytes(&[0x11; 32]));
        let sk_c = Arc::new(SigningKey::from_bytes(&[0x33; 32]));
        let vip_a = Ipv4Addr::new(10, 26, 0, 2);
        let vip_c = Ipv4Addr::new(10, 26, 0, 4);
        let raw_rev11: Vec<u8> = (0..3_200).map(|i| (i % 239) as u8).collect();

        let ctx_a_rev10 = HandshakeManifestContext {
            issuer: "ctrl.test".into(),
            network_instance_id: inst,
            revision: 10,
            issuance_seq: 10,
            manifest_expires_at_unix_ms: now_ms + 60_000,
            self_device_id: "dev-a".into(),
            self_vip: vip_a,
            self_authorized_until_unix_ms: now_ms + 60_000,
            raw_signed_manifest: vec![0xaa; 64],
            members: vec![mk_member("dev-a", vip_a, &sk_a, now_ms + 60_000)],
        };
        let ctx_c_rev11 = HandshakeManifestContext {
            issuer: "ctrl.test".into(),
            network_instance_id: inst,
            revision: 11,
            issuance_seq: 11,
            manifest_expires_at_unix_ms: now_ms + 60_000,
            self_device_id: "dev-c".into(),
            self_vip: vip_c,
            self_authorized_until_unix_ms: now_ms + 60_000,
            raw_signed_manifest: raw_rev11.clone(),
            members: vec![
                mk_member("dev-a", vip_a, &sk_a, now_ms + 60_000),
                mk_member("dev-c", vip_c, &sk_c, now_ms + 60_000),
            ],
        };
        let mgr_a = PeerHandshakeManager::new(sk_a);
        let mgr_c = PeerHandshakeManager::new(sk_c.clone());

        // Direction 1: C (rev 11) -> A (rev 10), delivering chunks OUT OF ORDER!
        let OutboundHandshakePacket::Init { payload: init_c, .. } =
            mgr_c.initiate(&ctx_c_rev11, vip_a, true, t0).unwrap()
        else {
            panic!();
        };
        let resp_a = mgr_a.handle_init(&ctx_a_rev10, vip_c, &init_c, now_ms, t0).unwrap();
        assert_eq!(resp_a.access_state, Some(HandshakeAccessState::RestrictedCatchup));
        let OutboundHandshakePacket::Resp { payload: resp_a_p, .. } = &resp_a.outbound[0] else {
            panic!();
        };
        let c_out = mgr_c.handle_resp(&ctx_c_rev11, vip_a, resp_a_p, now_ms, t0).unwrap();
        assert_eq!(c_out.access_state, Some(HandshakeAccessState::RestrictedCatchup));
        assert!(c_out.established.is_none());
        let OutboundHandshakePacket::Confirm { payload: conf_c_p, .. } = &c_out.outbound[0] else {
            panic!();
        };
        let a_conf = mgr_a.handle_confirm(&ctx_a_rev10, vip_c, conf_c_p, now_ms, t0).unwrap();
        assert!(a_conf.established.is_none());

        // Reverse chunk order to prove out-of-order Noise nonce decryption + §7.1 reassembly!
        let mut chunks: Vec<&Vec<u8>> = c_out.outbound[1..]
            .iter()
            .filter_map(|p| match p {
                OutboundHandshakePacket::ManifestChunk { payload, .. } => Some(payload),
                _ => None,
            })
            .collect();
        chunks.reverse();
        assert!(chunks.len() >= 3);
        let mut reassembled = None;
        for chunk in chunks {
            let step = mgr_a.handle_manifest_chunk(&ctx_a_rev10, vip_c, chunk, t0).unwrap();
            assert_eq!(step.access_state, Some(HandshakeAccessState::RestrictedCatchup));
            assert!(step.established.is_none());
            if step.reassembled_manifest.is_some() {
                reassembled = step.reassembled_manifest;
            }
        }
        assert_eq!(reassembled, Some((vip_c, raw_rev11.clone())));

        // Direction 2: A (rev 10) -> C (rev 11) OfferCatchup
        let OutboundHandshakePacket::Init { payload: init_a, .. } =
            mgr_a.initiate(&ctx_a_rev10, vip_c, true, t0).unwrap()
        else {
            panic!();
        };
        let resp_c = mgr_c.handle_init(&ctx_c_rev11, vip_a, &init_a, now_ms, t0).unwrap();
        let OutboundHandshakePacket::Resp { payload: resp_c_p, .. } = &resp_c.outbound[0] else {
            panic!();
        };
        let conf_a = mgr_a.handle_resp(&ctx_a_rev10, vip_c, resp_c_p, now_ms, t0).unwrap();
        let OutboundHandshakePacket::Confirm { payload: conf_a_p, .. } = &conf_a.outbound[0] else {
            panic!();
        };
        let c_chunks = mgr_c.handle_confirm(&ctx_c_rev11, vip_a, conf_a_p, now_ms, t0).unwrap();
        assert!(c_chunks.established.is_none());
        let mut reassembled2 = None;
        for pkt in &c_chunks.outbound {
            if let OutboundHandshakePacket::ManifestChunk { payload, .. } = pkt {
                let step = mgr_a.handle_manifest_chunk(&ctx_a_rev10, vip_c, payload, t0).unwrap();
                if step.reassembled_manifest.is_some() {
                    reassembled2 = step.reassembled_manifest;
                }
            }
        }
        assert_eq!(reassembled2, Some((vip_c, raw_rev11)));

        // Revoked A must NOT receive rev 11 manifest from C!
        let ctx_c_revoked_a = HandshakeManifestContext {
            members: vec![mk_member("dev-c", vip_c, &sk_c, now_ms + 60_000)],
            ..ctx_c_rev11
        };
        let OutboundHandshakePacket::Init { payload: init_c2, .. } =
            mgr_c.initiate(&ctx_c_revoked_a, vip_a, true, t0).unwrap()
        else {
            panic!();
        };
        let resp_a2 = mgr_a.handle_init(&ctx_a_rev10, vip_c, &init_c2, now_ms, t0).unwrap();
        let OutboundHandshakePacket::Resp { payload: resp_a2_p, .. } = &resp_a2.outbound[0] else {
            panic!();
        };
        assert_eq!(
            mgr_c
                .handle_resp(&ctx_c_revoked_a, vip_a, resp_a2_p, now_ms, t0)
                .unwrap_err(),
            "catchup_denied_peer_not_authorized"
        );
    }

    #[test]
    fn ack_total_loss_recovers_via_next_handshake_reconvergence() {
        let sk_a = SigningKey::from_bytes(&[0x51u8; 32]);
        let sk_b = SigningKey::from_bytes(&[0x52u8; 32]);
        let vip_a = Ipv4Addr::new(10, 26, 0, 2);
        let vip_b = Ipv4Addr::new(10, 26, 0, 3);
        let now_ms = 1_750_000_000_000i64;
        let t0 = Instant::now();
        let inst = [0x99u8; 16];
        let members = vec![
            mk_member("dev-a", vip_a, &sk_a, now_ms + 3_600_000),
            mk_member("dev-b", vip_b, &sk_b, now_ms + 3_600_000),
        ];
        let ctx_a = HandshakeManifestContext {
            issuer: "ctrl-a".into(),
            network_instance_id: inst,
            revision: 1,
            issuance_seq: 1,
            manifest_expires_at_unix_ms: now_ms + 3_600_000,
            self_device_id: "dev-a".into(),
            self_vip: vip_a,
            self_authorized_until_unix_ms: now_ms + 3_600_000,
            raw_signed_manifest: vec![],
            members: members.clone(),
        };
        let ctx_b = HandshakeManifestContext {
            self_device_id: "dev-b".into(),
            self_vip: vip_b,
            ..ctx_a.clone()
        };
        let mgr_a = PeerHandshakeManager::new(Arc::new(sk_a));
        let mgr_b = PeerHandshakeManager::new(Arc::new(sk_b));

        // Round 1: Init -> Resp -> Confirm succeeds on Responder (Responder switches
        // to session_key_1), but initial Ack AND all 3 retransmitted Ack replies are lost!
        let OutboundHandshakePacket::Init { payload: init1, .. } =
            mgr_a.initiate(&ctx_a, vip_b, false, t0).unwrap()
        else {
            panic!();
        };
        let resp1 = mgr_b.handle_init(&ctx_b, vip_a, &init1, now_ms, t0).unwrap();
        let OutboundHandshakePacket::Resp { payload: resp1_p, .. } = &resp1.outbound[0] else {
            panic!();
        };
        let conf1 = mgr_a.handle_resp(&ctx_a, vip_b, resp1_p, now_ms, t0).unwrap();
        // Initiator has NOT switched send cipher yet (waiting for Ack).
        assert!(conf1.established.is_none());
        let OutboundHandshakePacket::Confirm { payload: conf1_p, .. } = &conf1.outbound[0] else {
            panic!();
        };
        let b_done1 = mgr_b.handle_confirm(&ctx_b, vip_a, conf1_p, now_ms, t0).unwrap();
        let b_est1 = b_done1.established.expect("responder establishes session on Confirm");
        assert!(matches!(&b_done1.outbound[0], OutboundHandshakePacket::Ack { .. }));
        // Drop initial Ack!

        // Exhaust all 3 Confirm retransmits (300ms / 600ms / 1200ms); Responder
        // idempotently replays cached Ack, and we drop every single Ack!
        let mut cursor = t0;
        for delay_ms in RETRANSMIT_SCHEDULE_MS {
            cursor += Duration::from_millis(delay_ms);
            let retrans = mgr_a.poll_retransmits(cursor);
            assert_eq!(retrans.len(), 1);
            let OutboundHandshakePacket::Confirm { payload: rc, .. } = &retrans[0] else {
                panic!("expected Confirm retransmit");
            };
            let replay = mgr_b.handle_confirm(&ctx_b, vip_a, rc, now_ms, cursor).unwrap();
            // Responder must NOT re-establish or re-switch cipher on duplicate Confirm.
            assert!(replay.established.is_none());
            assert!(matches!(&replay.outbound[0], OutboundHandshakePacket::Ack { .. }));
            // Drop retransmitted Ack too!
        }
        // No more retransmits after 3 attempts.
        assert!(mgr_a.poll_retransmits(cursor + Duration::from_secs(2)).is_empty());

        // Past HANDSHAKE_TTL (15s), Initiator has abandoned round 1's pending session;
        // a late Ack from round 1 is rejected.
        let after_ttl = t0 + HANDSHAKE_TTL + Duration::from_secs(1);
        let OutboundHandshakePacket::Ack { payload: late_ack, .. } = &b_done1.outbound[0] else {
            panic!();
        };
        assert_eq!(
            mgr_a.handle_ack(&ctx_a, vip_b, late_ack, after_ttl).unwrap_err(),
            "handshake_unknown_id"
        );

        // Round 2: next handshake (e.g. triggered by rate-limited decryption failure on
        // Initiator or outbound traffic) cleanly re-converges BOTH sides onto a fresh key!
        let OutboundHandshakePacket::Init { payload: init2, .. } =
            mgr_a.initiate(&ctx_a, vip_b, false, after_ttl).unwrap()
        else {
            panic!();
        };
        let resp2 = mgr_b.handle_init(&ctx_b, vip_a, &init2, now_ms, after_ttl).unwrap();
        let OutboundHandshakePacket::Resp { payload: resp2_p, .. } = &resp2.outbound[0] else {
            panic!();
        };
        let conf2 = mgr_a.handle_resp(&ctx_a, vip_b, resp2_p, now_ms, after_ttl).unwrap();
        let OutboundHandshakePacket::Confirm { payload: conf2_p, .. } = &conf2.outbound[0] else {
            panic!();
        };
        let b_done2 = mgr_b.handle_confirm(&ctx_b, vip_a, conf2_p, now_ms, after_ttl).unwrap();
        let b_est2 = b_done2.established.expect("responder establishes round 2 session");
        let OutboundHandshakePacket::Ack { payload: ack2, .. } = &b_done2.outbound[0] else {
            panic!();
        };
        let a_done2 = mgr_a.handle_ack(&ctx_a, vip_b, ack2, after_ttl).unwrap();
        let a_est2 = a_done2.established.expect("initiator establishes round 2 session");

        assert_eq!(a_est2.session_key, b_est2.session_key);
        assert_ne!(a_est2.session_key, b_est1.session_key);
    }
}
