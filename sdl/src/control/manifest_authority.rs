use std::collections::HashMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use protobuf::Message;

use crate::control::manifest_shadow::StagedShadowManifest;
use crate::core::{PeerIdentity, PeerInfo, PeerStatus};
use crate::data_plane::peer_handshake::HandshakeManifestContext;
use crate::proto::message::{
    ChannelMode, DeviceInfo, GatewayAccessGrant, GatewayTicketClaims, ManifestMember,
    ManifestNetworkConfig, SignedGatewayTicket,
};
use crate::DnsProfile;

pub(crate) const MANIFEST_AUTHORITY_CAPABILITY: &str = "manifest_authority_v1";
pub(crate) const GATEWAY_TICKET_V2_CAPABILITY: &str = "gateway_ticket_v2";
pub(crate) const OFFLINE_COLD_START_CAPABILITY: &str = "offline_cold_start_v1";
const AUTHORITY_PIN_FILE_NAME: &str = "manifest-authority-state.json";
const GATEWAY_GRANTS_FILE_NAME: &str = "gateway-grants.json";
const AUTHORITY_PIN_VERSION: u64 = 1;
const GATEWAY_GRANTS_CACHE_VERSION: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DynamicPeerOverlay {
    pub(crate) status: PeerStatus,
    pub(crate) online_kx_pub: Vec<u8>,
    pub(crate) preferred_channel_mode: ChannelMode,
    pub(crate) exit_node_advertised: bool,
    pub(crate) exit_node_usable: bool,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct AuthoritativeManifestSnapshot {
    pub(crate) issuer: String,
    pub(crate) network_key: String,
    pub(crate) network_instance_id: Vec<u8>,
    pub(crate) revision: u64,
    pub(crate) issuance_seq: u64,
    pub(crate) issued_at_unix_ms: i64,
    pub(crate) expires_at_unix_ms: i64,
    pub(crate) config: ManifestNetworkConfig,
    pub(crate) raw_config_payload: Vec<u8>,
    pub(crate) raw_envelope_wire: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum AuthorityApplyPlan {
    Ignored,
    PureRenewal {
        revision: u64,
        issuance_seq: u64,
    },
    SelfRevoked {
        reason: String,
        floor_persisted: bool,
    },
    PersistFailed {
        #[allow(dead_code)]
        error: String,
        pruned_peers: Option<HashMap<Ipv4Addr, PeerInfo>>,
    },
    ApplyConfig {
        peers: HashMap<Ipv4Addr, PeerInfo>,
        self_vip: Ipv4Addr,
        virtual_gateway: Ipv4Addr,
        virtual_netmask: Ipv4Addr,
        dns_profile: Option<DnsProfile>,
        force_system_config_sync: bool,
    },
    RetrySystemConfigSync {
        self_vip: Ipv4Addr,
        virtual_gateway: Ipv4Addr,
        virtual_netmask: Ipv4Addr,
        dns_profile: Option<DnsProfile>,
    },
}

#[derive(Default)]
pub(crate) struct ManifestAuthorityState {
    enabled: bool,
    pinned_issuer: Option<String>,
    pinned_network_key: Option<String>,
    pinned_instance_id: Option<Vec<u8>>,
    revision_floor: u64,
    issuance_seq_floor: u64,
    persist_path: Option<PathBuf>,
    grants_cache_path: Option<PathBuf>,
    active: Option<AuthoritativeManifestSnapshot>,
    self_revoked: bool,
    system_config_sync_pending: bool,
    system_config_degraded: Option<String>,
    dynamic_overlay: HashMap<PeerIdentity, DynamicPeerOverlay>,
    // Latest DeviceList dynamic hints received before the initial verified
    // manifest finished loading; NEVER applied to PeerTable until verified
    // against an accepted NetworkManifest.
    pending_dynamic_infos: Vec<DeviceInfo>,
}

impl ManifestAuthorityState {
    pub(crate) fn load_from_env() -> Self {
        let cache_dir = std::env::var("SDL_MANIFEST_SHADOW_CACHE_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        match cache_dir {
            Some(dir) => Self::load_from_path(dir.join(AUTHORITY_PIN_FILE_NAME)),
            None => Self::default(),
        }
    }

    pub(crate) fn load_from_path(path: PathBuf) -> Self {
        let grants_cache_path = path.parent().map(|d| d.join(GATEWAY_GRANTS_FILE_NAME));
        let mut st = Self {
            persist_path: Some(path.clone()),
            grants_cache_path,
            ..Self::default()
        };
        if !path.exists() {
            return st;
        }
        let raw = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::error!(
                    "failed to read persisted manifest authority pin {:?}: {err} (failing closed)",
                    path
                );
                st.enabled = true;
                return st;
            }
        };
        let pin: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(p) => p,
            Err(err) => {
                log::error!(
                    "failed to parse persisted manifest authority pin {:?}: {err} (failing closed)",
                    path
                );
                st.enabled = true;
                return st;
            }
        };
        let version = pin.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
        let issuer = pin
            .get("issuer")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let network_key = pin
            .get("network_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let inst_hex = pin
            .get("network_instance_id_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let revision_floor = pin
            .get("revision_floor")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let issuance_seq_floor = pin
            .get("issuance_seq_floor")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let inst_bytes = match decode_hex_bytes(inst_hex) {
            Some(b)
                if b.len() == 16 && !issuer.trim().is_empty() && version == AUTHORITY_PIN_VERSION =>
            {
                b
            }
            _ => {
                log::error!(
                    "invalid persisted manifest authority pin {:?} (failing closed)",
                    path
                );
                st.enabled = true;
                return st;
            }
        };
        st.enabled = true;
        st.pinned_issuer = Some(issuer);
        if !network_key.is_empty() {
            st.pinned_network_key = Some(network_key);
        }
        st.pinned_instance_id = Some(inst_bytes);
        st.revision_floor = revision_floor;
        st.issuance_seq_floor = issuance_seq_floor;
        st
    }

    pub(crate) fn pinned_scope(&self) -> Option<(String, Option<String>, [u8; 16])> {
        let issuer = self.pinned_issuer.clone()?;
        let inst: [u8; 16] = self.pinned_instance_id.as_ref()?.as_slice().try_into().ok()?;
        Some((issuer, self.pinned_network_key.clone(), inst))
    }

    pub(crate) fn handshake_context(
        &self,
        self_device_id: &str,
        self_vip: Ipv4Addr,
    ) -> Option<HandshakeManifestContext> {
        if !self.enabled || self.self_revoked {
            return None;
        }
        let active = self.active.as_ref()?;
        let inst: [u8; 16] = active.network_instance_id.as_slice().try_into().ok()?;
        let self_auth_until = active
            .config
            .members
            .iter()
            .find(|m| m.device_id == self_device_id)
            .map(|m| m.authorized_until_unix_ms)
            .unwrap_or(0);
        Some(HandshakeManifestContext {
            issuer: active.issuer.clone(),
            network_instance_id: inst,
            revision: active.revision,
            issuance_seq: active.issuance_seq,
            manifest_expires_at_unix_ms: active.expires_at_unix_ms,
            self_device_id: self_device_id.to_string(),
            self_vip,
            self_authorized_until_unix_ms: self_auth_until,
            raw_signed_manifest: active.raw_envelope_wire.clone(),
            members: active.config.members.clone(),
        })
    }

    pub(crate) fn persist_v2_gateway_grants(
        &self,
        device_id: &str,
        virtual_ip: Ipv4Addr,
        grants: &[GatewayAccessGrant],
        policy_rev: u64,
        now_ms: i64,
    ) {
        let Some(path) = &self.grants_cache_path else {
            return;
        };
        let Some((issuer, _, inst_id)) = self.pinned_scope() else {
            return;
        };
        let mut encoded_grants = Vec::new();
        for g in grants {
            if g.ticket_expire_unix_ms <= now_ms || g.ticket.is_empty() {
                continue;
            }
            // Only persist v2 Ed25519 grants matching our pinned instance and identity.
            let Ok(signed) = SignedGatewayTicket::parse_from_bytes(&g.ticket) else {
                continue;
            };
            if signed.alg != "ed25519-gateway-ticket-v1" {
                continue;
            }
            let Ok(claims) = GatewayTicketClaims::parse_from_bytes(&signed.claims) else {
                continue;
            };
            if claims.issuer != issuer
                || claims.network_instance_id.as_slice() != inst_id.as_slice()
                || claims.device_id != device_id
                || claims.virtual_ip != u32::from(virtual_ip)
                || claims.expire_unix_ms <= now_ms
            {
                continue;
            }
            if let Ok(wire) = g.write_to_bytes() {
                encoded_grants.push(encode_hex_lower(&wire));
            }
        }
        if encoded_grants.is_empty() {
            self.clear_persisted_v2_gateway_grants();
            return;
        }
        let doc = serde_json::json!({
            "version": GATEWAY_GRANTS_CACHE_VERSION,
            "issuer": issuer,
            "network_instance_id_hex": encode_hex_lower(&inst_id),
            "device_id": device_id,
            "virtual_ip": virtual_ip.to_string(),
            "policy_rev": policy_rev,
            "saved_at_unix_ms": now_ms,
            "grants_wire_hex": encoded_grants,
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
            if let Err(err) = write_private_file_atomic(path, &bytes) {
                log::warn!("failed to persist v2 gateway grants cache: {err}");
            }
        }
    }

    pub(crate) fn clear_persisted_v2_gateway_grants(&self) {
        let Some(path) = &self.grants_cache_path else {
            return;
        };
        if let Err(err) = std::fs::remove_file(path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                log::warn!(
                    "failed to remove persisted v2 gateway grants cache {}: {err}",
                    path.display()
                );
            }
        }
    }

    pub(crate) fn load_valid_v2_gateway_grants(
        &self,
        device_id: &str,
        virtual_ip: Ipv4Addr,
        now_ms: i64,
    ) -> Option<(Vec<GatewayAccessGrant>, u64)> {
        let path = self.grants_cache_path.as_ref()?;
        let (issuer, _, inst_id) = self.pinned_scope()?;
        if !path.exists() {
            return None;
        }
        let raw = std::fs::read(path).ok()?;
        let doc: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        if doc.get("version").and_then(|v| v.as_u64()) != Some(GATEWAY_GRANTS_CACHE_VERSION) {
            return None;
        }
        if doc.get("issuer").and_then(|v| v.as_str()) != Some(issuer.as_str())
            || doc.get("network_instance_id_hex").and_then(|v| v.as_str())
                != Some(encode_hex_lower(&inst_id).as_str())
            || doc.get("device_id").and_then(|v| v.as_str()) != Some(device_id)
            || doc.get("virtual_ip").and_then(|v| v.as_str()) != Some(virtual_ip.to_string().as_str())
        {
            return None;
        }
        let policy_rev = doc.get("policy_rev").and_then(|v| v.as_u64()).unwrap_or(0);
        let items = doc.get("grants_wire_hex")?.as_array()?;
        let mut grants = Vec::new();
        for item in items {
            let Some(hex_str) = item.as_str() else {
                continue;
            };
            let Some(wire) = decode_hex_bytes(hex_str) else {
                continue;
            };
            let Ok(g) = GatewayAccessGrant::parse_from_bytes(&wire) else {
                continue;
            };
            if g.ticket_expire_unix_ms <= now_ms || g.ticket.is_empty() {
                continue;
            }
            let Ok(signed) = SignedGatewayTicket::parse_from_bytes(&g.ticket) else {
                continue;
            };
            if signed.alg != "ed25519-gateway-ticket-v1" {
                continue;
            }
            let Ok(claims) = GatewayTicketClaims::parse_from_bytes(&signed.claims) else {
                continue;
            };
            if claims.issuer == issuer
                && claims.network_instance_id.as_slice() == inst_id.as_slice()
                && claims.device_id == device_id
                && claims.virtual_ip == u32::from(virtual_ip)
                && claims.not_before_unix_ms
                    <= now_ms.saturating_add(crate::control::trusted_time::CLOCK_SKEW_TOLERANCE_MS)
                && now_ms < claims.expire_unix_ms
            {
                grants.push(g);
            }
        }
        if grants.is_empty() {
            None
        } else {
            Some((grants, policy_rev))
        }
    }

    fn persist_pin(&self) -> Result<(), String> {
        self.persist_pin_with_floors(self.revision_floor, self.issuance_seq_floor)
    }

    fn persist_pin_with_floors(&self, revision_floor: u64, issuance_seq_floor: u64) -> Result<(), String> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        let (Some(issuer), Some(instance_id)) = (&self.pinned_issuer, &self.pinned_instance_id)
        else {
            return Ok(());
        };
        let pin = serde_json::json!({
            "version": AUTHORITY_PIN_VERSION,
            "issuer": issuer,
            "network_key": self.pinned_network_key.as_deref().unwrap_or(""),
            "network_instance_id_hex": encode_hex_lower(instance_id),
            "revision_floor": revision_floor,
            "issuance_seq_floor": issuance_seq_floor,
        });
        let bytes = serde_json::to_vec_pretty(&pin)
            .map_err(|e| format!("serialize manifest authority pin: {e}"))?;
        write_private_file_atomic(path, &bytes)
            .map_err(|e| format!("persist manifest authority pin {:?}: {e}", path))
    }

    #[allow(dead_code)]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[allow(dead_code)]
    pub(crate) fn is_self_revoked(&self) -> bool {
        self.self_revoked
    }

    /// Returns the authoritative `(name, virtual_ip)` of the local device from
    /// the active verified `NetworkManifest`, matching `(self_device_id, self_pub_key)`
    /// while both the manifest and the member authorization remain valid at `now_ms`.
    pub(crate) fn active_self_dns_record(
        &self,
        self_device_id: &str,
        self_pub_key: &[u8],
        now_ms: i64,
    ) -> Option<(String, Ipv4Addr)> {
        if self.self_revoked {
            return None;
        }
        let active = self.active.as_ref()?;
        if active.expires_at_unix_ms <= now_ms {
            return None;
        }
        let member = active.config.members.iter().find(|m| {
            m.device_id == self_device_id && m.device_pub_key.as_slice() == self_pub_key
        })?;
        if member.authorized_until_unix_ms <= now_ms {
            return None;
        }
        let vip = Ipv4Addr::from(member.virtual_ip);
        if vip.is_unspecified() || member.name.trim().is_empty() {
            return None;
        }
        Some((member.name.clone(), vip))
    }

    #[allow(dead_code)]
    pub(crate) fn system_config_degraded(&self) -> Option<&str> {
        self.system_config_degraded.as_deref()
    }

    #[allow(dead_code)]
    pub(crate) fn is_system_config_sync_pending(&self) -> bool {
        self.system_config_sync_pending
    }

    pub(crate) fn is_active_same_version(&self, revision: u64, issuance_seq: u64) -> bool {
        !self.self_revoked
            && !self.system_config_sync_pending
            && self
                .active
                .as_ref()
                .is_some_and(|a| a.revision == revision && a.issuance_seq == issuance_seq)
    }

    /// Checks whether `staged` exactly matches the already-accepted manifest
    /// for the pinned `(issuer, network_instance_id)`. Used when online Control
    /// confirms a manifest version that was previously accepted via Peer catch-up
    /// or local cache so trusted-time reconciliation can proceed safely without
    /// ever accepting wrong-instance or rolled-back manifests.
    pub(crate) fn matches_accepted_manifest(
        &self,
        staged: &StagedShadowManifest,
    ) -> Option<crate::control::manifest_shadow::VerifiedManifestApplyOutcome> {
        use crate::control::manifest_shadow::VerifiedManifestApplyOutcome;
        if !self.enabled {
            return None;
        }
        let (Some(pinned_issuer), Some(pinned_id)) =
            (&self.pinned_issuer, &self.pinned_instance_id)
        else {
            return None;
        };
        if staged.manifest.issuer != *pinned_issuer
            || staged.manifest.network_instance_id != *pinned_id
        {
            return None;
        }
        let active = self.active.as_ref()?;
        if active.revision != staged.manifest.revision
            || active.issuance_seq != staged.manifest.issuance_seq
            || active.raw_config_payload != staged.manifest.config_payload
        {
            return None;
        }
        if self.self_revoked {
            if self.system_config_degraded.is_none() {
                Some(VerifiedManifestApplyOutcome::BlockedByRevocation {
                    floor_persisted: true,
                })
            } else {
                None
            }
        } else if !self.system_config_sync_pending {
            Some(VerifiedManifestApplyOutcome::Applied)
        } else {
            None
        }
    }

    pub(crate) fn mark_system_config_sync_result(&mut self, result: Result<(), String>) {
        match result {
            Ok(()) => {
                self.system_config_sync_pending = false;
                self.system_config_degraded = None;
            }
            Err(err) => {
                self.system_config_sync_pending = true;
                self.system_config_degraded = Some(err);
            }
        }
    }

    /// Activates authoritative manifest mode for `(issuer, instance_id)`.
    /// Once activated for an instance, it never silently reverts to unsigned
    /// DeviceList, and refuses to silently switch to a different instance ID.
    pub(crate) fn activate_for_instance(
        &mut self,
        issuer: &str,
        instance_id: &[u8],
    ) -> Result<(), String> {
        if issuer.trim().is_empty() || instance_id.len() != 16 {
            return Err("invalid authority issuer or network_instance_id".into());
        }
        let was_enabled = self.enabled;
        let was_issuer = self.pinned_issuer.clone();
        let was_id = self.pinned_instance_id.clone();
        if let (Some(pinned_issuer), Some(pinned_id)) =
            (&self.pinned_issuer, &self.pinned_instance_id)
        {
            if pinned_issuer != issuer || pinned_id.as_slice() != instance_id {
                return Err(
                    "refusing automatic switch to a different network_instance_id; explicit re-authorization required"
                        .into(),
                );
            }
        } else {
            self.pinned_issuer = Some(issuer.to_string());
            self.pinned_instance_id = Some(instance_id.to_vec());
        }
        self.enabled = true;
        if (!was_enabled || was_issuer != self.pinned_issuer || was_id != self.pinned_instance_id)
            && self.persist_path.is_some()
        {
            if let Err(err) = self.persist_pin() {
                // Keep fail-closed if we were already enabled; only roll back on
                // initial activation error so the node doesn't run unpersisted.
                if !was_enabled {
                    self.enabled = false;
                    self.pinned_issuer = was_issuer;
                    self.pinned_instance_id = was_id;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub(crate) fn apply_verified_manifest(
        &mut self,
        staged: &StagedShadowManifest,
        self_device_id: &str,
        self_pub_key: &[u8],
        now_ms: i64,
    ) -> AuthorityApplyPlan {
        if !self.enabled {
            return AuthorityApplyPlan::Ignored;
        }
        if let (Some(pinned_issuer), Some(pinned_id)) =
            (&self.pinned_issuer, &self.pinned_instance_id)
        {
            if staged.manifest.issuer != *pinned_issuer
                || staged.manifest.network_instance_id != *pinned_id
            {
                log::warn!(
                    "rejecting manifest for different instance in authority mode: got issuer={} instance={:02x?}",
                    staged.manifest.issuer,
                    staged.manifest.network_instance_id
                );
                return AuthorityApplyPlan::Ignored;
            }
        }

        if staged.manifest.revision < self.revision_floor
            || staged.manifest.issuance_seq < self.issuance_seq_floor
        {
            return AuthorityApplyPlan::Ignored;
        }
        if let Some(prev) = &self.active {
            if staged.manifest.revision < prev.revision
                || staged.manifest.issuance_seq < prev.issuance_seq
            {
                return AuthorityApplyPlan::Ignored;
            }
            if staged.manifest.revision == prev.revision
                && staged.manifest.issuance_seq == prev.issuance_seq
            {
                if self.self_revoked && self.system_config_degraded.is_some() {
                    return match self.persist_pin() {
                        Ok(()) => {
                            self.system_config_degraded = None;
                            AuthorityApplyPlan::SelfRevoked {
                                reason: "local device remains revoked; persisted floor recovered".into(),
                                floor_persisted: true,
                            }
                        }
                        Err(err) => {
                            self.system_config_degraded = Some(err.clone());
                            AuthorityApplyPlan::SelfRevoked {
                                reason: format!("local device remains revoked (floor persist failed: {err})"),
                                floor_persisted: false,
                            }
                        }
                    };
                }
                if !self.self_revoked && self.system_config_sync_pending {
                    if let Some(self_member) = prev.config.members.iter().find(|m| {
                        m.device_id == self_device_id && m.device_pub_key.as_slice() == self_pub_key
                    }) {
                        let dns_profile = prev.config.dns_profile.as_ref().map(|p| DnsProfile {
                            servers: p.servers.clone(),
                            match_domains: p.match_domains.clone(),
                            peer_name_domain: p.peer_name_domain.clone(),
                        });
                        return AuthorityApplyPlan::RetrySystemConfigSync {
                            self_vip: Ipv4Addr::from(self_member.virtual_ip),
                            virtual_gateway: Ipv4Addr::from(prev.config.virtual_gateway),
                            virtual_netmask: Ipv4Addr::from(prev.config.virtual_netmask),
                            dns_profile,
                        };
                    }
                }
                return AuthorityApplyPlan::Ignored;
            }
            if staged.manifest.revision == prev.revision
                && staged.manifest.issuance_seq > prev.issuance_seq
                && staged.manifest.config_payload == prev.raw_config_payload
            {
                let next_rev_floor = self.revision_floor.max(staged.manifest.revision);
                let next_seq_floor = self.issuance_seq_floor.max(staged.manifest.issuance_seq);
                if let Err(err) = self.persist_pin_with_floors(next_rev_floor, next_seq_floor) {
                    log::error!(
                        "refusing pure manifest renewal because persisting version floor failed: {err}"
                    );
                    self.system_config_degraded = Some(err.clone());
                    return AuthorityApplyPlan::PersistFailed {
                        error: err,
                        pruned_peers: None,
                    };
                }
                let mut updated = prev.clone();
                updated.issuance_seq = staged.manifest.issuance_seq;
                updated.issued_at_unix_ms = staged.manifest.issued_at_unix_ms;
                updated.expires_at_unix_ms = staged.manifest.expires_at_unix_ms;
                if !staged.wire.is_empty() {
                    updated.raw_envelope_wire = staged.wire.clone();
                }
                self.revision_floor = next_rev_floor;
                self.issuance_seq_floor = next_seq_floor;
                if self.self_revoked {
                    self.active = Some(updated);
                    self.system_config_degraded = None;
                    return AuthorityApplyPlan::SelfRevoked {
                        reason: "local device remains revoked across pure renewal".into(),
                        floor_persisted: true,
                    };
                }
                if self.system_config_sync_pending {
                    let retry_plan = updated
                        .config
                        .members
                        .iter()
                        .find(|m| {
                            m.device_id == self_device_id
                                && m.device_pub_key.as_slice() == self_pub_key
                        })
                        .map(|self_member| {
                            let dns_profile = updated.config.dns_profile.as_ref().map(|p| {
                                DnsProfile {
                                    servers: p.servers.clone(),
                                    match_domains: p.match_domains.clone(),
                                    peer_name_domain: p.peer_name_domain.clone(),
                                }
                            });
                            AuthorityApplyPlan::RetrySystemConfigSync {
                                self_vip: Ipv4Addr::from(self_member.virtual_ip),
                                virtual_gateway: Ipv4Addr::from(updated.config.virtual_gateway),
                                virtual_netmask: Ipv4Addr::from(updated.config.virtual_netmask),
                                dns_profile,
                            }
                        });
                    self.active = Some(updated);
                    if let Some(plan) = retry_plan {
                        return plan;
                    }
                    return AuthorityApplyPlan::PureRenewal {
                        revision: staged.manifest.revision,
                        issuance_seq: staged.manifest.issuance_seq,
                    };
                }
                self.active = Some(updated);
                self.system_config_degraded = None;
                return AuthorityApplyPlan::PureRenewal {
                    revision: staged.manifest.revision,
                    issuance_seq: staged.manifest.issuance_seq,
                };
            }
        }

        if self.pinned_network_key.is_none() && !staged.manifest.network_key.trim().is_empty() {
            self.pinned_network_key = Some(staged.manifest.network_key.clone());
        }

        // Persist accepted manifest snapshot first so rollback to an older version
        // is impossible even if local system config fails later.
        let snapshot = AuthoritativeManifestSnapshot {
            issuer: staged.manifest.issuer.clone(),
            network_key: staged.manifest.network_key.clone(),
            network_instance_id: staged.manifest.network_instance_id.clone(),
            revision: staged.manifest.revision,
            issuance_seq: staged.manifest.issuance_seq,
            issued_at_unix_ms: staged.manifest.issued_at_unix_ms,
            expires_at_unix_ms: staged.manifest.expires_at_unix_ms,
            config: staged.config.clone(),
            raw_config_payload: staged.manifest.config_payload.clone(),
            raw_envelope_wire: staged.wire.clone(),
        };

        let next_rev_floor = self.revision_floor.max(snapshot.revision);
        let next_seq_floor = self.issuance_seq_floor.max(snapshot.issuance_seq);

        // Check self membership & authorization deadline.
        let self_member = snapshot
            .config
            .members
            .iter()
            .find(|m| m.device_id == self_device_id && m.device_pub_key.as_slice() == self_pub_key);
        let Some(self_member) = self_member else {
            self.active = Some(snapshot);
            self.self_revoked = true;
            self.dynamic_overlay.clear();
            self.revision_floor = next_rev_floor;
            self.issuance_seq_floor = next_seq_floor;
            let mut reason = "local device removed from authoritative NetworkManifest".to_string();
            let floor_persisted = match self.persist_pin() {
                Ok(()) => {
                    self.system_config_degraded = None;
                    true
                }
                Err(err) => {
                    log::error!("manifest self-revocation blocked in memory, but persisting version floor failed: {err}");
                    self.system_config_degraded = Some(err.clone());
                    reason = format!("{reason} (floor persist failed: {err})");
                    false
                }
            };
            return AuthorityApplyPlan::SelfRevoked {
                reason,
                floor_persisted,
            };
        };
        if self_member.authorized_until_unix_ms <= now_ms {
            self.active = Some(snapshot);
            self.self_revoked = true;
            self.dynamic_overlay.clear();
            self.revision_floor = next_rev_floor;
            self.issuance_seq_floor = next_seq_floor;
            let mut reason =
                "local device membership expired in authoritative NetworkManifest".to_string();
            let floor_persisted = match self.persist_pin() {
                Ok(()) => {
                    self.system_config_degraded = None;
                    true
                }
                Err(err) => {
                    log::error!("manifest self-expiry blocked in memory, but persisting version floor failed: {err}");
                    self.system_config_degraded = Some(err.clone());
                    reason = format!("{reason} (floor persist failed: {err})");
                    false
                }
            };
            return AuthorityApplyPlan::SelfRevoked {
                reason,
                floor_persisted,
            };
        }

        // For granting/extending access, the new version floor MUST be durably
        // persisted before applying the snapshot or advancing in-memory state.
        // However, if the incoming snapshot revokes/expires/rebinds any remote
        // peer that is currently active, immediately prune those peers from the
        // restricted previous snapshot without adding new peers or extending
        // existing authorizations.
        if let Err(err) = self.persist_pin_with_floors(next_rev_floor, next_seq_floor) {
            log::error!(
                "refusing authoritative manifest grant/extension because persisting version floor failed: {err}"
            );
            self.system_config_degraded = Some(err.clone());
            let mut pruned_peers = None;
            if let Some(prev) = self.active.as_mut() {
                let incoming_valid: std::collections::HashSet<(&str, &[u8], u32)> = snapshot
                    .config
                    .members
                    .iter()
                    .filter(|m| m.authorized_until_unix_ms > now_ms)
                    .map(|m| (m.device_id.as_str(), m.device_pub_key.as_slice(), m.virtual_ip))
                    .collect();
                let before_len = prev.config.members.len();
                prev.config.members.retain(|m| {
                    m.device_id == self_device_id
                        || incoming_valid.contains(&(
                            m.device_id.as_str(),
                            m.device_pub_key.as_slice(),
                            m.virtual_ip,
                        ))
                });
                if prev.config.members.len() < before_len {
                    let valid_identities: std::collections::HashSet<PeerIdentity> = prev
                        .config
                        .members
                        .iter()
                        .filter(|m| m.device_id != self_device_id && m.authorized_until_unix_ms > now_ms)
                        .map(|m| PeerIdentity::from_device_public_key(&m.device_pub_key))
                        .collect();
                    self.dynamic_overlay
                        .retain(|id, _| valid_identities.contains(id));
                    pruned_peers = Some(build_authoritative_peers(
                        &prev.config.members,
                        self_device_id,
                        &self.dynamic_overlay,
                        now_ms,
                    ));
                }
            }
            return AuthorityApplyPlan::PersistFailed {
                error: err,
                pruned_peers,
            };
        }

        let self_vip = Ipv4Addr::from(self_member.virtual_ip);
        let virtual_gateway = Ipv4Addr::from(snapshot.config.virtual_gateway);
        let virtual_netmask = Ipv4Addr::from(snapshot.config.virtual_netmask);
        let dns_profile = snapshot.config.dns_profile.as_ref().map(|p| DnsProfile {
            servers: p.servers.clone(),
            match_domains: p.match_domains.clone(),
            peer_name_domain: p.peer_name_domain.clone(),
        });

        // Retain dynamic overlay ONLY for peers still authorized in the new manifest.
        let valid_identities: std::collections::HashSet<PeerIdentity> = snapshot
            .config
            .members
            .iter()
            .filter(|m| m.device_id != self_device_id && m.authorized_until_unix_ms > now_ms)
            .map(|m| PeerIdentity::from_device_public_key(&m.device_pub_key))
            .collect();
        self.dynamic_overlay
            .retain(|id, _| valid_identities.contains(id));

        // If a DeviceList/RegistrationResponse arrived while waiting for the
        // initial verified manifest, apply its dynamic-only fields now strictly
        // filtered against the verified manifest members.
        if !self.pending_dynamic_infos.is_empty() {
            let pending = std::mem::take(&mut self.pending_dynamic_infos);
            apply_dynamic_infos_against_members(
                &snapshot.config.members,
                self_device_id,
                now_ms,
                &pending,
                &mut self.dynamic_overlay,
            );
        }

        let peers = build_authoritative_peers(
            &snapshot.config.members,
            self_device_id,
            &self.dynamic_overlay,
            now_ms,
        );
        let force_system_config_sync = self.system_config_sync_pending;
        self.self_revoked = false;
        self.system_config_degraded = None;
        self.active = Some(snapshot);
        self.revision_floor = next_rev_floor;
        self.issuance_seq_floor = next_seq_floor;

        AuthorityApplyPlan::ApplyConfig {
            peers,
            self_vip,
            virtual_gateway,
            virtual_netmask,
            dns_profile,
            force_system_config_sync,
        }
    }

    /// In Phase 1B authority mode, DeviceList may ONLY overlay dynamic fields
    /// (`status`, `online_kx_pub`, `preferred_channel_mode`, `exit_node_advertised`,
    /// `exit_node_usable`) onto members already present in the authoritative
    /// `NetworkManifest` with matching `(device_id, virtual_ip, device_pub_key)`.
    ///
    /// Returns `None` when authority mode is NOT active (legacy/shadow fallback).
    /// Returns `Some(peers)` when authority mode IS active (strictly fail-closed).
    pub(crate) fn overlay_device_list_dynamic(
        &mut self,
        device_info_list: &[DeviceInfo],
        self_device_id: &str,
        now_ms: i64,
    ) -> Option<HashMap<Ipv4Addr, PeerInfo>> {
        if !self.enabled {
            return None;
        }
        if self.self_revoked {
            return Some(HashMap::new());
        }
        let Some(active) = &self.active else {
            // Authority mode enabled but no verified manifest yet: fail closed,
            // never accept unsigned DeviceList members, but buffer dynamic fields
            // to overlay strictly once the verified manifest arrives.
            self.pending_dynamic_infos = device_info_list.to_vec();
            return Some(HashMap::new());
        };
        if active.expires_at_unix_ms <= now_ms {
            return Some(HashMap::new());
        }

        apply_dynamic_infos_against_members(
            &active.config.members,
            self_device_id,
            now_ms,
            device_info_list,
            &mut self.dynamic_overlay,
        );

        Some(build_authoritative_peers(
            &active.config.members,
            self_device_id,
            &self.dynamic_overlay,
            now_ms,
        ))
    }
}

fn apply_dynamic_infos_against_members(
    members: &[ManifestMember],
    self_device_id: &str,
    now_ms: i64,
    device_info_list: &[DeviceInfo],
    dynamic_overlay: &mut HashMap<PeerIdentity, DynamicPeerOverlay>,
) {
    let mut manifest_by_identity: HashMap<PeerIdentity, &ManifestMember> = HashMap::new();
    for member in members {
        if member.device_id == self_device_id || member.authorized_until_unix_ms <= now_ms {
            continue;
        }
        let id = PeerIdentity::from_device_public_key(&member.device_pub_key);
        manifest_by_identity.insert(id, member);
    }

    for info in device_info_list {
        let id = PeerIdentity::from_device_public_key(&info.device_pub_key);
        let Some(member) = manifest_by_identity.get(&id) else {
            continue;
        };
        if member.device_id != info.device_id
            || member.virtual_ip != info.virtual_ip
            || member.device_pub_key != info.device_pub_key
        {
            continue;
        }
        let exit_node_usable = member.exit_node_approved && info.exit_node_usable;
        dynamic_overlay.insert(
            id,
            DynamicPeerOverlay {
                status: PeerStatus::from(info.device_status as u8),
                online_kx_pub: info.online_kx_pub.clone(),
                preferred_channel_mode: info.preferred_channel_mode.enum_value_or_default(),
                exit_node_advertised: info.exit_node_advertised,
                exit_node_usable,
            },
        );
    }
}

fn build_authoritative_peers(
    members: &[ManifestMember],
    self_device_id: &str,
    dynamic_overlay: &HashMap<PeerIdentity, DynamicPeerOverlay>,
    now_ms: i64,
) -> HashMap<Ipv4Addr, PeerInfo> {
    let mut out = HashMap::new();
    for member in members {
        if member.device_id == self_device_id || member.authorized_until_unix_ms <= now_ms {
            continue;
        }
        let id = PeerIdentity::from_device_public_key(&member.device_pub_key);
        let dyn_fields = dynamic_overlay.get(&id);
        let peer = PeerInfo::from_manifest_member(member, dyn_fields);
        out.insert(peer.virtual_ip(), peer);
    }
    out
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_bytes(raw: &str) -> Option<Vec<u8>> {
    let s = raw.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::message::{ManifestMember, NetworkManifest};
    use protobuf::Message;

    fn make_staged(
        issuer: &str,
        instance_id: [u8; 16],
        rev: u64,
        seq: u64,
        members: Vec<ManifestMember>,
        now_ms: i64,
    ) -> StagedShadowManifest {
        let config = ManifestNetworkConfig {
            virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
            virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
            members,
            ..Default::default()
        };
        let raw_cfg = config.write_to_bytes().unwrap();
        let manifest = NetworkManifest {
            schema_version: 1,
            network_key: "sales.ms.net".into(),
            network_instance_id: instance_id.to_vec(),
            revision: rev,
            issuance_seq: seq,
            issued_at_unix_ms: now_ms - 1_000,
            expires_at_unix_ms: now_ms + 3_600_000,
            config_payload: raw_cfg,
            issuer: issuer.into(),
            ..Default::default()
        };
        StagedShadowManifest {
            wire: Vec::new(),
            manifest,
            config,
            signed_payload: Vec::new(),
        }
    }

    fn member(id: &str, name: &str, vip: Ipv4Addr, key_byte: u8, approved: bool, exp: i64) -> ManifestMember {
        ManifestMember {
            device_id: id.into(),
            name: name.into(),
            virtual_ip: u32::from(vip),
            device_pub_key: vec![key_byte; 32],
            authorized_until_unix_ms: exp,
            exit_node_approved: approved,
            binding_revision: 1,
            ..Default::default()
        }
    }

    #[test]
    fn device_list_cannot_add_rebind_escalate_or_revive_in_authority_mode() {
        let now_ms = 1_750_000_000_000i64;
        let inst = [0xAA; 16];
        let mut st = ManifestAuthorityState::default();
        st.activate_for_instance("ctrl-a", &inst).unwrap();

        // Fail-closed before initial manifest arrives.
        let spoof_info = DeviceInfo {
            name: "rogue".into(),
            virtual_ip: u32::from(Ipv4Addr::new(10, 26, 0, 99)),
            device_status: 0,
            device_id: "rogue-1".into(),
            device_pub_key: vec![0x99; 32],
            ..Default::default()
        };
        assert!(st
            .overlay_device_list_dynamic(&[spoof_info.clone()], "self-1", now_ms)
            .unwrap()
            .is_empty());

        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11, false, now_ms + 60_000);
        let peer_m = member("peer-1", "node-peer", Ipv4Addr::new(10, 26, 0, 3), 0x22, false, now_ms + 60_000);
        let staged = make_staged("ctrl-a", inst, 1, 1, vec![self_m.clone(), peer_m.clone()], now_ms);
        match st.apply_verified_manifest(&staged, "self-1", &[0x11; 32], now_ms) {
            AuthorityApplyPlan::ApplyConfig { peers, .. } => {
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[&Ipv4Addr::new(10, 26, 0, 3)].name(), "node-peer");
                assert!(!peers[&Ipv4Addr::new(10, 26, 0, 3)].exit_node_approved());
            }
            other => panic!("unexpected plan: {other:?}"),
        }

        // DeviceList tries to: (1) add rogue-1, (2) escalate peer-1 exit_node_approved & rename,
        // (3) update peer-1 online_kx_pub and status=Online.
        let dl_peer = DeviceInfo {
            name: "spoofed-name".into(),
            virtual_ip: u32::from(Ipv4Addr::new(10, 26, 0, 3)),
            device_status: 0,
            device_id: "peer-1".into(),
            device_pub_key: vec![0x22; 32],
            online_kx_pub: vec![0x77; 32],
            exit_node_approved: true,
            exit_node_usable: true,
            ..Default::default()
        };
        let merged = st
            .overlay_device_list_dynamic(&[spoof_info.clone(), dl_peer.clone()], "self-1", now_ms)
            .unwrap();
        assert_eq!(merged.len(), 1, "rogue device must not be added");
        let p = &merged[&Ipv4Addr::new(10, 26, 0, 3)];
        assert_eq!(p.name(), "node-peer", "static name must come from manifest");
        assert!(!p.exit_node_approved(), "static exit_node_approved cannot be escalated");
        assert!(!p.exit_node_usable(), "exit_node_usable gated by manifest exit_node_approved");
        assert_eq!(p.online_kx_pub, vec![0x77; 32], "dynamic kx pub must overlay");
        assert!(p.status().is_online());

        // Rev rev=2 removes peer-1; subsequent DeviceList containing peer-1 must NOT revive it.
        let staged_v2 = make_staged("ctrl-a", inst, 2, 2, vec![self_m], now_ms);
        match st.apply_verified_manifest(&staged_v2, "self-1", &[0x11; 32], now_ms) {
            AuthorityApplyPlan::ApplyConfig { peers, .. } => assert!(peers.is_empty()),
            other => panic!("unexpected plan: {other:?}"),
        }
        let after_rev = st
            .overlay_device_list_dynamic(&[dl_peer], "self-1", now_ms)
            .unwrap();
        assert!(after_rev.is_empty(), "stale DeviceList must not revive revoked peer");
    }

    #[test]
    fn self_removal_and_pure_renewal_and_different_instance_are_handled() {
        let now_ms = 1_750_000_000_000i64;
        let inst = [0xBB; 16];
        let mut st = ManifestAuthorityState::default();
        st.activate_for_instance("ctrl-a", &inst).unwrap();
        assert!(st.activate_for_instance("ctrl-a", &[0xCC; 16]).is_err());

        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11, false, now_ms + 60_000);
        let s1 = make_staged("ctrl-a", inst, 1, 1, vec![self_m.clone()], now_ms);
        assert!(matches!(
            st.apply_verified_manifest(&s1, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::ApplyConfig { .. }
        ));

        // Pure renewal: same revision, higher issuance_seq, identical config bytes.
        let s1_renew = make_staged("ctrl-a", inst, 1, 2, vec![self_m], now_ms);
        assert!(matches!(
            st.apply_verified_manifest(&s1_renew, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::PureRenewal { revision: 1, issuance_seq: 2 }
        ));

        // Self removed in rev 2 -> SelfRevoked.
        let peer_only = member("peer-1", "node-peer", Ipv4Addr::new(10, 26, 0, 3), 0x22, false, now_ms + 60_000);
        let s2 = make_staged("ctrl-a", inst, 2, 3, vec![peer_only], now_ms);
        assert!(matches!(
            st.apply_verified_manifest(&s2, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::SelfRevoked { .. }
        ));
        assert!(st.is_self_revoked());
    }

    #[test]
    fn cross_language_phase1b_gateway_pop_vectors_match_go_and_gateway() {
        use ed25519_dalek::{Signer, SigningKey};

        let raw = include_str!("../../tests/data/phase1b_authority_vectors.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let decode_hex = |k: &str| -> Vec<u8> {
            let s = v[k].as_str().unwrap();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let seed: [u8; 32] = decode_hex("device_seed_hex").try_into().unwrap();
        let sk = SigningKey::from_bytes(&seed);
        let ticket_wire = decode_hex("signed_ticket_hex");
        let signed =
            crate::proto::message::SignedGatewayTicket::parse_from_bytes(&ticket_wire).unwrap();
        assert_eq!(signed.alg, "ed25519-gateway-ticket-v1");
        let claims =
            crate::proto::message::GatewayTicketClaims::parse_from_bytes(&signed.claims).unwrap();

        let sign_pop = |udp_pub: Vec<u8>| -> Vec<u8> {
            let proof = crate::proto::message::GatewayConnectPopProof {
                issuer: claims.issuer.clone(),
                network_instance_id: claims.network_instance_id.clone(),
                gateway_id: v["gateway_id"].as_str().unwrap().into(),
                device_id: claims.device_id.clone(),
                virtual_ip: claims.virtual_ip,
                session_id: claims.session_id,
                binding_revision: claims.binding_revision,
                ticket_id: claims.ticket_id.clone(),
                nonce: decode_hex("pop_nonce_hex"),
                client_time_unix_ms: v["now_unix_ms"].as_i64().unwrap(),
                udp_client_public_key: udp_pub,
                ..Default::default()
            };
            let bytes = proof.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(b"sdl-gateway-pop-v1\0".len() + bytes.len());
            msg.extend_from_slice(b"sdl-gateway-pop-v1\0");
            msg.extend_from_slice(&bytes);
            sk.sign(&msg).to_bytes().to_vec()
        };

        assert_eq!(sign_pop(Vec::new()), decode_hex("quic_pop_signature_hex"));
        assert_eq!(
            sign_pop(decode_hex("udp_client_pub_key_hex")),
            decode_hex("udp_pop_signature_hex")
        );
    }

    #[test]
    fn authority_pin_persists_across_restart_and_blocks_downgrade_and_rollback() {
        let now_ms = 1_750_000_000_000i64;
        let dir = std::env::temp_dir().join(format!(
            "sdl-authority-pin-test-{}-{}",
            std::process::id(),
            now_ms
        ));
        let pin_path = dir.join(AUTHORITY_PIN_FILE_NAME);
        let inst = [0xDD; 16];
        let self_m = member(
            "self-1",
            "node-self",
            Ipv4Addr::new(10, 26, 0, 2),
            0x11,
            false,
            now_ms + 60_000,
        );

        let mut st = ManifestAuthorityState::load_from_path(pin_path.clone());
        assert!(!st.is_enabled());
        st.activate_for_instance("ctrl-a", &inst).unwrap();
        let s2 = make_staged("ctrl-a", inst, 2, 5, vec![self_m.clone()], now_ms);
        assert!(matches!(
            st.apply_verified_manifest(&s2, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::ApplyConfig { .. }
        ));
        drop(st);

        // Simulate restart: load state BEFORE any RegistrationResponse arrives.
        let mut reloaded = ManifestAuthorityState::load_from_path(pin_path.clone());
        assert!(reloaded.is_enabled(), "authority mode must survive restart");

        // Unsigned DeviceList on restart must FAIL CLOSED (Some(empty), never None).
        let rogue = DeviceInfo {
            name: "rogue".into(),
            virtual_ip: u32::from(Ipv4Addr::new(10, 26, 0, 99)),
            device_status: 0,
            device_id: "rogue-1".into(),
            device_pub_key: vec![0x99; 32],
            ..Default::default()
        };
        assert_eq!(
            reloaded.overlay_device_list_dynamic(&[rogue.clone()], "self-1", now_ms),
            Some(HashMap::new()),
            "restarted node must not downgrade to unsigned DeviceList"
        );

        // Different instance ID must be rejected.
        assert!(reloaded.activate_for_instance("ctrl-a", &[0xEE; 16]).is_err());

        // Manifest older than persisted floor (rev=2, seq=5) must be ignored.
        let older = make_staged("ctrl-a", inst, 1, 4, vec![self_m.clone()], now_ms);
        assert!(matches!(
            reloaded.apply_verified_manifest(&older, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::Ignored
        ));

        // Newer manifest (rev=2, seq=6) is accepted.
        let newer = make_staged("ctrl-a", inst, 2, 6, vec![self_m], now_ms);
        assert!(matches!(
            reloaded.apply_verified_manifest(&newer, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::ApplyConfig { .. }
        ));

        // Corrupted pin file must also fail closed.
        std::fs::write(&pin_path, b"{not-valid-json").unwrap();
        let mut corrupt = ManifestAuthorityState::load_from_path(pin_path);
        assert!(corrupt.is_enabled(), "corrupted pin must fail closed");
        assert_eq!(
            corrupt.overlay_device_list_dynamic(&[rogue], "self-1", now_ms),
            Some(HashMap::new())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn floor_persist_failure_blocks_grants_and_keeps_revocation_blocked() {
        let now_ms = 1_750_000_000_000i64;
        let dir = std::env::temp_dir().join(format!(
            "sdl-authority-persist-fail-{}-{}",
            std::process::id(),
            now_ms
        ));
        let pin_path = dir.join(AUTHORITY_PIN_FILE_NAME);
        let inst = [0xEF; 16];
        let self_m = member(
            "self-1",
            "node-self",
            Ipv4Addr::new(10, 26, 0, 2),
            0x11,
            false,
            now_ms + 60_000,
        );

        let mut st = ManifestAuthorityState::load_from_path(pin_path.clone());
        st.activate_for_instance("ctrl-a", &inst).unwrap();
        let peer_a = member(
            "peer-a",
            "node-a",
            Ipv4Addr::new(10, 26, 0, 3),
            0x22,
            false,
            now_ms + 60_000,
        );
        let s1 = make_staged("ctrl-a", inst, 1, 1, vec![self_m.clone(), peer_a.clone()], now_ms);
        assert!(matches!(
            st.apply_verified_manifest(&s1, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::ApplyConfig { .. }
        ));
        let old_pin_bytes = std::fs::read(&pin_path).unwrap();

        // Force atomic rename to fail by replacing pin_path with a directory.
        std::fs::remove_file(&pin_path).unwrap();
        std::fs::create_dir_all(&pin_path).unwrap();

        // 1. Pure renewal must NOT be applied when floor persistence fails.
        let s1_renew = make_staged("ctrl-a", inst, 1, 2, vec![self_m.clone(), peer_a], now_ms);
        assert!(matches!(
            st.apply_verified_manifest(&s1_renew, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::PersistFailed { pruned_peers: None, .. }
        ));
        assert!(st.system_config_degraded().is_some());
        assert_eq!(st.issuance_seq_floor, 1);

        // 2. Granting peer_b while revoking peer_a when floor persistence fails:
        //    must IMMEDIATELY prune peer_a and REFUSE to add peer_b (retryable PersistFailed).
        let peer_b = member(
            "peer-b",
            "node-b",
            Ipv4Addr::new(10, 26, 0, 4),
            0x33,
            false,
            now_ms + 60_000,
        );
        let s2_mixed = make_staged("ctrl-a", inst, 2, 3, vec![self_m.clone(), peer_b.clone()], now_ms);
        match st.apply_verified_manifest(&s2_mixed, "self-1", &[0x11; 32], now_ms) {
            AuthorityApplyPlan::PersistFailed { pruned_peers: Some(peers), .. } => {
                assert!(peers.is_empty(), "peer_a must be pruned and peer_b must not be granted, got {peers:?}");
            }
            other => panic!("expected PersistFailed pruning revoked remote peer, got {other:?}"),
        }
        assert_eq!(st.revision_floor, 1);

        // 3. Self-revocation MUST still block in memory and report floor_persisted=false.
        let s3_revoke = make_staged("ctrl-a", inst, 3, 4, vec![peer_b], now_ms);
        match st.apply_verified_manifest(&s3_revoke, "self-1", &[0x11; 32], now_ms) {
            AuthorityApplyPlan::SelfRevoked { reason, floor_persisted } => {
                assert!(!floor_persisted);
                assert!(
                    reason.contains("floor persist failed"),
                    "expected persistence error surfaced in reason, got: {reason}"
                );
            }
            other => panic!("expected SelfRevoked, got {other:?}"),
        }
        assert!(st.is_self_revoked());
        assert_eq!(
            st.overlay_device_list_dynamic(&[], "self-1", now_ms),
            Some(HashMap::new())
        );

        // 4. Restart while pin_path is still unreadable -> fails closed (enabled=true, no DeviceList fallback).
        let mut restarted_unreadable = ManifestAuthorityState::load_from_path(pin_path.clone());
        assert!(restarted_unreadable.is_enabled());
        assert_eq!(
            restarted_unreadable.overlay_device_list_dynamic(&[], "self-1", now_ms),
            Some(HashMap::new())
        );

        // 5. Restart with the old durably persisted pin (rev=1, seq=1), then restore
        //    the higher-version signed revocation snapshot (rev=3, seq=4) from the
        //    manifest cache before handling network snapshots. A valid, unexpired
        //    rev=1, seq=1 snapshot EQUAL to the old pin must be rejected (Ignored)
        //    and must NOT restore access.
        std::fs::remove_dir_all(&pin_path).unwrap();
        std::fs::write(&pin_path, old_pin_bytes).unwrap();
        let mut restarted_old_floor = ManifestAuthorityState::load_from_path(pin_path);
        assert!(restarted_old_floor.is_enabled());
        assert_eq!(restarted_old_floor.revision_floor, 1);
        assert_eq!(
            restarted_old_floor.overlay_device_list_dynamic(&[], "self-1", now_ms),
            Some(HashMap::new())
        );
        // Restore persisted rev=3, seq=4 self-revocation snapshot from signed cache.
        assert!(matches!(
            restarted_old_floor.apply_verified_manifest(&s3_revoke, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::SelfRevoked { .. }
        ));
        assert!(restarted_old_floor.is_self_revoked());
        assert_eq!(restarted_old_floor.revision_floor, 3);
        assert_eq!(restarted_old_floor.issuance_seq_floor, 4);
        // Valid, signed, unexpired snapshot equal to the OLD persisted pin (rev=1, seq=1)
        // must be rejected and must NOT revive self_m or peer_a.
        assert!(matches!(
            restarted_old_floor.apply_verified_manifest(&s1, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::Ignored
        ));
        assert!(restarted_old_floor.is_self_revoked());
        assert_eq!(
            restarted_old_floor.overlay_device_list_dynamic(&[], "self-1", now_ms),
            Some(HashMap::new())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_and_load_valid_v2_gateway_grants_filters_legacy_expired_and_mismatched() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-v2-grants-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pin_path = dir.join(AUTHORITY_PIN_FILE_NAME);
        let inst = [0x42u8; 16];
        let vip = Ipv4Addr::new(10, 26, 0, 9);
        let now_ms = 1_750_000_000_000i64;

        let mut st = ManifestAuthorityState::load_from_path(pin_path.clone());
        st.activate_for_instance("ctrl-offline", &inst).unwrap();

        let make_grant = |alg: &str,
                          issuer: &str,
                          inst_id: &[u8],
                          dev: &str,
                          grant_vip: Ipv4Addr,
                          not_before: i64,
                          expire: i64,
                          gw_id: &str| {
            let mut claims = GatewayTicketClaims::new();
            claims.issuer = issuer.to_string();
            claims.network_instance_id = inst_id.to_vec();
            claims.device_id = dev.to_string();
            claims.virtual_ip = u32::from(grant_vip);
            claims.not_before_unix_ms = not_before;
            claims.expire_unix_ms = expire;
            let mut signed = SignedGatewayTicket::new();
            signed.alg = alg.to_string();
            signed.claims = claims.write_to_bytes().unwrap();
            let mut g = GatewayAccessGrant::new();
            g.gateway_id = gw_id.to_string();
            g.ticket = signed.write_to_bytes().unwrap();
            g.ticket_expire_unix_ms = expire;
            g
        };

        let valid_v2 = make_grant(
            "ed25519-gateway-ticket-v1",
            "ctrl-offline",
            &inst,
            "dev-1",
            vip,
            now_ms - 10_000,
            now_ms + 3600_000,
            "gw-1",
        );
        let legacy_hmac = make_grant(
            "hmac-sha256-network-v1",
            "ctrl-offline",
            &inst,
            "dev-1",
            vip,
            now_ms - 10_000,
            now_ms + 3600_000,
            "gw-legacy",
        );
        let expired_v2 = make_grant(
            "ed25519-gateway-ticket-v1",
            "ctrl-offline",
            &inst,
            "dev-1",
            vip,
            now_ms - 60_000,
            now_ms - 1_000,
            "gw-expired",
        );
        let wrong_inst = make_grant(
            "ed25519-gateway-ticket-v1",
            "ctrl-offline",
            &[0x99u8; 16],
            "dev-1",
            vip,
            now_ms - 10_000,
            now_ms + 3600_000,
            "gw-other-inst",
        );

        st.persist_v2_gateway_grants(
            "dev-1",
            vip,
            &[valid_v2, legacy_hmac, expired_v2, wrong_inst],
            7,
            now_ms,
        );

        // Reload fresh state (simulating offline restart).
        let reloaded = ManifestAuthorityState::load_from_path(pin_path);
        let (grants, policy_rev) = reloaded
            .load_valid_v2_gateway_grants("dev-1", vip, now_ms + 1_000)
            .expect("valid v2 grant must survive restart");
        assert_eq!(policy_rev, 7);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].gateway_id, "gw-1");

        // Wrong device or VIP or after ticket expiry must return None.
        assert!(reloaded
            .load_valid_v2_gateway_grants("dev-2", vip, now_ms + 1_000)
            .is_none());
        assert!(reloaded
            .load_valid_v2_gateway_grants("dev-1", Ipv4Addr::new(10, 26, 0, 10), now_ms + 1_000)
            .is_none());
        assert!(reloaded
            .load_valid_v2_gateway_grants("dev-1", vip, now_ms + 3600_001)
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_v2_gateway_grant_applies_5m_not_before_tolerance_and_strict_expiry() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-auth-grants-skew-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let pin_path = dir.join("authority-pin.json");
        let mut st = ManifestAuthorityState::load_from_path(pin_path.clone());
        let inst = [0x66u8; 16];
        st.activate_for_instance("ctrl-skew", &inst).unwrap();

        let vip = Ipv4Addr::new(10, 26, 0, 9);
        let now_ms = 1_760_000_000_000i64;
        let make_v2 = |not_before: i64, expire: i64, gw_id: &str| {
            let mut claims = crate::proto::message::GatewayTicketClaims::new();
            claims.issuer = "ctrl-skew".into();
            claims.network_instance_id = inst.to_vec();
            claims.device_id = "dev-skew".into();
            claims.virtual_ip = u32::from(vip);
            claims.not_before_unix_ms = not_before;
            claims.expire_unix_ms = expire;
            let mut signed = crate::proto::message::SignedGatewayTicket::new();
            signed.alg = "ed25519-gateway-ticket-v1".into();
            signed.claims = claims.write_to_bytes().unwrap();
            let mut g = crate::proto::message::GatewayAccessGrant::new();
            g.gateway_id = gw_id.into();
            g.ticket = signed.write_to_bytes().unwrap();
            g.ticket_expire_unix_ms = expire;
            g
        };

        // Ticket issued on accurate Control clock while local offline clock is 3m slow
        // (`not_before = now + 3m`) MUST be accepted; `not_before = now + 6m` (> 5m)
        // MUST be rejected; `expire == now` MUST be strictly rejected (0s grace).
        let g_3m_future = make_v2(now_ms + 3 * 60_000, now_ms + 3_600_000, "gw-3m-ok");
        let g_6m_future = make_v2(now_ms + 6 * 60_000, now_ms + 3_600_000, "gw-6m-reject");
        let g_exact_expire = make_v2(now_ms - 60_000, now_ms, "gw-exact-expire");
        st.persist_v2_gateway_grants(
            "dev-skew",
            vip,
            &[g_3m_future, g_6m_future, g_exact_expire],
            9,
            now_ms,
        );

        let reloaded = ManifestAuthorityState::load_from_path(pin_path);
        let (grants, policy_rev) = reloaded
            .load_valid_v2_gateway_grants("dev-skew", vip, now_ms)
            .expect("ticket with not_before +3m must be accepted under 5m tolerance");
        assert_eq!(policy_rev, 9);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].gateway_id, "gw-3m-ok");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_self_dns_record_tracks_verified_manifest_rename_and_revocation() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-ma-self-dns-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pin_path = dir.join(AUTHORITY_PIN_FILE_NAME);
        let inst = [0x66u8; 16];
        let now_ms = 1_760_000_000_000i64;

        let mut st = ManifestAuthorityState::load_from_path(pin_path);
        st.activate_for_instance("ctrl-dns", &inst).unwrap();
        assert_eq!(st.active_self_dns_record("self-1", &[0x11; 32], now_ms), None);

        let make_member = |id: &str, key_byte: u8, vip: Ipv4Addr, name: &str| {
            let mut m = ManifestMember::new();
            m.device_id = id.into();
            m.device_pub_key = vec![key_byte; 32];
            m.virtual_ip = u32::from(vip);
            m.name = name.into();
            m.authorized_until_unix_ms = now_ms + 3_600_000;
            m
        };

        let make_staged = |rev: u64, members: Vec<ManifestMember>| {
            let mut cfg = ManifestNetworkConfig::new();
            cfg.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
            cfg.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
            cfg.members = members;
            let mut m = crate::proto::message::NetworkManifest::new();
            m.issuer = "ctrl-dns".into();
            m.network_key = "sales.ms.net".into();
            m.network_instance_id = inst.to_vec();
            m.revision = rev;
            m.issuance_seq = rev;
            m.issued_at_unix_ms = now_ms;
            m.expires_at_unix_ms = now_ms + 3_600_000;
            m.config_payload = cfg.write_to_bytes().unwrap();
            StagedShadowManifest {
                manifest: m,
                config: cfg,
                wire: vec![1, 2, 3],
                signed_payload: vec![],
            }
        };

        // v1: self is named "desktop-linux".
        let s1 = make_staged(
            1,
            vec![make_member(
                "self-1",
                0x11,
                Ipv4Addr::new(10, 26, 0, 2),
                "desktop-linux",
            )],
        );
        assert!(matches!(
            st.apply_verified_manifest(&s1, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::ApplyConfig { .. }
        ));
        assert_eq!(
            st.active_self_dns_record("self-1", &[0x11; 32], now_ms),
            Some(("desktop-linux".to_string(), Ipv4Addr::new(10, 26, 0, 2)))
        );
        // Once manifest or member authorization naturally expires, stop answering self DNS.
        assert_eq!(
            st.active_self_dns_record("self-1", &[0x11; 32], now_ms + 3_600_000),
            None
        );

        // v2: self renamed to "desktop" with shorter member authorization; another device takes "desktop-linux".
        let mut self_v2 = make_member("self-1", 0x11, Ipv4Addr::new(10, 26, 0, 2), "desktop");
        self_v2.authorized_until_unix_ms = now_ms + 60_000;
        let s2 = make_staged(
            2,
            vec![
                self_v2,
                make_member("peer-2", 0x22, Ipv4Addr::new(10, 26, 0, 9), "desktop-linux"),
            ],
        );
        assert!(matches!(
            st.apply_verified_manifest(&s2, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::ApplyConfig { .. }
        ));
        assert_eq!(
            st.active_self_dns_record("self-1", &[0x11; 32], now_ms),
            Some(("desktop".to_string(), Ipv4Addr::new(10, 26, 0, 2)))
        );
        // Member auth expires at now_ms + 60_000 even while manifest is valid until +3_600_000.
        assert_eq!(
            st.active_self_dns_record("self-1", &[0x11; 32], now_ms + 60_000),
            None
        );

        // v3: self revoked -> no longer returns a local self DNS record.
        let s3 = make_staged(
            3,
            vec![make_member(
                "peer-2",
                0x22,
                Ipv4Addr::new(10, 26, 0, 9),
                "desktop-linux",
            )],
        );
        assert!(matches!(
            st.apply_verified_manifest(&s3, "self-1", &[0x11; 32], now_ms),
            AuthorityApplyPlan::SelfRevoked { .. }
        ));
        assert_eq!(st.active_self_dns_record("self-1", &[0x11; 32], now_ms), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
