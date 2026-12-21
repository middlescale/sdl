use crate::proto::message::{
    DeviceInfo, DnsProfile as ProtoDnsProfile, ManifestNetworkConfig, ManifestShadowHint,
    NetworkManifest, SignedNetworkManifest,
};
use crate::DnsProfile;
use ed25519_dalek::{Signature, VerifyingKey};
use parking_lot::RwLock;
use protobuf::Message;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const DOMAIN: &[u8] = b"sdl-network-manifest-v1\0";
const MAX_WIRE: usize = 256 * 1024;
const MAX_PAYLOAD: usize = 255 * 1024;
const PULL_MIN_INTERVAL: Duration = Duration::from_secs(2);
const IN_FLIGHT_PULL_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_PULL_RETRIES: u32 = 3;
pub(crate) const MANIFEST_SHADOW_CAPABILITY: &str = "manifest_shadow_v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowVerifyErrorKind {
    SizeLimit,
    MalformedEnvelope,
    UnsupportedAlgorithm,
    UntrustedKey,
    InvalidSignature,
    MalformedManifest,
    ScopeMismatch,
    Expired,
    NotYetValid,
    Rollback,
    SequenceConflict,
    RenewalConfigChanged,
    UnsupportedRequiredCapability,
    InvalidConfig,
    CacheIO,
}

impl ShadowVerifyErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SizeLimit => "size_limit",
            Self::MalformedEnvelope => "malformed_envelope",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::UntrustedKey => "untrusted_key",
            Self::InvalidSignature => "invalid_signature",
            Self::MalformedManifest => "malformed_manifest",
            Self::ScopeMismatch => "scope_mismatch",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::Rollback => "rollback",
            Self::SequenceConflict => "sequence_conflict",
            Self::RenewalConfigChanged => "renewal_config_changed",
            Self::UnsupportedRequiredCapability => "unsupported_required_capability",
            Self::InvalidConfig => "invalid_config",
            Self::CacheIO => "cache_io",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShadowVerifyError {
    pub kind: ShadowVerifyErrorKind,
    pub message: String,
}

impl ShadowVerifyError {
    fn new(kind: ShadowVerifyErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for ShadowVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for ShadowVerifyError {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct ShadowComparison {
    pub missing_members: usize,
    pub mismatched_members: usize,
    pub network_field_mismatches: usize,
    pub snapshot_only_self: usize,
    pub snapshot_only_offline_members: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct LegacyObservation {
    pub self_device_id: String,
    pub virtual_ip: Ipv4Addr,
    pub virtual_gateway: Ipv4Addr,
    pub virtual_netmask: Ipv4Addr,
    pub dns_profile: Option<DnsProfile>,
    pub check_network_fields: bool,
    pub peers: Vec<DeviceInfo>,
    pub hint: Option<ManifestShadowHint>,
}

// Call only once the caller has aligned both inputs to the same instance,
// revision and visibility scope. This does not authorize or remove peers.
pub(super) fn compare_members(
    config: &ManifestNetworkConfig,
    legacy: &[DeviceInfo],
    self_id: &str,
) -> Result<ShadowComparison, ShadowVerifyError> {
    let mut members = HashMap::with_capacity(config.members.len());
    let mut ips = HashSet::with_capacity(config.members.len());
    for member in &config.members {
        if member.device_id.is_empty()
            || member.virtual_ip == 0
            || member.device_pub_key.len() != 32
        {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "invalid manifest member",
            ));
        }
        if !ips.insert(member.virtual_ip)
            || members.insert(member.device_id.as_str(), member).is_some()
        {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "duplicate manifest member or VIP",
            ));
        }
    }
    let self_member = members.remove(self_id).ok_or_else(|| {
        ShadowVerifyError::new(
            ShadowVerifyErrorKind::InvalidConfig,
            "local device missing from manifest",
        )
    })?;
    let mut result = ShadowComparison {
        snapshot_only_self: 1,
        ..Default::default()
    };
    let _ = self_member;
    let mut seen = HashSet::new();
    for peer in legacy {
        if peer.device_id == self_id || !seen.insert(peer.device_id.as_str()) {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "invalid legacy member projection",
            ));
        }
        match members.remove(peer.device_id.as_str()) {
            None => result.missing_members += 1,
            Some(member) => {
                if member.virtual_ip != peer.virtual_ip
                    || member.device_pub_key != peer.device_pub_key
                    || member.name != peer.name
                    || member.exit_node_approved != peer.exit_node_approved
                {
                    result.mismatched_members += 1;
                }
            }
        }
    }
    result.snapshot_only_offline_members = members.len();
    Ok(result)
}

pub(super) fn compare_observation(
    config: &ManifestNetworkConfig,
    obs: &LegacyObservation,
) -> Result<ShadowComparison, ShadowVerifyError> {
    let mut cmp = compare_members(config, &obs.peers, &obs.self_device_id)?;
    if let Some(self_member) = config
        .members
        .iter()
        .find(|m| m.device_id == obs.self_device_id)
    {
        if obs.virtual_ip != Ipv4Addr::UNSPECIFIED
            && Ipv4Addr::from(self_member.virtual_ip) != obs.virtual_ip
        {
            cmp.mismatched_members += 1;
        }
    }
    if obs.check_network_fields {
        let manifest_gw = Ipv4Addr::from(config.virtual_gateway);
        let manifest_mask = Ipv4Addr::from(config.virtual_netmask);
        if manifest_gw != obs.virtual_gateway {
            cmp.network_field_mismatches += 1;
        }
        if manifest_mask != obs.virtual_netmask {
            cmp.network_field_mismatches += 1;
        }
        if !dns_profiles_equal(config.dns_profile.as_ref(), obs.dns_profile.as_ref()) {
            cmp.network_field_mismatches += 1;
        }
    }
    Ok(cmp)
}

fn dns_profiles_equal(
    manifest_dns: Option<&ProtoDnsProfile>,
    legacy_dns: Option<&DnsProfile>,
) -> bool {
    match (manifest_dns, legacy_dns) {
        (None, None) => true,
        (Some(m), None) => {
            m.servers.is_empty() && m.match_domains.is_empty() && m.peer_name_domain.is_empty()
        }
        (None, Some(l)) => {
            l.servers.is_empty() && l.match_domains.is_empty() && l.peer_name_domain.is_empty()
        }
        (Some(m), Some(l)) => {
            m.servers == l.servers
                && m.match_domains == l.match_domains
                && m.peer_name_domain == l.peer_name_domain
        }
    }
}

pub(super) fn pilot_enabled() -> bool {
    std::env::var("SDL_MANIFEST_SHADOW_CLIENT").as_deref() == Ok("1")
}

#[derive(Debug, Clone)]
pub(super) struct ShadowScope<'a> {
    pub issuer: &'a str,
    pub network_key: &'a str,
    pub instance_id: &'a [u8; 16],
    pub now_ms: i64,
}

/// In-memory staging only. Persist the original envelope before treating a
/// version as durable; startup must re-verify any restored envelope.
#[derive(Debug, Clone)]
pub(super) struct StagedShadowManifest {
    pub wire: Vec<u8>,
    pub manifest: NetworkManifest,
    pub config: ManifestNetworkConfig,
    signed_payload: Vec<u8>,
}

/// Computes a safe, collision-resistant cache file path partitioned by
/// `(control_origin, account_scope, issuer, instance_id)` so account or
/// instance switches never mix reads and raw network names never enter paths.
pub(super) fn shadow_cache_file_path(
    cache_root: &Path,
    control_origin: &str,
    account_scope: &str,
    issuer: &str,
    instance_id: &[u8; 16],
) -> PathBuf {
    let mut hasher = Sha256::new();
    for field in [
        b"sdl-manifest-shadow-cache-v1".as_slice(),
        control_origin.as_bytes(),
        account_scope.as_bytes(),
        issuer.as_bytes(),
        instance_id.as_slice(),
    ] {
        hasher.update((field.len() as u32).to_be_bytes());
        hasher.update(field);
    }
    let digest = hasher.finalize();
    let partition = encode_hex(&digest[..16]);
    cache_root.join(partition).join("manifest.pb")
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_exact<const N: usize>(value: &str) -> Result<[u8; N], ShadowVerifyError> {
    let trimmed = value.trim();
    if !trimmed.is_ascii() || trimmed.len() != 2 * N {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::InvalidConfig,
            "invalid hex field length",
        ));
    }
    let mut bytes = [0u8; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&trimmed[2 * i..2 * i + 2], 16).map_err(|_| {
            ShadowVerifyError::new(ShadowVerifyErrorKind::InvalidConfig, "invalid hex character")
        })?;
    }
    Ok(bytes)
}

fn format_uuid(bytes: &[u8]) -> String {
    if bytes.len() != 16 {
        return encode_hex(bytes);
    }
    format!(
        "{}-{}-{}-{}-{}",
        encode_hex(&bytes[0..4]),
        encode_hex(&bytes[4..6]),
        encode_hex(&bytes[6..8]),
        encode_hex(&bytes[8..10]),
        encode_hex(&bytes[10..16])
    )
}

/// Caller serializes updates for a fixed account/instance cache path. An
/// invalid or unreadable existing cache is not silently replaced.
pub(super) fn persist_shadow_manifest(
    path: &Path,
    wire: &[u8],
    trusted_keys: &BTreeMap<String, VerifyingKey>,
    scope: &ShadowScope<'_>,
) -> Result<StagedShadowManifest, ShadowVerifyError> {
    use crate::util::private_files::{ensure_owned_private_dir, read_private_bytes, write_private};
    let parent = path.parent().ok_or_else(|| {
        ShadowVerifyError::new(
            ShadowVerifyErrorKind::CacheIO,
            "missing manifest cache directory",
        )
    })?;
    if let Some(grandparent) = parent.parent() {
        if !grandparent.as_os_str().is_empty() && !grandparent.exists() {
            ensure_owned_private_dir(grandparent).map_err(|err| {
                ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, err.to_string())
            })?;
        }
    }
    ensure_owned_private_dir(parent)
        .map_err(|err| ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, err.to_string()))?;

    let previous = match read_private_bytes(path, MAX_WIRE) {
        Ok(existing_wire) => {
            // An expired snapshot still supplies a rollback floor. It cannot
            // be used as the active configuration.
            let signed_payload = verify_envelope_with_keys(&existing_wire, trusted_keys)?;
            let manifest = NetworkManifest::parse_from_bytes(&signed_payload).map_err(|err| {
                ShadowVerifyError::new(ShadowVerifyErrorKind::MalformedManifest, err.to_string())
            })?;
            Some(StagedShadowManifest {
                wire: existing_wire,
                manifest,
                config: ManifestNetworkConfig::new(),
                signed_payload,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::CacheIO,
                err.to_string(),
            ))
        }
    };

    let next = stage_shadow_manifest(wire, trusted_keys, scope, previous.as_ref())?;
    if previous.as_ref().is_none_or(|old| old.wire != next.wire) {
        write_private(path, &next.wire).map_err(|err| {
            ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, err.to_string())
        })?;
        #[cfg(unix)]
        {
            std::fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|err| {
                    ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, err.to_string())
                })?;
        }
    }
    Ok(next)
}

/// Restores and re-verifies an existing cached shadow envelope at startup.
/// Returns `Ok(None)` if the cache file does not exist yet.
#[cfg(test)]
pub(super) fn restore_cached_shadow_manifest(
    path: &Path,
    trusted_keys: &BTreeMap<String, VerifyingKey>,
    scope: &ShadowScope<'_>,
) -> Result<Option<StagedShadowManifest>, ShadowVerifyError> {
    use crate::util::private_files::read_private_bytes;
    let wire = match read_private_bytes(path, MAX_WIRE) {
        Ok(wire) => wire,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::CacheIO,
                err.to_string(),
            ))
        }
    };
    let staged = stage_shadow_manifest(&wire, trusted_keys, scope, None)?;
    Ok(Some(staged))
}

pub(super) fn stage_shadow_manifest(
    wire: &[u8],
    trusted_keys: &BTreeMap<String, VerifyingKey>,
    scope: &ShadowScope<'_>,
    previous: Option<&StagedShadowManifest>,
) -> Result<StagedShadowManifest, ShadowVerifyError> {
    let signed_payload = verify_envelope_with_keys(wire, trusted_keys)?;
    let manifest = NetworkManifest::parse_from_bytes(&signed_payload).map_err(|err| {
        ShadowVerifyError::new(ShadowVerifyErrorKind::MalformedManifest, err.to_string())
    })?;
    if let Some(old) = previous {
        if old.manifest.issuance_seq == manifest.issuance_seq
            && old.signed_payload != signed_payload
        {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::SequenceConflict,
                "same issuance_seq with different signed bytes",
            ));
        }
    }
    let config = validate_shadow_payload(&manifest, scope, previous.map(|old| &old.manifest))?;
    Ok(StagedShadowManifest {
        wire: wire.to_vec(),
        manifest,
        config,
        signed_payload,
    })
}

// previous must come from the previously accepted signed shadow envelope.
// Comparing raw config bytes makes an unchanged revision unambiguous even
// when this client does not understand every optional field.
pub(super) fn validate_shadow_payload(
    manifest: &NetworkManifest,
    scope: &ShadowScope<'_>,
    previous: Option<&NetworkManifest>,
) -> Result<ManifestNetworkConfig, ShadowVerifyError> {
    if manifest.schema_version != 1
        || scope.issuer.is_empty()
        || scope.network_key.is_empty()
        || manifest.issuer != scope.issuer
        || manifest.network_key != scope.network_key
        || manifest.network_instance_id.as_slice() != scope.instance_id
    {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::ScopeMismatch,
            "manifest scope or schema mismatch",
        ));
    }
    if manifest.revision == 0 || manifest.issuance_seq < manifest.revision {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::MalformedManifest,
            "invalid manifest revision or issuance_seq",
        ));
    }
    if manifest.issued_at_unix_ms <= 0 || manifest.expires_at_unix_ms <= manifest.issued_at_unix_ms {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::MalformedManifest,
            "invalid manifest validity interval",
        ));
    }
    if manifest.issued_at_unix_ms > scope.now_ms {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::NotYetValid,
            "manifest issued_at is in the future",
        ));
    }
    if scope.now_ms >= manifest.expires_at_unix_ms {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::Expired,
            "manifest expired",
        ));
    }
    if let Some(old) = previous {
        if old.issuer != manifest.issuer
            || old.network_key != manifest.network_key
            || old.network_instance_id != manifest.network_instance_id
            || old.schema_version != manifest.schema_version
        {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::ScopeMismatch,
                "previous manifest belongs to a different scope",
            ));
        }
        if manifest.revision < old.revision || manifest.issuance_seq < old.issuance_seq {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::Rollback,
                "manifest version rollback",
            ));
        }
        if old.issuance_seq == manifest.issuance_seq && manifest != old {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::SequenceConflict,
                "manifest sequence reused",
            ));
        }
        if manifest.revision == old.revision && manifest.config_payload != old.config_payload {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::RenewalConfigChanged,
                "config changed without revision increment",
            ));
        }
    }
    let config = ManifestNetworkConfig::parse_from_bytes(&manifest.config_payload).map_err(|e| {
        ShadowVerifyError::new(ShadowVerifyErrorKind::InvalidConfig, e.to_string())
    })?;
    if !config.required_capabilities.is_empty() {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::UnsupportedRequiredCapability,
            "unsupported required capability",
        ));
    }
    let mut seen_devices = HashSet::with_capacity(config.members.len());
    let mut seen_vips = HashSet::with_capacity(config.members.len());
    for member in &config.members {
        if member.device_id.is_empty()
            || member.virtual_ip == 0
            || member.device_pub_key.len() != 32
        {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "invalid manifest member",
            ));
        }
        if !seen_devices.insert(member.device_id.as_str()) || !seen_vips.insert(member.virtual_ip) {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "duplicate manifest member or virtual_ip",
            ));
        }
    }
    let mut seen_gateways = HashSet::with_capacity(config.gateways.len());
    for gw in &config.gateways {
        if gw.gateway_id.trim().is_empty() || gw.endpoint.trim().is_empty() {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "invalid manifest gateway descriptor",
            ));
        }
        if !seen_gateways.insert(gw.gateway_id.as_str()) {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "duplicate manifest gateway_id",
            ));
        }
    }
    Ok(config)
}

fn verify_envelope_with_keys(
    wire: &[u8],
    trusted_keys: &BTreeMap<String, VerifyingKey>,
) -> Result<Vec<u8>, ShadowVerifyError> {
    if wire.is_empty() || wire.len() > MAX_WIRE {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::SizeLimit,
            "manifest envelope size out of bounds",
        ));
    }
    let envelope = SignedNetworkManifest::parse_from_bytes(wire).map_err(|err| {
        ShadowVerifyError::new(ShadowVerifyErrorKind::MalformedEnvelope, err.to_string())
    })?;
    if envelope.alg != "ed25519-manifest-v1" {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::UnsupportedAlgorithm,
            "unsupported manifest algorithm",
        ));
    }
    if !(1..=128).contains(&envelope.key_id.len())
        || !envelope
            .key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::UntrustedKey,
            "invalid manifest key_id",
        ));
    }
    if envelope.payload.is_empty() || envelope.payload.len() > MAX_PAYLOAD {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::SizeLimit,
            "manifest payload size out of bounds",
        ));
    }
    let key = trusted_keys.get(&envelope.key_id).ok_or_else(|| {
        ShadowVerifyError::new(ShadowVerifyErrorKind::UntrustedKey, "untrusted manifest key")
    })?;
    let signature = Signature::from_slice(&envelope.signature).map_err(|_| {
        ShadowVerifyError::new(
            ShadowVerifyErrorKind::InvalidSignature,
            "invalid manifest signature length",
        )
    })?;
    let mut signed = Vec::with_capacity(DOMAIN.len() + envelope.payload.len());
    signed.extend_from_slice(DOMAIN);
    signed.extend_from_slice(&envelope.payload);
    key.verify_strict(&signed, &signature).map_err(|_| {
        ShadowVerifyError::new(
            ShadowVerifyErrorKind::InvalidSignature,
            "manifest signature verification failed",
        )
    })?;
    Ok(envelope.payload)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ManifestShadowDiagnostics {
    pub enabled: bool,
    pub negotiated: bool,
    pub issuer: String,
    pub network_instance_id: String,
    pub revision: u64,
    pub issuance_seq: u64,
    pub verified: bool,
    pub aligned: bool,
    pub missing_members: usize,
    pub mismatched_members: usize,
    pub network_field_mismatches: usize,
    pub snapshot_only_self: usize,
    pub snapshot_only_offline_members: usize,
    pub envelope_bytes: usize,
    pub verify_persist_elapsed_us: u64,
    pub pull_count: u64,
    pub reused_count: u64,
    pub unaligned_count: u64,
    pub last_error_kind: Option<String>,
    pub last_error: Option<String>,
}

impl ManifestShadowDiagnostics {
    /// Emits a read-only summary safe for IPC/status output. NEVER includes
    /// member lists, private/public keys, or gateway tickets.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.enabled,
            "negotiated": self.negotiated,
            "issuer": self.issuer,
            "network_instance_id": self.network_instance_id,
            "revision": self.revision,
            "issuance_seq": self.issuance_seq,
            "verified": self.verified,
            "aligned": self.aligned,
            "missing_members": self.missing_members,
            "mismatched_members": self.mismatched_members,
            "network_field_mismatches": self.network_field_mismatches,
            "snapshot_only_self": self.snapshot_only_self,
            "snapshot_only_offline_members": self.snapshot_only_offline_members,
            "envelope_bytes": self.envelope_bytes,
            "verify_persist_elapsed_us": self.verify_persist_elapsed_us,
            "pull_count": self.pull_count,
            "reused_count": self.reused_count,
            "unaligned_count": self.unaligned_count,
            "last_error_kind": self.last_error_kind,
            "last_error": self.last_error,
        })
    }
}

#[derive(Clone)]
struct PilotEnvConfig {
    issuer: String,
    pinned_network_key: Option<String>,
    pinned_instance_id: Option<[u8; 16]>,
    trusted_keys: BTreeMap<String, VerifyingKey>,
    cache_dir: Option<PathBuf>,
    fixed_cache_file: Option<PathBuf>,
}

fn load_pilot_env_config() -> Result<PilotEnvConfig, ShadowVerifyError> {
    let issuer = std::env::var("SDL_MANIFEST_SHADOW_ISSUER")
        .map_err(|_| ShadowVerifyError::new(ShadowVerifyErrorKind::InvalidConfig, "missing SDL_MANIFEST_SHADOW_ISSUER"))?;
    let issuer = issuer.trim().to_string();
    if issuer.is_empty() {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::InvalidConfig,
            "empty SDL_MANIFEST_SHADOW_ISSUER",
        ));
    }

    let pinned_network_key = std::env::var("SDL_MANIFEST_SHADOW_NETWORK")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let pinned_instance_id = match std::env::var("SDL_MANIFEST_SHADOW_INSTANCE") {
        Ok(raw) if !raw.trim().is_empty() => {
            let cleaned = raw.trim().replace('-', "");
            Some(decode_hex_exact::<16>(&cleaned)?)
        }
        _ => None,
    };

    let mut trusted_keys = BTreeMap::new();
    if let Ok(multi) = std::env::var("SDL_MANIFEST_SHADOW_PUBLIC_KEYS") {
        for entry in multi.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((kid, hex_pub)) = entry.split_once('=') else {
                return Err(ShadowVerifyError::new(
                    ShadowVerifyErrorKind::InvalidConfig,
                    "invalid SDL_MANIFEST_SHADOW_PUBLIC_KEYS entry",
                ));
            };
            let pub_bytes = decode_hex_exact::<32>(hex_pub)?;
            let key = VerifyingKey::from_bytes(&pub_bytes).map_err(|_| {
                ShadowVerifyError::new(ShadowVerifyErrorKind::InvalidConfig, "invalid ed25519 key")
            })?;
            trusted_keys.insert(kid.trim().to_string(), key);
        }
    }
    if let (Ok(kid), Ok(hex_pub)) = (
        std::env::var("SDL_MANIFEST_SHADOW_KEY_ID"),
        std::env::var("SDL_MANIFEST_SHADOW_PUBLIC_KEY"),
    ) {
        if !kid.trim().is_empty() && !hex_pub.trim().is_empty() {
            let pub_bytes = decode_hex_exact::<32>(&hex_pub)?;
            let key = VerifyingKey::from_bytes(&pub_bytes).map_err(|_| {
                ShadowVerifyError::new(ShadowVerifyErrorKind::InvalidConfig, "invalid ed25519 key")
            })?;
            trusted_keys.insert(kid.trim().to_string(), key);
        }
    }
    if trusted_keys.is_empty() {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::UntrustedKey,
            "no trusted manifest public keys configured",
        ));
    }

    let fixed_cache_file = std::env::var("SDL_MANIFEST_SHADOW_CACHE")
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty());
    let cache_dir = std::env::var("SDL_MANIFEST_SHADOW_CACHE_DIR")
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty());
    if let Some(ref p) = fixed_cache_file {
        if !p.is_absolute() || p.file_name().is_none() {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::CacheIO,
                "SDL_MANIFEST_SHADOW_CACHE must be an absolute file path",
            ));
        }
    }
    if let Some(ref d) = cache_dir {
        if !d.is_absolute() {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::CacheIO,
                "SDL_MANIFEST_SHADOW_CACHE_DIR must be an absolute directory path",
            ));
        }
    }
    if fixed_cache_file.is_none() && cache_dir.is_none() {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::CacheIO,
            "missing SDL_MANIFEST_SHADOW_CACHE_DIR or SDL_MANIFEST_SHADOW_CACHE",
        ));
    }

    Ok(PilotEnvConfig {
        issuer,
        pinned_network_key,
        pinned_instance_id,
        trusted_keys,
        cache_dir,
        fixed_cache_file,
    })
}

enum ShadowCommand {
    SessionCapabilities { negotiated: bool },
    ObserveLegacy { obs: LegacyObservation },
    EnvelopeReceived { wire: Vec<u8> },
}

#[derive(Clone)]
pub(crate) struct ShadowCoordinator {
    tx: Option<SyncSender<ShadowCommand>>,
    diag: Arc<RwLock<ManifestShadowDiagnostics>>,
}

impl ShadowCoordinator {
    pub(crate) fn new(
        control_origin: String,
        account_scope: String,
        request_pull: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        let enabled = pilot_enabled();
        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled,
            ..Default::default()
        }));
        if !enabled {
            return Self { tx: None, diag };
        }
        let (tx, rx) = mpsc::sync_channel::<ShadowCommand>(32);
        let worker_diag = diag.clone();
        if let Err(err) = thread::Builder::new()
            .name("manifestShadow".into())
            .spawn(move || {
                run_shadow_worker(rx, control_origin, account_scope, request_pull, worker_diag);
            })
        {
            log::warn!("failed to start manifest shadow worker: {err}");
            return Self { tx: None, diag };
        }
        Self { tx: Some(tx), diag }
    }

    pub(crate) fn set_negotiated(&self, negotiated: bool) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ShadowCommand::SessionCapabilities { negotiated });
        }
    }

    pub(crate) fn observe_legacy(&self, obs: LegacyObservation) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ShadowCommand::ObserveLegacy { obs });
        }
    }

    pub(crate) fn receive_envelope(&self, wire: Vec<u8>) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ShadowCommand::EnvelopeReceived { wire });
        }
    }

    pub(crate) fn diagnostics_json(&self) -> Option<serde_json::Value> {
        let guard = self.diag.read();
        if !guard.enabled {
            return None;
        }
        Some(guard.to_json())
    }
}

/// Unified version alignment predicate shared by BOTH the cached/in-memory
/// fast-path and the post-pull response path.
///
/// Pure renewals preserve `revision` and `config_payload` bytes while advancing
/// `issuance_seq`. Therefore a verified manifest with matching
/// `(issuer, network_key, network_instance_id, revision)` and
/// `issuance_seq >= hint.issuance_seq` is aligned (allowing out-of-order older
/// hints at the same revision without redundant pulls), whereas
/// `issuance_seq < hint.issuance_seq` requires pulling the newer renewal.
pub(super) fn manifest_aligns_with_hint(
    manifest: &NetworkManifest,
    hint: &ManifestShadowHint,
) -> bool {
    manifest.issuer == hint.issuer
        && manifest.network_key == hint.network_key
        && manifest.network_instance_id == hint.network_instance_id
        && manifest.revision == hint.revision
        && manifest.issuance_seq >= hint.issuance_seq
}

struct WorkerState {
    negotiated: bool,
    in_flight_since: Option<Instant>,
    pull_needed: bool,
    retry_attempts: u32,
    last_pull_at: Option<Instant>,
    pinned_scope: Option<(String, [u8; 16])>, // (network_key, instance_id)
    latest_staged: Option<StagedShadowManifest>,
    pending_obs: Option<LegacyObservation>,
    reread_attempted_for: Option<(u64, u64)>,
}

fn next_worker_wait(state: &WorkerState, min_interval: Duration) -> Option<Duration> {
    if let Some(since) = state.in_flight_since {
        return Some(IN_FLIGHT_PULL_TIMEOUT.saturating_sub(since.elapsed()));
    }
    if state.negotiated && state.pull_needed {
        if let Some(last) = state.last_pull_at {
            return Some(min_interval.saturating_sub(last.elapsed()));
        }
        return Some(Duration::ZERO);
    }
    None
}

fn run_shadow_worker(
    rx: mpsc::Receiver<ShadowCommand>,
    control_origin: String,
    account_scope: String,
    request_pull: Arc<dyn Fn() -> bool + Send + Sync>,
    diag: Arc<RwLock<ManifestShadowDiagnostics>>,
) {
    let mut state = WorkerState {
        negotiated: false,
        in_flight_since: None,
        pull_needed: false,
        retry_attempts: 0,
        last_pull_at: None,
        pinned_scope: None,
        latest_staged: None,
        pending_obs: None,
        reread_attempted_for: None,
    };

    let try_send_pull = |state: &mut WorkerState| {
        if !state.negotiated || !state.pull_needed || state.in_flight_since.is_some() {
            return;
        }
        if let Some(last) = state.last_pull_at {
            if last.elapsed() < PULL_MIN_INTERVAL {
                return;
            }
        }
        if request_pull() {
            let now = Instant::now();
            state.in_flight_since = Some(now);
            state.last_pull_at = Some(now);
            state.pull_needed = false;
            diag.write().pull_count += 1;
        }
    };

    loop {
        try_send_pull(&mut state);
        let cmd = match next_worker_wait(&state, PULL_MIN_INTERVAL) {
            Some(wait) => match rx.recv_timeout(wait) {
                Ok(cmd) => cmd,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(since) = state.in_flight_since {
                        if since.elapsed() >= IN_FLIGHT_PULL_TIMEOUT {
                            state.in_flight_since = None;
                            if state.pending_obs.is_some()
                                && state.retry_attempts < MAX_PULL_RETRIES
                            {
                                state.retry_attempts += 1;
                                state.pull_needed = true;
                            }
                        }
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            },
            None => match rx.recv() {
                Ok(cmd) => cmd,
                Err(_) => break,
            },
        };
        match cmd {
            ShadowCommand::SessionCapabilities { negotiated } => {
                process_shadow_command(
                    ShadowCommand::SessionCapabilities { negotiated },
                    &mut state,
                    &control_origin,
                    &account_scope,
                    &diag,
                    load_pilot_env_config,
                    || i64::try_from(crate::handle::now_time()).ok(),
                );
            }
            other => {
                process_shadow_command(
                    other,
                    &mut state,
                    &control_origin,
                    &account_scope,
                    &diag,
                    load_pilot_env_config,
                    || i64::try_from(crate::handle::now_time()).ok(),
                );
            }
        }
    }
}

fn process_shadow_command<F, T>(
    cmd: ShadowCommand,
    state: &mut WorkerState,
    control_origin: &str,
    account_scope: &str,
    diag: &Arc<RwLock<ManifestShadowDiagnostics>>,
    load_cfg: F,
    now_ms_fn: T,
) where
    F: Fn() -> Result<PilotEnvConfig, ShadowVerifyError>,
    T: Fn() -> Option<i64>,
{
    match cmd {
        ShadowCommand::SessionCapabilities { negotiated } => {
            state.negotiated = negotiated;
            state.in_flight_since = None;
            state.pull_needed = false;
            state.retry_attempts = 0;
            diag.write().negotiated = negotiated;
        }
        ShadowCommand::ObserveLegacy { obs } => {
            if !state.negotiated {
                return;
            }
            let Some(hint) = obs.hint.clone() else {
                // Server did not include a shadow hint (e.g. dual-publish
                // disabled or unpublished); never fail legacy business.
                return;
            };
            if hint.network_instance_id.len() != 16 || hint.revision == 0 {
                return;
            }
            let mut hint_id = [0u8; 16];
            hint_id.copy_from_slice(&hint.network_instance_id);

            // Unified alignment check against in-memory verified manifest.
            if let Some(staged) = &state.latest_staged {
                if manifest_aligns_with_hint(&staged.manifest, &hint) {
                    diag.write().reused_count += 1;
                    apply_comparison(&staged.config, &obs, diag);
                    state.pending_obs = None;
                    state.reread_attempted_for = None;
                    state.pull_needed = false;
                    return;
                }
            }

            if state.pinned_scope.is_none() {
                state.pinned_scope = Some((hint.network_key.clone(), hint_id));
            }
            // Try restoring an aligned verified envelope from the local
            // partitioned shadow cache before issuing a network pull.
            if state.latest_staged.is_none() {
                if let Ok(cfg) = load_cfg() {
                    if let Ok((nk, inst)) = resolve_scope(&cfg, state) {
                        if let Some(now_ms) = now_ms_fn() {
                            let scope = ShadowScope {
                                issuer: &cfg.issuer,
                                network_key: &nk,
                                instance_id: &inst,
                                now_ms,
                            };
                            let cache_path = if let Some(ref fixed) = cfg.fixed_cache_file {
                                fixed.clone()
                            } else {
                                shadow_cache_file_path(
                                    cfg.cache_dir.as_ref().unwrap(),
                                    control_origin,
                                    account_scope,
                                    &cfg.issuer,
                                    &inst,
                                )
                            };
                            if let Ok(wire) =
                                crate::util::private_files::read_private_bytes(&cache_path, MAX_WIRE)
                            {
                                if let Ok(staged) =
                                    stage_shadow_manifest(&wire, &cfg.trusted_keys, &scope, None)
                                {
                                    if manifest_aligns_with_hint(&staged.manifest, &hint) {
                                        {
                                            let mut d = diag.write();
                                            d.issuer = staged.manifest.issuer.clone();
                                            d.network_instance_id =
                                                format_uuid(&staged.manifest.network_instance_id);
                                            d.revision = staged.manifest.revision;
                                            d.issuance_seq = staged.manifest.issuance_seq;
                                            d.verified = true;
                                            d.envelope_bytes = wire.len();
                                            d.reused_count += 1;
                                            d.last_error_kind = None;
                                            d.last_error = None;
                                        }
                                        apply_comparison(&staged.config, &obs, diag);
                                        state.latest_staged = Some(staged);
                                        state.pending_obs = None;
                                        state.reread_attempted_for = None;
                                        state.pull_needed = false;
                                        return;
                                    }
                                    state.latest_staged = Some(staged);
                                }
                            }
                        }
                    }
                }
            }
            state.pending_obs = Some(obs);
            state.reread_attempted_for = None;
            state.retry_attempts = 0;
            state.pull_needed = true;
        }
        ShadowCommand::EnvelopeReceived { wire } => {
            state.in_flight_since = None;
            state.retry_attempts = 0;
            let start = Instant::now();
            let cfg = match load_cfg() {
                Ok(cfg) => cfg,
                Err(err) => {
                    record_error(diag, &err);
                    log::warn!("manifest shadow config error: {err}");
                    return;
                }
            };
            let (network_key, instance_id) = match resolve_scope(&cfg, state) {
                Ok(pair) => pair,
                Err(err) => {
                    record_error(diag, &err);
                    log::warn!("manifest shadow scope error: {err}");
                    return;
                }
            };
            let Some(now_ms) = now_ms_fn() else {
                return;
            };
            let scope = ShadowScope {
                issuer: &cfg.issuer,
                network_key: &network_key,
                instance_id: &instance_id,
                now_ms,
            };
            let cache_path = if let Some(ref fixed) = cfg.fixed_cache_file {
                fixed.clone()
            } else {
                shadow_cache_file_path(
                    cfg.cache_dir.as_ref().unwrap(),
                    control_origin,
                    account_scope,
                    &cfg.issuer,
                    &instance_id,
                )
            };
            match persist_shadow_manifest(&cache_path, &wire, &cfg.trusted_keys, &scope) {
                Ok(staged) => {
                    let elapsed_us = start.elapsed().as_micros() as u64;
                    {
                        let mut d = diag.write();
                        d.issuer = staged.manifest.issuer.clone();
                        d.network_instance_id =
                            format_uuid(&staged.manifest.network_instance_id);
                        d.revision = staged.manifest.revision;
                        d.issuance_seq = staged.manifest.issuance_seq;
                        d.verified = true;
                        d.envelope_bytes = wire.len();
                        d.verify_persist_elapsed_us = elapsed_us;
                        d.last_error_kind = None;
                        d.last_error = None;
                    }
                    log::info!(
                        "manifest shadow validated issuer={} instance={} revision={} issuance={} bytes={} elapsed_us={}",
                        staged.manifest.issuer,
                        format_uuid(&staged.manifest.network_instance_id),
                        staged.manifest.revision,
                        staged.manifest.issuance_seq,
                        wire.len(),
                        elapsed_us
                    );

                    // Side-by-side comparison using the exact same alignment
                    // predicate as the cache fast-path.
                    if let Some(obs) = state.pending_obs.clone() {
                        if let Some(hint) = obs.hint.as_ref() {
                            let target = (hint.revision, hint.issuance_seq);
                            if manifest_aligns_with_hint(&staged.manifest, hint) {
                                apply_comparison(&staged.config, &obs, diag);
                                state.pending_obs = None;
                                state.reread_attempted_for = None;
                                state.pull_needed = false;
                            } else if state.reread_attempted_for != Some(target) {
                                // Retry once to align with the latest published hint.
                                state.reread_attempted_for = Some(target);
                                state.last_pull_at = None;
                                state.pull_needed = true;
                            } else {
                                let mut d = diag.write();
                                d.aligned = false;
                                d.unaligned_count += 1;
                                state.pull_needed = false;
                                log::warn!(
                                    "manifest shadow remains unaligned: manifest=({},{}) hint=({},{})",
                                    staged.manifest.revision,
                                    staged.manifest.issuance_seq,
                                    hint.revision,
                                    hint.issuance_seq
                                );
                            }
                        }
                    }
                    state.latest_staged = Some(staged);
                }
                Err(err) => {
                    record_error(diag, &err);
                    log::warn!("manifest shadow snapshot rejected: {err}");
                }
            }
        }
    }
}

fn resolve_scope(
    cfg: &PilotEnvConfig,
    state: &WorkerState,
) -> Result<(String, [u8; 16]), ShadowVerifyError> {
    let network_key = cfg
        .pinned_network_key
        .clone()
        .or_else(|| state.pinned_scope.as_ref().map(|(nk, _)| nk.clone()))
        .ok_or_else(|| {
            ShadowVerifyError::new(
                ShadowVerifyErrorKind::ScopeMismatch,
                "missing network_key for shadow verification",
            )
        })?;
    let instance_id = cfg
        .pinned_instance_id
        .or_else(|| state.pinned_scope.as_ref().map(|(_, id)| *id))
        .ok_or_else(|| {
            ShadowVerifyError::new(
                ShadowVerifyErrorKind::ScopeMismatch,
                "missing network_instance_id for shadow verification",
            )
        })?;
    Ok((network_key, instance_id))
}

fn apply_comparison(
    config: &ManifestNetworkConfig,
    obs: &LegacyObservation,
    diag: &Arc<RwLock<ManifestShadowDiagnostics>>,
) {
    match compare_observation(config, obs) {
        Ok(cmp) => {
            let mut d = diag.write();
            d.aligned = true;
            d.missing_members = cmp.missing_members;
            d.mismatched_members = cmp.mismatched_members;
            d.network_field_mismatches = cmp.network_field_mismatches;
            d.snapshot_only_self = cmp.snapshot_only_self;
            d.snapshot_only_offline_members = cmp.snapshot_only_offline_members;
            if cmp.missing_members > 0
                || cmp.mismatched_members > 0
                || cmp.network_field_mismatches > 0
            {
                log::warn!(
                    "manifest shadow diff detected missing={} mismatched={} network_mismatches={} snapshot_only_offline={}",
                    cmp.missing_members,
                    cmp.mismatched_members,
                    cmp.network_field_mismatches,
                    cmp.snapshot_only_offline_members
                );
            }
        }
        Err(err) => {
            record_error(diag, &err);
            log::warn!("manifest shadow comparison error: {err}");
        }
    }
}

fn record_error(diag: &Arc<RwLock<ManifestShadowDiagnostics>>, err: &ShadowVerifyError) {
    let mut d = diag.write();
    d.verified = false;
    d.last_error_kind = Some(err.kind.as_str().to_string());
    d.last_error = Some(err.message.clone());
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn single_key(id: &str, key: VerifyingKey) -> BTreeMap<String, VerifyingKey> {
        BTreeMap::from([(id.to_string(), key)])
    }

    fn sign_manifest_wire(
        signing: &SigningKey,
        key_id: &str,
        manifest: &NetworkManifest,
    ) -> Vec<u8> {
        let payload = manifest.write_to_bytes().unwrap();
        let signature = signing.sign(&[DOMAIN, payload.as_slice()].concat());
        let mut envelope = SignedNetworkManifest::new();
        envelope.alg = "ed25519-manifest-v1".into();
        envelope.key_id = key_id.into();
        envelope.payload = payload;
        envelope.signature = signature.to_bytes().to_vec();
        envelope.write_to_bytes().unwrap()
    }

    #[test]
    fn shared_go_rust_manifest_vectors() {
        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/manifest_shadow_vectors.json");
        let raw = std::fs::read_to_string(&fixture_path)
            .expect("shared Go/Rust vector fixture must exist");
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();

        let issuer = parsed["issuer"].as_str().unwrap();
        let network_key = parsed["network_key"].as_str().unwrap();
        let instance_id = decode_hex_exact::<16>(parsed["instance_hex"].as_str().unwrap()).unwrap();
        let now_ms = parsed["now_unix_ms"].as_i64().unwrap();
        let mut trusted_keys = BTreeMap::new();
        for (kid, val) in parsed["trusted_keys"].as_object().unwrap() {
            let bytes = decode_hex_exact::<32>(val.as_str().unwrap()).unwrap();
            trusted_keys.insert(kid.clone(), VerifyingKey::from_bytes(&bytes).unwrap());
        }
        let scope = ShadowScope {
            issuer,
            network_key,
            instance_id: &instance_id,
            now_ms,
        };

        let mut accepted: HashMap<String, StagedShadowManifest> = HashMap::new();
        for vec in parsed["vectors"].as_array().unwrap() {
            let name = vec["name"].as_str().unwrap();
            let wire_hex = vec["wire_hex"].as_str().unwrap();
            let wire: Vec<u8> = (0..wire_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&wire_hex[i..i + 2], 16).unwrap())
                .collect();
            let prev = vec["previous"]
                .as_str()
                .map(|prev_name| accepted.get(prev_name).expect("missing previous vector"));
            let expect_ok = vec["expect_ok"].as_bool().unwrap();
            let res = stage_shadow_manifest(&wire, &trusted_keys, &scope, prev);
            if expect_ok {
                let staged = res.unwrap_or_else(|e| panic!("vector {name} expected ok, got {e}"));
                assert_eq!(
                    staged.manifest.revision,
                    vec["expect_revision"].as_u64().unwrap(),
                    "vector {name} revision"
                );
                assert_eq!(
                    staged.manifest.issuance_seq,
                    vec["expect_issuance_seq"].as_u64().unwrap(),
                    "vector {name} issuance_seq"
                );
                accepted.insert(name.to_string(), staged);
            } else {
                let err = res.expect_err(&format!("vector {name} expected error"));
                let want_kind = vec["expect_error_kind"].as_str().unwrap();
                assert_eq!(
                    err.kind.as_str(),
                    want_kind,
                    "vector {name} error kind mismatch: {err}"
                );
            }
        }

        // Oversized wire (> 256 KiB) must be rejected with size_limit.
        let oversized = vec![0u8; MAX_WIRE + 1];
        let err = stage_shadow_manifest(&oversized, &trusted_keys, &scope, None).unwrap_err();
        assert_eq!(err.kind, ShadowVerifyErrorKind::SizeLimit);
    }

    #[test]
    fn rejects_cross_scope_expiry_and_revision_rollback() {
        let scope = ShadowScope {
            issuer: "example",
            network_key: "net",
            instance_id: &[1; 16],
            now_ms: 120,
        };
        let mut old = NetworkManifest::new();
        old.schema_version = 1;
        old.issuer = scope.issuer.into();
        old.network_key = scope.network_key.into();
        old.network_instance_id = scope.instance_id.to_vec();
        old.revision = 2;
        old.issuance_seq = 3;
        old.issued_at_unix_ms = 100;
        old.expires_at_unix_ms = 200;
        let mut next = old.clone();
        next.issuance_seq += 1;
        next.expires_at_unix_ms += 100;
        assert!(validate_shadow_payload(&next, &scope, Some(&old)).is_ok());
        for change in [
            |m: &mut NetworkManifest| m.network_instance_id[0] = 2,
            |m: &mut NetworkManifest| m.expires_at_unix_ms = 120,
            |m: &mut NetworkManifest| m.revision = 1,
            |m: &mut NetworkManifest| m.config_payload = vec![13, 1, 0, 0, 0],
        ] {
            let mut invalid = next.clone();
            change(&mut invalid);
            assert!(validate_shadow_payload(&invalid, &scope, Some(&old)).is_err());
        }
    }

    #[test]
    fn distinct_static_mismatches_and_snapshot_only_members() {
        use crate::proto::message::ManifestMember;
        let mut config = ManifestNetworkConfig::new();
        config.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
        config.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
        for (id, ip) in [("local", 1), ("known", 2), ("snapshot-only", 3)] {
            let mut member = ManifestMember::new();
            member.device_id = id.into();
            member.virtual_ip = ip;
            member.device_pub_key = vec![1; 32];
            config.members.push(member);
        }
        let mut peer = DeviceInfo::new();
        peer.device_id = "known".into();
        peer.virtual_ip = 2;
        peer.device_pub_key = vec![1; 32];
        peer.online_kx_pub = vec![2; 32];
        assert_eq!(
            compare_members(&config, &[peer.clone()], "local").unwrap(),
            ShadowComparison {
                snapshot_only_self: 1,
                snapshot_only_offline_members: 1,
                ..Default::default()
            }
        );

        let obs = LegacyObservation {
            self_device_id: "local".into(),
            virtual_ip: Ipv4Addr::from(1u32),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: vec![peer.clone()],
            hint: None,
        };
        assert_eq!(compare_observation(&config, &obs).unwrap().network_field_mismatches, 0);

        let mut bad_gw_obs = obs.clone();
        bad_gw_obs.virtual_gateway = Ipv4Addr::new(10, 26, 0, 99);
        assert_eq!(compare_observation(&config, &bad_gw_obs).unwrap().network_field_mismatches, 1);

        peer.virtual_ip = 4;
        assert_eq!(
            compare_members(&config, &[peer.clone()], "local")
                .unwrap()
                .mismatched_members,
            1
        );
        peer.device_id = "missing".into();
        assert_eq!(
            compare_members(&config, &[peer], "local")
                .unwrap()
                .missing_members,
            1
        );
        config.members[2].virtual_ip = 2;
        assert!(compare_members(&config, &[], "local").is_err());
    }

    #[test]
    fn verifies_go_signature_over_original_bytes() {
        let key = SigningKey::from_bytes(&[0; 32]).verifying_key();
        let keys = single_key("test", key);
        let hex = "ddcc403c0ae6ddc75e20f7b64d326afcfa9be9ca8e3d18939172522692b87f083888065294852afcc80dd7037bedf59283d9f8a315749ba8182ed2c231724104";
        let mut envelope = SignedNetworkManifest::new();
        envelope.alg = "ed25519-manifest-v1".into();
        envelope.key_id = "test".into();
        envelope.payload = vec![8, 1, 0xa0, 6, 7];
        envelope.signature = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let wire = envelope.write_to_bytes().unwrap();
        assert_eq!(
            verify_envelope_with_keys(&wire, &keys).unwrap(),
            envelope.payload
        );
        assert!(verify_envelope_with_keys(&wire, &single_key("other", key)).is_err());
        envelope.payload[4] ^= 1;
        assert!(verify_envelope_with_keys(&envelope.write_to_bytes().unwrap(), &keys).is_err());
    }

    #[test]
    fn cache_isolates_accounts_rejects_stale_and_preserves_corrupt_and_expired_floor() {
        let root = std::env::temp_dir().join(format!("sdl-shadow-cache-{:032x}", rand::random::<u128>()));
        let signing = SigningKey::from_bytes(&[7; 32]);
        let keys = single_key("k1", signing.verifying_key());
        let instance_a = [0x11; 16];
        let scope_a = ShadowScope {
            issuer: "ctrl.test",
            network_key: "sales.ms.net",
            instance_id: &instance_a,
            now_ms: 1_000,
        };
        let path_acct1 = shadow_cache_file_path(&root, "https://ctrl:443", "user-1", "ctrl.test", &instance_a);
        let path_acct2 = shadow_cache_file_path(&root, "https://ctrl:443", "user-2", "ctrl.test", &instance_a);
        assert_ne!(path_acct1, path_acct2, "different accounts must never share a cache file");

        let make_manifest = |rev: u64, seq: u64, exp: i64| {
            let mut m = NetworkManifest::new();
            m.schema_version = 1;
            m.issuer = "ctrl.test".into();
            m.network_key = "sales.ms.net".into();
            m.network_instance_id = instance_a.to_vec();
            m.revision = rev;
            m.issuance_seq = seq;
            m.issued_at_unix_ms = 500;
            m.expires_at_unix_ms = exp;
            m
        };

        let wire_v2 = sign_manifest_wire(&signing, "k1", &make_manifest(2, 2, 2_000));
        let wire_v1 = sign_manifest_wire(&signing, "k1", &make_manifest(1, 1, 3_000));

        // Persist rev 2 for account 1.
        persist_shadow_manifest(&path_acct1, &wire_v2, &keys, &scope_a).unwrap();
        // Account 2 has no cached manifest yet (no cross-account read!).
        assert!(restore_cached_shadow_manifest(&path_acct2, &keys, &scope_a).unwrap().is_none());
        // Stale generation (rev 1) must be rejected against account 1's persisted rev 2!
        let err = persist_shadow_manifest(&path_acct1, &wire_v1, &keys, &scope_a).unwrap_err();
        assert_eq!(err.kind, ShadowVerifyErrorKind::Rollback);

        // Even after v2 expires (now_ms = 2_500), it still serves as rollback floor against v1!
        let later_scope = ShadowScope {
            now_ms: 2_500,
            ..scope_a
        };
        let err = persist_shadow_manifest(&path_acct1, &wire_v1, &keys, &later_scope).unwrap_err();
        assert_eq!(err.kind, ShadowVerifyErrorKind::Rollback);

        // Leftover interrupted .tmp file in partition dir does not affect persisted manifest.
        let tmp_leftover = path_acct1.parent().unwrap().join(".sdl-interrupted.tmp");
        std::fs::write(&tmp_leftover, b"partial-corrupt-write").unwrap();
        let restored = restore_cached_shadow_manifest(&path_acct1, &keys, &scope_a)
            .unwrap()
            .expect("valid manifest must restore despite leftover tmp");
        assert_eq!(restored.manifest.revision, 2);

        // Corrupting the persisted cache file causes failure instead of silent replacement.
        crate::util::private_files::write_private(&path_acct1, b"corrupted").unwrap();
        let wire_v3 = sign_manifest_wire(&signing, "k1", &make_manifest(3, 3, 5_000));
        assert!(persist_shadow_manifest(&path_acct1, &wire_v3, &keys, &scope_a).is_err());

        // Permission error on Unix (0o644) refuses reading/overwriting cache.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            crate::util::private_files::ensure_owned_private_dir(path_acct2.parent().unwrap())
                .unwrap();
            crate::util::private_files::write_private(&path_acct2, &wire_v2).unwrap();
            std::fs::set_permissions(&path_acct2, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = persist_shadow_manifest(&path_acct2, &wire_v3, &keys, &scope_a).unwrap_err();
            assert_eq!(err.kind, ShadowVerifyErrorKind::CacheIO);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn diagnostics_json_excludes_members_keys_and_tickets() {
        let diag = ManifestShadowDiagnostics {
            enabled: true,
            negotiated: true,
            issuer: "ctrl.test".into(),
            network_instance_id: "01020304-0506-0708-090a-0b0c0d0e0f10".into(),
            revision: 3,
            issuance_seq: 4,
            verified: true,
            aligned: true,
            snapshot_only_self: 1,
            snapshot_only_offline_members: 2,
            envelope_bytes: 512,
            verify_persist_elapsed_us: 120,
            ..Default::default()
        };
        let text = diag.to_json().to_string();
        for forbidden in ["\"members\":", "private_key", "public_key", "ticket", "signature"] {
            assert!(!text.contains(forbidden), "diagnostics leaked {forbidden}: {text}");
        }
    }

    #[test]
    fn shadow_failure_only_updates_diagnostics_without_touching_legacy_peer_table() {
        let mut peer_table = crate::core::PeerTable::new(10, HashMap::new());
        let peer_ip = Ipv4Addr::new(10, 26, 0, 5);
        let peer = crate::core::PeerInfo::new(
            peer_ip,
            "peer-5".into(),
            0,
            "dev-5".into(),
            vec![5; 32],
            vec![6; 32],
            crate::proto::message::ChannelMode::CHANNEL_MODE_AUTO,
            false,
            false,
            false,
        );
        peer_table.replace_devices(11, HashMap::from([(peer_ip, peer.clone())]));

        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            negotiated: true,
            ..Default::default()
        }));
        let err = stage_shadow_manifest(
            b"not-a-valid-envelope",
            &BTreeMap::new(),
            &ShadowScope {
                issuer: "ctrl.test",
                network_key: "sales.ms.net",
                instance_id: &[1; 16],
                now_ms: 1000,
            },
            None,
        )
        .unwrap_err();
        record_error(&diag, &err);

        assert!(!diag.read().verified);
        assert_eq!(
            diag.read().last_error_kind.as_deref(),
            Some("malformed_envelope")
        );
        // Legacy peer table and epoch are completely untouched by shadow failure.
        assert_eq!(peer_table.epoch(), 11);
        assert_eq!(peer_table.get(&peer_ip), Some(&peer));
    }

    #[test]
    fn unified_hint_alignment_handles_pure_renewal_and_out_of_order_hints_and_responses() {
        use crate::proto::message::ManifestMember;
        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-reorder-{:032x}",
            rand::random::<u128>()
        ));
        let signing = SigningKey::from_bytes(&[9; 32]);
        let trusted = single_key("k1", signing.verifying_key());
        let instance_id = [0x42u8; 16];
        let cfg = PilotEnvConfig {
            issuer: "ctrl.test".into(),
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(instance_id),
            trusted_keys: trusted.clone(),
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
        };

        let make_config_bytes = |peer_name: &str| {
            let mut c = ManifestNetworkConfig::new();
            c.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
            c.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
            for (id, name, ip) in [
                ("local", "node-local", u32::from(Ipv4Addr::new(10, 26, 0, 2))),
                ("peer-1", peer_name, u32::from(Ipv4Addr::new(10, 26, 0, 3))),
            ] {
                let mut m = ManifestMember::new();
                m.device_id = id.into();
                m.name = name.into();
                m.virtual_ip = ip;
                m.device_pub_key = vec![7; 32];
                c.members.push(m);
            }
            c.write_to_bytes().unwrap()
        };
        let cfg_v1 = make_config_bytes("peer-v1");
        let cfg_v2 = make_config_bytes("peer-v2");

        let make_wire = |rev: u64, seq: u64, cfg_bytes: &[u8]| {
            let mut m = NetworkManifest::new();
            m.schema_version = 1;
            m.issuer = "ctrl.test".into();
            m.network_key = "sales.ms.net".into();
            m.network_instance_id = instance_id.to_vec();
            m.revision = rev;
            m.issuance_seq = seq;
            m.issued_at_unix_ms = 500;
            m.expires_at_unix_ms = 5_000;
            m.config_payload = cfg_bytes.to_vec();
            sign_manifest_wire(&signing, "k1", &m)
        };
        let make_hint = |nk: &str, rev: u64, seq: u64| {
            let mut h = ManifestShadowHint::new();
            h.issuer = "ctrl.test".into();
            h.network_key = nk.into();
            h.network_instance_id = instance_id.to_vec();
            h.revision = rev;
            h.issuance_seq = seq;
            h
        };
        let make_obs = |peer_name: &str, hint: ManifestShadowHint| {
            let mut peer = DeviceInfo::new();
            peer.device_id = "peer-1".into();
            peer.name = peer_name.into();
            peer.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 3));
            peer.device_pub_key = vec![7; 32];
            LegacyObservation {
                self_device_id: "local".into(),
                virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
                virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
                virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
                dns_profile: None,
                check_network_fields: true,
                peers: vec![peer],
                hint: Some(hint),
            }
        };

        // Direct unit assertions on unified predicate:
        let mut man_r2_s4 = NetworkManifest::new();
        man_r2_s4.issuer = "ctrl.test".into();
        man_r2_s4.network_key = "sales.ms.net".into();
        man_r2_s4.network_instance_id = instance_id.to_vec();
        man_r2_s4.revision = 2;
        man_r2_s4.issuance_seq = 4;
        assert!(manifest_aligns_with_hint(&man_r2_s4, &make_hint("sales.ms.net", 2, 4)));
        assert!(manifest_aligns_with_hint(&man_r2_s4, &make_hint("sales.ms.net", 2, 3)));
        assert!(!manifest_aligns_with_hint(&man_r2_s4, &make_hint("sales.ms.net", 2, 5)));
        assert!(!manifest_aligns_with_hint(&man_r2_s4, &make_hint("other.ms.net", 2, 4)));
        assert!(!manifest_aligns_with_hint(&man_r2_s4, &make_hint("sales.ms.net", 1, 1)));

        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let mut state = WorkerState {
            negotiated: false,
            in_flight_since: None,
            pull_needed: false,
            retry_attempts: 0,
            last_pull_at: None,
            pinned_scope: None,
            latest_staged: None,
            pending_obs: None,
            reread_attempted_for: None,
        };
        let load = || Ok(cfg.clone());
        let now = || Some(1_000i64);

        process_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );

        // Case 1: Hint for (rev=2, seq=3) arrives, but an out-of-order older
        // response (rev=1, seq=1) arrives first -> must NOT falsely align, must
        // schedule 1 alignment re-read, and then align when (rev=2, seq=3) arrives.
        process_shadow_command(
            ShadowCommand::ObserveLegacy {
                obs: make_obs("peer-v2", make_hint("sales.ms.net", 2, 3)),
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );
        assert!(state.pull_needed);
        state.pull_needed = false;

        process_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: make_wire(1, 1, &cfg_v1),
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );
        assert!(state.pull_needed, "stale rev=1 response must trigger alignment re-read");
        assert!(!diag.read().aligned);
        state.pull_needed = false;

        process_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: make_wire(2, 3, &cfg_v2),
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );
        assert!(!state.pull_needed);
        assert!(diag.read().aligned);
        assert_eq!(diag.read().revision, 2);
        assert_eq!(diag.read().issuance_seq, 3);
        assert_eq!(diag.read().mismatched_members, 0);

        // Case 2: Pure renewal hint (rev=2, seq=4) arrives while local is (2, 3):
        // must trigger pull (because 3 < 4), reject stale (2, 3) response with
        // one re-read, and align once (2, 4) arrives.
        process_shadow_command(
            ShadowCommand::ObserveLegacy {
                obs: make_obs("peer-v2", make_hint("sales.ms.net", 2, 4)),
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );
        assert!(state.pull_needed, "pure renewal seq=4 must trigger pull when local is seq=3");
        state.pull_needed = false;

        process_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: make_wire(2, 3, &cfg_v2),
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );
        assert!(state.pull_needed, "stale seq=3 response for hint seq=4 must trigger re-read");
        state.pull_needed = false;

        process_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: make_wire(2, 4, &cfg_v2),
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );
        assert!(!state.pull_needed);
        assert!(diag.read().aligned);
        assert_eq!(diag.read().issuance_seq, 4);

        // Case 3: Out-of-order older hint (rev=2, seq=3) arrives after local
        // already verified pure renewal (rev=2, seq=4): unified predicate aligns
        // immediately via cache fast-path with zero extra pull!
        let reused_before = diag.read().reused_count;
        process_shadow_command(
            ShadowCommand::ObserveLegacy {
                obs: make_obs("peer-v2", make_hint("sales.ms.net", 2, 3)),
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            load,
            now,
        );
        assert!(!state.pull_needed, "older same-revision hint must reuse seq=4 without extra pull");
        assert!(diag.read().aligned);
        assert_eq!(diag.read().reused_count, reused_before + 1);
        assert_eq!(diag.read().unaligned_count, 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}
