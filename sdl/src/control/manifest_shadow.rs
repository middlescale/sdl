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

pub(crate) fn pilot_enabled() -> bool {
    std::env::var("SDL_MANIFEST_SHADOW_CLIENT").as_deref() != Ok("0")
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
pub(crate) struct StagedShadowManifest {
    pub wire: Vec<u8>,
    pub manifest: NetworkManifest,
    pub config: ManifestNetworkConfig,
    pub(crate) signed_payload: Vec<u8>,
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
    if manifest.issued_at_unix_ms
        > scope
            .now_ms
            .saturating_add(crate::control::trusted_time::CLOCK_SKEW_TOLERANCE_MS)
    {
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

const MANIFEST_TRUST_ROOTS_FILENAME: &str = "manifest-trust-roots.json";
const MAX_TRUST_ROOTS_FILE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
struct PinnedManifestTrustRoot {
    issuer: String,
    trusted_keys: BTreeMap<String, VerifyingKey>,
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn has_explicit_manifest_trust_env() -> bool {
    [
        "SDL_MANIFEST_SHADOW_ISSUER",
        "SDL_MANIFEST_SHADOW_PUBLIC_KEYS",
        "SDL_MANIFEST_SHADOW_KEY_ID",
        "SDL_MANIFEST_SHADOW_PUBLIC_KEY",
    ]
    .iter()
    .any(|name| {
        std::env::var(name)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    })
}

fn resolve_manifest_cache_paths() -> Result<(Option<PathBuf>, Option<PathBuf>), ShadowVerifyError> {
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
    Ok((fixed_cache_file, cache_dir))
}

fn trust_roots_storage_dir(
    fixed_cache_file: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dir) = cache_dir {
        return Some(dir.to_path_buf());
    }
    fixed_cache_file
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
}

fn parse_persisted_trust_store(
    raw: &[u8],
) -> Result<BTreeMap<String, PinnedManifestTrustRoot>, ShadowVerifyError> {
    let doc: serde_json::Value = serde_json::from_slice(raw).map_err(|e| {
        ShadowVerifyError::new(
            ShadowVerifyErrorKind::CacheIO,
            format!("parse manifest trust roots failed: {e}"),
        )
    })?;
    let Some(by_origin) = doc.get("by_origin").and_then(|v| v.as_object()) else {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::CacheIO,
            "manifest trust roots missing by_origin map",
        ));
    };
    let mut out = BTreeMap::new();
    for (origin, entry) in by_origin {
        let issuer = entry
            .get("issuer")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ShadowVerifyError::new(
                    ShadowVerifyErrorKind::InvalidConfig,
                    "persisted manifest trust root missing issuer",
                )
            })?
            .to_string();
        let Some(keys_obj) = entry.get("public_keys").and_then(|v| v.as_object()) else {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::UntrustedKey,
                "persisted manifest trust root missing public_keys",
            ));
        };
        let mut trusted_keys = BTreeMap::new();
        for (kid, val) in keys_obj {
            let kid = kid.trim();
            let Some(hex_pub) = val.as_str() else {
                return Err(ShadowVerifyError::new(
                    ShadowVerifyErrorKind::InvalidConfig,
                    "persisted manifest public key must be hex string",
                ));
            };
            if kid.is_empty() {
                return Err(ShadowVerifyError::new(
                    ShadowVerifyErrorKind::InvalidConfig,
                    "persisted manifest key_id must not be empty",
                ));
            }
            let pub_bytes = decode_hex_exact::<32>(hex_pub)?;
            let key = VerifyingKey::from_bytes(&pub_bytes).map_err(|_| {
                ShadowVerifyError::new(ShadowVerifyErrorKind::InvalidConfig, "invalid ed25519 key")
            })?;
            trusted_keys.insert(kid.to_string(), key);
        }
        if trusted_keys.is_empty() {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::UntrustedKey,
                "persisted manifest trust root has no public keys",
            ));
        }
        out.insert(
            origin.clone(),
            PinnedManifestTrustRoot {
                issuer,
                trusted_keys,
            },
        );
    }
    Ok(out)
}

fn load_persisted_trust_root(
    dir: &Path,
    control_origin: &str,
) -> Result<Option<PinnedManifestTrustRoot>, ShadowVerifyError> {
    let path = dir.join(MANIFEST_TRUST_ROOTS_FILENAME);
    if !path.exists() {
        return Ok(None);
    }
    let raw = crate::util::private_files::read_private_bytes(&path, MAX_TRUST_ROOTS_FILE_BYTES)
        .map_err(|e| ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, e.to_string()))?;
    let mut store = parse_persisted_trust_store(&raw)?;
    Ok(store.remove(control_origin))
}

fn save_persisted_trust_root(
    dir: &Path,
    control_origin: &str,
    root: &PinnedManifestTrustRoot,
) -> Result<bool, ShadowVerifyError> {
    let path = dir.join(MANIFEST_TRUST_ROOTS_FILENAME);
    let mut store = if path.exists() {
        let raw =
            crate::util::private_files::read_private_bytes(&path, MAX_TRUST_ROOTS_FILE_BYTES)
                .map_err(|e| {
                    ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, e.to_string())
                })?;
        parse_persisted_trust_store(&raw)?
    } else {
        BTreeMap::new()
    };
    if let Some(existing) = store.get(control_origin) {
        if existing.issuer != root.issuer {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::ScopeMismatch,
                format!(
                    "manifest trust root issuer mismatch for {}: pinned={}, advertised={}",
                    control_origin, existing.issuer, root.issuer
                ),
            ));
        }
        let same_keys = existing.trusted_keys.len() == root.trusted_keys.len()
            && existing.trusted_keys.iter().all(|(kid, k)| {
                root.trusted_keys
                    .get(kid)
                    .map(|rk| rk.as_bytes() == k.as_bytes())
                    .unwrap_or(false)
            });
        if same_keys {
            return Ok(false);
        }
    }
    store.insert(control_origin.to_string(), root.clone());
    let mut by_origin = serde_json::Map::new();
    for (origin, entry) in &store {
        let mut keys_json = serde_json::Map::new();
        for (kid, vk) in &entry.trusted_keys {
            keys_json.insert(
                kid.clone(),
                serde_json::Value::String(encode_hex_lower(vk.as_bytes())),
            );
        }
        by_origin.insert(
            origin.clone(),
            serde_json::json!({
                "issuer": entry.issuer,
                "public_keys": keys_json,
            }),
        );
    }
    let doc = serde_json::json!({
        "schema_version": 1,
        "by_origin": by_origin,
    });
    let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| {
        ShadowVerifyError::new(
            ShadowVerifyErrorKind::CacheIO,
            format!("encode manifest trust roots failed: {e}"),
        )
    })?;
    crate::util::private_files::write_private(&path, &bytes)
        .map_err(|e| ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, e.to_string()))?;
    Ok(true)
}

fn load_pilot_config_for_origin(
    control_origin: &str,
    in_mem_pinned: Option<&PinnedManifestTrustRoot>,
) -> Result<PilotEnvConfig, ShadowVerifyError> {
    if has_explicit_manifest_trust_env() {
        return load_pilot_env_config();
    }
    let (fixed_cache_file, cache_dir) = resolve_manifest_cache_paths()?;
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
    let root = if let Some(pin) = in_mem_pinned {
        pin.clone()
    } else if let Some(dir) = trust_roots_storage_dir(fixed_cache_file.as_deref(), cache_dir.as_deref())
    {
        load_persisted_trust_root(&dir, control_origin)?.ok_or_else(|| {
            ShadowVerifyError::new(
                ShadowVerifyErrorKind::InvalidConfig,
                "missing SDL_MANIFEST_SHADOW_ISSUER and no pinned Control trust root",
            )
        })?
    } else {
        return Err(ShadowVerifyError::new(
            ShadowVerifyErrorKind::InvalidConfig,
            "missing SDL_MANIFEST_SHADOW_ISSUER and no pinned Control trust root",
        ));
    };
    Ok(PilotEnvConfig {
        issuer: root.issuer,
        pinned_network_key,
        pinned_instance_id,
        trusted_keys: root.trusted_keys,
        cache_dir,
        fixed_cache_file,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManifestEnvelopeSource {
    /// Received directly from the authenticated online Control channel
    /// (`ManifestShadowResponse`) or explicitly attested at the exact
    /// `(revision, issuance_seq)` by an online Control hint.
    OnlineControl,
    /// Received from a peer via §6.3 catch-up over the data plane.
    /// Must NEVER clear corrupted trusted-time state, even if Control
    /// happens to be online concurrently.
    PeerCatchup,
    /// Restored from local disk cache (e.g. offline cold start or unattested
    /// cached revision).
    LocalCache,
}

pub(crate) type EnvelopeCompleteCallback =
    Box<dyn FnOnce(VerifiedManifestApplyOutcome) + Send>;

enum ShadowCommand {
    SessionCapabilities { negotiated: bool },
    SeedOfflineScope { network_key: String, instance_id: [u8; 16] },
    ObserveLegacy { obs: LegacyObservation },
    EnvelopeReceived {
        wire: Vec<u8>,
        source: ManifestEnvelopeSource,
        on_complete: Option<EnvelopeCompleteCallback>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerifiedManifestApplyOutcome {
    /// Snapshot was durably persisted and applied.
    Applied,
    /// Local device is revoked/expired and access is blocked.
    /// If `floor_persisted` is false, subsequent hints will retry persisting the floor.
    BlockedByRevocation { floor_persisted: bool },
    /// Apply did not complete (e.g., shadow-only mode or transient floor persistence error);
    /// worker must NOT record `authority_applied_ver` so same-version hints retry.
    RetryableFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedManifestApplyResult {
    pub outcome: VerifiedManifestApplyOutcome,
    /// True ONLY when an `OnlineControl`-sourced manifest reconciled trusted-time
    /// AND durably persisted `trusted-time.json` (or in-memory mode). Stays `false`
    /// for non-Control sources, if Control disconnected before apply ran, or if
    /// writing `trusted-time.json` failed so same-version retries remain eligible.
    pub trusted_time_reconciled: bool,
}

impl VerifiedManifestApplyResult {
    pub(crate) fn new(
        outcome: VerifiedManifestApplyOutcome,
        trusted_time_reconciled: bool,
    ) -> Self {
        Self {
            outcome,
            trusted_time_reconciled,
        }
    }

    #[cfg(test)]
    fn from_outcome(outcome: VerifiedManifestApplyOutcome) -> Self {
        Self {
            outcome,
            trusted_time_reconciled: false,
        }
    }
}

pub(crate) type VerifiedManifestCallback = Arc<
    dyn Fn(&StagedShadowManifest, ManifestEnvelopeSource) -> VerifiedManifestApplyResult
        + Send
        + Sync,
>;

#[derive(Clone)]
pub(crate) struct ShadowCoordinator {
    tx: Option<SyncSender<ShadowCommand>>,
    diag: Arc<RwLock<ManifestShadowDiagnostics>>,
    on_verified: Arc<RwLock<Option<VerifiedManifestCallback>>>,
    pinned_trust_root: Arc<RwLock<Option<PinnedManifestTrustRoot>>>,
    control_origin: String,
    account_scope: String,
}

impl ShadowCoordinator {
    pub(crate) fn new(
        control_origin: String,
        account_scope: String,
        request_pull: Arc<dyn Fn() -> bool + Send + Sync>,
        trusted_time: Arc<crate::control::trusted_time::TrustedTimeState>,
    ) -> Self {
        let enabled = pilot_enabled();
        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled,
            ..Default::default()
        }));
        let on_verified: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(None));
        let pinned_trust_root: Arc<RwLock<Option<PinnedManifestTrustRoot>>> =
            Arc::new(RwLock::new(None));
        if !enabled {
            return Self {
                tx: None,
                diag,
                on_verified,
                pinned_trust_root,
                control_origin,
                account_scope,
            };
        }
        let (tx, rx) = mpsc::sync_channel::<ShadowCommand>(32);
        let worker_diag = diag.clone();
        let worker_cb = on_verified.clone();
        let worker_pinned = pinned_trust_root.clone();
        let worker_origin = control_origin.clone();
        let worker_scope = account_scope.clone();
        if let Err(err) = thread::Builder::new()
            .name("manifestShadow".into())
            .spawn(move || {
                run_shadow_worker(
                    rx,
                    worker_origin,
                    worker_scope,
                    request_pull,
                    worker_diag,
                    worker_cb,
                    worker_pinned,
                    trusted_time,
                );
            })
        {
            log::warn!("failed to start manifest shadow worker: {err}");
            return Self {
                tx: None,
                diag,
                on_verified,
                pinned_trust_root,
                control_origin,
                account_scope,
            };
        }
        Self {
            tx: Some(tx),
            diag,
            on_verified,
            pinned_trust_root,
            control_origin,
            account_scope,
        }
    }

    /// Pins (TOFU) or updates (same-issuer key rotation) the Control-advertised
    /// manifest trust roots received over the TLS-authenticated Control channel.
    /// Explicit environment configuration always takes precedence; an issuer
    /// change for an already-pinned `control_origin` fails closed.
    pub(crate) fn record_control_manifest_trust_roots(
        &self,
        issuer: &str,
        keys: &[crate::proto::message::ManifestTrustKey],
    ) -> Result<(), ShadowVerifyError> {
        let issuer = issuer.trim();
        if issuer.is_empty() || keys.is_empty() {
            return Ok(());
        }
        if has_explicit_manifest_trust_env() {
            return Ok(());
        }
        let mut trusted_keys = BTreeMap::new();
        for item in keys {
            let kid = item.key_id.trim();
            if kid.is_empty() {
                return Err(ShadowVerifyError::new(
                    ShadowVerifyErrorKind::InvalidConfig,
                    "advertised manifest key_id is empty",
                ));
            }
            let pub_bytes: [u8; 32] = item.public_key.as_slice().try_into().map_err(|_| {
                ShadowVerifyError::new(
                    ShadowVerifyErrorKind::InvalidConfig,
                    format!("advertised manifest public key for {kid} must be 32 bytes"),
                )
            })?;
            let vk = VerifyingKey::from_bytes(&pub_bytes).map_err(|_| {
                ShadowVerifyError::new(
                    ShadowVerifyErrorKind::InvalidConfig,
                    format!("invalid advertised ed25519 manifest key for {kid}"),
                )
            })?;
            trusted_keys.insert(kid.to_string(), vk);
        }
        if trusted_keys.is_empty() {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::UntrustedKey,
                "no valid manifest public keys advertised by control",
            ));
        }
        let candidate = PinnedManifestTrustRoot {
            issuer: issuer.to_string(),
            trusted_keys,
        };
        if let Some(existing) = self.pinned_trust_root.read().as_ref() {
            if existing.issuer != candidate.issuer {
                return Err(ShadowVerifyError::new(
                    ShadowVerifyErrorKind::ScopeMismatch,
                    format!(
                        "manifest trust root issuer mismatch for {}: pinned={}, advertised={}",
                        self.control_origin, existing.issuer, candidate.issuer
                    ),
                ));
            }
        }
        let mut persisted_changed = false;
        if let Ok((fixed_cache_file, cache_dir)) = resolve_manifest_cache_paths() {
            if let Some(dir) =
                trust_roots_storage_dir(fixed_cache_file.as_deref(), cache_dir.as_deref())
            {
                persisted_changed =
                    save_persisted_trust_root(&dir, &self.control_origin, &candidate)?;
            }
        }
        let mut guard = self.pinned_trust_root.write();
        let mem_changed = guard.is_none() || persisted_changed;
        let key_ids: Vec<&str> = candidate.trusted_keys.keys().map(|s| s.as_str()).collect();
        if mem_changed {
            log::info!(
                "manifest trust root pinned from control origin={} issuer={} keys={:?}",
                self.control_origin,
                candidate.issuer,
                key_ids
            );
        }
        *guard = Some(candidate);
        Ok(())
    }

    pub(crate) fn seed_offline_scope(&self, network_key: String, instance_id: [u8; 16]) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ShadowCommand::SeedOfflineScope {
                network_key,
                instance_id,
            });
        }
    }

    /// Loads and re-verifies the persisted signed manifest from the partitioned
    /// local cache for Phase 2 offline cold start (does not require Control).
    pub(crate) fn load_persisted_for_cold_start(
        &self,
        issuer: &str,
        network_key: &str,
        instance_id: &[u8; 16],
        now_ms: i64,
    ) -> Result<Option<StagedShadowManifest>, ShadowVerifyError> {
        let cfg = load_pilot_config_for_origin(
            &self.control_origin,
            self.pinned_trust_root.read().as_ref(),
        )?;
        if !issuer.is_empty() && cfg.issuer != issuer {
            return Err(ShadowVerifyError::new(
                ShadowVerifyErrorKind::ScopeMismatch,
                format!("cold-start issuer mismatch: expected {}, got {}", issuer, cfg.issuer),
            ));
        }
        let cache_path = if let Some(ref fixed) = cfg.fixed_cache_file {
            fixed.clone()
        } else if let Some(ref dir) = cfg.cache_dir {
            shadow_cache_file_path(
                dir,
                &self.control_origin,
                &self.account_scope,
                &cfg.issuer,
                instance_id,
            )
        } else {
            return Ok(None);
        };
        if !cache_path.exists() {
            return Ok(None);
        }
        let wire = crate::util::private_files::read_private_bytes(&cache_path, MAX_WIRE).map_err(
            |e| ShadowVerifyError::new(ShadowVerifyErrorKind::CacheIO, e.to_string()),
        )?;
        let scope = ShadowScope {
            issuer: &cfg.issuer,
            network_key,
            instance_id,
            now_ms,
        };
        let staged = stage_shadow_manifest(&wire, &cfg.trusted_keys, &scope, None)?;
        {
            let mut d = self.diag.write();
            d.issuer = staged.manifest.issuer.clone();
            d.network_instance_id = format_uuid(&staged.manifest.network_instance_id);
            d.revision = staged.manifest.revision;
            d.issuance_seq = staged.manifest.issuance_seq;
            d.verified = true;
            d.envelope_bytes = wire.len();
            d.reused_count += 1;
            d.last_error_kind = None;
            d.last_error = None;
        }
        Ok(Some(staged))
    }

    pub(crate) fn set_on_verified_manifest(&self, cb: VerifiedManifestCallback) {
        *self.on_verified.write() = Some(cb);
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

    pub(crate) fn receive_envelope(
        &self,
        wire: Vec<u8>,
        source: ManifestEnvelopeSource,
        on_complete: Option<EnvelopeCompleteCallback>,
    ) {
        if let Some(tx) = &self.tx {
            if let Err(err) = tx.try_send(ShadowCommand::EnvelopeReceived {
                wire,
                source,
                on_complete,
            }) {
                let cmd = match err {
                    mpsc::TrySendError::Full(cmd) | mpsc::TrySendError::Disconnected(cmd) => cmd,
                };
                if let ShadowCommand::EnvelopeReceived {
                    on_complete: Some(done),
                    ..
                } = cmd
                {
                    done(VerifiedManifestApplyOutcome::RetryableFailure);
                }
            }
        } else if let Some(done) = on_complete {
            done(VerifiedManifestApplyOutcome::RetryableFailure);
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
    authority_applied_ver: Option<(u64, u64)>,
    authority_applied_outcome: Option<VerifiedManifestApplyOutcome>,
    authority_trusted_time_reconciled_ver: Option<(u64, u64)>,
    pending_obs: Option<LegacyObservation>,
    reread_attempted_for: Option<(u64, u64)>,
}

impl WorkerState {
    fn new() -> Self {
        Self {
            negotiated: false,
            in_flight_since: None,
            pull_needed: false,
            retry_attempts: 0,
            last_pull_at: None,
            pinned_scope: None,
            latest_staged: None,
            authority_applied_ver: None,
            authority_applied_outcome: None,
            authority_trusted_time_reconciled_ver: None,
            pending_obs: None,
            reread_attempted_for: None,
        }
    }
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
    on_verified: Arc<RwLock<Option<VerifiedManifestCallback>>>,
    pinned_trust_root: Arc<RwLock<Option<PinnedManifestTrustRoot>>>,
    trusted_time: Arc<crate::control::trusted_time::TrustedTimeState>,
) {
    let mut state = WorkerState::new();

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
        dispatch_shadow_command(
            cmd,
            &mut state,
            &control_origin,
            &account_scope,
            &diag,
            &on_verified,
            || load_pilot_config_for_origin(&control_origin, pinned_trust_root.read().as_ref()),
            || Some(trusted_time.now_unix_ms()),
        );
    }
}

fn record_verified_apply_result(
    state: &mut WorkerState,
    ver: Option<(u64, u64)>,
    source: ManifestEnvelopeSource,
    result: VerifiedManifestApplyResult,
) {
    match result.outcome {
        VerifiedManifestApplyOutcome::Applied
        | VerifiedManifestApplyOutcome::BlockedByRevocation {
            floor_persisted: true,
        } => {
            state.authority_applied_ver = ver;
            state.authority_applied_outcome = Some(result.outcome);
        }
        VerifiedManifestApplyOutcome::BlockedByRevocation {
            floor_persisted: false,
        }
        | VerifiedManifestApplyOutcome::RetryableFailure => {}
    }
    if source == ManifestEnvelopeSource::OnlineControl && result.trusted_time_reconciled {
        state.authority_trusted_time_reconciled_ver = ver;
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_shadow_command<F, T>(
    cmd: ShadowCommand,
    state: &mut WorkerState,
    control_origin: &str,
    account_scope: &str,
    diag: &Arc<RwLock<ManifestShadowDiagnostics>>,
    on_verified: &Arc<RwLock<Option<VerifiedManifestCallback>>>,
    load_cfg: F,
    now_ms_fn: T,
) where
    F: Fn() -> Result<PilotEnvConfig, ShadowVerifyError>,
    T: Fn() -> Option<i64>,
{
    let prev_ver = state
        .latest_staged
        .as_ref()
        .map(|s| (s.manifest.revision, s.manifest.issuance_seq));
    let mut envelope_meta: Option<(ManifestEnvelopeSource, Option<EnvelopeCompleteCallback>)> = None;
    let mut observe_hint: Option<ManifestShadowHint> = None;
    let cmd = match cmd {
        ShadowCommand::EnvelopeReceived {
            wire,
            source,
            on_complete,
        } => {
            envelope_meta = Some((source, on_complete));
            ShadowCommand::EnvelopeReceived {
                wire,
                source,
                on_complete: None,
            }
        }
        ShadowCommand::ObserveLegacy { obs } => {
            observe_hint = obs.hint.clone();
            ShadowCommand::ObserveLegacy { obs }
        }
        other => other,
    };

    let processed_ok = process_shadow_command(
        cmd,
        state,
        control_origin,
        account_scope,
        diag,
        load_cfg,
        now_ms_fn,
    );

    if let Some((source, on_complete)) = envelope_meta {
        let final_outcome = if !processed_ok {
            VerifiedManifestApplyOutcome::RetryableFailure
        } else {
            let next_ver = state
                .latest_staged
                .as_ref()
                .map(|s| (s.manifest.revision, s.manifest.issuance_seq));
            let need_apply = next_ver.is_some()
                && (next_ver != prev_ver
                    || state.authority_applied_ver != next_ver
                    || (source == ManifestEnvelopeSource::OnlineControl
                        && state.authority_trusted_time_reconciled_ver != next_ver));
            if need_apply {
                if let (Some(staged), Some(cb)) =
                    (state.latest_staged.as_ref(), on_verified.read().clone())
                {
                    let result = cb(staged, source);
                    record_verified_apply_result(state, next_ver, source, result);
                    result.outcome
                } else {
                    VerifiedManifestApplyOutcome::RetryableFailure
                }
            } else {
                state
                    .authority_applied_outcome
                    .unwrap_or(VerifiedManifestApplyOutcome::RetryableFailure)
            }
        };
        if let Some(done) = on_complete {
            done(final_outcome);
        }
        return;
    }

    let next_ver = state
        .latest_staged
        .as_ref()
        .map(|s| (s.manifest.revision, s.manifest.issuance_seq));
    let (authority_hint, observe_source) = match (&observe_hint, state.latest_staged.as_ref()) {
        (Some(hint), Some(staged)) => {
            let exact_match = staged.manifest.issuer == hint.issuer
                && staged.manifest.network_key == hint.network_key
                && staged.manifest.network_instance_id == hint.network_instance_id
                && staged.manifest.revision == hint.revision
                && staged.manifest.issuance_seq == hint.issuance_seq;
            let src = if exact_match {
                ManifestEnvelopeSource::OnlineControl
            } else {
                ManifestEnvelopeSource::LocalCache
            };
            (hint.authority_enabled, src)
        }
        (Some(hint), None) => (hint.authority_enabled, ManifestEnvelopeSource::LocalCache),
        (None, _) => (false, ManifestEnvelopeSource::LocalCache),
    };
    let need_authority_notify = authority_hint
        && next_ver.is_some()
        && (state.authority_applied_ver != next_ver
            || (observe_source == ManifestEnvelopeSource::OnlineControl
                && state.authority_trusted_time_reconciled_ver != next_ver));
    if next_ver.is_some() && (next_ver != prev_ver || need_authority_notify) {
        if let (Some(staged), Some(cb)) =
            (state.latest_staged.as_ref(), on_verified.read().clone())
        {
            let result = cb(staged, observe_source);
            record_verified_apply_result(state, next_ver, observe_source, result);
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
) -> bool
where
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
            true
        }
        ShadowCommand::SeedOfflineScope {
            network_key,
            instance_id,
        } => {
            if state.pinned_scope.is_none() {
                state.pinned_scope = Some((network_key, instance_id));
            }
            true
        }
        ShadowCommand::ObserveLegacy { obs } => {
            if !state.negotiated {
                return false;
            }
            let Some(hint) = obs.hint.clone() else {
                // Server did not include a shadow hint (e.g. dual-publish
                // disabled or unpublished); never fail legacy business.
                return false;
            };
            if hint.network_instance_id.len() != 16 || hint.revision == 0 {
                return false;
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
                    return true;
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
                                        return true;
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
            true
        }
        ShadowCommand::EnvelopeReceived {
            wire,
            source,
            on_complete: _,
        } => {
            if source == ManifestEnvelopeSource::OnlineControl {
                state.in_flight_since = None;
                state.retry_attempts = 0;
            }
            let start = Instant::now();
            let cfg = match load_cfg() {
                Ok(cfg) => cfg,
                Err(err) => {
                    record_error(diag, &err);
                    log::warn!("manifest shadow config error: {err}");
                    return false;
                }
            };
            let (network_key, instance_id) = match resolve_scope(&cfg, state) {
                Ok(pair) => pair,
                Err(err) => {
                    record_error(diag, &err);
                    log::warn!("manifest shadow scope error: {err}");
                    return false;
                }
            };
            let Some(now_ms) = now_ms_fn() else {
                return false;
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
                        "manifest shadow validated source={:?} issuer={} instance={} revision={} issuance={} bytes={} elapsed_us={}",
                        source,
                        staged.manifest.issuer,
                        format_uuid(&staged.manifest.network_instance_id),
                        staged.manifest.revision,
                        staged.manifest.issuance_seq,
                        wire.len(),
                        elapsed_us
                    );

                    // Side-by-side comparison using the exact same alignment
                    // predicate as the cache fast-path (Control pull path only).
                    if source == ManifestEnvelopeSource::OnlineControl {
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
                    }
                    state.latest_staged = Some(staged);
                    true
                }
                Err(err) => {
                    record_error(diag, &err);
                    log::warn!("manifest shadow snapshot rejected (source={:?}): {err}", source);
                    false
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
        let mut state = WorkerState::new();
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
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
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
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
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
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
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
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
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

    #[test]
    fn same_version_switch_from_shadow_to_authority_applies_cached_manifest() {
        use ed25519_dalek::{Signer, SigningKey};

        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-same-ver-auth-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[0x61; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), key.verifying_key());
        let inst = [0x44u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let cfg = PilotEnvConfig {
            issuer: "ctrl-a".into(),
            trusted_keys: trusted,
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(inst),
        };
        let load = || Ok(cfg.clone());
        let now = || Some(now_ms);
        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let authority = Arc::new(RwLock::new(
            crate::control::manifest_authority::ManifestAuthorityState::load_from_path(
                root.join("manifest-authority-state.json"),
            ),
        ));
        let applied_peers = Arc::new(RwLock::new(Vec::<String>::new()));
        let auth_cb = authority.clone();
        let peers_cb = applied_peers.clone();
        let on_verified: Arc<RwLock<Option<VerifiedManifestCallback>>> = Arc::new(RwLock::new(
            Some(Arc::new(move |staged, _source| {
                let plan = auth_cb.write().apply_verified_manifest(
                    staged,
                    "self-1",
                    &[0x11; 32],
                    now_ms,
                );
                let outcome = match plan {
                    crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig {
                        peers,
                        ..
                    } => {
                        *peers_cb.write() = peers.values().map(|p| p.name().to_string()).collect();
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync { .. } => {
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                        floor_persisted,
                        ..
                    } => VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted },
                    crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed {
                        ..
                    }
                    | crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                        VerifiedManifestApplyOutcome::RetryableFailure
                    }
                };
                VerifiedManifestApplyResult::from_outcome(outcome)
            })),
        ));

        let make_wire = |rev: u64, seq: u64, members: Vec<crate::proto::message::ManifestMember>| {
            let net_cfg = ManifestNetworkConfig {
                virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
                virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
                members,
                ..Default::default()
            };
            let manifest = NetworkManifest {
                schema_version: 1,
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                issued_at_unix_ms: now_ms - 1_000,
                expires_at_unix_ms: now_ms + 60_000,
                config_payload: net_cfg.write_to_bytes().unwrap(),
                ..Default::default()
            };
            let payload = manifest.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
            msg.extend_from_slice(DOMAIN);
            msg.extend_from_slice(&payload);
            let env = SignedNetworkManifest {
                alg: "ed25519-manifest-v1".into(),
                key_id: "k1".into(),
                payload,
                signature: key.sign(&msg).to_bytes().to_vec(),
                ..Default::default()
            };
            env.write_to_bytes().unwrap()
        };
        let member = |id: &str, name: &str, ip: Ipv4Addr, b: u8| {
            crate::proto::message::ManifestMember {
                device_id: id.into(),
                name: name.into(),
                virtual_ip: u32::from(ip),
                device_pub_key: vec![b; 32],
                authorized_until_unix_ms: now_ms + 60_000,
                ..Default::default()
            }
        };
        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11);
        let peer_a = member("peer-a", "node-a", Ipv4Addr::new(10, 26, 0, 3), 0x22);
        let rev1_wire = make_wire(1, 1, vec![self_m, peer_a]);

        let mut state = WorkerState::new();
        dispatch_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &on_verified,
            load,
            now,
        );
        // Phase 1A: authority_enabled=false; rev=1, seq=1 is verified & cached.
        let hint_1a = ManifestShadowHint {
            issuer: "ctrl-a".into(),
            network_key: "sales.ms.net".into(),
            network_instance_id: inst.to_vec(),
            revision: 1,
            issuance_seq: 1,
            authority_enabled: false,
            ..Default::default()
        };
        let obs_1a = LegacyObservation {
            self_device_id: "self-1".into(),
            virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: Vec::new(),
            hint: Some(hint_1a),
        };
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: obs_1a },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &on_verified,
            load,
            now,
        );
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &on_verified,
            load,
            now,
        );
        assert!(applied_peers.read().is_empty(), "shadow mode must not apply authoritative peers");

        // Phase 1B: switch to authority mode WITHOUT restarting client and WITHOUT
        // bumping manifest version (still rev=1, seq=1).
        authority.write().activate_for_instance("ctrl-a", &inst).unwrap();
        let hint_1b = ManifestShadowHint {
            issuer: "ctrl-a".into(),
            network_key: "sales.ms.net".into(),
            network_instance_id: inst.to_vec(),
            revision: 1,
            issuance_seq: 1,
            authority_enabled: true,
            ..Default::default()
        };
        let obs_1b = LegacyObservation {
            self_device_id: "self-1".into(),
            virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: Vec::new(),
            hint: Some(hint_1b),
        };
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: obs_1b },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &on_verified,
            load,
            now,
        );
        assert_eq!(
            *applied_peers.read(),
            vec!["node-a".to_string()],
            "same-version 1A->1B switch must apply already-verified cached manifest"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn revocation_floor_persist_failure_restart_with_real_signed_cache_blocks_old_envelope() {
        use ed25519_dalek::{Signer, SigningKey};

        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-restart-rev-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[0x72; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), key.verifying_key());
        let inst = [0x55u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let pin_path = root.join("manifest-authority-state.json");
        let cfg = PilotEnvConfig {
            issuer: "ctrl-a".into(),
            trusted_keys: trusted,
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(inst),
        };
        let load = || Ok(cfg.clone());
        let now = || Some(now_ms);
        let make_wire = |rev: u64, seq: u64, members: Vec<crate::proto::message::ManifestMember>| {
            let net_cfg = ManifestNetworkConfig {
                virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
                virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
                members,
                ..Default::default()
            };
            let manifest = NetworkManifest {
                schema_version: 1,
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                issued_at_unix_ms: now_ms - 1_000,
                expires_at_unix_ms: now_ms + 60_000,
                config_payload: net_cfg.write_to_bytes().unwrap(),
                ..Default::default()
            };
            let payload = manifest.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
            msg.extend_from_slice(DOMAIN);
            msg.extend_from_slice(&payload);
            let env = SignedNetworkManifest {
                alg: "ed25519-manifest-v1".into(),
                key_id: "k1".into(),
                payload,
                signature: key.sign(&msg).to_bytes().to_vec(),
                ..Default::default()
            };
            env.write_to_bytes().unwrap()
        };
        let member = |id: &str, name: &str, ip: Ipv4Addr, b: u8| {
            crate::proto::message::ManifestMember {
                device_id: id.into(),
                name: name.into(),
                virtual_ip: u32::from(ip),
                device_pub_key: vec![b; 32],
                authorized_until_unix_ms: now_ms + 60_000,
                ..Default::default()
            }
        };
        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11);
        let peer_a = member("peer-a", "node-a", Ipv4Addr::new(10, 26, 0, 3), 0x22);
        let rev1_wire = make_wire(1, 1, vec![self_m, peer_a.clone()]);
        let rev3_revoke_wire = make_wire(3, 4, vec![peer_a]);

        let make_obs = |rev: u64, seq: u64| LegacyObservation {
            self_device_id: "self-1".into(),
            virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: Vec::new(),
            hint: Some(ManifestShadowHint {
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                authority_enabled: true,
                ..Default::default()
            }),
        };

        // --- Run 1: apply rev=1, seq=1 (persisted to both shadow cache and pin file) ---
        let diag1 = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let auth1 = Arc::new(RwLock::new(
            crate::control::manifest_authority::ManifestAuthorityState::load_from_path(
                pin_path.clone(),
            ),
        ));
        auth1.write().activate_for_instance("ctrl-a", &inst).unwrap();
        let auth1_cb = auth1.clone();
        let cb1: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(Some(Arc::new(move |staged, _source| {
                let outcome = match auth1_cb
                    .write()
                    .apply_verified_manifest(staged, "self-1", &[0x11; 32], now_ms)
                {
                    crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync { .. } => {
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                        floor_persisted,
                        ..
                    } => VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted },
                    crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                        VerifiedManifestApplyOutcome::RetryableFailure
                    }
                };
                VerifiedManifestApplyResult::from_outcome(outcome)
            }))));
        let mut state1 = WorkerState::new();
        dispatch_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state1,
            "https://ctrl:443",
            "u1",
            &diag1,
            &cb1,
            load,
            now,
        );
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state1,
            "https://ctrl:443",
            "u1",
            &diag1,
            &cb1,
            load,
            now,
        );
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_wire.clone(),
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state1,
            "https://ctrl:443",
            "u1",
            &diag1,
            &cb1,
            load,
            now,
        );
        assert!(!auth1.read().is_self_revoked());
        let old_pin_bytes = std::fs::read(&pin_path).unwrap();

        // Simulate authority pin write failure while signed shadow cache persists rev=3, seq=4.
        std::fs::remove_file(&pin_path).unwrap();
        std::fs::create_dir_all(&pin_path).unwrap();
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev3_revoke_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state1,
            "https://ctrl:443",
            "u1",
            &diag1,
            &cb1,
            load,
            now,
        );
        assert!(auth1.read().is_self_revoked());

        // --- Run 2 (simulated restart): old pin (rev=1, seq=1) on disk,
        //     signed shadow cache holds rev=3, seq=4. Send OLD hint + OLD envelope. ---
        std::fs::remove_dir_all(&pin_path).unwrap();
        std::fs::write(&pin_path, old_pin_bytes).unwrap();
        let diag2 = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let auth2 = Arc::new(RwLock::new(
            crate::control::manifest_authority::ManifestAuthorityState::load_from_path(pin_path),
        ));
        let auth2_cb = auth2.clone();
        let cb2: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(Some(Arc::new(move |staged, _source| {
                let outcome = match auth2_cb
                    .write()
                    .apply_verified_manifest(staged, "self-1", &[0x11; 32], now_ms)
                {
                    crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync { .. } => {
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                        floor_persisted,
                        ..
                    } => VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted },
                    crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                        VerifiedManifestApplyOutcome::RetryableFailure
                    }
                };
                VerifiedManifestApplyResult::from_outcome(outcome)
            }))));
        let mut state2 = WorkerState::new();
        dispatch_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state2,
            "https://ctrl:443",
            "u1",
            &diag2,
            &cb2,
            load,
            now,
        );
        // Old hint (rev=1, seq=1) arrives first -> worker loads & verifies rev=3, seq=4
        // from signed cache and invokes callback automatically.
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state2,
            "https://ctrl:443",
            "u1",
            &diag2,
            &cb2,
            load,
            now,
        );
        assert!(
            auth2.read().is_self_revoked(),
            "worker must restore rev=3 self-revocation from signed cache before accepting old hint"
        );
        // Old valid signed rev=1, seq=1 envelope arrives -> must NOT restore access.
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state2,
            "https://ctrl:443",
            "u1",
            &diag2,
            &cb2,
            load,
            now,
        );
        assert!(auth2.read().is_self_revoked());
        assert_eq!(
            auth2
                .write()
                .overlay_device_list_dynamic(&[], "self-1", now_ms),
            Some(HashMap::new())
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn floor_persist_failure_recovers_on_same_version_retry_after_disk_heals() {
        use ed25519_dalek::{Signer, SigningKey};

        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-retry-heal-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[0x83; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), key.verifying_key());
        let inst = [0x66u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let pin_path = root.join("manifest-authority-state.json");
        let cfg = PilotEnvConfig {
            issuer: "ctrl-a".into(),
            trusted_keys: trusted,
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(inst),
        };
        let load = || Ok(cfg.clone());
        let now = || Some(now_ms);
        let make_wire = |rev: u64, seq: u64, members: Vec<crate::proto::message::ManifestMember>| {
            let net_cfg = ManifestNetworkConfig {
                virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
                virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
                members,
                ..Default::default()
            };
            let manifest = NetworkManifest {
                schema_version: 1,
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                issued_at_unix_ms: now_ms - 1_000,
                expires_at_unix_ms: now_ms + 60_000,
                config_payload: net_cfg.write_to_bytes().unwrap(),
                ..Default::default()
            };
            let payload = manifest.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
            msg.extend_from_slice(DOMAIN);
            msg.extend_from_slice(&payload);
            let env = SignedNetworkManifest {
                alg: "ed25519-manifest-v1".into(),
                key_id: "k1".into(),
                payload,
                signature: key.sign(&msg).to_bytes().to_vec(),
                ..Default::default()
            };
            env.write_to_bytes().unwrap()
        };
        let member = |id: &str, name: &str, ip: Ipv4Addr, b: u8| {
            crate::proto::message::ManifestMember {
                device_id: id.into(),
                name: name.into(),
                virtual_ip: u32::from(ip),
                device_pub_key: vec![b; 32],
                authorized_until_unix_ms: now_ms + 60_000,
                ..Default::default()
            }
        };
        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11);
        let peer_a = member("peer-a", "node-a", Ipv4Addr::new(10, 26, 0, 3), 0x22);
        let peer_b = member("peer-b", "node-b", Ipv4Addr::new(10, 26, 0, 4), 0x33);
        let rev1_wire = make_wire(1, 1, vec![self_m.clone(), peer_a]);
        let rev2_wire = make_wire(2, 2, vec![self_m, peer_b.clone()]);
        let rev3_revoke_wire = make_wire(3, 3, vec![peer_b]);

        let make_obs = |rev: u64, seq: u64| LegacyObservation {
            self_device_id: "self-1".into(),
            virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: Vec::new(),
            hint: Some(ManifestShadowHint {
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                authority_enabled: true,
                ..Default::default()
            }),
        };

        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let auth = Arc::new(RwLock::new(
            crate::control::manifest_authority::ManifestAuthorityState::load_from_path(
                pin_path.clone(),
            ),
        ));
        auth.write().activate_for_instance("ctrl-a", &inst).unwrap();
        let active_peers = Arc::new(RwLock::new(Vec::<String>::new()));
        let auth_cb = auth.clone();
        let peers_cb = active_peers.clone();
        let cb: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(Some(Arc::new(move |staged, _source| {
                let outcome = match auth_cb
                    .write()
                    .apply_verified_manifest(staged, "self-1", &[0x11; 32], now_ms)
                {
                    crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig {
                        peers,
                        ..
                    } => {
                        *peers_cb.write() = peers.values().map(|p| p.name().to_string()).collect();
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync { .. } => {
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed {
                        pruned_peers,
                        ..
                    } => {
                        if let Some(peers) = pruned_peers {
                            *peers_cb.write() =
                                peers.values().map(|p| p.name().to_string()).collect();
                        }
                        VerifiedManifestApplyOutcome::RetryableFailure
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                        floor_persisted,
                        ..
                    } => {
                        peers_cb.write().clear();
                        VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted }
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                        VerifiedManifestApplyOutcome::RetryableFailure
                    }
                };
                VerifiedManifestApplyResult::from_outcome(outcome)
            }))));

        let mut state = WorkerState::new();
        dispatch_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        // 1. Apply rev=1, seq=1 cleanly -> peer-a active, authority_applied_ver = (1, 1).
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(*active_peers.read(), vec!["node-a".to_string()]);
        assert_eq!(state.authority_applied_ver, Some((1, 1)));

        // 2. Break pin persistence -> rev=2, seq=2 arrives (revokes peer-a, adds peer-b).
        //    peer-a is pruned immediately, peer-b is NOT granted, and authority_applied_ver
        //    stays at (1, 1) because callback returned RetryableFailure.
        std::fs::remove_file(&pin_path).unwrap();
        std::fs::create_dir_all(&pin_path).unwrap();
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev2_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert!(active_peers.read().is_empty(), "peer-a must be pruned and peer-b held back");
        assert_eq!(
            state.authority_applied_ver,
            Some((1, 1)),
            "retryable persist failure must NOT advance authority_applied_ver"
        );

        // 3. Disk heals -> same-version hint (rev=2, seq=2) retries callback and succeeds!
        std::fs::remove_dir_all(&pin_path).unwrap();
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(2, 2) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(
            *active_peers.read(),
            vec!["node-b".to_string()],
            "same-version retry after disk heals must apply rev=2, seq=2"
        );
        assert_eq!(state.authority_applied_ver, Some((2, 2)));

        // 4. Break pin persistence again -> rev=3, seq=3 self-revocation blocks immediately
        //    with floor_persisted=false; once disk heals, same-version hint persists floor (3, 3).
        std::fs::remove_file(&pin_path).unwrap();
        std::fs::create_dir_all(&pin_path).unwrap();
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev3_revoke_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert!(auth.read().is_self_revoked());
        assert_eq!(state.authority_applied_ver, Some((2, 2)));

        std::fs::remove_dir_all(&pin_path).unwrap();
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(3, 3) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert!(auth.read().is_self_revoked());
        assert_eq!(state.authority_applied_ver, Some((3, 3)));
        let persisted: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&pin_path).unwrap()).unwrap();
        assert_eq!(persisted["revision_floor"], 3);
        assert_eq!(persisted["issuance_seq_floor"], 3);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn system_config_sync_failure_retries_on_same_version_without_reviving_revoked_peers() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-syscfg-retry-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[0x94; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), key.verifying_key());
        let inst = [0x77u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let pin_path = root.join("manifest-authority-state.json");
        let cfg = PilotEnvConfig {
            issuer: "ctrl-a".into(),
            trusted_keys: trusted,
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(inst),
        };
        let load = || Ok(cfg.clone());
        let now = || Some(now_ms);
        let make_wire = |rev: u64,
                         seq: u64,
                         dns_ip: &str,
                         members: Vec<crate::proto::message::ManifestMember>| {
            let net_cfg = ManifestNetworkConfig {
                virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
                virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
                dns_profile: protobuf::MessageField::some(ProtoDnsProfile {
                    servers: vec![dns_ip.into()],
                    match_domains: vec!["sales.ms.net".into()],
                    peer_name_domain: "sales.ms.net".into(),
                    ..Default::default()
                }),
                members,
                ..Default::default()
            };
            let manifest = NetworkManifest {
                schema_version: 1,
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                issued_at_unix_ms: now_ms - 1_000,
                expires_at_unix_ms: now_ms + 60_000,
                config_payload: net_cfg.write_to_bytes().unwrap(),
                ..Default::default()
            };
            let payload = manifest.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
            msg.extend_from_slice(DOMAIN);
            msg.extend_from_slice(&payload);
            let env = SignedNetworkManifest {
                alg: "ed25519-manifest-v1".into(),
                key_id: "k1".into(),
                payload,
                signature: key.sign(&msg).to_bytes().to_vec(),
                ..Default::default()
            };
            env.write_to_bytes().unwrap()
        };
        let member = |id: &str, name: &str, ip: Ipv4Addr, b: u8| {
            crate::proto::message::ManifestMember {
                device_id: id.into(),
                name: name.into(),
                virtual_ip: u32::from(ip),
                device_pub_key: vec![b; 32],
                authorized_until_unix_ms: now_ms + 60_000,
                ..Default::default()
            }
        };
        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11);
        let peer_a = member("peer-a", "node-a", Ipv4Addr::new(10, 26, 0, 3), 0x22);
        let rev1_wire = make_wire(1, 1, "10.26.0.53", vec![self_m.clone(), peer_a]);
        // rev=2 revokes peer-a AND updates DNS server to 10.26.0.54.
        let rev2_wire = make_wire(2, 2, "10.26.0.54", vec![self_m]);

        let make_obs = |rev: u64, seq: u64| LegacyObservation {
            self_device_id: "self-1".into(),
            virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: Vec::new(),
            hint: Some(ManifestShadowHint {
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                authority_enabled: true,
                ..Default::default()
            }),
        };

        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let auth = Arc::new(RwLock::new(
            crate::control::manifest_authority::ManifestAuthorityState::load_from_path(
                pin_path.clone(),
            ),
        ));
        auth.write().activate_for_instance("ctrl-a", &inst).unwrap();
        let active_peers = Arc::new(RwLock::new(Vec::<String>::new()));
        let in_mem_dns = Arc::new(RwLock::new(String::new()));
        let synced_dns = Arc::new(RwLock::new(String::new()));
        let fail_syscfg = Arc::new(AtomicBool::new(false));
        let syscfg_attempts = Arc::new(AtomicUsize::new(0));

        let auth_cb = auth.clone();
        let peers_cb = active_peers.clone();
        let in_mem_dns_cb = in_mem_dns.clone();
        let synced_dns_cb = synced_dns.clone();
        let fail_cb = fail_syscfg.clone();
        let attempts_cb = syscfg_attempts.clone();
        let cb: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(Some(Arc::new(move |staged, _source| {
                let plan = auth_cb
                    .write()
                    .apply_verified_manifest(staged, "self-1", &[0x11; 32], now_ms);
                let run_syscfg = |dns_profile: Option<DnsProfile>, force_sync: bool| {
                    let next_dns = dns_profile
                        .and_then(|p| p.servers.into_iter().next())
                        .unwrap_or_default();
                    let changed = *in_mem_dns_cb.read() != next_dns;
                    *in_mem_dns_cb.write() = next_dns.clone();
                    if changed || force_sync {
                        attempts_cb.fetch_add(1, Ordering::SeqCst);
                        if fail_cb.load(Ordering::SeqCst) {
                            auth_cb
                                .write()
                                .mark_system_config_sync_result(Err("tun/dns sync failed".into()));
                            return VerifiedManifestApplyOutcome::RetryableFailure;
                        }
                        *synced_dns_cb.write() = next_dns;
                    }
                    auth_cb.write().mark_system_config_sync_result(Ok(()));
                    VerifiedManifestApplyOutcome::Applied
                };
                let outcome = match plan {
                    crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig {
                        peers,
                        dns_profile,
                        force_system_config_sync,
                        ..
                    } => {
                        *peers_cb.write() = peers.values().map(|p| p.name().to_string()).collect();
                        run_syscfg(dns_profile, force_system_config_sync)
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync {
                        dns_profile,
                        ..
                    } => run_syscfg(dns_profile, true),
                    crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal { .. } => {
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                        floor_persisted,
                        ..
                    } => VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted },
                    crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed {
                        ..
                    }
                    | crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                        VerifiedManifestApplyOutcome::RetryableFailure
                    }
                };
                VerifiedManifestApplyResult::from_outcome(outcome)
            }))));

        let mut state = WorkerState::new();
        dispatch_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        // 1. Apply rev=1, seq=1 cleanly -> peer-a active, DNS=10.26.0.53 synced.
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(*active_peers.read(), vec!["node-a".to_string()]);
        assert_eq!(*synced_dns.read(), "10.26.0.53");
        assert_eq!(state.authority_applied_ver, Some((1, 1)));

        // 2. Inject TUN/DNS sync failure while rev=2, seq=2 revokes peer-a and updates DNS.
        //    Revocation and floor (2, 2) MUST commit, peer-a MUST be removed immediately,
        //    in-memory DNS updated, while system_config_sync_pending=true and
        //    authority_applied_ver stays at (1, 1) so same-version retry runs!
        fail_syscfg.store(true, Ordering::SeqCst);
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev2_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert!(active_peers.read().is_empty(), "peer-a must be removed immediately");
        assert_eq!(*in_mem_dns.read(), "10.26.0.54");
        assert_eq!(*synced_dns.read(), "10.26.0.53", "system DNS sync failed");
        assert!(auth.read().is_system_config_sync_pending());
        assert_eq!(
            state.authority_applied_ver,
            Some((1, 1)),
            "failed system config sync must NOT mark version (2, 2) fully applied"
        );
        // Verify floor (2, 2) IS already persisted on disk despite system config failure.
        let persisted: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&pin_path).unwrap()).unwrap();
        assert_eq!(persisted["revision_floor"], 2);
        assert_eq!(persisted["issuance_seq_floor"], 2);

        // 3. TUN/DNS heals -> same-version hint (2, 2) triggers RetrySystemConfigSync
        //    even though in-memory DNS already equals 10.26.0.54! Revoked peer-a stays gone.
        fail_syscfg.store(false, Ordering::SeqCst);
        let stale_dl_peer_a = DeviceInfo {
            name: "node-a".into(),
            virtual_ip: u32::from(Ipv4Addr::new(10, 26, 0, 3)),
            device_status: 0,
            device_id: "peer-a".into(),
            device_pub_key: vec![0x22; 32],
            ..Default::default()
        };
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(2, 2) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(*synced_dns.read(), "10.26.0.54", "same-version retry must sync TUN/DNS");
        assert!(!auth.read().is_system_config_sync_pending());
        assert!(auth.read().system_config_degraded().is_none());
        assert_eq!(state.authority_applied_ver, Some((2, 2)));
        assert_eq!(syscfg_attempts.load(Ordering::SeqCst), 3);
        assert!(
            auth.write()
                .overlay_device_list_dynamic(&[stale_dl_peer_a], "self-1", now_ms)
                .unwrap()
                .is_empty(),
            "revoked peer-a must NOT be re-enabled during or after system config retry"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pure_renewal_retries_pending_system_config_sync() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::sync::atomic::{AtomicBool, Ordering};

        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-renew-syscfg-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[0xa5; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), key.verifying_key());
        let inst = [0x88u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let pin_path = root.join("manifest-authority-state.json");
        let cfg = PilotEnvConfig {
            issuer: "ctrl-a".into(),
            trusted_keys: trusted,
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(inst),
        };
        let load = || Ok(cfg.clone());
        let now = || Some(now_ms);

        let member = |id: &str, name: &str, ip: Ipv4Addr, b: u8| {
            crate::proto::message::ManifestMember {
                device_id: id.into(),
                name: name.into(),
                virtual_ip: u32::from(ip),
                device_pub_key: vec![b; 32],
                authorized_until_unix_ms: now_ms + 60_000,
                ..Default::default()
            }
        };
        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11);
        let net_cfg_v1 = ManifestNetworkConfig {
            virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
            virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
            dns_profile: protobuf::MessageField::some(ProtoDnsProfile {
                servers: vec!["10.26.0.53".into()],
                match_domains: vec!["sales.ms.net".into()],
                peer_name_domain: "sales.ms.net".into(),
                ..Default::default()
            }),
            members: vec![self_m],
            ..Default::default()
        };
        let payload_v1 = net_cfg_v1.write_to_bytes().unwrap();
        let make_wire = |rev: u64, seq: u64| {
            let manifest = NetworkManifest {
                schema_version: 1,
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                issued_at_unix_ms: now_ms - 1_000,
                expires_at_unix_ms: now_ms + 60_000,
                config_payload: payload_v1.clone(),
                ..Default::default()
            };
            let payload = manifest.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
            msg.extend_from_slice(DOMAIN);
            msg.extend_from_slice(&payload);
            SignedNetworkManifest {
                alg: "ed25519-manifest-v1".into(),
                key_id: "k1".into(),
                payload,
                signature: key.sign(&msg).to_bytes().to_vec(),
                ..Default::default()
            }
            .write_to_bytes()
            .unwrap()
        };
        let rev1_seq1_wire = make_wire(1, 1);
        let rev1_seq2_renew_wire = make_wire(1, 2);
        let rev1_seq3_renew_wire = make_wire(1, 3);

        let make_obs = |rev: u64, seq: u64| LegacyObservation {
            self_device_id: "self-1".into(),
            virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: Vec::new(),
            hint: Some(ManifestShadowHint {
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                authority_enabled: true,
                ..Default::default()
            }),
        };

        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let auth = Arc::new(RwLock::new(
            crate::control::manifest_authority::ManifestAuthorityState::load_from_path(pin_path),
        ));
        auth.write().activate_for_instance("ctrl-a", &inst).unwrap();
        let in_mem_dns = Arc::new(RwLock::new(String::new()));
        let synced_dns = Arc::new(RwLock::new(String::new()));
        let fail_syscfg = Arc::new(AtomicBool::new(true));

        let auth_cb = auth.clone();
        let in_mem_dns_cb = in_mem_dns.clone();
        let synced_dns_cb = synced_dns.clone();
        let fail_cb = fail_syscfg.clone();
        let cb: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(Some(Arc::new(move |staged, _source| {
                let plan = auth_cb
                    .write()
                    .apply_verified_manifest(staged, "self-1", &[0x11; 32], now_ms);
                let run_syscfg = |dns_profile: Option<DnsProfile>, force_sync: bool| {
                    let next_dns = dns_profile
                        .and_then(|p| p.servers.into_iter().next())
                        .unwrap_or_default();
                    let changed = *in_mem_dns_cb.read() != next_dns;
                    *in_mem_dns_cb.write() = next_dns.clone();
                    if changed || force_sync {
                        if fail_cb.load(Ordering::SeqCst) {
                            auth_cb
                                .write()
                                .mark_system_config_sync_result(Err("tun/dns busy".into()));
                            return VerifiedManifestApplyOutcome::RetryableFailure;
                        }
                        *synced_dns_cb.write() = next_dns;
                    }
                    auth_cb.write().mark_system_config_sync_result(Ok(()));
                    VerifiedManifestApplyOutcome::Applied
                };
                let outcome = match plan {
                    crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig {
                        dns_profile,
                        force_system_config_sync,
                        ..
                    } => run_syscfg(dns_profile, force_system_config_sync),
                    crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync {
                        dns_profile,
                        ..
                    } => run_syscfg(dns_profile, true),
                    crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal { .. } => {
                        VerifiedManifestApplyOutcome::Applied
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                        floor_persisted,
                        ..
                    } => VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted },
                    crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed {
                        ..
                    }
                    | crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                        VerifiedManifestApplyOutcome::RetryableFailure
                    }
                };
                VerifiedManifestApplyResult::from_outcome(outcome)
            }))));

        let mut state = WorkerState::new();
        dispatch_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );

        // 1. Initial rev=1, seq=1 arrives while TUN/DNS sync fails.
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_seq1_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert!(auth.read().is_system_config_sync_pending());
        assert!(auth.read().system_config_degraded().is_some());
        assert_eq!(state.authority_applied_ver, None);

        // 2. Pure renewal (rev=1, seq=2) arrives while TUN/DNS STILL fails:
        //    renewal is accepted (floor advances to seq=2), but system config error
        //    must NOT be cleared and authority_applied_ver must NOT mark (1, 2) done!
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_seq2_renew_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert!(auth.read().is_system_config_sync_pending());
        assert!(auth.read().system_config_degraded().is_some());
        assert_eq!(synced_dns.read().as_str(), "");
        assert_eq!(state.authority_applied_ver, None);

        // 3. TUN/DNS heals -> pure renewal (rev=1, seq=3) retries and completes sync!
        fail_syscfg.store(false, Ordering::SeqCst);
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_seq3_renew_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(synced_dns.read().as_str(), "10.26.0.53");
        assert!(!auth.read().is_system_config_sync_pending());
        assert!(auth.read().system_config_degraded().is_none());
        assert_eq!(state.authority_applied_ver, Some((1, 3)));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn peer_catchup_rehandshake_waits_for_delayed_apply_and_skips_on_failure() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-catchup-rehandshake-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[0xb7; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), key.verifying_key());
        let inst = [0x91u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let cfg = PilotEnvConfig {
            issuer: "ctrl-a".into(),
            trusted_keys: trusted,
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(inst),
        };
        let member = |id: &str, name: &str, ip: Ipv4Addr, b: u8| {
            crate::proto::message::ManifestMember {
                device_id: id.into(),
                name: name.into(),
                virtual_ip: u32::from(ip),
                device_pub_key: vec![b; 32],
                authorized_until_unix_ms: now_ms + 60_000,
                ..Default::default()
            }
        };
        let make_wire = |rev: u64, seq: u64, members: Vec<crate::proto::message::ManifestMember>| {
            let net_cfg = ManifestNetworkConfig {
                virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
                virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
                members,
                ..Default::default()
            };
            let manifest = NetworkManifest {
                schema_version: 1,
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                issued_at_unix_ms: now_ms - 1_000,
                expires_at_unix_ms: now_ms + 60_000,
                config_payload: net_cfg.write_to_bytes().unwrap(),
                ..Default::default()
            };
            let payload = manifest.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
            msg.extend_from_slice(DOMAIN);
            msg.extend_from_slice(&payload);
            SignedNetworkManifest {
                alg: "ed25519-manifest-v1".into(),
                key_id: "k1".into(),
                payload,
                signature: key.sign(&msg).to_bytes().to_vec(),
                ..Default::default()
            }
            .write_to_bytes()
            .unwrap()
        };

        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11);
        let peer_new = member("peer-new", "node-new", Ipv4Addr::new(10, 26, 0, 3), 0x22);
        let rev2_wire = make_wire(2, 2, vec![self_m.clone(), peer_new]);
        let rev3_wire = make_wire(3, 3, vec![self_m]);

        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let applied_rev = Arc::new(AtomicUsize::new(1));
        let last_seen_source = Arc::new(RwLock::new(None::<ManifestEnvelopeSource>));
        let fail_apply = Arc::new(AtomicBool::new(false));
        let (apply_entered_tx, apply_entered_rx) = mpsc::channel::<u64>();
        let (apply_release_tx, apply_release_rx) = mpsc::channel::<()>();
        let apply_release_rx = Arc::new(parking_lot::Mutex::new(apply_release_rx));

        let applied_rev_cb = applied_rev.clone();
        let last_source_cb = last_seen_source.clone();
        let fail_apply_cb = fail_apply.clone();
        let release_cb = apply_release_rx.clone();
        let on_verified: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(Some(Arc::new(move |staged, source| {
                *last_source_cb.write() = Some(source);
                let _ = apply_entered_tx.send(staged.manifest.revision);
                // Artificially hold apply open until the test releases it.
                let _ = release_cb.lock().recv();
                if fail_apply_cb.load(Ordering::SeqCst) {
                    return VerifiedManifestApplyResult::from_outcome(
                        VerifiedManifestApplyOutcome::RetryableFailure,
                    );
                }
                applied_rev_cb.store(staged.manifest.revision as usize, Ordering::SeqCst);
                VerifiedManifestApplyResult::from_outcome(VerifiedManifestApplyOutcome::Applied)
            }))));

        // Run a real async worker thread to exercise queuing and delayed apply.
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<ShadowCommand>(16);
        let worker_diag = diag.clone();
        let worker_cb = on_verified.clone();
        let worker_cfg = cfg.clone();
        let worker = thread::spawn(move || {
            let mut state = WorkerState::new();
            while let Ok(cmd) = cmd_rx.recv() {
                dispatch_shadow_command(
                    cmd,
                    &mut state,
                    "https://ctrl:443",
                    "u1",
                    &worker_diag,
                    &worker_cb,
                    || Ok(worker_cfg.clone()),
                    || Some(now_ms),
                );
            }
        });

        let rehandshake_count = Arc::new(AtomicUsize::new(0));
        let rev_seen_at_rehandshake = Arc::new(AtomicUsize::new(0));

        // 1. Submit valid PeerCatchup rev=2 while apply is artificially delayed (>250ms).
        let (done_tx, done_rx) = mpsc::channel::<VerifiedManifestApplyOutcome>();
        let rh_cnt = rehandshake_count.clone();
        let rh_rev = rev_seen_at_rehandshake.clone();
        let app_rev = applied_rev.clone();
        cmd_tx
            .send(ShadowCommand::EnvelopeReceived {
                wire: rev2_wire,
                source: ManifestEnvelopeSource::PeerCatchup,
                on_complete: Some(Box::new(move |outcome| {
                    if outcome == VerifiedManifestApplyOutcome::Applied {
                        rh_rev.store(app_rev.load(Ordering::SeqCst), Ordering::SeqCst);
                        rh_cnt.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = done_tx.send(outcome);
                })),
            })
            .unwrap();

        // Wait until worker actually enters apply callback for rev=2.
        assert_eq!(
            apply_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            2
        );
        // Hold apply for 250ms (well past the legacy 150ms sleep) and assert NO re-handshake yet!
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            rehandshake_count.load(Ordering::SeqCst),
            0,
            "re-handshake must NOT start while manifest apply is still in progress"
        );
        assert!(done_rx.try_recv().is_err());

        // Release apply -> re-handshake fires strictly AFTER apply and observes rev=2!
        apply_release_tx.send(()).unwrap();
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            VerifiedManifestApplyOutcome::Applied
        );
        assert_eq!(rehandshake_count.load(Ordering::SeqCst), 1);
        assert_eq!(rev_seen_at_rehandshake.load(Ordering::SeqCst), 2);
        assert_eq!(*last_seen_source.read(), Some(ManifestEnvelopeSource::PeerCatchup));

        // 2. Submit corrupted/invalid envelope -> verification fails -> NO re-handshake!
        let (bad_done_tx, bad_done_rx) = mpsc::channel::<VerifiedManifestApplyOutcome>();
        let rh_cnt = rehandshake_count.clone();
        cmd_tx
            .send(ShadowCommand::EnvelopeReceived {
                wire: b"not-a-valid-signed-manifest".to_vec(),
                source: ManifestEnvelopeSource::PeerCatchup,
                on_complete: Some(Box::new(move |outcome| {
                    if outcome == VerifiedManifestApplyOutcome::Applied {
                        rh_cnt.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = bad_done_tx.send(outcome);
                })),
            })
            .unwrap();
        assert_eq!(
            bad_done_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            VerifiedManifestApplyOutcome::RetryableFailure
        );
        assert_eq!(
            rehandshake_count.load(Ordering::SeqCst),
            1,
            "invalid envelope must NOT trigger re-handshake"
        );

        // 3. Submit valid rev=3 when apply returns RetryableFailure -> NO re-handshake!
        fail_apply.store(true, Ordering::SeqCst);
        let (fail_done_tx, fail_done_rx) = mpsc::channel::<VerifiedManifestApplyOutcome>();
        let rh_cnt = rehandshake_count.clone();
        cmd_tx
            .send(ShadowCommand::EnvelopeReceived {
                wire: rev3_wire,
                source: ManifestEnvelopeSource::PeerCatchup,
                on_complete: Some(Box::new(move |outcome| {
                    if outcome == VerifiedManifestApplyOutcome::Applied {
                        rh_cnt.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = fail_done_tx.send(outcome);
                })),
            })
            .unwrap();
        assert_eq!(
            apply_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            3
        );
        apply_release_tx.send(()).unwrap();
        assert_eq!(
            fail_done_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            VerifiedManifestApplyOutcome::RetryableFailure
        );
        assert_eq!(
            rehandshake_count.load(Ordering::SeqCst),
            1,
            "failed apply must NOT trigger re-handshake"
        );

        drop(cmd_tx);
        worker.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn trusted_time_reconcile_write_failure_retries_on_same_version_without_restart() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let root = std::env::temp_dir().join(format!(
            "sdl-shadow-tt-reconcile-retry-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[0xc9; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), key.verifying_key());
        let inst = [0xa2u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let pin_path = root.join("manifest-authority-state.json");
        let tt_path = root.join("trusted-time.json");

        // Create a directory at trusted-time.json so loading marks it corrupted
        // AND atomic rename fails (EISDIR) until the directory is removed.
        std::fs::create_dir_all(&tt_path).unwrap();

        let cfg = PilotEnvConfig {
            issuer: "ctrl-a".into(),
            trusted_keys: trusted,
            cache_dir: Some(root.clone()),
            fixed_cache_file: None,
            pinned_network_key: Some("sales.ms.net".into()),
            pinned_instance_id: Some(inst),
        };
        let load = || Ok(cfg.clone());
        let now = || Some(now_ms);

        let member = |id: &str, name: &str, ip: Ipv4Addr, b: u8| {
            crate::proto::message::ManifestMember {
                device_id: id.into(),
                name: name.into(),
                virtual_ip: u32::from(ip),
                device_pub_key: vec![b; 32],
                authorized_until_unix_ms: now_ms + 60_000,
                ..Default::default()
            }
        };
        let make_wire = |rev: u64, seq: u64, members: Vec<crate::proto::message::ManifestMember>| {
            let net_cfg = ManifestNetworkConfig {
                virtual_gateway: u32::from(Ipv4Addr::new(10, 26, 0, 1)),
                virtual_netmask: u32::from(Ipv4Addr::new(255, 255, 255, 0)),
                members,
                ..Default::default()
            };
            let manifest = NetworkManifest {
                schema_version: 1,
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                issued_at_unix_ms: now_ms - 1_000,
                expires_at_unix_ms: now_ms + 60_000,
                config_payload: net_cfg.write_to_bytes().unwrap(),
                ..Default::default()
            };
            let payload = manifest.write_to_bytes().unwrap();
            let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
            msg.extend_from_slice(DOMAIN);
            msg.extend_from_slice(&payload);
            SignedNetworkManifest {
                alg: "ed25519-manifest-v1".into(),
                key_id: "k1".into(),
                payload,
                signature: key.sign(&msg).to_bytes().to_vec(),
                ..Default::default()
            }
            .write_to_bytes()
            .unwrap()
        };

        let self_m = member("self-1", "node-self", Ipv4Addr::new(10, 26, 0, 2), 0x11);
        let peer_a = member("peer-a", "node-a", Ipv4Addr::new(10, 26, 0, 3), 0x22);
        let rev1_wire = make_wire(1, 1, vec![self_m.clone(), peer_a.clone()]);
        let rev2_wire = make_wire(2, 2, vec![self_m, peer_a]);

        let make_obs = |rev: u64, seq: u64| LegacyObservation {
            self_device_id: "self-1".into(),
            virtual_ip: Ipv4Addr::new(10, 26, 0, 2),
            virtual_gateway: Ipv4Addr::new(10, 26, 0, 1),
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            dns_profile: None,
            check_network_fields: true,
            peers: Vec::new(),
            hint: Some(ManifestShadowHint {
                issuer: "ctrl-a".into(),
                network_key: "sales.ms.net".into(),
                network_instance_id: inst.to_vec(),
                revision: rev,
                issuance_seq: seq,
                authority_enabled: true,
                ..Default::default()
            }),
        };

        let diag = Arc::new(RwLock::new(ManifestShadowDiagnostics {
            enabled: true,
            ..Default::default()
        }));
        let auth = Arc::new(RwLock::new(
            crate::control::manifest_authority::ManifestAuthorityState::load_from_path(pin_path),
        ));
        auth.write().activate_for_instance("ctrl-a", &inst).unwrap();
        let trusted_time = Arc::new(
            crate::control::trusted_time::TrustedTimeState::load_from_path(tt_path.clone()),
        );
        assert!(trusted_time.is_persisted_state_corrupted());
        assert!(trusted_time.is_clock_untrusted());

        let control_online = Arc::new(AtomicBool::new(true));
        let callback_calls = Arc::new(AtomicUsize::new(0));

        let auth_cb = auth.clone();
        let tt_cb = trusted_time.clone();
        let online_cb = control_online.clone();
        let calls_cb = callback_calls.clone();
        let cb: Arc<RwLock<Option<VerifiedManifestCallback>>> =
            Arc::new(RwLock::new(Some(Arc::new(move |staged, source| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                let try_reconcile = || -> bool {
                    if source == ManifestEnvelopeSource::OnlineControl
                        && online_cb.load(Ordering::SeqCst)
                    {
                        tt_cb
                            .reconcile_from_online_control(
                                staged.manifest.issued_at_unix_ms,
                                now_ms,
                            )
                            .floor_reconciled
                    } else {
                        tt_cb.advance(staged.manifest.issued_at_unix_ms, false);
                        false
                    }
                };
                let plan = auth_cb
                    .write()
                    .apply_verified_manifest(staged, "self-1", &[0x11; 32], now_ms);
                match plan {
                    crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal { .. }
                    | crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync { .. } => {
                        VerifiedManifestApplyResult::new(
                            VerifiedManifestApplyOutcome::Applied,
                            try_reconcile(),
                        )
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                        if let Some(outcome) = auth_cb.read().matches_accepted_manifest(staged) {
                            let reconciled = if source == ManifestEnvelopeSource::OnlineControl
                                && online_cb.load(Ordering::SeqCst)
                            {
                                try_reconcile()
                            } else {
                                false
                            };
                            VerifiedManifestApplyResult::new(outcome, reconciled)
                        } else {
                            VerifiedManifestApplyResult::new(
                                VerifiedManifestApplyOutcome::RetryableFailure,
                                false,
                            )
                        }
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                        floor_persisted,
                        ..
                    } => {
                        let reconciled = if floor_persisted {
                            try_reconcile()
                        } else {
                            false
                        };
                        VerifiedManifestApplyResult::new(
                            VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted },
                            reconciled,
                        )
                    }
                    crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed { .. } => {
                        VerifiedManifestApplyResult::new(
                            VerifiedManifestApplyOutcome::RetryableFailure,
                            false,
                        )
                    }
                }
            }))));

        let mut state = WorkerState::new();
        dispatch_shadow_command(
            ShadowCommand::SessionCapabilities { negotiated: true },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );

        // 1. First delivery of (rev=1, seq=1) from OnlineControl while trusted-time.json
        //    write fails (directory blocks rename): manifest applies, but trusted-time
        //    reconciliation fails -> authority_trusted_time_reconciled_ver stays None!
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev1_wire.clone(),
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(state.authority_applied_ver, Some((1, 1)));
        assert_eq!(
            state.authority_trusted_time_reconciled_ver, None,
            "failed trusted-time disk write must NOT mark version as reconciled"
        );
        assert!(trusted_time.is_persisted_state_corrupted());
        assert!(trusted_time.is_clock_untrusted());
        assert_eq!(callback_calls.load(Ordering::SeqCst), 1);

        // 2. Disk recovers -> resend the EXACT SAME version (rev=1, seq=1) via hint/envelope
        //    without restarting -> worker retries callback, writes trusted-time.json, and
        //    clears corrupted & clock_untrusted!
        std::fs::remove_dir_all(&tt_path).unwrap();
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(state.authority_applied_ver, Some((1, 1)));
        assert_eq!(state.authority_trusted_time_reconciled_ver, Some((1, 1)));
        assert!(
            !trusted_time.is_persisted_state_corrupted(),
            "same-version retry after disk recovery must clear corrupted flag without restart"
        );
        assert!(!trusted_time.is_clock_untrusted());
        assert_eq!(callback_calls.load(Ordering::SeqCst), 2);

        // 3. Another same-version hint once both manifest & trusted-time succeeded is deduped.
        dispatch_shadow_command(
            ShadowCommand::ObserveLegacy { obs: make_obs(1, 1) },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(callback_calls.load(Ordering::SeqCst), 2);

        // 4. Control disconnects right before apply of rev=2 runs -> manifest applies,
        //    trusted_time_reconciled=false -> when Control reconnects and resends rev=2,
        //    worker retries and marks rev=2 reconciled!
        control_online.store(false, Ordering::SeqCst);
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev2_wire.clone(),
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(state.authority_applied_ver, Some((2, 2)));
        assert_eq!(
            state.authority_trusted_time_reconciled_ver,
            Some((1, 1)),
            "offline Control during apply must NOT mark rev=2 as trusted-time reconciled"
        );
        assert_eq!(callback_calls.load(Ordering::SeqCst), 3);

        control_online.store(true, Ordering::SeqCst);
        dispatch_shadow_command(
            ShadowCommand::EnvelopeReceived {
                wire: rev2_wire,
                source: ManifestEnvelopeSource::OnlineControl,
                on_complete: None,
            },
            &mut state,
            "https://ctrl:443",
            "u1",
            &diag,
            &cb,
            load,
            now,
        );
        assert_eq!(state.authority_trusted_time_reconciled_ver, Some((2, 2)));
        assert_eq!(callback_calls.load(Ordering::SeqCst), 4);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_future_skew_tolerance_5m_and_strict_expiry() {
        let signing = SigningKey::from_bytes(&[0x77u8; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("k1".to_string(), signing.verifying_key());
        let inst = [0x22u8; 16];
        let now_ms = 1_760_000_000_000i64;

        let mut cfg = ManifestNetworkConfig::new();
        cfg.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
        cfg.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
        let mut member = crate::proto::message::ManifestMember::new();
        member.device_id = "dev-1".into();
        member.name = "n1".into();
        member.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 2));
        member.device_pub_key = signing.verifying_key().to_bytes().to_vec();
        member.authorized_until_unix_ms = now_ms + 86_400_000;
        cfg.members.push(member);
        let cfg_bytes = cfg.write_to_bytes().unwrap();

        let make_wire = |issued_at: i64, expires_at: i64| {
            let mut m = NetworkManifest::new();
            m.schema_version = 1;
            m.issuer = "ctrl-skew".into();
            m.network_key = "g.ms.net".into();
            m.network_instance_id = inst.to_vec();
            m.revision = 1;
            m.issuance_seq = 1;
            m.issued_at_unix_ms = issued_at;
            m.expires_at_unix_ms = expires_at;
            m.config_payload = cfg_bytes.clone();
            sign_manifest_wire(&signing, "k1", &m)
        };

        let scope = ShadowScope {
            issuer: "ctrl-skew",
            network_key: "g.ms.net",
            instance_id: &inst,
            now_ms,
        };

        // 1. Fresh manifest issued 3 minutes ahead of a 3m-slow offline clock -> ACCEPTED.
        let wire_3m = make_wire(now_ms + 3 * 60_000, now_ms + 7 * 86_400_000);
        assert!(stage_shadow_manifest(&wire_3m, &trusted, &scope, None).is_ok());

        // 2. Manifest issued exactly 5 minutes ahead -> ACCEPTED.
        let wire_5m = make_wire(now_ms + 5 * 60_000, now_ms + 7 * 86_400_000);
        assert!(stage_shadow_manifest(&wire_5m, &trusted, &scope, None).is_ok());

        // 3. Manifest issued 6 minutes ahead (> 5m tolerance) -> REJECTED as NotYetValid.
        let wire_6m = make_wire(now_ms + 6 * 60_000, now_ms + 7 * 86_400_000);
        let err = stage_shadow_manifest(&wire_6m, &trusted, &scope, None).unwrap_err();
        assert_eq!(err.kind, ShadowVerifyErrorKind::NotYetValid);

        // 4. Hard expiry keeps 0-second tolerance (`expires_at == now_ms`) -> REJECTED as Expired.
        let wire_exp = make_wire(now_ms - 60_000, now_ms);
        let err_exp = stage_shadow_manifest(&wire_exp, &trusted, &scope, None).unwrap_err();
        assert_eq!(err_exp.kind, ShadowVerifyErrorKind::Expired);
    }

    #[test]
    fn persisted_trust_roots_tofu_rotation_and_issuer_mismatch_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-trust-roots-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let k1 = SigningKey::from_bytes(&[0x31u8; 32]).verifying_key();
        let k2 = SigningKey::from_bytes(&[0x32u8; 32]).verifying_key();
        let origin = "https://control.middlescale.net/control";

        // 1. Initial TOFU pin persists cleanly.
        let mut keys_v1 = BTreeMap::new();
        keys_v1.insert("man-k1".to_string(), k1);
        let root_v1 = PinnedManifestTrustRoot {
            issuer: "control.middlescale.net".into(),
            trusted_keys: keys_v1,
        };
        assert!(save_persisted_trust_root(&dir, origin, &root_v1).unwrap());
        // Idempotent re-save reports no change.
        assert!(!save_persisted_trust_root(&dir, origin, &root_v1).unwrap());

        let loaded = load_persisted_trust_root(&dir, origin)
            .unwrap()
            .expect("pinned trust root must reload for cold start");
        assert_eq!(loaded.issuer, "control.middlescale.net");
        assert_eq!(loaded.trusted_keys.get("man-k1").unwrap().as_bytes(), k1.as_bytes());

        // 2. Same-issuer key rotation updates the pinned key set cleanly.
        let mut keys_v2 = BTreeMap::new();
        keys_v2.insert("man-k1".to_string(), k1);
        keys_v2.insert("man-k2".to_string(), k2);
        let root_v2 = PinnedManifestTrustRoot {
            issuer: "control.middlescale.net".into(),
            trusted_keys: keys_v2,
        };
        assert!(save_persisted_trust_root(&dir, origin, &root_v2).unwrap());
        let loaded_v2 = load_persisted_trust_root(&dir, origin).unwrap().unwrap();
        assert_eq!(loaded_v2.trusted_keys.len(), 2);
        assert_eq!(loaded_v2.trusted_keys.get("man-k2").unwrap().as_bytes(), k2.as_bytes());

        // 3. Different issuer for the same origin MUST fail closed (ScopeMismatch) and preserve pin.
        let mut evil_keys = BTreeMap::new();
        evil_keys.insert("evil-k1".to_string(), k2);
        let evil_root = PinnedManifestTrustRoot {
            issuer: "evil.example.net".into(),
            trusted_keys: evil_keys,
        };
        let err = save_persisted_trust_root(&dir, origin, &evil_root).unwrap_err();
        assert_eq!(err.kind, ShadowVerifyErrorKind::ScopeMismatch);
        let still_pinned = load_persisted_trust_root(&dir, origin).unwrap().unwrap();
        assert_eq!(still_pinned.issuer, "control.middlescale.net");
        assert_eq!(still_pinned.trusted_keys.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
