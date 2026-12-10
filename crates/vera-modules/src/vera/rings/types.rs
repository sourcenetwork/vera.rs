#![allow(missing_docs)]

#[cfg(feature = "runtime")]
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
#[cfg(feature = "runtime")]
use sha2::{Digest as _, Sha256};

#[cfg(feature = "runtime")]
use super::{Result, invalid};

pub const MAX_RING_REQUEST_BYTES: usize = 48 * 1024;
pub const MAX_RING_RECORD_BYTES: usize = 128 * 1024;
pub const MAX_RING_MEMBERS: usize = 256;
/// Mirrors `vera`/x/orbis's `MaxPreShareEndpoints` (Cosmos side) so a value
/// accepted by one backend is accepted by the other.
pub const MAX_PRE_SHARE_ENDPOINTS: usize = 8;
/// Mirrors `vera`/x/orbis's `MaxPreShareEndpointLen` (Cosmos side).
pub const MAX_PRE_SHARE_ENDPOINT_LEN: usize = 256;

/// Creation parameters retained independently of subsequent ring state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "runtime", derive(BorshSerialize, BorshDeserialize))]
#[serde(deny_unknown_fields)]
pub struct RingConfig {
    pub policy_id: String,
    pub peer_node_keys: Vec<String>,
    pub threshold: u32,
    pub pss_interval: u64,
    pub current_version: u64,
    pub requires_pet: bool,
    pub nonce: [u8; 32],
    /// None permanently disables relays; Some allows a bounded canonical set.
    pub trusted_auth_relay_dids: Option<Vec<String>>,
    /// DefraDB storage targets for PRE reencryption shares, as of ring
    /// creation. Empty keeps the direct-response PRE path unchanged. This is
    /// the creation-time value baked into [`RingConfig::id`]'s hash; the
    /// live, current value lives in `RingSettings::pre_share_endpoints` and
    /// is mutable post-creation via `RingUpdate::SetPreShareEndpoints`, same
    /// as `pss_interval`.
    pub pre_share_endpoints: Vec<String>,
    pub reporting: ReportingConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "runtime", derive(BorshSerialize, BorshDeserialize))]
#[serde(deny_unknown_fields)]
pub struct ReportingConfig {
    pub node_offline_demerits: u64,
    pub invalid_crypto_response_demerits: u64,
    pub unauthorized_request_demerits: u64,
    pub reset_interval_seconds: u64,
    pub kick_threshold: u64,
    pub backup_node_keys: Vec<String>,
}

impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            node_offline_demerits: 1,
            invalid_crypto_response_demerits: 1,
            unauthorized_request_demerits: 1,
            reset_interval_seconds: 86400,
            kick_threshold: 3,
            backup_node_keys: Vec::new(),
        }
    }
}

#[cfg(feature = "runtime")]
impl RingConfig {
    pub fn validate(&self) -> Result<()> {
        if self.policy_id.len() != 64
            || hex::decode(&self.policy_id).is_err()
            || self.policy_id.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err(invalid("invalid ring policy identifier"));
        }
        validate_service(
            &self.peer_node_keys,
            self.threshold,
            self.pss_interval,
            &self.reporting,
            self.trusted_auth_relay_dids.as_deref(),
        )?;
        validate_pre_share_endpoints(&self.pre_share_endpoints)
    }

    /// Bind the immutable identity to all creation parameters.
    ///
    /// Deliberately excludes creator and deployment identity, matching
    /// `vera`/x/orbis's `GenerateRingID` (Cosmos side) exactly. Neither is
    /// needed here: replay protection already binds `deployment_root`
    /// directly into every signed request and into `RingRecord` itself,
    /// checked at apply time against `context.genesis_id`, and creator
    /// attribution is already the plain `RingRecord.creator` field. Hashing
    /// `deployment_root` in here too only made the id a function of the
    /// genesis block's own hash, circular for anything that needs to know a
    /// ring's id before genesis is finalized; hashing creator in bought
    /// nothing a policy-governed creation permission and `nonce` didn't
    /// already cover.
    pub fn id(&self) -> Result<String> {
        self.validate()?;
        let bytes = borsh::to_vec(self).map_err(invalid)?;
        if bytes.len() > MAX_RING_REQUEST_BYTES {
            return Err(invalid("ring configuration exceeds byte limit"));
        }
        let mut hash = Sha256::new();
        hash.update(b"vera/orbis/ring/v4\0");
        hash.update(bytes);
        Ok(hex::encode(hash.finalize()))
    }
}

/// Public key agreement produced by the configured DKG protocols.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "runtime", derive(BorshSerialize, BorshDeserialize))]
#[serde(deny_unknown_fields)]
pub struct RingPublicKeys {
    pub public_key: String,
    pub pet_public_key: Option<String>,
}

#[cfg(feature = "runtime")]
impl RingPublicKeys {
    pub fn validate(&self, requires_pet: bool) -> Result<()> {
        public_key_value(&self.public_key)?;
        // Beyond hex spelling: this is the key `apply_ring_governance_update`
        // and `finalize_ring_reshare` verify threshold signatures against, so
        // an encoding no scheme can ever produce (e.g. a two-byte "key")
        // would otherwise let a ring reach `Active` -- or self-governance --
        // with no administrative path that can ever succeed again.
        if !vera_crypto::threshold::is_valid_public_key(
            &hex::decode(&self.public_key).expect("public_key_value already checked hex"),
        ) {
            return Err(invalid("public key is not a valid threshold group element"));
        }
        if self.pet_public_key.is_some() != requires_pet {
            return Err(invalid("public key agreement does not match ring PET mode"));
        }
        if let Some(key) = &self.pet_public_key {
            public_key_value(key)?;
        }
        Ok(())
    }
}

/// Confirmation requires every configured participant, matching the fresh-DKG protocol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RingState {
    Pending {
        keys: Option<RingPublicKeys>,
        confirmations: Vec<String>,
    },
    Active {
        keys: RingPublicKeys,
    },
    Cancelled {
        by: String,
    },
    Conflict {
        first_keys: RingPublicKeys,
        conflicting_keys: RingPublicKeys,
        by: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RingRecord {
    pub id: String,
    pub deployment_root: [u8; 32],
    pub creator: String,
    pub config: RingConfig,
    pub state: RingState,
    pub revision: crate::types::Timestamp,
    /// Absent in initial records; current settings then equal the creation configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<RingSettings>,
    /// Advances on every mutation, including multiple changes in the same revision.
    #[serde(default)]
    pub sequence: u64,
}

#[cfg(feature = "runtime")]
impl RingRecord {
    pub fn validate(&self, expected: &str) -> Result<()> {
        if self.id != expected
            || self.config.id()? != expected
            || vera_identity::Did::new(&self.creator).is_err()
            || crate::actor::canonical_str(&self.creator) != self.creator
            || self.revision.block_height == 0
            || self.revision.seconds == 0
        {
            return Err(invalid("ring record identity or revision mismatch"));
        }
        if let Some(settings) = &self.settings {
            settings.validate(self)?;
        }
        match &self.state {
            RingState::Pending {
                keys: declared_keys,
                confirmations,
            } => {
                if !sorted(confirmations)
                    || confirmations.len() >= self.config.peer_node_keys.len()
                    || confirmations
                        .iter()
                        .any(|key| self.config.peer_node_keys.binary_search(key).is_err())
                    || declared_keys.is_some() == confirmations.is_empty()
                {
                    return Err(invalid("invalid pending confirmations"));
                }
                if let Some(keys) = declared_keys {
                    keys.validate(self.config.requires_pet)?;
                }
            }
            RingState::Active { keys } => keys.validate(self.config.requires_pet)?,
            RingState::Cancelled { by } => {
                vera_identity::Did::new(by).map_err(invalid)?;
                if crate::actor::canonical_str(by) != *by {
                    return Err(invalid("cancelling actor spelling is not canonical"));
                }
            }
            RingState::Conflict {
                first_keys,
                conflicting_keys,
                by,
            } => {
                first_keys.validate(self.config.requires_pet)?;
                conflicting_keys.validate(self.config.requires_pet)?;
                if first_keys == conflicting_keys
                    || self.config.peer_node_keys.binary_search(by).is_err()
                {
                    return Err(invalid("invalid conflicting confirmation"));
                }
            }
        }
        Ok(())
    }
}

/// Mutable service configuration; the creation commitment stays unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RingSettings {
    pub peer_node_keys: Vec<String>,
    pub threshold: u32,
    pub pss_interval: u64,
    pub current_version: u64,
    pub scheduled_upgrade: Option<ScheduledUpgrade>,
    pub reporting: ReportingConfig,
    pub trusted_auth_relay_dids: Option<Vec<String>>,
    pub pending_reshare: Option<ReshareTarget>,
    pub pre_share_endpoints: Vec<String>,
    /// Once set, administrative updates require the ring's own threshold
    /// signature instead of ACP -- see `RingUpdate::EnableSelfGovernance`.
    pub self_governed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledUpgrade {
    pub version: u64,
    pub activates_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReshareTarget {
    pub peer_node_keys: Vec<String>,
    pub threshold: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RingUpdate {
    SetPssInterval(u64),
    ScheduleUpgrade(ScheduledUpgrade),
    CancelUpgrade,
    SetReporting(ReportingConfig),
    AddRelay(String),
    RemoveRelay(String),
    StartReshare {
        peer_node_keys: Option<Vec<String>>,
        threshold: Option<u32>,
    },
    CancelReshare,
    SetPreShareEndpoints(Vec<String>),
    /// One-time handover, ACP-authorized the same way as every other
    ///  After this applies,
    /// `update_ring`'s ACP path refuses every subsequent update for this
    /// ring -- only `apply_ring_governance_update` can mutate it further.
    EnableSelfGovernance,
}

impl RingRecord {
    pub fn current_settings(&self) -> RingSettings {
        self.settings.clone().unwrap_or_else(|| RingSettings {
            peer_node_keys: self.config.peer_node_keys.clone(),
            threshold: self.config.threshold,
            pss_interval: self.config.pss_interval,
            current_version: self.config.current_version,
            scheduled_upgrade: None,
            reporting: self.config.reporting.clone(),
            trusted_auth_relay_dids: self.config.trusted_auth_relay_dids.clone(),
            pending_reshare: None,
            pre_share_endpoints: self.config.pre_share_endpoints.clone(),
            self_governed: false,
        })
    }
}

impl RingSettings {
    pub fn effective_version(&self, timestamp: u64) -> u64 {
        self.scheduled_upgrade
            .as_ref()
            .filter(|upgrade| timestamp >= upgrade.activates_at)
            .map_or(self.current_version, |upgrade| upgrade.version)
    }

    #[cfg(feature = "runtime")]
    pub(super) fn normalize_upgrade(&mut self, timestamp: u64) {
        if self
            .scheduled_upgrade
            .as_ref()
            .is_some_and(|upgrade| timestamp >= upgrade.activates_at)
        {
            self.current_version = self
                .scheduled_upgrade
                .take()
                .expect("matured upgrade")
                .version;
        }
    }

    #[cfg(feature = "runtime")]
    fn validate(&self, record: &RingRecord) -> Result<()> {
        validate_service(
            &self.peer_node_keys,
            self.threshold,
            self.pss_interval,
            &self.reporting,
            self.trusted_auth_relay_dids.as_deref(),
        )?;
        if self.current_version < record.config.current_version
            || self.trusted_auth_relay_dids.is_some()
                != record.config.trusted_auth_relay_dids.is_some()
        {
            return Err(invalid("ring version or immutable relay setting changed"));
        }
        if self.scheduled_upgrade.as_ref().is_some_and(|upgrade| {
            upgrade.version <= self.current_version || upgrade.activates_at == 0
        }) {
            return Err(invalid("invalid scheduled ring upgrade"));
        }
        if let Some(target) = &self.pending_reshare {
            keys(&target.peer_node_keys, false)?;
            if !matches!(record.state, RingState::Active { .. })
                || target.threshold == 0
                || target.threshold as usize > target.peer_node_keys.len()
                || (target.peer_node_keys == self.peer_node_keys
                    && target.threshold == self.threshold)
            {
                return Err(invalid("invalid pending reshare"));
            }
        }
        if !matches!(record.state, RingState::Active { .. })
            && (self.peer_node_keys != record.config.peer_node_keys
                || self.threshold != record.config.threshold
                || self.pss_interval != record.config.pss_interval
                || self.current_version != record.config.current_version
                || self.scheduled_upgrade.is_some()
                || self.reporting != record.config.reporting)
        {
            return Err(invalid("inactive ring has active service settings"));
        }
        Ok(())
    }
}

/// Commands requiring an actor's delegation and ACP authority.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RingCommand {
    Create(RingConfig),
    Update {
        ring_id: String,
        expected_sequence: u64,
        update: RingUpdate,
    },
    Cancel {
        ring_id: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "runtime", derive(BorshSerialize, BorshDeserialize))]
#[serde(deny_unknown_fields)]
pub enum RingParticipantCommand {
    Confirm(RingPublicKeys),
    Cancel,
}

/// Participant confirmation, independent of the submission worker's identity and sequence.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "runtime", derive(BorshSerialize, BorshDeserialize))]
#[serde(deny_unknown_fields)]
pub struct RingParticipantRequest {
    pub deployment_root: [u8; 32],
    pub deployment_id: u64,
    pub ring_id: String,
    pub node_key: String,
    pub command: RingParticipantCommand,
    pub expires_at: u64,
}

#[cfg(feature = "runtime")]
impl RingParticipantRequest {
    pub fn signing_digest(&self) -> Result<[u8; 32]> {
        let bytes = borsh::to_vec(self).map_err(invalid)?;
        if bytes.len() > MAX_RING_REQUEST_BYTES {
            return Err(invalid("confirmation exceeds byte limit"));
        }
        let mut hash = Sha256::new();
        hash.update(b"vera/orbis/ring-participant/v2\0");
        hash.update(bytes);
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRingParticipantRequest {
    pub request: RingParticipantRequest,
    pub signature: String,
}

#[cfg(feature = "runtime")]
pub(super) fn sorted(values: &[String]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Checks the spelling of each key only. Every write also requires each key to
/// be a registered node, and registration is where the curve check happens.
#[cfg(feature = "runtime")]
pub(super) fn keys(values: &[String], empty: bool) -> Result<()> {
    if (!empty && values.is_empty()) || values.len() > MAX_RING_MEMBERS || !sorted(values) {
        return Err(invalid("node set must be bounded, sorted and unique"));
    }
    for key in values {
        super::super::nodes::key_shape(key).map_err(invalid)?;
    }
    Ok(())
}

/// Bounds shared by the creation configuration and the current settings.
#[cfg(feature = "runtime")]
fn validate_service(
    peer_node_keys: &[String],
    threshold: u32,
    pss_interval: u64,
    reporting: &ReportingConfig,
    relays: Option<&[String]>,
) -> Result<()> {
    keys(peer_node_keys, false)?;
    keys(&reporting.backup_node_keys, true)?;
    if threshold == 0
        || threshold as usize > peer_node_keys.len()
        || pss_interval < 86400
        || reporting.reset_interval_seconds == 0
        || reporting.kick_threshold == 0
        || reporting.node_offline_demerits == 0
        || reporting.invalid_crypto_response_demerits == 0
        || reporting.unauthorized_request_demerits == 0
    {
        return Err(invalid(
            "invalid ring threshold, refresh interval or reporting bounds",
        ));
    }
    let Some(relays) = relays else {
        return Ok(());
    };
    if relays.len() > MAX_RING_MEMBERS || !sorted(relays) {
        return Err(invalid("relay set must be bounded, sorted and unique"));
    }
    for did in relays {
        if did.len() > 256 {
            return Err(invalid("relay identity exceeds byte limit"));
        }
        let encoded = did
            .strip_prefix("did:key:z")
            .ok_or_else(|| invalid("relay must be an Ed25519 key DID"))?;
        let bytes = bs58::decode(encoded).into_vec().map_err(invalid)?;
        if bytes.len() != 34
            || !bytes.starts_with(&[0xed, 0x01])
            || bs58::encode(&bytes).into_string() != encoded
        {
            return Err(invalid("relay must be a canonical Ed25519 key DID"));
        }
    }
    Ok(())
}

#[cfg(feature = "runtime")]
pub(super) fn public_key_value(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 8192
        || hex::decode(value).is_err()
        || value.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err(invalid("invalid public key declaration"));
    }
    Ok(())
}

/// Rejects anything but a bare http(s) base URL with a host, no embedded
/// credentials, and no query/fragment. Defra auth stays in each node's local
/// config, never in this public, on-chain ring metadata. Mirrors `vera`/
/// x/orbis's `validatePreShareEndpoint` (Cosmos side) exactly, minus its
/// `net/url` parser -- this crate has no URL-parsing dependency, so the
/// checks below are hand-rolled against the same rules instead.
/// Shared bounds/sorted/format check, used both at ring creation
/// ([`RingConfig::validate`]) and by `RingUpdate::SetPreShareEndpoints`
/// (`administration.rs`).
#[cfg(feature = "runtime")]
pub(super) fn validate_pre_share_endpoints(endpoints: &[String]) -> Result<()> {
    if endpoints.len() > MAX_PRE_SHARE_ENDPOINTS || !sorted(endpoints) {
        return Err(invalid(
            "pre_share_endpoints must be bounded, sorted and unique",
        ));
    }
    for endpoint in endpoints {
        pre_share_endpoint(endpoint)?;
    }
    Ok(())
}

#[cfg(feature = "runtime")]
fn pre_share_endpoint(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_PRE_SHARE_ENDPOINT_LEN || value.trim() != value {
        return Err(invalid(
            "pre_share_endpoint must be non-empty, bounded and without surrounding whitespace",
        ));
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .ok_or_else(|| invalid("pre_share_endpoint must use http or https"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains('@') {
        return Err(invalid(
            "pre_share_endpoint must have a host and must not embed credentials",
        ));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(invalid(
            "pre_share_endpoint must not include a query or fragment",
        ));
    }
    Ok(())
}
