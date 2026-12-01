use super::*;
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Threshold authorization for an administrative update, once the ring
/// governs itself. Parallels `RingReshareRequest`, but carries an arbitrary
/// `RingUpdate` instead of a fixed committee transition, and adds `expires_at`
/// since -- unlike reshare finalization -- this path is operator-triggered
/// off-chain and the signature may be collected over an extended window.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RingGovernanceUpdateRequest {
    /// Initial finalized deployment state.
    pub deployment_root: [u8; 32],
    /// Native deployment identifier.
    pub deployment_id: u64,
    /// Immutable ring identifier.
    pub ring_id: String,
    /// Ring sequence used to construct the signing document.
    pub expected_sequence: u64,
    /// Unix seconds after which this request is no longer valid.
    pub expires_at: u64,
    /// The administrative change being authorized.
    pub update: RingUpdate,
    /// Existing ring signature format.
    pub scheme: ThresholdScheme,
    /// Canonical lowercase hex aggregate signature.
    pub signature: String,
}

/// Wire tags match Orbis's governance-update signing protocol; not a stored record.
#[derive(Clone, prost::Message)]
struct GovernanceUpdateSignDoc {
    #[prost(string, tag = "1")]
    domain: String,
    #[prost(string, tag = "2")]
    deployment: String,
    #[prost(string, tag = "3")]
    ring_id: String,
    #[prost(string, tag = "4")]
    public_key: String,
    #[prost(uint64, tag = "5")]
    sequence: u64,
    #[prost(uint64, tag = "6")]
    expires_at: u64,
    #[prost(bytes = "vec", tag = "7")]
    update: Vec<u8>,
}

impl RingRecord {
    /// Canonical bytes the ring's current committee signs to authorize one
    /// administrative update. Binds the ring's current group key, sequence
    /// and expiry, and a digest of the exact update -- so a node's FROST
    /// contribution can never be redirected to a different change than the
    /// one its local approval manifest actually described.
    pub fn governance_update_signing_bytes(
        &self,
        deployment_id: u64,
        update: &RingUpdate,
        expected_sequence: u64,
        expires_at: u64,
    ) -> Result<Vec<u8>> {
        let RingState::Active { keys } = &self.state else {
            return Err(invalid("ring is not active"));
        };
        let update_bytes = serde_json::to_vec(update).map_err(invalid)?;
        Ok(GovernanceUpdateSignDoc {
            domain: "orbis-ring-governance-update-v1".into(),
            deployment: ring_deployment_label(self.deployment_root, deployment_id),
            ring_id: self.id.clone(),
            public_key: keys.public_key.clone(),
            sequence: expected_sequence,
            expires_at,
            update: Sha256::digest(&update_bytes).to_vec(),
        }
        .encode_to_vec())
    }
}

impl VeraModule {
    /// Apply an administrative update authorized by the ring's own current
    /// threshold signature. Requires the ring to already govern itself
    /// (`RingUpdate::EnableSelfGovernance`, applied through `update_ring`) --
    /// there is no ACP check here at all, by design.
    pub fn apply_ring_governance_update(
        &mut self,
        context: &BlockExecCtx,
        request: &RingGovernanceUpdateRequest,
    ) -> Result<RingRecord> {
        if serde_json::to_vec(request).map_err(invalid)?.len() > MAX_RING_REQUEST_BYTES
            || request.deployment_root != context.genesis_id
            || request.deployment_id != context.deployment_id
        {
            return Err(invalid("governance request size or deployment mismatch"));
        }
        if context.timestamp.seconds >= request.expires_at {
            return Err(invalid("governance request has expired"));
        }
        let mut record = self
            .threshold_ring(&request.ring_id)?
            .ok_or_else(|| invalid("ring not found"))?;
        if record.deployment_root != context.genesis_id
            || record.sequence != request.expected_sequence
        {
            return Err(invalid("ring deployment or sequence changed"));
        }
        let mut settings = record.current_settings();
        if !settings.self_governed {
            return Err(invalid("ring does not govern itself"));
        }
        // Handover is a one-time, ACP-authorized transition into this very
        // path (see `update_ring`); it can never be re-applied through it.
        if matches!(request.update, RingUpdate::EnableSelfGovernance) {
            return Err(invalid(
                "handover must be submitted through the ACP-authorized path",
            ));
        }
        let message = record.governance_update_signing_bytes(
            context.deployment_id,
            &request.update,
            request.expected_sequence,
            request.expires_at,
        )?;
        let RingState::Active { keys } = &record.state else {
            return Err(invalid("ring is not active"));
        };
        let signature = hex::decode(&request.signature).map_err(invalid)?;
        if hex::encode(&signature) != request.signature {
            return Err(invalid("noncanonical threshold signature"));
        }
        vera_crypto::threshold::verify(
            request.scheme,
            &hex::decode(&keys.public_key).map_err(invalid)?,
            &message,
            &signature,
        )
        .map_err(invalid)?;
        let relay_update = matches!(
            request.update,
            RingUpdate::AddRelay(_) | RingUpdate::RemoveRelay(_)
        );
        if !matches!(request.update, RingUpdate::CancelUpgrade) && !relay_update {
            settings.normalize_upgrade(context.timestamp.seconds);
        }
        self.apply_ring_update(context, &mut settings, &request.update, &record)?;
        record.settings = Some(settings);
        record.sequence = record
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("ring sequence exhausted"))?;
        record.revision = context.timestamp.clone();
        let bytes = super::record_bytes(&record)?;
        self.store.put(&ring_key(&record.id)?, bytes);
        Ok(record)
    }
}
