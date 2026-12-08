//! Operator approvals and replay protection for administrative changes.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::devices::DeviceError;
pub use super::passkey_approval::PasskeyAssertion;
use super::solo_successor::{
    SOLO_SUCCESSOR_LEAD, STAGED_PREFIX, SoloSuccessor, SoloSuccessorContext, SoloSuccessorScope,
    staged_solo_successor_key,
};
use super::{Result, VeraError, VeraModule, operator_key};
use crate::acp::{AcpModule, types::AcpParams};
use crate::kv_store::ModuleKvStore;
use crate::types::Timestamp;

/// Native record key for the current operator policy and administrative sequence.
pub const STATE_KEY: &[u8] = b"admin/v1";
const SIGNING_NAMESPACE: &[u8] = b"vera/admin/v1\0";
/// Maximum number of operator keys in one approval policy.
pub const MAX_OPERATORS: usize = 128;

/// Approval threshold and operator keys.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPolicy {
    /// Number of distinct approvals required for a change.
    pub threshold: u16,
    /// Operator keys in ascending string order: lowercase hexadecimal
    /// compressed secp256k1 keys, and `did:key` for Ed25519 and P-256 keys.
    pub keys: Vec<String>,
}

impl OperatorPolicy {
    /// Reject impossible thresholds, duplicate keys and noncanonical encodings.
    pub fn validate(&self) -> Result<()> {
        if self.threshold == 0
            || usize::from(self.threshold) > self.keys.len()
            || self.keys.len() > MAX_OPERATORS
            || self.keys.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(invalid("invalid operator threshold or key order"));
        }
        for key in &self.keys {
            operator_key::did(key).map_err(invalid)?;
        }
        Ok(())
    }

    /// The `did:key` of the operator at `signer`, whatever form its entry takes.
    pub fn operator_did(&self, signer: u16) -> Result<String> {
        let key = self
            .keys
            .get(usize::from(signer))
            .ok_or_else(|| invalid("operator index is outside the policy"))?;
        operator_key::did(key).map_err(invalid)
    }

    /// Verify one approval of `digest` against the key at its signer index.
    ///
    /// The signature is 64 bytes of lowercase hexadecimal. ECDSA keys sign the
    /// digest as the prehash with low `s`; Ed25519 signs it as the message. A
    /// P-256 key may instead sign a passkey assertion of the digest, carried
    /// in [`OperatorApproval::webauthn`] with the same raw low-S signature.
    pub fn verify_approval(&self, digest: &[u8; 32], approval: &OperatorApproval) -> Result<()> {
        let key = self
            .keys
            .get(usize::from(approval.signer))
            .ok_or_else(|| invalid("operator index is outside the policy"))?;
        if approval.signature.len() != 128 {
            return Err(invalid("operator signature must contain 64 bytes"));
        }
        let signature = hex::decode(&approval.signature).map_err(invalid)?;
        if hex::encode(&signature) != approval.signature {
            return Err(invalid("operator signature must use lowercase hexadecimal"));
        }
        let parts = approval
            .webauthn
            .as_ref()
            .map(PasskeyAssertion::decode)
            .transpose()
            .map_err(invalid)?;
        let assertion = parts
            .as_ref()
            .map(
                |(authenticator_data, client_data_json)| vera_crypto::webauthn::Assertion {
                    authenticator_data,
                    client_data_json,
                },
            );
        operator_key::verify(key, digest, &signature, assertion.as_ref()).map_err(invalid)
    }

    /// Whether `signature` is the operator at `signer`'s approval of `digest`:
    /// its signature of the digest, or with `assertion` its passkey assertion
    /// of the digest, in the encoding [`Self::verify_approval`] requires.
    #[must_use]
    pub fn verifies(
        &self,
        signer: u16,
        digest: &[u8; 32],
        signature: &[u8; 64],
        assertion: Option<&vera_crypto::webauthn::Assertion<'_>>,
    ) -> bool {
        self.keys
            .get(usize::from(signer))
            .is_some_and(|key| operator_key::verify(key, digest, signature, assertion).is_ok())
    }
}

/// Current approval policy and the sequence expected for the next change.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct AdministrationState {
    /// Operator keys currently authorized to approve changes.
    pub policy: OperatorPolicy,
    /// Monotonic administrative sequence, independent of the submitting identity.
    pub sequence: u64,
    /// Optional ACP policy explicitly selected to manage the membership registry.
    pub membership_policy: Option<[u8; 32]>,
}

impl AdministrationState {
    /// Decode the stored record, rejecting trailing bytes and a malformed operator policy.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let state: Self = borsh::from_slice(bytes).map_err(|error| invalid(error.to_string()))?;
        state.policy.validate()?;
        Ok(state)
    }
}

/// Changes authorized by the current operator quorum.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AdministrativeCommand {
    /// Replace the operator policy after approval by the existing policy.
    RotateOperators(OperatorPolicy),
    /// Select the existing ACP policy that authorizes membership operations.
    InitializeMembershipPolicy([u8; 32]),
    /// Change access-control parameters.
    SetAcpParameters(AcpParams),
    /// Install or replace scoped relay authority, invalidating its prior assertions.
    SetRelay(super::relay::RelayGrant),
    /// Remove relay authority immediately at this execution revision.
    RevokeRelay(String),
    /// Set the maximum retained encoded operation outcomes, in bytes.
    SetOperationBudget(u64),
    /// Set the maximum retained encoded long-lived operation outcomes, in bytes.
    SetLongOperationBudget(u64),
    /// Set the longest lead, in seconds, an operation identity on a policy command may carry.
    SetPolicyOperationLead(u64),
    /// Register a deployment for anchoring, or replace its operator policy.
    RegisterDeployment(super::anchors::DeploymentRegistration),
    /// Grant a native signer the right to submit anchors of a deployment.
    SetAnchorSubmitter(super::anchors::AnchorSubmitterGrant),
    /// Remove a signer's right to submit anchors of a deployment.
    RevokeAnchorSubmitter(super::anchors::AnchorSubmitterRevocation),
    /// List the device with this transport key from this block on.
    AddDevice([u8; 32]),
    /// Remove the listed device with this transport key.
    RemoveDevice([u8; 32]),
    /// Enroll an unregistered native signer using a Borsh command-key possession proof.
    EnrollHybridCommandKey(Vec<u8>),
    /// Stage a validator's ML-DSA-65 key using a hex-encoded possession proof.
    EnrollMldsa65ValidatorKey(String),
    /// Publish the initial ML-DSA-65 key directory for the newest frozen roster.
    PublishMldsa65Checkpoint {
        /// Epoch of the newest finalized roster.
        epoch: u64,
        /// Digest of the exact key directory the operators intend to publish.
        checkpoint_digest: [u8; 32],
    },
    /// Publish the frozen ML-DSA-65 committee for the next epoch after the last checkpoint.
    PublishMldsa65Successor {
        /// Epoch authorized by the successor directory.
        epoch: u64,
        /// Digest of the exact key directory the operators intend to publish.
        checkpoint_digest: [u8; 32],
    },
    /// Stage a validator's dedicated ML-DSA-65 transport key with a possession proof.
    EnrollMldsa65TransportKey(String),
    /// Authorize the first hybrid handshake directory for a frozen roster.
    PublishMldsa65TransportCheckpoint {
        /// Frozen epoch in which this directory can be used.
        epoch: u64,
        /// Transport-domain commitment to the exact directory.
        checkpoint_digest: [u8; 32],
    },
    /// Authorize a replacement transport directory for the next epoch.
    PublishMldsa65TransportSuccessor {
        /// Epoch of the replacement directory.
        epoch: u64,
        /// Transport-domain commitment to the exact directory.
        checkpoint_digest: [u8; 32],
    },
    /// Enroll or rotate a listed device's hybrid transport key using a possession proof.
    EnrollDeviceTransportKey(Vec<u8>),
    /// Enroll a listed device's own ML-DSA-65 voter key with its possession proof.
    EnrollDeviceVoterKey(Vec<u8>),
    /// Stage the exact device-bound nomination for a future solo ML-DSA epoch.
    StageSoloSuccessor(#[serde(with = "super::solo_successor::encoded")] Vec<u8>),
}

/// The exact administrative request covered by each operator signature.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdministrativeRequest {
    /// Identifier of the deployment's genesis record.
    pub genesis_id: [u8; 32],
    /// Sequence expected by the committed administrative state.
    pub sequence: u64,
    /// Last valid execution time, in Unix seconds.
    pub expires_at: u64,
    /// Requested change.
    pub command: AdministrativeCommand,
}

impl AdministrativeRequest {
    /// SHA-256 of the signing namespace followed by the Borsh-encoded request.
    pub fn signing_digest(&self) -> Result<[u8; 32]> {
        if let AdministrativeCommand::StageSoloSuccessor(bytes) = &self.command
            && bytes.len() != SoloSuccessor::ENCODED_BYTES
        {
            return Err(invalid("invalid solo successor length"));
        }
        let mut hash = Sha256::new();
        hash.update(SIGNING_NAMESPACE);
        hash.update(borsh::to_vec(self).map_err(invalid)?);
        Ok(hash.finalize().into())
    }
}

/// One signature from the current operator policy, in its key type's single encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorApproval {
    /// Index of the signing key in the committed operator policy.
    pub signer: u16,
    /// Lowercase hexadecimal encoding of the 64-byte signature.
    pub signature: String,
    /// The passkey assertion a P-256 operator signed instead of the digest.
    /// An approval without one omits the member; `null` does not decode.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub webauthn: Option<PasskeyAssertion>,
}

fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<PasskeyAssertion>, D::Error> {
    PasskeyAssertion::deserialize(deserializer).map(Some)
}

/// Administrative request and its independent operator approvals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAdministrativeRequest {
    /// Request shared by every signer.
    pub request: AdministrativeRequest,
    /// Approvals in ascending signer-index order; duplicates are invalid.
    pub approvals: Vec<OperatorApproval>,
}

impl VeraModule {
    /// Seed operator authority once during initialization; not a public operation.
    pub fn initialize_administration(&mut self, policy: OperatorPolicy) -> Result<()> {
        policy.validate()?;
        if self.store.has(STATE_KEY) {
            return Err(invalid("operator authority is already initialized"));
        }
        let state = AdministrationState {
            policy,
            sequence: 0,
            membership_policy: None,
        };
        self.store
            .put(STATE_KEY, borsh::to_vec(&state).map_err(invalid)?);
        Ok(())
    }

    /// Read the committed approval policy and next sequence.
    pub fn administration(&self) -> Result<Option<AdministrationState>> {
        self.store
            .get(STATE_KEY)
            .map(|bytes| {
                borsh::from_slice(&bytes).map_err(|error| VeraError::State(error.to_string()))
            })
            .transpose()
    }

    /// Verify a quorum and apply one administrative change atomically, in
    /// the block with time and height `block`.
    pub fn apply_administrative_request(
        &mut self,
        acp: &mut AcpModule,
        genesis_id: [u8; 32],
        block: &Timestamp,
        signed: &SignedAdministrativeRequest,
    ) -> Result<()> {
        self.apply_administrative_request_with_solo_context(acp, genesis_id, block, signed, None)
    }

    /// Apply a signed administrative change with the authenticated solo context
    /// of this block, if any. Derive the context from consensus and deployment
    /// configuration before dispatching the request.
    pub fn apply_administrative_request_with_solo_context(
        &mut self,
        acp: &mut AcpModule,
        genesis_id: [u8; 32],
        block: &Timestamp,
        signed: &SignedAdministrativeRequest,
        solo: Option<&SoloSuccessorContext>,
    ) -> Result<()> {
        let now = block.seconds;
        let mut state = self
            .administration()?
            .ok_or_else(|| invalid("operator authority is not configured"))?;
        let request = &signed.request;
        if genesis_id == [0; 32]
            || request.genesis_id != genesis_id
            || request.sequence != state.sequence
            || request.expires_at < now
        {
            return Err(invalid("deployment, sequence or expiration mismatch"));
        }
        if signed.approvals.len() < usize::from(state.policy.threshold)
            || signed.approvals.len() > state.policy.keys.len()
            || signed
                .approvals
                .windows(2)
                .any(|pair| pair[0].signer >= pair[1].signer)
        {
            return Err(invalid("insufficient or duplicate operator approvals"));
        }
        let digest = request.signing_digest()?;
        for approval in &signed.approvals {
            state.policy.verify_approval(&digest, approval)?;
        }
        state.sequence = state
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("administrative sequence is exhausted"))?;
        if let AdministrativeCommand::RotateOperators(policy) = &request.command {
            policy.validate()?;
            state.policy = policy.clone();
        }
        if let AdministrativeCommand::InitializeMembershipPolicy(policy_id) = &request.command {
            if state.membership_policy.is_some() || *policy_id == [0; 32] {
                return Err(invalid(
                    "membership policy is already configured or invalid",
                ));
            }
            acp.query_policy(&hex::encode(policy_id)).map_err(invalid)?;
            state.membership_policy = Some(*policy_id);
        }
        let encoded_state = borsh::to_vec(&state).map_err(invalid)?;
        if let AdministrativeCommand::SetAcpParameters(parameters) = &request.command {
            acp.set_params(parameters).map_err(invalid)?;
        }
        if let AdministrativeCommand::SetRelay(grant) = &request.command {
            self.set_relay(grant, request.sequence, now)
                .map_err(invalid)?;
        }
        if let AdministrativeCommand::RevokeRelay(issuer) = &request.command {
            self.revoke_relay(issuer).map_err(invalid)?;
        }
        if let AdministrativeCommand::SetOperationBudget(bytes) = &request.command {
            acp.set_operation_budget(*bytes).map_err(invalid)?;
        }
        if let AdministrativeCommand::SetLongOperationBudget(bytes) = &request.command {
            acp.set_long_operation_budget(*bytes).map_err(invalid)?;
        }
        if let AdministrativeCommand::SetPolicyOperationLead(seconds) = &request.command {
            acp.set_policy_operation_lead(*seconds).map_err(invalid)?;
        }
        match &request.command {
            AdministrativeCommand::RegisterDeployment(registration) => {
                self.register_deployment(registration, now)
                    .map_err(invalid)?;
            }
            AdministrativeCommand::SetAnchorSubmitter(grant) => {
                self.set_anchor_submitter(grant).map_err(invalid)?;
            }
            AdministrativeCommand::RevokeAnchorSubmitter(revocation) => {
                self.revoke_anchor_submitter(revocation).map_err(invalid)?;
            }
            AdministrativeCommand::AddDevice(device) => {
                self.add_device(device, block.block_height)
                    .map_err(device_refusal)?;
            }
            AdministrativeCommand::RemoveDevice(device) => {
                self.remove_device(device, block.block_height)
                    .map_err(device_refusal)?;
            }
            AdministrativeCommand::EnrollHybridCommandKey(bytes) => {
                let change = borsh::from_slice(bytes).map_err(invalid)?;
                self.enroll_command_key(&change, &genesis_id, block.block_height)?;
            }
            AdministrativeCommand::EnrollMldsa65ValidatorKey(encoded)
            | AdministrativeCommand::EnrollMldsa65TransportKey(encoded) => {
                use super::mldsa65::{KeyPurpose, ValidatorKeyEnrollment};
                let purpose = if matches!(
                    request.command,
                    AdministrativeCommand::EnrollMldsa65TransportKey(_)
                ) {
                    KeyPurpose::Transport
                } else {
                    KeyPurpose::Finality
                };
                let enrollment = ValidatorKeyEnrollment::decode(encoded)?;
                self.enroll_mldsa65_validator_key(
                    &enrollment,
                    &genesis_id,
                    request.sequence,
                    purpose,
                )?;
            }
            AdministrativeCommand::PublishMldsa65Checkpoint {
                epoch,
                checkpoint_digest,
            }
            | AdministrativeCommand::PublishMldsa65TransportCheckpoint {
                epoch,
                checkpoint_digest,
            } => {
                use super::mldsa65::KeyPurpose;
                let purpose = if matches!(
                    request.command,
                    AdministrativeCommand::PublishMldsa65TransportCheckpoint { .. }
                ) {
                    KeyPurpose::Transport
                } else {
                    KeyPurpose::Finality
                };
                self.publish_mldsa65_checkpoint(genesis_id, *epoch, *checkpoint_digest, purpose)?;
            }
            AdministrativeCommand::PublishMldsa65Successor {
                epoch,
                checkpoint_digest,
            }
            | AdministrativeCommand::PublishMldsa65TransportSuccessor {
                epoch,
                checkpoint_digest,
            } => {
                use super::mldsa65::KeyPurpose;
                let purpose = if matches!(
                    request.command,
                    AdministrativeCommand::PublishMldsa65TransportSuccessor { .. }
                ) {
                    KeyPurpose::Transport
                } else {
                    KeyPurpose::Finality
                };
                self.publish_mldsa65_successor(genesis_id, *epoch, *checkpoint_digest, purpose)?;
            }
            AdministrativeCommand::EnrollDeviceTransportKey(bytes) => {
                self.enroll_device_transport(bytes, &genesis_id, request.sequence)?;
            }
            AdministrativeCommand::EnrollDeviceVoterKey(bytes) => {
                self.enroll_device_voter(bytes, &genesis_id, request.sequence)?;
            }
            AdministrativeCommand::StageSoloSuccessor(bytes) => {
                let solo =
                    solo.ok_or_else(|| invalid("solo successor staging has no consensus context"))?;
                self.stage_solo_successor(bytes, genesis_id, request.sequence, block, solo)?;
            }
            _ => {}
        }
        self.store.put(STATE_KEY, encoded_state);
        Ok(())
    }

    /// Read the exact nomination previously staged for an epoch.
    pub fn staged_solo_successor(&self, epoch: u64) -> Result<Option<SoloSuccessor>> {
        let Some(bytes) = self.store.get_ref(&staged_solo_successor_key(epoch)) else {
            return Ok(None);
        };
        let nomination =
            SoloSuccessor::decode(bytes).map_err(|error| VeraError::Corrupt(error.to_string()))?;
        if nomination.binding.scope.successor_epoch != epoch {
            return Err(VeraError::Corrupt(
                "staged solo successor epoch differs from its record".into(),
            ));
        }
        Ok(Some(nomination))
    }

    /// The staged nomination the deployment has yet to publish, if any.
    ///
    /// At most one is pending: staging refuses another until the deployment
    /// has published the first at its boundary.
    pub fn pending_solo_successor(&self) -> Result<Option<SoloSuccessor>> {
        let mut staged = self.store.prefix_iter(STAGED_PREFIX);
        let Some((key, _)) = staged.next() else {
            return Ok(None);
        };
        if staged.next().is_some() {
            return Err(VeraError::Corrupt(
                "more than one solo successor is pending".into(),
            ));
        }
        let epoch = key
            .strip_prefix(STAGED_PREFIX)
            .and_then(|epoch| epoch.try_into().ok())
            .map(u64::from_be_bytes)
            .ok_or_else(|| VeraError::Corrupt("invalid staged solo successor key".into()))?;
        self.staged_solo_successor(epoch)
    }

    pub(in crate::vera) fn stage_solo_successor(
        &mut self,
        bytes: &[u8],
        genesis_id: [u8; 32],
        sequence: u64,
        block: &Timestamp,
        context: &SoloSuccessorContext,
    ) -> Result<()> {
        let nomination = SoloSuccessor::decode(bytes).map_err(invalid)?;
        let scope = &nomination.binding.scope;
        let epoch_length = context.blocks_per_epoch.get();
        let epoch = scope.successor_epoch;
        let current = block.block_height / epoch_length;
        if current
            .checked_add(SOLO_SUCCESSOR_LEAD)
            .is_none_or(|earliest| epoch < earliest)
            || epoch
                .checked_add(1)
                .and_then(|after| after.checked_mul(epoch_length))
                .is_none()
        {
            return Err(invalid(
                "a solo successor names an epoch at least three after the current one",
            ));
        }
        if self.pending_solo_successor()?.is_some() {
            return Err(invalid("a solo successor is already pending"));
        }
        let key = staged_solo_successor_key(epoch);
        let device = self
            .device_transport(&scope.nominated_device)
            .map_err(device_refusal)?
            .ok_or_else(|| {
                invalid("the nominated device has no current certified transport credential")
            })?;
        nomination
            .verify(
                &SoloSuccessorScope {
                    genesis_id,
                    operator_sequence: sequence,
                    nominated_device: scope.nominated_device,
                    admission: device.admission,
                    holder_term: context.holder_term,
                    successor_epoch: epoch,
                    outgoing_identity: context.outgoing_identity,
                },
                &device,
            )
            .map_err(invalid)?;
        self.check_sole_validator(&scope.outgoing_identity, &scope.nominated_device)?;
        self.claim_solo_successor_keys(&nomination.binding)?;
        self.store.put(&key, bytes.to_vec());
        Ok(())
    }
}

/// Unreadable device state is the node's fault; anything else refuses the request.
fn device_refusal(error: DeviceError) -> VeraError {
    match error {
        DeviceError::Corrupt(reason) => VeraError::Corrupt(reason.into()),
        error => invalid(error),
    }
}

fn invalid(error: impl std::fmt::Display) -> VeraError {
    VeraError::InvalidAdministrativeRequest {
        reason: error.to_string(),
    }
}
