//! Operator approvals and administrative submission.

use alloy_sol_types::SolCall;
use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner as _};
use vera_modules::vera::abi::IVera;

#[cfg(feature = "post-quantum")]
pub use crate::administration_evidence::{
    Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65LiveFinality,
};
pub use crate::passkey_approval::webauthn_approval;
#[cfg(feature = "post-quantum")]
pub use vera_domain::HybridSigningContext;
pub use vera_modules::vera::administration::{
    AdministrationState, AdministrativeCommand, AdministrativeRequest, OperatorApproval,
    OperatorPolicy, PasskeyAssertion, SignedAdministrativeRequest,
};
#[cfg(feature = "post-quantum")]
pub use vera_modules::vera::command_keys::{CommandKeyChange, CommandKeyRecord};
#[cfg(feature = "post-quantum")]
pub use vera_modules::vera::devices::DeviceTransportEnrollment;
#[cfg(feature = "post-quantum")]
pub use vera_modules::vera::mldsa65::{PublishedCheckpoint, ValidatorKey, ValidatorKeyEnrollment};

use crate::{BlsSigner, ClientError, TransactionReceipt, VERA_ADDRESS, VeraClient};

#[cfg(feature = "post-quantum")]
impl VeraClient {
    /// Read the operator-published ML-DSA-65 checkpoint, or its verified absence.
    ///
    /// This reads a record certified by the legacy BLS key. The checkpoint's
    /// commitment must be independently provisioned before post-quantum bootstrap.
    pub async fn read_mldsa65_checkpoint(
        &self,
        minimum: u64,
        trusted: &vera_domain::ConsensusPublicKey,
    ) -> Result<(u64, Option<vera_domain::Mldsa65Checkpoint>), ClientError> {
        let response = self
            .read_current_record(
                vera_domain::ModuleId::Vera,
                vera_modules::vera::mldsa65::CHECKPOINT_KEY,
                minimum,
                trusted,
                vera_permission::RECORD_PROOF_BYTES,
            )
            .await?;
        let checkpoint = response
            .record
            .value
            .as_deref()
            .map(|bytes| decode_mldsa65_checkpoint(bytes))
            .transpose()?;
        Ok((response.revision.height, checkpoint))
    }

    /// Fetch and durably install the pinned activation proof from a Vera node.
    ///
    /// Capture this while the node still serves revisions certified before activation.
    /// The endpoint supplies evidence only. The anchor is provisioned separately.
    pub async fn capture_mldsa65_activation(
        &self,
        store: &Mldsa65EvidenceStore,
        anchor: &Mldsa65ScheduleAnchor,
        minimum_height: u64,
    ) -> Result<u64, Mldsa65EvidenceError> {
        let (height, proof) = self
            .fetch_mldsa65_evidence(vera_modules::vera::mldsa65::CHECKPOINT_KEY, minimum_height)
            .await?;
        let (store, anchor) = (store.clone(), *anchor);
        tokio::task::spawn_blocking(move || store.store_activation(&anchor, &proof)).await??;
        Ok(height)
    }

    /// Fetch and durably install the next committee's proof from a Vera node.
    ///
    /// The store must already authenticate the preceding committee. Capture
    /// this while the node can still serve a certificate from that committee.
    pub async fn capture_mldsa65_successor(
        &self,
        store: &Mldsa65EvidenceStore,
        anchor: &Mldsa65ScheduleAnchor,
        epoch: u64,
        minimum_height: u64,
    ) -> Result<u64, Mldsa65EvidenceError> {
        let key = vera_modules::vera::mldsa65::successor_checkpoint_key(epoch);
        let (height, proof) = self.fetch_mldsa65_evidence(&key, minimum_height).await?;
        let (store, anchor) = (store.clone(), *anchor);
        tokio::task::spawn_blocking(move || store.store_successor(&anchor, epoch, &proof))
            .await??;
        Ok(height)
    }

    async fn fetch_mldsa65_evidence(
        &self,
        key: &[u8],
        minimum_height: u64,
    ) -> Result<(u64, Vec<u8>), ClientError> {
        let response: vera_permission::RecordResponse = self
            .rpc_call_bounded(
                "vera_getCurrentRecordProof",
                serde_json::json!([
                    vera_domain::ModuleId::Vera,
                    alloy_primitives::Bytes::copy_from_slice(key),
                    minimum_height
                ]),
                vera_permission::RECORD_RESPONSE_BYTES + 1024,
            )
            .await?;
        let height = response.revision.height;
        if height < minimum_height {
            return Err(vera_permission::PermissionError::Invalid(
                "revision precedes required minimum",
            )
            .into());
        }
        // The store authenticates the recorded height and proof together before publication.
        Ok((height, serde_json::to_vec(&response)?))
    }

    /// Verify the enrolled command key, or its absence, at a finalized revision.
    pub async fn read_hybrid_command_key(
        &self,
        signer: &[u8; 48],
        minimum: u64,
        trusted: &vera_domain::ConsensusPublicKey,
    ) -> Result<(u64, Option<CommandKeyRecord>), ClientError> {
        self.read_hybrid_command_key_with_trust(signer, minimum, &self.established(trusted))
            .await
    }

    /// Verify the command key binding against the deployment's configured finality policy.
    pub async fn read_hybrid_command_key_with_trust(
        &self,
        signer: &[u8; 48],
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<(u64, Option<CommandKeyRecord>), ClientError> {
        let key = vera_modules::vera::command_keys::command_key_record_key(signer);
        let response = self
            .read_current_record_with_trust(
                vera_domain::ModuleId::Vera,
                &key,
                minimum,
                trusted,
                vera_permission::RECORD_PROOF_BYTES,
            )
            .await?;
        let record = response
            .record
            .value
            .as_deref()
            .map(|bytes| CommandKeyRecord::decode(bytes))
            .transpose()
            .map_err(|_| ClientError::InvalidResponse("invalid hybrid command key record"))?;
        Ok((response.revision.height, record))
    }
}

/// Decode a native checkpoint record before checking an independently trusted commitment.
#[cfg(feature = "post-quantum")]
pub fn decode_mldsa65_checkpoint(
    bytes: &[u8],
) -> Result<vera_domain::Mldsa65Checkpoint, ClientError> {
    use commonware_codec::{Copying, DecodeExt as _};
    let checkpoint = PublishedCheckpoint::decode(bytes)
        .map_err(|_| ClientError::InvalidResponse("invalid ML-DSA checkpoint record"))?;
    let validators = checkpoint
        .validators
        .into_iter()
        .map(|validator| {
            vera_domain::PublicKey::decode(Copying(&validator.identity))
                .map(|identity| (identity, validator.public_key))
                .map_err(|_| ClientError::InvalidResponse("invalid ML-DSA validator identity"))
        })
        .collect::<Result<_, _>>()?;
    Ok(vera_domain::Mldsa65Checkpoint {
        genesis: vera_domain::BlockId(checkpoint.genesis_id.into()),
        epoch: checkpoint.epoch,
        validators,
    })
}

/// Authenticate an offline ML-DSA-65 activation record against deployment trust.
///
/// `evidence` is a JSON-encoded [`vera_permission::RecordResponse`]. Inputs over
/// [`vera_permission::RECORD_RESPONSE_BYTES`] are rejected before parsing.
/// This requires the exact directory to have been certified by the BLS quorum
/// before activation. Obtain the commitment, deployment, and epoch length from
/// trusted configuration. Update them only by an authenticated operator action.
#[cfg(feature = "post-quantum")]
pub fn verify_mldsa65_activation(
    evidence: &[u8],
    genesis: vera_domain::BlockId,
    epoch_length: std::num::NonZeroU64,
    historical_key: &vera_domain::ConsensusPublicKey,
    pinned_commitment: alloy_primitives::B256,
) -> Result<vera_domain::Mldsa65EpochTrust, ClientError> {
    let evidence = decode_checkpoint_evidence(evidence)?;
    let bytes = evidence
        .record
        .value
        .as_deref()
        .ok_or(ClientError::InvalidResponse(
            "missing ML-DSA activation record",
        ))?;
    let checkpoint = decode_mldsa65_checkpoint(bytes)?;
    if checkpoint.genesis != genesis {
        return Err(ClientError::InvalidResponse(
            "ML-DSA activation deployment differs",
        ));
    }
    let trust =
        vera_domain::Mldsa65EpochTrust::new(pinned_commitment, checkpoint).map_err(|_| {
            ClientError::InvalidResponse("ML-DSA activation checkpoint differs from pin")
        })?;
    let block =
        trust.finalized_before_activation(&evidence.revision, historical_key, epoch_length)?;
    evidence.record.verify(
        block.module_state_root,
        vera_domain::ModuleId::Vera,
        vera_modules::vera::mldsa65::CHECKPOINT_KEY,
        vera_permission::RECORD_PROOF_BYTES,
    )?;
    Ok(trust)
}

/// Authenticate a successor directory under the immediately preceding ML-DSA committee.
///
/// `evidence` is a JSON-encoded native record response captured before the successor
/// epoch starts. The caller supplies a trusted verification policy for its predecessor.
#[cfg(feature = "post-quantum")]
pub fn verify_mldsa65_successor(
    evidence: &[u8],
    policy: &vera_domain::Mldsa65TransitionTrust,
    epoch: u64,
) -> Result<vera_domain::Mldsa65EpochTrust, ClientError> {
    let evidence = decode_checkpoint_evidence(evidence)?;
    let block = policy.finalized_for_successor(&evidence.revision, epoch)?;
    let key = vera_modules::vera::mldsa65::successor_checkpoint_key(epoch);
    evidence.record.verify(
        block.module_state_root,
        vera_domain::ModuleId::Vera,
        &key,
        vera_permission::RECORD_PROOF_BYTES,
    )?;
    let bytes = evidence
        .record
        .value
        .as_deref()
        .ok_or(ClientError::InvalidResponse(
            "missing ML-DSA successor record",
        ))?;
    let checkpoint = if bytes.len() == 32 {
        let previous = epoch
            .checked_sub(1)
            .and_then(|epoch| policy.checkpoint_at(epoch))
            .ok_or(ClientError::InvalidResponse(
                "missing authenticated predecessor",
            ))?;
        let unchanged = PublishedCheckpoint {
            genesis_id: policy.genesis().0.0,
            epoch,
            validators: previous
                .validators
                .iter()
                .map(|(identity, public_key)| ValidatorKey {
                    identity: identity
                        .as_ref()
                        .try_into()
                        .expect("fixed-width Ed25519 identity"),
                    public_key: *public_key,
                })
                .collect(),
        };
        if unchanged
            .publication_digest()
            .map_err(|_| ClientError::InvalidResponse("invalid unchanged ML-DSA successor"))?
            .as_slice()
            != bytes.as_ref()
        {
            return Err(ClientError::InvalidResponse(
                "ML-DSA successor digest differs from predecessor",
            ));
        }
        vera_domain::Mldsa65Checkpoint {
            genesis: previous.genesis,
            epoch,
            validators: previous.validators.clone(),
        }
    } else {
        decode_mldsa65_checkpoint(bytes)?
    };
    if checkpoint.genesis != policy.genesis() || checkpoint.epoch != epoch {
        return Err(ClientError::InvalidResponse(
            "ML-DSA successor deployment or epoch differs",
        ));
    }
    vera_domain::Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint)
        .map_err(|_| ClientError::InvalidResponse("invalid certified ML-DSA successor"))
}

/// Independently authenticated inputs for restoring a validator schedule.
#[cfg(feature = "post-quantum")]
#[derive(Clone, Copy, Debug)]
pub struct Mldsa65ScheduleAnchor {
    /// The configured genesis identifier.
    pub genesis: vera_domain::BlockId,
    /// The epoch length recorded in that genesis configuration.
    pub epoch_length: std::num::NonZeroU64,
    /// The deployment's historical BLS group key.
    pub historical_key: vera_domain::ConsensusPublicKey,
    /// The independently pinned initial ML-DSA checkpoint commitment.
    pub activation_commitment: alloy_primitives::B256,
}

/// Restore the exact certificate schedule before opening retained finality archives.
///
/// Supply one bounded JSON record response for each successive epoch, in order.
/// `required_through` is the latest epoch the caller must replay or recover.
/// Each successor is checked immediately, so callers can load evidence incrementally.
#[cfg(feature = "post-quantum")]
pub fn restore_mldsa65_schedule<E: AsRef<[u8]>>(
    anchor: &Mldsa65ScheduleAnchor,
    activation: &[u8],
    successors: impl IntoIterator<Item = Result<E, ClientError>>,
    required_through: u64,
) -> Result<vera_domain::Mldsa65TransitionTrust, ClientError> {
    let activation = verify_mldsa65_activation(
        activation,
        anchor.genesis,
        anchor.epoch_length,
        &anchor.historical_key,
        anchor.activation_commitment,
    )?;
    let mut epoch = activation.checkpoint().epoch;
    let mut policy = vera_domain::Mldsa65TransitionTrust::new(
        anchor.historical_key,
        activation,
        anchor.epoch_length,
    );
    for evidence in successors {
        epoch = epoch
            .checked_add(1)
            .ok_or(ClientError::InvalidResponse("ML-DSA epoch overflow"))?;
        let successor = verify_mldsa65_successor(evidence?.as_ref(), &policy, epoch)?;
        policy = policy
            .with_successor(successor)
            .map_err(|_| ClientError::InvalidResponse("invalid ML-DSA successor schedule"))?;
    }
    if epoch < required_through {
        return Err(vera_domain::LightBlockError::UntrustedFinalityEpoch(required_through).into());
    }
    Ok(policy)
}

#[cfg(feature = "post-quantum")]
fn decode_checkpoint_evidence(
    evidence: &[u8],
) -> Result<vera_permission::RecordResponse, ClientError> {
    if evidence.len() > vera_permission::RECORD_RESPONSE_BYTES {
        return Err(vera_permission::PermissionError::Limit.into());
    }
    Ok(serde_json::from_slice(evidence)?)
}

/// Encode a co-signed rotation for submission by the currently enrolled signer.
#[cfg(feature = "post-quantum")]
pub fn encode_hybrid_command_key_rotation(change: &CommandKeyChange) -> Vec<u8> {
    IVera::rotateHybridCommandKeyCall {
        request: change.encode().into(),
    }
    .abi_encode()
}

/// Sign an explicit request using this key's index in the current operator policy.
pub fn approve_administration(
    request: &AdministrativeRequest,
    signer: u16,
    key: &SigningKey,
) -> Result<OperatorApproval, ClientError> {
    let digest = request
        .signing_digest()
        .map_err(|error| ClientError::Signing(error.to_string()))?;
    let signature: Signature = key
        .sign_prehash(&digest)
        .map_err(|error| ClientError::Signing(error.to_string()))?;
    Ok(OperatorApproval {
        signer,
        signature: hex::encode(signature.to_bytes()),
        webauthn: None,
    })
}

/// Build an approval from a signature made outside this library.
///
/// For operator keys this library cannot hold, such as hardware-backed keys.
/// The operator signs [`AdministrativeRequest::signing_digest`]: ECDSA keys
/// (secp256k1, P-256) as the prehash, Ed25519 keys as the message. `signature`
/// is the raw 64 bytes; either ECDSA `s` is accepted. A signature the key at
/// `signer` in `policy` did not make over this request is an error.
pub fn external_approval(
    request: &AdministrativeRequest,
    policy: &OperatorPolicy,
    signer: u16,
    signature: &[u8],
) -> Result<OperatorApproval, ClientError> {
    let signing = |error: &dyn std::fmt::Display| ClientError::Signing(error.to_string());
    let operator = policy.operator_did(signer).map_err(|e| signing(&e))?;
    let signature =
        vera_crypto::actor::canonical_signature(&operator, signature).map_err(|e| signing(&e))?;
    checked_approval(request, policy, signer, &signature)
}

/// Build an approval from an ASN.1 DER ECDSA signature, as platform key
/// stores return it. See [`external_approval`].
pub fn external_der_approval(
    request: &AdministrativeRequest,
    policy: &OperatorPolicy,
    signer: u16,
    signature: &[u8],
) -> Result<OperatorApproval, ClientError> {
    let signing = |error: &dyn std::fmt::Display| ClientError::Signing(error.to_string());
    let operator = policy.operator_did(signer).map_err(|e| signing(&e))?;
    let signature = vera_crypto::actor::canonical_der_signature(&operator, signature)
        .map_err(|e| signing(&e))?;
    checked_approval(request, policy, signer, &signature)
}

fn checked_approval(
    request: &AdministrativeRequest,
    policy: &OperatorPolicy,
    signer: u16,
    signature: &[u8],
) -> Result<OperatorApproval, ClientError> {
    let digest = request
        .signing_digest()
        .map_err(|error| ClientError::Signing(error.to_string()))?;
    let approval = OperatorApproval {
        signer,
        signature: hex::encode(signature),
        webauthn: None,
    };
    policy
        .verify_approval(&digest, &approval)
        .map_err(|error| ClientError::Signing(error.to_string()))?;
    Ok(approval)
}

/// Operator configuration or certified absence at a finalized revision.
#[derive(Clone, Debug)]
pub struct AdministrationRecord {
    /// Revision authenticating this configuration.
    pub revision: u64,
    /// Execution timestamp of that revision.
    pub timestamp: u64,
    /// Current operator policy and next administrative sequence.
    pub value: Option<AdministrationState>,
}

fn decode_state(bytes: &[u8]) -> Result<AdministrationState, ClientError> {
    let state: AdministrationState = borsh::from_slice(bytes)
        .map_err(|_| ClientError::InvalidResponse("invalid administration encoding"))?;
    state
        .policy
        .validate()
        .map_err(|_| ClientError::InvalidResponse("invalid operator policy"))?;
    Ok(state)
}

/// ACP configuration or certified absence at a finalized revision.
#[derive(Clone, Debug)]
pub struct AcpParameterRecord {
    /// Revision authenticating this configuration.
    pub revision: u64,
    /// Execution timestamp of that revision.
    pub timestamp: u64,
    /// Stored parameters; absence selects `AcpParams::default()` during execution.
    pub value: Option<vera_modules::acp::types::AcpParams>,
}

impl VeraClient {
    /// Read ACP parameters from certified native state, distinguishing absence from corruption.
    pub async fn read_acp_parameters(
        &self,
        minimum: u64,
        trusted: &vera_domain::ConsensusPublicKey,
    ) -> Result<AcpParameterRecord, ClientError> {
        let response = self
            .read_current_record(
                vera_permission::ModuleId::Acp,
                vera_modules::acp::keys::PARAMS_KEY,
                minimum,
                trusted,
                vera_permission::RECORD_PROOF_BYTES,
            )
            .await?;
        let value = response
            .record
            .value
            .as_ref()
            .map(|bytes| {
                borsh::from_slice(bytes)
                    .map_err(|_| ClientError::InvalidResponse("invalid ACP parameter encoding"))
            })
            .transpose()?;
        Ok(AcpParameterRecord {
            revision: response.revision.height,
            timestamp: response.revision.timestamp,
            value,
        })
    }

    /// Verify the current operator policy and sequence using independently configured consensus trust.
    pub async fn read_administration(
        &self,
        minimum: u64,
        trusted: &vera_domain::ConsensusPublicKey,
    ) -> Result<AdministrationRecord, ClientError> {
        self.read_administration_with_trust(minimum, &self.established(trusted))
            .await
    }

    /// Verify the operator policy and sequence against the deployment's configured finality policy.
    pub async fn read_administration_with_trust(
        &self,
        minimum: u64,
        trusted: &(impl vera_domain::FinalityTrust + Sync),
    ) -> Result<AdministrationRecord, ClientError> {
        let response = self
            .read_current_record_with_trust(
                vera_permission::ModuleId::Vera,
                vera_modules::vera::administration::STATE_KEY,
                minimum,
                trusted,
                vera_permission::RECORD_PROOF_BYTES,
            )
            .await?;
        let value = response
            .record
            .value
            .as_ref()
            .map(|bytes| decode_state(bytes))
            .transpose()?;
        Ok(AdministrationRecord {
            revision: response.revision.height,
            timestamp: response.revision.timestamp,
            value,
        })
    }

    /// Fetch the current operator policy and next administrative sequence.
    /// Unauthenticated; the verified read is [`VeraClient::read_administration`].
    pub async fn administration(&self) -> Result<Option<AdministrationState>, ClientError> {
        let result = self
            .view_call(
                VERA_ADDRESS,
                IVera::getAdministrationCall {}.abi_encode().into(),
            )
            .await?;
        let bytes = IVera::getAdministrationCall::abi_decode_returns(&result)
            .map_err(|error| ClientError::AbiDecode(error.to_string()))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Submit operator approvals through an independent BLS submitter.
    pub async fn native_apply_administration(
        &self,
        submitter: &BlsSigner,
        signed: &SignedAdministrativeRequest,
    ) -> Result<TransactionReceipt, ClientError> {
        let calldata = IVera::applyAdministrationCall {
            request: serde_json::to_vec(signed)?.into(),
        }
        .abi_encode();
        self.send_native_precompile_tx(submitter, VERA_ADDRESS, calldata.into())
            .await
    }
}

#[cfg(test)]
mod certified_tests {
    use super::*;

    #[cfg(feature = "post-quantum")]
    #[test]
    fn operator_checkpoint_record_decodes_into_pinned_epoch_trust() {
        use commonware_codec::{Copying, DecodeExt as _};
        use vera_crypto::mldsa65::SigningKey as PostQuantumKey;
        use vera_domain::{BlockId, Mldsa65Checkpoint, Mldsa65EpochTrust};
        let mut identity_bytes = [0x66; 32];
        identity_bytes[0] = 0x58; // Compressed Ed25519 basepoint.
        let identity = vera_domain::PublicKey::decode(Copying(&identity_bytes)).unwrap();
        let public_key = PostQuantumKey::from_seed(&[3; 32]).public_key();
        let independently_known = Mldsa65Checkpoint {
            genesis: BlockId([7; 32].into()),
            epoch: 4,
            validators: vec![(identity, public_key)],
        };
        let published = PublishedCheckpoint {
            genesis_id: [7; 32],
            epoch: 4,
            validators: vec![ValidatorKey {
                identity: identity_bytes,
                public_key,
            }],
        };
        let record = borsh::to_vec(&published).unwrap();
        let decoded = decode_mldsa65_checkpoint(&record).unwrap();
        assert!(Mldsa65EpochTrust::new(independently_known.commitment(), decoded).is_ok());

        let mut malformed = record;
        malformed[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_mldsa65_checkpoint(&malformed).is_err());
    }

    #[test]
    fn operator_signature_matches_previous_version() {
        let secret = [3u8; 32];
        let key = SigningKey::from_slice(&secret).unwrap();
        let request = AdministrativeRequest {
            genesis_id: [1; 32],
            sequence: 7,
            expires_at: 100,
            command: AdministrativeCommand::SetOperationBudget(1024),
        };
        let digest = request.signing_digest().unwrap();
        let approval = approve_administration(&request, 0, &key).unwrap();
        assert_eq!(
            approval.signature,
            "15ffed569f99ef4bcf76a0fa435cf9254a2336f7262cfda2b4135a548079410355d141436ee024325b2849b553e711ce9d2e2b27b20e59b21a8944a1bf6e414a"
        );
        vera_crypto::secp256k1::verify_digest(
            &key.verifying_key().to_sec1_bytes(),
            &digest,
            &hex::decode(&approval.signature).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn an_external_secp256k1_signature_becomes_the_same_approval() {
        let key = SigningKey::from_slice(&[3; 32]).unwrap();
        let policy = OperatorPolicy {
            threshold: 1,
            keys: vec![hex::encode(key.verifying_key().to_sec1_bytes())],
        };
        let request = AdministrativeRequest {
            genesis_id: [1; 32],
            sequence: 7,
            expires_at: 100,
            command: AdministrativeCommand::SetOperationBudget(1024),
        };
        let own = approve_administration(&request, 0, &key).unwrap();
        let signature: k256::ecdsa::Signature = key
            .sign_prehash(&request.signing_digest().unwrap())
            .unwrap();
        let low = signature.normalize_s();
        let high = k256::ecdsa::Signature::from_scalars(low.r(), -*low.s()).unwrap();
        for raw in [low.to_vec(), high.to_vec()] {
            assert_eq!(external_approval(&request, &policy, 0, &raw).unwrap(), own);
        }
        let der = low.to_der();
        assert_eq!(
            external_der_approval(&request, &policy, 0, der.as_bytes()).unwrap(),
            own
        );
        assert!(external_approval(&request, &policy, 1, &low.to_vec()).is_err());
        let other = AdministrativeRequest {
            sequence: 8,
            ..request
        };
        assert!(external_approval(&other, &policy, 0, &low.to_vec()).is_err());
    }

    #[test]
    fn certified_administration_rejects_malformed_policy_and_encoding() {
        let key = SigningKey::from_bytes((&[1u8; 32]).into()).unwrap();
        let mut state = AdministrationState {
            policy: OperatorPolicy {
                threshold: 1,
                keys: vec![hex::encode(key.verifying_key().to_sec1_bytes())],
            },
            sequence: 7,
            membership_policy: Some([3; 32]),
        };
        let bytes = borsh::to_vec(&state).unwrap();
        assert_eq!(decode_state(&bytes).unwrap(), state);
        assert!(decode_state(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode_state(&trailing).is_err());
        state.policy.threshold = 0;
        assert!(decode_state(&borsh::to_vec(&state).unwrap()).is_err());
        state.policy.threshold = 1;
        state.policy.keys.push(state.policy.keys[0].clone());
        assert!(decode_state(&borsh::to_vec(&state).unwrap()).is_err());
    }
}
