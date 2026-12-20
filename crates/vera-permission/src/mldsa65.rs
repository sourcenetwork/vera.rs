//! Offline verification of ML-DSA-65 committee publications.

use std::num::NonZeroU64;

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use vera_domain::{
    BlockId, CommitteeScheme, ConsensusPublicKey, GenesisTrust, LightBlockError,
    Mldsa65ActivationPin, Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust, ModuleId,
    PublicKey, UnknownCommitteeScheme,
};
use vera_modules::vera::mldsa65::{
    CHECKPOINT_KEY, PublishedCheckpoint, ValidatorKey, successor_checkpoint_key,
};

use crate::{PermissionError, RECORD_PROOF_BYTES, RECORD_RESPONSE_BYTES, RecordResponse};

/// Failure to authenticate a committee publication.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    /// The evidence JSON could not be decoded.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// The supplied proof failed verification or exceeded the size limit.
    #[error(transparent)]
    Proof(#[from] PermissionError),
    /// The finalization certificate failed verification.
    #[error(transparent)]
    Finalization(#[from] LightBlockError),
    /// The record names a committee signature scheme this build does not verify.
    #[error(transparent)]
    Scheme(#[from] UnknownCommitteeScheme),
    /// The record is missing, malformed, or disagrees with trusted configuration.
    #[error("{0}")]
    Invalid(&'static str),
}

/// Decode a native checkpoint record before checking an independently trusted commitment.
pub fn decode_mldsa65_checkpoint(bytes: &[u8]) -> Result<Mldsa65Checkpoint, EvidenceError> {
    if let Some(&scheme) = bytes.get(40) {
        CommitteeScheme::try_from(scheme)?;
    }
    let checkpoint = PublishedCheckpoint::decode(bytes)
        .map_err(|_| EvidenceError::Invalid("invalid ML-DSA checkpoint record"))?;
    let validators = checkpoint
        .validators
        .into_iter()
        .map(|validator| {
            PublicKey::decode(Copying(&validator.identity))
                .map(|identity| (identity, validator.public_key))
                .map_err(|_| EvidenceError::Invalid("invalid ML-DSA validator identity"))
        })
        .collect::<Result<_, _>>()?;
    Ok(Mldsa65Checkpoint {
        genesis: BlockId(checkpoint.genesis_id.into()),
        epoch: checkpoint.epoch,
        scheme: checkpoint.scheme,
        validators,
    })
}

/// Authenticate an offline ML-DSA-65 activation record against deployment trust.
///
/// `evidence` is a JSON-encoded [`RecordResponse`]. Inputs over
/// [`RECORD_RESPONSE_BYTES`] are rejected before parsing.
/// This requires the exact directory to have been certified by the BLS quorum
/// before activation. Obtain the commitment, deployment, and epoch length from
/// trusted configuration. Update them only by an authenticated operator action.
pub fn verify_mldsa65_activation(
    evidence: &[u8],
    genesis: BlockId,
    epoch_length: NonZeroU64,
    historical_key: &ConsensusPublicKey,
    pinned_commitment: B256,
) -> Result<Mldsa65EpochTrust, EvidenceError> {
    let evidence = decode_checkpoint_evidence(evidence)?;
    let bytes = evidence
        .record
        .value
        .as_deref()
        .ok_or(EvidenceError::Invalid("missing ML-DSA activation record"))?;
    let checkpoint = decode_mldsa65_checkpoint(bytes)?;
    if checkpoint.genesis != genesis {
        return Err(EvidenceError::Invalid(
            "ML-DSA activation deployment differs",
        ));
    }
    let trust = Mldsa65EpochTrust::new(pinned_commitment, checkpoint)
        .map_err(|_| EvidenceError::Invalid("ML-DSA activation checkpoint differs from pin"))?;
    let block =
        trust.finalized_before_activation(&evidence.revision, historical_key, epoch_length)?;
    evidence.record.verify(
        block.module_state_root,
        ModuleId::Vera,
        CHECKPOINT_KEY,
        RECORD_PROOF_BYTES,
    )?;
    Ok(trust)
}

/// Authenticate a home's committee of epoch 0 against the commitment its host
/// derived from the genesis record.
///
/// `record` is the borsh-encoded committee of epoch 0 under the home rule. No
/// block certifies it: the genesis record lists it, and a verifier that pins
/// the record and the genesis block's identifier holds it already.
pub fn verify_mldsa65_genesis_activation(
    record: &[u8],
    genesis: BlockId,
    pinned_commitment: B256,
) -> Result<Mldsa65EpochTrust, EvidenceError> {
    let checkpoint = decode_mldsa65_checkpoint(record)?;
    if checkpoint.genesis != genesis
        || checkpoint.epoch != 0
        || checkpoint.scheme != CommitteeScheme::HomeMlDsa65
    {
        return Err(EvidenceError::Invalid(
            "a genesis committee is a home's committee of epoch 0 in this deployment",
        ));
    }
    Mldsa65EpochTrust::new(pinned_commitment, checkpoint)
        .map_err(|_| EvidenceError::Invalid("the genesis committee differs from its pin"))
}

/// Establish ML-DSA-65 finality from a deployment's genesis record and its
/// activation pin, with the activation committee's record evidence.
///
/// `evidence` is the JSON record response a node serves for the activation
/// epoch (`vera_getMldsa65CommitteeEvidence`); it establishes nothing by
/// itself. The deployment's identifier is the one the pinned commitment binds,
/// and the record must be certified under the genesis key before activation.
/// Revisions before activation verify under the genesis key, revisions of the
/// activation epoch under the committee; add later committees with
/// [`verify_mldsa65_successor`].
pub fn verify_mldsa65_activation_from_genesis(
    evidence: &[u8],
    genesis: &GenesisTrust,
    pin: &Mldsa65ActivationPin,
) -> Result<Mldsa65TransitionTrust, EvidenceError> {
    let record = decode_checkpoint_evidence(evidence)?;
    let bytes = record
        .record
        .value
        .as_deref()
        .ok_or(EvidenceError::Invalid("missing ML-DSA activation record"))?;
    let checkpoint = decode_mldsa65_checkpoint(bytes)?;
    if checkpoint.epoch != pin.epoch {
        return Err(EvidenceError::Invalid(
            "ML-DSA activation epoch differs from pin",
        ));
    }
    if checkpoint.scheme != pin.scheme {
        return Err(EvidenceError::Invalid(
            "ML-DSA activation scheme differs from pin",
        ));
    }
    let activation = verify_mldsa65_activation(
        evidence,
        checkpoint.genesis,
        genesis.epoch_length,
        &genesis.consensus_key,
        pin.commitment,
    )?;
    Ok(Mldsa65TransitionTrust::new(
        genesis.consensus_key,
        activation,
        genesis.epoch_length,
    ))
}

/// Authenticate a successor directory under the immediately preceding ML-DSA committee.
///
/// `evidence` is a JSON-encoded native record response captured before the successor
/// epoch starts. The caller supplies a trusted verification policy for its predecessor.
///
/// A successor keeps its predecessor's signature scheme. In a home, where one
/// listed device signs, the signer must be the device that holds the term of
/// the certifying block as far as the policy's [`vera_domain::HomeTerms`] know
/// it, and a committee that differs from its predecessor needs a known holder:
/// a listed device that does not hold the term certifies no committee.
pub fn verify_mldsa65_successor(
    evidence: &[u8],
    policy: &Mldsa65TransitionTrust,
    epoch: u64,
) -> Result<Mldsa65EpochTrust, EvidenceError> {
    let evidence = decode_checkpoint_evidence(evidence)?;
    let (block, signer) = policy.finalized_for_successor(&evidence.revision, epoch)?;
    let key = successor_checkpoint_key(epoch);
    evidence.record.verify(
        block.module_state_root,
        ModuleId::Vera,
        &key,
        RECORD_PROOF_BYTES,
    )?;
    let bytes = evidence
        .record
        .value
        .as_deref()
        .ok_or(EvidenceError::Invalid("missing ML-DSA successor record"))?;
    let previous = epoch
        .checked_sub(1)
        .and_then(|epoch| policy.checkpoint_at(epoch))
        .ok_or(EvidenceError::Invalid("missing authenticated predecessor"))?;
    let checkpoint = successor_checkpoint(bytes, previous, epoch)?;
    if checkpoint.genesis != policy.genesis() || checkpoint.epoch != epoch {
        return Err(EvidenceError::Invalid(
            "ML-DSA successor deployment or epoch differs",
        ));
    }
    if checkpoint.scheme != previous.scheme {
        return Err(LightBlockError::SchemeChange.into());
    }
    if let Some(signer) = &signer {
        let changed = checkpoint.validators != previous.validators;
        policy.home_terms().certifies(signer, changed)?;
    }
    let artifacts = evidence.revision.artifacts()?;
    let certifying_block =
        alloy_primitives::keccak256(artifacts.descendants.last().unwrap_or(&artifacts.block));
    Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint)
        .map(|trust| trust.with_certifying_block(certifying_block))
        .map_err(|_| EvidenceError::Invalid("invalid certified ML-DSA successor"))
}

/// The committee of `epoch` that the successor record `bytes` states after
/// `previous`: the full record, or `previous` again when the record is the
/// 32-byte digest of an unchanged committee.
pub fn successor_checkpoint(
    bytes: &[u8],
    previous: &Mldsa65Checkpoint,
    epoch: u64,
) -> Result<Mldsa65Checkpoint, EvidenceError> {
    if bytes.len() != 32 {
        return decode_mldsa65_checkpoint(bytes);
    }
    let unchanged = PublishedCheckpoint {
        genesis_id: previous.genesis.0.0,
        epoch,
        scheme: previous.scheme,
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
        .map_err(|_| EvidenceError::Invalid("invalid unchanged ML-DSA successor"))?
        .as_slice()
        != bytes
    {
        return Err(EvidenceError::Invalid(
            "ML-DSA successor digest differs from predecessor",
        ));
    }
    Ok(Mldsa65Checkpoint {
        genesis: previous.genesis,
        epoch,
        scheme: previous.scheme,
        validators: previous.validators.clone(),
    })
}

fn decode_checkpoint_evidence(evidence: &[u8]) -> Result<RecordResponse, EvidenceError> {
    if evidence.len() > RECORD_RESPONSE_BYTES {
        return Err(PermissionError::Limit.into());
    }
    Ok(serde_json::from_slice(evidence)?)
}

#[cfg(test)]
mod tests {
    use vera_crypto::mldsa65::PUBLIC_KEY_BYTES;

    use super::*;

    #[test]
    fn a_checkpoint_of_an_unknown_scheme_is_refused_by_its_byte() {
        let checkpoint = PublishedCheckpoint {
            genesis_id: [7; 32],
            epoch: 3,
            scheme: CommitteeScheme::MlDsa65,
            validators: vec![ValidatorKey {
                identity: {
                    use commonware_cryptography::Signer as _;
                    commonware_cryptography::ed25519::PrivateKey::from_seed(5)
                        .public_key()
                        .as_ref()
                        .try_into()
                        .unwrap()
                },
                public_key: [9; PUBLIC_KEY_BYTES],
            }],
        };
        let mut bytes = borsh::to_vec(&checkpoint).unwrap();
        assert_eq!(bytes[40], CommitteeScheme::MlDsa65.byte());
        assert_eq!(
            decode_mldsa65_checkpoint(&bytes).unwrap().scheme,
            CommitteeScheme::MlDsa65
        );
        bytes[40] = CommitteeScheme::HomeMlDsa65.byte();
        assert_eq!(
            decode_mldsa65_checkpoint(&bytes).unwrap().scheme,
            CommitteeScheme::HomeMlDsa65
        );
        for unknown in [0, 3, u8::MAX] {
            bytes[40] = unknown;
            assert!(matches!(
                decode_mldsa65_checkpoint(&bytes),
                Err(EvidenceError::Scheme(UnknownCommitteeScheme(found))) if found == unknown
            ));
            assert!(PublishedCheckpoint::decode(&bytes).is_err());
        }
    }
}
