//! An anchor submission and its verification against the anchored deployment's
//! key or the committee of the revision's epoch.
//!
//! The identity module records anchors without consensus types; finality and
//! ancestry are verified here, before the module sees the revision.

use std::num::NonZeroU64;

use alloy_primitives::B256;
use commonware_codec::{DecodeExt as _, FixedSize as _};
use vera_domain::{
    AncestryProof, Block, BlockId, ConsensusPublicKey, FinalizedArtifacts, LightBlockError,
    Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust, PublicKey, TermError,
    verify_finalized_artifacts,
};
use vera_modules::vera::VeraModule;
use vera_modules::vera::anchors::{
    AnchorError, CONSENSUS_KEY_BYTES, CertifiedBy, DeploymentRecord, MAX_ANCHOR_ARTIFACT_BYTES,
    VerifiedRevision,
};
use vera_modules::vera::mldsa65::{PublishedCheckpoint, ValidatorKey};
use vera_permission::mldsa65::EvidenceError;

const _: () = assert!(ConsensusPublicKey::SIZE == CONSENSUS_KEY_BYTES);

/// A deployment and the finality artifacts of one of its revisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnchorSubmission {
    /// The deployment's identifier.
    pub(crate) deployment: B256,
    /// The revision and its finalization.
    pub(crate) artifacts: FinalizedArtifacts,
}

/// A verified submission: the finalized block and what finalized it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedSubmission {
    /// The finalized block.
    pub(crate) block: Block,
    /// The block's identifier.
    pub(crate) block_hash: B256,
    /// The key, committee or home device that finalized it.
    pub(crate) certified_by: CertifiedBy,
}

/// Why an anchor submission is refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AnchorRefusal {
    /// The identity module refused the submission or its stored record.
    #[error(transparent)]
    Anchor(#[from] AnchorError),
    /// The revision is not finalized under the consensus key or committee.
    #[error("revision is not finalized under the deployment's key or committee: {0}")]
    Finality(#[from] LightBlockError),
    /// The term certificate is approved neither under the deployment's operator
    /// policy nor by its registered devices.
    #[error("term certificate does not verify: {0}")]
    Term(#[from] TermError),
    /// The term certificate does not decode.
    #[error("term certificate does not decode")]
    Certificate,
    /// A committee's record is not certified by the committee before it.
    #[error("committee evidence does not verify: {0}")]
    Successor(#[from] EvidenceError),
}

impl AnchorSubmission {
    /// Check the size and verify the revision's finalization under what the
    /// deployment is registered with: its consensus key, or the committee of
    /// the certificate's epoch that `module` holds.
    pub(crate) fn verify(
        &self,
        registered: &DeploymentRecord,
        module: &VeraModule,
    ) -> Result<VerifiedSubmission, AnchorRefusal> {
        if self.artifacts.encoded_len() > MAX_ANCHOR_ARTIFACT_BYTES {
            return Err(AnchorError::TooLarge.into());
        }
        let Some(finality) = registered.finality else {
            let key = consensus_key(registered)?;
            let (block, block_hash) = verify_finalized_artifacts(&self.artifacts, &key)?;
            return Ok(VerifiedSubmission {
                block,
                block_hash,
                certified_by: CertifiedBy::Threshold,
            });
        };
        let epoch_length =
            NonZeroU64::new(finality.epoch_length).ok_or(AnchorError::MalformedRecord)?;
        let epoch = self.artifacts.certified_epoch()?;
        let trust = if epoch < finality.activation_epoch {
            let first = committee(module.committee_at(registered, finality.activation_epoch)?)?;
            Mldsa65TransitionTrust::new(consensus_key(registered)?, first, epoch_length)
        } else {
            let committee = committee(module.committee_at(registered, epoch)?)?;
            Mldsa65TransitionTrust::post_quantum_only(committee, epoch_length)
        };
        let (block, block_hash, signer) = trust.finalized_artifacts_signed(&self.artifacts)?;
        let certified_by = match (trust.checkpoint_at(epoch), signer) {
            (None, _) => CertifiedBy::Threshold,
            (Some(committee), None) => CertifiedBy::Committee {
                epoch,
                committee: committee.commitment(),
            },
            (Some(committee), Some(signer)) => CertifiedBy::Home {
                epoch,
                committee: committee.commitment(),
                device: B256::from_slice(signer.device.as_ref()),
            },
        };
        Ok(VerifiedSubmission {
            block,
            block_hash,
            certified_by,
        })
    }
}

fn consensus_key(registered: &DeploymentRecord) -> Result<ConsensusPublicKey, AnchorError> {
    let key = registered
        .consensus_key
        .as_ref()
        .ok_or(AnchorError::MalformedRecord)?;
    ConsensusPublicKey::decode(commonware_codec::Copying(&key[..]))
        .map_err(|_| AnchorError::InvalidConsensusKey)
}

/// The verifier of a committee record the identity module holds.
pub(crate) fn committee(record: PublishedCheckpoint) -> Result<Mldsa65EpochTrust, AnchorError> {
    let validators = record
        .validators
        .iter()
        .map(|validator| {
            PublicKey::decode(commonware_codec::Copying(&validator.identity[..]))
                .map(|identity| (identity, validator.public_key))
                .map_err(|_| AnchorError::MalformedRecord)
        })
        .collect::<Result<_, _>>()?;
    let checkpoint = Mldsa65Checkpoint {
        genesis: BlockId(B256::from(record.genesis_id)),
        epoch: record.epoch,
        scheme: record.scheme,
        validators,
    };
    Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint)
        .map_err(|_| AnchorError::MalformedRecord)
}

/// The identity module's record of a committee a verifier authenticated.
pub(crate) fn published(checkpoint: &Mldsa65Checkpoint) -> PublishedCheckpoint {
    PublishedCheckpoint {
        genesis_id: checkpoint.genesis.0.0,
        epoch: checkpoint.epoch,
        scheme: checkpoint.scheme,
        validators: checkpoint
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
    }
}

impl VerifiedSubmission {
    /// The revision to record. Its ancestor is the block `ancestor` at
    /// `height` when `proof` shows that block to be an ancestor of the
    /// finalized one, and absent otherwise.
    pub(crate) fn revision(&self, height: u64, ancestor: B256, proof: &[u8]) -> VerifiedRevision {
        let proven = AncestryProof::decode(proof)
            .is_ok_and(|proof| self.block.has_ancestor(height, &BlockId(ancestor), &proof));
        VerifiedRevision {
            height: self.block.height,
            block_hash: self.block_hash,
            term: self.block.term,
            timestamp: self.block.timestamp,
            module_state_root: self.block.module_state_root,
            ancestor: proven.then_some((height, ancestor)),
            certified_by: self.certified_by,
        }
    }
}
