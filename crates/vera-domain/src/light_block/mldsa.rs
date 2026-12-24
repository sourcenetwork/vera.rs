//! Portable verification for an independently pinned ML-DSA-65 epoch.

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    num::NonZeroU64,
};

use alloy_primitives::{B256, Keccak256, keccak256};
use bytes::Buf as _;
use commonware_codec::{Copying, Encode as _, Read as _, ReadExt as _, ReadRangeExt as _};
use commonware_consensus::simplex::{scheme::Namespace, types::Proposal};
use commonware_cryptography::certificate::Signers;
use commonware_utils::{Faults as _, N3f1, union, union_unique};
use vera_crypto::mldsa65::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, verify};

use super::{
    CertificationTarget, FinalityTrust, FinalizedArtifacts, HomeSigner,
    LIGHT_BLOCK_MAX_PARTICIPANTS, LightBlock, LightBlockError, decode_block, decode_light_block,
    home::{MAX_HOME_VOTERS, verify_home_certificate},
    verify_bls_certificate,
};
use crate::{Block, BlockId, CommitteeScheme, ConsensusDigest, ConsensusPublicKey, PublicKey};

/// One ML-DSA-65 committee, scoped to an epoch of a specific deployment.
#[derive(Clone, Debug)]
pub struct Mldsa65Checkpoint {
    /// Genesis identifier of the deployment the committee may finalize.
    pub genesis: BlockId,
    /// Epoch the committee may finalize.
    pub epoch: u64,
    /// Signature scheme of the committee's keys and of the epoch's certificates.
    pub scheme: CommitteeScheme,
    /// Validator identities and their signing keys in ascending identity order.
    pub validators: Vec<(PublicKey, [u8; PUBLIC_KEY_BYTES])>,
}

impl Mldsa65Checkpoint {
    /// Commitment to the deployment, epoch and ordered ML-DSA-65 committee.
    ///
    /// Distribute this commitment through an independent authenticated channel.
    /// Computing it from a checkpoint supplied by an RPC peer cannot establish trust.
    #[must_use]
    pub fn commitment(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"vera/pq-finality-checkpoint/v2");
        hasher.update(self.genesis.0);
        hasher.update(self.epoch.to_be_bytes());
        hasher.update([self.scheme.byte()]);
        hasher.update((self.validators.len() as u64).to_be_bytes());
        for (identity, signing_key) in &self.validators {
            hasher.update(identity.as_ref());
            hasher.update(signing_key);
        }
        hasher.finalize()
    }

    fn validator_key(&self, identity: &PublicKey) -> Option<&[u8; PUBLIC_KEY_BYTES]> {
        self.validators
            .binary_search_by(|(candidate, _)| candidate.cmp(identity))
            .ok()
            .map(|index| &self.validators[index].1)
    }

    /// Simplex signing namespace for this deployment's ML-DSA-65 certificates.
    #[must_use]
    pub fn simplex_namespace(&self) -> Vec<u8> {
        union(
            b"_COMMONWARE_VERA_SIMPLEX_ML_DSA_65:",
            self.genesis.0.as_slice(),
        )
    }
}

/// A checkpoint could not establish or extend the configured finality authority.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Mldsa65CheckpointError {
    /// The committee is empty or exceeds the supported validator limit.
    #[error("invalid ML-DSA-65 finality committee size")]
    CommitteeSize,
    /// Validator identities are duplicated or out of canonical order.
    #[error("validator identities must be distinct and sorted")]
    ValidatorOrder,
    /// Multiple validators have the same signing key.
    #[error("validators must have distinct ML-DSA-65 signing keys")]
    DuplicateSigningKey,
    /// The claimed checkpoint has a different commitment.
    #[error("ML-DSA-65 finality checkpoint does not match the trusted commitment")]
    CommitmentMismatch,
    /// A successor checkpoint belongs to a different deployment.
    #[error("ML-DSA-65 successor checkpoint belongs to another deployment")]
    WrongDeployment,
    /// A successor checkpoint would authorize an epoch at or before activation.
    #[error("ML-DSA-65 successor epoch {epoch} must follow activation epoch {activation}")]
    BeforeSuccessorEpoch {
        /// Epoch of the supplied checkpoint.
        epoch: u64,
        /// First epoch that uses ML-DSA-65 finality.
        activation: u64,
    },
    /// An epoch already has a pinned committee.
    #[error("ML-DSA-65 finality committee for epoch {0} is already pinned")]
    DuplicateEpoch(u64),
    /// The validator replacement needs an authenticated committee for this epoch.
    #[error("validator replacement requires an authenticated committee for epoch {0}")]
    MissingReplacementCommittee(u64),
    /// The predecessor and successor do not assign the two named identities exclusively.
    #[error("the outgoing and replacement identities do not match the adjacent committees")]
    InvalidValidatorReplacement,
    /// A current or outgoing voter key was carried across the identity replacement.
    #[error("validator replacement reuses a voter key across identities")]
    ReusedReplacementKey,
}

/// Verify finality against a checkpoint that matches an independently trusted commitment.
#[derive(Clone, Debug)]
pub struct Mldsa65EpochTrust {
    home: super::HomeTerms,
    checkpoint: Mldsa65Checkpoint,
    namespace: Namespace,
    certifying_block: Option<B256>,
}

impl Mldsa65EpochTrust {
    pub(crate) fn committee_size(&self) -> std::num::NonZeroU32 {
        let count = u32::try_from(self.checkpoint.validators.len()).expect("bounded validator set");
        std::num::NonZeroU32::new(count).expect("nonempty validator set")
    }

    /// Whether the committee was certified by the exact block at the handoff.
    #[must_use]
    pub fn certified_at(&self, cut: crate::TermCut) -> bool {
        self.certifying_block == Some(cut.block)
    }

    /// Validate the checkpoint and bind it to the independently trusted commitment.
    pub fn new(
        trusted_commitment: B256,
        checkpoint: Mldsa65Checkpoint,
    ) -> Result<Self, Mldsa65CheckpointError> {
        let validators = &checkpoint.validators;
        let limit = match checkpoint.scheme {
            CommitteeScheme::MlDsa65 => LIGHT_BLOCK_MAX_PARTICIPANTS as usize,
            CommitteeScheme::HomeMlDsa65 => MAX_HOME_VOTERS,
        };
        if validators.is_empty() || validators.len() > limit {
            return Err(Mldsa65CheckpointError::CommitteeSize);
        }
        if !validators.windows(2).all(|pair| pair[0].0 < pair[1].0) {
            return Err(Mldsa65CheckpointError::ValidatorOrder);
        }
        if validators
            .iter()
            .map(|(_, key)| key)
            .collect::<BTreeSet<_>>()
            .len()
            != validators.len()
        {
            return Err(Mldsa65CheckpointError::DuplicateSigningKey);
        }
        if checkpoint.commitment() != trusted_commitment {
            return Err(Mldsa65CheckpointError::CommitmentMismatch);
        }
        let namespace = Namespace::new(&checkpoint.simplex_namespace());
        Ok(Self {
            home: super::HomeTerms::unknown(),
            checkpoint,
            namespace,
            certifying_block: None,
        })
    }

    /// Supply the independently verified term history for a home committee.
    #[must_use]
    pub fn with_home_terms(mut self, terms: super::HomeTerms) -> Self {
        self.home = terms;
        self
    }

    /// Bind a successor to the block whose certificate authenticated it.
    #[must_use]
    pub const fn with_certifying_block(mut self, hash: B256) -> Self {
        self.certifying_block = Some(hash);
        self
    }

    /// The deployment and ordered committee authenticated by this pin.
    #[must_use]
    pub const fn checkpoint(&self) -> &Mldsa65Checkpoint {
        &self.checkpoint
    }

    /// Verify evidence that predates this committee's activation.
    ///
    /// Both the revision and any certifying descendant must derive their epoch
    /// from the authenticated genesis epoch length. The certificate must come
    /// from before activation, even when it certifies an older revision.
    pub fn finalized_before_activation(
        &self,
        light: &LightBlock,
        historical_key: &ConsensusPublicKey,
        epoch_length: NonZeroU64,
    ) -> Result<Block, LightBlockError> {
        let (block, hash, artifacts) = decode_light_block(light)?;
        let target = checked_epoch_target(&block, hash, &artifacts, epoch_length)?;
        let epoch = target.proposal.round.epoch().get();
        if epoch >= self.checkpoint.epoch {
            return Err(LightBlockError::UntrustedFinalityEpoch(epoch));
        }
        verify_bls_certificate(&target, &artifacts, historical_key)?;
        Ok(block)
    }

    /// Verify raw artifacts and return the requested revision and its identifier.
    pub fn finalized_artifacts(
        &self,
        artifacts: &FinalizedArtifacts,
    ) -> Result<(Block, B256), LightBlockError> {
        artifacts.check_limits()?;
        let hash = keccak256(&artifacts.block);
        let block = decode_block(&artifacts.block)?;
        self.verify_certified(&block, hash, artifacts)?;
        Ok((block, hash))
    }

    fn verify_certified(
        &self,
        block: &Block,
        hash: B256,
        artifacts: &FinalizedArtifacts,
    ) -> Result<Option<HomeSigner>, LightBlockError> {
        let target = CertificationTarget::from_ancestry(block, hash, &artifacts.descendants)?;
        self.verify_certificate(&target, artifacts)
    }

    fn verify_certificate(
        &self,
        target: &CertificationTarget,
        artifacts: &FinalizedArtifacts,
    ) -> Result<Option<HomeSigner>, LightBlockError> {
        let epoch = target.proposal.round.epoch().get();
        if epoch != self.checkpoint.epoch {
            return Err(LightBlockError::UntrustedFinalityEpoch(epoch));
        }
        if !artifacts.epoch_material.is_empty() {
            return Err(LightBlockError::EpochMaterial(
                "ML-DSA-65 finality uses the trusted checkpoint's committee".into(),
            ));
        }
        match self.checkpoint.scheme {
            CommitteeScheme::MlDsa65 => self
                .verify_mldsa65_certificate(target, artifacts)
                .map(|()| None),
            CommitteeScheme::HomeMlDsa65 => {
                let validators = &self.checkpoint.validators;
                let index = verify_home_certificate(
                    validators,
                    &self.namespace.finalize,
                    target,
                    artifacts,
                )?;
                Ok(Some(HomeSigner {
                    device: validators[index].0.clone(),
                    term: target.term,
                    height: target.height,
                }))
            }
        }
    }

    /// Decode and verify an ML-DSA-65 certificate: the signer bitmap and one
    /// signature per signer over the finalize message.
    fn verify_mldsa65_certificate(
        &self,
        target: &CertificationTarget,
        artifacts: &FinalizedArtifacts,
    ) -> Result<(), LightBlockError> {
        let mut input = Copying(&artifacts.finalization);
        let proposal = Proposal::<ConsensusDigest>::read(&mut input)?;
        target.bind_proposal(&proposal)?;

        let validators = &self.checkpoint.validators;
        let signers = Signers::read_cfg(&mut input, &validators.len())?;
        if signers.len() != validators.len()
            || signers.count() < N3f1::quorum(self.committee_size()) as usize
        {
            return Err(LightBlockError::InvalidCertificate);
        }
        let signatures = Vec::<[u8; SIGNATURE_BYTES]>::read_range(&mut input, ..=validators.len())?;
        if signatures.len() != signers.count() || input.has_remaining() {
            return Err(LightBlockError::InvalidCertificate);
        }

        let message = union_unique(&self.namespace.finalize, &proposal.encode());
        for (signer, signature) in signers.iter().zip(&signatures) {
            let (_, signing_key) = &validators[signer.get() as usize];
            verify(signing_key, &message, signature)
                .map_err(|_| LightBlockError::InvalidCertificate)?;
        }
        Ok(())
    }
}

impl FinalityTrust for Mldsa65EpochTrust {
    fn home_terms(&self) -> Option<super::HomeTerms> {
        (self.checkpoint.scheme == CommitteeScheme::HomeMlDsa65).then(|| self.home.clone())
    }

    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        let (block, signer) = self.finalized_block_signed(light)?;
        if let Some(signer) = signer {
            FinalityTrust::home_terms(self)
                .ok_or(LightBlockError::InvalidCertificate)?
                .verify_revision(&block, &signer, light)?;
        }
        Ok(block)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        let (block, hash, artifacts) = decode_light_block(light)?;
        let signer = self.verify_certified(&block, hash, &artifacts)?;
        Ok((block, signer))
    }
}

/// Verify historical BLS evidence and independently pinned ML-DSA-65 committees.
///
/// An optional legacy key authorizes historical signatures before activation.
/// The committees each authorize one epoch. Unknown post-activation epochs fail closed.
#[derive(Clone, Debug)]
pub struct Mldsa65TransitionTrust {
    historical_key: Option<ConsensusPublicKey>,
    activation: Mldsa65EpochTrust,
    successors: BTreeMap<u64, Mldsa65EpochTrust>,
    epoch_length: NonZeroU64,
    home: super::HomeTerms,
}

impl Mldsa65TransitionTrust {
    /// Trust the historical key before the epoch in the pinned checkpoint.
    ///
    /// Obtain the fixed epoch length from independently authenticated genesis
    /// settings. An epoch claimed by the proof cannot change the activation height.
    #[must_use]
    pub const fn new(
        historical_key: ConsensusPublicKey,
        activation: Mldsa65EpochTrust,
        epoch_length: NonZeroU64,
    ) -> Self {
        Self::from_policy(Some(historical_key), activation, epoch_length)
    }

    /// Bootstrap from an independently authenticated checkpoint and genesis epoch length.
    ///
    /// The certifying block must be in a pinned ML-DSA-65 epoch. A pre-activation
    /// revision can still be read with cryptographically linked descendant evidence.
    #[must_use]
    pub const fn post_quantum_only(
        activation: Mldsa65EpochTrust,
        epoch_length: NonZeroU64,
    ) -> Self {
        Self::from_policy(None, activation, epoch_length)
    }

    const fn from_policy(
        historical_key: Option<ConsensusPublicKey>,
        activation: Mldsa65EpochTrust,
        epoch_length: NonZeroU64,
    ) -> Self {
        Self {
            historical_key,
            activation,
            successors: BTreeMap::new(),
            epoch_length,
            home: super::HomeTerms::unknown(),
        }
    }

    /// Judge the certifier of a home's next committee against `terms`: the
    /// creator and the term certificates the caller verified.
    ///
    /// Without them a home's schedule extends only by an unchanged committee.
    #[must_use]
    pub fn with_home_terms(mut self, terms: super::HomeTerms) -> Self {
        self.set_home_terms(terms);
        self
    }

    /// Replace the terms a home's successors are judged against.
    /// Newly learned cuts invalidate the same successors as individual handoffs.
    pub fn set_home_terms(&mut self, terms: super::HomeTerms) {
        if !self.successors.is_empty() && self.home != terms {
            for change in terms.changes() {
                self.hold_term(*change);
            }
        }
        self.home = terms;
    }

    /// Hold a verified term change, discarding successors whose boundary
    /// could belong to the superseded branch above its cut.
    pub fn hold_term(&mut self, change: crate::TermChange) {
        self.hold_term_and_prune(change);
    }

    /// The committee certified at this home boundary, if it is not loaded yet.
    #[must_use]
    pub fn missing_boundary_successor(&self, cut: crate::TermCut) -> Option<u64> {
        let height = cut.height.checked_add(1)?;
        let next = height / self.epoch_length;
        (self.activation.checkpoint.scheme == CommitteeScheme::HomeMlDsa65
            && height % self.epoch_length == 0
            && next == self.latest_epoch().checked_add(1)?)
        .then_some(next)
    }

    /// Apply a verified change and return the first successor epoch that
    /// must be invalidated, including evidence beyond the loaded schedule.
    pub fn hold_term_and_prune(&mut self, change: crate::TermChange) -> Option<u64> {
        let inserted = self.home.insert(change);
        if self.activation.checkpoint.scheme != CommitteeScheme::HomeMlDsa65 {
            return None;
        }
        let next = (change.cut.height / self.epoch_length).checked_add(1)?;
        if !inserted {
            // A restored term may predate disk cleanup. Replaying it must not
            // discard committees already authenticated under the new holder.
            if self.home.newest() != Some(&change) {
                return None;
            }
            return Some(next.max(self.latest_epoch().checked_add(1)?));
        }
        let boundary = change.cut.height % self.epoch_length == self.epoch_length.get() - 1;
        let keep_next = boundary
            && self
                .successors
                .get(&next)
                .is_some_and(|trust| trust.certified_at(change.cut));
        let first = next.checked_add(u64::from(keep_next))?;
        self.successors.retain(|epoch, _| *epoch < first);
        Some(first)
    }

    /// The terms of the home a successor's certifier is judged against.
    #[must_use]
    pub const fn home_terms(&self) -> &super::HomeTerms {
        &self.home
    }

    /// Add a later committee whose commitment was authenticated independently.
    ///
    /// Gaps remain untrusted. Build the complete policy before handing it to a
    /// client so its caches and in-flight requests use one immutable authority.
    pub fn with_successor(
        mut self,
        successor: Mldsa65EpochTrust,
    ) -> Result<Self, Mldsa65CheckpointError> {
        self.insert_successor(successor)?;
        Ok(self)
    }

    /// Extend the verification policy with an authenticated successor.
    pub fn insert_successor(
        &mut self,
        successor: Mldsa65EpochTrust,
    ) -> Result<(), Mldsa65CheckpointError> {
        if successor.checkpoint.genesis != self.genesis() {
            return Err(Mldsa65CheckpointError::WrongDeployment);
        }
        let epoch = successor.checkpoint.epoch;
        let activation = self.activation.checkpoint.epoch;
        if epoch <= activation {
            return Err(Mldsa65CheckpointError::BeforeSuccessorEpoch { epoch, activation });
        }
        match self.successors.entry(epoch) {
            Entry::Occupied(_) => Err(Mldsa65CheckpointError::DuplicateEpoch(epoch)),
            Entry::Vacant(entry) => {
                entry.insert(successor);
                Ok(())
            }
        }
    }

    /// Deployment identifier authenticated by the pinned checkpoint.
    #[must_use]
    pub const fn genesis(&self) -> BlockId {
        self.activation.checkpoint.genesis
    }

    /// First epoch that requires ML-DSA-65 finality.
    #[must_use]
    pub const fn activation_epoch(&self) -> u64 {
        self.activation.checkpoint.epoch
    }

    /// Latest epoch for which this policy has an authenticated committee.
    #[must_use]
    pub fn latest_epoch(&self) -> u64 {
        self.successors
            .last_key_value()
            .map_or(self.activation_epoch(), |(&epoch, _)| epoch)
    }

    /// Authenticated ML-DSA-65 committees in ascending epoch order.
    pub fn checkpoints(&self) -> impl Iterator<Item = &Mldsa65Checkpoint> {
        std::iter::once(self.activation.checkpoint())
            .chain(self.successors.values().map(Mldsa65EpochTrust::checkpoint))
    }

    /// The authenticated directory for this exact ML-DSA-65 epoch.
    pub fn checkpoint_at(&self, epoch: u64) -> Option<&Mldsa65Checkpoint> {
        self.committee(epoch)
            .ok()
            .map(Mldsa65EpochTrust::checkpoint)
    }

    /// Verify that adjacent authenticated ML-DSA committees replace one validator identity.
    ///
    /// The outgoing identity must leave and the replacement identity must join at
    /// `successor_epoch`. The replacement's voter key must be new to the previous
    /// committee, and no successor may vote with the outgoing validator's key.
    pub fn verify_validator_replacement(
        &self,
        successor_epoch: u64,
        outgoing: &PublicKey,
        replacement: &PublicKey,
    ) -> Result<(), Mldsa65CheckpointError> {
        use Mldsa65CheckpointError::{
            InvalidValidatorReplacement, MissingReplacementCommittee, ReusedReplacementKey,
        };

        let predecessor_epoch = successor_epoch
            .checked_sub(1)
            .ok_or(InvalidValidatorReplacement)?;
        let previous = self
            .checkpoint_at(predecessor_epoch)
            .ok_or(MissingReplacementCommittee(predecessor_epoch))?;
        let successor = self
            .checkpoint_at(successor_epoch)
            .ok_or(MissingReplacementCommittee(successor_epoch))?;

        let Some(outgoing_key) = previous.validator_key(outgoing) else {
            return Err(InvalidValidatorReplacement);
        };
        let Some(replacement_key) = successor.validator_key(replacement) else {
            return Err(InvalidValidatorReplacement);
        };
        if previous.validator_key(replacement).is_some()
            || successor.validator_key(outgoing).is_some()
        {
            return Err(InvalidValidatorReplacement);
        }
        if previous
            .validators
            .iter()
            .any(|(_, key)| key == replacement_key)
            || successor
                .validators
                .iter()
                .any(|(_, key)| key == outgoing_key)
        {
            return Err(ReusedReplacementKey);
        }
        Ok(())
    }

    /// Stable identifier of the complete verification policy.
    ///
    /// Durable recovery cursors can bind to this value before reusing records
    /// that were verified by a previous process.
    #[must_use]
    pub fn commitment(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"vera/ml-dsa-65-finality-policy/v1");
        hasher.update(self.epoch_length.get().to_be_bytes());
        match &self.historical_key {
            Some(key) => {
                hasher.update([1]);
                hasher.update(key.encode());
            }
            None => hasher.update([0]),
        }
        hasher.update(self.activation.checkpoint.commitment());
        for successor in self.successors.values() {
            hasher.update(successor.checkpoint.commitment());
        }
        hasher.finalize()
    }

    /// Stable identifier of the policy's root: the epoch length, the historical
    /// key and the activation committee.
    ///
    /// Successors authenticated from the root leave it unchanged, so a durable
    /// cursor bound to it survives a schedule that follows later epochs.
    #[must_use]
    pub fn root_commitment(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"vera/ml-dsa-65-finality-root/v1");
        hasher.update(self.epoch_length.get().to_be_bytes());
        match &self.historical_key {
            Some(key) => {
                hasher.update([1]);
                hasher.update(key.encode());
            }
            None => hasher.update([0]),
        }
        hasher.update(self.activation.checkpoint.commitment());
        hasher.finalize()
    }

    /// Verify raw artifacts and return the requested revision and its identifier.
    ///
    /// In a home's epoch any device key the epoch's committee lists finalizes;
    /// [`Self::finalized_artifacts_signed`] also names the device.
    pub fn finalized_artifacts(
        &self,
        artifacts: &FinalizedArtifacts,
    ) -> Result<(Block, B256), LightBlockError> {
        self.finalized_artifacts_signed(artifacts)
            .map(|(block, hash, _)| (block, hash))
    }

    /// Verify raw artifacts and name the home device that finalized them.
    ///
    /// The signer is `None` in an epoch whose committee signs by quorum.
    pub fn finalized_artifacts_signed(
        &self,
        artifacts: &FinalizedArtifacts,
    ) -> Result<(Block, B256, Option<HomeSigner>), LightBlockError> {
        artifacts.check_limits()?;
        let hash = keccak256(&artifacts.block);
        let block = decode_block(&artifacts.block)?;
        let signer = self.verify_certified(&block, hash, artifacts)?;
        Ok((block, hash, signer))
    }

    /// Verify an epoch transition record under its immediate ML-DSA predecessor.
    ///
    /// The block containing the record may be older than its certifying block.
    /// The certifying epoch must be exactly one before `successor_epoch`.
    /// In a home's epoch the device that signed is returned: the caller
    /// judges it against the home's terms before it trusts the record.
    pub fn finalized_for_successor(
        &self,
        light: &LightBlock,
        successor_epoch: u64,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        let (block, hash, artifacts) = decode_light_block(light)?;
        let target = checked_epoch_target(&block, hash, &artifacts, self.epoch_length)?;
        let epoch = target.proposal.round.epoch().get();
        if epoch.checked_add(1) != Some(successor_epoch) || epoch < self.activation_epoch() {
            return Err(LightBlockError::UntrustedFinalityEpoch(epoch));
        }
        let signer = self
            .committee(epoch)?
            .verify_certificate(&target, &artifacts)?;
        if signer.is_some() {
            self.home.verify_ancestry(&block, &artifacts.descendants)?;
        }
        Ok((block, signer))
    }

    fn committee(&self, epoch: u64) -> Result<&Mldsa65EpochTrust, LightBlockError> {
        if epoch == self.activation_epoch() {
            return Ok(&self.activation);
        }
        self.successors
            .get(&epoch)
            .ok_or(LightBlockError::UntrustedFinalityEpoch(epoch))
    }

    fn verify_certified(
        &self,
        block: &Block,
        hash: B256,
        artifacts: &FinalizedArtifacts,
    ) -> Result<Option<HomeSigner>, LightBlockError> {
        let target = checked_epoch_target(block, hash, artifacts, self.epoch_length)?;
        let epoch = target.proposal.round.epoch().get();
        if epoch < self.activation_epoch() {
            let key = self
                .historical_key
                .as_ref()
                .ok_or(LightBlockError::UntrustedFinalityEpoch(epoch))?;
            verify_bls_certificate(&target, artifacts, key).map(|()| None)
        } else {
            self.committee(epoch)?
                .verify_certificate(&target, artifacts)
        }
    }
}

/// Verify historical finality while a pinned activation is awaiting its checkpoint.
/// A descendant certificate at or after activation always requires ML-DSA evidence.
pub fn verify_before_mldsa65_activation(
    light: &LightBlock,
    key: &ConsensusPublicKey,
    epoch_length: NonZeroU64,
    activation_epoch: u64,
) -> Result<Block, LightBlockError> {
    let (block, hash, artifacts) = decode_light_block(light)?;
    let target = checked_epoch_target(&block, hash, &artifacts, epoch_length)?;
    let epoch = target.proposal.round.epoch().get();
    if epoch >= activation_epoch {
        return Err(LightBlockError::UntrustedFinalityEpoch(epoch));
    }
    verify_bls_certificate(&target, &artifacts, key)?;
    Ok(block)
}

impl FinalityTrust for Mldsa65TransitionTrust {
    fn home_terms(&self) -> Option<super::HomeTerms> {
        (self.activation.checkpoint.scheme == CommitteeScheme::HomeMlDsa65)
            .then(|| self.home.clone())
    }

    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        let (block, signer) = self.finalized_block_signed(light)?;
        if let Some(signer) = signer {
            FinalityTrust::home_terms(self)
                .ok_or(LightBlockError::InvalidCertificate)?
                .verify_revision(&block, &signer, light)?;
        }
        Ok(block)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        let (block, hash, artifacts) = decode_light_block(light)?;
        let signer = self.verify_certified(&block, hash, &artifacts)?;
        Ok((block, signer))
    }
}

fn checked_epoch_target(
    block: &Block,
    hash: B256,
    artifacts: &FinalizedArtifacts,
    epoch_length: NonZeroU64,
) -> Result<CertificationTarget, LightBlockError> {
    CertificationTarget::from_checked_ancestry(block, hash, &artifacts.descendants, |block| {
        let expected = block.height / epoch_length;
        let actual = block.context.round.epoch().get();
        if actual == expected {
            Ok(())
        } else {
            Err(LightBlockError::EpochAtHeight {
                height: block.height,
                expected,
                actual,
            })
        }
    })
}
