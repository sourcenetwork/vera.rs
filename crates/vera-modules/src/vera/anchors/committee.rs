//! The ML-DSA-65 committees of an anchored deployment, epoch by epoch.
//!
//! A deployment that finalizes with ML-DSA-65 is registered with the record
//! of its first ML-DSA epoch (a home's genesis record, or a deployment's
//! activation record). Each later committee is learned from evidence that the
//! committee before it certified the record of the next one, so this
//! deployment holds every committee from the first epoch to the latest it was
//! shown, and verifies an anchor under the committee of the anchor's epoch.
//! A committee is stored once, at the epoch it took effect; the epochs that
//! follow it unchanged share the record.

use alloy_primitives::B256;
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{AnchorError, DeploymentRecord, deployment_key};
use crate::kv_store::ModuleKvStore as _;
use crate::vera::VeraModule;
use crate::vera::devices::MAX_DEVICES;
use crate::vera::mldsa65::{CommitteeScheme, PublishedCheckpoint};

const KEYLESS_NAMESPACE: &[u8] = b"vera/anchor/deployment/v2\0";
const KEY_PREFIX: &[u8] = b"anchor-committee/v1/";

/// The first ML-DSA-65 committee of a deployment, as a registration states it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityRegistration {
    /// Blocks per epoch in the deployment's genesis.
    pub epoch_length: u64,
    /// The committee record of the first ML-DSA epoch (Borsh
    /// `PublishedCheckpoint`) in lowercase hexadecimal: a home's genesis
    /// record, or the activation record a deployment published under BLS.
    pub checkpoint: String,
    /// A home's creator: the device key that holds term 0, which the home's
    /// genesis registry names and its first committee lists. Absent for a
    /// deployment of validators.
    pub creator: Option<[u8; 32]>,
}

/// Where the ML-DSA-65 committees of a registered deployment stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredFinality {
    /// Blocks per epoch.
    pub epoch_length: u64,
    /// The first epoch that finalizes with ML-DSA-65; earlier epochs finalize
    /// with the BLS consensus key.
    pub activation_epoch: u64,
    /// Scheme of the first committee: a home's ([`CommitteeScheme::HomeMlDsa65`])
    /// or a committee's.
    pub scheme: CommitteeScheme,
    /// Commitment of the first committee.
    pub root: B256,
    /// The latest epoch whose committee this deployment holds.
    pub known_epoch: u64,
    /// A home's creator, the device that holds term 0; `None` otherwise.
    pub creator: Option<B256>,
}

impl RegisteredFinality {
    /// Whether the deployment is a home: one voter, any listed device key.
    #[must_use]
    pub fn is_home(&self) -> bool {
        self.scheme == CommitteeScheme::HomeMlDsa65
    }

    /// The epoch of the block at `height`.
    #[must_use]
    pub const fn epoch_of(&self, height: u64) -> u64 {
        height / self.epoch_length
    }
}

/// The identifier of a deployment registered without a consensus key: its
/// genesis block and the commitment of its first ML-DSA-65 committee, neither
/// of which ever changes.
#[must_use]
pub fn keyless_deployment_id(genesis_id: &B256, root: &B256) -> B256 {
    let mut hash = Sha256::new();
    hash.update(KEYLESS_NAMESPACE);
    hash.update(genesis_id);
    hash.update(root);
    B256::from_slice(&hash.finalize())
}

/// Prefix of the committee records of `deployment`; records follow it in epoch order.
#[must_use]
pub fn committee_prefix(deployment: &B256) -> Vec<u8> {
    [KEY_PREFIX, hex::encode(deployment).as_bytes(), b"/"].concat()
}

/// Storage key of the committee of `deployment` that took effect at `epoch`.
#[must_use]
pub fn committee_key(deployment: &B256, epoch: u64) -> Vec<u8> {
    [
        committee_prefix(deployment).as_slice(),
        format!("{epoch:016x}").as_bytes(),
    ]
    .concat()
}

impl FinalityRegistration {
    /// Decode and check the first committee against the registered genesis block.
    pub(super) fn checkpoint(&self, genesis_id: &B256) -> Result<PublishedCheckpoint, AnchorError> {
        let bytes = hex::decode(&self.checkpoint)
            .ok()
            .filter(|bytes| hex::encode(bytes) == self.checkpoint)
            .ok_or(AnchorError::InvalidRegistration)?;
        let checkpoint =
            PublishedCheckpoint::decode(&bytes).map_err(|_| AnchorError::InvalidRegistration)?;
        if self.epoch_length == 0
            || checkpoint.genesis_id != genesis_id.0
            || checkpoint.epoch.checked_mul(self.epoch_length).is_none()
            || (checkpoint.scheme == CommitteeScheme::HomeMlDsa65
                && checkpoint.validators.len() > MAX_DEVICES)
            || match (checkpoint.scheme, &self.creator) {
                (CommitteeScheme::HomeMlDsa65, Some(creator)) => !checkpoint
                    .validators
                    .iter()
                    .any(|device| device.identity == *creator),
                (CommitteeScheme::HomeMlDsa65, None) => true,
                (CommitteeScheme::MlDsa65, creator) => creator.is_some(),
            }
        {
            return Err(AnchorError::InvalidRegistration);
        }
        Ok(checkpoint)
    }
}

impl VeraModule {
    /// Store the first committee of a newly registered ML-DSA-65 deployment.
    pub(super) fn seed_committee(&mut self, deployment: &B256, checkpoint: &PublishedCheckpoint) {
        self.store.put(
            &committee_key(deployment, checkpoint.epoch),
            borsh::to_vec(checkpoint).expect("committee records serialize"),
        );
    }

    /// The committee of the registered deployment that finalizes `epoch`.
    ///
    /// Refuses an epoch before the first ML-DSA epoch, or after the latest
    /// one this deployment was shown.
    pub fn committee_at(
        &self,
        registered: &DeploymentRecord,
        epoch: u64,
    ) -> Result<PublishedCheckpoint, AnchorError> {
        let finality = registered.finality.ok_or(AnchorError::NoCommittee)?;
        if epoch < finality.activation_epoch || epoch > finality.known_epoch {
            return Err(AnchorError::CommitteeUnknown {
                epoch,
                known: finality.known_epoch,
            });
        }
        let prefix = committee_prefix(&registered.deployment);
        let (key, bytes) = self
            .store
            .last_at_or_below(&prefix, &committee_key(&registered.deployment, epoch))
            .ok_or(AnchorError::MalformedRecord)?;
        let mut checkpoint =
            PublishedCheckpoint::decode(bytes).map_err(|_| AnchorError::MalformedRecord)?;
        if committee_key(&registered.deployment, checkpoint.epoch) != key
            || checkpoint.genesis_id != registered.genesis_id.0
        {
            return Err(AnchorError::MalformedRecord);
        }
        checkpoint.epoch = epoch;
        Ok(checkpoint)
    }

    /// Record the committee of the epoch after the latest one held, which the
    /// caller verified that the committee before it certified.
    ///
    /// A committee equal to its predecessor writes no record. Returns the
    /// latest epoch held afterwards.
    pub fn record_committee(
        &mut self,
        deployment: &B256,
        committee: &PublishedCheckpoint,
    ) -> Result<u64, AnchorError> {
        let mut registered = self.registered_deployment(deployment)?;
        let mut finality = registered.finality.ok_or(AnchorError::NoCommittee)?;
        let expected = finality.known_epoch + 1;
        if committee.epoch != expected {
            return Err(AnchorError::CommitteeGap {
                known: finality.known_epoch,
                epoch: committee.epoch,
            });
        }
        if committee.genesis_id != registered.genesis_id.0 {
            return Err(AnchorError::InvalidRegistration);
        }
        let previous = self.committee_at(&registered, finality.known_epoch)?;
        if previous.scheme != committee.scheme || previous.validators != committee.validators {
            self.seed_committee(deployment, committee);
        } else {
            // Never expose an old fork's sparse change at this epoch.
            self.store.delete(&committee_key(deployment, expected));
        }
        finality.known_epoch = expected;
        registered.finality = Some(finality);
        self.store
            .put(&deployment_key(deployment), registered.encode());
        Ok(expected)
    }
}
