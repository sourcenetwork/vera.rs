//! Deployments this deployment's operators registered for anchoring.

use alloy_primitives::{B256, Bytes};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use super::{
    AnchorError, CONSENSUS_KEY_BYTES, FinalityRegistration, RegisteredFinality, deployment_id,
    keyless_deployment_id,
};
use crate::kv_store::ModuleKvStore as _;
use crate::vera::VeraModule;
use crate::vera::administration::OperatorPolicy;
use crate::vera::devices::{MAX_DEVICES, valid_device_key};

const KEY_PREFIX: &[u8] = b"anchor-deployment/v2/";
/// Longest stored deployment record, in bytes: a policy of the most operators
/// in their longest spelling and the most devices.
pub const MAX_DEPLOYMENT_RECORD_BYTES: usize = 16 << 10;

/// Storage key of a registered deployment in the identity partition.
#[must_use]
pub fn deployment_key(deployment: &B256) -> Vec<u8> {
    [KEY_PREFIX, hex::encode(deployment).as_bytes()].concat()
}

/// What this deployment's operators state about a deployment they admit for
/// anchoring: how it finalizes (its BLS consensus key, its first ML-DSA-65
/// committee, or both), its genesis block, its operator policy and its devices.
///
/// They are not proven against each other. The operators' approval of
/// the registration is the authority for them, as it is for any
/// administrative change.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentRegistration {
    /// The deployment's BLS consensus key: 96 bytes in lowercase
    /// hexadecimal. Required when the deployment finalized with it before
    /// its first ML-DSA-65 epoch; absent for a deployment that never did.
    pub consensus_key: Option<String>,
    /// Identifier of the deployment's genesis block, which its term certificates name.
    pub genesis_id: [u8; 32],
    /// The deployment's operator policy, which approves its term certificates.
    pub operators: OperatorPolicy,
    /// Transport keys of the deployment's devices, a majority of which
    /// approves a term certificate: ascending, at most [`MAX_DEVICES`]. Every
    /// one counts at any cut. Empty for a home, whose devices are those its
    /// committee lists.
    pub devices: Vec<[u8; 32]>,
    /// The deployment's first ML-DSA-65 committee, when it finalizes with ML-DSA-65.
    pub finality: Option<FinalityRegistration>,
}

/// A registered deployment as stored and as proven to readers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentRecord {
    /// [`deployment_id`] of `consensus_key`, or without one
    /// [`keyless_deployment_id`] of the genesis block and the first committee.
    pub deployment: B256,
    /// Canonical encoding of the deployment's BLS consensus key, if it has one.
    pub consensus_key: Option<Bytes>,
    /// Identifier of the deployment's genesis block.
    pub genesis_id: B256,
    /// The deployment's operator policy.
    pub operators: OperatorPolicy,
    /// Transport keys of the deployment's devices, ascending; empty for a home.
    pub devices: Vec<B256>,
    /// Where the deployment's ML-DSA-65 committees stand, when it finalizes with ML-DSA-65.
    pub finality: Option<RegisteredFinality>,
    /// Block time, in Unix seconds, of the revision of this deployment that first registered it.
    pub registered_at: u64,
    /// The term certified last, whose record holds its cut; 0 until the
    /// deployment's first term change is recorded.
    pub term: u64,
}

/// Whether `devices` are valid device keys in ascending order, at most
/// [`MAX_DEVICES`].
fn valid_devices<'a>(devices: impl ExactSizeIterator<Item = &'a [u8; 32]> + Clone) -> bool {
    devices.len() <= MAX_DEVICES
        && devices.clone().all(valid_device_key)
        && devices.clone().zip(devices.skip(1)).all(|(a, b)| a < b)
}

impl DeploymentRecord {
    /// Decode a stored record and check it belongs to `deployment`.
    pub fn decode(deployment: &B256, bytes: &[u8]) -> Result<Self, AnchorError> {
        if bytes.len() > MAX_DEPLOYMENT_RECORD_BYTES {
            return Err(AnchorError::MalformedRecord);
        }
        let record: Self =
            serde_json::from_slice(bytes).map_err(|_| AnchorError::MalformedRecord)?;
        if record.deployment != *deployment
            || record.identifier() != Some(*deployment)
            || record.operators.validate().is_err()
            || !valid_devices(record.devices.iter().map(|device| &device.0))
            || record.finality.is_some_and(|finality| {
                finality.epoch_length == 0
                    || finality.known_epoch < finality.activation_epoch
                    || (finality.activation_epoch > 0 && record.consensus_key.is_none())
                    || (finality.is_home() && !record.devices.is_empty())
                    || finality.is_home() != finality.creator.is_some()
            })
        {
            return Err(AnchorError::MalformedRecord);
        }
        Ok(record)
    }

    /// The identifier the record's finality binds: [`deployment_id`] of its
    /// consensus key, or [`keyless_deployment_id`] without one.
    fn identifier(&self) -> Option<B256> {
        match (&self.consensus_key, &self.finality) {
            (Some(key), _) if key.len() == CONSENSUS_KEY_BYTES => Some(deployment_id(key)),
            (Some(_), _) | (None, None) => None,
            (None, Some(finality)) => Some(keyless_deployment_id(&self.genesis_id, &finality.root)),
        }
    }

    /// Whether the deployment is a home, whose term devices are the device
    /// keys its committees list.
    #[must_use]
    pub fn is_home(&self) -> bool {
        self.finality.is_some_and(|finality| finality.is_home())
    }

    /// Canonical stored encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("deployment records serialize")
    }
}

impl VeraModule {
    /// Register a deployment, or replace the operator policy and devices of
    /// one already registered under the same identifier and genesis block.
    ///
    /// A registration may add a first ML-DSA-65 committee to a deployment
    /// registered by its consensus key, which then finalizes with ML-DSA-65
    /// from that committee's epoch, but never replaces or drops one.
    pub(in crate::vera) fn register_deployment(
        &mut self,
        registration: &DeploymentRegistration,
        now: u64,
    ) -> Result<DeploymentRecord, AnchorError> {
        let consensus_key = registration
            .consensus_key
            .as_ref()
            .map(|encoded| {
                hex::decode(encoded)
                    .ok()
                    .filter(|key| key.len() == CONSENSUS_KEY_BYTES && hex::encode(key) == *encoded)
                    .ok_or(AnchorError::InvalidConsensusKey)
            })
            .transpose()?;
        let genesis_id = B256::from(registration.genesis_id);
        if registration.genesis_id == [0; 32]
            || registration.operators.validate().is_err()
            || !valid_devices(registration.devices.iter())
        {
            return Err(AnchorError::InvalidRegistration);
        }
        let first = registration
            .finality
            .as_ref()
            .map(|finality| {
                finality
                    .checkpoint(&genesis_id)
                    .map(|first| (finality, first))
            })
            .transpose()?;
        let finality = first
            .as_ref()
            .map(|(registered, first)| RegisteredFinality {
                epoch_length: registered.epoch_length,
                activation_epoch: first.epoch,
                scheme: first.scheme,
                root: B256::from(first.commitment()),
                known_epoch: first.epoch,
                creator: registered.creator.map(B256::from),
            });
        let deployment = match (&consensus_key, &finality) {
            (Some(key), _) => deployment_id(key),
            (None, Some(finality)) => keyless_deployment_id(&genesis_id, &finality.root),
            (None, None) => return Err(AnchorError::InvalidRegistration),
        };
        if finality.is_some_and(|finality| {
            (finality.activation_epoch > 0 && consensus_key.is_none())
                || (finality.is_home() && !registration.devices.is_empty())
        }) {
            return Err(AnchorError::InvalidRegistration);
        }
        let (registered_at, term, finality) = match self.deployment(&deployment)? {
            Some(existing) if existing.genesis_id != genesis_id => {
                return Err(AnchorError::InvalidRegistration);
            }
            Some(existing) => match (existing.finality, finality) {
                (Some(held), Some(stated))
                    if (
                        held.root,
                        held.epoch_length,
                        held.activation_epoch,
                        held.creator,
                    ) == (
                        stated.root,
                        stated.epoch_length,
                        stated.activation_epoch,
                        stated.creator,
                    ) =>
                {
                    (existing.registered_at, existing.term, Some(held))
                }
                (None, stated) => (existing.registered_at, existing.term, stated),
                _ => return Err(AnchorError::InvalidRegistration),
            },
            None => (now, 0, finality),
        };
        if let Some((_, first)) = &first
            && self
                .deployment(&deployment)?
                .is_none_or(|existing| existing.finality.is_none())
        {
            self.seed_committee(&deployment, first);
        }
        let record = DeploymentRecord {
            deployment,
            consensus_key: consensus_key.map(Into::into),
            genesis_id,
            operators: registration.operators.clone(),
            devices: registration.devices.iter().map(B256::from).collect(),
            finality,
            registered_at,
            term,
        };
        self.store
            .put(&deployment_key(&deployment), record.encode());
        Ok(record)
    }

    /// The registration of `deployment`, if this deployment's operators registered it.
    pub fn deployment(&self, deployment: &B256) -> Result<Option<DeploymentRecord>, AnchorError> {
        self.store
            .get(&deployment_key(deployment))
            .map(|bytes| DeploymentRecord::decode(deployment, &bytes))
            .transpose()
    }

    /// As [`Self::deployment`], refusing a deployment that is not registered.
    pub fn registered_deployment(
        &self,
        deployment: &B256,
    ) -> Result<DeploymentRecord, AnchorError> {
        self.deployment(deployment)?
            .ok_or(AnchorError::NotRegistered)
    }
}
