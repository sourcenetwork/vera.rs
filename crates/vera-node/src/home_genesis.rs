//! A home's finality trust root: the committee of epoch 0 in its genesis record.
//!
//! A home is created in home mode. Its first epoch is already post-quantum:
//! the genesis record lists every genesis device's ML-DSA-65 voter key, so
//! the activation pin follows from the record and the genesis block's
//! identifier, which every verifier of the deployment pins anyway. No BLS
//! signature ever certifies a home's block.

use alloy_primitives::B256;
use commonware_codec::DecodeExt as _;
use vera_domain::{BlockId, CommitteeScheme, Mldsa65Checkpoint, PublicKey};
use vera_genesis::VeraGenesis;
use vera_modules::vera::mldsa65::{PublishedCheckpoint, ValidatorKey};

use crate::Mldsa65ActivationPin;

/// The committee of epoch 0 of a home, as its genesis record lists it.
pub(crate) struct HomeGenesis {
    /// The committee as a verifier pins it.
    pub(crate) checkpoint: Mldsa65Checkpoint,
    /// The committee's borsh encoding, as a home's evidence store keeps it.
    pub(crate) record: Vec<u8>,
}

impl HomeGenesis {
    /// The committee of epoch 0 when `genesis` is a home's; `None` otherwise.
    pub(crate) fn of(genesis: &VeraGenesis, genesis_id: BlockId) -> anyhow::Result<Option<Self>> {
        if !genesis.is_home() {
            return Ok(None);
        }
        let voters = genesis.home_voter_keys()?;
        let published = PublishedCheckpoint {
            genesis_id: genesis_id.0.0,
            epoch: 0,
            scheme: CommitteeScheme::HomeMlDsa65,
            validators: voters
                .iter()
                .map(|(identity, public_key)| ValidatorKey {
                    identity: *identity,
                    public_key: *public_key,
                })
                .collect(),
        };
        let validators = voters
            .iter()
            .map(|(identity, key)| {
                PublicKey::decode(commonware_codec::Copying(identity.as_slice()))
                    .map(|identity| (identity, *key))
                    .map_err(|_| anyhow::anyhow!("invalid home voter device key"))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Some(Self {
            checkpoint: Mldsa65Checkpoint {
                genesis: genesis_id,
                epoch: 0,
                scheme: CommitteeScheme::HomeMlDsa65,
                validators,
            },
            record: borsh::to_vec(&published)?,
        }))
    }

    /// The pin a verifier of the home holds: epoch 0, the home rule, the
    /// committee's commitment.
    pub(crate) fn pin(&self) -> Mldsa65ActivationPin {
        Mldsa65ActivationPin {
            epoch: 0,
            scheme: CommitteeScheme::HomeMlDsa65,
            commitment: self.checkpoint.commitment(),
            archive: None,
        }
    }
}

/// The finality pin of the home whose genesis record is `record` and whose
/// genesis block is `genesis_id`; `None` for a deployment of validators.
///
/// A client that verifies the home's blocks, receipts and proofs holds this
/// pin. It derives from the record alone, so no device has to vouch for it.
pub fn home_activation_pin(
    record: &[u8],
    genesis_id: B256,
) -> anyhow::Result<Option<Mldsa65ActivationPin>> {
    let genesis: VeraGenesis = serde_json::from_slice(record)?;
    Ok(HomeGenesis::of(&genesis, BlockId(genesis_id))?.map(|home| home.pin()))
}

/// What a client of a home pins to verify its finality: the schedule anchor
/// and the committee of epoch 0, both derived from the genesis record.
#[derive(Clone, Debug)]
pub struct HomeTrustRoot {
    /// The anchor of the home's committee schedule.
    pub anchor: vera_client::administration::Mldsa65ScheduleAnchor,
    /// The borsh-encoded committee of epoch 0, for
    /// [`vera_client::administration::Mldsa65EvidenceStore::store_genesis_activation`].
    pub committee: Vec<u8>,
    /// The home's creator: the device its genesis registry names, which
    /// holds term 0.
    pub creator: PublicKey,
}

impl HomeTrustRoot {
    /// What the genesis record says of the home's terms: its creator holds
    /// term 0. A client adds the change of every term certificate it
    /// verifies, and gives the terms to its evidence store
    /// ([`vera_client::administration::Mldsa65EvidenceStore::with_home_terms`]).
    #[must_use]
    pub fn terms(&self) -> vera_domain::HomeTerms {
        vera_domain::HomeTerms::new(self.creator.clone())
    }

    /// How another deployment's operators register this home to anchor its
    /// revisions, administered by `operators`: by its genesis block and the
    /// committee of epoch 0, with no consensus key. The identifier is the
    /// one its anchors carry.
    #[must_use]
    pub fn anchor_registration(
        &self,
        operators: vera_modules::vera::administration::OperatorPolicy,
    ) -> (vera_modules::vera::anchors::DeploymentRegistration, B256) {
        let genesis = self.anchor.genesis.0;
        let registration = vera_modules::vera::anchors::DeploymentRegistration {
            consensus_key: None,
            genesis_id: genesis.0,
            operators,
            devices: Vec::new(),
            finality: Some(vera_modules::vera::anchors::FinalityRegistration {
                epoch_length: self.anchor.epoch_length.get(),
                checkpoint: hex::encode(&self.committee),
                creator: self.creator.as_ref().try_into().ok(),
            }),
        };
        let deployment = vera_modules::vera::anchors::keyless_deployment_id(
            &genesis,
            &B256::from(self.anchor.activation_commitment),
        );
        (registration, deployment)
    }
}

/// The trust root of the home whose genesis record is `record` and whose
/// genesis block is `genesis_id`; `None` for a deployment of validators.
///
/// Later committees come from the home's committee evidence, each certified
/// by its predecessor, as [`vera_client::administration::Mldsa65LiveFinality`]
/// fetches them.
pub fn home_trust_root(record: &[u8], genesis_id: B256) -> anyhow::Result<Option<HomeTrustRoot>> {
    let genesis: VeraGenesis = serde_json::from_slice(record)?;
    let Some(home) = HomeGenesis::of(&genesis, BlockId(genesis_id))? else {
        return Ok(None);
    };
    let historical_key = *genesis
        .decode_epoch_info()?
        .ok_or_else(|| anyhow::anyhow!("a home's genesis records its epoch information"))?
        .output
        .public()
        .public();
    let epoch_length = std::num::NonZeroU64::new(genesis.blocks_per_epoch)
        .ok_or_else(|| anyhow::anyhow!("a home's epochs have blocks"))?;
    Ok(Some(HomeTrustRoot {
        anchor: vera_client::administration::Mldsa65ScheduleAnchor {
            genesis: BlockId(genesis_id),
            epoch_length,
            historical_key,
            activation_commitment: home.checkpoint.commitment(),
        },
        committee: home.record,
        creator: crate::solo::creator(&genesis)?,
    }))
}
