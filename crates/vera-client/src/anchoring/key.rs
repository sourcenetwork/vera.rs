//! How anchors name a deployment, and the finality its own revisions verify under.

use alloy_primitives::B256;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::bls12381::primitives::group::G2;
use vera_domain::{Block, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError};
use vera_modules::vera::anchors::{AnchorError, AnchorRecord};

pub use vera_modules::vera::anchors::keyless_deployment_id;

/// The identifier of the deployment whose blocks verify against `key`.
#[must_use]
pub fn deployment_id(key: &ConsensusPublicKey) -> B256 {
    vera_modules::vera::anchors::deployment_id(&key.encode())
}

/// The consensus key a threshold-certified anchor record names.
pub fn anchored_key(record: &AnchorRecord) -> Result<ConsensusPublicKey, AnchorError> {
    let key = record
        .consensus_key
        .as_ref()
        .ok_or(AnchorError::MalformedRecord)?;
    ConsensusPublicKey::decode(commonware_codec::Copying(&key[..]))
        .map_err(|_| AnchorError::MalformedRecord)
}

/// What an anchoring deployment names a deployment by.
pub trait DeploymentIdentity {
    /// The deployment's identifier in the anchoring deployment.
    fn anchored_id(&self) -> B256;
}

// Named by its group so that the implementations for other types do not
// overlap an unnormalized `ConsensusPublicKey` projection.
impl DeploymentIdentity for G2 {
    fn anchored_id(&self) -> B256 {
        deployment_id(self)
    }
}

impl DeploymentIdentity for B256 {
    fn anchored_id(&self) -> B256 {
        *self
    }
}

/// A deployment as anchors name it, with the finality its own revisions
/// verify under: its consensus key, or a [`KeylessDeployment`].
pub trait AnchoredDeployment: DeploymentIdentity + FinalityTrust + Sync {}

impl<T: DeploymentIdentity + FinalityTrust + Sync> AnchoredDeployment for T {}

/// A deployment registered without a consensus key, by its genesis block and
/// first ML-DSA-65 committee ([`keyless_deployment_id`]), with the finality
/// policy that verifies its revisions (for example an
/// `Mldsa65TransitionTrust` rooted at that committee).
#[derive(Debug)]
pub struct KeylessDeployment<T> {
    /// The deployment's identifier.
    pub deployment: B256,
    /// The deployment's finality policy.
    pub finality: T,
}

impl<T> DeploymentIdentity for KeylessDeployment<T> {
    fn anchored_id(&self) -> B256 {
        self.deployment
    }
}

impl<T: FinalityTrust> FinalityTrust for KeylessDeployment<T> {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.finality.finalized_block(light)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        self.finality.finalized_block_signed(light)
    }

    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        self.finality.home_terms()
    }
}
