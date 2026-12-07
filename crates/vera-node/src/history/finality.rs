//! Finality trust for persisted history import and backfill cursors.

use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize as _};
use vera_domain::{Block, ConsensusPublicKey, LightBlock, verify_finalized_block};

use super::FinalizedHistory;

#[cfg(feature = "post-quantum")]
use {
    alloy_primitives::B256,
    vera_domain::{FinalityTrust as _, Mldsa65TransitionTrust},
};

#[cfg(feature = "post-quantum")]
#[derive(Debug)]
pub(super) struct Transition {
    trust: std::sync::Arc<Mldsa65TransitionTrust>,
    commitment: B256,
}

impl FinalizedHistory {
    /// Use the authenticated finality policy for history recovery in this deployment.
    ///
    /// Install the same policy after restart before resuming imports or backfill.
    #[cfg(feature = "post-quantum")]
    pub fn with_transition_finality(
        mut self,
        trust: impl Into<std::sync::Arc<Mldsa65TransitionTrust>>,
    ) -> Result<Self, HistoryFinalityError> {
        let trust = trust.into();
        let genesis = self
            .db
            .get(super::GENESIS)?
            .ok_or(HistoryFinalityError::Deployment)?;
        if genesis.as_slice() != trust.genesis().0.as_slice() {
            return Err(HistoryFinalityError::Deployment);
        }
        let commitment = trust.commitment();
        self.transition = Some(Transition { trust, commitment });
        Ok(self)
    }

    pub(super) fn needs_bls_epoch_material(&self, epoch: u64) -> bool {
        #[cfg(feature = "post-quantum")]
        if let Some(transition) = &self.transition {
            return epoch < transition.trust.activation_epoch();
        }
        #[cfg(not(feature = "post-quantum"))]
        let _ = epoch;
        true
    }

    pub(super) fn history_trust_id(&self, historical_key: &ConsensusPublicKey) -> Vec<u8> {
        #[cfg(feature = "post-quantum")]
        if let Some(transition) = &self.transition {
            return transition.commitment.to_vec();
        }
        historical_key.encode().to_vec()
    }

    pub(super) fn check_history_trust_id(&self, trust_id: &[u8]) -> anyhow::Result<()> {
        #[cfg(feature = "post-quantum")]
        if let Some(transition) = &self.transition {
            anyhow::ensure!(
                transition.commitment.as_slice() == trust_id,
                "history recovery finality policy changed"
            );
            return Ok(());
        }
        anyhow::ensure!(
            trust_id.len() == ConsensusPublicKey::SIZE,
            "history recovery requires its configured finality policy"
        );
        Ok(())
    }

    pub(super) fn verify_history_finality(
        &self,
        revision: &LightBlock,
        trust_id: &[u8],
    ) -> anyhow::Result<Block> {
        self.check_history_trust_id(trust_id)?;
        #[cfg(feature = "post-quantum")]
        if let Some(transition) = &self.transition {
            return Ok(transition.trust.finalized_block(revision)?);
        }
        let key = ConsensusPublicKey::decode(Copying(trust_id))?;
        Ok(verify_finalized_block(revision, &key)?)
    }
}

/// A configured history finality policy could not be installed.
#[cfg(feature = "post-quantum")]
#[derive(Debug, thiserror::Error)]
pub enum HistoryFinalityError {
    /// The policy authenticates another deployment.
    #[error("history finality policy belongs to another deployment")]
    Deployment,
    /// The stored genesis record could not be read.
    #[error("cannot read the genesis record for history finality: {0}")]
    Storage(#[from] anyhow::Error),
}
