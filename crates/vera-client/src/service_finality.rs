//! Offline finality configuration for services that verify one managed deployment.

use std::{num::NonZeroU64, path::Path, sync::Arc};

use alloy_primitives::B256;
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use vera_domain::{
    Block, BlockId, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError,
    Mldsa65ActivationPin, Mldsa65TransitionTrust,
};

use crate::administration::{Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65ScheduleAnchor};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    genesis: B256,
    epoch_length: NonZeroU64,
    historical_key: String,
    required_through: u64,
}

/// Failure to construct an independently pinned service verifier.
#[derive(Debug, thiserror::Error)]
pub enum ServiceTrustError {
    /// Invalid operator configuration.
    #[error("invalid service trust: {0}")]
    Invalid(&'static str),
    /// Operator file unavailable.
    #[error("reading service trust: {0}")]
    Read(#[from] std::io::Error),
    /// Invalid anchor encoding.
    #[error("invalid service anchor: {0}")]
    Anchor(#[from] serde_json::Error),
    /// Invalid activation pin.
    #[error(transparent)]
    Pin(#[from] vera_domain::Mldsa65PinError),
    /// Missing or invalid committee evidence.
    #[error(transparent)]
    Evidence(#[from] Mldsa65EvidenceError),
}

#[derive(Debug)]
struct CertifiedSchedule {
    policy: RwLock<Mldsa65TransitionTrust>,
    evidence: Mldsa65EvidenceStore,
    refresh: Mutex<Option<(u64, std::time::Instant)>>,
}

impl CertifiedSchedule {
    // Serialize proof installation without blocking reads of known committees on disk I/O.
    fn extend_to(&self, target: u64) -> Result<(), Mldsa65EvidenceError> {
        let mut missing = self.refresh.lock();
        for _ in 0..crate::administration_evidence::MAX_LIVE_ARCHIVE_STEPS {
            let current = self.policy.read().latest_epoch();
            if current >= target {
                break;
            }
            let next = current + 1;
            if missing.is_some_and(|(epoch, at)| {
                epoch == next && at.elapsed() < std::time::Duration::from_secs(1)
            }) {
                break;
            }
            let bytes = self.evidence.read_successor(next).inspect_err(|error| {
                if error.is_missing() {
                    *missing = Some((next, std::time::Instant::now()));
                }
            })?;
            *missing = None;
            let successor =
                crate::administration::verify_mldsa65_successor(&bytes, &self.policy.read(), next)?;
            self.policy.write().insert_successor(successor)?;
        }
        Ok(())
    }
}

/// Clones share a pinned deployment and its verified committee history.
/// Unknown epochs trigger a bounded check for staged, contiguous successor proofs.
#[derive(Clone, Debug)]
pub struct ServiceFinality {
    historical: ConsensusPublicKey,
    certified: Option<(BlockId, Arc<CertifiedSchedule>)>,
}

impl ServiceFinality {
    /// Forget the one-second missing-file cache after staging new evidence.
    pub fn evidence_staged(&self) {
        if let Some((_, schedule)) = &self.certified {
            *schedule.refresh.lock() = None;
        }
    }

    /// Use a deployment with no scheduled transition.
    #[must_use]
    pub const fn historical(key: ConsensusPublicKey) -> Self {
        Self {
            historical: key,
            certified: None,
        }
    }

    /// Read operator-provisioned anchor.json, mldsa65-activation.json and evidence/.
    /// The directory must be independent of the endpoint being verified.
    pub fn load(directory: &Path) -> Result<Self, ServiceTrustError> {
        use ServiceTrustError::Invalid;
        if !directory.is_absolute() {
            return Err(Invalid("trust directory must be absolute"));
        }
        let read = |name: &str| std::fs::read(directory.join(name));
        let config: Anchor = serde_json::from_slice(&read("anchor.json")?)?;
        let pin = Mldsa65ActivationPin::from_json(&read("mldsa65-activation.json")?)?;
        if config.required_through < pin.epoch {
            return Err(Invalid("required epoch precedes activation"));
        }
        let historical = vera_domain::decode_consensus_key(&config.historical_key)
            .map_err(|_| Invalid("invalid historical consensus key"))?;
        let anchor = Mldsa65ScheduleAnchor {
            genesis: BlockId(config.genesis),
            epoch_length: config.epoch_length,
            historical_key: historical,
            activation_commitment: pin.commitment,
        };
        let evidence = Mldsa65EvidenceStore::new(directory.join("evidence"));
        let schedule = evidence
            .restore_for_startup(&anchor, pin.epoch, config.required_through)?
            .ok_or(Invalid("missing activation evidence"))?;
        if schedule.checkpoint_at(pin.epoch).map(|c| c.scheme) != Some(pin.scheme) {
            return Err(Invalid("activation scheme mismatch"));
        }
        Ok(Self {
            historical,
            certified: Some((
                anchor.genesis,
                Arc::new(CertifiedSchedule {
                    policy: RwLock::new(schedule),
                    evidence,
                    refresh: Mutex::new(None),
                }),
            )),
        })
    }

    /// Check the service's existing deployment configuration before use.
    pub fn check(
        &self,
        key: &ConsensusPublicKey,
        genesis: Option<BlockId>,
    ) -> Result<(), ServiceTrustError> {
        if self.historical != *key
            || self
                .certified
                .as_ref()
                .is_some_and(|(id, _)| genesis != Some(*id))
        {
            return Err(ServiceTrustError::Invalid("deployment trust mismatch"));
        }
        Ok(())
    }
}

impl FinalityTrust for ServiceFinality {
    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        self.certified
            .as_ref()
            .and_then(|(_, schedule)| FinalityTrust::home_terms(&*schedule.policy.read()))
    }

    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.finalized_block_signed(light).map(|(block, _)| block)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        let Some((_, schedule)) = &self.certified else {
            return self.historical.finalized_block_signed(light);
        };
        let result = schedule.policy.read().finalized_block_signed(light);
        let Err(LightBlockError::UntrustedFinalityEpoch(epoch)) = result else {
            return result;
        };
        if schedule.extend_to(epoch).is_err() {
            return result;
        }
        schedule.policy.read().finalized_block_signed(light)
    }
}
