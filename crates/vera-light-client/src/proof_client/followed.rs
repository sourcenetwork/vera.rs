//! An ML-DSA-65 schedule that follows committee rotations through the node it
//! reads from, keeping what it verified in memory.

use std::sync::Arc;

use parking_lot::{RwLock, RwLockUpgradableReadGuard};
use vera_domain::{
    Block, BlockId, FinalityTrust, LightBlock, LightBlockError, Mldsa65TransitionTrust,
};
use vera_permission::{RECORD_RESPONSE_BYTES, RecordResponse};

use crate::transport::{AcpTransport, TransportError};

/// Most committees one refresh installs.
const MAX_STEPS: usize = 64;

/// Why a followed schedule could not reach an epoch.
#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    /// The node has no committee evidence for the epoch.
    #[error("the node has no ML-DSA-65 committee evidence for epoch {0}")]
    MissingEpoch(u64),
    /// The evidence could not be fetched.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The evidence did not decode as a record response.
    #[error("committee evidence for epoch {epoch} is malformed: {source}")]
    Malformed {
        /// The epoch asked for.
        epoch: u64,
        /// The decoding failure.
        source: serde_json::Error,
    },
    /// The evidence did not verify under the committee before it.
    #[error("committee evidence for epoch {epoch} does not verify: {source}")]
    Unverified {
        /// The epoch asked for.
        epoch: u64,
        /// The verification failure.
        source: vera_permission::mldsa65::EvidenceError,
    },
    /// The verified committee does not extend the schedule.
    #[error("committee for epoch {epoch} does not extend the schedule: {source}")]
    Rejected {
        /// The epoch asked for.
        epoch: u64,
        /// The schedule's refusal.
        source: vera_domain::Mldsa65CheckpointError,
    },
}

/// A verified ML-DSA-65 schedule that extends itself one committee at a time.
///
/// It starts from a schedule whose activation the caller authenticated (for
/// instance with [`vera_permission::mldsa65::verify_mldsa65_activation`] and
/// its configured pin). When a revision is certified in an epoch it does not
/// trust yet, it asks the node for `vera_getMldsa65CommitteeEvidence` of each
/// missing epoch in order and admits a committee only when the committee
/// before it certified it. The node supplies evidence, not trust.
///
/// Nothing is persisted: a client built again starts from the schedule it is
/// given. Unlike `Mldsa65LiveFinality`, which keeps its evidence in files, it
/// builds for WebAssembly.
pub struct FollowedSchedule {
    schedule: RwLock<Mldsa65TransitionTrust>,
    transport: Arc<dyn AcpTransport>,
    refresh: futures::lock::Mutex<()>,
}

impl std::fmt::Debug for FollowedSchedule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let schedule = self.schedule.read();
        formatter
            .debug_struct("FollowedSchedule")
            .field("genesis", &schedule.genesis())
            .field("latest_epoch", &schedule.latest_epoch())
            .finish_non_exhaustive()
    }
}

impl FollowedSchedule {
    /// Follow from `schedule`, fetching later committees through `transport`.
    pub fn new(schedule: Mldsa65TransitionTrust, transport: Arc<dyn AcpTransport>) -> Self {
        Self {
            schedule: RwLock::new(schedule),
            transport,
            refresh: futures::lock::Mutex::new(()),
        }
    }

    /// Hold `change`, the change of a term certificate the caller verified:
    /// a home's later committees are judged against it.
    pub fn hold_term(&self, change: vera_domain::TermChange) {
        self.schedule.write().hold_term(change);
    }

    /// Identity of the deployment the schedule's pin names.
    pub fn genesis(&self) -> BlockId {
        self.schedule.read().genesis()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn local_authority(
        &self,
    ) -> Option<(vera_domain::Mldsa65EpochTrust, vera_domain::PublicKey)> {
        let schedule = self.schedule.read();
        let checkpoint = schedule.checkpoint_at(schedule.latest_epoch())?;
        if checkpoint.scheme != vera_domain::CommitteeScheme::HomeMlDsa65 {
            return None;
        }
        let holder = schedule.home_terms().current()?;
        let epoch =
            vera_domain::Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint.clone())
                .ok()?;
        Some((epoch, holder))
    }

    /// Newest epoch whose committee the schedule holds.
    pub fn latest_epoch(&self) -> u64 {
        self.schedule.read().latest_epoch()
    }

    /// Fetch and verify the committees through `epoch`, at most 64 in one call.
    ///
    /// Returns whether `epoch` is covered. Committees admitted before a failure
    /// stay admitted. Concurrent refreshes run one after another.
    pub async fn refresh_through(&self, epoch: u64) -> Result<bool, FollowError> {
        let _refresh = self.refresh.lock().await;
        for _ in 0..MAX_STEPS {
            let next = self.latest_epoch() + 1;
            if next > epoch {
                return Ok(true);
            }
            self.install(next).await?;
        }
        Ok(self.latest_epoch() >= epoch)
    }

    async fn install(&self, epoch: u64) -> Result<(), FollowError> {
        let response = self
            .transport
            .call(
                "vera_getMldsa65CommitteeEvidence",
                serde_json::json!([format!("{epoch:#x}")]),
                RECORD_RESPONSE_BYTES + 1024,
            )
            .await?;
        let response: Option<RecordResponse> = serde_json::from_value(response)
            .map_err(|source| FollowError::Malformed { epoch, source })?;
        let response = response.ok_or(FollowError::MissingEpoch(epoch))?;
        let evidence = serde_json::to_vec(&response)
            .map_err(|source| FollowError::Malformed { epoch, source })?;
        // A handoff can invalidate the certifying boundary. Keep its term
        // stable from verification through insertion, without blocking readers.
        let schedule = self.schedule.upgradable_read();
        let committee =
            vera_permission::mldsa65::verify_mldsa65_successor(&evidence, &schedule, epoch)
                .map_err(|source| FollowError::Unverified { epoch, source })?;
        RwLockUpgradableReadGuard::upgrade(schedule)
            .insert_successor(committee)
            .map_err(|source| FollowError::Rejected { epoch, source })
    }
}

impl FinalityTrust for FollowedSchedule {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.schedule.read().finalized_block(light)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        self.schedule.read().finalized_block_signed(light)
    }
}
