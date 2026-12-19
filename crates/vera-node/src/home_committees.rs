//! The committees a home's node has verified, as its host asks about them.

use std::sync::{Arc, OnceLock};

use vera_domain::PublicKey;

use crate::checkpoint_capture::CheckpointCapture;

/// A running home's verified committee schedule, shared with its host.
#[derive(Clone, Debug, Default)]
pub(crate) struct HomeCommittees(Arc<OnceLock<CheckpointCapture>>);

impl HomeCommittees {
    /// Answer from `capture` from here on.
    pub(crate) fn attach(&self, capture: CheckpointCapture) {
        let _ = self.0.set(capture);
    }

    /// Whether the committee of `epoch` lists `device`; `None` while the
    /// node has not verified that committee.
    pub(crate) fn lists(&self, epoch: u64, device: &PublicKey) -> Option<bool> {
        self.0.get()?.lists(epoch, device)
    }
}
