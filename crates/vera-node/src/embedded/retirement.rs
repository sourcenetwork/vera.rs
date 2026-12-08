//! Immutable observation of the completed, certified voter retirement.

use tokio::sync::watch;

/// Certified predecessor and successor epoch of an outgoing validator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedVoterRetirement {
    /// Active-device term recorded in the certified predecessor block.
    pub term: u64,
    /// That term's exact last block.
    pub cut: vera_domain::TermCut,
    /// First epoch the outgoing participant does not enter.
    pub successor_epoch: u64,
}

impl PlannedVoterRetirement {
    pub(super) const fn refusal(self) -> crate::TermRefusal {
        crate::TermRefusal::PlannedVoterRetirement {
            term: self.term,
            cut: self.cut,
            epoch: self.successor_epoch,
        }
    }
}

/// Observes the retirement outcome of one embedded Vera thread.
#[derive(Clone, Debug)]
pub struct RetirementWatch(watch::Receiver<Option<PlannedVoterRetirement>>);

impl RetirementWatch {
    pub(super) fn channel() -> (watch::Sender<Option<PlannedVoterRetirement>>, Self) {
        let (sender, receiver) = watch::channel(None);
        (sender, Self(receiver))
    }

    /// Whether this thread has exited through certified planned retirement.
    #[must_use]
    pub fn current(&self) -> Option<PlannedVoterRetirement> {
        *self.0.borrow()
    }

    /// Wait for retirement, or return `None` when the thread otherwise ends.
    pub async fn wait(mut self) -> Option<PlannedVoterRetirement> {
        self.0
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|value| *value)
    }
}
