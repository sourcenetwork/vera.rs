use std::time::Duration;

use crate::{SyncState, clock::Clock};

/// Local acceptance bounds for authenticated revision timestamps.
#[derive(Clone, Copy, Debug)]
pub struct FreshnessPolicy {
    /// Oldest a revision may be, measured from its authenticated timestamp.
    pub max_age: Duration,
    /// How far a revision's timestamp may lie ahead of the local clock.
    pub max_future_skew: Duration,
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(30),
            max_future_skew: Duration::from_secs(15),
        }
    }
}

pub(crate) struct ObservedState {
    pub revision: SyncState,
    observed_at: Duration,
    age_on_arrival: Duration,
}

impl ObservedState {
    pub(crate) fn new(revision: SyncState, clock: &dyn Clock) -> eyre::Result<Self> {
        let age_on_arrival =
            unix_now(clock)?.saturating_sub(Duration::from_secs(revision.timestamp));
        Ok(Self {
            revision,
            observed_at: clock.monotonic(),
            age_on_arrival,
        })
    }

    pub(crate) fn check(&self, policy: FreshnessPolicy, clock: &dyn Clock) -> eyre::Result<()> {
        let elapsed = clock.monotonic().saturating_sub(self.observed_at);
        check_age(
            policy,
            Duration::from_secs(self.revision.timestamp),
            unix_now(clock)?,
            self.age_on_arrival.saturating_add(elapsed),
        )
    }
}

fn unix_now(clock: &dyn Clock) -> eyre::Result<Duration> {
    clock
        .unix_now()
        .ok_or_else(|| eyre::eyre!("local clock reads earlier than the Unix epoch"))
}

fn check_age(
    policy: FreshnessPolicy,
    timestamp: Duration,
    now: Duration,
    monotonic_age: Duration,
) -> eyre::Result<()> {
    eyre::ensure!(
        timestamp <= now.saturating_add(policy.max_future_skew),
        "verified revision timestamp exceeds allowed clock skew"
    );
    eyre::ensure!(
        now.saturating_sub(timestamp).max(monotonic_age) < policy.max_age,
        "verified revision is stale; wait for a fresh finalized revision"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_age_and_monotonic_elapsed_both_bound_acceptance() {
        let policy = FreshnessPolicy::default();
        let timestamp = Duration::from_secs(100);
        assert!(check_age(policy, timestamp, Duration::from_secs(129), Duration::ZERO).is_ok());
        assert!(check_age(policy, timestamp, Duration::from_secs(130), Duration::ZERO).is_err());
        assert!(check_age(policy, timestamp, Duration::from_secs(84), Duration::ZERO).is_err());
        assert!(check_age(policy, timestamp, Duration::from_secs(85), Duration::ZERO).is_ok());
        // A wall-clock rollback cannot extend a revision's monotonic lifetime.
        assert!(check_age(policy, timestamp, timestamp, Duration::from_secs(30)).is_err());
        assert!(check_age(policy, Duration::MAX, timestamp, Duration::ZERO).is_err());
    }
}
