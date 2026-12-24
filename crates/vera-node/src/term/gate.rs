//! The check a device makes before proposing after a start or a gap in its own blocks.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::sync::{mpsc, oneshot};

use super::control::{Asked, Command};

/// Holds a proposal back until the other devices were asked for a later term.
///
/// An active device that slept, or was stopped, cannot tell whether another
/// device took the deployment over meanwhile. A device that lists other
/// devices asks before its first proposal after a start, and again once its
/// newest block is older than the freshness window. The window is measured
/// on the wall clock, which keeps running while a device sleeps.
#[derive(Clone, Debug, Default)]
pub(crate) struct WakeGate(Option<Arc<Inner>>);

#[derive(Debug)]
struct Inner {
    freshness: Duration,
    /// Unix seconds of this device's newest block; zero before its first.
    last: AtomicU64,
    commands: mpsc::UnboundedSender<Command>,
}

impl Inner {
    fn fresh_at(&self, last: u64, current: u64) -> bool {
        current
            .checked_sub(last)
            .is_some_and(|gap| last != 0 && gap <= self.freshness.as_secs())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl WakeGate {
    // A stale witness can queue behind one background check. Only its own
    // probe can clear it. Reserve a second for scheduling and one for relay.
    const WITNESS_CLEARANCE: Duration = crate::Switching::ANSWER_TIMEOUT
        .saturating_mul(2)
        .saturating_add(Duration::from_secs(1));
    #[cfg(feature = "post-quantum")]
    pub(crate) const WITNESS_RELAY: Duration =
        Self::WITNESS_CLEARANCE.saturating_add(Duration::from_secs(1));

    pub(crate) fn new(freshness: Duration, commands: mpsc::UnboundedSender<Command>) -> Self {
        Self(Some(Arc::new(Inner {
            freshness,
            last: AtomicU64::new(0),
            commands,
        })))
    }

    /// Record the time of the newest block the device starts from. An
    /// unseeded device asks before its first proposal.
    pub(crate) fn seed(&self, timestamp: u64) {
        if let Some(inner) = &self.0 {
            inner.last.store(timestamp, Ordering::Release);
        }
    }

    /// Record a block this device proposed.
    #[must_use]
    pub(crate) fn try_propose(&self) -> bool {
        self.0.as_ref().is_none_or(|inner| {
            inner
                .last
                .try_update(Ordering::AcqRel, Ordering::Acquire, |last| {
                    let current = now();
                    inner.fresh_at(last, current).then_some(current)
                })
                .is_ok()
        })
    }

    pub(super) fn apply_probe(&self, held: bool, answer: Asked) {
        match answer {
            Asked::Clear if held => self.seed(now()),
            Asked::Clear => {}
            Asked::Contested | Asked::Replaced => self.seed(0),
        }
    }

    /// Whether the newest block is inside the freshness window, so the
    /// device may build without asking.
    pub(crate) fn fresh(&self) -> bool {
        self.0.as_ref().is_none_or(|inner| {
            let last = inner.last.load(Ordering::Acquire);
            // A device with no block of its own, a block dated after the
            // local clock, or a clock set back cannot show it is fresh.
            inner.fresh_at(last, now())
        })
    }

    /// A stale holder must hear an explicit clearance before signing a read.
    pub(crate) async fn allow_witness(&self) -> bool {
        if self.fresh() {
            return true;
        }
        let Some(inner) = &self.0 else {
            return false;
        };
        let (reply, answer) = oneshot::channel();
        if inner.commands.send(Command::Probe { reply }).is_err() {
            return false;
        }
        matches!(
            tokio::time::timeout(Self::WITNESS_CLEARANCE, answer).await,
            Ok(Ok(Asked::Clear))
        ) && self.fresh()
    }

    /// Resolves when this device may propose, and never if another device
    /// holds a later term.
    pub(crate) async fn pass(&self) {
        let Some(inner) = &self.0 else {
            return;
        };
        if self.fresh() {
            return;
        }
        let (reply, answer) = oneshot::channel();
        // Only the actor clears a probe. Its answer may already have expired
        // or been superseded by a contest when this proposal resumes.
        if inner.commands.send(Command::Probe { reply }).is_err()
            || !matches!(answer.await, Ok(Asked::Clear))
            || !self.fresh()
        {
            std::future::pending().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answering(answer: Asked) -> (WakeGate, tokio::task::JoinHandle<usize>) {
        let (sender, mut commands) = mpsc::unbounded_channel();
        let gate = WakeGate::new(Duration::from_secs(30), sender);
        let inner = Arc::downgrade(gate.0.as_ref().unwrap());
        let asked = tokio::spawn(async move {
            let mut asked = 0;
            while let Some(Command::Probe { reply }) = commands.recv().await {
                asked += 1;
                WakeGate(inner.upgrade()).apply_probe(true, answer);
                let _ = reply.send(answer);
            }
            asked
        });
        (gate, asked)
    }

    #[tokio::test]
    async fn a_witness_needs_clearance_from_the_live_term_actor() {
        for answer in [Asked::Replaced, Asked::Contested] {
            let (gate, _) = answering(answer);
            assert!(!gate.allow_witness().await);
            assert!(!gate.fresh());
        }
        let (sender, commands) = mpsc::unbounded_channel();
        drop(commands);
        let gate = WakeGate::new(Duration::from_secs(30), sender);
        assert!(!gate.allow_witness().await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_witness_queued_behind_a_recheck_waits_for_its_own_clearance() {
        for answer in [Asked::Clear, Asked::Contested, Asked::Replaced] {
            let (sender, mut commands) = mpsc::unbounded_channel();
            let gate = WakeGate::new(Duration::from_secs(3), sender);
            let mut witness = std::pin::pin!(gate.allow_witness());
            assert!(futures::poll!(&mut witness).is_pending());
            tokio::time::advance(crate::Switching::ANSWER_TIMEOUT).await;
            gate.apply_probe(false, Asked::Clear);
            assert!(!gate.fresh());
            let Command::Probe { reply } = commands.try_recv().unwrap() else {
                panic!("expected a term probe");
            };
            tokio::time::advance(crate::Switching::ANSWER_TIMEOUT).await;
            assert!(futures::poll!(&mut witness).is_pending());
            gate.apply_probe(true, answer);
            reply.send(answer).unwrap();
            assert_eq!(witness.await, answer == Asked::Clear);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_term_actor_cannot_clear_a_witness() {
        let (sender, mut commands) = mpsc::unbounded_channel();
        let gate = WakeGate::new(Duration::from_secs(30), sender);
        let started = tokio::time::Instant::now();
        assert!(!gate.allow_witness().await);
        assert_eq!(started.elapsed(), WakeGate::WITNESS_CLEARANCE);
        let Command::Probe { reply } = commands.try_recv().unwrap() else {
            panic!("expected a term probe");
        };
        assert!(reply.is_closed());
        assert!(!gate.fresh());
    }

    #[tokio::test]
    async fn a_device_asks_only_after_a_gap_longer_than_the_window() {
        let (gate, asked) = answering(Asked::Clear);
        gate.seed(now() - 10);
        gate.pass().await;
        assert!(gate.try_propose());
        gate.pass().await;
        drop(gate);
        assert_eq!(asked.await.unwrap(), 0);

        let (gate, asked) = answering(Asked::Clear);
        gate.seed(now() - 31);
        assert!(!gate.fresh());
        gate.pass().await;
        // The answer covers the proposals that follow it.
        gate.pass().await;
        drop(gate);
        assert_eq!(asked.await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_device_that_cannot_show_it_is_fresh_asks() {
        // No block of its own, and a newest block dated after the local clock.
        for seed in [None, Some(now() + 3_600)] {
            let (gate, asked) = answering(Asked::Clear);
            if let Some(timestamp) = seed {
                gate.seed(timestamp);
            }
            assert!(!gate.fresh(), "{seed:?}");
            gate.pass().await;
            assert!(gate.fresh());
            drop(gate);
            assert_eq!(asked.await.unwrap(), 1, "{seed:?}");
        }
    }

    #[tokio::test]
    async fn a_device_told_another_one_validates_does_not_pass() {
        for answer in [Asked::Replaced, Asked::Contested] {
            let (gate, _asked) = answering(answer);
            gate.seed(now() - 31);
            let passed = tokio::time::timeout(Duration::from_millis(100), gate.pass()).await;
            assert!(passed.is_err(), "{answer:?}");
            assert!(!gate.fresh());
        }
    }

    #[tokio::test]
    async fn a_delayed_clear_cannot_undo_a_newer_contest() {
        let (sender, mut commands) = mpsc::unbounded_channel();
        let gate = WakeGate::new(Duration::from_secs(30), sender);
        let mut proposal = std::pin::pin!(gate.pass());
        assert!(futures::poll!(&mut proposal).is_pending());
        let Command::Probe { reply } = commands.try_recv().unwrap() else {
            panic!("expected a term probe");
        };
        gate.apply_probe(true, Asked::Clear);
        reply.send(Asked::Clear).unwrap();
        gate.apply_probe(false, Asked::Contested);
        assert!(futures::poll!(&mut proposal).is_pending());
        assert!(!gate.fresh());
    }

    #[tokio::test]
    async fn a_queued_witness_contest_revokes_the_previous_proposal_clearance() {
        let (sender, mut commands) = mpsc::unbounded_channel();
        let gate = WakeGate::new(Duration::from_secs(30), sender);
        let mut proposal = std::pin::pin!(gate.pass());
        let mut witness = std::pin::pin!(gate.allow_witness());
        assert!(futures::poll!(&mut proposal).is_pending());
        assert!(futures::poll!(&mut witness).is_pending());
        for answer in [Asked::Clear, Asked::Contested] {
            let Command::Probe { reply } = commands.try_recv().unwrap() else {
                panic!("expected a term probe");
            };
            gate.apply_probe(true, answer);
            reply.send(answer).unwrap();
            assert_eq!(gate.fresh(), answer == Asked::Clear);
        }
        assert!(!witness.await);
        assert!(futures::poll!(&mut proposal).is_pending());
        assert!(!gate.try_propose());
    }

    #[test]
    fn proposal_completion_cannot_refresh_an_expired_gate() {
        let (sender, _commands) = mpsc::unbounded_channel();
        let gate = WakeGate::new(Duration::from_secs(30), sender);
        for held in [true, false] {
            gate.apply_probe(true, Asked::Clear);
            assert!(gate.fresh());
            gate.apply_probe(held, Asked::Contested);
            assert!(!gate.try_propose());
            assert!(!gate.fresh());
        }
        gate.seed(now() - 31);
        gate.apply_probe(false, Asked::Clear);
        assert!(!gate.try_propose());
        gate.seed(now() + 3600);
        assert!(!gate.try_propose());
    }

    #[tokio::test]
    async fn a_stopped_actor_cannot_clear_a_stale_proposal() {
        let (sender, mut commands) = mpsc::unbounded_channel();
        let gate = WakeGate::new(Duration::from_secs(30), sender);
        let actor = tokio::spawn(async move { drop(commands.recv().await) });
        for _ in 0..2 {
            assert!(
                tokio::time::timeout(Duration::from_millis(100), gate.pass())
                    .await
                    .is_err()
            );
            assert!(!gate.fresh());
        }
        actor.await.unwrap();
    }

    #[tokio::test]
    async fn a_node_without_switching_never_asks() {
        WakeGate::default().pass().await;
        assert!(WakeGate::default().fresh());
        assert!(WakeGate::default().try_propose());
    }
}
