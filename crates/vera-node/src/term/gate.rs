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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl WakeGate {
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
    pub(crate) fn proposed(&self) {
        if let Some(inner) = &self.0 {
            inner.last.store(now(), Ordering::Release);
        }
    }

    /// Record that the others were asked and none answered as the validator.
    pub(crate) fn cleared(&self) {
        if let Some(inner) = &self.0 {
            inner.last.store(now(), Ordering::Release);
        }
    }

    /// Make the next proposal ask first: another device answered as the validator.
    pub(crate) fn expire(&self) {
        if let Some(inner) = &self.0 {
            inner.last.store(0, Ordering::Release);
        }
    }

    /// Whether the newest block is inside the freshness window, so the
    /// device may build without asking.
    pub(crate) fn fresh(&self) -> bool {
        self.0.as_ref().is_none_or(|inner| {
            let last = inner.last.load(Ordering::Acquire);
            // A device with no block of its own, a block dated after the
            // local clock, or a clock set back cannot show it is fresh.
            now()
                .checked_sub(last)
                .is_some_and(|gap| last != 0 && gap <= inner.freshness.as_secs())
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
            tokio::time::timeout(Duration::from_secs(4), answer).await,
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
                if matches!(answer, Asked::Clear) {
                    WakeGate(inner.upgrade()).cleared();
                }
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

    #[tokio::test]
    async fn a_device_asks_only_after_a_gap_longer_than_the_window() {
        let (gate, asked) = answering(Asked::Clear);
        gate.seed(now() - 10);
        gate.pass().await;
        gate.seed(1);
        gate.proposed();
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
        gate.cleared();
        reply.send(Asked::Clear).unwrap();
        gate.expire();
        assert!(futures::poll!(&mut proposal).is_pending());
        assert!(!gate.fresh());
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
    }
}
