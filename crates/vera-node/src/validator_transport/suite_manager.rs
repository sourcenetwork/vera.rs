//! A peer manager that registers each set with the suites of its index.

use commonware_actor::Feedback;
use commonware_cryptography::ed25519;
use commonware_p2p::{
    Manager, PeerSetSubscription, Provider, TrackedPeers, authenticated::discovery,
};
use vera_domain::PublicKey;

use super::ValidatorUpgrader;
use crate::transport_suites::PeerSuite;

type Oracle = discovery::Oracle<PublicKey, PeerSuite, ed25519::Signature>;

/// Registers the set of index `n` with the suites the upgrader gives epoch
/// `n`'s peers, for a network whose sets are numbered by epoch.
#[derive(Clone)]
pub(crate) struct SuiteManager {
    oracle: Oracle,
    upgrader: ValidatorUpgrader,
}

impl SuiteManager {
    pub(crate) const fn new(oracle: Oracle, upgrader: ValidatorUpgrader) -> Self {
        Self { oracle, upgrader }
    }
}

impl std::fmt::Debug for SuiteManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SuiteManager")
            .finish_non_exhaustive()
    }
}

impl Provider for SuiteManager {
    type PublicKey = PublicKey;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<PublicKey>> {
        self.oracle.peer_set(id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<PublicKey> {
        self.oracle.subscribe().await
    }
}

impl Manager for SuiteManager {
    fn track<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<PublicKey>> + Send,
    {
        let peers = peers.into();
        self.oracle
            .track_suites(index, self.upgrader.suites(index, &peers))
    }
}
