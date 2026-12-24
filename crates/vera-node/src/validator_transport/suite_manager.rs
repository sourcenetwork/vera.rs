//! A peer manager that registers each set with the suites of its index.

use commonware_actor::Feedback;
use commonware_p2p::{
    Manager, PeerSetSubscription, Provider, TrackedPeers, authenticated::discovery,
};
use vera_domain::PublicKey;

use super::ValidatorUpgrader;
use crate::transport_suites::PeerSuite;

type Oracle = discovery::Oracle<PublicKey, PeerSuite>;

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
    type Name = PublicKey;

    async fn peer_set(
        &mut self,
        id: u64,
    ) -> Option<TrackedPeers<commonware_utils::ordered::Set<PublicKey>>> {
        self.oracle.peer_set(id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<PublicKey> {
        self.oracle.subscribe().await
    }
}

impl Manager for SuiteManager {
    type Suite = ();
    fn track<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<commonware_p2p::PeerSet<PublicKey, ()>> + Send,
    {
        use crate::transport_suites::TrackSuites as _;
        let peers = peers.into().into_inner();
        let peers = TrackedPeers::new(peers.primary.into_keys(), peers.secondary.into_keys());
        self.oracle
            .track_suites(index, self.upgrader.suites(index, &peers, &[]))
    }
}
