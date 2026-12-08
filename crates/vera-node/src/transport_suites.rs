//! The suite a tracked peer set registers for each peer.
//!
//! Commonware's discovery keeps a suite per peer in every tracked set: it
//! dials a peer under the suite of the newest set that names it, accepts a
//! peer under the suite of any set it still tracks, and closes a connection
//! once no tracked set registers the suite it was made under. A set of an
//! epoch registers the hybrid suite for a peer whose transport key the
//! certified directory of that epoch names, and the classical suite for one
//! it does not, so the sets of the epochs on both sides of a transport
//! boundary hold both suites until the older one is evicted.

use std::{collections::BTreeMap, fmt, sync::Arc};

use commonware_actor::Feedback;
use commonware_cryptography::ml_dsa::{self, MlDsa65};
use commonware_p2p::{AddressableTrackedPeers, authenticated::discovery};
use commonware_stream::{
    cups,
    sake::{self, multi},
};
use vera_domain::PublicKey;

use crate::peer_kem::HybridKem;

/// SAKE V2 scheme byte of the classical X25519 and Ed25519 configuration.
pub(crate) const CLASSICAL_SCHEME: u8 = 0;
/// SAKE V2 scheme byte of the hybrid X-Wing and ML-DSA-65 configuration.
pub(crate) const HYBRID_SCHEME: u8 = 1;

pub(crate) type TransportPublicKey = ml_dsa::PublicKey<MlDsa65>;
pub(crate) type WireSuite = cups::Suite<multi::Suite>;

/// How this node connects to one peer.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum PeerSuite {
    /// X25519 key exchange under the peer's Ed25519 identity.
    Classical,
    /// X-Wing key exchange under the peer's certified ML-DSA-65 transport key.
    Hybrid(Arc<TransportPublicKey>),
}

impl fmt::Debug for PeerSuite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Classical => formatter.write_str("Classical"),
            Self::Hybrid(key) => {
                use commonware_codec::Encode as _;
                let encoded = key.encode();
                write!(formatter, "Hybrid({})", hex::encode(&encoded[..8]))
            }
        }
    }
}

impl PeerSuite {
    pub(crate) fn hybrid(key: TransportPublicKey) -> Self {
        Self::Hybrid(Arc::new(key))
    }

    /// The handshake suite of the SAKE V2 configuration this suite selects.
    pub(crate) fn wire(&self) -> WireSuite {
        let handshake = match self {
            Self::Classical => multi::Suite::keyed::<PublicKey, _>(
                &sake::X25519,
                Some(sake::Version::V2(CLASSICAL_SCHEME)),
            ),
            Self::Hybrid(key) => multi::Suite::labeled((**key).clone(), &HybridKem, HYBRID_SCHEME),
        };
        cups::Suite {
            handshake,
            version: Some(cups::Version::V1),
        }
    }
}

/// A tracked set with the suite each peer is registered under.
pub(crate) type Suites = AddressableTrackedPeers<PublicKey, PeerSuite>;

/// What `vera_nodeStatus` reports of a set of `epoch`: each peer's suite
/// and the suite of its open session, validators first, and whether this
/// node signs the hybrid suite.
pub(crate) fn status(
    epoch: u64,
    hybrid_signer: bool,
    suites: &Suites,
    open: &BTreeMap<PublicKey, PeerSuite>,
) -> vera_jsonrpc::TransportStatus {
    use vera_jsonrpc::{PeerRole, PeerTransport, TransportSuite};
    let reported = |suite: &PeerSuite| match suite {
        PeerSuite::Classical => TransportSuite::Classical,
        PeerSuite::Hybrid(_) => TransportSuite::Hybrid,
    };
    let listed = |map: &commonware_utils::ordered::Map<PublicKey, PeerSuite>, role| {
        map.keys()
            .iter()
            .zip(map.values().iter())
            .map(|(peer, suite)| PeerTransport {
                peer: hex::encode(peer.as_ref()),
                role,
                suite: reported(suite),
                connected: open.get(peer).map(reported),
            })
            .collect::<Vec<_>>()
    };
    let mut peers = listed(&suites.primary, PeerRole::Validator);
    peers.extend(listed(&suites.secondary, PeerRole::Device));
    vera_jsonrpc::TransportStatus {
        epoch,
        hybrid_signer,
        peers,
    }
}

/// Registers a peer set with a suite per peer, as Commonware's discovery
/// oracle does.
pub(crate) trait TrackSuites {
    fn track_suites(&mut self, index: u64, peers: Suites) -> Feedback;
}

impl TrackSuites
    for discovery::Oracle<PublicKey, PeerSuite, commonware_cryptography::ed25519::Signature>
{
    fn track_suites(
        &mut self,
        index: u64,
        peers: AddressableTrackedPeers<PublicKey, PeerSuite>,
    ) -> Feedback {
        Self::track_suites(self, index, peers)
    }
}

/// Certified transport directories by the epoch they take effect at.
pub(crate) type Directory = Arc<BTreeMap<PublicKey, TransportPublicKey>>;

/// The certified transport directories a node holds, shared by every clone
/// of its upgrader.
#[derive(Clone, Default)]
pub(crate) struct SuitePlan(Arc<parking_lot::RwLock<BTreeMap<u64, Directory>>>);

impl SuitePlan {
    /// Record the directory that takes effect at `epoch`. Whether the plan changed.
    pub(crate) fn insert(
        &self,
        epoch: u64,
        directory: BTreeMap<PublicKey, TransportPublicKey>,
    ) -> bool {
        let mut plan = self.0.write();
        if plan.get(&epoch).is_some_and(|known| **known == directory) {
            return false;
        }
        plan.insert(epoch, Arc::new(directory));
        true
    }

    /// The directory in effect at `epoch`.
    pub(crate) fn at(&self, epoch: u64) -> Option<Directory> {
        self.0
            .read()
            .range(..=epoch)
            .next_back()
            .map(|(_, directory)| directory.clone())
    }

    /// The epoch whose directory a set of `epoch` registers: its own, or the
    /// newest directory's when that took effect more than one epoch later.
    /// The set just before a directory keeps its suites, so peers that have
    /// not moved on are reached until it is evicted.
    pub(crate) fn effective(&self, epoch: u64) -> u64 {
        match self.0.read().keys().next_back() {
            Some(&newest) if newest > epoch.saturating_add(1) => newest,
            _ => epoch,
        }
    }

    /// Whether a directory certifies `key` for `peer`.
    pub(crate) fn names(&self, peer: &PublicKey, key: &TransportPublicKey) -> bool {
        self.0
            .read()
            .values()
            .any(|directory| directory.get(peer) == Some(key))
    }

    /// Whether any directory is certified.
    pub(crate) fn is_active(&self) -> bool {
        !self.0.read().is_empty()
    }
}

#[cfg(test)]
#[path = "transport_suites_tests.rs"]
mod tests;
