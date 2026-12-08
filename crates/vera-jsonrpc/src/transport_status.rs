//! The transport suite each peer of a node's newest tracked set is
//! registered under, as `vera_nodeStatus` reports it.

use serde::{Deserialize, Serialize};

/// The suites a node registers for its peers in its newest tracked set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportStatus {
    /// Epoch of the newest tracked set.
    pub epoch: u64,
    /// Whether this node signs the hybrid suite: a certified directory or
    /// device binding names its transport key and it holds the seed.
    pub hybrid_signer: bool,
    /// Every peer of the set, validators first, each with its suite.
    pub peers: Vec<PeerTransport>,
}

impl TransportStatus {
    /// The validators still registered or connected under the classical suite.
    pub fn classical_validators(&self) -> impl Iterator<Item = &PeerTransport> {
        self.peers.iter().filter(|peer| {
            peer.role == PeerRole::Validator
                && (peer.suite == Some(TransportSuite::Classical)
                    || peer.connected == Some(TransportSuite::Classical))
        })
    }

    /// The peers this node stops admitting at the next epoch.
    pub fn cut_off(&self) -> impl Iterator<Item = &PeerTransport> {
        self.peers.iter().filter(|peer| peer.cut_off_at.is_some())
    }
}

/// One peer of the newest tracked set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerTransport {
    /// The peer's Ed25519 network identity, hex encoded.
    pub peer: String,
    /// Whether the peer is a validator of the set or a device beside it.
    pub role: PeerRole,
    /// The suite the set registers for the peer: the one this node dials
    /// it under. Null for a device the set does not admit: under a
    /// directory, one without a certified transport binding.
    pub suite: Option<TransportSuite>,
    /// The suite of this node's open session with the peer, if any. During
    /// the epoch after a change it can be the suite of the set before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected: Option<TransportSuite>,
    /// The epoch from which this node no longer admits the peer, set during
    /// the epoch of a transport change while the set of the epoch before
    /// still admits it: a device without a certified transport binding, or
    /// a peer whose only session runs over the classical suite where the
    /// newest set registers it hybrid. Absent once the peer is cut off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_off_at: Option<u64>,
}

/// Why a peer is in a tracked set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PeerRole {
    /// A validator of the set's epoch.
    Validator,
    /// A device of the account (a backup or switching device).
    Device,
}

/// The handshake suite a peer is reached and accepted under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransportSuite {
    /// X25519 under the peer's Ed25519 identity.
    Classical,
    /// X-Wing under the peer's certified ML-DSA-65 transport key.
    Hybrid,
}

/// Reads the node's transport status when `vera_nodeStatus` is served.
#[derive(Clone)]
pub struct TransportSource(std::sync::Arc<dyn Fn() -> Option<TransportStatus> + Send + Sync>);

impl TransportSource {
    /// A source reading the status with `read`.
    pub fn new(read: impl Fn() -> Option<TransportStatus> + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(read))
    }

    pub(crate) fn read(&self) -> Option<TransportStatus> {
        (self.0)()
    }
}

impl std::fmt::Debug for TransportSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TransportSource")
    }
}
