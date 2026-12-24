//! Peers a node stops admitting when the next epoch evicts the suites of a
//! transport change, and the warnings it logs for them.
//!
//! During the epoch of a change the set of the epoch before stays tracked,
//! and the next epoch's set evicts it (see `devices`). A device the newest
//! set does not admit, because it has no certified transport binding, loses
//! its admission then. So does a peer whose session runs over the classical
//! suite where the newest set registers it hybrid: had it moved on, a
//! session under its hybrid suite would have replaced that one. The node
//! reports both in its transport status and to its host, and logs a warning
//! for each.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use commonware_p2p::TrackedPeers;
use tokio::sync::watch;
use vera_domain::PublicKey;
use vera_jsonrpc::PeerRole;

use crate::transport_suites::{PeerSuite, Suites};

/// The retained sets, oldest first, each with its epoch and the suites it
/// registers.
pub(crate) type RetainedSuites = Vec<(
    u64,
    TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
    Suites,
)>;

/// How often the node looks for peers it is about to cut off.
const SAMPLE: Duration = Duration::from_secs(1);

/// Why a peer is about to be cut off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutOffReason {
    /// A device without a certified transport binding: the newest set does
    /// not admit it.
    Unbound,
    /// A peer connected only over the classical suite, which the newest set
    /// no longer registers for it.
    Classical,
}

/// A peer the node stops admitting from `epoch` on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportCutOff {
    /// The peer's network identity: a device key or a validator key.
    pub peer: PublicKey,
    /// Whether the peer is a validator or a device of the account.
    pub role: PeerRole,
    /// The first epoch whose sets no longer admit the peer.
    pub epoch: u64,
    /// Why.
    pub reason: CutOffReason,
}

/// The peers of the newest of `sets` that the next epoch cuts off, given the
/// suite of the session open with each peer.
pub(crate) fn cut_offs(
    sets: &[(
        u64,
        TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
        Suites,
    )],
    open: &BTreeMap<PublicKey, PeerSuite>,
) -> Vec<TransportCutOff> {
    let Some(((epoch, peers, newest), older)) = sets.split_last() else {
        return Vec::new();
    };
    let Some(next) = epoch.checked_add(1) else {
        return Vec::new();
    };
    let evicted: Vec<&Suites> = older
        .iter()
        .filter(|(retained, ..)| retained < epoch)
        .map(|(_, _, suites)| suites)
        .collect();
    let before = |peer: &PublicKey| -> Vec<&PeerSuite> {
        evicted
            .iter()
            .filter_map(|suites| {
                suites
                    .primary
                    .get_value(peer)
                    .or_else(|| suites.secondary.get_value(peer))
            })
            .collect()
    };
    let roles = [
        (PeerRole::Validator, &peers.primary, &newest.primary),
        (PeerRole::Device, &peers.secondary, &newest.secondary),
    ];
    let mut found = Vec::new();
    for (role, listed, registered) in roles {
        // A validator of the set may also be a secondary peer of it, as a
        // player of the next epoch is; it is named once, as a validator.
        let named = listed
            .iter()
            .filter(|peer| role == PeerRole::Validator || peers.primary.position(peer).is_none());
        for peer in named {
            let before = before(peer);
            let reason = match registered.get_value(peer) {
                None if !before.is_empty() => Some(CutOffReason::Unbound),
                Some(PeerSuite::Hybrid(_))
                    if open.get(peer) == Some(&PeerSuite::Classical)
                        && before.contains(&&PeerSuite::Classical) =>
                {
                    Some(CutOffReason::Classical)
                }
                _ => None,
            };
            if let Some(reason) = reason {
                found.push(TransportCutOff {
                    peer: peer.clone(),
                    role,
                    epoch: next,
                    reason,
                });
            }
        }
    }
    found
}

/// The peers a node is about to cut off, as its host reads them.
#[derive(Clone, Debug)]
pub struct TransportCutOffs(Arc<watch::Sender<Vec<TransportCutOff>>>);

impl Default for TransportCutOffs {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(Vec::new())))
    }
}

impl TransportCutOffs {
    fn publish(&self, cut: Vec<TransportCutOff>) {
        self.0.send_if_modified(|current| {
            let changed = *current != cut;
            *current = cut;
            changed
        });
    }

    /// The peers reported now.
    #[must_use]
    pub fn current(&self) -> Vec<TransportCutOff> {
        self.0.borrow().clone()
    }

    /// Resolves once a peer is reported, with the peers reported then.
    pub async fn due(&self) -> Vec<TransportCutOff> {
        let mut receiver = self.0.subscribe();
        receiver
            .wait_for(|cut| !cut.is_empty())
            .await
            .map(|cut| cut.clone())
            .unwrap_or_default()
    }
}

/// Report the peers `read` finds about to be cut off to `report`, and log a
/// warning for each, until the node stops.
///
/// A peer is reported once two samples in a row find it, so a classical
/// session that a session under the newer suite is replacing is not.
pub(crate) async fn run(read: impl Fn() -> Vec<TransportCutOff>, report: TransportCutOffs) {
    let mut interval = tokio::time::interval(SAMPLE);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut seen: Vec<TransportCutOff> = Vec::new();
    let mut warned: BTreeSet<(PublicKey, u64)> = BTreeSet::new();
    loop {
        interval.tick().await;
        let now = read();
        let confirmed: Vec<TransportCutOff> = now
            .iter()
            .filter(|cut| seen.contains(cut))
            .cloned()
            .collect();
        if let Some(latest) = confirmed.iter().map(|cut| cut.epoch).max() {
            warned.retain(|(_, epoch)| *epoch >= latest);
        }
        for cut in &confirmed {
            if warned.insert((cut.peer.clone(), cut.epoch)) {
                warn(cut);
            }
        }
        report.publish(confirmed);
        seen = now;
    }
}

fn warn(cut: &TransportCutOff) {
    let peer = hex::encode(cut.peer.as_ref());
    match (cut.reason, cut.role) {
        (CutOffReason::Unbound, _) => tracing::warn!(
            device = %peer,
            epoch = cut.epoch,
            "device has no certified transport binding and is cut off from epoch {}",
            cut.epoch
        ),
        (CutOffReason::Classical, role) => tracing::warn!(
            peer = %peer,
            ?role,
            epoch = cut.epoch,
            "peer is connected only over the classical transport suite and is cut off from epoch {}",
            cut.epoch
        ),
    }
}

#[cfg(test)]
#[path = "transport_cutoff_tests.rs"]
mod tests;
