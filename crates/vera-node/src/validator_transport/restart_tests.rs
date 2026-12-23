//! The suites a restarted validator registers around a transport change,
//! through its upgrader and device list as a node assembles them: a
//! directory learned after the first set of its epoch, a start two epochs
//! after the change, and a start during a key rotation.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use commonware_actor::Feedback;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{Hasher as _, Signer as _, ed25519, sha256::Sha256};
use commonware_p2p::{Manager as _, PeerSetSubscription, Provider, TrackedPeers};
use commonware_stream::Upgrader as _;
use commonware_utils::{channel::mpsc, ordered::Set};
use vera_domain::{BlockId, PublicKey};

use super::{TransportScope, ValidatorUpgrader, upgrader::TransportKey};
use crate::{
    devices::{DeviceList, DeviceManager, Limits, Registry},
    transport_suites::{PeerSuite, Suites, TrackSuites, TransportPublicKey},
};

const SCOPE: TransportScope =
    TransportScope::Runtime(BlockId(alloy_primitives::B256::repeat_byte(5)));

/// The suites of every set registered, in order.
#[derive(Clone, Debug, Default)]
struct Recorder(Arc<Mutex<Vec<Suites>>>);

impl TrackSuites for Recorder {
    fn track_suites(&mut self, _: u64, peers: Suites) -> Feedback {
        self.0.lock().unwrap().push(peers);
        Feedback::Ok
    }
}

impl Provider for Recorder {
    type Name = PublicKey;

    async fn peer_set(
        &mut self,
        _: u64,
    ) -> Option<TrackedPeers<commonware_utils::ordered::Set<PublicKey>>> {
        None
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<PublicKey> {
        mpsc::unbounded_channel().1
    }
}

const RETAINED: usize = 3;

struct Restarted {
    upgrader: ValidatorUpgrader,
    home: tempfile::TempDir,
    list: DeviceList,
    manager: DeviceManager<Recorder>,
    recorder: Recorder,
    peer: PublicKey,
}

fn transport_key(seed: u8) -> TransportPublicKey {
    TransportKey::decode(Copying([seed; 32].as_slice()))
        .unwrap()
        .public_key()
}

/// Validator `1` holding the seeds of keys `11` and `12`, with validator `2`
/// as its peer.
fn restarted() -> Restarted {
    let identity = ed25519::PrivateKey::from_seed(1);
    let upgrader = ValidatorUpgrader::new(identity, SCOPE);
    let home = tempfile::tempdir().unwrap();
    let seeds = home.path().join("mldsa65-transport");
    std::fs::create_dir(&seeds).unwrap();
    for seed in [11u8, 12] {
        let id = hex::encode(Sha256::hash(&[transport_key(seed).as_ref()]).0);
        vera_cli::write_private(seeds.join(format!("{id}.seed")), &[seed; 32]).unwrap();
    }
    let recorder = Recorder::default();
    let list = DeviceList::new(Vec::new());
    let manager = DeviceManager::with_registry(
        recorder.clone(),
        list.clone(),
        upgrader.name(),
        Limits {
            capacity: 4,
            retained: RETAINED,
            peers: true,
        },
        Registry::suites(recorder.clone(), upgrader.clone()),
    );
    let refresh = list.weak_refresh();
    upgrader.on_suites_changed(move || refresh().unwrap());
    Restarted {
        upgrader,
        home,
        list,
        manager,
        recorder,
        peer: ed25519::PrivateKey::from_seed(2).public_key(),
    }
}

#[test]
fn suite_refresh_does_not_retain_the_registry() {
    let node = restarted();
    let registry = Arc::downgrade(&node.recorder.0);
    let upgrader = node.upgrader.clone();
    drop(node);
    assert!(registry.upgrade().is_none());
    drop(upgrader);
}

impl Restarted {
    /// Install a directory taking effect at `epoch`: this validator under
    /// `own`, its peer under `peer`.
    fn install(&self, epoch: u64, own: u8, peer: u8) {
        let directory = BTreeMap::from([
            (self.upgrader.name(), transport_key(own)),
            (self.peer.clone(), transport_key(peer)),
        ]);
        self.upgrader
            .install_directory(self.home.path(), SCOPE, epoch, directory)
            .unwrap();
    }

    fn track(&mut self, epoch: u64) {
        let committee = TrackedPeers::new(
            Set::from_iter_dedup([self.upgrader.name(), self.peer.clone()]),
            Set::default(),
        );
        let _ = self.manager.track(epoch, committee);
    }

    fn retained(&self) -> Vec<u64> {
        self.list
            .retained()
            .iter()
            .map(|(epoch, _)| *epoch)
            .collect()
    }

    /// The suite each set Commonware holds registers for the peer, oldest first.
    fn held(&self) -> Vec<PeerSuite> {
        let recorded = self.recorder.0.lock().unwrap();
        recorded
            .iter()
            .rev()
            .take(RETAINED)
            .rev()
            .map(|suites| suites.primary.get_value(&self.peer).unwrap().clone())
            .collect()
    }
}

#[test]
fn a_directory_learned_after_a_start_in_its_epoch_keeps_the_classical_suite_for_that_epoch() {
    let mut node = restarted();
    node.track(5);
    assert_eq!(node.held().last(), Some(&PeerSuite::Classical));

    node.install(5, 11, 21);
    assert_eq!(node.retained(), [4, 5]);
    let held = node.held();
    assert_eq!(held.last(), Some(&PeerSuite::hybrid(transport_key(21))));
    assert!(held.contains(&PeerSuite::Classical), "{held:?}");

    node.track(6);
    let held = node.held();
    assert!(!held.contains(&PeerSuite::Classical), "{held:?}");
}

#[test]
fn a_start_two_epochs_after_the_change_registers_no_classical_suite() {
    let mut node = restarted();
    node.install(5, 11, 21);
    node.track(7);
    assert_eq!(node.retained(), [7]);
    assert!(!node.held().contains(&PeerSuite::Classical));

    let mut late = restarted();
    late.track(7);
    late.install(5, 11, 21);
    assert_eq!(late.retained(), [7]);
    assert!(
        late.held()
            .iter()
            .all(|suite| *suite == PeerSuite::hybrid(transport_key(21)))
    );
}

#[test]
fn a_start_during_a_key_rotation_keeps_the_old_key_for_that_epoch() {
    let mut node = restarted();
    node.install(5, 11, 21);
    node.install(8, 12, 22);
    node.track(8);
    assert_eq!(node.retained(), [7, 8]);
    let held = node.held();
    assert_eq!(held.last(), Some(&PeerSuite::hybrid(transport_key(22))));
    assert!(
        held.contains(&PeerSuite::hybrid(transport_key(21))),
        "{held:?}"
    );
    assert!(!held.contains(&PeerSuite::Classical), "{held:?}");

    node.track(9);
    assert_eq!(node.retained(), [8, 9]);
    assert!(
        node.held()
            .iter()
            .all(|suite| *suite == PeerSuite::hybrid(transport_key(22)))
    );
}

#[test]
fn a_failed_key_rotation_keeps_the_previous_suites() {
    let mut node = restarted();
    node.install(5, 11, 21);
    node.track(6);
    let before = node.held();
    let directory = BTreeMap::from([
        (node.upgrader.name(), transport_key(13)),
        (node.peer.clone(), transport_key(22)),
    ]);
    assert!(
        node.upgrader
            .install_directory(node.home.path(), SCOPE, 6, directory)
            .is_err()
    );
    assert_eq!(node.held(), before);
    node.track(7);
    assert!(
        node.held()
            .iter()
            .all(|suite| *suite == PeerSuite::hybrid(transport_key(21)))
    );
}

#[test]
fn restarting_after_unchanged_hybrid_epoch_registers_no_classical_predecessor() {
    let mut node = restarted();
    node.install(7, 11, 21);
    node.install(8, 11, 21);
    node.track(8);
    assert_eq!(node.retained(), [8]);
    assert!(
        node.held()
            .iter()
            .all(|suite| *suite == PeerSuite::hybrid(transport_key(21)))
    );
}
