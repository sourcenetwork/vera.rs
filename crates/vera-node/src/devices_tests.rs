use std::sync::{Arc, Mutex};

use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_utils::channel::mpsc;

use super::*;

type Tracked = Vec<(u64, TrackedPeers<PublicKey>)>;

#[derive(Clone, Debug, Default)]
struct Recorded(Arc<Mutex<Tracked>>);

impl Recorded {
    fn taken(&self) -> Tracked {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl Provider for Recorded {
    type PublicKey = PublicKey;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<PublicKey>> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|(tracked, _)| *tracked == id)
            .map(|(_, peers)| peers.clone())
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<PublicKey> {
        mpsc::unbounded_channel().1
    }
}

impl Manager for Recorded {
    fn track<R>(&mut self, id: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<PublicKey>> + Send,
    {
        self.0.lock().unwrap().push((id, peers.into()));
        Feedback::Ok
    }
}

fn key(seed: u64) -> PublicKey {
    PrivateKey::from_seed(seed).public_key()
}

fn set(seeds: &[u64]) -> Set<PublicKey> {
    Set::from_iter_dedup(seeds.iter().copied().map(key))
}

const LIMITS: Limits = Limits {
    capacity: 4,
    retained: 3,
    peers: true,
};

fn manager(devices: &[u64]) -> (Recorded, DeviceList, DeviceManager<Recorded>) {
    let recorded = Recorded::default();
    let list = DeviceList::new(devices.iter().copied().map(key).collect());
    let manager = DeviceManager::new(recorded.clone(), list.clone(), key(1), LIMITS);
    (recorded, list, manager)
}

#[test]
fn every_tracked_set_gains_the_devices_as_secondary_peers() {
    let (recorded, _, mut manager) = manager(&[8, 9]);

    let _ = manager.track(3, set(&[1]));
    let _ = manager.track(4, TrackedPeers::new(set(&[1, 9]), set(&[2])));

    let tracked = recorded.taken();
    assert_eq!(tracked[0].0, 0);
    assert_eq!(tracked[0].1.primary, set(&[1]));
    assert_eq!(tracked[0].1.secondary, set(&[8, 9]));
    assert_eq!(tracked[1].0, 1);
    assert_eq!(tracked[1].1.primary, set(&[1, 9]));
    assert_eq!(tracked[1].1.secondary, set(&[2, 8, 9]));
}

#[test]
fn a_node_without_devices_tracks_what_it_was_given() {
    let (recorded, _, mut manager) = manager(&[]);
    let peers = TrackedPeers::new(set(&[1]), set(&[2]));

    let _ = manager.track(0, peers.clone());

    assert_eq!(recorded.taken(), [(0, peers)]);
}

#[test]
fn an_epoch_at_or_below_the_newest_is_ignored_as_commonware_ignores_it() {
    let (recorded, _, mut manager) = manager(&[8]);

    let _ = manager.track(2, set(&[1]));
    let _ = manager.track(2, set(&[1, 2]));
    let _ = manager.track(1, set(&[1, 3]));
    let _ = manager.track(3, set(&[1]));

    let numbers: Vec<_> = recorded.taken().into_iter().map(|(id, _)| id).collect();
    assert_eq!(numbers, [0, 1]);
}

#[test]
fn new_devices_register_the_retained_sets_again_and_evict_the_old_ones() {
    let (recorded, list, mut manager) = manager(&[8]);
    let _ = manager.track(5, set(&[1]));
    let _ = manager.track(6, set(&[1, 2]));
    recorded.taken();

    list.replace(vec![key(9)]).unwrap();

    // A lookup by epoch finds the newest registration of that epoch.
    let found = futures::executor::block_on(async {
        (manager.peer_set(6).await, manager.peer_set(4).await)
    });

    // As many registrations as Commonware keeps: the oldest pads the window.
    let tracked = recorded.taken();
    let numbers: Vec<_> = tracked.iter().map(|(id, _)| *id).collect();
    assert_eq!(numbers, [2, 3, 4]);
    for (_, peers) in &tracked {
        assert_eq!(peers.secondary, set(&[9]));
    }
    assert_eq!(tracked[1].1.primary, set(&[1]));
    assert_eq!(tracked[2].1.primary, set(&[1, 2]));
    assert_eq!(list.devices(), [key(9)]);
    assert_eq!(found.0, Some(tracked[2].1.clone()));
    assert_eq!(found.1, None);
}

#[test]
fn the_next_epoch_follows_the_registrations_of_a_new_list() {
    let (recorded, list, mut manager) = manager(&[]);
    let _ = manager.track(0, set(&[1]));
    list.replace(vec![key(9)]).unwrap();
    recorded.taken();

    let _ = manager.track(1, set(&[1]));

    assert_eq!(
        recorded.taken(),
        [(4, TrackedPeers::new(set(&[1]), set(&[9])))]
    );
}

#[test]
fn a_list_beyond_the_capacity_of_a_set_is_refused_and_changes_nothing() {
    let (recorded, list, mut manager) = manager(&[8]);
    let _ = manager.track(0, set(&[1, 2]));
    recorded.taken();

    let refused = list.replace(vec![key(7), key(8), key(9)]);

    assert!(matches!(
        refused,
        Err(DeviceRefusal::Capacity {
            devices: 3,
            capacity: 4
        })
    ));
    assert_eq!(list.devices(), [key(8)]);
    assert!(recorded.taken().is_empty());
    list.replace(vec![key(8), key(9)]).unwrap();
}

#[test]
fn a_node_sized_for_no_peers_admits_no_device() {
    let recorded = Recorded::default();
    let list = DeviceList::new(Vec::new());
    let _manager = DeviceManager::new(
        recorded,
        list.clone(),
        key(1),
        Limits {
            peers: false,
            ..LIMITS
        },
    );

    assert!(matches!(
        list.replace(vec![key(8)]),
        Err(DeviceRefusal::NoPeerChannels)
    ));
    list.replace(Vec::new()).unwrap();
}

/// A manager whose sets register one suite before `switch` and another from it.
fn switching_suites(
    switch: Arc<Mutex<u64>>,
) -> (
    Recorded,
    Arc<Mutex<Vec<u64>>>,
    DeviceList,
    DeviceManager<Recorded>,
) {
    let recorded = Recorded::default();
    let epochs = Arc::new(Mutex::new(Vec::new()));
    let (mut tracking, registered) = (recorded.clone(), epochs.clone());
    let registry = Registry {
        register: Box::new(move |number, epoch, peers| {
            registered.lock().unwrap().push(epoch);
            tracking.track(number, peers)
        }),
        fingerprint: Some(Box::new(move |epoch, _| {
            u64::from(epoch >= *switch.lock().unwrap())
        })),
    };
    let list = DeviceList::new(Vec::new());
    let manager =
        DeviceManager::with_registry(recorded.clone(), list.clone(), key(1), LIMITS, registry);
    (recorded, epochs, list, manager)
}

#[test]
fn the_sets_of_superseded_suites_are_evicted_with_the_epoch_after_the_change() {
    let (_, registered, _, mut manager) = switching_suites(Arc::new(Mutex::new(5)));
    for epoch in [3, 4] {
        let _ = manager.track(epoch, set(&[1, 2]));
    }
    registered.lock().unwrap().clear();

    // The change keeps the set just before it, so a peer that has not moved
    // on is reached under its old suite for one epoch.
    let _ = manager.track(5, set(&[1, 2]));
    let held: Vec<u64> = registered
        .lock()
        .unwrap()
        .iter()
        .rev()
        .take(3)
        .copied()
        .collect();
    assert!(held.contains(&4) && held.contains(&5));
    assert!(!held.contains(&3));

    // The next epoch evicts it: Commonware holds only sets of the new suites.
    let _ = manager.track(6, set(&[1, 2]));
    let held: Vec<u64> = registered
        .lock()
        .unwrap()
        .iter()
        .rev()
        .take(3)
        .copied()
        .collect();
    assert!(held.iter().all(|epoch| *epoch >= 5), "{held:?}");
}

#[test]
fn suites_that_change_inside_an_epoch_register_the_retained_sets_again() {
    let switch = Arc::new(Mutex::new(u64::MAX));
    let (_, registered, list, mut manager) = switching_suites(switch.clone());
    for epoch in [3, 4, 5] {
        let _ = manager.track(epoch, set(&[1, 2]));
    }
    registered.lock().unwrap().clear();

    *switch.lock().unwrap() = 5;
    list.refresh().unwrap();
    let held = registered.lock().unwrap().clone();
    assert_eq!(held.last(), Some(&5));
    assert!(
        held.iter().rev().take(3).all(|epoch| *epoch >= 4),
        "{held:?}"
    );
}

#[test]
fn a_node_that_starts_in_the_epoch_of_a_change_keeps_the_suites_before_it() {
    let (_, registered, _, mut manager) = switching_suites(Arc::new(Mutex::new(5)));

    // A restart in the epoch of the change registers the epoch before it
    // too, so a peer that has not moved on is still reached.
    let _ = manager.track(5, set(&[1, 2]));
    let held = registered.lock().unwrap().clone();
    assert!(held.contains(&4) && held.last() == Some(&5), "{held:?}");

    // The next epoch evicts it, as for a node that ran through the change.
    registered.lock().unwrap().clear();
    let _ = manager.track(6, set(&[1, 2]));
    let held: Vec<u64> = registered
        .lock()
        .unwrap()
        .iter()
        .rev()
        .take(3)
        .copied()
        .collect();
    assert!(held.iter().all(|epoch| *epoch >= 5), "{held:?}");
}

#[test]
fn a_node_that_starts_after_a_change_registers_only_its_epoch() {
    let (_, registered, _, mut manager) = switching_suites(Arc::new(Mutex::new(5)));
    let _ = manager.track(6, set(&[1, 2]));
    let held = registered.lock().unwrap().clone();
    assert!(held.iter().all(|epoch| *epoch == 6), "{held:?}");
}
