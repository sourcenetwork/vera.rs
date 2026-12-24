use std::sync::{Arc, Mutex};

use alloy_primitives::B256;
use commonware_actor::Feedback;
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_p2p::{Manager, PeerSetSubscription, Provider, TrackedPeers};
use commonware_utils::{channel::mpsc, ordered::Set};
use vera_domain::TermCut;
use vera_modules::vera::devices::DeviceEntry;

use super::*;
use crate::devices::{DeviceManager, Limits};

#[derive(Clone, Debug, Default)]
struct Registered(Arc<Mutex<usize>>);

impl Provider for Registered {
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

impl Manager for Registered {
    type Suite = ();
    fn track<R>(&mut self, _: u64, _: R) -> Feedback
    where
        R: Into<commonware_p2p::PeerSet<PublicKey, ()>> + Send,
    {
        *self.0.lock().unwrap() += 1;
        Feedback::Ok
    }
}

fn key(seed: u64) -> PublicKey {
    PrivateKey::from_seed(seed).public_key()
}

fn device(seed: u64) -> Device {
    Device {
        key: key(seed),
        address: ([127, 0, 0, 1], 7_000 + seed as u16).into(),
    }
}

/// A device list with a record per `(seed, removal height)`.
fn state(records: &[(u64, Option<u64>)]) -> DeviceSet {
    let mut entries: Vec<_> = records
        .iter()
        .enumerate()
        .map(|(admission, (seed, removed))| DeviceEntry {
            device: device_id(&key(*seed)),
            admission: admission as u64,
            admitted: 0,
            removed: *removed,
        })
        .collect();
    entries.sort_by_key(|entry| entry.device);
    entries.try_into().unwrap()
}

/// A roster of device 1 over a network that tracks `capacity` peers.
fn roster(
    backups: &[u64],
    book: &[u64],
    capacity: usize,
) -> (DeviceRoster, DeviceList, Registered) {
    let (list, registered) = (DeviceList::new(Vec::new()), Registered::default());
    let limits = Limits {
        capacity,
        retained: 2,
        peers: true,
    };
    let mut manager = DeviceManager::new(registered.clone(), list.clone(), key(100), limits);
    let _ = manager.track(0, Set::from_iter_dedup([key(100)]));
    let roster = DeviceRoster::new(
        Some(key(1)),
        backups.iter().copied().map(key).collect(),
        book.iter().copied().map(device).collect(),
        Some(list.clone()),
    );
    (roster, list, registered)
}

fn admitted(list: &DeviceList) -> Vec<PublicKey> {
    let mut devices = list.devices();
    devices.sort();
    devices
}

fn keys(seeds: &[u64]) -> Vec<PublicKey> {
    let mut keys: Vec<_> = seeds.iter().copied().map(key).collect();
    keys.sort();
    keys
}

#[test]
fn nothing_is_admitted_before_the_state_is_read() {
    let (roster, list, registered) = roster(&[2], &[3], 8);
    assert!(admitted(&list).is_empty());
    assert_eq!(roster.sized(), [key(2), key(3)]);
    roster.name(vec![key(2)], vec![device(4)]).unwrap();
    assert!(admitted(&list).is_empty());
    assert_eq!(*registered.0.lock().unwrap(), 1);
}

#[test]
fn state_decides_for_every_key_it_holds_a_record_of() {
    let (roster, list, _) = roster(&[2], &[3, 4], 8);
    // 1 is this device, 3 is removed, 5 is listed and unnamed, 2 and 4 are
    // named and unknown to state.
    roster
        .lock()
        .observe(state(&[(1, None), (3, Some(7)), (5, None)]));
    assert_eq!(admitted(&list), keys(&[2, 4, 5]));
    assert_eq!(roster.devices(), [device(4)]);
    assert!(roster.device(&key(3)).is_none());

    // Withdrawing every pre-admission leaves the listed device.
    roster.name(Vec::new(), Vec::new()).unwrap();
    assert_eq!(admitted(&list), keys(&[5]));

    // A removal drops a device the host still names.
    roster.name(vec![key(5)], vec![device(5)]).unwrap();
    roster
        .lock()
        .observe(state(&[(1, None), (3, Some(7)), (5, Some(9))]));
    assert!(admitted(&list).is_empty());
    assert!(roster.devices().is_empty());
}

#[test]
fn a_device_turned_away_is_not_admitted_whatever_state_and_the_host_say() {
    let (roster, list, _) = roster(&[2], &[3], 8);
    roster.lock().observe(state(&[(1, None), (3, None)]));
    assert_eq!(admitted(&list), keys(&[2, 3]));
    roster.turn_away(&key(3), true);
    assert_eq!(admitted(&list), keys(&[2]));
    // It is still asked where it stands and may be handed over to.
    assert_eq!(roster.devices(), [device(3)]);
    // Neither a new list from the host nor a new state admits it.
    roster.name(vec![key(2), key(3)], vec![device(3)]).unwrap();
    roster
        .lock()
        .observe(state(&[(1, None), (3, None), (5, None)]));
    assert_eq!(admitted(&list), keys(&[2, 5]));
    roster.turn_away(&key(3), false);
    assert_eq!(admitted(&list), keys(&[2, 3, 5]));
}

#[test]
fn an_unchanged_list_registers_nothing() {
    let (roster, _, registered) = roster(&[], &[2], 8);
    roster.lock().observe(state(&[(1, None), (2, None)]));
    let after = *registered.0.lock().unwrap();
    assert!(after > 1);
    roster.lock().observe(state(&[(1, None), (2, None)]));
    // A record that changes nobody's admission registers nothing either.
    roster
        .lock()
        .observe(state(&[(1, None), (2, None), (9, Some(3))]));
    roster.name(vec![key(2)], vec![device(2)]).unwrap();
    assert_eq!(*registered.0.lock().unwrap(), after);
}

#[test]
fn a_list_beyond_the_network_keeps_only_devices_still_admitted() {
    // The local key and two devices fill a set of three.
    let (roster, list, _) = roster(&[], &[], 3);
    roster.lock().observe(state(&[(2, None), (3, None)]));
    assert_eq!(admitted(&list), keys(&[2, 3]));
    // One removed and two admitted: the new list does not fit, and the
    // removed device goes all the same.
    roster
        .lock()
        .observe(state(&[(2, Some(4)), (3, None), (5, None), (6, None)]));
    assert_eq!(admitted(&list), keys(&[3]));
    // A host list that does not fit changes nothing.
    assert!(matches!(
        roster.name(vec![key(7), key(8)], Vec::new()),
        Err(DeviceRefusal::Capacity { .. })
    ));
    assert!(roster.sized().is_empty());
}

#[test]
fn a_holder_removed_above_the_cut_is_followed() {
    let (roster, ..) = roster(&[], &[2, 3], 8);
    roster.lock().observe(state(&[(2, Some(6)), (3, None)]));
    let change = |holder: u64, cut: u64| TermChange {
        genesis_id: B256::ZERO,
        term: 1,
        holder: device_id(&key(holder)),
        cut: TermCut {
            height: cut,
            block: B256::ZERO,
        },
    };
    assert_eq!(roster.holder(&change(2, 5)), Some(device(2)));
    assert_eq!(roster.holder(&change(2, 6)), None);
    assert_eq!(roster.holder(&change(3, 9)), Some(device(3)));
    assert_eq!(roster.holder(&change(4, 9)), None);
}
