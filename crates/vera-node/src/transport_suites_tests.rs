use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{Signer as _, ed25519};

use super::*;

fn key(seed: u8) -> TransportPublicKey {
    use commonware_cryptography::Signer as _;
    ml_dsa::PrivateKey::<MlDsa65>::decode(Copying([seed; 32].as_slice()))
        .unwrap()
        .public_key()
}

#[test]
fn a_directory_applies_from_its_epoch_until_the_next_one() {
    let peer = ed25519::PrivateKey::from_seed(1).public_key();
    let plan = SuitePlan::default();
    assert!(!plan.is_active());
    assert!(plan.insert(3, BTreeMap::from([(peer.clone(), key(1))])));
    assert!(!plan.insert(3, BTreeMap::from([(peer.clone(), key(1))])));
    assert!(plan.insert(5, BTreeMap::from([(peer.clone(), key(2))])));
    assert!(plan.at(2).is_none());
    assert_eq!(plan.at(3).unwrap().get(&peer), Some(&key(1)));
    assert_eq!(plan.at(4).unwrap().get(&peer), Some(&key(1)));
    assert_eq!(plan.at(9).unwrap().get(&peer), Some(&key(2)));
    assert!(plan.names(&peer, &key(1)) && plan.names(&peer, &key(2)));
    assert!(!plan.names(&peer, &key(3)));
}

#[test]
fn the_suites_of_one_peer_differ_by_scheme_and_key() {
    assert_eq!(PeerSuite::Classical.wire(), PeerSuite::Classical.wire());
    assert_ne!(
        PeerSuite::Classical.wire(),
        PeerSuite::hybrid(key(1)).wire()
    );
    assert_ne!(
        PeerSuite::hybrid(key(1)).wire(),
        PeerSuite::hybrid(key(2)).wire()
    );
}

#[test]
fn a_set_far_behind_the_newest_directory_takes_it() {
    let peer = ed25519::PrivateKey::from_seed(1).public_key();
    let plan = SuitePlan::default();
    assert_eq!(plan.effective(0), 0);
    plan.insert(4, BTreeMap::from([(peer, key(1))]));
    assert_eq!(plan.effective(3), 3);
    assert_eq!(plan.effective(4), 4);
    assert_eq!(plan.effective(9), 9);
    assert_eq!(plan.effective(2), 4);
    assert_eq!(plan.effective(0), 4);
}

#[test]
fn the_status_lists_each_peer_with_its_role_and_suite() {
    use commonware_utils::ordered::{Map, Set};
    use vera_jsonrpc::{PeerRole, TransportSuite};

    let [validator, classical, device, refused] =
        [1, 2, 3, 4].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
    let peers = TrackedPeers::new(
        Set::from_iter_dedup([validator.clone(), classical.clone()]),
        Set::from_iter_dedup([device.clone(), refused.clone()]),
    );
    let suites = Suites::new(
        Map::from_iter_dedup([
            (validator.clone(), PeerSuite::hybrid(key(1))),
            (classical.clone(), PeerSuite::Classical),
        ]),
        Map::from_iter_dedup([(device.clone(), PeerSuite::hybrid(key(3)))]),
    );
    let open = BTreeMap::from([
        (classical.clone(), PeerSuite::Classical),
        (refused.clone(), PeerSuite::Classical),
    ]);
    let status = status(&[(7, peers, suites)], true, &open).unwrap();
    assert_eq!((status.epoch, status.hybrid_signer), (7, true));
    let entry = |peer: &PublicKey| {
        let peer = hex::encode(peer.as_ref());
        let entry = status
            .peers
            .iter()
            .find(|entry| entry.peer == peer)
            .unwrap();
        assert!(entry.cut_off_at.is_none());
        (entry.role, entry.suite, entry.connected)
    };
    use TransportSuite::{Classical, Hybrid};
    assert_eq!(entry(&validator), (PeerRole::Validator, Some(Hybrid), None));
    assert_eq!(
        entry(&classical),
        (PeerRole::Validator, Some(Classical), Some(Classical))
    );
    assert_eq!(entry(&device), (PeerRole::Device, Some(Hybrid), None));
    assert_eq!(entry(&refused), (PeerRole::Device, None, Some(Classical)));
    let classical_validators: Vec<_> = status
        .classical_validators()
        .map(|peer| peer.peer.clone())
        .collect();
    assert_eq!(classical_validators, [hex::encode(classical.as_ref())]);
}

#[test]
fn the_status_names_the_epoch_a_peer_is_cut_off_at() {
    use commonware_utils::ordered::{Map, Set};

    let [validator, unbound, bound] =
        [1, 2, 3].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
    let peers = TrackedPeers::new(
        Set::from_iter_dedup([validator.clone()]),
        Set::from_iter_dedup([unbound.clone(), bound.clone()]),
    );
    let classical = Suites::new(
        Map::from_iter_dedup([(validator.clone(), PeerSuite::Classical)]),
        Map::from_iter_dedup([
            (unbound.clone(), PeerSuite::Classical),
            (bound.clone(), PeerSuite::Classical),
        ]),
    );
    let hybrid = Suites::new(
        Map::from_iter_dedup([(validator.clone(), PeerSuite::hybrid(key(1)))]),
        Map::from_iter_dedup([(bound.clone(), PeerSuite::hybrid(key(3)))]),
    );
    let open = BTreeMap::from([
        (validator.clone(), PeerSuite::Classical),
        (bound.clone(), PeerSuite::hybrid(key(3))),
    ]);
    let reported = status(
        &[(4, peers.clone(), classical), (5, peers, hybrid)],
        true,
        &open,
    )
    .unwrap();
    let cut: Vec<_> = reported
        .peers
        .iter()
        .map(|peer| (peer.peer.clone(), peer.cut_off_at))
        .collect();
    assert_eq!(
        cut,
        [
            (hex::encode(validator.as_ref()), Some(6)),
            (hex::encode(unbound.as_ref()), Some(6)),
            (hex::encode(bound.as_ref()), None),
        ]
    );
    assert!(status(&[], false, &open).is_none());
}

#[test]
fn only_the_newest_two_directories_are_retained() {
    let peer = ed25519::PrivateKey::from_seed(1).public_key();
    let plan = SuitePlan::default();
    for epoch in 1..=3 {
        plan.insert(epoch, BTreeMap::from([(peer.clone(), key(epoch as u8))]));
    }
    assert!(!plan.names(&peer, &key(1)));
    assert!(plan.names(&peer, &key(2)));
    assert!(plan.names(&peer, &key(3)));
    assert_eq!(
        plan.at(plan.effective(1)).unwrap().get(&peer),
        Some(&key(3))
    );
}
