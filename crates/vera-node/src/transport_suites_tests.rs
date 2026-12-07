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
