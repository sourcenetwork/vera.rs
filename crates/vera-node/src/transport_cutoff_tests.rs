use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_utils::ordered::{Map, Set};

use super::*;
use crate::transport_suites::TransportPublicKey;

fn name(seed: u64) -> PublicKey {
    ed25519::PrivateKey::from_seed(seed).public_key()
}

fn key(seed: u8) -> TransportPublicKey {
    ml_dsa::PrivateKey::<MlDsa65>::decode(Copying([seed; 32].as_slice()))
        .unwrap()
        .public_key()
}

/// A validator `1` and devices `2` and `3`, classical at 4 and hybrid at 5,
/// where only device `3` has a binding.
fn sets() -> RetainedSuites {
    let peers = TrackedPeers::new(
        Set::from_iter_dedup([name(1)]),
        Set::from_iter_dedup([name(2), name(3)]),
    );
    let classical = Suites::new(
        Map::from_iter_dedup([(name(1), PeerSuite::Classical)]),
        Map::from_iter_dedup([
            (name(2), PeerSuite::Classical),
            (name(3), PeerSuite::Classical),
        ]),
    );
    let hybrid = Suites::new(
        Map::from_iter_dedup([(name(1), PeerSuite::hybrid(key(1)))]),
        Map::from_iter_dedup([(name(3), PeerSuite::hybrid(key(3)))]),
    );
    vec![(4, peers.clone(), classical), (5, peers, hybrid)]
}

#[test]
fn a_device_without_a_binding_is_cut_off_at_the_epoch_after_the_change() {
    let found = cut_offs(&sets(), &BTreeMap::new());
    assert_eq!(
        found,
        [TransportCutOff {
            peer: name(2),
            role: PeerRole::Device,
            epoch: 6,
            reason: CutOffReason::Unbound,
        }]
    );
}

#[test]
fn a_peer_with_a_hybrid_session_or_a_binding_is_not_cut_off() {
    let open = BTreeMap::from([
        (name(1), PeerSuite::hybrid(key(1))),
        (name(3), PeerSuite::hybrid(key(3))),
    ]);
    let found = cut_offs(&sets(), &open);
    assert!(found.iter().all(|cut| cut.peer == name(2)), "{found:?}");
}

#[test]
fn a_peer_connected_only_classically_where_the_newest_set_is_hybrid_is_cut_off() {
    let open = BTreeMap::from([
        (name(1), PeerSuite::Classical),
        (name(3), PeerSuite::Classical),
    ]);
    let found: Vec<_> = cut_offs(&sets(), &open)
        .into_iter()
        .map(|cut| (cut.peer, cut.role, cut.epoch, cut.reason))
        .collect();
    assert_eq!(
        found,
        [
            (name(1), PeerRole::Validator, 6, CutOffReason::Classical),
            (name(2), PeerRole::Device, 6, CutOffReason::Unbound),
            (name(3), PeerRole::Device, 6, CutOffReason::Classical),
        ]
    );
}

#[test]
fn nothing_is_cut_off_once_the_old_set_is_evicted_or_before_a_change() {
    let mut evicted = sets();
    evicted.remove(0);
    assert!(cut_offs(&evicted, &BTreeMap::new()).is_empty());

    let mut before = sets();
    before.pop();
    assert!(cut_offs(&before, &BTreeMap::new()).is_empty());
    assert!(cut_offs(&[], &BTreeMap::new()).is_empty());
}

#[tokio::test]
async fn a_cut_off_is_reported_to_the_host_once_published() {
    let report = TransportCutOffs::default();
    assert!(report.current().is_empty());
    let found = cut_offs(&sets(), &BTreeMap::new());
    let waiting = report.clone();
    let due = tokio::spawn(async move { waiting.due().await });
    report.publish(found.clone());
    assert_eq!(due.await.unwrap(), found);
    assert_eq!(report.current(), found);
    report.publish(Vec::new());
    assert!(report.current().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_watcher_reports_a_cut_off_seen_in_two_samples_in_a_row() {
    let found = cut_offs(&sets(), &BTreeMap::new());
    let samples = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
        found.clone(),
        Vec::new(),
        found.clone(),
        found.clone(),
    ])));
    let report = TransportCutOffs::default();
    let read = {
        let samples = samples.clone();
        move || samples.lock().unwrap().pop_front().unwrap_or_default()
    };
    let watcher = tokio::spawn(run(read, report.clone()));
    // Samples run at whole seconds; each check falls between two.
    tokio::time::sleep(SAMPLE / 2).await;
    // A cut-off seen once, then not, then once more is not reported yet.
    for _ in 0..3 {
        assert!(report.current().is_empty());
        tokio::time::sleep(SAMPLE).await;
    }
    assert_eq!(report.current(), found);
    // Once the samples no longer find it, it is no longer reported.
    tokio::time::sleep(SAMPLE).await;
    assert!(report.current().is_empty());
    watcher.abort();
}

#[test]
fn a_validator_that_is_also_a_secondary_peer_is_named_once_as_a_validator() {
    let sets: RetainedSuites = sets()
        .into_iter()
        .map(|(epoch, peers, suites)| {
            let secondary = Set::from_iter_dedup(peers.secondary.iter().cloned().chain([name(1)]));
            let mut devices: Vec<_> = suites
                .secondary
                .iter_pairs()
                .map(|(peer, suite)| (peer.clone(), suite.clone()))
                .collect();
            devices.push((name(1), suites.primary.get_value(&name(1)).unwrap().clone()));
            (
                epoch,
                TrackedPeers::new(peers.primary, secondary),
                Suites::new(suites.primary, Map::from_iter_dedup(devices)),
            )
        })
        .collect();
    let open = BTreeMap::from([(name(1), PeerSuite::Classical)]);
    let named: Vec<_> = cut_offs(&sets, &open)
        .into_iter()
        .map(|cut| (cut.peer, cut.role))
        .collect();
    assert_eq!(
        named,
        [(name(1), PeerRole::Validator), (name(2), PeerRole::Device)]
    );
    let status = crate::transport_suites::status(&sets, true, &open).unwrap();
    let listed: Vec<_> = status.peers.iter().map(|peer| peer.role).collect();
    assert_eq!(
        listed,
        [PeerRole::Validator, PeerRole::Device, PeerRole::Device]
    );
}
