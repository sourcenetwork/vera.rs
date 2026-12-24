//! A staged move to hybrid transport over Commonware's discovery network:
//! three validators connect classically, a directory naming all three takes
//! effect, and one of them lacks its seed. It is reached over the classical
//! suite for the epoch of the change, cut off with the next epoch, and back
//! once its seed arrives; the two that moved stay connected throughout.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    num::NonZeroU32,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{Hasher as _, Signer as _, ed25519, sha256::Sha256};
use commonware_p2p::{
    Manager as _, Receiver as _, Recipients, Sender as _, TrackedPeers, authenticated::discovery,
};
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Spawner as _, Supervisor as _, deterministic,
};
use commonware_stream::Upgrader as _;
use commonware_utils::{NZUsize, ordered::Set};
use vera_config::DiscoveryConfig;
use vera_domain::{BlockId, PublicKey};

use super::{TransportScope, ValidatorUpgrader, upgrader::TransportKey};
use crate::{
    devices::{DeviceList, DeviceManager, Limits, Registry},
    transport_suites::{PeerSuite, TransportPublicKey},
};

const SCOPE: TransportScope =
    TransportScope::Runtime(BlockId(alloy_primitives::B256::repeat_byte(9)));

type Oracle = discovery::Oracle<PublicKey, PeerSuite>;

/// When each peer was last heard from.
type Heard = Arc<Mutex<HashMap<PublicKey, SystemTime>>>;

struct Node {
    upgrader: ValidatorUpgrader,
    home: tempfile::TempDir,
    manager: DeviceManager<Oracle>,
    heard: Heard,
}

fn seed_of(index: u8) -> [u8; 32] {
    [40 + index; 32]
}

fn transport_key(index: u8) -> TransportPublicKey {
    TransportKey::decode(Copying(seed_of(index).as_slice()))
        .unwrap()
        .public_key()
}

fn stage_seed(home: &Path, index: u8) {
    let directory = home.join("mldsa65-transport");
    fs::create_dir_all(&directory).unwrap();
    let id = hex::encode(Sha256::hash(&[transport_key(index).as_ref()]).0);
    vera_cli::write_private(directory.join(format!("{id}.seed")), &seed_of(index)).unwrap();
}

fn address(index: u8) -> std::net::SocketAddr {
    ([127, 0, 0, 1], 5_400 + u16::from(index)).into()
}

/// Start validator `index` as a node assembles its network: discovery under
/// its upgrader, and sets registered with suites through a device list. It
/// broadcasts every half second and records whom it hears.
fn start(context: &deterministic::Context, index: u8, names: &[PublicKey]) -> Node {
    let identity = ed25519::PrivateKey::from_seed(u64::from(index) + 1);
    let upgrader = ValidatorUpgrader::new(identity, SCOPE);
    let addresses: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| (name.clone(), address(i as u8)))
        .collect();
    let config = crate::peer_discovery::with_upgrader(
        upgrader.clone(),
        address(index),
        address(index),
        upgrader.bootstrappers(&addresses),
        NZUsize!(8),
        &DiscoveryConfig::local(),
    )
    .unwrap();
    let retained = config.tracked_peer_sets.get();
    let context = context.child("validator").with_attribute("index", index);
    let (mut network, oracle) = discovery::Network::new(context.child("network"), config);
    let (mut sender, mut receiver) =
        network.register(0, Quota::per_second(NonZeroU32::new(1_000).unwrap()));
    network.start();
    context.child("broadcast").spawn(|context| async move {
        loop {
            let _ = sender.send(Recipients::All, b"staged".as_slice(), true);
            context.sleep(Duration::from_millis(500)).await;
        }
    });
    let heard = Heard::default();
    let hearing = heard.clone();
    context.child("hear").spawn(|context| async move {
        while let Ok((from, _)) = receiver.recv().await {
            hearing.lock().unwrap().insert(from, context.current());
        }
    });
    let devices = DeviceList::new(Vec::new());
    let manager = DeviceManager::with_registry(
        oracle.clone(),
        devices.clone(),
        upgrader.name(),
        Limits {
            capacity: 8,
            retained,
            peers: true,
        },
        Registry::suites(oracle, upgrader.clone()),
    );
    let refresh = devices.weak_refresh();
    upgrader.on_suites_changed(move || refresh().unwrap());
    Node {
        upgrader,
        home: tempfile::tempdir().unwrap(),
        manager,
        heard,
    }
}

/// Whether `to` hears `from` within `patience` of now.
async fn hears(
    context: &deterministic::Context,
    to: &Node,
    from: &PublicKey,
    patience: Duration,
) -> bool {
    let since = context.current();
    let deadline = since + patience;
    while context.current() < deadline {
        if to
            .heard
            .lock()
            .unwrap()
            .get(from)
            .is_some_and(|at| *at > since)
        {
            return true;
        }
        context.sleep(Duration::from_millis(100)).await;
    }
    false
}

#[test]
fn a_validator_without_its_seed_is_reached_classically_until_the_epoch_after_the_change() {
    deterministic::Runner::timed(Duration::from_secs(900)).start(|context| async move {
        let names: Vec<PublicKey> = (0..3u64)
            .map(|index| ed25519::PrivateKey::from_seed(index + 1).public_key())
            .collect();
        let mut nodes: Vec<Node> = (0..3u8)
            .map(|index| start(&context, index, &names))
            .collect();
        let committee = || TrackedPeers::new(Set::from_iter_dedup(names.clone()), Set::default());
        let patience = Duration::from_secs(60);
        let quiet = Duration::from_secs(10);

        // Epoch 0 is classical: every validator hears every other.
        for node in &mut nodes {
            let _ = node.manager.track(0, committee());
        }
        for (to, from) in [(0, 1), (0, 2), (1, 2), (2, 0), (2, 1), (1, 0)] {
            assert!(hears(&context, &nodes[to], &names[from], patience).await);
        }

        // A directory naming all three takes effect at epoch 1. The third
        // validator has no seed, so it cannot sign the hybrid suite.
        let directory: BTreeMap<_, _> = names
            .iter()
            .cloned()
            .zip((0..3u8).map(transport_key))
            .collect();
        for (index, node) in nodes.iter_mut().enumerate() {
            if index < 2 {
                stage_seed(node.home.path(), index as u8);
            }
            let installed =
                node.upgrader
                    .install_directory(node.home.path(), SCOPE, 1, directory.clone());
            assert_eq!(installed.is_ok(), index < 2);
            let _ = node.manager.track(1, committee());
        }
        context.sleep(quiet).await;
        for (to, from) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            assert!(
                hears(&context, &nodes[to], &names[from], patience).await,
                "{to} hears {from} during the epoch of the change"
            );
        }

        // The next epoch evicts the classical set: the validator without its
        // seed is cut off, and the two that moved stay connected, hybrid.
        for node in &mut nodes {
            let _ = node.manager.track(2, committee());
        }
        context.sleep(quiet).await;
        for (to, from) in [(0, 2), (2, 0), (1, 2), (2, 1)] {
            assert!(
                !hears(&context, &nodes[to], &names[from], quiet).await,
                "{to} still hears {from} after the classical set was evicted"
            );
        }
        for (to, from) in [(0, 1), (1, 0)] {
            assert!(hears(&context, &nodes[to], &names[from], patience).await);
        }

        // With its seed staged it signs the hybrid suite and is back.
        stage_seed(nodes[2].home.path(), 2);
        nodes[2]
            .upgrader
            .install_directory(nodes[2].home.path(), SCOPE, 1, directory)
            .unwrap();
        for (to, from) in [(0, 2), (2, 0), (1, 2), (2, 1)] {
            assert!(hears(&context, &nodes[to], &names[from], patience).await);
        }
    });
}
