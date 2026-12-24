//! An active device moves a running classical deployment to hybrid
//! transport with two backups. The backup that takes a certified device
//! key follows throughout; the one that does not is reached over the
//! classical suite during the activation epoch, reported as about to be cut
//! off, and cut off once the next epoch evicts that suite.

#[path = "support/backup.rs"]
mod backup;
#[allow(dead_code, reason = "this test uses only the administration helpers")]
#[path = "support/device_terms.rs"]
mod device_terms;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use short_epochs::{BLOCKS_PER_EPOCH, height, run_until};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::{
    BlsSigner,
    administration::{
        AdministrativeCommand, PublishedCheckpoint, ValidatorKey, ValidatorKeyEnrollment,
    },
};
use vera_crypto::mldsa65::SigningKey;
use vera_jsonrpc::{NodeStatus, PeerRole, PeerTransport, TransportSuite};
use vera_node::{CutOffReason, EmbeddedNode, SoloPacing, TransportCutOff, TransportSeed};
use zeroize::Zeroizing;

const VALIDATOR_SEED: [u8; 32] = [91; 32];
const DEVICE_SEED: [u8; 32] = [92; 32];

fn status(node: &EmbeddedNode) -> NodeStatus {
    block_on(node.rpc().call_empty("vera_nodeStatus")).unwrap()
}

/// How `node` lists `device` in its transport status.
fn device_entry(node: &EmbeddedNode, device: &vera_domain::PublicKey) -> Option<PeerTransport> {
    let name = hex::encode(device.as_ref());
    status(node)
        .transport
        .and_then(|transport| transport.peers.into_iter().find(|peer| peer.peer == name))
}

/// The suites `node` registers and holds open for `device`.
fn device_suites(
    node: &EmbeddedNode,
    device: &vera_domain::PublicKey,
) -> (Option<TransportSuite>, Option<TransportSuite>) {
    device_entry(node, device).map_or((None, None), |peer| (peer.suite, peer.connected))
}

/// The epoch `node`'s status names for cutting `device` off.
fn cut_off_at(node: &EmbeddedNode, device: &vera_domain::PublicKey) -> Option<u64> {
    device_entry(node, device).and_then(|peer| peer.cut_off_at)
}

/// Wait until `holds` holds for `node`'s status.
fn wait_for(node: &EmbeddedNode, what: &str, holds: impl Fn(&EmbeddedNode) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !holds(node) {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_backup_with_a_device_key_follows_the_move_to_hybrid_and_one_without_is_cut_off() {
    let directories: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let chain_id = 9_481;
    let dealt = short_epochs::deployment_listing(chain_id, 91, 3);
    let upgraded = dealt.device(1).clone();
    let stale = dealt.device(2).clone();
    let mut active_settings = backup::active(directories[0].path(), &dealt, &[&upgraded, &stale]);
    active_settings.rpc_listen = Some("127.0.0.1:0".parse().unwrap());
    active_settings.pacing = Some(SoloPacing {
        idle: Duration::from_millis(250),
        batch: SoloPacing::BATCH,
        settled: SoloPacing::SETTLED,
    });
    let active = block_on(EmbeddedNode::start(active_settings.clone())).unwrap();
    active_settings.p2p_listen = active.p2p_addr();
    active_settings.rpc_listen = active.rpc_addr();
    let signer = BlsSigner::new(91u64.into(), chain_id).unwrap();

    let mut upgraded_settings =
        backup::backup(directories[1].path(), &dealt, &active_settings, &upgraded);
    upgraded_settings.backups = vec![stale.public_key()];
    upgraded_settings.switching = Some(vera_node::Switching::new(
        upgraded.clone(),
        vec![vera_node::Device {
            key: active.identity().clone(),
            address: active.p2p_addr(),
        }],
    ));
    let mut stale_settings =
        backup::backup(directories[2].path(), &dealt, &active_settings, &stale);
    stale_settings.backups = vec![upgraded.public_key()];
    let mut upgraded_backup = block_on(EmbeddedNode::start(upgraded_settings.clone())).unwrap();
    let stale_backup = block_on(EmbeddedNode::start(stale_settings)).unwrap();
    let written = finalize_a_write(&active, &signer);
    await_certified_receipt(&upgraded_backup, written);
    await_certified_receipt(&stale_backup, written);
    let classical = status(&active).transport.unwrap();
    assert!(!classical.hybrid_signer);
    assert!(
        classical
            .peers
            .iter()
            .all(|peer| peer.suite == Some(TransportSuite::Classical))
    );

    // The validator's transport key and one backup's device key are enrolled.
    let genesis_id = devices::block(&active, 1).parent.0.0;
    let identity: [u8; 32] = active.identity().as_ref().try_into().unwrap();
    let key = SigningKey::from_seed(&VALIDATOR_SEED);
    let enrollment = ValidatorKeyEnrollment::sign_transport(
        &genesis_id,
        0,
        vera_node::validator_address(active.identity()).into(),
        identity,
        0,
        &key,
        &mut commonware_utils::sys_rng(),
    )
    .unwrap();
    device_terms::administer(
        &active,
        &signer,
        0,
        AdministrativeCommand::EnrollMldsa65TransportKey(enrollment.encode()),
    );
    let device_seed = TransportSeed::new(Zeroizing::new(DEVICE_SEED));
    let admission = device_terms::record(&active, &upgraded.public_key())
        .unwrap()
        .admission;
    let binding = device_seed
        .device_enrollment(
            &genesis_id,
            1,
            device_terms::listed_key(&upgraded.public_key()),
            admission,
        )
        .unwrap();
    let enrolled = device_terms::administer(
        &active,
        &signer,
        1,
        AdministrativeCommand::EnrollDeviceTransportKey(binding.encode()),
    );
    await_certified_receipt(&upgraded_backup, enrolled);
    let takeover = block_on(upgraded_backup.takeover_change()).unwrap();
    let bare = devices::certify(takeover);
    assert!(matches!(
        block_on(upgraded_backup.take_over(bare)),
        Err(vera_node::EmbedError::Term(vera_node::TermRefusal::Policy(message)))
            if message.contains("requires a certified holder proof")
    ));
    assert_eq!(upgraded_backup.term(), 0);

    // The directory takes effect three epochs on. The active device and the
    // backup that upgrades take the pin and their seeds now, one at a time.
    let activation = height(&active) / BLOCKS_PER_EPOCH + 4;
    let directory = PublishedCheckpoint {
        genesis_id,
        epoch: activation,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![ValidatorKey {
            identity,
            public_key: key.public_key(),
        }],
    };
    let digest = directory.transport_publication_digest().unwrap();
    let pin = serde_json::to_vec(&serde_json::json!({
        "activation_epoch": activation,
        "commitment": B256::from(digest),
    }))
    .unwrap();

    block_on(active.stop()).unwrap();
    std::fs::write(
        directories[0].path().join("transport-activation.json"),
        &pin,
    )
    .unwrap();
    active_settings.transport.validator = Some(TransportSeed::new(Zeroizing::new(VALIDATOR_SEED)));
    let active = block_on(EmbeddedNode::start(active_settings)).unwrap();
    let cut_offs = active.transport_cut_off_watch();

    block_on(upgraded_backup.stop()).unwrap();
    std::fs::write(
        directories[1].path().join("transport-activation.json"),
        &pin,
    )
    .unwrap();
    upgraded_settings.transport.device = Some(device_seed);
    upgraded_settings.transport.proof_rpc = Some(format!("http://{}", active.rpc_addr().unwrap()));
    upgraded_backup = block_on(EmbeddedNode::start(upgraded_settings)).unwrap();
    let before = finalize_a_write(&active, &signer);
    await_certified_receipt(&upgraded_backup, before);
    await_certified_receipt(&stale_backup, before);
    assert!(
        height(&active) < (activation - 1) * BLOCKS_PER_EPOCH,
        "the restarts ran past the publication window of epoch {activation}"
    );
    run_until(&active, |reached| {
        reached / BLOCKS_PER_EPOCH >= activation - 2
    });
    device_terms::administer(
        &active,
        &signer,
        2,
        AdministrativeCommand::PublishMldsa65TransportCheckpoint {
            epoch: activation,
            checkpoint_digest: digest,
        },
    );

    // In the activation epoch the upgraded backup is reached hybrid under
    // its device key and the stale one classically, through the set of the
    // epoch before; the newest set does not admit it.
    let start = activation * BLOCKS_PER_EPOCH;
    let evicted = start + BLOCKS_PER_EPOCH;
    run_until(&active, |reached| reached >= start + 2);
    wait_for(&active, "the upgraded backup is reached hybrid", |node| {
        device_suites(node, &upgraded.public_key())
            == (Some(TransportSuite::Hybrid), Some(TransportSuite::Hybrid))
    });
    wait_for(
        &active,
        "the stale backup is still reached classically",
        |node| device_suites(node, &stale.public_key()) == (None, Some(TransportSuite::Classical)),
    );
    assert!(status(&active).transport.unwrap().hybrid_signer);
    assert!(status(&upgraded_backup).transport.unwrap().hybrid_signer);
    assert!(!status(&stale_backup).transport.unwrap().hybrid_signer);

    // The active device names the epoch the stale backup is cut off at, in
    // its status and to its host; the upgraded backup is not named.
    let cut_off = activation + 1;
    assert_eq!(cut_off_at(&active, &stale.public_key()), Some(cut_off));
    assert_eq!(cut_off_at(&active, &upgraded.public_key()), None);
    let expected = vec![TransportCutOff {
        peer: stale.public_key(),
        role: PeerRole::Device,
        epoch: cut_off,
        reason: CutOffReason::Unbound,
    }];
    assert!(block_on(cut_offs.due()).contains(&expected[0]));
    wait_for(
        &active,
        "only the stale backup is about to be cut off",
        |node| node.transport_cut_offs() == expected,
    );
    backup::await_height(&stale_backup, start + 2);

    // The next epoch evicts the classical suite: the stale backup is cut off
    // and the upgraded one follows on.
    run_until(&active, |reached| reached >= evicted + BLOCKS_PER_EPOCH / 2);
    wait_for(&active, "the stale backup is cut off", |node| {
        device_suites(node, &stale.public_key()) == (None, None)
    });
    assert_eq!(cut_off_at(&active, &stale.public_key()), None);
    wait_for(&active, "nothing more is about to be cut off", |node| {
        node.transport_cut_offs().is_empty()
    });
    wait_for(&stale_backup, "the stale backup has no peer", |node| {
        status(node).peer_count == Some(0)
    });
    let stalled = height(&stale_backup);
    assert!(
        stalled < evicted + 8,
        "the stale backup advanced to {stalled} after its suite was evicted at {evicted}"
    );
    let after = finalize_a_write(&active, &signer);
    await_certified_receipt(&upgraded_backup, after);
    assert_eq!(
        device_suites(&active, &upgraded.public_key()),
        (Some(TransportSuite::Hybrid), Some(TransportSuite::Hybrid))
    );
    assert_eq!(height(&stale_backup), stalled);

    block_on(stale_backup.stop()).unwrap();
    block_on(upgraded_backup.stop()).unwrap();
    block_on(active.stop()).unwrap();
}
