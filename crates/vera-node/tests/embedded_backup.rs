//! A backup device following its account's active device.

#[path = "support/backup.rs"]
mod backup;
#[allow(
    dead_code,
    reason = "this test shares administration helpers with device handover tests"
)]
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
use alloy_sol_types::SolCall as _;
use backup::await_height;
use serde_json::json;
use short_epochs::{BLOCKS_PER_EPOCH, deployment, height, run_until};
use support::{HomeTrust, await_certified_receipt, block_on, finalize_a_write};
use vera_client::{ACP_ADDRESS, BlsSigner};
use vera_config::PruningConfig;
use vera_domain::FinalityTrust as _;
use vera_jsonrpc::NodeStatus;
use vera_modules::acp::abi::IAcp;
use vera_node::{DeviceKey, EmbedError, EmbeddedNode, SoloError};

/// Revisions per section of the consensus archives.
const ARCHIVE_SECTION: u64 = 256;

const fn epoch(height: u64) -> u64 {
    height / BLOCKS_PER_EPOCH
}

#[test]
fn a_backup_catches_up_from_empty_follows_across_epochs_and_serves_proofs() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let chain_id = 9_441;
    let dealt = deployment(chain_id, 81);
    let key = DeviceKey::generate().unwrap();
    let active_settings = backup::active(first.path(), &dealt, &[&key]);
    let active = block_on(EmbeddedNode::start(active_settings.clone())).unwrap();
    let signer = BlsSigner::new(70u64.into(), chain_id).unwrap();
    let early = finalize_a_write(&active, &signer);
    run_until(&active, |height| epoch(height) >= 2);

    let follower = block_on(EmbeddedNode::start(backup::backup(
        second.path(),
        &dealt,
        &active_settings,
        &key,
    )))
    .unwrap();
    assert_eq!(follower.consensus_key(), active.consensus_key());
    assert_eq!(*follower.identity(), key.public_key());
    assert_eq!(*active.identity(), dealt.creator().public_key());
    assert!(!second.path().join("mldsa65-voters").exists());
    assert!(
        epoch(height(&follower)) >= 2,
        "a backup starts from the active device's state"
    );
    await_certified_receipt(&follower, early);

    let late = finalize_a_write(&active, &signer);
    await_certified_receipt(&follower, late);
    let joined = epoch(height(&follower));
    let crossed = run_until(&active, |reached| epoch(reached) >= joined + 2);
    await_height(&follower, crossed);
    let last = finalize_a_write(&active, &signer);
    await_certified_receipt(&follower, last);

    let call = IAcp::createPolicyCall {
        policy: b"name: refused".to_vec().into(),
        marshalType: 1,
        nonce: vera_client::random_policy_nonce().0.into(),
    };
    let wire = signer
        .sign_native_tx(ACP_ADDRESS, call.abi_encode().into())
        .unwrap();
    let refused = block_on(follower.rpc().request::<B256>(
        "vera_sendNativeTx",
        vec![json!(format!("0x{}", hex::encode(wire)))],
    ))
    .unwrap_err();
    assert!(refused.is_backup_refusal(), "{refused}");
    assert!(refused.is_retryable());

    block_on(follower.stop()).unwrap();
    block_on(active.stop()).unwrap();
    assert!(!second.path().join("validator.key").exists());
    assert!(!second.path().join("secrets.json").exists());
}

/// The identifier of the finalized block at `height`, once `node` serves its certificate.
fn block_id(node: &EmbeddedNode, height: u64) -> B256 {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let proof: Result<vera_domain::LightBlock, _> = block_on(
            node.rpc()
                .request("vera_getLightBlock", vec![json!(format!("0x{height:x}"))]),
        );
        match proof {
            Ok(proof) => {
                return HomeTrust::of(node).finalized_block(&proof).unwrap().id().0;
            }
            Err(error) => assert!(Instant::now() < deadline, "{error}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn status(node: &EmbeddedNode) -> NodeStatus {
    block_on(node.rpc().call_empty("vera_nodeStatus")).unwrap()
}

#[test]
fn a_backup_waits_while_the_active_device_is_away_and_follows_it_again() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let chain_id = 9_442;
    let dealt = deployment(chain_id, 82);
    let key = DeviceKey::generate().unwrap();
    let active_settings = backup::active(first.path(), &dealt, &[&key]);
    let active = block_on(EmbeddedNode::start(active_settings.clone())).unwrap();
    let signer = BlsSigner::new(71u64.into(), chain_id).unwrap();
    let mut settings = backup::backup(second.path(), &dealt, &active_settings, &key);
    // The watchdog samples every 30 seconds, so it would trip inside the
    // absence below if it counted it. A loaded machine can keep a catching-up
    // backup on one block for a whole sample interval, so the budget spans two.
    settings.watchdog_stall = Duration::from_secs(60);
    let follower = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    let written = finalize_a_write(&active, &signer);
    await_certified_receipt(&follower, written);

    let stopping_at = height(&active);
    block_on(active.stop()).unwrap();
    // A stop finalizes the views in flight, and the backup receives those
    // blocks. A loaded machine can leave it applying them for a while.
    await_height(&follower, stopping_at);
    std::thread::sleep(Duration::from_secs(95));
    let waiting = status(&follower);
    let left_at = waiting.finalized_height.unwrap();
    assert_eq!(waiting.proposed_count, 0, "a backup proposed a block");
    assert_eq!(waiting.peer_count, Some(0));

    block_on(follower.stop()).unwrap();
    let follower = block_on(EmbeddedNode::start(settings)).unwrap();
    assert!(
        height(&follower) >= left_at,
        "a restarted backup lost blocks"
    );
    await_certified_receipt(&follower, written);

    // The active device finalizes again the blocks it had not stored when
    // it stopped, and every block the backup holds is one it built.
    let active = block_on(EmbeddedNode::start(active_settings)).unwrap();
    await_height(&active, left_at);
    assert_eq!(block_id(&active, left_at), block_id(&follower, left_at));
    let resumed = finalize_a_write(&active, &signer);
    await_certified_receipt(&follower, resumed);
    await_height(&follower, height(&active));
    block_on(follower.stop()).unwrap();
    block_on(active.stop()).unwrap();
}

#[test]
fn a_backup_restarted_behind_the_active_devices_retention_recovers_by_snapshot() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let chain_id = 9_443;
    let dealt = deployment(chain_id, 83);
    let key = DeviceKey::generate().unwrap();
    // Two epochs, pruned at every revision.
    let retention = PruningConfig {
        maintenance_interval: 1.try_into().unwrap(),
        retained_consensus_revisions: 2 * BLOCKS_PER_EPOCH as usize,
        retained_state_revisions: 0,
    };
    let mut active_settings = backup::active(first.path(), &dealt, &[&key]);
    active_settings.pruning = Some(retention.clone());
    let active = block_on(EmbeddedNode::start(active_settings.clone())).unwrap();
    let signer = BlsSigner::new(72u64.into(), chain_id).unwrap();
    let mut settings = backup::backup(second.path(), &dealt, &active_settings, &key);
    settings.pruning = Some(retention);
    let follower = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    let early = finalize_a_write(&active, &signer);
    await_certified_receipt(&follower, early);
    let left_at = height(&follower);
    block_on(follower.stop()).unwrap();

    let missed = finalize_a_write(&active, &signer);
    // A backup's first catch-up can end many epochs on when the active device
    // never pauses, so the section holding its next block is found, not assumed.
    let next_section = first.path().join(format!(
        "commonware/vera-blocks-value/{:016x}",
        (left_at + 1) / ARCHIVE_SECTION * ARCHIVE_SECTION
    ));
    assert!(next_section.exists(), "the backup left at {left_at}");
    let deadline = Instant::now() + Duration::from_secs(300);
    while next_section.exists() {
        assert!(Instant::now() < deadline, "pruning horizon deadline");
        std::thread::sleep(Duration::from_millis(500));
    }

    let follower = block_on(EmbeddedNode::start(settings)).unwrap();
    assert!(
        height(&follower) > left_at + 2 * BLOCKS_PER_EPOCH,
        "the backup restarted where it left"
    );
    await_height(&follower, height(&active));
    let late = finalize_a_write(&active, &signer);
    for written in [late, missed, early] {
        await_certified_receipt(&follower, written);
    }
    block_on(follower.stop()).unwrap();
    block_on(active.stop()).unwrap();
}

#[test]
fn two_backups_follow_one_active_device() {
    let directories: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let chain_id = 9_444;
    let dealt = deployment(chain_id, 84);
    let keys = [
        DeviceKey::generate().unwrap(),
        DeviceKey::load_or_create(directories[2].path()).unwrap(),
    ];
    let active_settings = backup::active(directories[0].path(), &dealt, &[&keys[0], &keys[1]]);
    let active = block_on(EmbeddedNode::start(active_settings.clone())).unwrap();
    let signer = BlsSigner::new(73u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&active, &signer);

    let mut held = backup::backup(directories[1].path(), &dealt, &active_settings, &keys[0]);
    held.backups = vec![keys[1].public_key()];
    let mut filed = backup::backup(directories[2].path(), &dealt, &active_settings, &keys[1]);
    let vera_node::DeviceRole::Backup(role) = &mut filed.role else {
        unreachable!("a backup configuration has the backup role");
    };
    role.transport_key = None;
    filed.backups = vec![keys[0].public_key()];
    let followers = [held, filed].map(|settings| block_on(EmbeddedNode::start(settings)).unwrap());
    assert_eq!(*followers[1].identity(), keys[1].public_key());
    assert!(!directories[1].path().join("transport.key").exists());

    let after = finalize_a_write(&active, &signer);
    let reached = run_until(&active, |reached| epoch(reached) >= 3);
    for follower in &followers {
        await_height(follower, reached);
        await_certified_receipt(follower, before);
        await_certified_receipt(follower, after);
    }
    for follower in followers {
        block_on(follower.stop()).unwrap();
    }
    block_on(active.stop()).unwrap();
}

#[test]
fn a_device_that_is_not_listed_is_not_admitted() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dealt = deployment(9_445, 85);
    let listed = DeviceKey::generate().unwrap();
    let active_settings = backup::active(first.path(), &dealt, &[&listed]);
    let active = block_on(EmbeddedNode::start(active_settings.clone())).unwrap();
    let stranger = DeviceKey::generate().unwrap();
    let mut settings = backup::backup(second.path(), &dealt, &active_settings, &stranger);
    settings.catch_up_timeout = Duration::from_secs(5);

    let refused = block_on(EmbeddedNode::start(settings)).unwrap_err();

    assert!(
        matches!(&refused, EmbedError::Stopped(reason) if reason.contains("epoch probe")),
        "{refused}"
    );
    assert!(height(&active) > 0);
    block_on(active.stop()).unwrap();
}

#[test]
fn a_backup_refuses_a_directory_with_a_validators_key_material() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dealt = deployment(9_446, 86);
    let key = DeviceKey::generate().unwrap();
    let active_settings = backup::active(first.path(), &dealt, &[&key]);
    let settings = backup::backup(second.path(), &dealt, &active_settings, &key);
    for file in ["validator.key", "secrets.json"] {
        std::fs::write(second.path().join(file), b"{}").unwrap();
        assert!(matches!(
            block_on(EmbeddedNode::start(settings.clone())),
            Err(EmbedError::Deployment(SoloError::Incomplete(_)))
        ));
        assert!(!second.path().join("solo-genesis.json").exists());
        std::fs::remove_file(second.path().join(file)).unwrap();
    }
}

#[test]
fn a_cold_hybrid_backup_connects_with_a_certified_device_key() {
    use vera_client::{
        administration::AdministrativeCommand,
        devices::{DeviceTransportEvidence, device_transport_key},
    };
    use vera_genesis::GenesisTransportKey;
    use vera_node::TransportSeed;
    use zeroize::Zeroizing;

    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let chain = 9_452;
    let base = deployment(chain, 82);
    let device = base.device(1).clone();
    let listed = device_terms::listed_key(&device.public_key());
    let mut genesis = base.genesis();
    let validator = TransportSeed::new(Zeroizing::new([89; 32]));
    genesis.validator_transport = Some(vec![GenesisTransportKey {
        consensus_pubkey: genesis.validators[0].consensus_pubkey.clone(),
        mldsa65_public_key: hex::encode(validator.public_key()),
    }]);
    let dealt = base.with_genesis(&genesis);

    let mut settings = backup::active(first.path(), &dealt, &[&device]);
    settings.transport.validator = Some(validator);
    settings.rpc_listen = Some("127.0.0.1:0".parse().unwrap());
    let active = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    settings.p2p_listen = active.p2p_addr();
    let signer = BlsSigner::new(81u64.into(), chain).unwrap();
    let before = finalize_a_write(&active, &signer);
    let genesis_id = devices::block(&active, 1).parent.0.0;

    let mut follower = backup::backup(second.path(), &dealt, &settings, &device);
    let rejected = block_on(EmbeddedNode::start(follower.clone())).unwrap_err();
    assert!(
        format!("{rejected:#}")
            .contains("hybrid backup requires a certified device transport proof"),
        "{rejected:#}"
    );

    let pq = TransportSeed::new(Zeroizing::new([90; 32]));
    let admission = device_terms::record(&active, &device.public_key())
        .unwrap()
        .admission;
    let enrolled = pq
        .device_enrollment(&genesis_id, 0, listed, admission)
        .unwrap();
    device_terms::administer(
        &active,
        &signer,
        0,
        AdministrativeCommand::EnrollDeviceTransportKey(enrolled.encode()),
    );
    let proof_at = |minimum| -> DeviceTransportEvidence {
        block_on(active.rpc().request(
            "vera_getCurrentRecordProof",
            vec![
                json!(vera_domain::ModuleId::Vera),
                json!(alloy_primitives::Bytes::from(device_transport_key(&listed))),
                json!(minimum),
            ],
        ))
        .unwrap()
    };
    let evidence = proof_at(0);
    let trust = HomeTrust::of(&active);
    let certified = evidence
        .verify(&genesis_id, &listed, admission, &trust)
        .unwrap();
    assert_eq!(certified, Some(enrolled.key));
    assert!(
        evidence
            .verify(&[5; 32], &listed, admission, &trust)
            .is_err()
    );
    assert!(
        evidence
            .verify(&genesis_id, &listed, evidence.height() + 1, &trust)
            .is_err()
    );
    assert!(evidence.verify(&genesis_id, &[3; 32], 0, &trust).is_err());
    let path = second.path().join("device-transport-proof.json");
    let recorded = || -> DeviceTransportEvidence {
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
    };
    assert!(!path.exists());
    follower.transport.proof_rpc = Some(format!("http://{}", active.rpc_addr().unwrap()));
    follower.transport.device = Some(pq);

    let backup = block_on(EmbeddedNode::start(follower.clone())).unwrap();
    assert_eq!(*backup.identity(), device.public_key());
    await_certified_receipt(&backup, before);
    await_certified_receipt(&backup, finalize_a_write(&active, &signer));
    let recovered = height(&backup);
    let initial_proof = recorded().height();
    assert!(recovered > initial_proof);
    block_on(backup.stop()).unwrap();

    follower.transport.proof_rpc = None;
    let backup = block_on(EmbeddedNode::start(follower)).expect("recover local transport proof");
    assert!(recorded().height() >= recovered);
    assert!(!first.path().join("mldsa65-transport").exists());
    assert!(!second.path().join("mldsa65-transport").exists());
    await_certified_receipt(&backup, finalize_a_write(&active, &signer));
    block_on(backup.stop()).unwrap();
    block_on(active.stop()).unwrap();
}

#[test]
fn a_backup_joins_in_the_same_epoch_after_the_active_device_restarts() -> anyhow::Result<()> {
    use vera_node::SoloPacing;
    let active_dir = tempfile::tempdir()?;
    let backup_dir = tempfile::tempdir()?;
    let dealt = deployment(9_463, 83);
    let key = DeviceKey::generate()?;
    let mut settings = backup::active(active_dir.path(), &dealt, &[&key]);
    let active = block_on(EmbeddedNode::start(settings.clone()))?;
    run_until(&active, |height| height > BLOCKS_PER_EPOCH);
    block_on(active.stop())?;

    // Keep the same epoch for the whole join, so it must use the boundary
    // finalized before the restart.
    settings.pacing = Some(SoloPacing {
        idle: Duration::from_secs(2),
        batch: SoloPacing::BATCH,
        settled: SoloPacing::SETTLED,
    });
    let mut follower = backup::backup(backup_dir.path(), &dealt, &settings, &key);
    follower.catch_up_timeout = Duration::from_secs(10);
    let active = block_on(EmbeddedNode::start(settings))?;
    let start_height = height(&active);
    assert_eq!(epoch(start_height), 1);
    let follower = block_on(EmbeddedNode::start(follower))?;
    assert_eq!(epoch(height(&follower)), 1);
    block_on(follower.stop())?;
    block_on(active.stop())?;
    Ok(())
}

#[cfg(feature = "post-quantum")]
#[test]
fn a_backup_obtains_a_fresh_holder_witness_after_idle() -> anyhow::Result<()> {
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let home = deployment(9_464, 84);
    let [mut creator, mut follower] =
        devices::pair([first.path(), second.path()], &home, Duration::from_secs(3));
    creator.active.demand_driven = true;
    follower.backup.demand_driven = true;
    let active = block_on(EmbeddedNode::start(creator.active))?;
    let signer = BlsSigner::new(70u64.into(), 9_464)?;
    let early = finalize_a_write(&active, &signer);
    let backup = block_on(EmbeddedNode::start(follower.backup))?;
    await_certified_receipt(&backup, early);
    let tip = height(&active);
    std::thread::sleep(Duration::from_secs(5));
    let witness = |node: &EmbeddedNode, h: u64| {
        block_on(node.rpc().request::<(u32, alloy_primitives::Bytes)>(
            "vera_witnessHead",
            vec![json!(format!("0x{h:x}")), json!(B256::repeat_byte(17))],
        ))
    };
    let reply = witness(&backup, tip)?;
    use vera_domain::head_witness::{HeadChallenge, HeadWitness};
    let (committee, holder) = HomeTrust::of(&backup).authority(epoch(tip));
    let response = HeadWitness {
        voter: reply.0,
        signature: reply.1.to_vec().into_boxed_slice().try_into().unwrap(),
    };
    let challenge = HeadChallenge {
        block: vera_domain::BlockId(block_id(&backup, tip)),
        nonce: B256::repeat_byte(17),
    };
    assert!(
        challenge
            .quorum(&committee, Some(&holder))?
            .add(&response)?
    );
    let replay = HeadChallenge {
        nonce: B256::repeat_byte(18),
        ..challenge
    };
    assert!(
        replay
            .quorum(&committee, Some(&holder))?
            .add(&response)
            .is_err()
    );
    assert!(witness(&backup, tip - 1).is_err());
    assert_eq!(height(&backup), tip);
    assert_eq!(height(&active), tip);
    block_on(active.stop())?;
    assert!(witness(&backup, tip).is_err());
    block_on(backup.stop())?;
    Ok(())
}
