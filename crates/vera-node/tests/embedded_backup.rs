//! A backup device following its account's active device.

#[path = "support/backup.rs"]
mod backup;
#[allow(
    dead_code,
    reason = "this test shares administration helpers with device handover tests"
)]
#[path = "support/device_terms.rs"]
mod device_terms;
#[allow(dead_code, reason = "this test uses only the shared block reader")]
#[path = "support/devices.rs"]
mod devices;
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use alloy_sol_types::SolCall as _;
use backup::await_height;
use serde_json::json;
use short_epochs::{BLOCKS_PER_EPOCH, deployment, height, run_until, store_in_files};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::{ACP_ADDRESS, BlsSigner};
use vera_config::PruningConfig;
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
    assert_eq!(*active.identity(), dealt.keys().public_key());
    assert!(matches!(
        follower.export(),
        Err(SoloError::Incomplete("a backup holds no key material"))
    ));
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
                return vera_domain::verify_finalized_block(&proof, node.consensus_key())
                    .unwrap()
                    .id()
                    .0;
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
    // This active device keeps its keys in files, as one started without a keystore does.
    store_in_files(directories[0].path(), &dealt);
    let mut active_settings = backup::active(directories[0].path(), &dealt, &[&keys[0], &keys[1]]);
    active_settings.deployment = None;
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
fn a_backup_is_configured_without_key_material() {
    let directory = tempfile::tempdir().unwrap();
    let dealt = deployment(9_446, 86);
    let key = DeviceKey::generate().unwrap();
    let active_settings = backup::active(directory.path(), &dealt, &[]);
    let mut settings = backup::backup(directory.path(), &dealt, &active_settings, &key);
    settings.deployment = Some(dealt);

    assert!(matches!(
        block_on(EmbeddedNode::start(settings)),
        Err(EmbedError::Config("a backup takes no key material"))
    ));
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn a_cold_hybrid_backup_connects_with_a_certified_device_key() {
    use vera_client::{
        administration::AdministrativeCommand,
        devices::{DeviceTransportEvidence, device_transport_key},
    };
    use vera_genesis::{GenesisTransportKey, VeraGenesis};
    use vera_node::{SoloDeployment, TransportSeed};
    use zeroize::Zeroizing;

    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let chain = 9_452;
    let device = DeviceKey::generate().unwrap();
    let listed = device_terms::listed_key(&device.public_key());
    let base = deployment(chain, 82);
    let base = short_epochs::listing(&base, &[device.public_key()]);
    let mut genesis: VeraGenesis = serde_json::from_slice(base.record()).unwrap();
    let validator = TransportSeed::new(Zeroizing::new([89; 32]));
    genesis.validator_transport = Some(vec![GenesisTransportKey {
        consensus_pubkey: genesis.validators[0].consensus_pubkey.clone(),
        mldsa65_public_key: hex::encode(validator.public_key()),
    }]);
    let dealt = SoloDeployment::new(serde_json::to_vec(&genesis).unwrap(), base.keys().clone());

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
    let enrolled = pq.device_enrollment(&genesis_id, 0, listed, 0).unwrap();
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
    let certified = evidence
        .verify(&genesis_id, &listed, 0, active.consensus_key())
        .unwrap();
    assert_eq!(certified, Some(enrolled.key));
    assert!(
        evidence
            .verify(&[5; 32], &listed, 0, active.consensus_key())
            .is_err()
    );
    assert!(
        evidence
            .verify(
                &genesis_id,
                &listed,
                evidence.height() + 1,
                active.consensus_key()
            )
            .is_err()
    );
    assert!(
        evidence
            .verify(&genesis_id, &[3; 32], 0, active.consensus_key())
            .is_err()
    );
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

    let mut offline = follower.clone();
    offline.transport.proof_rpc = None;
    let refused = block_on(EmbeddedNode::start(offline)).unwrap_err();
    assert!(
        format!("{refused:#}").contains("revision precedes required minimum"),
        "{refused:#}"
    );
    let backup = block_on(EmbeddedNode::start(follower)).unwrap();
    assert!(recorded().height() >= recovered);
    assert!(!first.path().join("mldsa65-transport").exists());
    assert!(!second.path().join("mldsa65-transport").exists());
    await_certified_receipt(&backup, finalize_a_write(&active, &signer));
    block_on(backup.stop()).unwrap();
    block_on(active.stop()).unwrap();
}

#[test]
fn a_hybrid_backup_joins_after_mldsa65_activation_and_reopens() -> anyhow::Result<()> {
    on_large_stack(move || hybrid_backup_after_activation(false, false, false, false))
}

/// The backup's pin covers only the activation epoch while the deployment has moved past it:
/// the backup fetches the later committees from its archive instead of stopping.
#[test]
fn a_hybrid_backup_joins_a_deployment_past_its_pinned_epoch() -> anyhow::Result<()> {
    on_large_stack(move || hybrid_backup_after_activation(false, false, false, true))
}

#[cfg(feature = "post-quantum")]
#[test]
fn a_planned_hybrid_takeover_requires_the_destinations_rotated_voter() -> anyhow::Result<()> {
    on_large_stack(move || hybrid_backup_after_activation(true, false, false, false))
}

#[cfg(feature = "post-quantum")]
#[test]
fn a_retired_follow_keeps_its_acceptance_after_the_next_thread_fails() -> anyhow::Result<()> {
    on_large_stack(move || hybrid_backup_after_activation(true, true, false, false))
}

#[cfg(feature = "post-quantum")]
#[test]
fn a_stopped_retired_incumbent_accepts_the_nominees_challenged_follow() -> anyhow::Result<()> {
    on_large_stack(move || hybrid_backup_after_activation(true, false, true, false))
}

/// The committees a test verifies under, restored from the newest source that serves a
/// later epoch's committee when a revision needs it.
///
/// The fixture's deployment moves on while it runs, so a fixed schedule would refuse
/// revisions certified after the epoch it was restored through.
struct Following {
    schedule: std::sync::RwLock<std::sync::Arc<vera_domain::Mldsa65TransitionTrust>>,
    evidence: std::path::PathBuf,
    anchor: vera_client::administration::Mldsa65ScheduleAnchor,
    activation: u64,
    sources: std::sync::Mutex<Vec<String>>,
}

impl vera_domain::FinalityTrust for Following {
    fn finalized_block(
        &self,
        light: &vera_domain::LightBlock,
    ) -> Result<vera_domain::Block, vera_domain::LightBlockError> {
        let current = self.schedule.read().unwrap().clone();
        let result = current.finalized_block(light);
        let Err(vera_domain::LightBlockError::UntrustedFinalityEpoch(epoch)) = result else {
            return result;
        };
        let sources = self.sources.lock().unwrap().clone();
        let store = vera_client::administration::Mldsa65EvidenceStore::new(&self.evidence);
        let restored = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                for url in sources.iter().rev() {
                    if let Ok(schedule) = vera_client::VeraClient::new(url)
                        .restore_mldsa65_from_archive(&store, &self.anchor, self.activation, epoch)
                        .await
                    {
                        return Some(schedule);
                    }
                }
                None
            })
        });
        let Some(restored) = restored else {
            return result;
        };
        let restored = std::sync::Arc::new(restored);
        *self.schedule.write().unwrap() = restored.clone();
        restored.finalized_block(light)
    }
}

/// Runs `test` on a runtime whose threads have room for the activation fixture's deep
/// futures, which overflow the default test thread stack in debug builds.
fn on_large_stack<F>(test: impl FnOnce() -> F + Send + 'static) -> anyhow::Result<()>
where
    F: Future<Output = anyhow::Result<()>>,
{
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(32 << 20)
                .enable_all()
                .build()?
                .block_on(test())
        })?
        .join()
        .expect("the activation fixture thread panicked")
}

async fn hybrid_backup_after_activation(
    planned: bool,
    interrupt_follow: bool,
    _stopped_follow: bool,
    behind: bool,
) -> anyhow::Result<()> {
    use std::num::NonZeroU64;

    use commonware_cryptography::{Hasher as _, Sha256};
    use vera_client::{
        Secp256k1SigningKey, VeraClient,
        administration::{
            AdministrativeCommand, AdministrativeRequest, Mldsa65EvidenceStore,
            Mldsa65LiveFinality, Mldsa65ScheduleAnchor, PublishedCheckpoint,
            SignedAdministrativeRequest, ValidatorKey, ValidatorKeyEnrollment,
            approve_administration,
        },
    };
    use vera_crypto::mldsa65::SigningKey;
    use vera_domain::{BlockId, FinalityTrust, Mldsa65Checkpoint};
    use vera_genesis::{GenesisTransportKey, VeraGenesis};
    use vera_node::{
        DeviceTransportAnchor, HostTransport, Mldsa65ActivationPin, Mldsa65EvidenceArchive,
        SoloDeployment, SoloPacing, TransportSeed,
    };

    async fn wait_for_height(client: &VeraClient, target: u64) -> anyhow::Result<u64> {
        tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                let height = client.node_status().await?.finalized_height.unwrap_or(0);
                if height >= target {
                    return Ok(height);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("waiting for finalized height {target}"))?
    }

    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    async fn run_gents_test(
        binary: &std::ffi::OsStr,
        name: &str,
        fixture: serde_json::Value,
    ) -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt as _;
        let fixture = serde_json::to_vec(&fixture)?;
        let mut child = tokio::process::Command::new(binary)
            .args(["--ignored", "--exact", name, "--nocapture"])
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut input = child.stdin.take().expect("fixture pipe");
        input.write_all(&fixture).await?;
        drop(input);
        let status = tokio::time::timeout(Duration::from_secs(90), child.wait()).await??;
        anyhow::ensure!(status.success(), "Gents fixture failed: {name}");
        Ok(())
    }

    const ISSUER_TEST: &str = "local::document_acp::live_pairing::tests::running_host_issues_and_revokes_after_mldsa65_activation";
    let directory = tempfile::tempdir()?;
    let active_dir = directory.path().join("data/vera/node");
    std::fs::create_dir_all(&active_dir)?;
    let issuer = (!planned)
        .then(|| std::env::var_os("GENTS_PQ_ISSUER_TEST_BINARY"))
        .flatten();
    let follower_dir = tempfile::tempdir()?;
    let evidence_dir = tempfile::tempdir()?;
    let chain_id = 9_462;
    let dealt = deployment(chain_id, 82);
    let identity = dealt.keys().public_key();
    let validator_seed = TransportSeed::generate()?;
    let mut genesis: VeraGenesis = serde_json::from_slice(dealt.record())?;
    let incumbent_device = DeviceKey::generate()?;
    let incumbent_seed = TransportSeed::generate()?;
    if planned {
        genesis
            .devices
            .push(hex::encode(incumbent_device.public_key().as_ref()));
    }
    genesis.validator_transport = Some(vec![GenesisTransportKey {
        consensus_pubkey: hex::encode(identity.as_ref()),
        mldsa65_public_key: hex::encode(validator_seed.public_key()),
    }]);
    #[cfg(feature = "post-quantum")]
    let worker_dir = tempfile::tempdir()?;
    #[cfg(feature = "post-quantum")]
    let worker_secret = std::cell::RefCell::<Option<zeroize::Zeroizing<Vec<u8>>>>::default();
    #[cfg(feature = "post-quantum")]
    let open_worker = || {
        vera_client::NativeWorker::open(
            worker_dir.path(),
            chain_id,
            |_| worker_secret.borrow().clone().ok_or("missing worker key"),
            |_, secret| {
                worker_secret.replace(Some(zeroize::Zeroizing::new(secret.to_vec())));
                Ok::<_, &'static str>(())
            },
        )
    };
    #[cfg(feature = "post-quantum")]
    let mut worker = open_worker()?;
    #[cfg(feature = "post-quantum")]
    let worker_key = SigningKey::from_seed(&[71; 32]);
    #[cfg(feature = "post-quantum")]
    genesis
        .hybrid_command_keys
        .push(vera_genesis::HybridCommandKey {
            bls_public_key: hex::encode(worker.public_key()),
            mldsa65_public_key: hex::encode(worker_key.public_key()),
        });
    let bootstrap_operator = |last| -> anyhow::Result<_> {
        let mut secret = [0u8; 32];
        secret[31] = last;
        let key = Secp256k1SigningKey::from_bytes((&secret).into())?;
        let name = hex::encode(key.verifying_key().to_sec1_point(true).as_bytes());
        Ok((name, key))
    };
    let mut bootstrap = vec![bootstrap_operator(1)?];
    if let Some(binary) = &issuer {
        run_gents_test(
            binary,
            ISSUER_TEST,
            json!({
                "stage": "prepare",
                "home": directory.path(),
            }),
        )
        .await?;
        bootstrap.push(bootstrap_operator(2)?);
        let policy = genesis.operators.as_mut().expect("solo operator policy");
        policy.keys =
            serde_json::from_slice(&std::fs::read(directory.path().join("operators.json"))?)?;
        policy
            .keys
            .extend(bootstrap.iter().map(|(name, _)| name.clone()));
        policy.keys.sort_unstable();
        policy.threshold = 2;
    }
    let operators = genesis
        .operators
        .as_ref()
        .expect("solo operator policy")
        .keys
        .clone();
    let dealt = SoloDeployment::new(serde_json::to_vec(&genesis)?, dealt.keys().clone());
    let mut active_settings = backup::active(&active_dir, &dealt, &[]);
    let interrupt_incumbent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if interrupt_follow {
        active_settings.thread_setup = Some(vera_node::ThreadSetup::new({
            let interrupt = interrupt_incumbent.clone();
            move || {
                if interrupt.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    return Err(std::io::Error::other("interrupted retired follow startup"));
                }
                Ok(())
            }
        }));
    }
    active_settings.rpc_listen = Some("127.0.0.1:0".parse()?);
    active_settings.transport = HostTransport {
        validator: Some(validator_seed.clone()),
        allow_backups: true,
        ..Default::default()
    };
    let pacing = |idle| SoloPacing {
        idle,
        batch: SoloPacing::BATCH,
        settled: SoloPacing::SETTLED,
    };
    active_settings.pacing = Some(pacing(Duration::from_millis(100)));
    if planned {
        active_settings.switching =
            Some(vera_node::Switching::new(incumbent_device.clone(), vec![]));
        active_settings.transport.device = Some(incumbent_seed.clone());
    }

    let active = EmbeddedNode::start(active_settings.clone()).await?;
    let genesis_id = active.genesis_id();
    let historical_key = *active.consensus_key();
    let relayer = BlsSigner::new(70u64.into(), chain_id)?;
    let submit = |sequence, command| -> anyhow::Result<SignedAdministrativeRequest> {
        let request = AdministrativeRequest {
            genesis_id: genesis_id.0,
            sequence,
            expires_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs()
                + 300,
            command,
        };
        let mut approvals = bootstrap
            .iter()
            .map(|(name, key)| {
                let index = operators
                    .iter()
                    .position(|operator| operator == name)
                    .expect("bootstrap operator is provisioned");
                Ok(approve_administration(&request, index.try_into()?, key)?)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        approvals.sort_unstable_by_key(|approval| approval.signer);
        Ok(SignedAdministrativeRequest { request, approvals })
    };
    let initial = VeraClient::new(format!("http://{}", active.rpc_addr().unwrap()));
    let voter_seed = [0x81; 32];
    let voter = SigningKey::from_seed(&voter_seed);
    let key = ValidatorKey {
        identity: identity.as_ref().try_into()?,
        public_key: voter.public_key(),
    };
    let enrollment = ValidatorKeyEnrollment::sign(
        &genesis_id,
        0,
        vera_node::validator_address(&identity).into(),
        key.identity,
        0,
        &voter,
        &mut commonware_utils::sys_rng(),
    )?;
    initial
        .native_apply_administration(
            &relayer,
            &submit(
                0,
                AdministrativeCommand::EnrollMldsa65ValidatorKey(enrollment.encode()),
            )?,
        )
        .await?;
    let reached = wait_for_height(&initial, BLOCKS_PER_EPOCH - 1).await?;
    let activation = (reached + 1) / BLOCKS_PER_EPOCH + 2;
    let published = PublishedCheckpoint {
        genesis_id: genesis_id.0,
        epoch: activation,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![key],
    };
    initial
        .native_apply_administration(
            &relayer,
            &submit(
                1,
                AdministrativeCommand::PublishMldsa65Checkpoint {
                    epoch: activation,
                    checkpoint_digest: published.publication_digest()?,
                },
            )?,
        )
        .await?;
    // The interrupted sibling also qualifies the genesis-only transport path.
    #[cfg(feature = "post-quantum")]
    let (transport_commitment, device_sequence) = if planned && !interrupt_follow {
        let stable = identity.as_ref().try_into()?;
        let key = SigningKey::from_seed(&validator_seed.encode());
        let transport = ValidatorKeyEnrollment::sign_transport(
            &genesis_id,
            2,
            vera_node::validator_address(&identity).into(),
            stable,
            0,
            &key,
            &mut commonware_utils::sys_rng(),
        )?;
        assert!(
            initial
                .native_apply_administration(
                    &relayer,
                    &submit(
                        2,
                        AdministrativeCommand::EnrollMldsa65TransportKey(transport.encode())
                    )?,
                )
                .await?
                .success
        );
        let directory = PublishedCheckpoint {
            genesis_id: genesis_id.0,
            epoch: activation,
            scheme: vera_domain::CommitteeScheme::MlDsa65,
            validators: vec![ValidatorKey {
                identity: stable,
                public_key: key.public_key(),
            }],
        };
        let digest = directory.transport_publication_digest()?;
        assert!(
            initial
                .native_apply_administration(
                    &relayer,
                    &submit(
                        3,
                        AdministrativeCommand::PublishMldsa65TransportCheckpoint {
                            epoch: activation,
                            checkpoint_digest: digest,
                        }
                    )?,
                )
                .await?
                .success
        );
        (Some(B256::from(digest)), 4)
    } else {
        (None, 2)
    };
    #[cfg(not(feature = "post-quantum"))]
    let device_sequence = 2;
    let commitment = Mldsa65Checkpoint {
        genesis: BlockId(genesis_id),
        epoch: activation,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![(identity.clone(), voter.public_key())],
    }
    .commitment();
    let anchor = Mldsa65ScheduleAnchor {
        genesis: BlockId(genesis_id),
        epoch_length: NonZeroU64::new(BLOCKS_PER_EPOCH).unwrap(),
        historical_key,
        activation_commitment: commitment,
    };
    let active_finality = Mldsa65LiveFinality::from_local_pin(
        anchor,
        NonZeroU64::new(activation).unwrap(),
        Mldsa65EvidenceStore::new(active_dir.join("committee-evidence")),
    );
    assert!(
        initial
            .read_finalized_revision_with_trust(reached, &active_finality)
            .await
            .is_ok()
    );
    assert!(
        !active_dir
            .join("committee-evidence/activation.json")
            .exists()
    );
    let voter_dir = active_dir.join("mldsa65-voters");
    std::fs::create_dir(&voter_dir)?;
    let key_id = hex::encode(Sha256::hash(&[&voter.public_key()]).0);
    vera_cli::write_private(voter_dir.join(format!("{key_id}.seed")), &voter_seed)?;

    let boundary = activation * BLOCKS_PER_EPOCH;
    wait_for_height(&initial, boundary - 9).await?;
    active.stop().await?;
    #[cfg(feature = "post-quantum")]
    if let Some(commitment) = transport_commitment {
        vera_node::prepare_solo_transport_pin(
            &active_dir,
            genesis_id,
            NonZeroU64::new(activation).unwrap(),
            commitment,
        )?;
    }
    let pin = Mldsa65ActivationPin {
        epoch: NonZeroU64::new(activation).unwrap(),
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        commitment,
        archive: None,
    };
    std::fs::write(
        active_dir.join("mldsa65-activation.json"),
        serde_json::to_vec(
            &json!({"epoch": pin.epoch, "scheme": pin.scheme, "commitment": pin.commitment}),
        )?,
    )?;
    active_settings.finality_pin = Some(pin.clone());
    active_settings.pacing = Some(pacing(Duration::from_secs(1)));
    let active = EmbeddedNode::start(active_settings.clone()).await?;
    let active_url = format!("http://{}", active.rpc_addr().unwrap());
    let active_client = VeraClient::new(&active_url);
    let activation_height = wait_for_height(&active_client, boundary).await?;
    let schedule = Following {
        schedule: std::sync::RwLock::new(std::sync::Arc::new(
            active_client
                .restore_mldsa65_from_archive(
                    &Mldsa65EvidenceStore::new(evidence_dir.path()),
                    &anchor,
                    activation,
                    activation,
                )
                .await?,
        )),
        evidence: evidence_dir.path().to_owned(),
        anchor,
        activation,
        sources: std::sync::Mutex::new(vec![active_url.clone()]),
    };
    assert!(
        active_client
            .read_finalized_revision(activation_height, &historical_key)
            .await
            .is_err()
    );
    let revision = active_client
        .read_finalized_revision_with_trust(activation_height, &schedule)
        .await?;
    assert_eq!(revision.epoch, activation);
    assert!(matches!(
        active_finality.finalized_block(&revision),
        Err(vera_domain::LightBlockError::UntrustedFinalityEpoch(epoch)) if epoch == activation
    ));
    assert!(active_finality.refresh_through(activation).await?);
    assert_eq!(
        active_finality.finalized_block(&revision)?.height,
        activation_height
    );

    #[cfg(feature = "post-quantum")]
    let (active, active_url, active_client) = if planned {
        use commonware_codec::DecodeExt as _;

        active.stop().await?;
        let validator_file = active_dir.join("validator.key");
        let secrets_file = active_dir.join("secrets.json");
        vera_cli::write_private(&validator_file, &dealt.keys().validator_key())?;
        let share = commonware_cryptography::bls12381::primitives::group::Share::decode(
            commonware_codec::Copying(&dealt.keys().share()),
        )?;
        vera_node::FileSecretStore::load(&secrets_file)?
            .put_initial_share(commonware_consensus::types::Epoch::zero(), share)?;

        let path = voter_dir.join(format!("{key_id}.seed"));
        std::fs::remove_file(&path)?;
        assert!(matches!(
            vera_node::migrate_legacy_mldsa65_solo_custody(
                &active_dir,
                genesis_id,
                pin.clone(),
                &validator_seed,
                |_, _| { panic!("migration called custody with no certified voter seed") }
            ),
            Err(vera_node::EmbedError::CustodyPreflight(_))
        ));
        assert!(validator_file.is_file());
        assert!(secrets_file.is_file());
        vera_cli::write_private(&path, &voter_seed)?;
        let wrong_transport = TransportSeed::generate()?;
        assert!(matches!(
            vera_node::migrate_legacy_mldsa65_solo_custody(
                &active_dir,
                genesis_id,
                pin.clone(),
                &wrong_transport,
                |_, _| panic!("migration called custody with the wrong validator transport key")
            ),
            Err(vera_node::EmbedError::CustodyPreflight(_))
        ));
        let adopted = vera_node::migrate_legacy_mldsa65_solo_custody(
            &active_dir,
            genesis_id,
            pin.clone(),
            &validator_seed,
            |_, legacy| {
                Ok(legacy
                    .expect("migration still has both source files")
                    .clone())
            },
        )?;
        assert!(vera_node::has_migrated_legacy_solo_custody(
            &active_dir,
            genesis_id
        )?);
        active_settings.deployment = Some(adopted);
        let active = EmbeddedNode::start(active_settings.clone()).await?;
        let active_url = format!("http://{}", active.rpc_addr().unwrap());
        schedule.sources.lock().unwrap().push(active_url.clone());
        let client = VeraClient::new(&active_url);
        assert_eq!(
            client
                .read_finalized_revision_with_trust(activation_height, &schedule)
                .await?,
            revision
        );
        (active, active_url, client)
    } else {
        (active, active_url, active_client)
    };
    let mut active = active;

    let device_key = DeviceKey::generate()?;
    let device: [u8; 32] = device_key.public_key().as_ref().try_into()?;
    active_client
        .native_apply_administration(
            &relayer,
            &submit(device_sequence, AdministrativeCommand::AddDevice(device))?,
        )
        .await?;
    let list = active_client
        .read_devices_with_trust(activation_height, &schedule)
        .await?;
    let entry = list
        .devices
        .get(&device)
        .expect("the new device is certified");
    assert!(entry.removed.is_none());
    let device_seed = TransportSeed::generate()?;
    let enrollment = device_seed.device_enrollment(
        &genesis_id.0,
        device_sequence + 1,
        device,
        entry.admission,
    )?;
    let enrollment_receipt = active_client
        .native_apply_administration(
            &relayer,
            &submit(
                device_sequence + 1,
                AdministrativeCommand::EnrollDeviceTransportKey(enrollment.encode()),
            )?,
        )
        .await?;
    let (evidence, binding) = active_client
        .read_device_transport_evidence(&genesis_id.0, &device, list.revision, &schedule)
        .await?;
    assert_eq!(binding, Some(enrollment.key.clone()));
    let captured = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let height = active_client.block_number().await?;
            let revision: vera_domain::LightBlock = active_client
                .rpc_call_typed("vera_getLightBlock", json!([format!("0x{height:x}")]))
                .await?;
            let cut = vera_domain::TermCut {
                height,
                block: schedule.finalized_block(&revision)?.id().0,
            };
            let result: Result<vera_client::HybridTermEvidence, _> = active_client
                .rpc_call_typed("vera_getHybridTermEvidence", json!([cut, [device]]))
                .await;
            match result {
                Ok(evidence) => break Ok::<_, anyhow::Error>((cut, evidence)),
                Err(vera_client::ClientError::Rpc { message, .. })
                    if message.contains("term cut is not the current finalized revision") =>
                {
                    tokio::task::yield_now().await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await??;
    let (cut, proof) = captured;
    let finalized = schedule.finalized_block(&proof.revision)?;
    assert_eq!(finalized.height, cut.height);
    assert_eq!(finalized.id().0, cut.block);
    let [credential] = proof.credentials.as_slice() else {
        anyhow::bail!("expected one credential");
    };
    credential.verify(
        finalized.module_state_root,
        vera_domain::ModuleId::Vera,
        &vera_client::devices::device_transport_key(&device),
        vera_permission::RECORD_PROOF_BYTES,
    )?;
    let verified = vera_client::devices::DeviceTransportKey::decode(
        credential.value.as_ref().expect("enrolled credential"),
    )?;
    assert_eq!(verified, enrollment.key);
    let wrong_cut = vera_domain::TermCut {
        block: B256::ZERO,
        ..cut
    };
    let refusal = active_client
        .rpc_call_typed::<vera_client::HybridTermEvidence>(
            "vera_getHybridTermEvidence",
            json!([wrong_cut, [device]]),
        )
        .await
        .expect_err("the server must refuse a different block");
    assert!(
        refusal
            .to_string()
            .contains("term cut is not the current finalized revision")
    );

    let mut follower_settings =
        backup::backup(follower_dir.path(), &dealt, &active_settings, &device_key);
    follower_settings.catch_up_timeout = Duration::from_secs(25);
    follower_settings.rpc_listen = Some("127.0.0.1:0".parse()?);
    follower_settings.transport = HostTransport {
        device: Some(device_seed),
        proof_rpc: Some(active_url.clone()),
        device_anchor: Some(DeviceTransportAnchor {
            genesis_id: genesis_id.0,
            device,
            admission: entry.admission,
            minimum_height: evidence.height(),
        }),
        ..Default::default()
    };
    follower_settings.finality_pin = Some(Mldsa65ActivationPin {
        archive: Some(Mldsa65EvidenceArchive {
            url: active_url,
            through_epoch: pin.epoch,
        }),
        ..pin
    });

    if behind {
        wait_for_height(&active_client, (activation + 1) * BLOCKS_PER_EPOCH + 1).await?;
    }
    for _ in 0..2 {
        let follower = EmbeddedNode::start(follower_settings.clone()).await?;
        let follower_client = VeraClient::new(format!("http://{}", follower.rpc_addr().unwrap()));
        wait_for_height(&follower_client, evidence.height()).await?;
        // A snapshot taken in a later epoch serves the earlier receipt once backfilled.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let proof = loop {
            if let Some(proof) = follower_client
                .read_receipt(enrollment_receipt.transaction_hash, &schedule)
                .await?
            {
                break proof;
            }
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "the backup serves the post-activation receipt"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(
            proof
                .verify_with_finality(enrollment_receipt.transaction_hash, &schedule)?
                .success()
        );
        assert_eq!(
            schedule.finalized_block(&proof.revision)?.height,
            proof.revision.height
        );
        follower.stop().await?;
    }
    #[cfg(feature = "post-quantum")]
    if let Some(commitment) = transport_commitment {
        let proof = active_client
            .fetch_archived_transport_evidence(activation)
            .await?
            .expect("the incumbent durably captured initial transport evidence");
        let epoch = NonZeroU64::new(activation).unwrap();
        vera_node::install_solo_transport_pin(
            follower_dir.path(),
            genesis_id,
            epoch,
            commitment,
            epoch,
            Some(pin.clone()),
            &[serde_json::to_vec(&proof)?],
        )?;
    }
    if !planned && let Some(binary) = std::env::var_os("GENTS_PQ_BACKUP_TEST_BINARY") {
        use commonware_codec::Encode as _;
        let fixture = json!({
            "anchor": {
                "host_node": "post-activation-fixture",
                "group": "one-account",
                "account": "did:key:z6MkeXBLjYiSvqnhFb6D7sHm8yKm4jV45wwBFRaatf1cfZ76",
                "deployment": chain_id,
                "consensus_key": hex::encode(historical_key.encode()),
                "genesis_id": genesis_id.0,
                "finality_transition": {
                    "activation_commitment": commitment.0,
                    "activation_epoch": activation,
                    "epoch_length": BLOCKS_PER_EPOCH,
                    "required_through": activation,
                },
            },
            "backup": {
                "record": dealt.record(),
                "active": active.p2p_addr(),
                "listen": "127.0.0.1:0",
                "peers": [],
                "proof_rpc": format!("http://{}", active.rpc_addr().unwrap()),
                "device": device,
                "admission": entry.admission,
                "evidence": evidence,
            },
            "identity_seed": device_key.encode().as_slice(),
            "transport_seed": follower_settings.transport.device.as_ref().unwrap().encode().as_slice(),
        });
        run_gents_test(
            &binary,
            "local::document_acp::device_transport::tests::transitioned_backup_relays_writes_reads_and_reopens",
            fixture,
        ).await?;
    }
    if let Some(binary) = issuer {
        run_gents_test(
            &binary,
            ISSUER_TEST,
            json!({
                "stage": "exercise",
                "home": directory.path(),
                "peer": active.p2p_addr(),
                "rpc_port": active.rpc_addr().expect("active RPC").port(),
            }),
        )
        .await?;
    }
    #[cfg(not(feature = "post-quantum"))]
    active.stop().await?;
    #[cfg(feature = "post-quantum")]
    {
        let witness_key = DeviceKey::generate()?;
        let witness: [u8; 32] = witness_key.public_key().as_ref().try_into()?;
        let sequence = active_client
            .read_administration_with_trust(activation_height, &schedule)
            .await?
            .value
            .expect("operators are provisioned")
            .sequence;
        let witness_seed = TransportSeed::generate()?;
        let (witness_admission, backup_receipt) = if planned {
            (None, enrollment_receipt.transaction_hash)
        } else {
            active_client
                .native_apply_administration(
                    &relayer,
                    &submit(sequence, AdministrativeCommand::AddDevice(witness))?,
                )
                .await?;
            let list = active_client
                .read_devices_with_trust(activation_height, &schedule)
                .await?;
            let witness_admission = list
                .devices
                .get(&witness)
                .expect("witness is listed")
                .admission;
            let witness_enrollment = witness_seed.device_enrollment(
                &genesis_id.0,
                sequence + 1,
                witness,
                witness_admission,
            )?;
            let receipt = active_client
                .native_apply_administration(
                    &relayer,
                    &submit(
                        sequence + 1,
                        AdministrativeCommand::EnrollDeviceTransportKey(
                            witness_enrollment.encode(),
                        ),
                    )?,
                )
                .await?;
            (Some(witness_admission), receipt.transaction_hash)
        };
        follower_settings.switching = Some(vera_node::Switching::new(device_key.clone(), vec![]));
        let replacement_transport = if transport_commitment.is_some() {
            let key = TransportSeed::generate()?;
            assert_ne!(key.public_key(), validator_seed.public_key());
            Some(key)
        } else {
            None
        };
        follower_settings.transport.validator = Some(
            replacement_transport
                .as_ref()
                .unwrap_or(&validator_seed)
                .clone(),
        );
        let interrupt_promotion = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        if planned {
            follower_settings.thread_setup = Some(vera_node::ThreadSetup::new({
                let interrupt = interrupt_promotion.clone();
                move || {
                    if interrupt.swap(false, std::sync::atomic::Ordering::AcqRel) {
                        Err(std::io::Error::other("interrupted successor startup"))
                    } else {
                        Ok(())
                    }
                }
            }));
        }
        assert!(!follower_settings.has_promoted_active_intent()?);
        let mut follower = EmbeddedNode::start(follower_settings.clone()).await?;
        schedule
            .sources
            .lock()
            .unwrap()
            .push(format!("http://{}", follower.rpc_addr().unwrap()));
        let cache = follower_dir.path().join("device-transport-proof.json");
        let initial_proof = std::fs::read(&cache)?;
        let follower_client = VeraClient::new(format!("http://{}", follower.rpc_addr().unwrap()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if follower_client
                .read_receipt(backup_receipt, &schedule)
                .await?
                .is_some()
            {
                break;
            }
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "backup did not apply device enrollment"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let observer = if let Some(witness_admission) = witness_admission {
            let witness_dir = tempfile::tempdir()?;
            let mut witness_settings =
                backup::backup(witness_dir.path(), &dealt, &active_settings, &witness_key);
            witness_settings.finality_pin = follower_settings.finality_pin.clone();
            witness_settings.transport = HostTransport {
                device: Some(witness_seed.clone()),
                proof_rpc: follower_settings.transport.proof_rpc.clone(),
                device_anchor: Some(DeviceTransportAnchor {
                    genesis_id: genesis_id.0,
                    device: witness,
                    admission: witness_admission,
                    minimum_height: evidence.height(),
                }),
                ..Default::default()
            };
            witness_settings.switching = Some(vera_node::Switching::new(
                witness_key.clone(),
                vec![vera_node::Device {
                    key: device_key.public_key(),
                    address: follower.p2p_addr(),
                }],
            ));
            let interrupt_start = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            witness_settings.thread_setup = Some(vera_node::ThreadSetup::new({
                let interrupt_start = interrupt_start.clone();
                move || {
                    if interrupt_start.swap(false, std::sync::atomic::Ordering::AcqRel) {
                        Err(std::io::Error::other("interrupted observer start"))
                    } else {
                        Ok(())
                    }
                }
            }));
            let observing = EmbeddedNode::start(witness_settings.clone()).await?;
            Some((witness_dir, witness_settings, observing, interrupt_start))
        } else {
            None
        };
        let mut replacement_key_id = None;
        let mut retired_transport = None;
        let successor_epoch = activation + 1;
        let mut retired_incumbent;
        if planned {
            active
                .set_devices(
                    vec![],
                    vec![vera_node::Device {
                        key: device_key.public_key(),
                        address: follower.p2p_addr(),
                    }],
                )
                .await?;
            let name: [u8; 32] = incumbent_device.public_key().as_ref().try_into()?;
            let devices = active.devices()?;
            let admission = devices
                .get(&name)
                .expect("incumbent was admitted at genesis")
                .admission;
            let enrollment =
                incumbent_seed.device_enrollment(&genesis_id.0, sequence, name, admission)?;
            assert!(
                active_client
                    .native_apply_administration(
                        &relayer,
                        &submit(
                            sequence,
                            AdministrativeCommand::EnrollDeviceTransportKey(enrollment.encode())
                        )?,
                    )
                    .await?
                    .success
            );
            let sequence = sequence + 1;
            let staged = vera_node::stage_voter_key(
                follower_dir.path(),
                genesis_id,
                &identity,
                0,
                sequence,
                None,
            )?;
            let key = ValidatorKey {
                identity: staged.enrollment.identity,
                public_key: staged.enrollment.public_key,
            };
            replacement_key_id = Some(hex::encode(staged.key_id));
            assert!(
                active_client
                    .native_apply_administration(
                        &relayer,
                        &submit(
                            sequence,
                            AdministrativeCommand::EnrollMldsa65ValidatorKey(
                                staged.enrollment.encode(),
                            ),
                        )?,
                    )
                    .await?
                    .success
            );
            let successor = PublishedCheckpoint {
                genesis_id: genesis_id.0,
                epoch: successor_epoch,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                validators: vec![key],
            };
            assert!(
                active_client
                    .native_apply_administration(
                        &relayer,
                        &submit(
                            sequence + 1,
                            AdministrativeCommand::PublishMldsa65Successor {
                                epoch: successor_epoch,
                                checkpoint_digest: successor.publication_digest()?,
                            },
                        )?,
                    )
                    .await?
                    .success
            );
            if let Some(replacement_transport) = &replacement_transport {
                let transport_sequence = sequence + 2;
                let stable = identity.as_ref().try_into()?;
                let key = SigningKey::from_seed(&replacement_transport.encode());
                let enrollment = ValidatorKeyEnrollment::sign_transport(
                    &genesis_id,
                    transport_sequence,
                    vera_node::validator_address(&identity).into(),
                    stable,
                    0,
                    &key,
                    &mut commonware_utils::sys_rng(),
                )?;
                assert!(
                    active_client
                        .native_apply_administration(
                            &relayer,
                            &submit(
                                transport_sequence,
                                AdministrativeCommand::EnrollMldsa65TransportKey(
                                    enrollment.encode()
                                )
                            )?,
                        )
                        .await?
                        .success
                );
                let directory = PublishedCheckpoint {
                    genesis_id: genesis_id.0,
                    epoch: successor_epoch,
                    scheme: vera_domain::CommitteeScheme::MlDsa65,
                    validators: vec![ValidatorKey {
                        identity: stable,
                        public_key: key.public_key(),
                    }],
                };
                assert!(
                    active_client
                        .native_apply_administration(
                            &relayer,
                            &submit(
                                transport_sequence + 1,
                                AdministrativeCommand::PublishMldsa65TransportSuccessor {
                                    epoch: successor_epoch,
                                    checkpoint_digest: directory.transport_publication_digest()?,
                                }
                            )?,
                        )
                        .await?
                        .success
                );
            }
            let publication = active_client
                .read_current_record_with_trust(
                    vera_domain::ModuleId::Vera,
                    &vera_modules::vera::mldsa65::successor_checkpoint_key(successor_epoch),
                    activation_height,
                    &schedule,
                    vera_permission::RECORD_PROOF_BYTES,
                )
                .await?;
            let publication_bytes = serde_json::to_vec(&publication)?;
            assert!(
                active
                    .arm_planned_voter_retirement(
                        &device_key.public_key(),
                        successor_epoch + 1,
                        publication_bytes.clone(),
                    )
                    .await
                    .is_err()
            );
            assert!(!active_dir.join("planned-voter-retirement.json").exists());
            if transport_commitment.is_some() {
                assert!(
                    active
                        .arm_planned_voter_retirement(
                            &device_key.public_key(),
                            successor_epoch,
                            publication_bytes.clone(),
                        )
                        .await
                        .is_err()
                );
                assert!(!active_dir.join("planned-voter-retirement.json").exists());
                let transport_publication = active_client
                    .read_current_record_with_trust(
                        vera_domain::ModuleId::Vera,
                        &vera_modules::vera::mldsa65::successor_transport_checkpoint_key(
                            successor_epoch,
                        ),
                        activation_height,
                        &schedule,
                        vera_permission::RECORD_PROOF_BYTES,
                    )
                    .await?;
                active
                    .arm_planned_voter_retirement_with_transport(
                        &device_key.public_key(),
                        successor_epoch,
                        publication_bytes,
                        Some(serde_json::to_vec(&transport_publication)?),
                    )
                    .await?;
            } else {
                active
                    .arm_planned_voter_retirement(
                        &device_key.public_key(),
                        successor_epoch,
                        publication_bytes,
                    )
                    .await?;
            }
            let retirement = active.retirement_watch();
            assert_eq!(retirement.current(), None);
            assert!(active_settings.recover_retired_backup()?.is_none());
            let successor_cut = successor_epoch * BLOCKS_PER_EPOCH - 1;
            assert_eq!(
                wait_for_height(&follower_client, successor_cut).await?,
                successor_cut
            );
            let watched = tokio::time::timeout(Duration::from_secs(5), retirement.clone().wait())
                .await?
                .expect("immutable watch reports the certified retirement");
            assert_eq!(watched.term, 0);
            assert_eq!(watched.successor_epoch, successor_epoch);
            assert_eq!(watched.cut.height, successor_cut);
            let boundary = follower_client
                .read_finalized_revision_with_trust(successor_cut, &schedule)
                .await?;
            assert_eq!(
                watched.cut.block,
                schedule.finalized_block(&boundary)?.id().0
            );
            let retired = tokio::time::timeout(Duration::from_secs(5), active.failed()).await?;
            assert!(
                matches!(
                    retired,
                    EmbedError::Term(vera_node::TermRefusal::PlannedVoterRetirement { cut, epoch, .. })
                        if cut.height == successor_cut && epoch == successor_epoch
                ),
                "{retired}"
            );
            assert_eq!(retirement.current(), Some(watched));
            assert_eq!(retirement.wait().await, Some(watched));
            if transport_commitment.is_some() {
                let proof = vera_node::export_retired_solo_transport_proof(
                    &active_dir,
                    genesis_id,
                    Some(pin.clone()),
                )?;
                assert_eq!(proof.revision.height, watched.cut.height);
                assert_eq!(
                    schedule.finalized_block(&proof.revision)?.id().0,
                    watched.cut.block
                );
                let bytes = serde_json::to_vec(&proof)?;
                let local_proof = follower_dir
                    .path()
                    .join("transport-evidence")
                    .join(format!("epoch-{:020}.json", watched.successor_epoch));
                std::fs::remove_file(&local_proof)?;
                let mut wrong = proof;
                wrong.revision.height -= 1;
                assert!(
                    follower
                        .install_transport_proof_for_takeover(serde_json::to_vec(&wrong)?)
                        .await
                        .is_err()
                );
                assert!(!local_proof.exists());
                follower
                    .install_transport_proof_for_takeover(bytes.clone())
                    .await?;
                follower
                    .install_transport_proof_for_takeover(bytes.clone())
                    .await?;
                assert!(local_proof.is_file());
                retired_transport = Some(bytes);
            }
            assert!(active_settings.recover_retired_backup().is_err());
            let reopened = EmbeddedNode::start(active_settings.clone())
                .await
                .expect_err("retired incumbent must not restart as active");
            assert!(
                matches!(
                    reopened,
                    EmbedError::Term(vera_node::TermRefusal::PlannedVoterRetirement { cut, epoch, .. })
                        if cut.height == successor_cut && epoch == successor_epoch
                ),
                "{reopened}"
            );
            retired_incumbent = Some(active);
        } else {
            active.stop().await?;
            retired_incumbent = None;
        }
        let challenge = B256::repeat_byte(0x71);
        assert!(follower.announce_hybrid_rpc(challenge).await.is_err());
        let change = follower.takeover_change().await?;
        let evidence: vera_permission::HybridTermEvidence = follower
            .rpc()
            .request(
                "vera_getHybridTermEvidence",
                vec![json!(change.cut), json!([device])],
            )
            .await?;
        if planned && !interrupt_follow {
            let bytes = serde_json::to_vec(&evidence)?;
            assert!(
                follower_settings
                    .install_stopped_backup_device_transport_proof(&change, &bytes)
                    .is_err()
            );
            follower_settings.p2p_listen = follower.p2p_addr();
            follower_settings.rpc_listen = follower.rpc_addr();
            follower.stop().await?;

            let journal = follower_dir.path().join("term.json");
            let before = std::fs::read(&journal)?;
            let archived = std::fs::read(&cache)?;
            let proof: vera_client::devices::DeviceTransportEvidence =
                serde_json::from_slice(&archived)?;
            assert_eq!(proof.height(), change.cut.height);
            assert_eq!(
                schedule.finalized_block(proof.revision())?.id().0,
                change.cut.block
            );
            assert_eq!(
                proof.verify(&genesis_id.0, &device, change.cut.height, &schedule)?,
                Some(enrollment.key.clone())
            );

            let stale_proof: vera_client::devices::DeviceTransportEvidence =
                serde_json::from_slice(&initial_proof)?;
            std::fs::write(&cache, &initial_proof)?;
            assert!(stale_proof.height() < change.cut.height);

            let mut wrong_cut = change;
            wrong_cut.cut.block = B256::ZERO;
            assert!(
                follower_settings
                    .install_stopped_backup_device_transport_proof(&wrong_cut, &bytes)
                    .is_err()
            );
            let mut extra_credential = evidence.clone();
            extra_credential
                .credentials
                .push(evidence.credentials[0].clone());
            assert!(
                follower_settings
                    .install_stopped_backup_device_transport_proof(
                        &change,
                        &serde_json::to_vec(&extra_credential)?,
                    )
                    .is_err()
            );
            let mut wrong_admission = follower_settings.clone();
            wrong_admission
                .transport
                .device_anchor
                .as_mut()
                .unwrap()
                .admission += 1;
            assert!(
                wrong_admission
                    .install_stopped_backup_device_transport_proof(&change, &bytes)
                    .is_err()
            );
            assert_eq!(std::fs::read(&journal)?, before);
            assert_eq!(std::fs::read(&cache)?, initial_proof);

            follower_settings.install_stopped_backup_device_transport_proof(&change, &bytes)?;
            let installed = std::fs::read(&cache)?;
            let proof: vera_client::devices::DeviceTransportEvidence =
                serde_json::from_slice(&installed)?;
            assert_eq!(proof.height(), change.cut.height);
            follower_settings.install_stopped_backup_device_transport_proof(&change, &bytes)?;
            assert_eq!(std::fs::read(&cache)?, installed);
            assert_eq!(std::fs::read(&journal)?, before);
            assert!(!follower_settings.has_promoted_active_intent()?);

            std::fs::write(&cache, &archived)?;
            let mut offline = follower_settings.clone();
            offline.transport.proof_rpc = None;
            offline.finality_pin.as_mut().unwrap().archive = None;
            follower = EmbeddedNode::start(offline).await?;
            assert_eq!(follower.takeover_change().await?, change);
        }
        let mut incomplete = evidence.clone();
        incomplete.credentials.clear();
        assert!(
            follower
                .approve_hybrid_term(&change, incomplete)
                .await
                .is_err()
        );
        let approval = follower
            .approve_hybrid_term(&change, evidence.clone())
            .await?;
        assert_eq!(approval.device.0, device);
        assert!(approval.verifies(
            &change,
            vera_domain::HybridTermDevice {
                admission: enrollment.key.admission,
                public_key: &enrollment.key.public_key,
            },
        ));
        let previous = vera_domain::TermChange {
            cut: vera_domain::TermCut {
                height: change.cut.height - 1,
                ..change.cut
            },
            ..change
        };
        let conflict = follower.approve_term(&previous).await.unwrap_err();
        assert!(matches!(
            conflict,
            EmbedError::Term(vera_node::TermRefusal::Approved(_))
        ));
        let incumbent_id = B256::from_slice(incumbent_device.public_key().as_ref());
        let mut device_ids = if planned {
            [B256::from(device), incumbent_id]
        } else {
            [B256::from(device), B256::from(witness)]
        };
        device_ids.sort_unstable();
        let evidence: vera_permission::HybridTermEvidence = follower
            .rpc()
            .request(
                "vera_getHybridTermEvidence",
                vec![json!(change.cut), json!(device_ids)],
            )
            .await?;
        let cosigner = if let Some(incumbent) = retired_incumbent.as_mut() {
            let journal = active_dir.join("term.json");
            let before = std::fs::read(&journal).ok();
            let mut wrong_cut = change;
            wrong_cut.cut.block = B256::ZERO;
            let mut skipped_term = change;
            skipped_term.term += 1;
            let mut wrong_destination = change;
            wrong_destination.holder = B256::from(witness);
            for invalid in [wrong_cut, skipped_term, wrong_destination] {
                assert!(
                    incumbent
                        .approve_retired_hybrid_term(&invalid, evidence.clone())
                        .await
                        .is_err()
                );
                assert_eq!(std::fs::read(&journal).ok(), before);
            }
            let mut reversed = evidence.clone();
            reversed.credentials.reverse();
            assert!(
                incumbent
                    .approve_retired_hybrid_term(&change, reversed)
                    .await
                    .is_err()
            );
            assert_eq!(std::fs::read(&journal).ok(), before);
            let live = incumbent
                .approve_hybrid_term(&change, evidence.clone())
                .await;
            assert!(matches!(
                live,
                Err(EmbedError::Term(vera_node::TermRefusal::PlannedVoterRetirement { cut, .. }))
                    if cut == change.cut
            ));
            assert!(
                active_settings
                    .approve_stopped_retired_hybrid_term(&change, evidence.clone())
                    .is_err(),
                "the stopped path refuses configuration containing validator material",
            );
            let mut stopped = active_settings.clone();
            stopped.deployment = None;
            stopped.transport.validator = None;
            assert!(
                stopped
                    .approve_stopped_retired_hybrid_term(&wrong_cut, evidence.clone())
                    .is_err()
            );
            assert_eq!(std::fs::read(&journal).ok(), before);
            let retirement_file = active_dir.join("planned-voter-retirement.json");
            let saved_cut = std::fs::read(&retirement_file)?;
            let incumbent_approval =
                stopped.approve_stopped_retired_hybrid_term(&change, evidence.clone())?;
            assert_eq!(std::fs::read(&retirement_file)?, saved_cut);
            assert_eq!(incumbent_approval.device, incumbent_id);
            let approved = std::fs::read(&journal)?;
            let saved: serde_json::Value = serde_json::from_slice(&approved)?;
            assert_eq!(saved["approved"], serde_json::to_value(change)?);
            let repeated = incumbent
                .approve_retired_hybrid_term(&change, evidence.clone())
                .await?;
            assert_eq!(repeated.device, incumbent_approval.device);
            assert_eq!(repeated.admission, incumbent_approval.admission);
            assert_eq!(repeated.ed25519, incumbent_approval.ed25519);
            assert_eq!(std::fs::read(&journal)?, approved);

            let mut competing = saved;
            competing["approved"] = serde_json::to_value(wrong_destination)?;
            let competing = serde_json::to_vec(&competing)?;
            std::fs::write(&journal, &competing)?;
            let conflict = incumbent
                .approve_retired_hybrid_term(&change, evidence.clone())
                .await
                .expect_err("a conflicting durable approval cannot be overwritten");
            assert!(matches!(
                conflict,
                EmbedError::Term(vera_node::TermRefusal::Approved(_))
            ));
            assert_eq!(std::fs::read(&journal)?, competing);
            std::fs::write(&journal, &approved)?;
            incumbent_approval
        } else {
            let witness_ed = witness_key.encode();
            vera_domain::HybridDeviceApproval::sign(
                witness_ed.as_slice().try_into()?,
                &change,
                witness_admission.expect("the unplanned takeover has a witness"),
                &SigningKey::from_seed(&witness_seed.encode()),
                &mut commonware_utils::sys_rng(),
            )?
        };
        let mut approvals = vec![approval, cosigner];
        approvals.sort_unstable_by_key(|approval| approval.device);
        let authorization = vera_node::HybridTermAuthorization {
            certificate: vera_domain::HybridTermCertificate {
                change,
                devices: approvals,
            },
            evidence,
            rpc: None,
        };
        let mut invalid = authorization.clone();
        invalid.evidence.credentials.reverse();
        assert!(
            follower
                .take_over_hybrid(dealt.keys().clone(), invalid)
                .await
                .is_err()
        );
        let destination = follower_dir.path().join("mldsa65-voters");
        std::fs::create_dir_all(&destination)?;
        if let Some(replacement_key_id) = replacement_key_id {
            let seed_path = destination.join(format!("{replacement_key_id}.seed"));
            let parked = destination.join(format!("{replacement_key_id}.parked"));
            std::fs::rename(&seed_path, &parked)?;
            assert_eq!(change.cut.height, successor_epoch * BLOCKS_PER_EPOCH - 1);
            let journal = follower_dir.path().join("term.json");
            let previous_role = std::fs::read(&journal)?;
            let assert_backup = |follower: &EmbeddedNode| -> anyhow::Result<()> {
                assert_eq!(follower.identity(), &device_key.public_key());
                assert_eq!(std::fs::read(&journal)?, previous_role);
                Ok(())
            };
            let missing = follower
                .take_over_hybrid_planned(dealt.keys().clone(), authorization.clone())
                .await
                .expect_err("a missing successor seed must leave the backup in place");
            assert!(
                missing
                    .to_string()
                    .contains("cannot read the ML-DSA validator seed"),
                "{missing}"
            );
            assert_backup(&follower)?;

            vera_cli::write_private(&seed_path, &voter_seed)?;
            let wrong = follower
                .take_over_hybrid_planned(dealt.keys().clone(), authorization.clone())
                .await
                .expect_err("the incumbent seed must leave the backup in place");
            assert!(
                wrong
                    .to_string()
                    .contains("key differs from the certified validator key"),
                "{wrong}"
            );
            assert_backup(&follower)?;
            std::fs::remove_file(&seed_path)?;
            std::fs::rename(parked, seed_path)?;
            let old_rpc = follower_settings.transport.proof_rpc.as_deref().unwrap();
            let endpoint = vera_client::HybridRpcEndpoint::new(old_rpc, genesis_id)?;
            follower_settings.p2p_listen = follower.p2p_addr();
            follower_settings.rpc_listen = follower.rpc_addr();
            interrupt_promotion.store(true, std::sync::atomic::Ordering::Release);
            let error = follower
                .take_over_hybrid_planned_with_rpc(
                    dealt.keys().clone(),
                    authorization.clone(),
                    Some(endpoint.clone()),
                )
                .await
                .expect_err("successor startup must fail after accepting the takeover");
            assert!(
                error.to_string().contains("interrupted successor startup"),
                "{error}"
            );
            follower.stop().await?;
            assert!(follower_settings.has_promoted_active_intent()?);
            assert!(follower_settings.recover_promoted_active(None).is_err());
            if let Some(commitment) = transport_commitment {
                let proof =
                    retired_transport.expect("the retired incumbent exported its boundary proof");
                let archive = follower_dir.path().join("transport-evidence");
                let successor_path = archive.join(format!("epoch-{successor_epoch:020}.json"));
                std::fs::remove_file(&successor_path)?;
                assert!(
                    follower_settings
                        .recover_promoted_active(Some(dealt.keys().clone()))
                        .is_err()
                );
                vera_node::install_solo_transport_pin(
                    follower_dir.path(),
                    genesis_id,
                    NonZeroU64::new(activation).unwrap(),
                    commitment,
                    NonZeroU64::new(successor_epoch).unwrap(),
                    Some(pin.clone()),
                    &[proof],
                )?;
            }
            let pending = follower_settings
                .recover_promoted_active(Some(dealt.keys().clone()))?
                .expect("the durable pending takeover can cold start at its certified cut");
            let follower = EmbeddedNode::start(pending).await?;
            follower.restore_hybrid_rpc(endpoint.clone()).await?;
            assert_eq!(follower.identity(), &identity);
            assert_eq!(
                endpoint.url().port(),
                follower.rpc_addr().map(|addr| addr.port())
            );
            let restored_endpoint = vera_client::HybridRpcEndpoint::new(old_rpc, genesis_id)?;
            follower
                .restore_hybrid_rpc(restored_endpoint.clone())
                .await?;
            assert_eq!(restored_endpoint.url(), endpoint.url());
            let target = change.cut.height + 1;
            let client = VeraClient::new(old_rpc).with_hybrid_endpoint(endpoint)?;
            wait_for_height(&client, target).await?;
            let restored =
                Mldsa65EvidenceStore::new(follower_dir.path().join("committee-evidence"))
                    .restore(&anchor, successor_epoch)?;
            let next = client
                .read_finalized_revision_with_trust(target, &restored)
                .await?;
            assert_eq!(next.epoch, successor_epoch);
            let old = client
                .read_finalized_revision_with_trust(change.cut.height, &restored)
                .await?;
            assert_eq!(restored.finalized_block(&old)?.id().0, change.cut.block);
            let accepted: Option<vera_permission::CertifiedHybridTerm> = follower
                .rpc()
                .request("vera_getHybridTermCertificate", vec![])
                .await?;
            let accepted = accepted.expect("the newly active node serves its accepted term");
            assert_eq!(accepted.certificate, authorization.certificate);
            assert_eq!(accepted.evidence, authorization.evidence);
            assert_eq!(accepted.certificate.change.cut, change.cut);
            accepted
                .evidence
                .verify(&accepted.certificate, &change.genesis_id, &restored)?;
            let classical: Option<vera_domain::TermCertificate> = follower
                .rpc()
                .request("vera_getTermCertificate", vec![])
                .await?;
            assert!(classical.is_none());
            let later_epoch = successor_epoch + 1;
            let later_height = later_epoch * BLOCKS_PER_EPOCH;
            wait_for_height(&client, later_height).await?;
            let continued =
                Mldsa65EvidenceStore::new(follower_dir.path().join("committee-evidence"))
                    .restore(&anchor, later_epoch)?;
            let later = client
                .read_finalized_revision_with_trust(later_height, &continued)
                .await?;
            assert_eq!(later.epoch, later_epoch);

            let mut incumbent = retired_incumbent.expect("planned retirement keeps the old slot");
            if _stopped_follow {
                incumbent.stop().await?;
                std::fs::remove_file(voter_dir.join(format!("{key_id}.seed")))?;
                let mut stopped = active_settings.clone();
                stopped.deployment = None;
                stopped.transport.validator = None;
                stopped.switching.as_mut().unwrap().devices = vec![vera_node::Device {
                    key: device_key.public_key(),
                    address: follower.p2p_addr(),
                }];
                let journal = active_dir.join("term.json");
                let pending = active_dir.join("retired-follow-challenge.json");
                let before = std::fs::read(&journal)?;
                assert_eq!(stopped.verify_stopped_retired_hybrid_follow()?, None);
                let first = stopped.prepare_stopped_retired_hybrid_follow()?;
                let replaced = follower.discover_hybrid_term(first.clone()).await?;
                let query = stopped.prepare_stopped_retired_hybrid_follow()?;
                assert_ne!(query.challenge, first.challenge);
                assert!(
                    stopped
                        .accept_stopped_retired_hybrid_follow(replaced)
                        .await
                        .is_err()
                );
                let authorization = follower.discover_hybrid_term(query).await?;
                let mut wrong = authorization.clone();
                wrong.certificate.change.cut.block = B256::ZERO;
                assert!(
                    stopped
                        .accept_stopped_retired_hybrid_follow(wrong)
                        .await
                        .is_err()
                );
                let challenge_bytes = std::fs::read(&pending)?;
                let mut expired: serde_json::Value = serde_json::from_slice(&challenge_bytes)?;
                expired["issued_at"] = json!(0);
                std::fs::write(&pending, serde_json::to_vec(&expired)?)?;
                assert!(
                    stopped
                        .accept_stopped_retired_hybrid_follow(authorization.clone())
                        .await
                        .is_err()
                );
                assert_eq!(std::fs::read(&journal)?, before);
                assert!(stopped.recover_retired_backup().is_err());
                std::fs::write(&pending, &challenge_bytes)?;
                assert_eq!(
                    stopped
                        .accept_stopped_retired_hybrid_follow(authorization.clone())
                        .await?,
                    change
                );
                let proof_path = active_dir.join("device-transport-proof.json");
                let proof = std::fs::read(&proof_path)?;
                let after = std::fs::read(&journal)?;
                assert!(!pending.exists());
                assert_eq!(
                    stopped.verify_stopped_retired_hybrid_follow()?,
                    Some(change)
                );
                assert_eq!(
                    stopped
                        .accept_stopped_retired_hybrid_follow(authorization.clone())
                        .await?,
                    change
                );
                std::fs::write(&proof_path, b"{")?;
                assert!(stopped.verify_stopped_retired_hybrid_follow().is_err());
                assert!(
                    stopped
                        .accept_stopped_retired_hybrid_follow(authorization)
                        .await
                        .is_err()
                );
                assert_eq!(std::fs::read(&journal)?, after);
                std::fs::write(&proof_path, proof)?;
                let recovered = stopped
                    .recover_retired_backup()?
                    .expect("durable stopped Follow");
                let reopened = EmbeddedNode::start(recovered).await?;
                assert_eq!(reopened.accepted_term_change(), Some(change));
                assert_eq!(reopened.identity(), &incumbent_device.public_key());
                let old_client =
                    VeraClient::new(format!("http://{}", reopened.rpc_addr().unwrap()));
                wait_for_height(&old_client, later_height).await?;
                reopened.stop().await?;
                follower.stop().await?;
                return Ok(());
            }
            let endpoint = vera_client::HybridRpcEndpoint::new("http://127.0.0.1:1", genesis_id)?;
            let challenge = endpoint.challenge()?;
            let signed_route = follower.announce_hybrid_rpc(challenge).await?;
            let mut authorization = authorization;
            authorization.rpc = Some(vera_node::HybridFollowRoute {
                challenge,
                statement: signed_route,
            });
            let journal = active_dir.join("term.json");
            let before = std::fs::read(&journal).ok();
            let mut wrong_cut = authorization.clone();
            wrong_cut.certificate.change.cut.block = B256::ZERO;
            assert!(
                incumbent
                    .follow_retired_hybrid_routed(wrong_cut, endpoint.clone())
                    .await
                    .is_err()
            );
            assert_eq!(std::fs::read(&journal).ok(), before);
            assert!(incumbent.retirement_watch().current().is_some());
            let previous_route = endpoint.url();
            let mut wrong_route = authorization.clone();
            wrong_route.rpc.as_mut().unwrap().challenge = B256::ZERO;
            assert!(
                incumbent
                    .follow_retired_hybrid_routed(wrong_route, endpoint.clone())
                    .await
                    .is_err()
            );
            assert_eq!(std::fs::read(&journal).ok(), before);
            assert_eq!(endpoint.url(), previous_route);
            const fn sendable<T: Send>(future: T) -> T {
                future
            }
            if interrupt_follow {
                interrupt_incumbent.store(true, std::sync::atomic::Ordering::Release);
            }
            let followed =
                sendable(incumbent.follow_retired_hybrid_routed(authorization, endpoint.clone()))
                    .await;
            assert_eq!(incumbent.accepted_term_change(), Some(change));
            if interrupt_follow {
                let failure = followed.expect_err("injected startup interruption");
                assert!(
                    failure
                        .to_string()
                        .contains("interrupted retired follow startup"),
                    "{failure}"
                );
                assert_eq!(endpoint.url(), previous_route);
            } else {
                assert!(followed?.is_empty());
                assert_eq!(incumbent.identity(), &incumbent_device.public_key());
                assert!(incumbent.retirement_watch().current().is_none());
                assert_ne!(endpoint.url(), previous_route);
                assert_eq!(
                    endpoint.url().port(),
                    Some(follower.rpc_addr().unwrap().port())
                );
                let old_client =
                    VeraClient::new(format!("http://{}", incumbent.rpc_addr().unwrap()));
                wait_for_height(&old_client, later_height).await?;
                let proven = old_client
                    .read_finalized_revision_with_trust(later_height, &continued)
                    .await?;
                assert_eq!(proven.epoch, later_epoch);
            }
            incumbent.stop().await?;
            let mut reopen = active_settings.clone();
            reopen.switching.as_mut().unwrap().devices = vec![vera_node::Device {
                key: device_key.public_key(),
                address: follower.p2p_addr(),
            }];
            let recovered = reopen
                .recover_retired_backup()?
                .expect("the original active configuration can reopen as the certified backup");
            let vera_node::DeviceRole::Backup(role) = &recovered.role else {
                anyhow::bail!("recovery produced an active role");
            };
            assert_eq!(role.active, follower.p2p_addr());
            assert_eq!(
                role.transport_key.as_ref().unwrap().public_key(),
                incumbent_device.public_key(),
            );
            assert!(recovered.deployment.is_none());
            assert!(recovered.transport.validator.is_none());
            assert_eq!(
                recovered.transport.proof_rpc.as_deref(),
                Some(format!("http://{}/", follower.rpc_addr().unwrap()).as_str()),
            );
            let saved_bytes = std::fs::read(&journal)?;
            let mut altered: serde_json::Value = serde_json::from_slice(&saved_bytes)?;
            altered["certificate"]["rpc"]["challenge"] = json!(B256::ZERO);
            std::fs::write(&journal, serde_json::to_vec(&altered)?)?;
            assert!(reopen.recover_retired_backup().is_err());
            assert!(EmbeddedNode::start(recovered.clone()).await.is_err());
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&std::fs::read(&journal)?)?,
                altered,
            );
            std::fs::write(&journal, &saved_bytes)?;
            let mut wrong_key = reopen.clone();
            wrong_key.transport.device = Some(TransportSeed::generate()?);
            assert!(wrong_key.recover_retired_backup().is_err());
            assert_eq!(std::fs::read(&journal)?, saved_bytes);
            let reopened_incumbent = EmbeddedNode::start(recovered).await?;
            assert_eq!(
                reopened_incumbent.identity(),
                &incumbent_device.public_key()
            );
            assert_eq!(reopened_incumbent.accepted_term_change(), Some(change));
            let reopened_client =
                VeraClient::new(format!("http://{}", reopened_incumbent.rpc_addr().unwrap()));
            wait_for_height(&reopened_client, later_height).await?;
            let exact_cut = reopened_client
                .read_finalized_revision_with_trust(change.cut.height, &continued)
                .await?;
            assert_eq!(
                continued.finalized_block(&exact_cut)?.id().0,
                change.cut.block
            );
            reopened_incumbent.stop().await?;
            follower.stop().await?;
            let mut wrong_device = follower_settings.clone();
            wrong_device.transport.device = Some(TransportSeed::generate()?);
            assert!(
                wrong_device
                    .recover_promoted_active(Some(dealt.keys().clone()))
                    .is_err()
            );
            let mut wrong_transport = follower_settings.clone();
            wrong_transport.transport.validator = Some(TransportSeed::generate()?);
            assert!(
                wrong_transport
                    .recover_promoted_active(Some(dealt.keys().clone()))
                    .is_err()
            );
            let settled = follower_settings
                .recover_promoted_active(Some(dealt.keys().clone()))?
                .expect("the settled successor can cold start on its certified descendant");
            let follower = EmbeddedNode::start(settled).await?;
            assert_eq!(follower.term(), change.term);
            let newest = VeraClient::new(format!("http://{}", follower.rpc_addr().unwrap()));
            wait_for_height(&newest, later_height).await?;
            let resumed = newest
                .read_finalized_revision_with_trust(later_height, &continued)
                .await?;
            assert_eq!(continued.finalized_block(&resumed)?.term, change.term);
            follower.stop().await?;
            return Ok(());
        }
        let witness_admission = witness_admission.expect("the unplanned takeover has a witness");
        let (witness_dir, witness_settings, mut observing, interrupt_start) =
            observer.expect("the unplanned takeover retains an observer");
        vera_cli::write_private(destination.join(format!("{key_id}.seed")), &voter_seed)?;
        follower
            .take_over_hybrid(dealt.keys().clone(), authorization.clone())
            .await?;
        assert_eq!(
            follower.hybrid_term_authorization(),
            Some(authorization.clone())
        );
        let route = follower.announce_hybrid_rpc(challenge).await?;
        assert_eq!(
            authorization.verify_rpc_route(&change, &challenge, &route, &schedule)?,
            follower.rpc_addr().expect("the holder serves RPC"),
        );
        follower.stop().await?;
        let activated = follower_settings.activated(dealt.keys().clone())?;
        let reopened = EmbeddedNode::start(activated.clone()).await?;
        // The reopened holder serves on a port of its own, and once the deployment
        // enters another epoch only it serves that epoch's committee.
        schedule.sources.lock().unwrap().push(format!(
            "http://{}",
            reopened
                .rpc_addr()
                .expect("the restarted holder serves RPC")
        ));
        assert_eq!(
            reopened.hybrid_term_authorization(),
            Some(authorization.clone())
        );
        assert_eq!(reopened.term(), change.term);
        let endpoint = vera_client::HybridRpcEndpoint::new("http://127.0.0.1:1", genesis_id)?;
        let archive =
            VeraClient::new("http://127.0.0.1:1").with_hybrid_endpoint(endpoint.clone())?;
        let next_challenge = endpoint.challenge()?;
        assert!(
            authorization
                .verify_rpc_route(&change, &next_challenge, &route, &schedule)
                .is_err()
        );
        let request = witness_seed.sign_rpc_request(
            change,
            next_challenge,
            witness_admission,
            &witness_key,
        )?;
        let mut changed = request.clone();
        changed.challenge = B256::repeat_byte(0x74);
        assert!(reopened.answer_hybrid_rpc(changed).await.is_err());
        let outsider = DeviceKey::generate()?;
        let unknown =
            witness_seed.sign_rpc_request(change, next_challenge, witness_admission, &outsider)?;
        assert!(reopened.answer_hybrid_rpc(unknown).await.is_err());
        let sign_query = |after_term, genesis, identity: &DeviceKey| {
            witness_seed.sign_term_query(
                genesis,
                after_term,
                next_challenge,
                witness_admission,
                identity,
            )
        };
        let query = sign_query(change.term - 1, genesis_id.0.into(), &witness_key)?;
        assert!(observing.discover_hybrid_term(query.clone()).await.is_err());
        let rpc_addr = reopened.rpc_addr().expect("holder serves RPC");
        let rpc_client = VeraClient::new(format!("http://{rpc_addr}"));
        let response: vera_node::HybridTermAuthorization =
            serde_json::from_value(rpc_client.answer_hybrid_term_query(&query).await?)?;
        assert_eq!(response.certificate, authorization.certificate);
        assert_eq!(response.evidence, authorization.evidence);
        let discovered = response
            .rpc
            .as_ref()
            .expect("the holder authenticates its listener");
        assert_eq!(discovered.challenge, next_challenge);
        assert_eq!(
            response.verify_rpc_route(
                &change,
                &next_challenge,
                &discovered.statement,
                &schedule
            )?,
            reopened
                .rpc_addr()
                .expect("the restarted holder serves RPC"),
        );
        let mut tampered = query;
        tampered.challenge = B256::repeat_byte(0x75);
        assert!(
            rpc_client
                .answer_hybrid_term_query(&tampered)
                .await
                .is_err()
        );
        assert!(
            reopened
                .discover_hybrid_term(sign_query(change.term, genesis_id.0.into(), &witness_key)?)
                .await
                .is_err()
        );
        assert!(
            reopened
                .discover_hybrid_term(sign_query(change.term - 1, B256::ZERO, &witness_key)?)
                .await
                .is_err()
        );
        assert!(
            reopened
                .discover_hybrid_term(sign_query(change.term - 1, genesis_id.0.into(), &outsider)?)
                .await
                .is_err()
        );
        let route = reopened.answer_hybrid_rpc(request).await?;
        assert_eq!(
            authorization.verify_rpc_route(&change, &next_challenge, &route, &schedule)?,
            reopened
                .rpc_addr()
                .expect("the restarted holder serves RPC"),
        );
        endpoint.install(
            &change,
            &authorization.certificate,
            &authorization.evidence,
            &route,
            &schedule,
        )?;
        assert!(
            endpoint
                .install(
                    &change,
                    &authorization.certificate,
                    &authorization.evidence,
                    &route,
                    &schedule,
                )
                .is_err()
        );
        assert_eq!(archive.chain_id().await?, chain_id);
        use alloy_sol_types::SolCall as _;
        let target = vera_client::ACP_ADDRESS;
        let call = vera_modules::acp::abi::IAcp::createPolicyCall {
            policy: "name: after_takeover\nresources:\n  - name: file\n".into(),
            marshalType: 1,
            nonce: Default::default(),
        }
        .abi_encode();
        let classical = worker.prepare(target, call.clone().into())?;
        let refusal = archive.send_native_tx(classical).await.unwrap_err();
        assert!(
            refusal
                .to_string()
                .contains("must use a hybrid command signature"),
            "{refusal}"
        );
        let (_, credential) = archive
            .read_hybrid_command_key_with_trust(worker.public_key(), change.cut.height, &schedule)
            .await?;
        let pending = worker
            .prepare_hybrid(
                target,
                call.into(),
                genesis_id.0,
                &credential.expect("worker enrollment survives takeover"),
                &worker_key,
                &mut commonware_utils::sys_rng(),
            )?
            .to_vec();
        drop(worker);
        let mut worker = open_worker()?;
        assert_eq!(worker.pending(), Some(pending.as_slice()));
        let request = archive.send_native_tx(&pending).await?;
        let write = archive
            .wait_for_receipt(request, Duration::from_millis(25), 200)
            .await?;
        assert!(write.block_number > change.cut.height);
        let committed = archive
            .read_receipt(request, &schedule)
            .await?
            .expect("the new holder serves the certified ACP receipt");
        assert!(worker.acknowledge(&committed, &schedule)?.success());
        assert!(worker.pending().is_none());
        let refreshed = tempfile::tempdir()?;
        archive
            .restore_mldsa65_from_archive(
                &Mldsa65EvidenceStore::new(refreshed.path()),
                &anchor,
                activation,
                activation,
            )
            .await?;
        let mut following = response;
        let cached = witness_dir.path().join("device-transport-proof.json");
        std::fs::remove_file(&cached)?;
        let observer_endpoint =
            vera_client::HybridRpcEndpoint::new("http://127.0.0.1:1", genesis_id)?;
        assert!(
            observing
                .follow_hybrid_routed(following.clone(), observer_endpoint.clone())
                .await
                .is_err()
        );
        let old_url = observer_endpoint.url();
        let challenge = observer_endpoint.challenge()?;
        following = reopened
            .discover_hybrid_term(witness_seed.sign_term_query(
                genesis_id.0.into(),
                change.term - 1,
                challenge,
                witness_admission,
                &witness_key,
            )?)
            .await?;
        assert!(
            serde_json::to_vec(&following)?.len()
                <= vera_node::HybridTermAuthorization::RPC_RESPONSE_BYTES
        );
        interrupt_start.store(true, std::sync::atomic::Ordering::Release);
        let failed = observing
            .follow_hybrid_routed(following.clone(), observer_endpoint.clone())
            .await
            .expect_err("the restarted backup's thread setup fails");
        assert!(matches!(failed, EmbedError::ThreadSetup(_)), "{failed}");
        assert!(matches!(observing.failed().await, EmbedError::Interrupted));
        assert_eq!(observer_endpoint.url(), old_url);
        assert!(!cached.exists());
        observing.stop().await?;
        let observer_config = witness_settings.following(&device_key.public_key())?;
        let mut observing = EmbeddedNode::start(observer_config.clone()).await?;
        assert!(cached.is_file());
        assert_eq!(
            observing.hybrid_term_authorization(),
            Some(following.clone())
        );
        observing
            .restore_hybrid_rpc(observer_endpoint.clone())
            .await?;
        assert_ne!(observer_endpoint.url(), old_url);
        assert_eq!(observer_endpoint.url(), endpoint.url());
        let challenge = observer_endpoint.challenge()?;
        following.rpc = Some(vera_node::HybridFollowRoute {
            challenge,
            statement: reopened.announce_hybrid_rpc(challenge).await?,
        });
        observing
            .follow_hybrid_routed(following.clone(), observer_endpoint.clone())
            .await?;
        assert!(cached.is_file());
        assert_eq!(
            observing.hybrid_term_authorization(),
            Some(following.clone())
        );
        observing.stop().await?;
        std::fs::remove_file(&cached)?;
        let observing = EmbeddedNode::start(observer_config.clone()).await?;
        assert!(cached.is_file());
        assert_eq!(observing.hybrid_term_authorization(), Some(following));
        assert_eq!(observing.term(), change.term);
        let restored = vera_client::HybridRpcEndpoint::new("http://127.0.0.1:1", genesis_id)?;
        observing.restore_hybrid_rpc(restored.clone()).await?;
        assert_eq!(restored.url(), observer_endpoint.url());
        observing.stop().await?;
        let observer_journal = witness_dir.path().join("term.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&observer_journal)?)?;
        record["certificate"]["rpc"]["challenge"] = json!(B256::repeat_byte(0x73));
        std::fs::write(&observer_journal, serde_json::to_vec(&record)?)?;
        let refused = EmbeddedNode::start(observer_config).await.unwrap_err();
        assert!(format!("{refused:#}").contains("invalid Ed25519 RPC route signature"));
        reopened.stop().await?;
        let path = follower_dir.path().join("term.json");
        let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        let credentials = record["certificate"]["evidence"]["credentials"]
            .as_array_mut()
            .expect("the accepted term stores its evidence");
        credentials.reverse();
        std::fs::write(path, serde_json::to_vec(&record)?)?;
        let refused = EmbeddedNode::start(activated).await.unwrap_err();
        assert!(format!("{refused:#}").contains("record differs from request"));
    }
    Ok(())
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
