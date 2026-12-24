//! Post-quantum key enrollment and checkpoint publication through finalization and restart.

#[path = "support/active_ring.rs"]
mod active_ring;
#[path = "support/administration.rs"]
mod administration;
#[path = "support/epoch_share.rs"]
mod epoch_share;
#[path = "support/receipt.rs"]
mod receipt;

use std::{cell::RefCell, collections::BTreeMap, fs, time::Duration};

use alloy_sol_types::SolCall;
use jsonrpsee::types::error::INVALID_PARAMS_CODE;
use rand10::{SeedableRng, rngs::StdRng};
use vera_client::{
    ACP_ADDRESS, BlsSigner, ClientError, NativeWorker, VERA_ADDRESS, VeraClient,
    administration::{AdministrativeCommand, CommandKeyChange, encode_hybrid_command_key_rotation},
};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{HybridSigningContext, NativeRequest};
use vera_e2e::cluster::{KeySet, TestCluster};
use vera_genesis::HybridCommandKey;
use vera_modules::acp::abi::IAcp;

const CHAIN: u64 = 9117;
const VALIDATORS: usize = 4;

#[tokio::test]
async fn enrolled_signer_requires_both_signatures_after_restart() {
    let signer = BlsSigner::new(13u64.into(), CHAIN).unwrap();
    let key = SigningKey::from_seed(&[17; 32]);
    let enrollment = HybridCommandKey {
        bls_public_key: hex::encode(signer.pubkey_bytes()),
        mldsa65_public_key: hex::encode(key.public_key()),
    };
    let trusted = *KeySet::builder()
        .nodes(VALIDATORS)
        .seed(CHAIN)
        .build()
        .unwrap()
        .epoch_info()
        .output
        .public()
        .public();
    let builder = TestCluster::builder()
        .nodes(VALIDATORS)
        .chain_id(CHAIN)
        .seed(CHAIN)
        .node_initializer(move |dir, _| {
            let path = dir.join("genesis.json");
            let mut genesis: vera_genesis::VeraGenesis =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            genesis.hybrid_command_keys.push(enrollment.clone());
            genesis.operators = Some(administration::operators());
            fs::write(path, serde_json::to_vec(&genesis).unwrap()).unwrap();
        });
    #[cfg(unix)]
    let builder = builder.inherit_rpc_listener(true);
    let mut cluster = builder.build().await.unwrap();
    let deadline = vera_e2e::readiness_deadline();
    cluster.wait_ready(deadline).await.unwrap();
    cluster
        .observe(Duration::from_millis(100))
        .wait_for_height(3, deadline)
        .await
        .unwrap();
    let client = VeraClient::new(cluster.node(0).rpc_url());
    let first = client.read_finalized_revision(1, &trusted).await.unwrap();
    let genesis = first
        .parent_hash
        .parse::<alloy_primitives::B256>()
        .unwrap()
        .0;
    let context = HybridSigningContext {
        genesis_id: genesis,
        generation: 1,
    };
    let other_genesis = HybridSigningContext {
        genesis_id: [4; 32],
        ..context
    };
    let call = |name: &str| {
        IAcp::createPolicyCall {
            policy: format!("name: {name}\nresources:\n  - name: file\n")
                .into_bytes()
                .into(),
            marshalType: 1,
            nonce: Default::default(),
        }
        .abi_encode()
    };

    let mut rng = StdRng::from_seed([2; 32]);
    let calldata = call("hybrid_first");
    let classical = signer
        .sign_native_tx_with_sequence(ACP_ADDRESS, calldata.clone().into(), 0)
        .unwrap();
    refused(&client, &classical, "must use a hybrid command signature").await;
    let wrong_key = SigningKey::from_seed(&[18; 32]);
    let wrong = signer
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            calldata.clone().into(),
            0,
            &context,
            &wrong_key,
            &mut rng,
        )
        .unwrap();
    refused(&client, &wrong, "invalid ML-DSA-65 signature").await;
    let wrong = signer
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            calldata.clone().into(),
            0,
            &other_genesis,
            &key,
            &mut rng,
        )
        .unwrap();
    refused(&client, &wrong, "hybrid signature: invalid signature").await;
    assert_eq!(client.get_native_nonce(signer.did()).await.unwrap(), 0);

    let recovered_index = VALIDATORS - 1;
    cluster.kill_node(recovered_index);
    let valid = signer
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            calldata.into(),
            0,
            &context,
            &key,
            &mut rng,
        )
        .unwrap();
    let id = NativeRequest::decode_wire(&valid)
        .unwrap()
        .native()
        .tx_id()
        .0;
    assert_eq!(client.send_native_tx(&valid).await.unwrap(), id);
    let certified = receipt::wait_for_proof(&client, id, &trusted).await;
    assert!(certified.verify(id, &trusted).unwrap().success());

    cluster.restart_node(recovered_index).unwrap();
    cluster.wait_ready(deadline).await.unwrap();
    let recovered = VeraClient::new(cluster.node(recovered_index).rpc_url());
    let recovered_proof = receipt::wait_for_proof(&recovered, id, &trusted).await;
    assert_eq!(
        recovered_proof.revision.block_hash,
        certified.revision.block_hash
    );
    assert_eq!(recovered.get_native_nonce(signer.did()).await.unwrap(), 1);
    let classical = signer
        .sign_native_tx_with_sequence(ACP_ADDRESS, call("hybrid_second").into(), 1)
        .unwrap();
    refused(
        &recovered,
        &classical,
        "must use a hybrid command signature",
    )
    .await;

    let other = BlsSigner::new(14u64.into(), CHAIN).unwrap();
    let hybrid = other
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            call("classical").into(),
            0,
            &context,
            &key,
            &mut rng,
        )
        .unwrap();
    refused(&client, &hybrid, "hybrid command signer is not enrolled").await;
    let classical = other
        .sign_native_tx(ACP_ADDRESS, call("classical").into())
        .unwrap();
    let id = client.send_native_tx(&classical).await.unwrap();
    let certified = receipt::wait_for_proof(&recovered, id, &trusted).await;
    assert!(certified.verify(id, &trusted).unwrap().success());

    let worker_dir = tempfile::tempdir().unwrap();
    let keyring = RefCell::new(BTreeMap::new());
    let open_worker = || {
        NativeWorker::open(
            worker_dir.path(),
            CHAIN,
            |name| {
                keyring
                    .borrow()
                    .get(name)
                    .cloned()
                    .ok_or("missing worker key")
            },
            |name, secret| {
                keyring
                    .borrow_mut()
                    .insert(name.to_owned(), zeroize::Zeroizing::new(secret.to_vec()));
                Ok::<_, &'static str>(())
            },
        )
    };
    let mut worker = open_worker().unwrap();
    let worker_key = SigningKey::from_seed(&[21; 32]);
    let payload = call("after_enrollment");
    let pending = worker
        .prepare(ACP_ADDRESS, payload.clone().into())
        .unwrap()
        .to_vec();
    let expected = NativeRequest::decode_wire(&pending)
        .unwrap()
        .native()
        .tx_id()
        .0;
    let enrollment =
        CommandKeyChange::sign(&genesis, *worker.public_key(), 0, &worker_key, &mut rng).unwrap();
    let signed = administration::approve(
        &client,
        AdministrativeCommand::EnrollHybridCommandKey(enrollment.encode()),
        0,
    )
    .await;
    assert_eq!(signed.request.genesis_id, genesis);
    let relayer = BlsSigner::new(19u64.into(), CHAIN).unwrap();
    let enrolled = client
        .native_apply_administration(&relayer, &signed)
        .await
        .unwrap();
    assert!(
        receipt::wait_for_proof(&recovered, enrolled.transaction_hash, &trusted)
            .await
            .verify(enrolled.transaction_hash, &trusted)
            .unwrap()
            .success()
    );
    refused(&recovered, &pending, "must use a hybrid command signature").await;
    let (_, record) = recovered
        .read_hybrid_command_key(worker.public_key(), enrolled.block_number, &trusted)
        .await
        .unwrap();
    let hybrid = worker
        .prepare_hybrid(
            ACP_ADDRESS,
            payload.into(),
            genesis,
            &record.unwrap(),
            &worker_key,
            &mut rng,
        )
        .unwrap()
        .to_vec();
    drop(worker);

    let mut worker = open_worker().unwrap();
    assert_eq!(worker.pending(), Some(hybrid.as_slice()));
    let id = recovered
        .send_native_tx(worker.pending().unwrap())
        .await
        .unwrap();
    assert_eq!(id, expected);
    let proof = receipt::wait_for_proof(&client, id, &trusted).await;
    assert!(worker.acknowledge(&proof, &trusted).unwrap().success());
    drop(worker);

    let mut worker = open_worker().unwrap();
    assert_eq!(worker.next_sequence(), 1);
    assert!(worker.pending().is_none());
    assert!(
        worker
            .prepare(ACP_ADDRESS, call("must_remain_hybrid").into())
            .is_err()
    );

    let replacement = SigningKey::from_seed(&[22; 32]);
    let rotated = HybridSigningContext {
        generation: 2,
        ..context
    };
    let change =
        CommandKeyChange::sign(&genesis, signer.pubkey_bytes().0, 1, &replacement, &mut rng)
            .unwrap();
    let rotate = encode_hybrid_command_key_rotation(&change);
    let early = signer
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            call("premature").into(),
            1,
            &rotated,
            &replacement,
            &mut rng,
        )
        .unwrap();
    refused(&client, &early, "native command key generation changed").await;
    let rotation = signer
        .sign_hybrid_native_tx_with_sequence(
            VERA_ADDRESS,
            rotate.into(),
            1,
            &context,
            &key,
            &mut rng,
        )
        .unwrap();
    let id = client.send_native_tx(&rotation).await.unwrap();
    let rotated_receipt = receipt::wait_for_proof(&recovered, id, &trusted).await;
    assert!(rotated_receipt.verify(id, &trusted).unwrap().success());
    let (_, certified_key) = recovered
        .read_hybrid_command_key(
            &signer.pubkey_bytes().0,
            rotated_receipt.revision.height,
            &trusted,
        )
        .await
        .unwrap();
    let certified_key = certified_key.unwrap();
    assert_eq!(certified_key.generation, 2);
    assert_eq!(certified_key.changed_at, rotated_receipt.revision.height);
    assert_eq!(certified_key.public_key, replacement.public_key());
    let stale = signer
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            call("stale_key").into(),
            2,
            &context,
            &key,
            &mut rng,
        )
        .unwrap();
    refused(&recovered, &stale, "native command key generation changed").await;
    let substituted = signer
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            call("substituted_key").into(),
            2,
            &rotated,
            &key,
            &mut rng,
        )
        .unwrap();
    refused(&recovered, &substituted, "invalid ML-DSA-65 signature").await;
    let valid = signer
        .sign_hybrid_native_tx_with_sequence(
            ACP_ADDRESS,
            call("after_rotation").into(),
            2,
            &rotated,
            &replacement,
            &mut rng,
        )
        .unwrap();
    let id = recovered.send_native_tx(&valid).await.unwrap();
    assert!(
        receipt::wait_for_proof(&client, id, &trusted)
            .await
            .verify(id, &trusted)
            .unwrap()
            .success()
    );

    cluster.kill_node(recovered_index);
    cluster.restart_node(recovered_index).unwrap();
    cluster.wait_ready(deadline).await.unwrap();
    let restarted = VeraClient::new(cluster.node(recovered_index).rpc_url());
    let persisted = receipt::wait_for_proof(&restarted, id, &trusted).await;
    let (_, restored_key) = restarted
        .read_hybrid_command_key(
            &signer.pubkey_bytes().0,
            persisted.revision.height,
            &trusted,
        )
        .await
        .unwrap();
    assert_eq!(restored_key, Some(certified_key));
    assert_eq!(restarted.get_native_nonce(signer.did()).await.unwrap(), 3);
}

async fn refused(client: &VeraClient, bytes: &[u8], message: &str) {
    let error = client.send_native_tx(bytes).await.unwrap_err();
    assert!(
        matches!(
            &error,
            ClientError::Rpc { code, message: actual }
                if *code == i64::from(INVALID_PARAMS_CODE) && actual.contains(message)
        ),
        "{error}"
    );
}

#[tokio::test]
async fn finalized_validator_boundary_rotates_and_recovers_mldsa65_snapshot() {
    recover_mldsa65_snapshot(false, false, TransportRecovery::Steady).await;
}

#[tokio::test]
async fn mldsa65_snapshot_recovers_from_pruned_peers() {
    recover_mldsa65_snapshot(true, false, TransportRecovery::Steady).await;
}

#[tokio::test]
async fn hybrid_transport_recovers_mldsa65_finality_and_sealed_bulletin() {
    recover_mldsa65_snapshot(true, true, TransportRecovery::Steady).await;
}

#[cfg(unix)]
#[tokio::test]
async fn running_validator_recovers_transport_after_missing_the_boundary() {
    recover_mldsa65_snapshot(true, true, TransportRecovery::Resume(1)).await;
}

#[cfg(unix)]
#[tokio::test]
async fn running_validator_recovers_transport_after_missing_two_boundaries() {
    recover_mldsa65_snapshot(false, true, TransportRecovery::Resume(2)).await;
}

#[cfg(unix)]
#[tokio::test]
async fn lagging_validator_recovers_with_pruned_consensus_history() {
    recover_mldsa65_snapshot(true, true, TransportRecovery::Resume(2)).await;
}

#[cfg(unix)]
#[tokio::test]
async fn stale_validator_restarts_from_certified_transport_and_snapshot() {
    recover_mldsa65_snapshot(
        true,
        true,
        TransportRecovery::Restart {
            prune_history: false,
        },
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "advances through the full Regolith retention window"]
async fn stale_validator_restarts_after_its_next_block_is_pruned_from_regolith() {
    recover_mldsa65_snapshot(
        true,
        true,
        TransportRecovery::Restart {
            prune_history: true,
        },
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn running_validator_installs_a_late_transport_seed() {
    recover_mldsa65_snapshot(true, true, TransportRecovery::LateSeed).await;
}

#[derive(Clone, Copy)]
enum TransportRecovery {
    Steady,
    Resume(u64),
    Restart { prune_history: bool },
    LateSeed,
}

fn signal_validator(pid: u32, signal: &str) {
    let status = std::process::Command::new("/bin/kill")
        .arg(signal)
        .arg(pid.to_string())
        .status()
        .unwrap();
    assert!(status.success());
}

fn stage_transport_seed(home: &std::path::Path, public_key: &[u8], seed: &[u8; 32]) {
    use commonware_cryptography::{Hasher as _, Sha256};
    let directory = home.join("mldsa65-transport");
    fs::create_dir_all(&directory).unwrap();
    let id = hex::encode(Sha256::hash(&[public_key]).0);
    vera_cli::write_private(directory.join(format!("{id}.seed")), seed).unwrap();
}

async fn live_acp_consumer(
    rpc_url: &str,
    evidence_dir: &std::path::Path,
    anchor: &vera_client::administration::Mldsa65ScheduleAnchor,
    activation_epoch: u64,
) -> vera_light_client::AcpLightClient {
    use std::sync::Arc;
    use vera_client::administration::{Mldsa65EvidenceStore, Mldsa65LiveFinality};
    use vera_light_client::{AcpLightClient, FreshnessPolicy, HttpWsTransport};

    let archive = Arc::new(VeraClient::new(rpc_url));
    let store = Mldsa65EvidenceStore::new(evidence_dir);
    let trust = archive
        .restore_mldsa65_from_archive(&store, anchor, activation_epoch, activation_epoch)
        .await
        .expect("verify the independently pinned activation");
    let websocket = rpc_url.replacen("http://", "ws://", 1);
    let transport = Arc::new(HttpWsTransport::new(rpc_url, &websocket).unwrap());
    AcpLightClient::with_live_finality(
        transport,
        Arc::new(Mldsa65LiveFinality::new(trust, archive, store)),
        1,
        FreshnessPolicy::default(),
    )
    .unwrap()
}

/// A consumer that keeps no files, as a browser does: it verifies the
/// activation evidence the node serves against the pin, then follows later
/// committees through the node in memory.
async fn followed_acp_consumer(
    rpc_url: &str,
    anchor: &vera_client::administration::Mldsa65ScheduleAnchor,
    activation_epoch: u64,
) -> vera_light_client::AcpLightClient {
    use std::sync::Arc;
    use vera_light_client::{
        AcpLightClient, AcpTransport as _, FollowedSchedule, FreshnessPolicy, HttpWsTransport,
    };

    let websocket = rpc_url.replacen("http://", "ws://", 1);
    let transport = Arc::new(HttpWsTransport::new(rpc_url, &websocket).unwrap());
    let evidence = transport
        .call(
            "vera_getMldsa65CommitteeEvidence",
            serde_json::json!([format!("{activation_epoch:#x}")]),
            vera_permission::RECORD_RESPONSE_BYTES + 1024,
        )
        .await
        .unwrap();
    let committee = vera_permission::mldsa65::verify_mldsa65_activation(
        &serde_json::to_vec(&evidence).unwrap(),
        anchor.genesis,
        anchor.epoch_length,
        &anchor.historical_key,
        anchor.activation_commitment,
    )
    .expect("verify the activation the node serves against the pin");
    let schedule = Arc::new(FollowedSchedule::new(
        vera_domain::Mldsa65TransitionTrust::new(
            anchor.historical_key,
            committee,
            anchor.epoch_length,
        ),
        transport.clone(),
    ));
    AcpLightClient::with_followed_schedule(transport, schedule, 1, FreshnessPolicy::default())
        .unwrap()
}

async fn recover_mldsa65_snapshot(
    pruning: bool,
    hybrid_transport: bool,
    recovery: TransportRecovery,
) {
    use alloy_primitives::{Address, B256, keccak256};
    use commonware_cryptography::{Hasher as _, Sha256};
    use vera_client::administration::{
        Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65ScheduleAnchor, PublishedCheckpoint,
        ValidatorKey, ValidatorKeyEnrollment,
    };
    use vera_domain::{BlockId, Mldsa65Checkpoint, Mldsa65EpochTrust, ModuleId};
    use vera_e2e::cluster::GenesisBuilder;
    use vera_modules::vera::administration::STATE_KEY;
    use vera_permission::RECORD_PROOF_BYTES;

    const DEPLOYMENT: u64 = 9118;
    let publisher = BlsSigner::new(120u64.into(), DEPLOYMENT).unwrap();
    let publisher_key = SigningKey::from_seed(b"vera bulletin publisher fixture!");
    let publisher_enrollment = HybridCommandKey {
        bls_public_key: hex::encode(publisher.pubkey_bytes()),
        mldsa65_public_key: hex::encode(publisher_key.public_key()),
    };
    let epoch_length = if hybrid_transport { 48 } else { 32 };
    let retained_history = vera_node::minimum_history_retention(epoch_length.try_into().unwrap());
    let past_execution_history = matches!(
        recovery,
        TransportRecovery::Restart {
            prune_history: true
        }
    );
    let missed_transport_boundaries = match recovery {
        TransportRecovery::Steady => 0,
        TransportRecovery::Resume(epochs) => epochs,
        TransportRecovery::Restart {
            prune_history: true,
        } => retained_history.div_ceil(epoch_length) + 3,
        TransportRecovery::Restart {
            prune_history: false,
        } => 3,
        TransportRecovery::LateSeed => 1,
    };
    let keys = KeySet::builder()
        .nodes(VALIDATORS)
        .seed(DEPLOYMENT)
        .build()
        .unwrap();
    let trusted = *keys.epoch_info().output.public().public();
    let builder = TestCluster::builder()
        .nodes(VALIDATORS)
        .chain_id(DEPLOYMENT)
        .seed(DEPLOYMENT)
        .genesis(
            GenesisBuilder::new()
                .operators(administration::operators())
                .blocks_per_epoch(epoch_length)
                .sealed_bulletin()
                .simplex(vera_domain::SimplexParameters {
                    term_length: 2,
                    optimistic_views: 1,
                    ..Default::default()
                }),
        )
        .node_initializer(move |dir, _| {
            let path = dir.join("genesis.json");
            let mut genesis: vera_genesis::VeraGenesis =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            genesis.hybrid_command_keys.push(publisher_enrollment.clone());
            fs::write(path, serde_json::to_vec(&genesis).unwrap()).unwrap();
            if past_execution_history {
                let file = dir.join("config.toml");
                let options = fs::read_to_string(&file).unwrap();
                fs::write(file, format!("history_retention = {retained_history}\n{options}")).unwrap();
            }
            if pruning {
                use std::io::Write as _;
                writeln!(
                    std::fs::OpenOptions::new().append(true).open(dir.join("config.toml")).unwrap(),
                    "\n[pruning]\nmaintenance_interval = 2\nretained_consensus_revisions = {epoch_length}\nretained_state_revisions = 0",
                ).unwrap();
            }
        });
    let builder = if pruning || missed_transport_boundaries > 0 {
        builder.rust_log("warn,vera_node::validator_transport=info,vera_storage=info,vera_node::snapshot_refresh=debug,vera_node::history::startup=debug")
    } else {
        builder
    };
    #[cfg(unix)]
    let builder = builder.inherit_rpc_listener(true);
    let mut cluster = builder.build().await.unwrap();
    let deadline = vera_e2e::readiness_deadline();
    cluster.wait_ready(deadline).await.unwrap();
    let client = VeraClient::new(cluster.node(0).rpc_url());
    let genesis = administration::genesis_id(&client).await;
    let first = client.read_finalized_revision(1, &trusted).await.unwrap();
    assert_eq!(first.parent_hash.parse::<B256>().unwrap(), genesis);
    assert!(
        client
            .read_mldsa65_checkpoint(1, &trusted)
            .await
            .unwrap()
            .1
            .is_none()
    );

    let ring = if !pruning && !hybrid_transport {
        Some(active_ring::create(&client, DEPLOYMENT, genesis, &trusted).await)
    } else {
        None
    };

    let mut validators = Vec::new();
    let relayer = BlsSigner::new(19u64.into(), DEPLOYMENT).unwrap();
    let mut rng = StdRng::from_seed([4; 32]);
    for (index, identity) in keys.participants().iter().enumerate() {
        let sequence = index as u64;
        let identity: [u8; 32] = identity.as_ref().try_into().unwrap();
        let address = Address::from_slice(&keccak256(identity)[12..]);
        let key = SigningKey::from_seed(&[(index + 1) as u8; 32]);
        let enrollment = ValidatorKeyEnrollment::sign(
            &genesis.0,
            sequence,
            address.into(),
            identity,
            sequence,
            &key,
            &mut rng,
        )
        .unwrap();
        let signed = administration::approve(
            &client,
            AdministrativeCommand::EnrollMldsa65ValidatorKey(enrollment.encode()),
            sequence,
        )
        .await;
        let submitted = client
            .native_apply_administration(&relayer, &signed)
            .await
            .unwrap();
        let proof = receipt::wait_for_proof(&client, submitted.transaction_hash, &trusted).await;
        assert!(
            proof
                .verify(submitted.transaction_hash, &trusted)
                .unwrap()
                .success()
        );
        validators.push(ValidatorKey {
            identity,
            public_key: key.public_key(),
        });
    }
    let mut transport_validators = Vec::new();
    if hybrid_transport {
        for (index, identity) in keys.participants().iter().enumerate() {
            let sequence = (VALIDATORS + index) as u64;
            let identity: [u8; 32] = identity.as_ref().try_into().unwrap();
            let seed = [index as u8 + 31; 32];
            let key = SigningKey::from_seed(&seed);
            let address = Address::from_slice(&keccak256(identity)[12..]);
            let enrollment = ValidatorKeyEnrollment::sign_transport(
                &genesis.0,
                sequence,
                address.into(),
                identity,
                index as u64,
                &key,
                &mut rng,
            )
            .unwrap();
            let signed = administration::approve(
                &client,
                AdministrativeCommand::EnrollMldsa65TransportKey(enrollment.encode()),
                sequence,
            )
            .await;
            assert!(
                client
                    .native_apply_administration(&relayer, &signed)
                    .await
                    .unwrap()
                    .success
            );
            transport_validators.push(ValidatorKey {
                identity,
                public_key: key.public_key(),
            });
            stage_transport_seed(&cluster.node(index).data_dir, &key.public_key(), &seed);
        }
    }
    let activation_sequence = (VALIDATORS + transport_validators.len()) as u64;
    let successor_enrollment_sequence = activation_sequence + 1 + u64::from(hybrid_transport);
    cluster
        .observe(Duration::from_millis(100))
        .wait_for_height(epoch_length - 1, deadline)
        .await
        .unwrap();

    let (submitted, published) = tokio::time::timeout(deadline, async {
        loop {
            let record = client
                .read_current_record(
                    ModuleId::Vera,
                    STATE_KEY,
                    epoch_length - 1,
                    &trusted,
                    RECORD_PROOF_BYTES,
                )
                .await
                .unwrap();
            // The last block of epoch E freezes the roster for E + 3.
            let epoch = (record.revision.height + 1) / epoch_length + 2;
            let published = PublishedCheckpoint {
                genesis_id: genesis.0,
                epoch,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                validators: validators.clone(),
            };
            let request = administration::approve(
                &client,
                AdministrativeCommand::PublishMldsa65Checkpoint {
                    epoch,
                    checkpoint_digest: published.publication_digest().unwrap(),
                },
                activation_sequence,
            )
            .await;
            match client.native_apply_administration(&relayer, &request).await {
                Ok(receipt) => break (receipt, published),
                Err(ClientError::Refused { refusal, .. })
                    if refusal.message().contains("newest frozen roster") => {}
                Err(error) => panic!("publishing checkpoint failed: {error}"),
            }
        }
    })
    .await
    .expect("publish within an epoch");
    let proof = receipt::wait_for_proof(&client, submitted.transaction_hash, &trusted).await;
    assert!(
        proof
            .verify(submitted.transaction_hash, &trusted)
            .unwrap()
            .success()
    );

    let transport_commitment = if hybrid_transport {
        let transport_directory = PublishedCheckpoint {
            genesis_id: genesis.0,
            epoch: published.epoch,
            scheme: vera_domain::CommitteeScheme::MlDsa65,
            validators: transport_validators,
        };
        let digest = transport_directory.transport_publication_digest().unwrap();
        let signed = administration::approve(
            &client,
            AdministrativeCommand::PublishMldsa65TransportCheckpoint {
                epoch: published.epoch,
                checkpoint_digest: digest,
            },
            activation_sequence + 1,
        )
        .await;
        assert!(
            client
                .native_apply_administration(&relayer, &signed)
                .await
                .unwrap()
                .success
        );
        Some(B256::from(digest))
    } else {
        None
    };
    let transport_pin_paths: Vec<_> = (0..VALIDATORS)
        .map(|index| {
            cluster
                .node(index)
                .data_dir
                .join("transport-activation.json")
        })
        .collect();
    let write_transport_pin =
        |index: usize, through_epoch, capture_only, archive_url: Option<String>| {
            let commitment = transport_commitment.expect("hybrid test has a transport pin");
            fs::write(
            &transport_pin_paths[index],
            serde_json::to_vec(&serde_json::json!({
                "activation_epoch": published.epoch, "through_epoch": through_epoch,
                "commitment": commitment, "capture_only": capture_only, "archive_url": archive_url,
            })).unwrap(),
        ).unwrap();
        };
    let pinned = Mldsa65Checkpoint {
        genesis: BlockId(genesis),
        epoch: published.epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: keys
            .participants()
            .iter()
            .cloned()
            .zip(published.validators.iter().map(|key| key.public_key))
            .collect(),
    }
    .commitment();
    let boundary = published.epoch * epoch_length - 1;
    let successor_epoch = published.epoch + 1;
    let successor_boundary = successor_epoch * epoch_length - 1;
    let mut successor = PublishedCheckpoint {
        genesis_id: genesis.0,
        epoch: successor_epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: Vec::new(),
    };
    for (index, identity) in keys.participants().iter().enumerate() {
        let sequence = successor_enrollment_sequence + index as u64;
        let identity: [u8; 32] = identity.as_ref().try_into().unwrap();
        let address = Address::from_slice(&keccak256(identity)[12..]);
        let seed = [(VALIDATORS + index + 1) as u8; 32];
        let key = SigningKey::from_seed(&seed);
        let enrollment = ValidatorKeyEnrollment::sign(
            &genesis.0,
            sequence,
            address.into(),
            identity,
            index as u64,
            &key,
            &mut rng,
        )
        .unwrap();
        let signed = administration::approve(
            &client,
            AdministrativeCommand::EnrollMldsa65ValidatorKey(enrollment.encode()),
            sequence,
        )
        .await;
        let submitted = client
            .native_apply_administration(&relayer, &signed)
            .await
            .unwrap();
        let proof = receipt::wait_for_proof(&client, submitted.transaction_hash, &trusted).await;
        assert!(
            proof
                .verify(submitted.transaction_hash, &trusted)
                .unwrap()
                .success()
        );
        successor.validators.push(ValidatorKey {
            identity,
            public_key: key.public_key(),
        });
    }

    let mut transport_successor = PublishedCheckpoint {
        genesis_id: genesis.0,
        epoch: successor_epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: Vec::new(),
    };
    if hybrid_transport {
        for (index, identity) in keys.participants().iter().enumerate() {
            let sequence = successor_enrollment_sequence + (VALIDATORS + index) as u64;
            let identity: [u8; 32] = identity.as_ref().try_into().unwrap();
            let seed = [index as u8 + 41; 32];
            let key = SigningKey::from_seed(&seed);
            let address = Address::from_slice(&keccak256(identity)[12..]);
            let enrollment = ValidatorKeyEnrollment::sign_transport(
                &genesis.0,
                sequence,
                address.into(),
                identity,
                index as u64,
                &key,
                &mut rng,
            )
            .unwrap();
            let signed = administration::approve(
                &client,
                AdministrativeCommand::EnrollMldsa65TransportKey(enrollment.encode()),
                sequence,
            )
            .await;
            assert!(
                client
                    .native_apply_administration(&relayer, &signed)
                    .await
                    .unwrap()
                    .success
            );
            transport_successor.validators.push(ValidatorKey {
                identity,
                public_key: key.public_key(),
            });
            if !matches!(recovery, TransportRecovery::LateSeed) || index != VALIDATORS - 1 {
                stage_transport_seed(&cluster.node(index).data_dir, &key.public_key(), &seed);
            }
        }
    }
    let successor_publish_sequence =
        successor_enrollment_sequence + (VALIDATORS + transport_successor.validators.len()) as u64;
    let pin =
        serde_json::to_vec(&serde_json::json!({ "epoch": published.epoch, "scheme": "ml-dsa-65", "commitment": pinned }))
            .unwrap();
    for index in 0..VALIDATORS {
        let directory = &cluster.node(index).data_dir;
        std::fs::write(directory.join("mldsa65-activation.json"), &pin).unwrap();
        let voters = directory.join("mldsa65-voters");
        std::fs::create_dir(&voters).unwrap();
        for (key, seed) in [
            (&published.validators[index].public_key, (index + 1) as u8),
            (
                &successor.validators[index].public_key,
                (VALIDATORS + index + 1) as u8,
            ),
        ] {
            let key_id = hex::encode(Sha256::hash(&[key]).0);
            vera_cli::write_private(voters.join(format!("{key_id}.seed")), &[seed; 32]).unwrap();
        }
    }
    if hybrid_transport {
        for index in 0..VALIDATORS {
            let archive_url = (missed_transport_boundaries > 0 && index == VALIDATORS - 1)
                .then(|| cluster.node(1).rpc_url());
            write_transport_pin(index, None, false, archive_url);
        }
    }
    // No peer has archived activation evidence yet. Stop the quorum before
    // restarting so every member loads its pin before the activation boundary.
    for index in 0..VALIDATORS {
        cluster.kill_node(index);
    }
    for index in 0..VALIDATORS {
        cluster.restart_node(index).unwrap();
    }
    cluster
        .wait_ready(vera_e2e::quorum_restart_deadline())
        .await
        .unwrap();
    let successor_roster_frozen_at = boundary - epoch_length;
    cluster
        .observe(Duration::from_millis(50))
        .wait_for_height(successor_roster_frozen_at, deadline)
        .await
        .unwrap();
    let signed = administration::approve(
        &client,
        AdministrativeCommand::PublishMldsa65Successor {
            epoch: successor_epoch,
            checkpoint_digest: successor.publication_digest().unwrap(),
        },
        successor_publish_sequence,
    )
    .await;
    let submitted = client
        .native_apply_administration(&relayer, &signed)
        .await
        .unwrap();
    let proof = receipt::wait_for_proof(&client, submitted.transaction_hash, &trusted).await;
    assert!(
        proof
            .verify(submitted.transaction_hash, &trusted)
            .unwrap()
            .success()
    );

    if hybrid_transport {
        let signed = administration::approve(
            &client,
            AdministrativeCommand::PublishMldsa65TransportSuccessor {
                epoch: successor_epoch,
                checkpoint_digest: transport_successor.transport_publication_digest().unwrap(),
            },
            successor_publish_sequence + 1,
        )
        .await;
        assert!(
            client
                .native_apply_administration(&relayer, &signed)
                .await
                .unwrap()
                .success
        );
    }

    cluster
        .observe(Duration::from_millis(50))
        .wait_for_height(boundary + 2, deadline)
        .await
        .expect("finalize two blocks after the activation boundary");

    let anchor = Mldsa65ScheduleAnchor {
        genesis: BlockId(genesis),
        epoch_length: std::num::NonZeroU64::new(epoch_length).unwrap(),
        historical_key: trusted,
        activation_commitment: pinned,
    };
    let node_index = VALIDATORS - 1;
    let evidence_dir = cluster.node(node_index).data_dir.join("committee-evidence");
    let schedule = Mldsa65EvidenceStore::new(&evidence_dir)
        .restore(&anchor, published.epoch)
        .expect("restore evidence installed by the live daemon");
    assert_eq!(schedule.activation_epoch(), published.epoch);
    let proof: vera_permission::RecordResponse =
        serde_json::from_slice(&std::fs::read(evidence_dir.join("activation.json")).unwrap())
            .unwrap();
    assert_eq!(proof.revision.height, boundary);
    assert_eq!(proof.revision.epoch, published.epoch - 1);

    let validator = VeraClient::new(cluster.node(node_index).rpc_url());
    let first_mldsa = finalized_with_trust(&validator, boundary + 1, &schedule)
        .await
        .expect("verify an actual ML-DSA certificate against the authenticated directory");
    assert_eq!(first_mldsa.epoch, published.epoch);
    let ring_reader = if let Some(expected) = &ring {
        let reader = active_ring::RingReader::open(&anchor, &pin, published.epoch, &evidence_dir);
        active_ring::check(
            &validator,
            expected,
            boundary + 1,
            &reader.trust,
            "ring-activation",
            node_index,
        )
        .await;
        Some(reader)
    } else {
        None
    };
    assert!(
        validator
            .read_finalized_revision(boundary + 1, &trusted)
            .await
            .is_err()
    );
    validator
        .read_finalized_revision(boundary, &trusted)
        .await
        .unwrap();

    if hybrid_transport {
        for index in 0..VALIDATORS {
            assert!(
                cluster
                    .node(index)
                    .data_dir
                    .join("transport-evidence/activation.json")
                    .is_file()
            );
        }
    }
    let consumer_home = tempfile::tempdir().unwrap();
    let consumer_evidence = consumer_home.path().join("certificates");
    let rpc_url = cluster.node(node_index).rpc_url();
    let consumer = live_acp_consumer(&rpc_url, &consumer_evidence, &anchor, published.epoch).await;
    consumer
        .wait_for_height(boundary + 1, deadline)
        .await
        .expect("the consumer verifies the activation epoch");
    assert!(consumer_evidence.join("activation.json").is_file());
    assert!(
        !consumer_evidence
            .join(format!("epoch-{successor_epoch:020}.json"))
            .exists(),
        "the running consumer must start with only the activation committee",
    );

    let gents_probe = if let Some(binary) = std::env::var_os("GENTS_VERA_ROTATION_TEST_BINARY") {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("deployment.json"),
            serde_json::to_vec(&serde_json::json!({
                "rpc_url": rpc_url,
                "successor_epoch": successor_epoch,
                "classical_target": ACP_ADDRESS.0.0,
                "classical_calldata": IAcp::createPolicyCall {
                    policy: "name: rejectedWorker\nresources:\n  - name: file\n".as_bytes().to_vec().into(),
                    marshalType: 1,
                    nonce: Default::default(),
                }.abi_encode(),
                "trust": {
                    "chain_id": DEPLOYMENT,
                    "consensus_key": hex::encode(commonware_codec::Encode::encode(&trusted)),
                    "finality_transition": {
                        "genesis_id": genesis.0,
                        "checkpoint": {
                            "activation_commitment": pinned.0,
                            "activation_epoch": published.epoch,
                            "epoch_length": epoch_length,
                            "required_through": published.epoch,
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let mut child = tokio::process::Command::new(binary)
            .env("GENTS_VERA_ROTATION_FIXTURE", directory.path())
            .env("RUST_MIN_STACK", "16777216")
            .args([
                "local::document_acp::external_vera::tests::live_finality::external_homes_follow_finality_rotation_and_reopen",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        tokio::time::timeout(deadline, async {
            while !directory.path().join("ready").is_file() {
                assert_eq!(
                    child.try_wait().unwrap(),
                    None,
                    "Gents probe exited before reaching activation"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("Gents homes verify the activation epoch");
        let enrollment = fs::read(directory.path().join("ready")).unwrap();
        let requested: CommandKeyChange = borsh::from_slice(&enrollment).unwrap();
        assert_eq!(requested.expected_generation, 0);
        let apply = async |command, minimum| {
            let state = validator
                .read_administration_with_trust(minimum, consumer.proof_client())
                .await
                .unwrap()
                .value
                .unwrap();
            assert_eq!(state.policy, administration::operators());
            let signed = administration::approve(&validator, command, state.sequence).await;
            assert_eq!(signed.request.genesis_id, genesis.0);
            let submitted = validator
                .native_apply_administration(&relayer, &signed)
                .await
                .unwrap();
            assert!(submitted.success);
            consumer
                .wait_for_height(submitted.block_number, deadline)
                .await
                .unwrap();
            let evidence = validator
                .read_receipt(submitted.transaction_hash, consumer.proof_client())
                .await
                .unwrap()
                .expect("authenticate the administration receipt");
            assert!(
                evidence
                    .verify_with_finality(submitted.transaction_hash, consumer.proof_client())
                    .unwrap()
                    .success()
            );
            submitted.block_number
        };
        let enrolled_at = apply(
            AdministrativeCommand::EnrollHybridCommandKey(enrollment),
            boundary + 1,
        )
        .await;
        let (_, binding) = validator
            .read_hybrid_command_key_with_trust(
                &requested.signer,
                enrolled_at,
                consumer.proof_client(),
            )
            .await
            .unwrap();
        let binding = binding.unwrap();
        assert_eq!(binding.generation, 1);
        assert_eq!(binding.public_key, requested.public_key);

        let classical = fs::read(directory.path().join("classical.bin")).unwrap();
        assert!(matches!(
            NativeRequest::decode_wire(&classical).unwrap(),
            NativeRequest::Bls(_)
        ));
        refused(
            &validator,
            &classical,
            "must use a hybrid command signature",
        )
        .await;
        let reader = fs::read(directory.path().join("reader-device.bin")).unwrap();
        let reader_admitted_at = apply(
            AdministrativeCommand::AddDevice(reader.try_into().unwrap()),
            enrolled_at,
        )
        .await;
        use tokio::io::AsyncWriteExt as _;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&reader_admitted_at.to_be_bytes())
            .await
            .unwrap();
        Some((directory, child))
    } else {
        None
    };

    if missed_transport_boundaries > 1 {
        fs::write(
            cluster
                .node(node_index)
                .data_dir
                .join("mldsa65-activation.json"),
            serde_json::to_vec(&serde_json::json!({
                "epoch": published.epoch,
                "scheme": "ml-dsa-65",
                "commitment": pinned,
                "archive": {
                    "url": cluster.node(1).rpc_url(),
                    "through_epoch": published.epoch,
                },
            }))
            .unwrap(),
        )
        .unwrap();
    }

    let restart_at = validator.block_number().await.unwrap();
    cluster.restart_node(node_index).unwrap();
    cluster.wait_ready(deadline).await.unwrap();
    let next = restart_at + 2;
    tokio::time::timeout(deadline, async {
        while validator.block_number().await.unwrap() < next {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the restarted validator must resume finalizing with ML-DSA");
    let after_restart = finalized_with_trust(&validator, next, &schedule)
        .await
        .expect("verify a revision applied after restart");
    assert_eq!(after_restart.epoch, published.epoch);
    finalized_with_trust(&validator, boundary + 1, &schedule)
        .await
        .expect("verify the first retained ML-DSA revision after reopening the archive");

    let minimum_recovered_height = if missed_transport_boundaries > 0 {
        assert!(
            next + 2 < successor_boundary,
            "pause before the rotation boundary"
        );
        let pid = cluster.node(node_index).process.id().unwrap();
        let restarting = matches!(recovery, TransportRecovery::Restart { .. });
        let paused_at = validator.block_number().await.unwrap();
        signal_validator(pid, "-STOP");
        let survivors: Vec<_> = (0..VALIDATORS)
            .filter(|index| *index != node_index)
            .map(|index| VeraClient::new(cluster.node(index).rpc_url()))
            .collect();
        let mut latest_at_pause = paused_at;
        if restarting {
            for survivor in &survivors {
                latest_at_pause = latest_at_pause.max(survivor.block_number().await.unwrap());
            }
        }
        let catch_up_epoch = if restarting {
            // A previous restart may finalize more blocks while its proofs are
            // being read. Measure the surviving network after the pause so the
            // next restart is three full epochs behind its recovery floor.
            (published.epoch + missed_transport_boundaries)
                .max(latest_at_pause / epoch_length + missed_transport_boundaries)
        } else {
            published.epoch + missed_transport_boundaries
        };
        let force_late_snapshot = matches!(
            recovery,
            TransportRecovery::Restart {
                prune_history: false
            }
        );
        let target_offset = if force_late_snapshot {
            epoch_length / 2 + 4
        } else {
            2
        };
        let mut target_height = catch_up_epoch * epoch_length + target_offset;
        let boundary_proof = cluster
            .node(node_index)
            .data_dir
            .join("transport-evidence")
            .join(format!("epoch-{catch_up_epoch:020}.json"));
        let peer = VeraClient::new(cluster.node(1).rpc_url());
        let archive_deadline = if past_execution_history {
            Duration::from_secs(1200)
        } else {
            deadline
        };
        let rotation = tokio::time::timeout(archive_deadline, async {
            loop {
                if peer
                    .fetch_archived_transport_evidence(catch_up_epoch)
                    .await
                    .unwrap()
                    .is_some()
                    && peer.block_number().await.unwrap() >= target_height
                    && (!past_execution_history
                        || peer
                            .node_status()
                            .await
                            .unwrap()
                            .history_floor
                            .is_some_and(|floor| floor > next + 1))
                {
                    // The epoch probe samples any two surviving validators, not
                    // just the archival RPC peer. Every survivor must have
                    // reached the chosen recovery floor before restarting.
                    let mut reached = true;
                    if restarting {
                        for survivor in &survivors {
                            reached &= survivor.block_number().await.unwrap() >= target_height;
                        }
                    }
                    if reached {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        let wrote_while_paused = boundary_proof.exists();
        if rotation.is_err() || wrote_while_paused {
            signal_validator(pid, "-CONT");
        }
        rotation.expect("other validators must cross the rotation boundary");
        assert!(!wrote_while_paused);
        if matches!(recovery, TransportRecovery::Restart { .. }) {
            use vera_client::validator_transport::{TransportAnchor, TransportEvidenceStore};
            let directory = &cluster.node(node_index).data_dir;
            let committee = peer
                .restore_mldsa65_from_archive(
                    &Mldsa65EvidenceStore::new(&evidence_dir),
                    &anchor,
                    published.epoch,
                    catch_up_epoch,
                )
                .await
                .unwrap();
            let transport = peer
                .restore_transport_from_archive(
                    &TransportEvidenceStore::new(directory.join("transport-evidence")),
                    &TransportAnchor {
                        genesis: BlockId(genesis),
                        epoch_length: anchor.epoch_length,
                        activation_epoch: published.epoch,
                        commitment: transport_commitment.unwrap(),
                    },
                    catch_up_epoch,
                    std::sync::Arc::new(committee),
                )
                .await
                .unwrap();
            assert_eq!(transport.epoch(), catch_up_epoch);
            if force_late_snapshot {
                // Advance to the next ceremony after staging evidence for the
                // selected recovery epoch. The restarted process must follow
                // the newer authenticated committee while discovering its
                // snapshot floor; opening its old completed-sync marker would
                // strand it without a fresh snapshot.
                let newer_epoch = catch_up_epoch + 1;
                target_height = newer_epoch * epoch_length + target_offset;
                tokio::time::timeout(deadline, async {
                    loop {
                        let mut reached = true;
                        for survivor in &survivors {
                            reached &= survivor.block_number().await.unwrap() >= target_height;
                        }
                        if reached {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .expect(
                    "all survivors must finalize in a committee the backup has not verified yet",
                );
                assert!(
                    !evidence_dir
                        .join(format!("epoch-{newer_epoch:020}.json"))
                        .exists()
                );
            }
            // Hold finality in the late phase during discovery. Otherwise the
            // survivors can enter the next epoch before the probe runs. Nodes
            // 0 and 1 still serve the probe, committee archive and snapshot.
            let paused_peer = force_late_snapshot.then(|| {
                let peer_pid = cluster.node(2).process.id().unwrap();
                signal_validator(peer_pid, "-STOP");
                peer_pid
            });
            cluster.restart_node(node_index).unwrap();
            if let Some(peer_pid) = paused_peer {
                let imported = tokio::time::timeout(deadline, async {
                    loop {
                        if validator.node_status().await.is_ok_and(|status| {
                            status
                                .snapshot_revision
                                .is_some_and(|height| height >= target_height)
                        }) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await;
                signal_validator(peer_pid, "-CONT");
                imported.expect("the restarting validator must import the late snapshot");
            }
            cluster.wait_ready(deadline).await.unwrap();
            assert_ne!(cluster.node(node_index).process.id(), Some(pid));

            let snapshot = validator
                .node_status()
                .await
                .unwrap()
                .snapshot_revision
                .expect("recovery must import an authenticated snapshot");
            let expected_epoch = target_height / epoch_length;
            let first_expected_height = expected_epoch * epoch_length;
            eprintln!(
                "snapshot_rejoin_floor paused_height={paused_at} observed_height={latest_at_pause} \
                 target_height={target_height} snapshot_height={snapshot}"
            );
            assert!(
                snapshot >= first_expected_height,
                "imported snapshot at {snapshot}; expected epoch {expected_epoch} or later \
                 (height {first_expected_height})"
            );
            let resume_at = full_voter_height(snapshot, anchor.epoch_length);
            if force_late_snapshot {
                assert!(
                    resume_at.is_some(),
                    "expected a late snapshot at {snapshot}"
                );
            }
            if let Some(height) = resume_at {
                validator
                    .wait_for_finalized_height(height, deadline)
                    .await
                    .expect("the rejoining validator must enter its first full epoch");
            }
        } else {
            signal_validator(pid, "-CONT");
            if matches!(recovery, TransportRecovery::LateSeed) {
                tokio::time::timeout(deadline, async {
                    while !boundary_proof.is_file() {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .expect("archive the approved transport directory without its local seed");
                assert!(validator.block_number().await.unwrap() <= successor_boundary);
                stage_transport_seed(
                    &cluster.node(node_index).data_dir,
                    &transport_successor.validators[node_index].public_key,
                    &[node_index as u8 + 41; 32],
                );
            }
            // The first directory it missed reaches the paused validator
            // only through the archive: its peers dropped its old transport
            // key at that boundary. A later one may also arrive with the
            // finalized boundary block once it reaches its peers again.
            let path = cluster.node(node_index).log_dir.join("stdout.log");
            let logged = |message: &str, epoch: u64| {
                let field = format!("epoch={epoch}");
                fs::read_to_string(&path).unwrap().lines().any(|line| {
                    line.contains(message) && line.split_whitespace().any(|word| word == field)
                })
            };
            tokio::time::timeout(deadline, async {
                while !(logged(
                    "recovered validator transport credentials from archive",
                    published.epoch + 1,
                ) && logged(
                    "installed certified hybrid validator transport credentials",
                    catch_up_epoch,
                )) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the same process must recover transport through the archive");
            assert_eq!(cluster.node(node_index).process.id(), Some(pid));
        }
        assert!(boundary_proof.is_file());
        peer.block_number().await.unwrap() + 3
    } else {
        successor_boundary + 2
    };

    // A four-member deployment needs three signatures. With another validator
    // stopped, the restarted validator is required for the successor quorum.
    cluster.kill_node(0);
    let minimum_recovered_height =
        minimum_recovered_height.max(validator.block_number().await.unwrap() + 3);
    let rotated_height = successor_boundary + 2;
    tokio::time::timeout(deadline, async {
        while validator.block_number().await.unwrap() < minimum_recovered_height {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the restarted validator must help form the successor quorum");

    if missed_transport_boundaries > 0 {
        // Votes the stopped validator sent before it was killed can still
        // complete certificates above any height read after the kill, and a
        // certificate holds the first quorum of votes. The first certificate
        // without the stopped validator was formed by the three that remain.
        let recovered = &keys.participants()[node_index];
        let stopped = &keys.participants()[0];
        let mut height = minimum_recovered_height;
        let signed = tokio::time::timeout(deadline, async {
            loop {
                while validator.block_number().await.unwrap() < height {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let schedule = Mldsa65EvidenceStore::new(&evidence_dir)
                    .restore_for_startup(&anchor, published.epoch, height / epoch_length)
                    .unwrap()
                    .unwrap();
                let revision = finalized_with_trust(&validator, height, &schedule)
                    .await
                    .unwrap();
                let voters = verified_voters(&revision, &schedule);
                if !voters.contains(stopped) {
                    return voters.contains(recovered);
                }
                height += 1;
            }
        })
        .await
        .expect("a certificate formed without the stopped validator");
        assert!(signed, "the resumed validator must sign the certificate");
    }

    let consumer_state = consumer
        .wait_for_height(minimum_recovered_height, deadline)
        .await
        .expect("the same consumer follows the rotated committee after RPC restart");
    assert!(consumer_state.height >= minimum_recovered_height);
    if missed_transport_boundaries > 1 || matches!(recovery, TransportRecovery::LateSeed) {
        return;
    }
    assert_eq!(
        Mldsa65EvidenceStore::new(&consumer_evidence)
            .restore(&anchor, successor_epoch)
            .unwrap()
            .latest_epoch(),
        successor_epoch,
    );

    let restored = Mldsa65EvidenceStore::new(&evidence_dir)
        .restore(&anchor, successor_epoch)
        .unwrap();
    let old_committee = schedule.checkpoints().next().unwrap();
    let installed = restored.checkpoints().last().unwrap();
    assert_eq!(installed.epoch, successor_epoch);
    for ((new_identity, public_key), (old_identity, old_key)) in
        installed.validators.iter().zip(&old_committee.validators)
    {
        assert_eq!(new_identity, old_identity);
        assert_ne!(public_key, old_key);
    }
    let rotated = finalized_with_trust(&validator, rotated_height, &restored)
        .await
        .expect("verify finality certified by the rotated committee");
    assert_eq!(rotated.epoch, successor_epoch);
    if let Some(expected) = &ring {
        let reader = ring_reader.as_ref().unwrap();
        reader.stage(&evidence_dir, successor_epoch);
        active_ring::check(
            &validator,
            expected,
            minimum_recovered_height,
            &reader.trust,
            "ring-rotation",
            node_index,
        )
        .await;
    }
    let previous_keys = Mldsa65Checkpoint {
        epoch: successor_epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        genesis: old_committee.genesis,
        validators: old_committee.validators.clone(),
    };
    let previous_keys = Mldsa65EpochTrust::new(previous_keys.commitment(), previous_keys).unwrap();
    assert!(
        finalized_with_trust(&validator, rotated_height, &previous_keys)
            .await
            .is_err()
    );
    finalized_with_trust(&validator, boundary + 1, &restored)
        .await
        .expect("the successor policy still authenticates the prior era");

    let after = validator.block_number().await.unwrap();
    let calldata = IAcp::createPolicyCall {
        policy: b"name: rotated
resources:
  - name: file
"
        .as_slice()
        .into(),
        marshalType: 1,
        nonce: Default::default(),
    }
    .abi_encode();
    let request = relayer
        .sign_native_tx(ACP_ADDRESS, calldata.into())
        .unwrap();
    let id = validator.send_native_tx(&request).await.unwrap();
    let certified = tokio::time::timeout(deadline, async {
        loop {
            if let Some(receipt) = validator
                .read_receipt_after(id, after, &restored)
                .await
                .unwrap()
            {
                return receipt;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the rotated committee must finalize the policy write");
    assert_eq!(certified.revision.epoch, successor_epoch);
    assert!(
        certified
            .verify_with_finality(id, &restored)
            .unwrap()
            .success()
    );
    assert!(certified.verify_with_finality(id, &previous_keys).is_err());

    assert!(
        certified
            .verify_with_finality(id, consumer.proof_client())
            .expect("the live ACP verifier authenticates the rotated receipt")
            .success()
    );

    if let Some((_directory, mut child)) = gents_probe {
        let status = tokio::time::timeout(deadline, child.wait())
            .await
            .expect("Gents homes follow the rotated committee and reopen")
            .unwrap();
        assert!(status.success(), "Gents probe failed: {status}");
    }

    let continued_epoch = successor_epoch + 1;
    let continued_height = continued_epoch * epoch_length + 1;
    tokio::time::timeout(deadline, async {
        while validator.block_number().await.unwrap() < continued_height {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the unchanged committee must keep finalizing without a new approval");
    consumer
        .wait_for_height(continued_height, deadline)
        .await
        .expect("the consumer authenticates the unchanged successor");
    drop(consumer);
    let reopened = live_acp_consumer(&rpc_url, &consumer_evidence, &anchor, published.epoch).await;
    reopened
        .wait_for_height(continued_height, deadline)
        .await
        .expect("a restarted consumer restores the rotated schedule from disk");
    let followed = followed_acp_consumer(&rpc_url, &anchor, published.epoch).await;
    followed
        .wait_for_height(continued_height, deadline)
        .await
        .expect("a schedule kept in memory follows the rotation from the activation");

    let extended = Mldsa65EvidenceStore::new(&evidence_dir)
        .restore(&anchor, continued_epoch)
        .unwrap();
    assert_eq!(
        extended.checkpoint_at(continued_epoch).unwrap().validators,
        installed.validators,
    );
    let proof: vera_permission::RecordResponse = serde_json::from_slice(
        &std::fs::read(evidence_dir.join(format!("epoch-{continued_epoch:020}.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(proof.revision.height, continued_epoch * epoch_length - 1);
    assert_eq!(proof.record.value.as_ref().unwrap().len(), 32);
    assert_eq!(
        finalized_with_trust(&validator, continued_height, &extended)
            .await
            .unwrap()
            .epoch,
        continued_epoch,
    );
    let archive_test = tempfile::tempdir().unwrap();
    let store = Mldsa65EvidenceStore::new(archive_test.path());
    let wrong_anchor = Mldsa65ScheduleAnchor {
        activation_commitment: B256::ZERO,
        ..anchor
    };
    assert!(
        validator
            .restore_mldsa65_from_archive(&store, &wrong_anchor, published.epoch, continued_epoch)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_dir(archive_test.path()).unwrap().count(), 0);
    assert!(matches!(
        validator.restore_mldsa65_from_archive(&store, &anchor, published.epoch, continued_epoch + 3).await,
        Err(Mldsa65EvidenceError::MissingArchivedEpoch(epoch)) if epoch > continued_epoch
    ));
    let isolated = VeraClient::new("http://127.0.0.1:0");
    let locally_restored = isolated
        .restore_mldsa65_from_archive(&store, &anchor, published.epoch, continued_epoch)
        .await
        .unwrap();
    assert_eq!(
        locally_restored
            .checkpoint_at(continued_epoch)
            .unwrap()
            .commitment(),
        extended
            .checkpoint_at(continued_epoch)
            .unwrap()
            .commitment(),
    );

    // Bootstrap a validator from empty databases. Its activation pin is
    // provisioned separately from the RPC endpoint that serves the proofs.
    if pruning {
        for index in 1..VALIDATORS {
            let log =
                std::fs::read_to_string(cluster.node(index).log_dir.join("stdout.log")).unwrap();
            assert!(log.matches("pruned state journals").count() > 10);
        }
    }
    if let Some(commitment) = transport_commitment {
        use vera_client::validator_transport::{TransportAnchor, TransportEvidenceStore};
        let transport_anchor = TransportAnchor {
            genesis: BlockId(genesis),
            epoch_length: anchor.epoch_length,
            activation_epoch: published.epoch,
            commitment,
        };
        let transport_store = TransportEvidenceStore::new(
            cluster.node(node_index).data_dir.join("transport-evidence"),
        );
        let archived = transport_store
            .archived_evidence(&transport_anchor, continued_epoch)
            .unwrap()
            .unwrap();
        assert_eq!(archived.revision.epoch, continued_epoch - 1);
        assert_eq!(archived.revision.height, continued_epoch * epoch_length - 1);
        let recovered = transport_store
            .restore(&transport_anchor, continued_epoch, &extended)
            .unwrap();
        assert_eq!(recovered.epoch(), continued_epoch);
        assert_eq!(
            recovered
                .identities()
                .iter()
                .map(|(_, key)| *key)
                .collect::<Vec<_>>(),
            transport_successor
                .validators
                .iter()
                .map(|member| member.public_key)
                .collect::<Vec<_>>(),
        );
    }
    let joining = cluster.node(0).data_dir.clone();
    let retired = joining.join("before-snapshot");
    std::fs::create_dir(&retired).unwrap();
    for name in ["history", "commonware", "committee-evidence"] {
        std::fs::rename(joining.join(name), retired.join(name)).unwrap();
    }
    if hybrid_transport {
        fs::rename(
            joining.join("transport-evidence"),
            retired.join("transport-evidence"),
        )
        .unwrap();
        write_transport_pin(
            0,
            Some(continued_epoch),
            false,
            Some(cluster.node(node_index).rpc_url()),
        );
    }
    let config_file = joining.join("config.toml");
    let mut config = std::fs::read_to_string(&config_file).unwrap();
    config.push_str("\n[snapshot]\n");
    std::fs::write(&config_file, config).unwrap();
    std::fs::write(
        joining.join("mldsa65-activation.json"),
        serde_json::to_vec(&serde_json::json!({
            "epoch": published.epoch,
            "scheme": "ml-dsa-65",
            "commitment": pinned,
            "archive": {
                "url": cluster.node(node_index).rpc_url(),
                // Start one committee behind the live snapshot.
                "through_epoch": successor_epoch,
            },
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(!joining.join("committee-evidence").exists());

    cluster.restart_node(0).unwrap();
    if let Err(error) = cluster.wait_ready(deadline).await {
        if let Some(unavailable) = error.unavailable_nodes() {
            let evidence = joining
                .join("committee-evidence")
                .join(format!("epoch-{continued_epoch:020}.json"));
            if unavailable.contains(&0) {
                // Several clusters share the CI log root. Only mark this failed join.
                let _ = fs::write(cluster.node(0).log_dir.join("snapshot-timeout"), []);
            }
            for &index in unavailable {
                eprintln!(
                    "snapshot readiness timeout member={index} running={} joining_evidence={}",
                    cluster.node_mut(index).process.is_running(),
                    evidence.is_file()
                );
            }
        }
        panic!("snapshot restart failed: {error}");
    }
    let joined = VeraClient::new(cluster.node(0).rpc_url());
    let imported = joined
        .node_status()
        .await
        .unwrap()
        .snapshot_revision
        .expect("the fresh validator must use the snapshot path");
    assert!(imported >= continued_height, "snapshot height {imported}");
    if hybrid_transport {
        let path = joining
            .join("transport-evidence")
            .join(format!("epoch-{continued_epoch:020}.json"));
        assert!(path.is_file());
    }
    let store = Mldsa65EvidenceStore::new(joining.join("committee-evidence"));
    let imported_epoch = imported / epoch_length;
    let imported_trust = store.restore(&anchor, imported_epoch).unwrap();
    let applied = finalized_with_trust(&joined, imported, &imported_trust)
        .await
        .expect("verify the imported snapshot revision under ML-DSA");
    assert_eq!(applied.epoch, imported_epoch);
    assert!(!joined.get_policy_ids().await.unwrap().is_empty());

    let mut next = imported;
    let progress = tokio::time::timeout(deadline, async {
        let resume_at = full_voter_height(imported, anchor.epoch_length);
        if resume_at.is_some() || !matches!(recovery, TransportRecovery::Steady) {
            let live = validator.block_number().await.unwrap().max(imported) + 1;
            next = live.max(resume_at.unwrap_or_default());
            joined
                .wait_for_finalized_height(next, deadline)
                .await
                .unwrap();
        }
        cluster.kill_node(1);
        next = validator.block_number().await.unwrap().max(next) + 3;
        if ring.is_some() {
            next = next.max((continued_epoch + 1) * epoch_length + 1);
        }
        loop {
            joined
                .wait_for_finalized_height(next, deadline)
                .await
                .unwrap();
            let recovered = store.restore(&anchor, next / epoch_length).unwrap();
            let revision = finalized_with_trust(&joined, next, &recovered)
                .await
                .expect("verify the quorum reached with the cold validator");
            let voters = verified_voters(&revision, &recovered);
            if !voters.contains(&keys.participants()[1]) {
                assert!(
                    voters.contains(&keys.participants()[0]),
                    "cold validator did not sign"
                );
                break;
            }
            next += 1;
        }
    })
    .await;
    if progress.is_err() {
        let mut states = Vec::new();
        for index in 0..VALIDATORS {
            let client = VeraClient::new(cluster.node(index).rpc_url());
            let status = tokio::time::timeout(Duration::from_secs(2), client.node_status())
                .await
                .ok()
                .and_then(Result::ok);
            let height = status.as_ref().and_then(|s| s.finalized_height);
            states.push((
                index,
                height.unwrap_or_default(),
                height,
                status.as_ref().map_or(0, |s| s.finalized_count),
                status.is_some(),
            ));
        }
        panic!("timeout waiting for height {next} (node states: {states:?})");
    }
    if let Some(expected) = &ring {
        active_ring::check_snapshot(&joined, expected, next, &extended, &store, &anchor).await;
    }
    #[cfg(feature = "sealed-bulletin")]
    {
        use vera_client::{
            BULLETIN_ADDRESS,
            bulletin::sealed::{
                DeviceEncryptionKey, Publication, SealedPost, encode_enable_namespace,
                encode_publish, encode_set_reader,
            },
        };
        use vera_modules::bulletin::{abi::IBulletin, keys};

        cluster.restart_node(1).unwrap();
        cluster.wait_ready(deadline).await.unwrap();

        let namespace = "bulletin/verified-pq";
        let device_key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let device = device_key.verifying_key().to_bytes();
        let key = DeviceEncryptionKey::from_seed(&[9; 32]);
        let (_, administration) = at_head(&joined, &store, &anchor, async |current, trust| {
            joined.read_administration_with_trust(current, trust).await
        })
        .await;
        let sequence = administration.value.unwrap().sequence;
        // Block one may still be below the joining node's history floor.
        let add_device = administration::approve_for_genesis(
            genesis,
            AdministrativeCommand::AddDevice(device),
            sequence,
        );
        assert!(
            joined
                .native_apply_administration(&relayer, &add_device)
                .await
                .unwrap()
                .success
        );
        let submit_bulletin = async |calldata: Vec<u8>| {
            let sequence = joined.get_native_nonce(publisher.did()).await.unwrap();
            let mut rng = StdRng::seed_from_u64(sequence);
            let wire = publisher
                .sign_hybrid_native_tx_with_sequence(
                    BULLETIN_ADDRESS,
                    calldata.into(),
                    sequence,
                    &HybridSigningContext {
                        genesis_id: genesis.0,
                        generation: 1,
                    },
                    &publisher_key,
                    &mut rng,
                )
                .unwrap();
            let id = joined.send_native_tx(&wire).await.unwrap();
            assert!(
                joined
                    .wait_for_receipt(id, Duration::from_millis(50), 120)
                    .await
                    .unwrap()
                    .success
            );
        };
        let (_, reader_key) = at_head(&joined, &store, &anchor, async |current, trust| {
            joined
                .prepare_sealed_reader_with_trust(
                    &device_key,
                    genesis.0,
                    namespace,
                    &key,
                    current,
                    trust,
                )
                .await
        })
        .await;
        for calldata in [
            IBulletin::registerNamespaceCall {
                namespace: namespace.into(),
            }
            .abi_encode(),
            encode_enable_namespace(namespace),
            encode_set_reader(namespace, device, Some(&reader_key)),
        ] {
            submit_bulletin(calldata).await;
        }

        let publication = || Publication {
            deployment_id: DEPLOYMENT,
            genesis_id: genesis.0,
            namespace,
            publisher: publisher.did(),
        };
        let plaintext = b"verified after cold recovery";
        let seal = async |current, trust: &_, plaintext: &[u8]| {
            joined
                .prepare_sealed_bulletin_post_with_trust(
                    publication(),
                    &[device],
                    current,
                    trust,
                    plaintext,
                )
                .await
        };
        let (_, envelope) = at_head(&joined, &store, &anchor, async |current, trust| {
            seal(current, trust, plaintext).await
        })
        .await;
        let (_, pending) = at_head(&joined, &store, &anchor, async |current, trust| {
            seal(current, trust, b"queued before reader revocation").await
        })
        .await;
        let id = keys::generate_post_id(namespace, &envelope.encode().unwrap());
        submit_bulletin(encode_publish(&envelope).unwrap()).await;
        let current = joined.block_number().await.unwrap();
        assert!(
            joined
                .read_sealed_bulletin_post(namespace, &id, current, &trusted)
                .await
                .is_err()
        );
        let (_, post) = at_head(&joined, &store, &anchor, async |current, trust| {
            joined
                .read_sealed_bulletin_post_with_trust(namespace, &id, current, trust)
                .await
        })
        .await;
        let revision = post.revision;
        let post = post.value.unwrap();
        assert_eq!(
            post.payload.as_slice(),
            envelope.encode().unwrap().as_slice()
        );
        for index in 1..VALIDATORS {
            let replica = VeraClient::new(cluster.node(index).rpc_url());
            let (_, replicated) = at_head(&replica, &store, &anchor, async |current, trust| {
                replica
                    .read_sealed_bulletin_post_with_trust(
                        namespace,
                        &id,
                        current.max(revision),
                        trust,
                    )
                    .await
            })
            .await;
            assert_eq!(
                replicated.value.unwrap().payload,
                post.payload,
                "replica {index}"
            );
        }
        assert!(
            !post
                .payload
                .windows(plaintext.len())
                .any(|bytes| bytes == plaintext)
        );
        let verified = SealedPost::decode(&post.payload).unwrap();
        assert_eq!(
            key.open(
                &verified,
                &verified.header.recipients[0],
                DEPLOYMENT,
                &genesis.0,
                namespace,
                publisher.did(),
            )
            .unwrap(),
            plaintext,
        );
        submit_bulletin(encode_set_reader(namespace, device, None)).await;
        let (revoked_at, ()) = at_head(
            &joined,
            &store,
            &anchor,
            async |current, trust| match seal(current, trust, plaintext).await {
                Err(vera_client::bulletin::sealed::SealedPostError::RecipientKeys) => Ok(()),
                other => Err(other.map(|_| "sealed for a revoked reader")),
            },
        )
        .await;

        let stale_id = keys::generate_post_id(namespace, &pending.encode().unwrap());
        let wire = relayer
            .sign_native_tx(BULLETIN_ADDRESS, encode_publish(&pending).unwrap().into())
            .unwrap();
        let submitted = joined.send_native_tx(&wire).await.unwrap();
        assert!(
            !joined
                .wait_for_receipt(submitted, Duration::from_millis(50), 120)
                .await
                .unwrap()
                .success
        );
        let (tip, refusal) = at_head(&joined, &store, &anchor, async |_, trust| {
            joined
                .read_receipt_after(submitted, revoked_at, trust)
                .await
                .map(|evidence| {
                    evidence
                        .expect("authenticate the rejection against the rotated committee")
                        .verify_with_finality(submitted, trust)
                        .unwrap()
                        .refusal
                        .as_ref()
                        .map(|refusal| (refusal.module, refusal.kind))
                })
        })
        .await;
        assert_eq!(
            refusal,
            Some((
                vera_domain::RefusingModule::Bulletin,
                vera_domain::RefusalKind::Unauthorized,
            ))
        );
        let (_, stale) = at_head(&joined, &store, &anchor, async |current, trust| {
            joined
                .read_sealed_bulletin_post_with_trust(namespace, &stale_id, current.max(tip), trust)
                .await
        })
        .await;
        assert!(stale.value.is_none());
    }
}

/// Run `read` at the head under the committees `store` holds through the
/// head's epoch, again at a new head while it fails. A read at or above the
/// head can select a revision of the next epoch, and proofs read one after
/// the other can select roots that a block finalized between them changed.
#[cfg(feature = "sealed-bulletin")]
async fn at_head<T, E: std::fmt::Debug>(
    client: &VeraClient,
    store: &vera_client::administration::Mldsa65EvidenceStore,
    anchor: &vera_client::administration::Mldsa65ScheduleAnchor,
    mut read: impl AsyncFnMut(u64, &vera_domain::Mldsa65TransitionTrust) -> Result<T, E>,
) -> (u64, T) {
    let deadline = tokio::time::Instant::now() + vera_e2e::readiness_deadline();
    loop {
        let current = client.block_number().await.unwrap();
        let failure = match store.restore(anchor, current / anchor.epoch_length) {
            Ok(trust) => match read(current, &trust).await {
                Ok(value) => return (current, value),
                Err(error) => format!("{error:?}"),
            },
            Err(error) => format!("{error:?}"),
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "read at the head at {current}: {failure}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn cold_validator_uses_certified_hybrid_transport() {
    use alloy_primitives::{Address, B256, keccak256};
    use std::sync::Arc;
    use vera_client::administration::Mldsa65EvidenceError;
    use vera_client::administration::{PublishedCheckpoint, ValidatorKey, ValidatorKeyEnrollment};
    use vera_client::validator_transport::{TransportAnchor, TransportEvidenceStore};
    use vera_domain::BlockId;
    use vera_e2e::cluster::GenesisBuilder;

    const DEPLOYMENT: u64 = 9120;
    const EPOCH_LENGTH: u64 = 64;
    const ACTIVATION: u64 = 3;
    let keys = KeySet::builder()
        .nodes(VALIDATORS)
        .seed(DEPLOYMENT)
        .build()
        .unwrap();
    let trusted = *keys.epoch_info().output.public().public();
    let builder = TestCluster::builder()
        .nodes(VALIDATORS)
        .chain_id(DEPLOYMENT)
        .seed(DEPLOYMENT)
        .genesis(
            GenesisBuilder::new()
                .operators(administration::operators())
                .blocks_per_epoch(EPOCH_LENGTH)
                .simplex(vera_domain::SimplexParameters {
                    term_length: 2,
                    optimistic_views: 1,
                    ..Default::default()
                }),
        );
    #[cfg(unix)]
    let builder = builder.inherit_rpc_listener(true);
    let mut cluster = builder.build().await.unwrap();
    let deadline = vera_e2e::readiness_deadline();
    cluster.wait_ready(deadline).await.unwrap();
    let client = VeraClient::new(cluster.node(0).rpc_url());
    let genesis = administration::genesis_id(&client).await;
    let operator = BlsSigner::new(19u64.into(), DEPLOYMENT).unwrap();
    let mut rng = StdRng::from_seed([17; 32]);
    let mut validators = Vec::new();
    for (index, identity) in keys.participants().iter().enumerate() {
        let identity: [u8; 32] = identity.as_ref().try_into().unwrap();
        let seed = [index as u8 + 31; 32];
        let key = SigningKey::from_seed(&seed);
        let address = Address::from_slice(&keccak256(identity)[12..]);
        let enrollment = ValidatorKeyEnrollment::sign_transport(
            &genesis.0,
            index as u64,
            address.into(),
            identity,
            index as u64,
            &key,
            &mut rng,
        )
        .unwrap();
        let signed = administration::approve(
            &client,
            AdministrativeCommand::EnrollMldsa65TransportKey(enrollment.encode()),
            index as u64,
        )
        .await;
        assert!(
            client
                .native_apply_administration(&operator, &signed)
                .await
                .unwrap()
                .success
        );
        validators.push(ValidatorKey {
            identity,
            public_key: key.public_key(),
        });
        stage_transport_seed(&cluster.node(index).data_dir, &key.public_key(), &seed);
    }
    let directory = PublishedCheckpoint {
        genesis_id: genesis.0,
        epoch: ACTIVATION,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators,
    };
    let digest = directory.transport_publication_digest().unwrap();
    cluster
        .observe(Duration::from_millis(50))
        .wait_for_height(EPOCH_LENGTH - 1, deadline)
        .await
        .unwrap();
    let signed = administration::approve(
        &client,
        AdministrativeCommand::PublishMldsa65TransportCheckpoint {
            epoch: ACTIVATION,
            checkpoint_digest: digest,
        },
        VALIDATORS as u64,
    )
    .await;
    assert!(
        client
            .native_apply_administration(&operator, &signed)
            .await
            .unwrap()
            .success
    );
    let pin = serde_json::json!({
        "activation_epoch": ACTIVATION,
        "through_epoch": ACTIVATION,
        "commitment": B256::from(digest),
    });
    let recorder = cluster.node(3).data_dir.clone();
    let mut capture = pin.clone();
    capture["capture_only"] = true.into();
    fs::write(
        recorder.join("transport-activation.json"),
        serde_json::to_vec(&capture).unwrap(),
    )
    .unwrap();
    cluster.restart_node(3).unwrap();
    cluster.wait_ready(deadline).await.unwrap();

    let configure = |home: &std::path::Path, archive_url: String| {
        let mut pin = pin.clone();
        pin["archive_url"] = archive_url.into();
        fs::write(
            home.join("transport-activation.json"),
            serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();
    };
    cluster
        .observe(Duration::from_millis(50))
        .wait_for_height(ACTIVATION * EPOCH_LENGTH + 1, deadline)
        .await
        .unwrap();
    assert!(recorder.join("transport-evidence/activation.json").exists());
    let archive_url = cluster.node(3).rpc_url();
    let previous = VeraClient::new(&archive_url);
    for index in 0..3 {
        cluster.kill_node(index);
        configure(&cluster.node(index).data_dir, archive_url.clone());
    }
    for index in 0..3 {
        cluster.restart_node(index).unwrap();
    }
    cluster
        .wait_ready(vera_e2e::quorum_restart_deadline())
        .await
        .unwrap();
    let upgraded = VeraClient::new(cluster.node(0).rpc_url());
    let before = previous.block_number().await.unwrap();
    // The classical validator is still reached during the activation epoch,
    // through the set of the epoch before it, and cut off once the next
    // epoch's set evicts that one.
    let evicted = (ACTIVATION + 1) * EPOCH_LENGTH;
    tokio::time::timeout(deadline, async {
        while upgraded.block_number().await.unwrap() < before.max(evicted) + 8 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let stale = previous.block_number().await.unwrap();
    assert!(
        stale < evicted + 8,
        "classical validator advanced past {evicted} to {stale} after its suite was evicted"
    );
    upgraded
        .read_finalized_revision(before + 8, &trusted)
        .await
        .unwrap();

    let authority = Arc::new(trusted);
    let anchor = TransportAnchor {
        genesis: BlockId(genesis),
        epoch_length: EPOCH_LENGTH.try_into().unwrap(),
        activation_epoch: ACTIVATION,
        commitment: B256::from(digest),
    };
    let test_dir = tempfile::tempdir().unwrap();
    let test_store = TransportEvidenceStore::new(test_dir.path());
    let bad_pin = TransportAnchor {
        commitment: B256::ZERO,
        ..anchor
    };
    assert!(
        upgraded
            .restore_transport_from_archive(&test_store, &bad_pin, ACTIVATION, authority.clone())
            .await
            .is_err()
    );
    assert_eq!(fs::read_dir(test_dir.path()).unwrap().count(), 0);
    let unreached = upgraded.block_number().await.unwrap() / EPOCH_LENGTH + 1;
    assert!(matches!(
        upgraded.restore_transport_from_archive(&test_store, &anchor, unreached, authority.clone()).await,
        Err(Mldsa65EvidenceError::MissingArchivedEpoch(epoch)) if epoch == unreached
    ));
    let offline = VeraClient::new("http://127.0.0.1:0");
    assert_eq!(
        offline
            .restore_transport_from_archive(&test_store, &anchor, ACTIVATION, authority)
            .await
            .unwrap()
            .epoch(),
        ACTIVATION,
    );

    cluster.kill_node(3);
    let joining = cluster.node(3).data_dir.clone();
    let preserved = joining.join("before-hybrid");
    fs::create_dir(&preserved).unwrap();
    for name in ["history", "commonware", "transport-evidence"] {
        fs::rename(joining.join(name), preserved.join(name)).unwrap();
    }
    let config_path = joining.join("config.toml");
    let mut config = fs::read_to_string(&config_path).unwrap();
    config.push_str("\n[snapshot]\n");
    fs::write(config_path, config).unwrap();
    configure(&joining, cluster.node(0).rpc_url());
    assert!(!joining.join("transport-evidence").exists());
    cluster.restart_node(3).unwrap();
    cluster.wait_ready(deadline).await.unwrap();
    let restarted = VeraClient::new(cluster.node(3).rpc_url());
    assert!(joining.join("transport-evidence/activation.json").exists());
    let status = restarted.node_status().await.unwrap();
    let imported = status.snapshot_revision.unwrap();
    assert!(imported / EPOCH_LENGTH >= ACTIVATION);
    restarted
        .read_finalized_revision(imported, &trusted)
        .await
        .unwrap();
    tokio::time::timeout(deadline, async {
        while restarted.block_number().await.unwrap() <= imported {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    // The joined validator votes only in an epoch whose share it derived.
    // Its share of the epoch it joined in comes from the last block of the
    // epoch before, which it may not have reached before its classical
    // suite was evicted; then it votes from the next epoch on.
    epoch_share::wait_for_epoch_share(
        &joining.join("secrets.json"),
        imported / EPOCH_LENGTH,
        deadline,
    )
    .await;
    cluster.kill_node(0);
    let next = restarted.block_number().await.unwrap() + 2;
    assert!(next / EPOCH_LENGTH >= ACTIVATION);
    tokio::time::timeout(deadline, async {
        while restarted.block_number().await.unwrap() < next {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    restarted
        .read_finalized_revision(next, &trusted)
        .await
        .unwrap();
}

#[tokio::test]
async fn device_transport_proofs_follow_certified_admissions_after_restart() {
    use vera_client::administration::DeviceTransportEnrollment;

    const CHAIN: u64 = 9123;
    let keys = KeySet::builder().nodes(1).seed(0).build().unwrap();
    let trusted = *keys.epoch_info().output.public().public();
    let builder = TestCluster::builder()
        .nodes(1)
        .chain_id(CHAIN)
        .seed(0)
        .genesis(
            vera_e2e::cluster::GenesisBuilder::devnet().operators(administration::operators()),
        );
    #[cfg(unix)]
    let builder = builder.inherit_rpc_listener(true);
    let mut cluster = builder.build().await.unwrap();
    let deadline = vera_e2e::readiness_deadline();
    cluster.wait_ready(deadline).await.unwrap();
    let client = VeraClient::new(cluster.node(0).rpc_url());
    let genesis = administration::genesis_id(&client).await.0;
    let relayer = BlsSigner::new(39u64.into(), CHAIN).unwrap();
    let device = ed25519_dalek::SigningKey::from_bytes(&[8; 32])
        .verifying_key()
        .to_bytes();
    let mut rng = StdRng::from_seed([12; 32]);
    let first = DeviceTransportEnrollment::sign(
        &genesis,
        1,
        device,
        0,
        &SigningKey::from_seed(&[23; 32]),
        &mut rng,
    )
    .unwrap();
    let replacement = DeviceTransportEnrollment::sign(
        &genesis,
        4,
        device,
        1,
        &SigningKey::from_seed(&[24; 32]),
        &mut rng,
    )
    .unwrap();

    use AdministrativeCommand::{AddDevice, EnrollDeviceTransportKey, RemoveDevice};
    let mut height = 0;
    for (sequence, (command, expected)) in [
        (AddDevice(device), None),
        (EnrollDeviceTransportKey(first.encode()), Some(first.key)),
        (RemoveDevice(device), None),
        (AddDevice(device), None),
        (
            EnrollDeviceTransportKey(replacement.encode()),
            Some(replacement.key.clone()),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let signed = administration::approve(&client, command, sequence as u64).await;
        let submitted = client
            .native_apply_administration(&relayer, &signed)
            .await
            .unwrap();
        let proof = receipt::wait_for_proof(&client, submitted.transaction_hash, &trusted).await;
        assert!(
            proof
                .verify(submitted.transaction_hash, &trusted)
                .unwrap()
                .success()
        );
        height = proof.revision.height;
        let (evidence, binding) = client
            .read_device_transport_evidence(&genesis, &device, height, &trusted)
            .await
            .unwrap();
        assert!(evidence.height() >= height);
        assert_eq!(binding, expected);
    }

    cluster.kill_node(0);
    cluster.restart_node(0).unwrap();
    cluster.wait_ready(deadline).await.unwrap();
    let (_, restored) = client
        .read_device_transport_evidence(&genesis, &device, height, &trusted)
        .await
        .unwrap();
    assert_eq!(restored, Some(replacement.key));
}

// Commonware follows the existing quorum when a snapshot skips part of
// the dealer log. Keep that quorum until the joiner has crossed the boundary.
fn full_voter_height(floor: u64, length: std::num::NonZeroU64) -> Option<u64> {
    use commonware_consensus::types::{EpochPhase, Epocher as _, FixedEpocher, Height};

    let bounds = FixedEpocher::new(length)
        .containing(Height::new(floor))
        .unwrap();
    (bounds.phase() == EpochPhase::Late).then(|| bounds.last().get() + 2)
}

#[test]
fn voter_availability_depends_on_the_imported_floor() {
    let length = std::num::NonZeroU64::new(48).unwrap();
    assert_eq!(full_voter_height(264, length), None);
    assert_eq!(full_voter_height(265, length), Some(289));
    assert_eq!(full_voter_height(286, length), Some(289));
    assert_eq!(full_voter_height(288, length), None);
}

fn verified_voters(
    revision: &vera_domain::LightBlock,
    schedule: &vera_domain::Mldsa65TransitionTrust,
) -> Vec<vera_domain::PublicKey> {
    use commonware_codec::{Copying, Read as _, ReadExt as _};
    use commonware_consensus::simplex::types::Proposal;
    use commonware_cryptography::certificate::Signers;
    let artifacts = revision.artifacts().unwrap();
    let mut certificate = Copying(&artifacts.finalization);
    let proposal = Proposal::<vera_domain::ConsensusDigest>::read(&mut certificate).unwrap();
    let checkpoint = schedule
        .checkpoint_at(proposal.round.epoch().get())
        .unwrap();
    let signers = Signers::read_cfg(&mut certificate, &checkpoint.validators.len()).unwrap();
    signers
        .iter()
        .map(|index| checkpoint.validators[index.get() as usize].0.clone())
        .collect()
}

/// Read a finalized revision, waiting while its certificate is only pending.
async fn finalized_with_trust(
    client: &VeraClient,
    height: u64,
    trust: &impl vera_domain::FinalityTrust,
) -> Result<vera_domain::LightBlock, ClientError> {
    let deadline = tokio::time::Instant::now() + vera_e2e::readiness_deadline();
    loop {
        match client
            .read_finalized_revision_with_trust(height, trust)
            .await
        {
            Err(ClientError::FinalityPending(_)) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            result => return result,
        }
    }
}
