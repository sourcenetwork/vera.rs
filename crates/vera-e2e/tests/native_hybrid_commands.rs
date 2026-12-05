//! Post-quantum key enrollment and checkpoint publication through finalization and restart.

#[path = "support/administration.rs"]
mod administration;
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
    refused(&client, &wrong, "invalid ML-DSA-65 signature").await;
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
async fn finalized_validator_checkpoint_survives_a_validator_restart() {
    use alloy_primitives::{Address, B256, keccak256};
    use vera_client::administration::{
        Mldsa65EvidenceStore, Mldsa65ScheduleAnchor, PublishedCheckpoint, ValidatorKey,
        ValidatorKeyEnrollment, verify_mldsa65_activation,
    };
    use vera_domain::{BlockId, Mldsa65Checkpoint, ModuleId};
    use vera_e2e::cluster::GenesisBuilder;
    use vera_modules::vera::administration::STATE_KEY;
    use vera_permission::RECORD_PROOF_BYTES;

    const DEPLOYMENT: u64 = 9118;
    const EPOCH_LENGTH: u64 = 128;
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
                .blocks_per_epoch(EPOCH_LENGTH),
        );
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
    cluster
        .observe(Duration::from_millis(100))
        .wait_for_height(EPOCH_LENGTH - 1, deadline)
        .await
        .unwrap();

    let (submitted, published) = tokio::time::timeout(deadline, async {
        loop {
            let record = client
                .read_current_record(
                    ModuleId::Vera,
                    STATE_KEY,
                    EPOCH_LENGTH - 1,
                    &trusted,
                    RECORD_PROOF_BYTES,
                )
                .await
                .unwrap();
            // The last block of epoch E freezes the roster for E + 3.
            let epoch = (record.revision.height + 1) / EPOCH_LENGTH + 2;
            let published = PublishedCheckpoint {
                genesis_id: genesis.0,
                epoch,
                validators: validators.clone(),
            };
            let request = administration::approve(
                &client,
                AdministrativeCommand::PublishMldsa65Checkpoint {
                    epoch,
                    checkpoint_digest: published.publication_digest().unwrap(),
                },
                VALIDATORS as u64,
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

    let pinned = Mldsa65Checkpoint {
        genesis: BlockId(genesis),
        epoch: published.epoch,
        validators: keys
            .participants()
            .iter()
            .cloned()
            .zip(published.validators.iter().map(|key| key.public_key))
            .collect(),
    }
    .commitment();
    let node_index = VALIDATORS - 1;
    cluster.kill_node(node_index);
    cluster.restart_node(node_index).unwrap();
    cluster.wait_ready(deadline).await.unwrap();
    let restarted = VeraClient::new(cluster.node(node_index).rpc_url());
    let mut evidence = restarted
        .read_current_record(
            ModuleId::Vera,
            vera_modules::vera::mldsa65::CHECKPOINT_KEY,
            submitted.block_number,
            &trusted,
            RECORD_PROOF_BYTES,
        )
        .await
        .unwrap();
    let portable = serde_json::to_vec(&evidence).unwrap();
    let genesis = BlockId(genesis);
    let epoch_length = std::num::NonZeroU64::new(EPOCH_LENGTH).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let anchor = Mldsa65ScheduleAnchor {
        genesis,
        epoch_length,
        historical_key: trusted,
        activation_commitment: pinned,
    };
    let store = Mldsa65EvidenceStore::new(directory.path());
    let wrong_anchor = Mldsa65ScheduleAnchor {
        activation_commitment: B256::ZERO,
        ..anchor
    };
    assert!(
        restarted
            .capture_mldsa65_activation(&store, &wrong_anchor, submitted.block_number)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    let captured_height = restarted
        .capture_mldsa65_activation(&store, &anchor, submitted.block_number)
        .await
        .expect("capture authenticated evidence from the restarted validator");
    assert!(captured_height >= submitted.block_number);
    let restored = Mldsa65EvidenceStore::new(directory.path())
        .restore(&anchor, published.epoch)
        .expect("restore without a network read");
    assert_eq!(restored.activation_epoch(), published.epoch);
    assert_eq!(restored.checkpoints().next().unwrap().commitment(), pinned);

    let activation = verify_mldsa65_activation(&portable, genesis, epoch_length, &trusted, pinned)
        .expect("authenticate the offline activation evidence");
    assert_eq!(activation.checkpoint().epoch, published.epoch);
    assert_eq!(activation.checkpoint().commitment(), pinned);

    assert!(
        verify_mldsa65_activation(&portable, genesis, epoch_length, &trusted, B256::ZERO).is_err()
    );
    assert!(
        verify_mldsa65_activation(
            &portable,
            BlockId(B256::ZERO),
            epoch_length,
            &trusted,
            pinned
        )
        .is_err()
    );
    let oversized = vec![b' '; vera_permission::RECORD_RESPONSE_BYTES + 1];
    assert!(matches!(
        verify_mldsa65_activation(&oversized, genesis, epoch_length, &trusted, pinned),
        Err(ClientError::Permission(
            vera_permission::PermissionError::Limit
        ))
    ));
    evidence.record.proof = alloy_primitives::Bytes::new();
    let portable = serde_json::to_vec(&evidence).unwrap();
    assert!(verify_mldsa65_activation(&portable, genesis, epoch_length, &trusted, pinned).is_err());
}
