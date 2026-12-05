//! Genesis-enrolled command cosigners are enforced through finalization and restart.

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
