//! Genesis-enrolled command cosigners are enforced through finalization and restart.

#[path = "support/receipt.rs"]
mod receipt;

use std::{fs, time::Duration};

use alloy_sol_types::SolCall;
use jsonrpsee::types::error::INVALID_PARAMS_CODE;
use rand10::{SeedableRng, rngs::StdRng};
use vera_client::{ACP_ADDRESS, BlsSigner, ClientError, VeraClient};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::NativeRequest;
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
            &genesis,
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
            &[4; 32],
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
            &genesis,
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
            &genesis,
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
