//! Move a running deployment to ML-DSA-65 finality, as an
//! operator would: enroll voter keys, publish the checkpoint of the newest
//! frozen roster, pin it on every node and restart each one.

use std::{fs, time::Duration};

use alloy_primitives::{Address, keccak256};
use commonware_cryptography::{Hasher as _, Sha256};
use rand10::{SeedableRng, rngs::StdRng};
use vera_client::{
    BlsSigner, ClientError, VeraClient,
    administration::{
        AdministrativeCommand, PublishedCheckpoint, ValidatorKey, ValidatorKeyEnrollment,
    },
};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{BlockId, ConsensusPublicKey, Mldsa65Checkpoint, ModuleId};
use vera_e2e::cluster::{KeySet, TestCluster};
use vera_modules::vera::administration::STATE_KEY;
use vera_permission::RECORD_PROOF_BYTES;

use super::{administration, receipt};

/// First seed of the validators' finality keys. The load's hybrid signers
/// take the seeds below it, and a finality key must not be a command key.
pub(super) const FINALITY_SEED: u8 = 201;

pub(super) const fn finality_seed(index: usize) -> [u8; 32] {
    [FINALITY_SEED + index as u8; 32]
}

/// Returns the height of the last BLS-certified block.
pub(super) async fn activate(
    cluster: &mut TestCluster,
    keys: &KeySet,
    chain_id: u64,
    trusted: &ConsensusPublicKey,
    epoch_length: u64,
    deadline: Duration,
) -> u64 {
    let validators = cluster.node_count();
    let client = VeraClient::new(cluster.node(0).rpc_url());
    let genesis = administration::genesis_id(&client).await;
    let relayer = BlsSigner::new(19u64.into(), chain_id).unwrap();
    let mut rng = StdRng::from_seed([4; 32]);
    let mut enrolled = Vec::new();
    for (index, identity) in keys.participants().iter().enumerate() {
        let sequence = index as u64;
        let identity: [u8; 32] = identity.as_ref().try_into().unwrap();
        let address = Address::from_slice(&keccak256(identity)[12..]);
        let key = SigningKey::from_seed(&finality_seed(index));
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
        receipt::wait_for_proof(&client, submitted.transaction_hash, trusted).await;
        enrolled.push(ValidatorKey {
            identity,
            public_key: key.public_key(),
        });
    }
    let published = tokio::time::timeout(deadline, async {
        loop {
            let head = client.block_number().await.unwrap().max(epoch_length - 1);
            let record = client
                .read_current_record(ModuleId::Vera, STATE_KEY, head, trusted, RECORD_PROOF_BYTES)
                .await
                .unwrap();
            // The last block of epoch E freezes the roster for E + 3.
            let epoch = (record.revision.height + 1) / epoch_length + 2;
            let published = PublishedCheckpoint {
                genesis_id: genesis.0,
                epoch,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                validators: enrolled.clone(),
            };
            let request = administration::approve(
                &client,
                AdministrativeCommand::PublishMldsa65Checkpoint {
                    epoch,
                    checkpoint_digest: published.publication_digest().unwrap(),
                },
                validators as u64,
            )
            .await;
            match client.native_apply_administration(&relayer, &request).await {
                Ok(submitted) => {
                    receipt::wait_for_proof(&client, submitted.transaction_hash, trusted).await;
                    break published;
                }
                Err(ClientError::Refused { refusal, .. })
                    if refusal.message().contains("newest frozen roster") => {}
                Err(error) => panic!("publishing the checkpoint failed: {error}"),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("publish the checkpoint within the deadline");
    let commitment = Mldsa65Checkpoint {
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
    let pin = serde_json::to_vec(&serde_json::json!({
        "epoch": published.epoch, "scheme": "ml-dsa-65", "commitment": commitment,
    }))
    .unwrap();
    for (index, key) in published.validators.iter().enumerate() {
        let directory = &cluster.node(index).data_dir;
        fs::write(directory.join("mldsa65-activation.json"), &pin).unwrap();
        let voters = directory.join("mldsa65-voters");
        fs::create_dir_all(&voters).unwrap();
        let key_id = hex::encode(Sha256::hash(&[&key.public_key]).0);
        vera_cli::write_private(voters.join(format!("{key_id}.seed")), &finality_seed(index))
            .unwrap();
    }
    // Start every voter with its pin before the boundary. Waiting for each
    // restart in turn lets the old quorum advance past activation while
    // the last nodes still have no checkpoint capture configured.
    for index in 0..validators {
        cluster.kill_node(index);
    }
    for index in 0..validators {
        cluster.restart_node(index).unwrap();
    }
    cluster
        .wait_ready(vera_e2e::quorum_restart_deadline())
        .await
        .unwrap();
    let boundary = published.epoch * epoch_length - 1;
    cluster
        .observe(Duration::from_millis(100))
        .wait_for_height(boundary + 2, deadline * 4)
        .await
        .expect("finalize two blocks after the activation boundary");
    assert!(
        client
            .read_finalized_revision(boundary + 1, trusted)
            .await
            .is_err(),
        "the block after the boundary carries no BLS certificate"
    );
    boundary
}

/// Replace all four voter keys without using client traffic to drive the boundary.
pub(super) async fn rotate(
    cluster: &TestCluster,
    keys: &KeySet,
    epoch: u64,
    chain_id: u64,
) -> vera_domain::Mldsa65EpochTrust {
    let client = VeraClient::new(cluster.node(0).rpc_url());
    let genesis = administration::genesis_id(&client).await;
    let relayer = BlsSigner::new(20u64.into(), chain_id).unwrap();
    let mut rng = StdRng::from_seed([12; 32]);
    let mut sequence = cluster.node_count() as u64 + 1;
    let mut checkpoint = PublishedCheckpoint {
        genesis_id: genesis.0,
        epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![],
    };
    for (i, id) in keys.participants().iter().enumerate() {
        let seed = finality_seed(cluster.node_count() + i);
        let key = SigningKey::from_seed(&seed);
        let identity: [u8; 32] = id.as_ref().try_into().unwrap();
        let address = Address::from_slice(&keccak256(identity)[12..]);
        let enrollment = ValidatorKeyEnrollment::sign(
            &genesis.0,
            sequence,
            address.into(),
            identity,
            i as u64,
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
        assert!(
            client
                .native_apply_administration(&relayer, &signed)
                .await
                .unwrap()
                .success
        );
        let key_id = hex::encode(Sha256::hash(&[&key.public_key()]).0);
        vera_cli::write_private(
            cluster
                .node(i)
                .data_dir
                .join("mldsa65-voters")
                .join(format!("{key_id}.seed")),
            &seed,
        )
        .unwrap();
        checkpoint.validators.push(ValidatorKey {
            identity,
            public_key: key.public_key(),
        });
        sequence += 1;
    }
    let signed = administration::approve(
        &client,
        AdministrativeCommand::PublishMldsa65Successor {
            epoch,
            checkpoint_digest: checkpoint.publication_digest().unwrap(),
        },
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
    let next = Mldsa65Checkpoint {
        genesis: BlockId(genesis),
        epoch,
        scheme: checkpoint.scheme,
        validators: keys
            .participants()
            .iter()
            .cloned()
            .zip(checkpoint.validators.iter().map(|v| v.public_key))
            .collect(),
    };
    vera_domain::Mldsa65EpochTrust::new(next.commitment(), next).unwrap()
}
