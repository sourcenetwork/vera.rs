//! Certified bulletin lifecycle, bounded enumeration and collaborator revocation.

use std::time::Duration;

use alloy_sol_types::{SolCall, SolEvent};
use vera_client::{BULLETIN_ADDRESS, BlsSigner, VeraClient};
use vera_domain::ConsensusPublicKey;
use vera_e2e::cluster::{ConsensusPreset, KeySet, TestCluster};
use vera_modules::bulletin::{abi::IBulletin, keys};

#[cfg(feature = "sealed-bulletin")]
#[path = "support/administration.rs"]
mod administration;

async fn submit(
    client: &VeraClient,
    observer: &VeraClient,
    signer: &BlsSigner,
    trusted: &ConsensusPublicKey,
    call: impl SolCall,
    success: bool,
) -> u64 {
    let calldata = call.abi_encode();
    let expected_post = if success && calldata.starts_with(&IBulletin::createPostCall::SELECTOR) {
        Some(IBulletin::createPostCall::abi_decode(&calldata).unwrap())
    } else {
        None
    };
    let wire = signer
        .sign_native_tx(BULLETIN_ADDRESS, calldata.into())
        .unwrap();
    let id = client.send_native_tx(&wire).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let (observed, local) = tokio::try_join!(
                observer.read_receipt(id, trusted),
                client.read_receipt(id, trusted),
            )
            .unwrap();
            if let (Some(proof), Some(_)) = (observed, local) {
                let receipt = proof.verify(id, trusted).unwrap();
                assert_eq!(receipt.success(), success, "{receipt:?}");
                if let Some(post) = &expected_post {
                    assert_eq!(receipt.logs().len(), 1);
                    let event = IBulletin::PostCreated::decode_log(&receipt.logs()[0]).unwrap();
                    let expected =
                        keys::generate_post_id(&keys::namespace_id(&post.namespace), &post.payload);
                    assert_eq!(
                        event.data.postId,
                        expected.parse::<alloy_primitives::B256>().unwrap()
                    );
                    assert_eq!(event.data.artifact, post.artifact);
                }
                break proof.revision.height;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap()
}

fn post(namespace: &str, payload: &[u8]) -> IBulletin::createPostCall {
    IBulletin::createPostCall {
        namespace: namespace.into(),
        payload: payload.to_vec().into(),
        proof: vec![1, 2, 3].into(),
        artifact: "bulletin/conformance".into(),
    }
}

#[cfg(feature = "sealed-bulletin")]
#[tokio::test]
async fn sealed_bulletin_survives_restart_rotation_and_revocation() {
    use ed25519_dalek::SigningKey;
    use vera_client::administration::AdministrativeCommand;
    use vera_client::bulletin::sealed::{
        DeviceEncryptionKey, Publication, SealedPost, SealedPostError,
    };
    use vera_e2e::cluster::GenesisBuilder;

    let deployment = 9066;
    let trusted = *KeySet::builder()
        .seed(deployment)
        .build()
        .unwrap()
        .epoch_info()
        .output
        .public()
        .public();
    let mut cluster = TestCluster::builder()
        .nodes(4)
        .seed(deployment)
        .chain_id(deployment)
        .genesis(
            GenesisBuilder::devnet()
                .operators(administration::operators())
                .sealed_bulletin(),
        )
        .build()
        .await
        .unwrap();
    cluster
        .wait_ready(vera_e2e::readiness_deadline())
        .await
        .unwrap();
    let writer = VeraClient::new(cluster.node(0).rpc_url());
    let reader = VeraClient::new(cluster.node(3).rpc_url());
    let owner = BlsSigner::new(7u64.into(), deployment).unwrap();
    let genesis = administration::genesis_id(&writer).await.0;
    let namespace = "bulletin/sealed-team";
    let devices = [2u8, 3].map(|byte| {
        SigningKey::from_bytes(&[byte; 32])
            .verifying_key()
            .to_bytes()
    });
    let keys = [
        DeviceEncryptionKey::from_seed(&[4; 32]),
        DeviceEncryptionKey::from_seed(&[5; 32]),
    ];
    for (sequence, device) in devices.iter().copied().enumerate() {
        let command = administration::approve(
            &writer,
            AdministrativeCommand::AddDevice(device),
            sequence as u64,
        )
        .await;
        assert!(
            writer
                .native_apply_administration(&owner, &command)
                .await
                .unwrap()
                .success
        );
    }
    submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::registerNamespaceCall {
            namespace: namespace.into(),
        },
        true,
    )
    .await;
    let mut minimum = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::enableSealedNamespaceCall {
            namespace: namespace.into(),
        },
        true,
    )
    .await;
    let device_keys = [2u8, 3].map(|byte| SigningKey::from_bytes(&[byte; 32]));
    let reader_call = async |device: &SigningKey, key: &DeviceEncryptionKey, minimum| {
        let reader_key = reader
            .prepare_sealed_reader(device, genesis, namespace, key, minimum, &trusted)
            .await
            .unwrap();
        IBulletin::setSealedReaderCall {
            namespace: namespace.into(),
            device: device.verifying_key().to_bytes().into(),
            publicKey: reader_key.public_key.to_vec().into(),
            possession: reader_key.proof.to_vec().into(),
        }
    };
    // The owner cannot list a reader key the device did not sign.
    let mut unsigned = reader_call(&device_keys[0], &keys[0], minimum).await;
    unsigned.possession = Default::default();
    minimum = submit(&writer, &reader, &owner, &trusted, unsigned, false).await;
    let mut foreign = reader_call(&device_keys[1], &keys[0], minimum).await;
    foreign.device = devices[0].into();
    minimum = submit(&writer, &reader, &owner, &trusted, foreign, false).await;
    for (device, key) in device_keys.iter().zip(&keys) {
        let call = reader_call(device, key, minimum).await;
        minimum = submit(&writer, &reader, &owner, &trusted, call, true).await;
    }
    let publication = || Publication {
        deployment_id: deployment,
        genesis_id: genesis,
        namespace: "sealed-team",
        publisher: owner.did(),
    };
    let private = b"two reader fixture";
    let payload = reader
        .prepare_sealed_bulletin_post(publication(), &devices, minimum, &trusted, private)
        .await
        .unwrap()
        .encode()
        .unwrap();
    let id = keys::generate_post_id(namespace, &payload);
    minimum = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::publishSealedPostCall {
            namespace: namespace.into(),
            payload: payload.clone().into(),
        },
        true,
    )
    .await;
    cluster.kill_node(3);
    cluster.restart_node(3).unwrap();
    cluster
        .wait_ready(vera_e2e::readiness_deadline())
        .await
        .unwrap();
    let reader = VeraClient::new(cluster.node(3).rpc_url());
    let observed = reader
        .read_sealed_bulletin_post(namespace, &id, minimum, &trusted)
        .await
        .unwrap()
        .value
        .unwrap();
    assert_eq!(observed.payload, payload);
    let envelope = SealedPost::decode(&observed.payload).unwrap();
    for (device, key) in devices.iter().zip(&keys) {
        let recipient = envelope
            .header
            .recipients
            .iter()
            .find(|entry| entry.device == *device)
            .unwrap();
        assert_eq!(
            key.open(
                &envelope,
                recipient,
                deployment,
                &genesis,
                namespace,
                owner.did()
            )
            .unwrap(),
            private
        );
    }
    let stale = reader
        .prepare_sealed_bulletin_post(
            publication(),
            &devices,
            minimum,
            &trusted,
            b"queued before rotation",
        )
        .await
        .unwrap()
        .encode()
        .unwrap();
    let stale_id = keys::generate_post_id(namespace, &stale);
    let replacement = DeviceEncryptionKey::from_seed(&[6; 32]);
    let call = reader_call(&device_keys[0], &replacement, minimum).await;
    submit(&writer, &reader, &owner, &trusted, call, true).await;
    minimum = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::publishSealedPostCall {
            namespace: namespace.into(),
            payload: stale.into(),
        },
        false,
    )
    .await;
    assert!(
        reader
            .read_bulletin_post(namespace, &stale_id, minimum, &trusted)
            .await
            .unwrap()
            .value
            .is_none()
    );
    let fresh = reader
        .prepare_sealed_bulletin_post(
            publication(),
            &devices,
            minimum,
            &trusted,
            b"encrypted after rotation",
        )
        .await
        .unwrap();
    let recipient = fresh
        .header
        .recipients
        .iter()
        .find(|recipient| recipient.device == devices[0])
        .unwrap();
    assert_eq!(recipient.key_epoch, 2);
    assert!(matches!(
        keys[0].open(
            &fresh,
            recipient,
            deployment,
            &genesis,
            namespace,
            owner.did()
        ),
        Err(SealedPostError::RecipientKeys)
    ));
    assert_eq!(
        replacement
            .open(
                &fresh,
                recipient,
                deployment,
                &genesis,
                namespace,
                owner.did()
            )
            .unwrap(),
        b"encrypted after rotation"
    );
    let fresh = fresh.encode().unwrap();
    let fresh_id = keys::generate_post_id(namespace, &fresh);
    let published = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::publishSealedPostCall {
            namespace: namespace.into(),
            payload: fresh.clone().into(),
        },
        true,
    )
    .await;
    assert_eq!(
        reader
            .read_sealed_bulletin_post(namespace, &fresh_id, published, &trusted)
            .await
            .unwrap()
            .value
            .unwrap()
            .payload,
        fresh
    );
    let revoked = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::setSealedReaderCall {
            namespace: namespace.into(),
            device: devices[0].into(),
            publicKey: Default::default(),
            possession: Default::default(),
        },
        true,
    )
    .await;
    assert!(matches!(
        reader
            .prepare_sealed_bulletin_post(publication(), &devices, revoked, &trusted, private)
            .await,
        Err(SealedPostError::RecipientKeys)
    ));
    let remaining = reader
        .prepare_sealed_bulletin_post(publication(), &devices[1..], revoked, &trusted, private)
        .await
        .unwrap();
    assert_eq!(remaining.header.recipients.len(), 1);
    assert_eq!(remaining.header.recipients[0].device, devices[1]);
}

#[tokio::test]
async fn certified_bulletin_reads_follow_grants_pages_and_restart() {
    let deployment = 9065;
    let trusted = *KeySet::builder()
        .seed(deployment)
        .build()
        .unwrap()
        .epoch_info()
        .output
        .public()
        .public();
    let mut cluster = TestCluster::builder()
        .nodes(4)
        .seed(deployment)
        .chain_id(deployment)
        .preset(ConsensusPreset::Normal)
        .build()
        .await
        .unwrap();
    cluster
        .wait_ready(vera_e2e::readiness_deadline())
        .await
        .unwrap();
    let observed = cluster.observe(Duration::from_millis(100));
    observed
        .wait_for_height(3, Duration::from_secs(30))
        .await
        .unwrap();
    let writer = VeraClient::new(cluster.node(0).rpc_url());
    let reader = VeraClient::new(cluster.node(3).rpc_url());
    let owner = BlsSigner::new(7u64.into(), deployment).unwrap();
    let collaborator = BlsSigner::new(8u64.into(), deployment).unwrap();
    let absent = reader
        .read_bulletin_namespace("team", 0, &trusted)
        .await
        .unwrap();
    assert!(absent.value.is_none());
    assert!(
        reader
            .list_bulletin_namespaces(None, 1, absent.revision, &trusted)
            .await
            .unwrap()
            .records
            .is_empty()
    );
    assert!(
        reader
            .read_bulletin_policy_id(absent.revision, &trusted)
            .await
            .unwrap()
            .value
            .is_none()
    );
    let rejected = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::registerNamespaceCall {
            namespace: String::new(),
        },
        false,
    )
    .await;
    assert!(
        reader
            .read_bulletin_policy_id(rejected, &trusted)
            .await
            .unwrap()
            .value
            .is_none()
    );
    assert!(
        reader
            .list_bulletin_namespaces(None, 1, rejected, &trusted)
            .await
            .unwrap()
            .records
            .is_empty()
    );
    let mut minimum = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::registerNamespaceCall {
            namespace: "team".into(),
        },
        true,
    )
    .await;
    let bulletin_policy = reader
        .read_bulletin_policy_id(minimum, &trusted)
        .await
        .unwrap();
    let policy_id = bulletin_policy.value.unwrap();
    let policy = reader
        .read_policy(policy_id, bulletin_policy.revision, &trusted)
        .await
        .unwrap();
    assert_eq!(
        policy.value.unwrap().policy.id.to_string(),
        hex::encode(policy_id)
    );
    let namespace = reader
        .read_bulletin_namespace("team", minimum, &trusted)
        .await
        .unwrap();
    let namespace = namespace.value.unwrap();
    assert_eq!(namespace.id, "bulletin/team");
    assert_eq!(namespace.owner_did, owner.did());
    assert_eq!(namespace.created_at.block_height, minimum);
    let denied = b"before grant";
    minimum = submit(
        &writer,
        &reader,
        &collaborator,
        &trusted,
        post(namespace.id.as_str(), denied),
        false,
    )
    .await;
    assert!(
        reader
            .read_bulletin_post(
                namespace.id.as_str(),
                &keys::generate_post_id("bulletin/team", denied),
                minimum,
                &trusted
            )
            .await
            .unwrap()
            .value
            .is_none()
    );
    minimum = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::addCollaboratorCall {
            namespace: namespace.id.as_str().into(),
            collaboratorDid: collaborator.did().into(),
        },
        true,
    )
    .await;
    assert_eq!(
        reader
            .read_bulletin_collaborator(
                namespace.id.as_str(),
                collaborator.did(),
                minimum,
                &trusted
            )
            .await
            .unwrap()
            .value
            .unwrap()
            .did,
        collaborator.did()
    );
    let collaborators = reader
        .list_bulletin_collaborators(namespace.id.as_str(), None, 1, minimum, &trusted)
        .await
        .unwrap();
    assert_eq!(collaborators.records.len(), 1);
    assert!(collaborators.continuation.is_none());
    for payload in [b"first".as_slice(), b"second"] {
        let mut request = post(namespace.id.as_str(), payload);
        if payload == b"first" {
            request.proof = Default::default();
        }
        let expected_proof = request.proof.clone();
        minimum = submit(&writer, &reader, &collaborator, &trusted, request, true).await;
        let record = reader
            .read_bulletin_post(
                namespace.id.as_str(),
                &keys::generate_post_id("bulletin/team", payload),
                minimum,
                &trusted,
            )
            .await
            .unwrap()
            .value
            .unwrap();
        assert_eq!(record.payload, payload);
        assert_eq!(record.proof.as_slice(), expected_proof.as_ref());
        assert_eq!(record.creator_did, collaborator.did());
    }
    let first = reader
        .list_bulletin_posts(namespace.id.as_str(), None, 1, minimum, &trusted)
        .await
        .unwrap();
    assert_eq!(first.records.len(), 1);
    let next = first.continuation.unwrap();
    assert!(
        reader
            .list_bulletin_posts("other", Some(next.clone()), 1, minimum, &trusted)
            .await
            .is_err()
    );
    let last = reader
        .list_bulletin_posts(
            namespace.id.as_str(),
            Some(next),
            1,
            first.revision,
            &trusted,
        )
        .await
        .unwrap();
    assert_eq!(last.records.len(), 1);
    assert!(last.continuation.is_none());
    assert!(first.records[0].id < last.records[0].id);
    minimum = submit(
        &writer,
        &reader,
        &owner,
        &trusted,
        IBulletin::removeCollaboratorCall {
            namespace: namespace.id.as_str().into(),
            collaboratorDid: collaborator.did().into(),
        },
        true,
    )
    .await;
    assert!(
        reader
            .read_bulletin_collaborator(
                namespace.id.as_str(),
                collaborator.did(),
                minimum,
                &trusted
            )
            .await
            .unwrap()
            .value
            .is_none()
    );
    assert!(
        reader
            .list_bulletin_collaborators(namespace.id.as_str(), None, 1, minimum, &trusted)
            .await
            .unwrap()
            .records
            .is_empty()
    );
    submit(
        &writer,
        &reader,
        &collaborator,
        &trusted,
        post(namespace.id.as_str(), b"after revocation"),
        false,
    )
    .await;
    minimum = namespace_isolation(&writer, &reader, &owner, &collaborator, &trusted).await;
    cluster.restart_node(3).unwrap();
    cluster
        .wait_ready(vera_e2e::readiness_deadline())
        .await
        .unwrap();
    assert_eq!(
        reader
            .read_bulletin_policy_id(minimum, &trusted)
            .await
            .unwrap()
            .value,
        Some(policy_id)
    );
    let restored = reader
        .list_bulletin_posts(namespace.id.as_str(), None, 2, minimum, &trusted)
        .await
        .unwrap();
    assert_eq!(
        restored.records,
        [first.records[0].clone(), last.records[0].clone()]
    );
    assert!(restored.continuation.is_none());
    assert!(
        reader
            .read_bulletin_collaborator(
                namespace.id.as_str(),
                collaborator.did(),
                minimum,
                &trusted
            )
            .await
            .unwrap()
            .value
            .is_none()
    );
    for namespace in ["a/b", "a|b", "a%7Cb"] {
        let posts = reader
            .list_bulletin_posts(namespace, None, 2, minimum, &trusted)
            .await
            .unwrap();
        assert_eq!(posts.records.len(), 1);
        assert_eq!(posts.records[0].namespace, format!("bulletin/{namespace}"));
        let grant = reader
            .read_bulletin_collaborator(namespace, collaborator.did(), minimum, &trusted)
            .await
            .unwrap();
        assert_eq!(grant.value.is_some(), namespace != "a|b");
    }
    let untrusted = *KeySet::builder()
        .seed(deployment + 1)
        .build()
        .unwrap()
        .epoch_info()
        .output
        .public()
        .public();
    assert!(
        reader
            .read_bulletin_namespace(namespace.id.as_str(), minimum, &untrusted)
            .await
            .is_err()
    );
}

async fn namespace_isolation(
    writer: &VeraClient,
    reader: &VeraClient,
    owner: &BlsSigner,
    collaborator: &BlsSigner,
    trusted: &ConsensusPublicKey,
) -> u64 {
    for namespace in ["a/b", "a|b", "a%7Cb"] {
        submit(
            writer,
            reader,
            owner,
            trusted,
            IBulletin::registerNamespaceCall {
                namespace: namespace.into(),
            },
            true,
        )
        .await;
        submit(
            writer,
            reader,
            owner,
            trusted,
            IBulletin::addCollaboratorCall {
                namespace: namespace.into(),
                collaboratorDid: collaborator.did().into(),
            },
            true,
        )
        .await;
        let minimum = submit(
            writer,
            reader,
            collaborator,
            trusted,
            post(namespace, b"shared"),
            true,
        )
        .await;
        let posts = reader
            .list_bulletin_posts(namespace, None, 2, minimum, trusted)
            .await
            .unwrap();
        assert_eq!(posts.records.len(), 1);
        assert_eq!(posts.records[0].namespace, format!("bulletin/{namespace}"));
    }
    submit(
        writer,
        reader,
        owner,
        trusted,
        IBulletin::removeCollaboratorCall {
            namespace: "a|b".into(),
            collaboratorDid: collaborator.did().into(),
        },
        true,
    )
    .await
}
