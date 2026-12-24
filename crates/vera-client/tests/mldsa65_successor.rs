//! Verify a successor committee against a certified native state record.

#![cfg(feature = "post-quantum")]

use std::sync::{Arc, Mutex};

use alloy_primitives::B256;
use axum::{Json, Router, routing::post};
use commonware_codec::Encode as _;
use commonware_consensus::{
    simplex::{scheme::Namespace, types::Proposal},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Digestible as _, Signer as _, certificate::Signers, ed25519};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZU64, NZUsize, Participant, union_unique};
use rand::{SeedableRng as _, rngs::StdRng};
use serde_json::{Value, json};
use vera_backend::native::{self, NativeStateSet};
use vera_client::administration::{
    Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65LiveFinality, Mldsa65ScheduleAnchor,
    PublishedCheckpoint, ValidatorKey, restore_mldsa65_schedule, verify_mldsa65_successor,
};
use vera_client::{
    ClientError, VeraClient,
    validator_transport::{TransportAnchor, TransportDirectory, TransportEvidenceStore},
};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{
    Block, BlockId, FinalityTrust as _, LightBlock, LightBlockError, Mldsa65Checkpoint,
    Mldsa65EpochTrust, Mldsa65TransitionTrust, ModuleId,
};
use vera_modules::vera::mldsa65::{
    CHECKPOINT_KEY, TRANSPORT_CHECKPOINT_KEY, successor_checkpoint_key,
    successor_transport_checkpoint_key,
};
use vera_permission::RecordResponse;

fn certify(block: &Block, namespace: &Namespace, key: &SigningKey) -> LightBlock {
    let proposal = Proposal::new(block.context.round, block.context.parent.0, block.digest());
    let message = union_unique(&namespace.finalize, &proposal.encode());
    let signature = key.sign(&message, &mut StdRng::seed_from_u64(73)).unwrap();
    let mut finalization = proposal.encode().to_vec();
    finalization.extend_from_slice(&Signers::new(1, [Participant::new(0)]).unwrap().encode());
    finalization.extend_from_slice(&vec![signature].encode());
    LightBlock::from_parts(block, &finalization, &[])
}

#[test]
fn certified_predecessors_restore_a_contiguous_schedule() {
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let deployment = vera_domain::testing::TestDeployment::new(71);
            let genesis = BlockId(B256::repeat_byte(7));
            let identity = ed25519::PrivateKey::from_seed(72).public_key();
            let first = SigningKey::from_seed(&[1; 32]);
            let rotated = SigningKey::from_seed(&[2; 32]);
            let activation = Mldsa65Checkpoint {
                genesis,
                epoch: 1,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                validators: vec![(identity.clone(), first.public_key())],
            };
            let namespace = Namespace::new(&activation.simplex_namespace());
            let anchor = Mldsa65ScheduleAnchor {
                genesis,
                epoch_length: NZU64!(2),
                historical_key: deployment.key(),
                activation_commitment: activation.commitment(),
            };
            let activation =
                Mldsa65EpochTrust::new(anchor.activation_commitment, activation).unwrap();
            let trust = Mldsa65TransitionTrust::post_quantum_only(activation, NZU64!(2));
            let published = |epoch, signing_key: &SigningKey| PublishedCheckpoint {
                genesis_id: genesis.0.0,
                epoch,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                validators: vec![ValidatorKey {
                    identity: identity.as_ref().try_into().unwrap(),
                    public_key: signing_key.public_key(),
                }],
            };
            let transport_initial = published(1, &SigningKey::from_seed(&[3; 32]));
            let rotated_transport = SigningKey::from_seed(&[4; 32]);
            let transport_second = successor_transport_checkpoint_key(2);
            let transport_third = successor_transport_checkpoint_key(3);
            let transport_fourth = successor_transport_checkpoint_key(4);
            let second_key = successor_checkpoint_key(2);
            let third_key = successor_checkpoint_key(3);
            let wrong_key = successor_checkpoint_key(4);
            let set = NativeStateSet::init(
                context.child("successor"),
                native::state_config("successor", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let entries = [
                vec![],
                vec![],
                vec![
                    (
                        CHECKPOINT_KEY.to_vec(),
                        Some(borsh::to_vec(&published(1, &first)).unwrap()),
                    ),
                    (
                        second_key.clone(),
                        Some(borsh::to_vec(&published(2, &rotated)).unwrap()),
                    ),
                    (
                        third_key.clone(),
                        Some(
                            published(3, &rotated)
                                .publication_digest()
                                .unwrap()
                                .to_vec(),
                        ),
                    ),
                    (wrong_key.clone(), Some([0xff; 32].to_vec())),
                    (
                        TRANSPORT_CHECKPOINT_KEY.to_vec(),
                        Some(borsh::to_vec(&transport_initial).unwrap()),
                    ),
                    (
                        transport_second.clone(),
                        Some(borsh::to_vec(&published(2, &rotated_transport)).unwrap()),
                    ),
                    (
                        transport_third.clone(),
                        Some(
                            published(3, &rotated_transport)
                                .transport_publication_digest()
                                .unwrap()
                                .to_vec(),
                        ),
                    ),
                    (
                        transport_fourth.clone(),
                        Some(
                            published(4, &rotated_transport)
                                .transport_publication_digest()
                                .unwrap()
                                .to_vec(),
                        ),
                    ),
                ],
                vec![],
            ];
            let readers = set.readers();
            let _set = set
                .apply(
                    native::prepare(
                        native::NativeStateSet::new_batches(&readers).await.unwrap(),
                        entries,
                    )
                    .await
                    .unwrap(),
                )
                .await;
            let states = futures::try_join!(
                readers.0.read(),
                readers.1.read(),
                readers.2.read(),
                readers.3.read()
            )
            .unwrap();
            let roots = [
                states.0.root().0,
                states.1.root().0,
                states.2.root().0,
                states.3.root().0,
            ];
            let root = vera_modules::module_state::combine_module_roots(&roots);
            let record = |key| {
                native::record_proof_at(
                    [&states.0, &states.1, &states.2, &states.3],
                    root,
                    ModuleId::Vera,
                    key,
                )
            };
            let initial = deployment.block(1, genesis.0, 0, root);
            let first_evidence = serde_json::to_vec(&RecordResponse {
                revision: deployment.light_block(&initial),
                record: record(CHECKPOINT_KEY).await.unwrap(),
            })
            .unwrap();
            let mut block = deployment.block(2, genesis.0, 0, root);
            block.context.round = Round::new(Epoch::new(1), View::new(2));
            block.context.leader = identity.clone();
            let mut response = RecordResponse {
                revision: certify(&block, &namespace, &first),
                record: record(&second_key).await.unwrap(),
            };
            let bytes = serde_json::to_vec(&response).unwrap();
            let authorized = verify_mldsa65_successor(&bytes, &trust, 2).unwrap();
            assert_eq!(
                authorized.checkpoint().validators[0].1,
                rotated.public_key()
            );
            assert!(verify_mldsa65_successor(&bytes, &trust, 3).is_err());
            let mut second = deployment.block(4, genesis.0, 0, root);
            second.context.round = Round::new(Epoch::new(2), View::new(4));
            second.context.leader = identity.clone();
            let third_evidence = serde_json::to_vec(&RecordResponse {
                revision: certify(&second, &namespace, &rotated),
                record: record(&third_key).await.unwrap(),
            })
            .unwrap();
            let restore = |sources: &[&[u8]], through| {
                restore_mldsa65_schedule(
                    &anchor,
                    &first_evidence,
                    sources.iter().copied().map(Ok),
                    through,
                )
            };
            assert!(matches!(
                restore(&[&bytes], 3),
                Err(ClientError::Finalization(
                    LightBlockError::UntrustedFinalityEpoch(3)
                ))
            ));
            assert!(restore(&[&third_evidence, &bytes], 3).is_err());
            assert!(restore(&[&bytes, &bytes, &third_evidence], 3).is_err());
            let restored = restore(&[&bytes, &third_evidence], 3).unwrap();
            let genesis_trust = vera_domain::GenesisTrust {
                chain_id: 1,
                consensus_key: deployment.key(),
                epoch_length: anchor.epoch_length,
            };
            let pin = vera_domain::Mldsa65ActivationPin {
                epoch: 1,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                commitment: anchor.activation_commitment,
                archive: None,
            };
            let from_genesis = vera_permission::mldsa65::verify_mldsa65_activation_from_genesis(
                &first_evidence,
                &genesis_trust,
                &pin,
            )
            .unwrap();
            assert_eq!(from_genesis.genesis(), genesis);
            assert_eq!(from_genesis.activation_epoch(), 1);
            for wrong in [
                vera_domain::Mldsa65ActivationPin {
                    epoch: 2,
                    ..pin.clone()
                },
                vera_domain::Mldsa65ActivationPin {
                    commitment: B256::repeat_byte(9),
                    ..pin.clone()
                },
            ] {
                assert!(
                    vera_permission::mldsa65::verify_mldsa65_activation_from_genesis(
                        &first_evidence,
                        &genesis_trust,
                        &wrong,
                    )
                    .is_err()
                );
            }
            let other_genesis = vera_domain::GenesisTrust {
                consensus_key: vera_domain::testing::TestDeployment::new(99).key(),
                ..genesis_trust
            };
            assert!(
                vera_permission::mldsa65::verify_mldsa65_activation_from_genesis(
                    &first_evidence,
                    &other_genesis,
                    &pin,
                )
                .is_err()
            );

            // The committee's key matches; a signature that does not sign the block is refused.
            let genuine = certify(&second, &namespace, &rotated);
            assert_eq!(restored.finalized_block(&genuine).unwrap(), second);
            let mut tampered = genuine.clone();
            let last = tampered.finalization.pop().unwrap();
            tampered
                .finalization
                .push(if last == '0' { '1' } else { '0' });
            assert_eq!(
                restored.finalized_block(&tampered),
                Err(LightBlockError::InvalidCertificate)
            );
            let foreign = certify(&block, &namespace, &rotated);
            let mut substituted = genuine.clone();
            substituted.finalization = foreign.finalization.clone();
            assert!(restored.finalized_block(&substituted).is_err());
            {
                use vera_client::service_finality::ServiceFinality;
                let service = tempfile::tempdir().unwrap();
                let dir = service.path();
                let evidence = Mldsa65EvidenceStore::new(dir.join("evidence"));
                let mut config = serde_json::json!({
                    "genesis": genesis.0,
                    "epoch_length": anchor.epoch_length,
                    "historical_key": vera_domain::encode_consensus_key(&anchor.historical_key),
                    "required_through": 2
                });
                let pin = serde_json::json!({
                    "epoch": 1,
                    "scheme": "ml-dsa-65",
                    "commitment": anchor.activation_commitment
                });
                std::fs::write(dir.join("anchor.json"), config.to_string()).unwrap();
                std::fs::write(dir.join("mldsa65-activation.json"), pin.to_string()).unwrap();
                evidence.store_activation(&anchor, &first_evidence).unwrap();
                assert!(ServiceFinality::load(dir).is_err());
                config["required_through"] = json!(1);
                std::fs::write(dir.join("anchor.json"), config.to_string()).unwrap();
                let running = ServiceFinality::load(dir).unwrap();
                let reader = running.clone();
                let successor = dir.join("evidence/epoch-00000000000000000002.json");
                assert!(running.finalized_block(&genuine).is_err());
                std::fs::write(&successor, &third_evidence).unwrap();
                running.evidence_staged();
                assert!(running.finalized_block_signed(&genuine).is_err());
                let mut third = deployment.block(6, genesis.0, 0, root);
                third.context.round = Round::new(Epoch::new(3), View::new(6));
                third.context.leader = identity.clone();
                let later = certify(&third, &namespace, &rotated);
                std::fs::write(
                    dir.join("evidence/epoch-00000000000000000003.json"),
                    &third_evidence,
                )
                .unwrap();
                assert!(reader.finalized_block(&later).is_err());
                std::fs::write(&successor, &bytes).unwrap();
                std::thread::scope(|scope| {
                    scope.spawn(|| assert_eq!(reader.finalized_block(&later).unwrap(), third));
                    assert_eq!(running.finalized_block_signed(&later).unwrap().0, third);
                });
                assert_eq!(running.finalized_block_signed(&genuine).unwrap().0, second);
                std::fs::remove_file(&successor).unwrap();
                assert_eq!(reader.finalized_block(&genuine).unwrap(), second);
                assert!(reader.finalized_block(&substituted).is_err());
                std::fs::write(&successor, &bytes).unwrap();
                config["required_through"] = json!(2);
                std::fs::write(dir.join("anchor.json"), config.to_string()).unwrap();
                let service_trust = ServiceFinality::load(dir).unwrap();
                assert!(service_trust.check(&anchor.historical_key, None).is_err());
                service_trust
                    .check(&anchor.historical_key, Some(genesis))
                    .unwrap();
                assert!(
                    service_trust
                        .check(&anchor.historical_key, Some(BlockId(B256::ZERO)))
                        .is_err()
                );
                assert!(service_trust.finalized_block(&genuine).is_ok());
                assert!(service_trust.finalized_block(&substituted).is_err());
            }
            let live_home = tempfile::tempdir().unwrap();
            let live_store = Mldsa65EvidenceStore::new(live_home.path().join("finality-evidence"));
            live_store
                .store_activation(&anchor, &first_evidence)
                .unwrap();
            let responses = Arc::new(Mutex::new(std::collections::VecDeque::from([
                (
                    "0x2",
                    serde_json::from_slice::<Value>(&third_evidence).unwrap(),
                ),
                ("0x2", serde_json::from_slice(&bytes).unwrap()),
                ("0x3", serde_json::from_slice(&third_evidence).unwrap()),
            ])));
            let replies = Arc::clone(&responses);
            let rpc = Router::new().route(
                "/",
                post(move |Json(request): Json<Value>| {
                    let replies = Arc::clone(&replies);
                    async move {
                        assert_eq!(request["method"], "vera_getMldsa65CommitteeEvidence");
                        let (epoch, result) = replies.lock().unwrap().pop_front().unwrap();
                        assert_eq!(request["params"], json!([epoch]));
                        Json(json!({"jsonrpc": "2.0", "id": request["id"], "result": result}))
                    }
                }),
            );
            let listener = ::tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = ::tokio::spawn(async move { axum::serve(listener, rpc).await.unwrap() });
            let client = Arc::new(VeraClient::new(endpoint));
            let live = Mldsa65LiveFinality::new(
                live_store.restore(&anchor, 1).unwrap(),
                client.clone(),
                live_store.clone(),
            );
            let second_certificate = certify(&second, &namespace, &rotated);
            assert!(live.refresh_one(3).await.is_err());
            assert!(matches!(
                live.finalized_block(&second_certificate),
                Err(LightBlockError::UntrustedFinalityEpoch(2))
            ));
            assert!(live_store.archived_evidence(1, 2).unwrap().is_none());
            assert!(live.refresh_one(3).await.unwrap());
            assert_eq!(live.finalized_block(&second_certificate).unwrap().height, 4);
            assert!(live_store.archived_evidence(1, 3).unwrap().is_none());
            assert!(!live.refresh_one(2).await.unwrap());
            let (a, b) = ::tokio::join!(live.refresh_one(3), live.refresh_one(3));
            assert_ne!(a.unwrap(), b.unwrap());
            assert_eq!(
                live_store.restore(&anchor, 3).unwrap().commitment(),
                restored.commitment()
            );
            assert!(responses.lock().unwrap().is_empty());
            let delayed_store = Mldsa65EvidenceStore::new(live_home.path().join("delayed"));
            delayed_store
                .store_activation(&anchor, &first_evidence)
                .unwrap();
            let delayed_client = client.clone();
            let delayed = Mldsa65LiveFinality::new(
                delayed_store.restore(&anchor, 1).unwrap(),
                client,
                delayed_store.clone(),
            );
            responses.lock().unwrap().extend([
                ("0x2", serde_json::from_slice(&bytes).unwrap()),
                ("0x3", Value::Null),
                ("0x3", serde_json::from_slice(&third_evidence).unwrap()),
            ]);
            assert!(matches!(
                delayed.refresh_through(3).await,
                Err(Mldsa65EvidenceError::MissingArchivedEpoch(3))
            ));
            assert!(delayed_store.archived_evidence(1, 2).unwrap().is_some());
            assert!(delayed_store.archived_evidence(1, 3).unwrap().is_none());
            assert!(delayed.refresh_through(3).await.unwrap());
            assert_eq!(
                delayed_store.restore(&anchor, 3).unwrap().commitment(),
                restored.commitment()
            );
            assert!(responses.lock().unwrap().is_empty());
            responses.lock().unwrap().extend([
                ("0x1", serde_json::from_slice(&first_evidence).unwrap()),
                ("0x2", serde_json::from_slice(&bytes).unwrap()),
                ("0x3", serde_json::from_slice(&third_evidence).unwrap()),
            ]);
            let fetched = delayed_client
                .mldsa65_finality(&genesis_trust, &pin, 3)
                .await
                .unwrap();
            assert_eq!(fetched.commitment(), restored.commitment());
            assert!(responses.lock().unwrap().is_empty());
            responses.lock().unwrap().push_back(("0x1", Value::Null));
            assert!(matches!(
                delayed_client
                    .mldsa65_finality(&genesis_trust, &pin, 1)
                    .await,
                Err(Mldsa65EvidenceError::MissingArchivedEpoch(1))
            ));
            server.abort();
            let transport_anchor = TransportAnchor {
                genesis,
                epoch_length: anchor.epoch_length,
                activation_epoch: 1,
                commitment: transport_initial
                    .transport_publication_digest()
                    .unwrap()
                    .into(),
            };
            let transport_activation = serde_json::to_vec(&RecordResponse {
                revision: deployment.light_block(&initial),
                record: record(TRANSPORT_CHECKPOINT_KEY).await.unwrap(),
            })
            .unwrap();
            let initial_transport = TransportDirectory::verify_activation(
                &transport_activation,
                &transport_anchor,
                &restored,
            )
            .unwrap();
            assert_eq!(
                initial_transport.identities()[0].1,
                transport_initial.validators[0].public_key
            );
            assert!(
                TransportDirectory::verify_activation(
                    &first_evidence,
                    &transport_anchor,
                    &restored
                )
                .is_err()
            );
            let wrong_anchor = TransportAnchor {
                commitment: transport_initial.publication_digest().unwrap().into(),
                ..transport_anchor
            };
            assert!(
                TransportDirectory::verify_activation(
                    &transport_activation,
                    &wrong_anchor,
                    &restored
                )
                .is_err()
            );
            let transport_record = record(&transport_second).await.unwrap();
            let early_transport_rotation = serde_json::to_vec(&RecordResponse {
                revision: certify(&block, &namespace, &first),
                record: transport_record.clone(),
            })
            .unwrap();
            assert!(matches!(
                initial_transport.verify_successor(&early_transport_rotation, &restored),
                Err(ClientError::InvalidResponse(
                    "transport directory requires direct finality at the predecessor boundary"
                ))
            ));
            let mut boundary = deployment.block(3, genesis.0, 0, root);
            boundary.context.leader = identity.clone();
            boundary.context.round = Round::new(Epoch::new(1), View::new(3));
            let transport_rotation = serde_json::to_vec(&RecordResponse {
                revision: certify(&boundary, &namespace, &first),
                record: transport_record,
            })
            .unwrap();
            let second_transport = initial_transport
                .verify_successor(&transport_rotation, &restored)
                .unwrap();
            assert_eq!(second_transport.epoch(), 2);
            assert_eq!(
                second_transport.identities()[0].1,
                rotated_transport.public_key()
            );
            assert!(
                initial_transport
                    .verify_successor(&bytes, &restored)
                    .is_err()
            );
            boundary = deployment.block(5, genesis.0, 0, root);
            boundary.context.leader = identity.clone();
            boundary.context.round = Round::new(Epoch::new(2), View::new(5));
            let transport_continuation = serde_json::to_vec(&RecordResponse {
                revision: certify(&boundary, &namespace, &rotated),
                record: record(&transport_third).await.unwrap(),
            })
            .unwrap();
            assert!(
                initial_transport
                    .verify_successor(&transport_continuation, &restored)
                    .is_err()
            );
            let third_transport = second_transport
                .verify_successor(&transport_continuation, &restored)
                .unwrap();
            assert_eq!(third_transport.identities(), second_transport.identities());
            let worker_home = tempfile::tempdir().unwrap();
            let mut worker = vera_client::NativeWorker::open(
                worker_home.path(),
                71,
                |_| Err::<zeroize::Zeroizing<Vec<u8>>, _>("worker key not yet created"),
                |_, _| Ok::<_, &'static str>(()),
            )
            .unwrap();
            let wire = worker
                .prepare(
                    alloy_primitives::Address::ZERO,
                    alloy_primitives::Bytes::new(),
                )
                .unwrap()
                .to_vec();
            let tx = vera_domain::Tx::new(wire.clone().into());
            let submission = vera_domain::NativeRequest::decode_wire(&wire)
                .unwrap()
                .native()
                .tx_id()
                .0;
            let receipts = vec![vera_domain::ExecutionReceipt::new(
                submission,
                true,
                0,
                0,
                Vec::new(),
            )];
            let mut execution = second.clone();
            execution.txs = vec![tx];
            execution.receipt_commitment = vera_domain::receipt_commitment(1, &receipts);
            let executed = vera_domain::ReceiptResponse {
                revision: certify(&execution, &namespace, &rotated),
                gas_limit: 1,
                receipts,
            };
            assert!(
                worker
                    .acknowledge(&executed, &anchor.historical_key)
                    .is_err()
            );
            assert_eq!(worker.pending(), Some(wire.as_slice()));
            assert_eq!(worker.next_sequence(), 0);
            assert!(worker.acknowledge(&executed, &restored).unwrap().success());
            assert!(worker.pending().is_none());
            assert_eq!(worker.next_sequence(), 1);

            let transport_disk = tempfile::tempdir().unwrap();
            let transport_store = TransportEvidenceStore::new(transport_disk.path());
            let archive = VeraClient::new("http://127.0.0.1:1");
            let unused_evidence_path = transport_disk.path().join("invalid-horizon");
            let unused = Mldsa65EvidenceStore::new(&unused_evidence_path);
            assert!(matches!(
                archive
                    .restore_mldsa65_from_archive(&unused, &anchor, 1, u64::MAX)
                    .await,
                Err(Mldsa65EvidenceError::Evidence(
                    ClientError::InvalidResponse("required epoch exceeds the block height range")
                ))
            ));
            assert!(matches!(
                archive
                    .restore_transport_from_archive(
                        &TransportEvidenceStore::new(&unused_evidence_path),
                        &transport_anchor,
                        u64::MAX,
                        Arc::new(anchor.historical_key),
                    )
                    .await,
                Err(Mldsa65EvidenceError::Evidence(
                    ClientError::InvalidResponse("required epoch exceeds the block height range")
                ))
            ));
            assert!(!unused_evidence_path.exists());
            assert!(
                transport_store
                    .store_activation(&wrong_anchor, &transport_activation, &restored)
                    .is_err()
            );
            assert!(
                transport_store
                    .archived_evidence(&transport_anchor, 1)
                    .unwrap()
                    .is_none()
            );
            let first_transport = transport_store
                .store_activation(&transport_anchor, &transport_activation, &restored)
                .unwrap();
            assert!(
                transport_store
                    .store_successor(&first_transport, &transport_continuation, &restored)
                    .is_err()
            );
            assert!(
                transport_store
                    .archived_evidence(&transport_anchor, 2)
                    .unwrap()
                    .is_none()
            );
            let second_transport = transport_store
                .store_successor(&first_transport, &transport_rotation, &restored)
                .unwrap();
            transport_store
                .store_successor(&second_transport, &transport_continuation, &restored)
                .unwrap();
            let reopened = TransportEvidenceStore::new(transport_disk.path());
            assert_eq!(
                reopened
                    .restore(&transport_anchor, 3, &restored)
                    .unwrap()
                    .identities(),
                third_transport.identities(),
            );
            let (predecessor, current) = reopened
                .restore_pair(&transport_anchor, 3, &restored)
                .unwrap();
            assert_eq!(predecessor.unwrap().epoch(), 2);
            assert_eq!(current.epoch(), 3);
            let restored_activation = reopened.restore(&transport_anchor, 1, &restored).unwrap();
            assert_eq!(restored_activation.epoch(), 1);
            let latest = reopened
                .restore_local_successors(restored_activation, &restored)
                .unwrap();
            assert_eq!(latest.epoch(), 3);
            assert_eq!(latest.identities(), third_transport.identities());
            std::fs::write(
                transport_disk
                    .path()
                    .join("epoch-00000000000000000004.json"),
                &transport_continuation,
            )
            .unwrap();
            assert!(
                reopened
                    .restore_local_successors(latest, &restored)
                    .is_err()
            );
            std::fs::remove_file(
                transport_disk
                    .path()
                    .join("epoch-00000000000000000004.json"),
            )
            .unwrap();
            boundary = deployment.block(7, genesis.0, 0, root);
            boundary.context.leader = identity.clone();
            boundary.context.round = Round::new(Epoch::new(3), View::new(7));
            let fourth_evidence = serde_json::to_vec(&RecordResponse {
                revision: certify(&boundary, &namespace, &rotated),
                record: record(&transport_fourth).await.unwrap(),
            })
            .unwrap();
            reopened
                .store_successor(&third_transport, &fourth_evidence, &restored)
                .unwrap();
            // Both recent directories still authenticate without an older boundary proof.
            std::fs::remove_file(
                transport_disk
                    .path()
                    .join("epoch-00000000000000000002.json"),
            )
            .unwrap();
            let (previous, current) = reopened
                .restore_pair(&transport_anchor, 4, &restored)
                .unwrap();
            assert_eq!(previous.unwrap().epoch(), 3);
            assert_eq!(current.epoch(), 4);
            assert_eq!(current.identities(), third_transport.identities());
            // A normalized directory is never sufficient by itself.
            std::fs::write(
                transport_disk
                    .path()
                    .join("directory-00000000000000000003.bin"),
                b"invalid",
            )
            .unwrap();
            assert!(
                reopened
                    .restore_pair(&transport_anchor, 4, &restored)
                    .is_err()
            );
            let home = tempfile::tempdir().unwrap();
            let evidence_dir = home.path().join("finality-evidence");
            let disk = Mldsa65EvidenceStore::new(&evidence_dir);
            assert!(disk.restore_for_startup(&anchor, 1, 0).unwrap().is_none());
            assert!(matches!(
                disk.restore_for_startup(&anchor, 1, 1),
                Err(Mldsa65EvidenceError::Read { .. })
            ));
            assert!(disk.store_successor(&anchor, 2, &bytes).is_err());
            let wrong_anchor = Mldsa65ScheduleAnchor {
                activation_commitment: B256::ZERO,
                ..anchor
            };
            assert!(
                disk.store_activation(&wrong_anchor, &first_evidence)
                    .is_err()
            );
            assert!(!evidence_dir.exists());
            disk.store_activation(&anchor, &first_evidence).unwrap();
            disk.store_activation(&anchor, &first_evidence).unwrap();
            assert!(matches!(
                disk.restore_for_startup(&anchor, 2, 0),
                Err(Mldsa65EvidenceError::ActivationEpoch {
                    configured: 2,
                    certified: 1,
                })
            ));
            assert!(disk.store_successor(&anchor, 3, &third_evidence).is_err());
            disk.store_successor(&anchor, 2, &bytes).unwrap();
            assert!(disk.restore(&anchor, 3).is_err());
            disk.store_successor(&anchor, 3, &third_evidence).unwrap();
            disk.store_successor(&anchor, 3, &third_evidence).unwrap();
            let reopened = Mldsa65EvidenceStore::new(&evidence_dir);
            assert_eq!(
                reopened
                    .restore_for_startup(&anchor, 1, 1)
                    .unwrap()
                    .unwrap()
                    .commitment(),
                restored.commitment(),
                "evidence can be durable before the corresponding execution cursor"
            );
            assert!(matches!(
                reopened.restore_for_startup(&anchor, 1, 4),
                Err(Mldsa65EvidenceError::Read { .. })
            ));
            assert_eq!(
                reopened.restore(&anchor, 3).unwrap().commitment(),
                restored.commitment()
            );
            assert_eq!(
                reopened.restore(&anchor, 2).unwrap().commitment(),
                restore(&[&bytes], 2).unwrap().commitment()
            );
            let successor_file = evidence_dir.join("epoch-00000000000000000003.json");
            std::fs::write(&successor_file, b"incomplete").unwrap();
            assert!(reopened.restore_for_startup(&anchor, 1, 1).is_err());
            assert!(reopened.restore(&anchor, 3).is_err());
            assert!(
                reopened
                    .store_successor(&anchor, 3, &third_evidence)
                    .is_err()
            );
            assert_eq!(std::fs::read(&successor_file).unwrap(), b"incomplete");
            std::fs::File::create(&successor_file)
                .unwrap()
                .set_len(vera_permission::RECORD_RESPONSE_BYTES as u64 + 1)
                .unwrap();
            assert!(matches!(
                reopened.restore(&anchor, 3),
                Err(Mldsa65EvidenceError::TooLarge(_))
            ));
            assert_eq!(
                restored
                    .checkpoints()
                    .map(|entry| entry.epoch)
                    .collect::<Vec<_>>(),
                [1, 2, 3]
            );
            let mut third = deployment.block(6, genesis.0, 0, root);
            third.context.round = Round::new(Epoch::new(3), View::new(6));
            third.context.leader = identity;
            assert_eq!(
                restored
                    .finalized_block(&certify(&third, &namespace, &rotated))
                    .unwrap(),
                third
            );
            assert!(
                restored
                    .finalized_block(&certify(&third, &namespace, &first))
                    .is_err()
            );
            let wrong = serde_json::to_vec(&RecordResponse {
                revision: certify(&third, &namespace, &rotated),
                record: record(&wrong_key).await.unwrap(),
            })
            .unwrap();
            assert!(matches!(
                verify_mldsa65_successor(&wrong, &restored, 4),
                Err(ClientError::InvalidResponse(
                    "ML-DSA successor digest differs from predecessor"
                ))
            ));
            response.record.key = successor_checkpoint_key(3).into();
            assert!(
                verify_mldsa65_successor(&serde_json::to_vec(&response).unwrap(), &trust, 2)
                    .is_err()
            );
        },
    );
}
