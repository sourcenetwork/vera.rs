//! Reads certified in an epoch the live schedule does not trust yet follow it there first.

#![cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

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
use rand10::{SeedableRng as _, rngs::StdRng};
use serde_json::{Value, json};
use vera_backend::native::{self, NativeStateSet};
use vera_client::{
    VeraClient,
    administration::{
        Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65LiveFinality, Mldsa65ScheduleAnchor,
        PublishedCheckpoint, ValidatorKey,
    },
};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{Block, BlockId, LightBlock, Mldsa65Checkpoint, testing::TestDeployment};
use vera_light_client::{HttpWsTransport, ModuleId, ProofClient};
use vera_modules::vera::mldsa65::{CHECKPOINT_KEY, successor_checkpoint_key};
use vera_permission::RecordResponse;

const KEY: &[u8] = b"policy/objs/policy-1";

fn certify(block: &Block, namespace: &Namespace, key: &SigningKey) -> LightBlock {
    let proposal = Proposal::new(block.context.round, block.context.parent.0, block.digest());
    let message = union_unique(&namespace.finalize, &proposal.encode());
    let signature = key.sign(&message, &mut StdRng::seed_from_u64(5)).unwrap();
    let mut finalization = proposal.encode().to_vec();
    finalization.extend_from_slice(&Signers::new(1, [Participant::new(0)]).unwrap().encode());
    finalization.extend_from_slice(&vec![signature].encode());
    LightBlock::from_parts(block, &finalization, &[])
}

#[test]
fn a_record_read_follows_the_live_schedule_into_a_successor_epoch() {
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let deployment = TestDeployment::new(61);
            let genesis = BlockId(B256::repeat_byte(6));
            let identity = ed25519::PrivateKey::from_seed(62).public_key();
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
            let published = |epoch, signing_key: &SigningKey| PublishedCheckpoint {
                genesis_id: genesis.0.0,
                epoch,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                validators: vec![ValidatorKey {
                    identity: identity.as_ref().try_into().unwrap(),
                    public_key: signing_key.public_key(),
                }],
            };
            let set = NativeStateSet::init(
                context.child("live"),
                native::state_config("live", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let mut checkpoints = vec![
                (
                    CHECKPOINT_KEY.to_vec(),
                    Some(borsh::to_vec(&published(1, &first)).unwrap()),
                ),
                (
                    successor_checkpoint_key(2),
                    Some(borsh::to_vec(&published(2, &rotated)).unwrap()),
                ),
            ];
            checkpoints.sort_by(|a, b| a.0.cmp(&b.0));
            let entries = [
                vec![(KEY.to_vec(), Some(b"allowed".to_vec()))],
                vec![],
                checkpoints,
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
            let root = vera_modules::module_state::combine_module_roots(&[
                states.0.root().0,
                states.1.root().0,
                states.2.root().0,
                states.3.root().0,
            ]);
            let record = |module, key| {
                native::record_proof_at(
                    [&states.0, &states.1, &states.2, &states.3],
                    root,
                    module,
                    key,
                )
            };
            let activation_evidence = serde_json::to_vec(&RecordResponse {
                revision: deployment.light_block(&deployment.block(1, genesis.0, 0, root)),
                record: record(ModuleId::Vera, CHECKPOINT_KEY).await.unwrap(),
            })
            .unwrap();
            let successor_key = successor_checkpoint_key(2);
            let mut boundary = deployment.block(2, genesis.0, 0, root);
            boundary.context.round = Round::new(Epoch::new(1), View::new(2));
            boundary.context.leader = identity.clone();
            let successor = serde_json::to_value(RecordResponse {
                revision: certify(&boundary, &namespace, &first),
                record: record(ModuleId::Vera, &successor_key).await.unwrap(),
            })
            .unwrap();
            let mut later = deployment.block(4, genesis.0, 0, root);
            later.context.round = Round::new(Epoch::new(2), View::new(4));
            later.context.leader = identity;
            let read = serde_json::to_value(RecordResponse {
                revision: certify(&later, &namespace, &rotated),
                record: record(ModuleId::Acp, KEY).await.unwrap(),
            })
            .unwrap();

            let archived = Arc::new(AtomicBool::new(false));
            let asked = Arc::new(Mutex::new(Vec::new()));
            let rpc = Router::new().route("/", {
                let (archived, asked) = (Arc::clone(&archived), Arc::clone(&asked));
                post(move |Json(request): Json<Value>| {
                    let (archived, asked) = (Arc::clone(&archived), Arc::clone(&asked));
                    let (successor, read) = (successor.clone(), read.clone());
                    async move {
                        let method = request["method"].as_str().unwrap().to_owned();
                        let result = match method.as_str() {
                            "vera_getMldsa65CommitteeEvidence" => {
                                assert_eq!(request["params"], json!(["0x2"]));
                                if archived.load(Ordering::Relaxed) {
                                    successor
                                } else {
                                    Value::Null
                                }
                            }
                            "vera_getCurrentRecordProof" => read,
                            other => panic!("unexpected RPC: {other}"),
                        };
                        asked.lock().unwrap().push(method);
                        Json(json!({"jsonrpc": "2.0", "id": request["id"], "result": result}))
                    }
                })
            });
            let listener = ::tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = ::tokio::spawn(async move { axum::serve(listener, rpc).await.unwrap() });

            let home = tempfile::tempdir().unwrap();
            let store = Mldsa65EvidenceStore::new(home.path().join("finality-evidence"));
            store
                .store_activation(&anchor, &activation_evidence)
                .unwrap();
            let live = Arc::new(Mldsa65LiveFinality::new(
                store.restore(&anchor, 1).unwrap(),
                Arc::new(VeraClient::new(endpoint.clone())),
                store.clone(),
            ));
            let client = ProofClient::with_live_finality(
                Arc::new(HttpWsTransport::calls_only(&endpoint).unwrap()),
                live,
            );

            let error = client
                .fetch_and_verify_record(ModuleId::Acp, KEY, 4)
                .await
                .unwrap_err();
            assert!(matches!(
                error.downcast_ref(),
                Some(Mldsa65EvidenceError::MissingArchivedEpoch(2))
            ));
            assert!(store.archived_evidence(1, 2).unwrap().is_none());
            assert_eq!(
                *asked.lock().unwrap(),
                [
                    "vera_getCurrentRecordProof",
                    "vera_getMldsa65CommitteeEvidence"
                ]
            );

            archived.store(true, Ordering::Relaxed);
            asked.lock().unwrap().clear();
            let response = client
                .fetch_and_verify_record(ModuleId::Acp, KEY, 4)
                .await
                .unwrap();
            assert_eq!(
                response.record.value.as_deref().map(|value| &value[..]),
                Some(&b"allowed"[..])
            );
            assert_eq!(
                *asked.lock().unwrap(),
                [
                    "vera_getCurrentRecordProof",
                    "vera_getMldsa65CommitteeEvidence"
                ]
            );

            asked.lock().unwrap().clear();
            client
                .fetch_and_verify_record(ModuleId::Acp, KEY, 4)
                .await
                .unwrap();
            assert_eq!(*asked.lock().unwrap(), ["vera_getCurrentRecordProof"]);
            server.abort();
        },
    );
}
