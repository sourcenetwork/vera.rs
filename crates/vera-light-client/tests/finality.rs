//! Finality, freshness and evidence checks against mock nodes serving certified revisions.

#![cfg(not(target_arch = "wasm32"))]

use std::{sync::Arc, time::Duration};

use alloy_primitives::B256;
use axum::{Json, Router, extract::State, routing::post};
use commonware_codec::{Decode as _, Encode as _};
use commonware_consensus::{
    simplex::types::{Finalization, Finalize, Proposal},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Digestible as _, Signer as _,
    bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{sharing::Mode, variant::MinSig},
    },
    ed25519,
};
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TestRng, non_empty, ordered::Set};
use futures::{SinkExt as _, StreamExt as _};
use parking_lot::RwLock;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use vera_domain::{
    Ancestry, Block, BlockId, ConsensusContext, ConsensusDigest, EpochMaterial,
    LIGHT_BLOCK_NAMESPACE, LightConsensusScheme,
};
use vera_light_client::{
    AcpCache, AcpLightClient, AcpTransport, ConsensusPublicKey, FreshnessPolicy, GossipHeader,
    HeaderStream, LightBlock, ModuleId, ProofClient, ReceiptResponse, RecordProof, TransportError,
};

const HEIGHT: u64 = 10;
/// The freshness of clients in tests that are not about it. A fixture's
/// revision is stamped before its state is built, which on a loaded machine
/// can take longer than the default window.
const UNHURRIED: FreshnessPolicy = FreshnessPolicy {
    max_age: Duration::from_secs(3_600),
    max_future_skew: Duration::from_secs(15),
};
const KEY: &[u8] = b"policy/objs/policy-1";

struct Fixture {
    light: LightBlock,
    proof: RecordProof,
    key: String,
    root: B256,
    points: std::collections::BTreeMap<Vec<u8>, RecordProof>,
    policy_prefixes: std::collections::BTreeMap<Vec<u8>, vera_permission::PolicyPrefixProof>,
    permission: Option<vera_permission::PermissionProof>,
    receipts: Option<ReceiptResponse>,
    delay: Duration,
}

fn fixture(seed: u64) -> Fixture {
    fixture_records(seed, vec![(KEY.to_vec(), b"allowed".to_vec())])
}

fn fixture_records(seed: u64, records: Vec<(Vec<u8>, Vec<u8>)>) -> Fixture {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fixture_records_at(seed, records, timestamp, HEIGHT)
}

fn fixture_records_at(
    seed: u64,
    records: Vec<(Vec<u8>, Vec<u8>)>,
    timestamp: u64,
    height: u64,
) -> Fixture {
    build_fixture(seed, records, timestamp, height, 0, None)
}

fn build_fixture(
    seed: u64,
    records: Vec<(Vec<u8>, Vec<u8>)>,
    timestamp: u64,
    height: u64,
    operations: usize,
    assignment_prefix: Option<(String, Vec<u8>)>,
) -> Fixture {
    let (root, points, proof, policy_prefixes) = std::thread::spawn(move || {
        use commonware_glue::stateful::db::DatabaseSet;
        use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
        use commonware_utils::{NZU16, NZUsize};
        use vera_backend::native::{self, NativeStateSet};

        let directory = tempfile::tempdir().unwrap();
        tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
            |context| async move {
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                let set = NativeStateSet::init(
                    context.child("proof"),
                    native::state_config("proof", cache),
                    None,
                )
                .await;
                let mut changes: Vec<_> = records
                    .iter()
                    .map(|(k, v)| (k.clone(), Some(v.clone())))
                    .collect();
                changes.sort_by(|a, b| a.0.cmp(&b.0));
                let readers = set.readers();
                let _set = set
                    .apply(
                        native::prepare(
                            native::NativeStateSet::new_batches(&readers).await.unwrap(),
                            [changes, vec![], vec![], vec![]],
                        )
                        .await
                        .unwrap(),
                    )
                    .await;
                let (a, b, h, n) = futures::try_join!(
                    readers.0.read(),
                    readers.1.read(),
                    readers.2.read(),
                    readers.3.read()
                )
                .unwrap();
                let roots = [a.root().0, b.root().0, h.root().0, n.root().0];
                let root = vera_modules::module_state::combine_module_roots(&roots);
                let mut points = std::collections::BTreeMap::new();
                let mut policy_prefixes = std::collections::BTreeMap::new();
                let proof = native::record_proof_at([&a, &b, &h, &n], root, ModuleId::Acp, KEY)
                    .await
                    .unwrap();
                if let Some((policy, prefix)) = assignment_prefix {
                    let proof_for_prefix =
                        native::policy_prefix_proof_at([&a, &b, &h, &n], root, &policy, &prefix)
                            .await
                            .unwrap();
                    points.insert(
                        vera_modules::acp::keys::policy_key(&policy),
                        proof_for_prefix.policy.clone(),
                    );
                    policy_prefixes.insert(prefix, proof_for_prefix);
                    return (root, points, proof, policy_prefixes);
                }
                for (key, value) in records {
                    if key.starts_with(vera_modules::acp::keys::RELATIONSHIP_PREFIX) {
                        let record: vera_modules::acp::types::RelationshipRecord =
                            serde_json::from_slice(&value).unwrap();
                        let policy = native::record_proof_at(
                            [&a, &b, &h, &n],
                            root,
                            ModuleId::Acp,
                            &vera_modules::acp::keys::policy_key(&record.policy_id),
                        )
                        .await
                        .unwrap();
                        let object = vera_permission::Object {
                            resource: record.relationship.object.resource.to_string(),
                            id: record.relationship.object.id.to_string(),
                        };
                        let mut prefixes = vec![
                            key.clone(),
                            vera_modules::acp::keys::relationship_target_prefix(
                                &record.policy_id,
                                record.generations.target,
                            ),
                            vera_permission::object_owner_prefix(&record.policy_id, &object)
                                .unwrap(),
                            vera_modules::acp::keys::relationship_policy_prefix(&record.policy_id),
                        ];
                        if let Some(value) = &policy.value {
                            let current: vera_modules::acp::types::PolicyRecord =
                                serde_json::from_slice(value).unwrap();
                            if let Ok(pair) = current.relations.pair(&record.relationship) {
                                let incarnation = if record.relationship.relation.as_str()
                                    == "owner"
                                {
                                    0
                                } else {
                                    let point = native::record_proof_at(
                                        [&a, &b, &h, &n],
                                        root,
                                        ModuleId::Acp,
                                        &vera_modules::acp::object_state::key(
                                            &record.policy_id,
                                            &object.resource,
                                            &object.id,
                                        ),
                                    )
                                    .await
                                    .unwrap();
                                    point
                                        .value
                                        .as_deref()
                                        .map(|value| vera_modules::acp::object_state::decode(value))
                                        .transpose()
                                        .unwrap()
                                        .unwrap_or(0)
                                };
                                prefixes.push(
                                    vera_modules::acp::keys::relationship_generation_key(
                                        &record.policy_id,
                                        pair,
                                        &vera_modules::acp::keys::relationship_storage_key(
                                            &record.relationship,
                                            incarnation,
                                        ),
                                    ),
                                );
                            }
                        }
                        for prefix in prefixes {
                            // Keep stale physical rows so client verification, not this fixture,
                            // must reject retired generations or incarnations.
                            let physical = native::prefix_proof_at(
                                [&a, &b, &h, &n],
                                root,
                                ModuleId::Acp,
                                &prefix,
                            )
                            .await
                            .unwrap();
                            let evidence = physical
                                .verify(
                                    root,
                                    ModuleId::Acp,
                                    &prefix,
                                    vera_permission::RECORD_PROOF_BYTES,
                                )
                                .unwrap();
                            let mut object_keys = std::collections::BTreeSet::new();
                            for entry in evidence.entries {
                                if let Some(key) = vera_permission::relationship_object_key(
                                    &record.policy_id,
                                    &entry.key,
                                    &entry.value,
                                )
                                .unwrap()
                                {
                                    object_keys.insert(key);
                                }
                            }
                            let mut objects = Vec::new();
                            for key in object_keys {
                                objects.push(
                                    native::record_proof_at(
                                        [&a, &b, &h, &n],
                                        root,
                                        ModuleId::Acp,
                                        &key,
                                    )
                                    .await
                                    .unwrap(),
                                );
                            }
                            let proof = vera_permission::PolicyPrefixProof {
                                policy: policy.clone(),
                                objects,
                                prefix: physical,
                            };
                            policy_prefixes.insert(prefix, proof);
                        }
                    }
                    let proof =
                        native::record_proof_at([&a, &b, &h, &n], root, ModuleId::Acp, &key)
                            .await
                            .unwrap();
                    points.insert(key, proof);
                }

                (root, points, proof, policy_prefixes)
            },
        )
    })
    .join()
    .unwrap();

    let block = Block {
        context: ConsensusContext {
            round: Round::new(Epoch::zero(), View::new(height)),
            leader: ed25519::PrivateKey::from_seed(seed).public_key(),
            parent: (View::new(height - 1), ConsensusDigest::from([3; 32])),
        },
        parent: BlockId(B256::repeat_byte(3)),
        height,
        ancestry: ancestry(height),
        timestamp,
        term: 0,
        module_state_root: root,
        txs: (0..operations)
            .map(|index| vera_domain::Tx::new(index.to_be_bytes().to_vec().into()))
            .collect(),
        payload: None,
        native_targets: Default::default(),
        receipt_commitment: B256::ZERO,
    };
    let (light, key) = certify(seed, &block);
    Fixture {
        light,
        proof,
        key,
        root,
        points,
        policy_prefixes,
        permission: None,
        receipts: None,
        delay: Duration::ZERO,
    }
}

/// An ancestry that fits a block at `height`; the light client checks the
/// block's certificate, not the chain the ancestry commits to.
fn ancestry(height: u64) -> Ancestry {
    let peak = ConsensusDigest::from([0x5a; 32]);
    Ancestry::from_peaks(vec![peak; height.count_ones() as usize])
}

/// Finalize `block` under the single-validator deployment of `seed`, returning
/// its light block and the deployment's consensus key.
fn certify(seed: u64, block: &Block) -> (LightBlock, String) {
    let identity = ed25519::PrivateKey::from_seed(seed).public_key();
    let players = Set::from_iter_dedup([identity.clone()]);
    let (output, shares) =
        deal::<MinSig, _, N3f1>(TestRng::new(seed), Mode::NonZeroCounter, players.clone()).unwrap();
    let key = hex::encode(output.public().public().encode());
    let signer = LightConsensusScheme::signer(
        LIGHT_BLOCK_NAMESPACE,
        players.clone(),
        output.public().clone(),
        shares.get_value(&identity).unwrap().clone(),
    )
    .unwrap();
    let material = EpochMaterial::new(players, output.public().clone());
    let vote = Finalize::sign(
        &signer,
        Proposal::new(block.context.round, block.context.parent.0, block.digest()),
    )
    .unwrap();
    let votes = [vote];
    let finalization =
        Finalization::from_finalizes(&signer, non_empty![@votes.iter()], &Sequential).unwrap();
    (
        LightBlock::from_parts(block, &finalization.encode(), &material.encode()),
        key,
    )
}

fn respond(f: &Fixture, method: &str, params: &serde_json::Value) -> serde_json::Value {
    match method {
        "vera_getLightBlock" => serde_json::to_value(&f.light).unwrap(),
        "vera_getCurrentRecordProof" => {
            let key = params[1].as_str().unwrap();
            let key = hex::decode(key.trim_start_matches("0x")).unwrap();
            let proof = if key == KEY {
                &f.proof
            } else {
                f.points.get(&key).unwrap_or(&f.proof)
            };
            serde_json::to_value(vera_permission::RecordResponse {
                revision: f.light.clone(),
                record: proof.clone(),
            })
            .unwrap()
        }
        "vera_getCurrentPolicyPrefixProof" => {
            let prefix = params[1].as_str().unwrap();
            let prefix = hex::decode(prefix.trim_start_matches("0x")).unwrap();
            serde_json::to_value(vera_permission::PolicyPrefixResponse {
                revision: f.light.clone(),
                proof: f.policy_prefixes[&prefix].clone(),
            })
            .unwrap()
        }
        "vera_getCurrentPermissionProof" => {
            serde_json::to_value(vera_permission::PermissionResponse {
                revision: f.light.clone(),
                proof: f.permission.as_ref().unwrap().clone(),
            })
            .unwrap()
        }
        "vera_getReceiptProof" => serde_json::to_value(&f.receipts).unwrap(),
        "vera_getMldsa65CommitteeEvidence" => serde_json::Value::Null,
        method => panic!("unexpected RPC: {method}"),
    }
}

struct Server {
    url: String,
    fixture: Arc<RwLock<Fixture>>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(fixture: Fixture) -> Self {
        let fixture = Arc::new(RwLock::new(fixture));
        let app = Router::new()
            .route(
                "/",
                post(
                    |State(f): State<Arc<RwLock<Fixture>>>,
                     Json(request): Json<serde_json::Value>| async move {
                        let (result, delay) = {
                            let f = f.read();
                            let method = request["method"].as_str().unwrap();
                            (respond(&f, method, &request["params"]), f.delay)
                        };
                        tokio::time::sleep(delay).await;
                        Json(serde_json::json!({"jsonrpc":"2.0", "id":1, "result":result}))
                    },
                ),
            )
            .with_state(fixture.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { url, fixture, task }
    }

    fn client(&self) -> ProofClient {
        ProofClient::from_hex(&self.url, &self.fixture.read().key).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn proof_is_bound_to_requested_revision_module_and_key() {
    let server = Server::start(fixture(42)).await;
    let client = server.client();
    let fetch = || client.fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT);
    assert!(fetch().await.unwrap().record.value.is_some());
    assert!(
        client
            .fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT + 1)
            .await
            .is_err()
    );
    server.fixture.write().light.height += 1;
    assert!(fetch().await.is_err());
    server.fixture.write().light.height = HEIGHT;
    assert!(
        client
            .fetch_and_verify_record(ModuleId::Bulletin, KEY, HEIGHT)
            .await
            .is_err()
    );
    assert!(
        client
            .fetch_and_verify_record(ModuleId::Acp, b"other", HEIGHT)
            .await
            .is_err()
    );
    server.fixture.write().proof.value = Some(vec![0].into());
    assert!(fetch().await.is_err());
}

#[tokio::test]
async fn endpoint_cannot_supply_its_own_trust_key() {
    let server = Server::start(fixture(42)).await;
    let client = server.client();
    *server.fixture.write() = fixture(99);
    assert!(client.verified_state(HEIGHT).await.is_err());
    for key in ["", "xyz", "00", &"00".repeat(96)] {
        assert!(ProofClient::from_hex(&server.url, key).is_err());
    }
}

#[tokio::test]
async fn forged_header_cannot_publish_a_root_or_seed_the_cache() {
    let server = Server::start(fixture(42)).await;
    let light = server.fixture.read().light.clone();
    let header = GossipHeader {
        chain_id: 9001,
        height: HEIGHT,
        block_hash: light.block_hash.parse().unwrap(),
        parent_hash: light.parent_hash.parse().unwrap(),
        timestamp: light.timestamp,
        term: 0,
        module_state_root: B256::repeat_byte(99),
        tx_count: 0,
        publisher_index: 0,
        signature: vec![],
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", listener.local_addr().unwrap());
    let other_subscription_header = GossipHeader {
        module_state_root: light.module_state_root.parse().unwrap(),
        ..header.clone()
    };
    let (send, mut receive) = tokio::sync::mpsc::channel::<GossipHeader>(4);
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
        let request = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let request: serde_json::Value = serde_json::from_str(&request).unwrap();
        assert_eq!(request["method"], "vera_subscribeHeaders");
        assert_eq!(request["params"], serde_json::json!([]));
        ws.send(Message::Text(
            serde_json::json!({"jsonrpc":"2.0", "id":1, "result":"1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        ws.send(Message::Text(
            serde_json::json!({
                "jsonrpc":"2.0", "method":"vera_header",
                "params":{"subscription":"other", "result":other_subscription_header}
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        while let Some(header) = receive.recv().await {
            let msg = serde_json::json!({"jsonrpc":"2.0", "method":"vera_header", "params":{"subscription":"1", "result":header}});
            ws.send(Message::Text(msg.to_string().into()))
                .await
                .unwrap();
        }
    });
    let key = server.fixture.read().key.clone();
    let client = AcpLightClient::new_with_freshness(
        &server.url,
        &ws_url,
        vera_light_client::decode_consensus_key(&key).unwrap(),
        10,
        UNHURRIED,
    )
    .await
    .unwrap();
    send.send(header.clone()).await.unwrap();
    assert!(
        client
            .wait_for_height(HEIGHT, Duration::from_millis(300))
            .await
            .is_err()
    );
    assert!(client.header_chain().state().is_none());
    assert!(client.read_policy("policy-1").await.is_err());
    assert!(client.cache().is_empty());
    let root = server.fixture.read().root;
    // Far enough outside the window that the time this test takes to rebuild
    // its fixtures cannot bring either back inside it.
    let window = UNHURRIED.max_age.as_secs();
    for timestamp in [light.timestamp - 2 * window, light.timestamp + window] {
        *server.fixture.write() = fixture_records_at(
            42,
            vec![(KEY.to_vec(), b"allowed".to_vec())],
            timestamp,
            HEIGHT,
        );
        let bad_time = server.fixture.read().light.clone();
        send.send(GossipHeader {
            module_state_root: root,
            block_hash: bad_time.block_hash.parse().unwrap(),
            // An unauthenticated notification cannot repair a signed stale timestamp.
            timestamp: light.timestamp,
            term: 0,
            ..header.clone()
        })
        .await
        .unwrap();
        assert!(
            client
                .wait_for_height(HEIGHT, Duration::from_millis(100))
                .await
                .is_err()
        );
        assert!(client.header_chain().state().is_none());
    }
    *server.fixture.write() = fixture_records_at(
        42,
        vec![(KEY.to_vec(), b"allowed".to_vec())],
        light.timestamp,
        HEIGHT,
    );
    send.send(GossipHeader {
        module_state_root: root,
        ..header.clone()
    })
    .await
    .unwrap();
    let sync = client
        .wait_for_height(HEIGHT, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(sync.module_state_root, server.fixture.read().root);
    let record = client.read_policy("policy-1").await.unwrap();
    assert_eq!(record.value.as_deref(), Some(b"allowed".as_slice()));
    assert_eq!(record.module_state_root, root);
    assert!(record.proof.is_some());
    let cached = client.read_policy("policy-1").await.unwrap();
    assert_eq!(cached.value, record.value);
    assert_eq!(cached.module_state_root, root);
    assert!(cached.proof.is_none());
    tokio::time::pause();
    tokio::time::advance(UNHURRIED.max_age + Duration::from_secs(1)).await;
    tokio::time::resume();
    // Replaying the same valid certificate must not renew a cached grant.
    send.send(GossipHeader {
        module_state_root: root,
        ..header.clone()
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        client
            .read_policy("policy-1")
            .await
            .unwrap_err()
            .to_string()
            .contains("stale")
    );
    assert!(
        client
            .wait_for_height(HEIGHT, Duration::from_millis(100))
            .await
            .is_err()
    );
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    *server.fixture.write() = fixture_records_at(
        42,
        vec![(KEY.to_vec(), b"allowed".to_vec())],
        timestamp,
        HEIGHT + 1,
    );
    let renewed = server.fixture.read().light.clone();
    send.send(GossipHeader {
        height: HEIGHT + 1,
        block_hash: renewed.block_hash.parse().unwrap(),
        timestamp,
        term: 0,
        module_state_root: renewed.module_state_root.parse().unwrap(),
        ..header
    })
    .await
    .unwrap();
    client
        .wait_for_height(HEIGHT + 1, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(
        client
            .read_policy("policy-1")
            .await
            .unwrap()
            .value
            .as_deref(),
        Some(b"allowed".as_slice())
    );
    client.cache().clear();
    *server.fixture.write() = fixture_records_at(
        42,
        vec![(KEY.to_vec(), b"changed".to_vec())],
        timestamp,
        HEIGHT + 2,
    );
    let current = client.read_policy("policy-1").await.unwrap();
    assert_eq!(current.value.as_deref(), Some(b"changed".as_slice()));
    assert_eq!(current.verified_at_height, HEIGHT + 2);
    assert_eq!(client.header_chain().latest_height(), HEIGHT + 2);
    assert_eq!(
        client.read_policy("policy-1").await.unwrap().value,
        current.value
    );
    task.abort();
    tokio::time::pause();
    tokio::time::advance(UNHURRIED.max_age + Duration::from_secs(1)).await;
    assert!(client.read_policy("policy-1").await.is_err());
}

#[test]
fn delayed_proof_cannot_restore_a_revoked_cache_entry() {
    let cache = AcpCache::new(10);
    let old_root = B256::repeat_byte(1);
    let new_root = B256::repeat_byte(2);
    cache.insert("key", Some(Arc::from([1])), HEIGHT, old_root);
    assert_eq!(cache.invalidate_stale(new_root), 1);
    cache.insert("key", Some(Arc::from([1])), HEIGHT, old_root);
    assert!(cache.get("key", HEIGHT + 1, new_root).is_none());
    assert!(cache.get("key", HEIGHT - 1, old_root).is_none());
    assert!(cache.get("key", HEIGHT + 11, old_root).is_none());
    cache.insert("key", None, HEIGHT + 1, new_root);
    assert!(
        cache
            .get("key", HEIGHT + 1, new_root)
            .unwrap()
            .value
            .is_none()
    );
}

#[tokio::test]
async fn permission_requests_replay_verified_records_and_reject_removed_coverage() {
    verify_permission_records("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK").await;
}

#[tokio::test]
async fn provider_actor_permissions_reject_missing_evidence_and_stale_state() {
    verify_permission_records(&format!("did:opk:{}", "ab".repeat(32))).await;
}

async fn verify_permission_records(owner: &str) {
    use vera_modules::{
        acp::{
            AcpModule,
            types::{PolicyCmd, PolicyMarshalingType, PolicyNonce},
        },
        kv_store::ModuleKvStore,
    };
    use vera_permission::{
        AccessRequest, Actor, Object, Operation, PERMISSION_LIMITS, PermissionProof,
        PermissionRead, RecordRead,
    };
    let mut module = AcpModule::new();
    let owner = owner.parse().unwrap();
    let policy = module
        .create_policy(
            &owner,
            "name: documents\nresources:\n  - name: file\n    permissions:\n      - name: read\n",
            PolicyMarshalingType::ShortYaml,
            PolicyNonce::default(),
        )
        .unwrap()
        .policy
        .id
        .to_string();
    module
        .direct_policy_cmd(
            &owner,
            &policy,
            PolicyCmd::RegisterObject(Object {
                resource: "file".into(),
                id: "report".into(),
            }),
        )
        .unwrap();
    let request = AccessRequest {
        actor: Actor(owner),
        operations: vec![Operation {
            object: Object {
                resource: "file".into(),
                id: "report".into(),
            },
            permission: "read".into(),
        }],
    };
    let block = vera_modules::types::BlockExecCtx {
        deployment_id: 9001,
        timestamp: vera_modules::types::Timestamp {
            seconds: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            block_height: HEIGHT,
        },
        ..Default::default()
    };
    let tx = vera_modules::types::TxExecCtx {
        sequence: 7,
        signer: request.actor.0.to_string(),
        tx_hash: vec![1; 32],
    };
    let decision = module
        .check_access(&request.actor.0, &policy, &request, &block, &tx)
        .unwrap();
    let expected_decision = vera_light_client::DecisionRequest {
        deployment_id: 9001,
        policy_id: policy.clone(),
        creator: tx.signer,
        creator_sequence: tx.sequence,
        request: request.clone(),
    };
    let reads = vera_permission::capture_reads(
        module.store().clone(),
        &policy,
        &request,
        PERMISSION_LIMITS,
    )
    .unwrap();
    let mut data = fixture_records(42, module.store().prefix_scan(b""));
    let proof = PermissionProof {
        roots: Some(data.proof.roots),
        reads: reads
            .into_iter()
            .map(|read| {
                let RecordRead::Key(key) = read else {
                    panic!("owner requires only point evidence")
                };
                let point = &data.points[&key];
                PermissionRead::CurrentPoint {
                    key: point.key.clone(),
                    value: point.value.clone(),
                    proof: point.proof.clone(),
                }
            })
            .collect(),
    };
    data.permission = Some(proof.clone());
    let light = data.light.clone();
    let trusted = data.key.clone();
    let server = Server::start(data).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
        let request = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let request: serde_json::Value = serde_json::from_str(&request).unwrap();
        assert_eq!(request["method"], "vera_subscribeHeaders");
        assert_eq!(request["params"], serde_json::json!([]));
        ws.send(Message::Text(
            serde_json::json!({"jsonrpc":"2.0", "id":1, "result":"1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let header = GossipHeader {
            chain_id: 9001,
            height: HEIGHT,
            block_hash: light.block_hash.parse().unwrap(),
            parent_hash: light.parent_hash.parse().unwrap(),
            timestamp: light.timestamp,
            term: 0,
            module_state_root: light.module_state_root.parse().unwrap(),
            tx_count: 0,
            publisher_index: 0,
            signature: vec![],
        };
        ws.send(Message::Text(serde_json::json!({"jsonrpc":"2.0", "method":"vera_header", "params":{"subscription":"1", "result":header}}).to_string().into())).await.unwrap();
        while ws.next().await.is_some() {}
    });
    let client = AcpLightClient::from_hex(&server.url, &ws_url, &trusted, 10)
        .await
        .unwrap();
    client
        .wait_for_height(HEIGHT, Duration::from_secs(3))
        .await
        .unwrap();
    assert!(client.verify_access(&policy, &request).await.unwrap());
    assert_eq!(
        client
            .verify_access_decision(&expected_decision)
            .await
            .unwrap(),
        decision
    );
    let mut wrong_submission = expected_decision.clone();
    wrong_submission.creator_sequence += 1;
    assert!(
        client
            .verify_access_decision(&wrong_submission)
            .await
            .is_err()
    );
    for index in 0..proof.reads.len() {
        let mut incomplete = proof.clone();
        incomplete.reads.remove(index);
        server.fixture.write().permission = Some(incomplete);
        assert!(client.verify_access(&policy, &request).await.is_err());
    }
    server.fixture.write().permission = Some(proof);
    let mut wrong = request.clone();
    wrong.actor = Actor(
        "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
            .parse()
            .unwrap(),
    );
    assert!(client.verify_access(&policy, &wrong).await.is_err());
    assert!(client.verify_access(&policy, &request).await.unwrap());
    let age = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .saturating_sub(Duration::from_secs(server.fixture.read().light.timestamp));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(29).saturating_sub(age)).await;
    tokio::time::resume();
    assert!(client.header_chain().fresh_state().is_ok());
    server.fixture.write().delay = Duration::from_secs(3);
    let error = client.verify_access(&policy, &request).await.unwrap_err();
    assert!(error.to_string().contains("stale"), "{error:?}");
    task.abort();
}

#[tokio::test]
async fn oversized_header_frames_and_fragmented_messages_close_without_publishing() {
    use tokio_tungstenite::tungstenite::protocol::frame::{
        Frame,
        coding::{Data, OpCode},
    };
    for fragmented in [false, true] {
        let data = fixture(42);
        let trusted = data.key.clone();
        let header = GossipHeader {
            chain_id: 9001,
            height: HEIGHT,
            block_hash: data.light.block_hash.parse().unwrap(),
            parent_hash: data.light.parent_hash.parse().unwrap(),
            timestamp: data.light.timestamp,
            term: 0,
            module_state_root: data.root,
            tx_count: 0,
            publisher_index: 0,
            signature: vec![],
        };
        let mut message = vec![b' '; vera_light_client::header_sync::HEADER_MESSAGE_BYTES + 1];
        message.extend(serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0", "method":"vera_header", "params":{"subscription":"1", "result":header}})).unwrap());
        let server = Server::start(data).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_url = format!("ws://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            let request = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let request: serde_json::Value = serde_json::from_str(&request).unwrap();
            assert_eq!(request["method"], "vera_subscribeHeaders");
            assert_eq!(request["params"], serde_json::json!([]));
            ws.send(Message::Text(
                serde_json::json!({"jsonrpc":"2.0", "id":1, "result":"1"})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            if fragmented {
                let second = message.split_off(message.len() / 2);
                assert!(message.len() < vera_light_client::header_sync::HEADER_MESSAGE_BYTES);
                assert!(second.len() < vera_light_client::header_sync::HEADER_MESSAGE_BYTES);
                let _ = ws
                    .send(Message::Frame(Frame::message(
                        message,
                        OpCode::Data(Data::Text),
                        false,
                    )))
                    .await;
                let _ = ws
                    .send(Message::Frame(Frame::message(
                        second,
                        OpCode::Data(Data::Continue),
                        true,
                    )))
                    .await;
            } else {
                let _ = ws
                    .send(Message::Text(String::from_utf8(message).unwrap().into()))
                    .await;
            }
            let response = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap();
            assert!(
                matches!(response, None | Some(Err(_)) | Some(Ok(Message::Close(_)))),
                "{response:?}"
            );
        });
        let client = AcpLightClient::from_hex(&server.url, &ws_url, &trusted, 10)
            .await
            .unwrap();
        task.await.unwrap();
        assert!(client.header_chain().state().is_none());
        assert!(client.cache().is_empty());
    }
}

#[tokio::test]
async fn epoch_end_reproposal_preserves_requested_state_and_timestamp() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut f = fixture_records_at(
        42,
        vec![(KEY.to_vec(), b"allowed".to_vec())],
        now - 60,
        HEIGHT,
    );
    let target_time = f.light.timestamp;
    let parent = Block::decode_cfg(
        hex::decode(f.light.block.trim_start_matches("0x")).unwrap(),
        &vera_domain::BlockCfg {
            max_txs: 64,
            tx: vera_domain::TxCfg {
                max_tx_bytes: 65_536,
            },
        },
    )
    .unwrap();
    let mut child = parent.clone();
    child.parent = parent.id();
    child.height += 1;
    child.ancestry = parent
        .ancestry
        .extended(parent.height, &parent.id())
        .unwrap();
    child.timestamp += 60;
    child.module_state_root = B256::repeat_byte(99);
    child.context.parent = (parent.context.round.view(), parent.digest());
    child.context.round = Round::new(Epoch::new(1), View::new(1));
    let identity = ed25519::PrivateKey::from_seed(42).public_key();
    let players = Set::from_iter_dedup([identity.clone()]);
    let (output, shares) =
        deal::<MinSig, _, N3f1>(TestRng::new(42), Mode::NonZeroCounter, players.clone()).unwrap();
    child.payload = Some(vera_domain::DkgPayload::EpochInfo(
        vera_domain::epoch::EpochInfo {
            outcome: vera_domain::epoch::EpochOutcome::Success,
            epoch: Epoch::new(2),
            output: output.clone(),
            players: players.clone(),
            next_players: players.clone(),
            directory: commonware_utils::sequence::Unit,
        },
    ));
    let signer = LightConsensusScheme::signer(
        LIGHT_BLOCK_NAMESPACE,
        players,
        output.public().clone(),
        shares.get_value(&identity).unwrap().clone(),
    )
    .unwrap();
    let vote = Finalize::sign(
        &signer,
        Proposal::new(
            Round::new(Epoch::new(1), View::new(3)),
            View::new(2),
            child.digest(),
        ),
    )
    .unwrap();
    let finalization =
        Finalization::from_finalizes(&signer, non_empty![&vote], &Sequential).unwrap();
    f.light.finalization = format!("0x{}", hex::encode(finalization.encode()));
    f.light.descendants = vec![format!("0x{}", hex::encode(child.encode()))];
    let root = f.root;
    let server = Server::start(f).await;
    let client = server.client();
    let state = client.verified_state(HEIGHT).await.unwrap();
    assert_eq!(state.height, HEIGHT);
    assert_eq!(state.timestamp, target_time);
    assert_eq!(state.module_state_root, root);
    let record = client
        .fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT)
        .await
        .unwrap();
    assert_eq!(
        record.revision.module_state_root.parse::<B256>().unwrap(),
        root
    );
    server.fixture.write().light.descendants.clear();
    assert!(client.verified_state(HEIGHT).await.is_err());
}

#[tokio::test]
async fn current_protocol_revision_count_is_verified_and_bounded() {
    for operations in [256, 257] {
        let data = build_fixture(
            42,
            vec![(KEY.to_vec(), b"allowed".to_vec())],
            1_700_000_000,
            HEIGHT,
            operations,
            None,
        );
        let expected_root = data.root;
        let server = Server::start(data).await;
        let result = server.client().verified_state(HEIGHT).await;
        if operations == 256 {
            assert_eq!(result.unwrap().module_state_root, expected_root);
        } else {
            assert!(result.is_err());
        }
    }
}

#[tokio::test]
async fn an_unreachable_node_is_reported_with_the_method_and_the_http_error() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let client = ProofClient::from_hex(&url, &fixture(42).key).unwrap();

    let error = client.verified_state(HEIGHT).await.unwrap_err();
    assert_eq!(error.to_string(), "fetching light block");
    let cause = error.downcast_ref::<reqwest::Error>().unwrap();
    assert!(cause.is_connect(), "{error:?}");
    assert!(
        format!("{error:#}").starts_with(&format!(
            "fetching light block: vera_getLightBlock request: {cause}: "
        )),
        "{error:#}"
    );

    let error = client
        .fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "vera_getCurrentRecordProof request");
    assert!(error.downcast_ref::<reqwest::Error>().unwrap().is_connect());
}

#[path = "support/object_registration.rs"]
mod object_registration;

#[path = "support/policy_liveness.rs"]
mod policy_liveness;

#[path = "support/receipts_and_terms.rs"]
mod receipts_and_terms;

#[path = "support/term_certificates.rs"]
mod term_certificates;

/// The error a transport returns for a call to the named method.
type Failure = fn(&'static str) -> TransportError;

/// Serves fixture responses and caller-supplied headers with no socket.
struct FixtureTransport {
    fixture: Arc<RwLock<Fixture>>,
    headers: parking_lot::Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<GossipHeader>>>,
    failure: parking_lot::Mutex<Option<Failure>>,
}

impl AcpTransport for FixtureTransport {
    fn call(
        &self,
        method: &'static str,
        params: serde_json::Value,
        max_bytes: usize,
    ) -> futures::future::BoxFuture<'_, Result<serde_json::Value, TransportError>> {
        if let Some(failure) = *self.failure.lock() {
            return Box::pin(async move { Err(failure(method)) });
        }
        let result = respond(&self.fixture.read(), method, &params);
        Box::pin(async move {
            let size = serde_json::to_vec(&result)
                .map_err(TransportError::other)?
                .len();
            if size > max_bytes {
                return Err(TransportError::ResponseTooLarge { method });
            }
            Ok(result)
        })
    }

    fn subscribe_headers(
        &self,
    ) -> futures::future::BoxFuture<'_, Result<HeaderStream, TransportError>> {
        let headers = self.headers.lock().take();
        Box::pin(async move {
            let headers =
                headers.ok_or_else(|| TransportError::other("headers already subscribed"))?;
            Ok(futures::stream::unfold(headers, |mut headers| async move {
                headers.recv().await.map(|header| (Ok(header), headers))
            })
            .boxed())
        })
    }
}

#[cfg(feature = "post-quantum")]
#[tokio::test]
async fn receipt_requests_the_successor_committee_before_any_header_is_seen() {
    use commonware_codec::{Copying, DecodeExt as _};
    use vera_client::administration::{
        Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65LiveFinality,
    };
    use vera_domain::{Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust};

    const SEED: u64 = 42;
    const SUCCESSOR: u64 = 4;
    let mut fixture = fixture(SEED);
    let trusted = ConsensusPublicKey::decode(Copying(&hex::decode(&fixture.key).unwrap())).unwrap();
    let mut block = vera_domain::verify_finalized_block(&fixture.light, &trusted).unwrap();
    block.height = SUCCESSOR * (HEIGHT + 1);
    block.ancestry = ancestry(block.height);
    block.context.round = Round::new(Epoch::new(SUCCESSOR), View::new(block.height));
    let (revision, _) = certify(SEED, &block);
    fixture.receipts = Some(ReceiptResponse {
        revision,
        gas_limit: 0,
        receipts: Vec::new(),
    });
    let server = Server::start(fixture).await;
    let transport = Arc::new(FixtureTransport {
        fixture: server.fixture.clone(),
        headers: parking_lot::Mutex::new(None),
        failure: parking_lot::Mutex::new(None),
    });
    let schedule = || {
        let checkpoint = Mldsa65Checkpoint {
            genesis: BlockId(B256::repeat_byte(0x55)),
            epoch: SUCCESSOR - 1,
            scheme: vera_domain::CommitteeScheme::MlDsa65,
            validators: vec![(ed25519::PrivateKey::from_seed(SEED).public_key(), [1; 1952])],
        };
        let activation = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap();
        Mldsa65TransitionTrust::new(
            trusted,
            activation,
            std::num::NonZeroU64::new(HEIGHT + 1).unwrap(),
        )
    };

    let submission = B256::repeat_byte(0x21);
    let fixed = ProofClient::with_transition(transport.clone(), schedule());
    let error = fixed
        .fetch_and_verify_receipt(submission)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<vera_domain::ReceiptResponseError>(),
        Some(vera_domain::ReceiptResponseError::Finality(
            vera_domain::LightBlockError::UntrustedFinalityEpoch(SUCCESSOR),
        ))
    ));

    let directory = tempfile::tempdir().unwrap();
    let live = ProofClient::with_live_finality(
        transport,
        Arc::new(Mldsa65LiveFinality::new(
            schedule(),
            Arc::new(vera_client::VeraClient::new(&server.url)),
            Mldsa65EvidenceStore::new(directory.path()),
        )),
    );
    let error = live.fetch_and_verify_receipt(submission).await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<Mldsa65EvidenceError>(),
        Some(Mldsa65EvidenceError::MissingArchivedEpoch(SUCCESSOR))
    ));
}

#[cfg(feature = "post-quantum")]
#[tokio::test]
async fn transition_client_rejects_legacy_proofs_at_the_activation_epoch() {
    use commonware_codec::{Copying, DecodeExt as _};
    use vera_domain::{Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust};

    let fixture = Arc::new(RwLock::new(fixture(42)));
    let trusted: ConsensusPublicKey = {
        let key = hex::decode(&fixture.read().key).unwrap();
        ConsensusPublicKey::decode(Copying(&key)).unwrap()
    };
    let checkpoint = Mldsa65Checkpoint {
        genesis: BlockId(B256::repeat_byte(0x55)),
        epoch: 1,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![(ed25519::PrivateKey::from_seed(42).public_key(), [1; 1952])],
    };
    let trust = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap();
    let client = ProofClient::with_transition(
        Arc::new(FixtureTransport {
            fixture: fixture.clone(),
            headers: parking_lot::Mutex::new(None),
            failure: parking_lot::Mutex::new(None),
        }),
        Mldsa65TransitionTrust::new(trusted, trust, commonware_utils::NZU64!(11)),
    );
    let record = client
        .fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT)
        .await
        .unwrap();
    let parent = vera_domain::verify_finalized_block(&record.revision, &trusted).unwrap();
    let mut child = parent.clone();
    child.parent = parent.id();
    child.height += 1;
    child.ancestry = ancestry(child.height);
    child.context.round = Round::new(Epoch::new(1), View::new(HEIGHT + 1));
    let (legacy_at_activation, _) = certify(42, &child);
    assert!(vera_domain::verify_finalized_block(&legacy_at_activation, &trusted).is_ok());
    {
        let mut from_server = fixture.write();
        from_server.light.descendants = vec![legacy_at_activation.block];
        from_server.light.finalization = legacy_at_activation.finalization;
        from_server.light.epoch_material = legacy_at_activation.epoch_material;
    }

    let error = client.verified_state(HEIGHT).await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<vera_domain::LightBlockError>(),
        Some(vera_domain::LightBlockError::EpochMaterial(_))
    ));
    let error = client
        .fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<vera_permission::PermissionError>(),
        Some(vera_permission::PermissionError::Finalization(
            vera_domain::LightBlockError::EpochMaterial(_)
        ))
    ));
}

#[tokio::test]
async fn injected_transport_is_verified_like_a_network_endpoint() {
    let fixture = Arc::new(RwLock::new(fixture(42)));
    let (light, key) = {
        let fixture = fixture.read();
        (fixture.light.clone(), fixture.key.clone())
    };
    let (send, receive) = tokio::sync::mpsc::unbounded_channel();
    let transport = Arc::new(FixtureTransport {
        fixture: fixture.clone(),
        headers: parking_lot::Mutex::new(Some(receive)),
        failure: parking_lot::Mutex::new(None),
    });
    let client = AcpLightClient::with_transport(
        transport,
        vera_light_client::decode_consensus_key(&key).unwrap(),
        10,
        UNHURRIED,
    )
    .unwrap();

    let genuine = GossipHeader {
        chain_id: 9001,
        height: HEIGHT,
        block_hash: light.block_hash.parse().unwrap(),
        parent_hash: light.parent_hash.parse().unwrap(),
        timestamp: light.timestamp,
        term: 0,
        module_state_root: light.module_state_root.parse().unwrap(),
        tx_count: 0,
        publisher_index: 0,
        signature: vec![],
    };
    // A header whose root the certified block does not carry is never published.
    send.send(GossipHeader {
        module_state_root: B256::repeat_byte(99),
        ..genuine.clone()
    })
    .unwrap();
    assert!(
        client
            .wait_for_height(HEIGHT, Duration::from_millis(300))
            .await
            .is_err()
    );
    assert!(client.header_chain().state().is_none());

    send.send(genuine).unwrap();
    let state = client
        .wait_for_height(HEIGHT, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        state.module_state_root,
        light.module_state_root.parse::<B256>().unwrap()
    );
    assert!(
        client
            .proof_client()
            .fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT)
            .await
            .unwrap()
            .record
            .value
            .is_some()
    );

    // The transport cannot substitute its own trust: a differently signed chain is rejected.
    *fixture.write() = self::fixture(99);
    assert!(client.proof_client().verified_state(HEIGHT).await.is_err());
    assert!(
        client
            .proof_client()
            .fetch_and_verify_record(ModuleId::Acp, KEY, HEIGHT)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn injected_transport_errors_reach_the_caller_with_their_text_and_type() {
    let fixture = fixture(42);
    let (light, key) = (fixture.light.clone(), fixture.key.clone());
    let (send, receive) = tokio::sync::mpsc::unbounded_channel();
    let transport = Arc::new(FixtureTransport {
        fixture: Arc::new(RwLock::new(fixture)),
        headers: parking_lot::Mutex::new(Some(receive)),
        failure: parking_lot::Mutex::new(None),
    });
    let client = AcpLightClient::with_transport(
        transport.clone(),
        vera_light_client::decode_consensus_key(&key).unwrap(),
        10,
        UNHURRIED,
    )
    .unwrap();
    send.send(GossipHeader {
        chain_id: 9001,
        height: HEIGHT,
        block_hash: light.block_hash.parse().unwrap(),
        parent_hash: light.parent_hash.parse().unwrap(),
        timestamp: light.timestamp,
        term: 0,
        module_state_root: light.module_state_root.parse().unwrap(),
        tx_count: 0,
        publisher_index: 0,
        signature: vec![],
    })
    .unwrap();
    client
        .wait_for_height(HEIGHT, Duration::from_secs(5))
        .await
        .unwrap();

    let failures: [(Failure, &str); 4] = [
        (
            |method| TransportError::Rpc {
                method,
                code: -32002,
                message: "busy".to_string(),
            },
            "vera_getCurrentRecordProof RPC error (-32002): busy",
        ),
        (
            |method| TransportError::ResponseTooLarge { method },
            "vera_getCurrentRecordProof response exceeds byte limit",
        ),
        (
            |method| TransportError::other(format!("{method}: node is not serving requests")),
            "vera_getCurrentRecordProof: node is not serving requests",
        ),
        (
            |_| TransportError::other(std::io::Error::other("node stopped")),
            "node stopped",
        ),
    ];
    for (failure, expected) in failures {
        *transport.failure.lock() = Some(failure);
        let error = client.read_policy("unread").await.unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(format!("{error:#}"), expected);
    }

    *transport.failure.lock() = Some(failures[0].0);
    let error = client.read_policy("unread").await.unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(TransportError::Rpc {
            method: "vera_getCurrentRecordProof",
            code: -32002,
            ..
        })
    ));
    let error = client
        .proof_client()
        .verified_state(HEIGHT)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "fetching light block");
    assert_eq!(
        format!("{error:#}"),
        "fetching light block: vera_getLightBlock RPC error (-32002): busy"
    );

    *transport.failure.lock() = None;
    assert!(client.proof_client().verified_state(HEIGHT).await.is_ok());
}
