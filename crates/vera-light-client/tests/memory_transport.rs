//! The light client against an in-memory node, natively and in WebAssembly.
//!
//! The same tests run under Tokio and, built for `wasm32-unknown-unknown`,
//! under `wasm-bindgen-test`, so header synchronization, freshness and record
//! verification are exercised on both targets with the same verifier. The
//! record proofs come from native QMDB storage (`tests/browser_fixture.rs`).

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use alloy_primitives::B256;
#[cfg(feature = "post-quantum")]
use commonware_codec::Encode as _;
use futures::{StreamExt as _, channel::mpsc};
use parking_lot::Mutex;
use serde_json::Value;
use vera_domain::{Block, testing::TestDeployment};
use vera_light_client::{
    AcpLightClient, AcpTransport, Clock, FreshnessPolicy, GossipHeader, HeaderStream, LightBlock,
    ModuleId, PlatformFuture, ProofClient, RecordProof, SystemClock, TransportError, platform,
};

#[cfg(not(target_arch = "wasm32"))]
use tokio::test as async_test;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as async_test;

const PRESENT: &[u8] = b"policy/objs/policy-1";
const ABSENT: &[u8] = b"policy/objs/policy-2";
const WAIT: Duration = Duration::from_secs(5);

struct Records {
    root: B256,
    proofs: HashMap<Vec<u8>, RecordProof>,
}

fn records() -> Records {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/browser-records.json")).unwrap();
    let proofs = fixture["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            let key = record["key"].as_str().unwrap().trim_start_matches("0x");
            (
                hex::decode(key).unwrap(),
                serde_json::from_value(record["proof"].clone()).unwrap(),
            )
        })
        .collect();
    Records {
        root: serde_json::from_value(fixture["root"].clone()).unwrap(),
        proofs,
    }
}

/// A node that answers each method with a fixed result and sends the headers
/// a test pushes.
#[derive(Default)]
struct Node {
    results: Mutex<HashMap<&'static str, Value>>,
    results_for: Mutex<HashMap<(&'static str, String), Value>>,
    asked: Mutex<Vec<&'static str>>,
    headers: Mutex<Option<mpsc::UnboundedReceiver<GossipHeader>>>,
}

impl Node {
    fn new() -> (Arc<Self>, mpsc::UnboundedSender<GossipHeader>) {
        let (sender, receiver) = mpsc::unbounded();
        let node = Self::default();
        *node.headers.lock() = Some(receiver);
        (Arc::new(node), sender)
    }

    fn answer(&self, method: &'static str, result: impl serde::Serialize) {
        self.results
            .lock()
            .insert(method, serde_json::to_value(result).unwrap());
    }

    #[cfg(feature = "post-quantum")]
    fn answer_for(&self, method: &'static str, params: Value, result: impl serde::Serialize) {
        self.results_for.lock().insert(
            (method, params.to_string()),
            serde_json::to_value(result).unwrap(),
        );
    }

    fn serve_record(&self, revision: &LightBlock, proof: &RecordProof) {
        self.answer(
            "vera_getCurrentRecordProof",
            vera_permission::RecordResponse {
                revision: revision.clone(),
                record: proof.clone(),
            },
        );
    }
}

impl AcpTransport for Node {
    fn call(
        &self,
        method: &'static str,
        params: Value,
        max_bytes: usize,
    ) -> PlatformFuture<'_, Result<Value, TransportError>> {
        self.asked.lock().push(method);
        let result = self
            .results_for
            .lock()
            .get(&(method, params.to_string()))
            .cloned()
            .or_else(|| self.results.lock().get(method).cloned());
        platform::boxed(async move {
            let result = result.ok_or(TransportError::Rpc {
                method,
                code: -32601,
                message: "Method not found".into(),
            })?;
            if serde_json::to_vec(&result).unwrap().len() > max_bytes {
                return Err(TransportError::ResponseTooLarge { method });
            }
            Ok(result)
        })
    }

    fn subscribe_headers(&self) -> PlatformFuture<'_, Result<HeaderStream, TransportError>> {
        let headers = self.headers.lock().take();
        platform::boxed(async move {
            let headers = headers.ok_or_else(|| TransportError::other("subscription ended"))?;
            Ok(platform::boxed_stream(headers.map(Ok)) as HeaderStream)
        })
    }
}

fn unix_now() -> u64 {
    SystemClock::default().unix_now().unwrap().as_secs()
}

/// A certified block at `height` committing to the fixture's state, stamped now.
fn revision(deployment: &TestDeployment, height: u64, root: B256) -> (Block, LightBlock) {
    let mut block = deployment.block(height, B256::repeat_byte(3), 0, root);
    block.timestamp = unix_now();
    let light = deployment.light_block(&block);
    (block, light)
}

#[async_test]
async fn follows_headers_and_reads_certified_records_and_absences() {
    let records = records();
    let deployment = TestDeployment::new(7);
    let (block, light) = revision(&deployment, 10, records.root);
    let (node, headers) = Node::new();
    node.answer("vera_getLightBlock", &light);
    let client = AcpLightClient::with_transport(
        node.clone(),
        deployment.key(),
        16,
        FreshnessPolicy::default(),
    )
    .unwrap();

    headers
        .unbounded_send(GossipHeader::from_block(&block, 1, 0))
        .unwrap();
    let state = client.wait_for_height(10, WAIT).await.unwrap();
    assert_eq!(state.module_state_root, records.root);

    node.serve_record(&light, &records.proofs[PRESENT]);
    let present = client
        .read_current_record(ModuleId::Acp, PRESENT)
        .await
        .unwrap();
    assert_eq!(
        present.record.value.as_deref().map(|value| &value[..]),
        Some(&b"allowed"[..])
    );

    node.serve_record(&light, &records.proofs[ABSENT]);
    let absent = client
        .read_current_record(ModuleId::Acp, ABSENT)
        .await
        .unwrap();
    assert!(absent.record.value.is_none());

    node.serve_record(&light, &records.proofs[PRESENT]);
    assert!(
        client
            .read_current_record(ModuleId::Acp, ABSENT)
            .await
            .is_err(),
        "a proof of another key must not answer for the requested one"
    );
    assert!(
        client
            .read_current_record(ModuleId::Vera, PRESENT)
            .await
            .is_err(),
        "a proof of another module must not answer for the requested one"
    );
}

#[async_test]
async fn a_header_certified_under_another_key_is_refused() {
    let records = records();
    let deployment = TestDeployment::new(7);
    let (block, light) = revision(&deployment, 10, records.root);
    let (node, headers) = Node::new();
    node.answer("vera_getLightBlock", &light);
    let client = AcpLightClient::with_transport(
        node.clone(),
        TestDeployment::new(8).key(),
        16,
        FreshnessPolicy::default(),
    )
    .unwrap();
    headers
        .unbounded_send(GossipHeader::from_block(&block, 1, 0))
        .unwrap();
    assert!(
        client
            .wait_for_height(10, Duration::from_millis(500))
            .await
            .is_err()
    );
    assert_eq!(client.header_chain().latest_height(), 0);
    assert!(node.asked.lock().contains(&"vera_getLightBlock"));
}

#[async_test]
async fn a_response_over_its_limit_is_refused() {
    let records = records();
    let deployment = TestDeployment::new(7);
    let (_, light) = revision(&deployment, 10, records.root);
    let (node, _headers) = Node::new();
    let mut oversized = light.clone();
    oversized.block = format!(
        "0x{}",
        "00".repeat(vera_light_client::rpc::LIGHT_BLOCK_RESPONSE_BYTES)
    );
    node.answer("vera_getLightBlock", &oversized);
    let client = ProofClient::with_transport(node, deployment.key());
    let error = client.verified_state(10).await.unwrap_err();
    assert!(
        matches!(
            error.root_cause().downcast_ref::<TransportError>(),
            Some(TransportError::ResponseTooLarge { .. })
        ),
        "{error:#}"
    );
}

/// A clock whose wall and monotonic readings a test sets; its timers are real.
struct ManualClock {
    unix_seconds: AtomicU64,
    monotonic_millis: AtomicU64,
}

impl ManualClock {
    fn at(unix_seconds: u64) -> Arc<Self> {
        Arc::new(Self {
            unix_seconds: AtomicU64::new(unix_seconds),
            monotonic_millis: AtomicU64::new(0),
        })
    }

    fn advance(&self, by: Duration) {
        self.unix_seconds.fetch_add(by.as_secs(), Ordering::SeqCst);
        self.monotonic_millis
            .fetch_add(u64::try_from(by.as_millis()).unwrap(), Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn unix_now(&self) -> Option<Duration> {
        Some(Duration::from_secs(
            self.unix_seconds.load(Ordering::SeqCst),
        ))
    }

    fn monotonic(&self) -> Duration {
        Duration::from_millis(self.monotonic_millis.load(Ordering::SeqCst))
    }

    fn sleep(&self, duration: Duration) -> PlatformFuture<'static, ()> {
        SystemClock::default().sleep(duration)
    }
}

#[async_test]
async fn a_supplied_clock_decides_freshness() {
    let records = records();
    let deployment = TestDeployment::new(7);
    let block = deployment.block(10, B256::repeat_byte(3), 0, records.root);
    let light = deployment.light_block(&block);
    let (node, headers) = Node::new();
    node.answer("vera_getLightBlock", &light);
    let clock = ManualClock::at(block.timestamp + 5);
    let client = AcpLightClient::with_clock(
        node.clone(),
        ProofClient::with_transport(node.clone(), deployment.key()),
        16,
        FreshnessPolicy::default(),
        clock.clone(),
    )
    .unwrap();
    headers
        .unbounded_send(GossipHeader::from_block(&block, 1, 0))
        .unwrap();
    client.wait_for_height(10, WAIT).await.unwrap();
    node.serve_record(&light, &records.proofs[PRESENT]);
    client
        .read_current_record(ModuleId::Acp, PRESENT)
        .await
        .unwrap();

    clock.advance(Duration::from_secs(30));
    let error = client.header_chain().fresh_state().unwrap_err();
    assert_eq!(
        error.to_string(),
        "verified revision is stale; wait for a fresh finalized revision"
    );
    assert!(
        client
            .read_current_record(ModuleId::Acp, PRESENT)
            .await
            .is_err()
    );
}

#[cfg(feature = "post-quantum")]
mod post_quantum {
    #[cfg(not(target_arch = "wasm32"))]
    mod handoff;
    use commonware_consensus::{
        simplex::{scheme::Namespace, types::Proposal},
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{Digestible as _, Signer as _, certificate::Signers, ed25519};
    use commonware_utils::{NZU64, Participant, union_unique};
    use rand10::{SeedableRng as _, rngs::StdRng};
    use vera_crypto::mldsa65::SigningKey;
    use vera_domain::{
        BlockId, CommitteeScheme, Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust,
    };
    use vera_light_client::{FollowError, FollowedSchedule};
    use vera_modules::vera::mldsa65::{CHECKPOINT_KEY, successor_checkpoint_key};

    use super::*;

    fn certify(block: &Block, namespace: &Namespace, key: &SigningKey) -> LightBlock {
        let proposal = Proposal::new(block.context.round, block.context.parent.0, block.digest());
        let message = union_unique(&namespace.finalize, &proposal.encode());
        let signature = key.sign(&message, &mut StdRng::seed_from_u64(5)).unwrap();
        let mut finalization = proposal.encode().to_vec();
        finalization.extend_from_slice(&Signers::new(1, [Participant::new(0)]).unwrap().encode());
        finalization.extend_from_slice(&vec![signature].encode());
        LightBlock::from_parts(block, &finalization, &[])
    }

    struct Schedule {
        deployment: TestDeployment,
        identity: ed25519::PublicKey,
        key: SigningKey,
        namespace: Namespace,
        trust: Mldsa65TransitionTrust,
    }

    /// BLS finality through epoch 0, ML-DSA-65 from epoch 1, two blocks an epoch.
    fn schedule() -> Schedule {
        let deployment = TestDeployment::new(61);
        let identity = ed25519::PrivateKey::from_seed(62).public_key();
        let key = SigningKey::from_seed(&[1; 32]);
        let checkpoint = Mldsa65Checkpoint {
            genesis: BlockId(B256::repeat_byte(6)),
            epoch: 1,
            scheme: CommitteeScheme::MlDsa65,
            validators: vec![(identity.clone(), key.public_key())],
        };
        let namespace = Namespace::new(&checkpoint.simplex_namespace());
        let trust = Mldsa65TransitionTrust::new(
            deployment.key(),
            Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap(),
            NZU64!(2),
        );
        Schedule {
            deployment,
            identity,
            key,
            namespace,
            trust,
        }
    }

    fn mldsa_block(schedule: &Schedule, height: u64, root: B256) -> Block {
        let mut block = schedule
            .deployment
            .block(height, B256::repeat_byte(6), 0, root);
        block.context.round = Round::new(Epoch::new(height / 2), View::new(height));
        block.context.leader = schedule.identity.clone();
        block.timestamp = unix_now();
        block
    }

    #[async_test]
    async fn follows_ml_dsa_finality_and_reads_a_certified_record() {
        let records = records();
        let schedule = schedule();
        let block = mldsa_block(&schedule, 2, records.root);
        let light = certify(&block, &schedule.namespace, &schedule.key);
        let (node, headers) = Node::new();
        node.answer("vera_getLightBlock", &light);
        let client = AcpLightClient::with_transition(
            node.clone(),
            schedule.trust,
            16,
            FreshnessPolicy::default(),
        )
        .unwrap();
        headers
            .unbounded_send(GossipHeader::from_block(&block, 1, 0))
            .unwrap();
        client.wait_for_height(2, WAIT).await.unwrap();
        node.serve_record(&light, &records.proofs[PRESENT]);
        let read = client
            .read_current_record(ModuleId::Acp, PRESENT)
            .await
            .unwrap();
        assert_eq!(
            read.record.value.as_deref().map(|value| &value[..]),
            Some(&b"allowed"[..])
        );
    }

    #[async_test]
    async fn mixed_era_finality_accepts_each_era_and_refuses_the_wrong_one() {
        let records = records();
        let schedule = schedule();
        let (node, _headers) = Node::new();
        let client = ProofClient::with_transition(node, self::schedule().trust);

        let mut historical = schedule
            .deployment
            .block(1, B256::repeat_byte(6), 0, records.root);
        historical.timestamp = unix_now();
        let bls = schedule.deployment.light_block(&historical);
        client.verify_finalized_block(&bls).await.unwrap();

        let current = mldsa_block(&schedule, 2, records.root);
        let mldsa = certify(&current, &schedule.namespace, &schedule.key);
        client.verify_finalized_block(&mldsa).await.unwrap();

        let mut tampered = mldsa.clone();
        let mut bytes = hex::decode(tampered.finalization.trim_start_matches("0x")).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        tampered.finalization = format!("0x{}", hex::encode(bytes));
        assert!(client.verify_finalized_block(&tampered).await.is_err());

        let other = SigningKey::from_seed(&[2; 32]);
        let forged = certify(&current, &schedule.namespace, &other);
        assert!(client.verify_finalized_block(&forged).await.is_err());

        let bls_after_activation = schedule.deployment.light_block(&current);
        assert!(
            client
                .verify_finalized_block(&bls_after_activation)
                .await
                .is_err()
        );
    }

    /// The checkpoint record evidence of the fixture, certified at `light`.
    fn evidence(light: &LightBlock, proof: &RecordProof) -> vera_permission::RecordResponse {
        vera_permission::RecordResponse {
            revision: light.clone(),
            record: proof.clone(),
        }
    }

    /// The fixture's records certified in epoch 0 (BLS), at the epoch-1
    /// boundary (first committee) and in epoch 2 (rotated committee).
    struct Rotation {
        schedule: Schedule,
        activation: LightBlock,
        boundary: LightBlock,
        later_block: Block,
        later: LightBlock,
    }

    fn rotation(root: B256) -> Rotation {
        let schedule = schedule();
        let mut historical = schedule.deployment.block(1, B256::repeat_byte(6), 0, root);
        historical.timestamp = unix_now();
        let activation = schedule.deployment.light_block(&historical);
        let boundary = certify(
            &mldsa_block(&schedule, 2, root),
            &schedule.namespace,
            &schedule.key,
        );
        let later_block = mldsa_block(&schedule, 4, root);
        let later = certify(
            &later_block,
            &schedule.namespace,
            &SigningKey::from_seed(&[2; 32]),
        );
        Rotation {
            schedule,
            activation,
            boundary,
            later_block,
            later,
        }
    }

    #[async_test]
    async fn a_followed_schedule_activates_from_evidence_and_follows_a_rotation() {
        let records = records();
        let rotation = rotation(records.root);
        let activation = serde_json::to_vec(&evidence(
            &rotation.activation,
            &records.proofs[CHECKPOINT_KEY],
        ))
        .unwrap();
        let checkpoint = Mldsa65Checkpoint {
            genesis: BlockId(B256::repeat_byte(6)),
            epoch: 1,
            scheme: CommitteeScheme::MlDsa65,
            validators: vec![(
                rotation.schedule.identity.clone(),
                rotation.schedule.key.public_key(),
            )],
        };
        let committee = vera_permission::mldsa65::verify_mldsa65_activation(
            &activation,
            checkpoint.genesis,
            NZU64!(2),
            &rotation.schedule.deployment.key(),
            checkpoint.commitment(),
        )
        .unwrap();
        let trust =
            Mldsa65TransitionTrust::new(rotation.schedule.deployment.key(), committee, NZU64!(2));

        let (node, headers) = Node::new();
        let followed = Arc::new(FollowedSchedule::new(trust, node.clone()));
        let client = AcpLightClient::with_followed_schedule(
            node.clone(),
            followed.clone(),
            16,
            FreshnessPolicy::default(),
        )
        .unwrap();
        node.answer_for(
            "vera_getLightBlock",
            serde_json::json!([4]),
            &rotation.later,
        );
        node.answer("vera_getMldsa65CommitteeEvidence", Value::Null);
        headers
            .unbounded_send(GossipHeader::from_block(&rotation.later_block, 1, 0))
            .unwrap();
        assert!(
            client
                .wait_for_height(4, Duration::from_millis(500))
                .await
                .is_err(),
            "a node without the successor's evidence cannot move the schedule"
        );
        assert_eq!(followed.latest_epoch(), 1);

        node.answer(
            "vera_getMldsa65CommitteeEvidence",
            evidence(
                &rotation.boundary,
                &records.proofs[successor_checkpoint_key(2).as_slice()],
            ),
        );
        node.serve_record(&rotation.later, &records.proofs[PRESENT]);
        let read = client
            .proof_client()
            .fetch_and_verify_record(ModuleId::Acp, PRESENT, 4)
            .await
            .unwrap();
        assert_eq!(
            read.record.value.as_deref().map(|value| &value[..]),
            Some(&b"allowed"[..])
        );
        assert_eq!(followed.latest_epoch(), 2);
    }

    #[async_test]
    async fn a_followed_schedule_refuses_evidence_its_committee_did_not_certify() {
        let records = records();
        let rotation = rotation(records.root);
        let (node, _headers) = Node::new();
        let followed = Arc::new(FollowedSchedule::new(schedule().trust, node.clone()));
        let forged = certify(
            &mldsa_block(&rotation.schedule, 2, records.root),
            &rotation.schedule.namespace,
            &SigningKey::from_seed(&[3; 32]),
        );
        node.answer(
            "vera_getMldsa65CommitteeEvidence",
            evidence(
                &forged,
                &records.proofs[successor_checkpoint_key(2).as_slice()],
            ),
        );
        let error = followed.refresh_through(2).await.unwrap_err();
        assert!(
            matches!(error, FollowError::Unverified { epoch: 2, .. }),
            "{error}"
        );
        node.answer(
            "vera_getMldsa65CommitteeEvidence",
            evidence(&rotation.boundary, &records.proofs[PRESENT]),
        );
        assert!(followed.refresh_through(2).await.is_err());
        assert_eq!(followed.latest_epoch(), 1);
    }

    /// A home's committee: two listed devices, any one of which finalizes.
    fn home_committee() -> (Mldsa65Checkpoint, Vec<(ed25519::PublicKey, SigningKey)>) {
        let mut devices: Vec<_> = (0..2_u8)
            .map(|index| {
                (
                    ed25519::PrivateKey::from_seed(u64::from(index) + 70).public_key(),
                    SigningKey::from_seed(&[index + 11; 32]),
                )
            })
            .collect();
        devices.sort_by(|left, right| left.0.cmp(&right.0));
        let checkpoint = Mldsa65Checkpoint {
            genesis: BlockId(B256::repeat_byte(6)),
            epoch: 1,
            scheme: CommitteeScheme::HomeMlDsa65,
            validators: devices
                .iter()
                .map(|(identity, key)| (identity.clone(), key.public_key()))
                .collect(),
        };
        (checkpoint, devices)
    }

    /// A home certificate: the proposal, the signing device's index and its signature.
    fn certify_home(
        block: &Block,
        namespace: &Namespace,
        index: u8,
        key: &SigningKey,
    ) -> LightBlock {
        let proposal = Proposal::new(block.context.round, block.context.parent.0, block.digest());
        let message = union_unique(&namespace.finalize, &proposal.encode());
        let signature = key.sign(&message, &mut StdRng::seed_from_u64(9)).unwrap();
        let mut finalization = proposal.encode().to_vec();
        finalization.push(index);
        finalization.extend_from_slice(&signature);
        LightBlock::from_parts(block, &finalization, &[])
    }

    #[async_test]
    async fn a_home_committee_requires_its_creator_in_term_zero() {
        let records = records();
        let (checkpoint, devices) = home_committee();
        let namespace = Namespace::new(&checkpoint.simplex_namespace());
        let deployment = TestDeployment::new(61);
        let trust = Mldsa65TransitionTrust::new(
            deployment.key(),
            Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap(),
            NZU64!(2),
        )
        .with_home_terms(vera_domain::HomeTerms::new(devices[1].0.clone()));
        let mut block = deployment.block(2, B256::repeat_byte(6), 0, records.root);
        block.context.round = Round::new(Epoch::new(1), View::new(2));
        block.context.leader = devices[1].0.clone();
        block.timestamp = unix_now();
        let light = certify_home(&block, &namespace, 1, &devices[1].1);

        let (node, headers) = Node::new();
        node.answer("vera_getLightBlock", &light);
        let client =
            AcpLightClient::with_transition(node.clone(), trust, 16, FreshnessPolicy::default())
                .unwrap();
        headers
            .unbounded_send(GossipHeader::from_block(&block, 1, 0))
            .unwrap();
        client.wait_for_height(2, WAIT).await.unwrap();
        node.serve_record(&light, &records.proofs[PRESENT]);
        let read = client
            .read_current_record(ModuleId::Acp, PRESENT)
            .await
            .unwrap();
        assert_eq!(
            read.record.value.as_deref().map(|value| &value[..]),
            Some(&b"allowed"[..])
        );

        let proofs = client.proof_client();
        let first = certify_home(&block, &namespace, 0, &devices[0].1);
        assert!(proofs.verify_finalized_block(&first).await.is_err());
        node.serve_record(&first, &records.proofs[PRESENT]);
        assert!(
            proofs
                .fetch_and_verify_record(ModuleId::Acp, PRESENT, 2)
                .await
                .is_err()
        );
        let misnamed = certify_home(&block, &namespace, 0, &devices[1].1);
        assert!(proofs.verify_finalized_block(&misnamed).await.is_err());
        let unlisted = certify_home(&block, &namespace, 1, &SigningKey::from_seed(&[99; 32]));
        assert!(proofs.verify_finalized_block(&unlisted).await.is_err());
        let beyond = certify_home(&block, &namespace, 2, &devices[1].1);
        assert!(proofs.verify_finalized_block(&beyond).await.is_err());
    }
}

#[cfg(target_arch = "wasm32")]
mod browser_transport {
    use vera_light_client::BrowserTransport;

    use super::*;

    #[async_test]
    async fn a_failed_fetch_reports_the_method() {
        let transport = BrowserTransport::calls_only("http://127.0.0.1:9").unwrap();
        let error = transport
            .call("vera_getLightBlock", serde_json::json!([1]), 1024)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("vera_getLightBlock request: "),
            "{error}"
        );
    }

    #[async_test]
    async fn a_refused_websocket_reports_the_connection() {
        let transport = BrowserTransport::new("http://127.0.0.1:9", "ws://127.0.0.1:9").unwrap();
        let error = transport.subscribe_headers().await.map(|_| ()).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("connecting to Vera WebSocket"),
            "{error}"
        );
    }

    #[async_test]
    async fn a_transport_without_a_header_endpoint_says_so() {
        let error = BrowserTransport::calls_only("http://127.0.0.1:9")
            .unwrap()
            .subscribe_headers()
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(error.to_string(), "transport has no header endpoint");
    }
}
