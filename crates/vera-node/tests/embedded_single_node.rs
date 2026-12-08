//! A single-validator node hosted in the test process.

#[path = "support/home_trust.rs"]
mod home_trust;
#[expect(
    dead_code,
    reason = "these tests take only a listen address from the shared helpers"
)]
mod support;

use std::{net::SocketAddr, path::Path, time::Duration};

use alloy_primitives::B256;
use alloy_sol_types::SolCall as _;
use serde_json::json;
use vera_client::{ACP_ADDRESS, BlsSigner};
use vera_domain::ReceiptResponse;
use vera_modules::{acp::abi::IAcp, vera::administration::OperatorPolicy};
use vera_node::{EmbedError, EmbeddedConfig, EmbeddedNode, SoloError, SoloGenesis, SoloPacing};

const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const OTHER_ACCOUNT_KEY: &str =
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const POLICY: &str = "\
name: embedded
resources:
  - name: document
    relations:
      - name: reader
        types: [actor]
    permissions:
      - name: read
        expr: reader
";

fn free_address() -> SocketAddr {
    support::listen_address()
}

fn config(directory: &Path, chain_id: u64, account: &str) -> EmbeddedConfig {
    let genesis = SoloGenesis {
        sealed_bulletin: false,
        policies: Vec::new(),
        devices: Vec::new(),
        chain_id,
        operators: OperatorPolicy {
            threshold: 1,
            keys: vec![account.into()],
        },
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    EmbeddedConfig::new(directory, genesis, free_address())
}

async fn create_policy(node: &EmbeddedNode, signer: &BlsSigner, name: &str) -> B256 {
    let call = IAcp::createPolicyCall {
        policy: POLICY.replace("embedded", name).into_bytes().into(),
        marshalType: 1,
        nonce: vera_client::random_policy_nonce().0.into(),
    };
    let wire = signer
        .sign_native_tx(ACP_ADDRESS, call.abi_encode().into())
        .unwrap();
    node.rpc()
        .request(
            "vera_sendNativeTx",
            vec![json!(format!("0x{}", hex::encode(wire)))],
        )
        .await
        .unwrap()
}

async fn verified_receipt(node: &EmbeddedNode, submission: B256) -> ReceiptResponse {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let proof: Option<ReceiptResponse> = node
                .rpc()
                .request("vera_getReceiptProof", vec![json!(submission)])
                .await
                .unwrap();
            if let Some(proof) = proof {
                let receipt = proof
                    .verify_with_finality(submission, &home_trust::HomeTrust::of(node))
                    .unwrap();
                assert!(receipt.success(), "policy creation must succeed");
                return proof;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("certified receipt deadline")
}

fn height(proof: &ReceiptResponse, trusted: &home_trust::HomeTrust) -> u64 {
    vera_domain::FinalityTrust::finalized_block(trusted, &proof.revision)
        .unwrap()
        .height
}

async fn sequence(node: &EmbeddedNode, signer: &BlsSigner) -> u64 {
    let value: String = node
        .rpc()
        .request("vera_getNativeNonce", vec![json!(signer.did())])
        .await
        .unwrap();
    u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn solo_node_finalizes_native_writes_and_recovers_them_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let chain_id = 9401;
    let signer = BlsSigner::new(1u64.into(), chain_id).unwrap();

    let node = EmbeddedNode::start(config(directory.path(), chain_id, ACCOUNT_KEY))
        .await
        .unwrap();
    assert!(node.rpc().method_names().contains(&"vera_getReceiptProof"));
    let trusted = *node.consensus_key();
    let first = create_policy(&node, &signer, "first").await;
    let proof = verified_receipt(&node, first).await;
    assert_eq!(sequence(&node, &signer).await, 1);
    node.stop().await.unwrap();

    // A different account cannot adopt the deployment.
    let error = EmbeddedNode::start(config(directory.path(), chain_id, OTHER_ACCOUNT_KEY))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        EmbedError::Deployment(SoloError::Mismatch(_))
    ));

    let node = EmbeddedNode::start(config(directory.path(), chain_id, ACCOUNT_KEY))
        .await
        .unwrap();
    assert_eq!(*node.consensus_key(), trusted);
    let trusted = home_trust::HomeTrust::of(&node);
    let recovered = verified_receipt(&node, first).await;
    assert_eq!(height(&recovered, &trusted), height(&proof, &trusted));
    assert_eq!(sequence(&node, &signer).await, 1);
    let second = create_policy(&node, &signer, "second").await;
    let later = verified_receipt(&node, second).await;
    assert!(height(&later, &trusted) > height(&proof, &trusted));
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_deployments_share_a_process_without_sharing_trust() {
    let (left_dir, right_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let left = EmbeddedNode::start(config(left_dir.path(), 9402, ACCOUNT_KEY))
        .await
        .unwrap();
    let right = EmbeddedNode::start(config(right_dir.path(), 9403, ACCOUNT_KEY))
        .await
        .unwrap();
    assert_ne!(left.consensus_key(), right.consensus_key());

    let signer = BlsSigner::new(2u64.into(), 9402).unwrap();
    let submission = create_policy(&left, &signer, "left").await;
    let proof = verified_receipt(&left, submission).await;
    assert!(
        proof
            .verify_with_finality(submission, &home_trust::HomeTrust::of(&right))
            .is_err()
    );
    let absent: Option<ReceiptResponse> = right
        .rpc()
        .request("vera_getReceiptProof", vec![json!(submission)])
        .await
        .unwrap();
    assert!(absent.is_none());

    left.stop().await.unwrap();
    right.stop().await.unwrap();
}

#[tokio::test]
async fn invalid_timeouts_are_rejected_before_the_node_starts() {
    let directory = tempfile::tempdir().unwrap();
    let valid = config(directory.path(), 9404, ACCOUNT_KEY);
    let mut inverted = valid.clone();
    inverted.certification_timeout = inverted.leader_timeout;
    let mut beyond_stall = valid;
    beyond_stall.certification_timeout = Duration::from_millis(vera_node::SOLO_STALL_TIMEOUT_MS);
    for invalid in [inverted, beyond_stall] {
        assert!(matches!(
            EmbeddedNode::start(invalid).await,
            Err(EmbedError::Config(_))
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_node_keeps_a_slow_heartbeat_and_wakes_for_a_write() {
    let directory = tempfile::tempdir().unwrap();
    let chain_id = 9405;
    let node = EmbeddedNode::start(config(directory.path(), chain_id, ACCOUNT_KEY))
        .await
        .unwrap();
    // Startup on a loaded machine can outlast any fixed window, so measure
    // only once the heartbeat is running.
    let before = finalized_beyond(&node, 0).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let after = finalized_beyond(&node, before).await;
    // The default heartbeat is 10 s; the daemon cadence would finalize dozens of blocks.
    assert!(
        after - before <= 2,
        "idle heartbeat finalized {} blocks in 6 s",
        after - before
    );

    // Each write starts just after an idle heartbeat, when a proposer that
    // ignored it would have most of the idle wait still to run.
    let signer = BlsSigner::new(4u64.into(), chain_id).unwrap();
    let mut fastest = Duration::MAX;
    let mut height = after;
    for name in ["wake_a", "wake_b", "wake_c"] {
        finalized_beyond(&node, height).await;
        let started = std::time::Instant::now();
        let submission = create_policy(&node, &signer, name).await;
        height = verified_receipt(&node, submission).await.revision.height;
        fastest = fastest.min(started.elapsed());
    }
    assert!(
        fastest < Duration::from_secs(1),
        "writes waited for the idle heartbeat: {fastest:?}"
    );
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_node_finalizes_a_block_right_after_each_start() {
    let directory = tempfile::tempdir().unwrap();
    let settings = config(directory.path(), 9406, ACCOUNT_KEY);
    let heartbeat = EmbeddedConfig::HEARTBEAT;
    let mut height = 0;
    for _ in 0..2 {
        let node = EmbeddedNode::start(settings.clone()).await.unwrap();
        let started = std::time::Instant::now();
        height = finalized_beyond(&node, height).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < heartbeat / 2,
            "the first block after a start waited {elapsed:?}"
        );
        node.stop().await.unwrap();
    }
}

/// Seconds between a header's block timestamp and now.
fn age(header: &vera_domain::GossipHeader) -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(header.timestamp)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_node_publishes_each_heartbeat_block_as_it_finalizes() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(directory.path(), 9410, ACCOUNT_KEY);
    let heartbeat = Duration::from_secs(6);
    settings.pacing = Some(SoloPacing {
        idle: heartbeat,
        batch: SoloPacing::BATCH,
        settled: SoloPacing::SETTLED,
    });
    let node = EmbeddedNode::start(settings).await.unwrap();
    let mut headers = node
        .rpc()
        .subscribe("vera_subscribeHeaders", Vec::new(), 8)
        .await
        .unwrap();
    let mut next = async || -> (vera_domain::GossipHeader, std::time::Instant) {
        let header = tokio::time::timeout(heartbeat * 4, headers.next())
            .await
            .expect("the heartbeat finalizes a block")
            .unwrap()
            .unwrap();
        (header, std::time::Instant::now())
    };
    // The first block after the start does not wait for a request.
    let (mut previous, mut arrived) = next().await;
    for _ in 0..3 {
        let (header, at) = next().await;
        // A block is proposed and finalized at once; its timestamp is in whole
        // seconds, so its age overstates the delay by up to a second.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let delay = now.saturating_sub(Duration::from_secs(header.timestamp));
        assert!(
            delay < heartbeat / 2,
            "block {} was published {delay:?} after it was proposed",
            header.height
        );
        // One empty block per heartbeat, none in between.
        assert_eq!(header.height, previous.height + 1);
        assert!(
            at - arrived > heartbeat / 2,
            "block {} followed its parent after {:?}",
            header.height,
            at - arrived
        );
        (previous, arrived) = (header, at);
    }
    drop(headers);
    node.stop().await.unwrap();
}

#[test]
fn an_idle_or_paused_node_keeps_its_block_timestamps_on_the_clock() {
    let directory = tempfile::tempdir().unwrap();
    let settings = config(directory.path(), 9407, ACCOUNT_KEY);
    // A header reaches subscribers as its block finalizes.
    let limit = 4;

    let node = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    let mut headers =
        block_on(node.rpc().subscribe("vera_subscribeHeaders", Vec::new(), 8)).unwrap();
    for _ in 0..4 {
        let header: vera_domain::GossipHeader = block_on(headers.next()).unwrap().unwrap();
        let age = age(&header);
        assert!(age < limit, "header {} is {age} s old", header.height);
    }
    drop(headers);
    block_on(node.stop()).unwrap();

    std::thread::sleep(Duration::from_secs(8));
    let node = block_on(EmbeddedNode::start(settings)).unwrap();
    let mut headers =
        block_on(node.rpc().subscribe("vera_subscribeHeaders", Vec::new(), 8)).unwrap();
    let header: vera_domain::GossipHeader = block_on(headers.next()).unwrap().unwrap();
    let age = age(&header);
    assert!(age < 4, "the first header after a pause is {age} s old");
    drop(headers);
    block_on(node.stop()).unwrap();
}

/// Waits for the finalized height to pass `height` and returns it.
async fn finalized_beyond(node: &EmbeddedNode, height: u64) -> u64 {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let status: vera_jsonrpc::NodeStatus =
                node.rpc().call_empty("vera_nodeStatus").await.unwrap();
            match status.finalized_height {
                Some(finalized) if finalized > height => return finalized,
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("the heartbeat finalizes a block")
}

/// Drives a future on the calling thread without any async runtime.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = std::sync::Arc::new(Unpark(std::thread::current())).into();
    let mut context = std::task::Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(output) => return output,
            std::task::Poll::Pending => std::thread::park(),
        }
    }
}

#[test]
fn a_host_without_an_async_runtime_follows_finalized_headers() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(directory.path(), 9406, ACCOUNT_KEY);
    settings.worker_threads = Some(1);
    assert!(tokio::runtime::Handle::try_current().is_err());

    let node = block_on(EmbeddedNode::start(settings)).unwrap();
    let rpc = node.rpc().clone();
    let mut headers = block_on(rpc.subscribe("vera_subscribeHeaders", Vec::new(), 8)).unwrap();
    let first: vera_domain::GossipHeader = block_on(headers.next()).unwrap().unwrap();
    let second: vera_domain::GossipHeader = block_on(headers.next()).unwrap().unwrap();
    assert_eq!(first.chain_id, 9406);
    assert_eq!(second.height, first.height + 1);
    assert_eq!(second.parent_hash, first.block_hash);
    let block: vera_domain::LightBlock =
        block_on(rpc.request("vera_getLightBlock", vec![json!(second.height)])).unwrap();
    assert_eq!(
        vera_domain::FinalityTrust::finalized_block(&home_trust::HomeTrust::of(&node), &block)
            .unwrap()
            .height,
        second.height
    );

    block_on(node.stop()).unwrap();
    assert!(matches!(
        block_on(rpc.call_empty::<vera_jsonrpc::NodeStatus>("vera_nodeStatus")),
        Err(vera_jsonrpc::LocalRpcError::Stopped)
    ));
    // Headers finalized before the stop are still delivered; then the stream ends.
    while let Some(header) = block_on(headers.next::<vera_domain::GossipHeader>()) {
        header.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_request_does_not_stop_the_heartbeat() {
    let directory = tempfile::tempdir().unwrap();
    let chain_id = 9409;
    let node = EmbeddedNode::start(config(directory.path(), chain_id, ACCOUNT_KEY))
        .await
        .unwrap();
    let before = finalized_beyond(&node, 0).await;

    // Calldata no ACP method accepts: the request is admitted, executed and rejected.
    let signer = BlsSigner::new(5u64.into(), chain_id).unwrap();
    let wire = signer
        .sign_native_tx(ACP_ADDRESS, vec![1, 2, 3, 4].into())
        .unwrap();
    let submission: B256 = node
        .rpc()
        .request(
            "vera_sendNativeTx",
            vec![json!(format!("0x{}", hex::encode(wire)))],
        )
        .await
        .unwrap();
    let rejected = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let proof: Option<ReceiptResponse> = node
                .rpc()
                .request("vera_getReceiptProof", vec![json!(submission)])
                .await
                .unwrap();
            if let Some(proof) = proof {
                return proof;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("certified receipt deadline");
    assert!(
        !rejected
            .verify_with_finality(submission, &home_trust::HomeTrust::of(&node))
            .unwrap()
            .success()
    );
    let at = rejected.revision.height.max(before);

    // The node keeps finalizing: its heartbeat, and a later request.
    // Two idle waits pass before the second block after the request.
    let after = tokio::time::timeout(
        EmbeddedConfig::HEARTBEAT * 3,
        finalized_beyond(&node, at + 1),
    )
    .await
    .expect("the heartbeat continues after a rejected request");
    assert!(after > at + 1);
    let accepted = create_policy(&node, &signer, "after_rejected").await;
    verified_receipt(&node, accepted).await;
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_reports_the_rpc_address_it_bound_for_port_zero() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(directory.path(), 9408, ACCOUNT_KEY);
    settings.rpc_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));

    let node = EmbeddedNode::start(settings).await.unwrap();
    let address = node.rpc_addr().expect("a network listener was configured");
    assert!(address.ip().is_loopback());
    assert_ne!(address.port(), 0);

    let status = vera_client::VeraClient::new(format!("http://{address}"))
        .node_status()
        .await
        .unwrap();
    assert_eq!(status.chain_id, 9408);
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_a_network_listener_reports_no_rpc_address() {
    let directory = tempfile::tempdir().unwrap();

    let node = EmbeddedNode::start(config(directory.path(), 9409, ACCOUNT_KEY))
        .await
        .unwrap();

    assert_eq!(node.rpc_addr(), None);
    node.stop().await.unwrap();
}
