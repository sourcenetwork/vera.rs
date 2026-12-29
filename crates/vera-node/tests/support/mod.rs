//! Helpers for embedded node tests that run without an async runtime, so that
//! every thread they observe belongs to the node.

use std::{
    path::Path,
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use alloy_sol_types::SolCall as _;
use serde_json::json;
use vera_client::{ACP_ADDRESS, BlsSigner};
use vera_domain::ReceiptResponse;
use vera_modules::{acp::abi::IAcp, vera::administration::OperatorPolicy};
use vera_node::{EmbeddedConfig, EmbeddedNode, SoloGenesis};

#[path = "home_trust.rs"]
mod home_trust;
pub(crate) use home_trust::HomeTrust;

const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const POLICY: &str = "\
name: threads
resources:
  - name: document
    relations:
      - name: reader
        types: [actor]
    permissions:
      - name: read
        expr: reader
";

/// A loopback address no listener holds, below the ephemeral ranges of Linux
/// (from 32,768) and macOS (from 49,152). A port the system hands out for
/// `:0` can be taken by another node's outgoing connection before the device
/// that was given it binds, so the ports come from a range the system does
/// not assign; each process starts at its own offset in it.
///
/// A port is free between this check and the node's bind, and test processes
/// started together have neighbouring offsets, so a process takes a port only
/// under a lock file it holds until it exits.
pub(crate) fn listen_address() -> std::net::SocketAddr {
    use std::sync::{
        Mutex,
        atomic::{AtomicU16, Ordering},
    };

    const FIRST: u16 = 20_000;
    const SPAN: u16 = 12_000;
    static NEXT: AtomicU16 = AtomicU16::new(0);
    static HELD: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
    let locks = std::env::temp_dir().join("vera-node-test-ports");
    std::fs::create_dir_all(&locks).unwrap();
    let start = u16::try_from(std::process::id() % u32::from(SPAN)).unwrap();
    loop {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(
            step < SPAN,
            "no free loopback port below the ephemeral range"
        );
        let port = FIRST + (start + step) % SPAN;
        let Ok(lock) = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(locks.join(port.to_string()))
        else {
            continue;
        };
        if lock.try_lock().is_err() {
            continue;
        }
        if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", port)) {
            HELD.lock().unwrap().push(lock);
            return listener.local_addr().unwrap();
        }
    }
}

/// Drives a future on the calling thread without any async runtime.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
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

/// A deployment in `directory` with explicit thread counts.
pub(crate) fn config(directory: &Path, chain_id: u64) -> EmbeddedConfig {
    let genesis = SoloGenesis {
        blocks_per_epoch: vera_node::SOLO_BLOCKS_PER_EPOCH,
        sealed_bulletin: false,
        policies: Vec::new(),
        devices: Vec::new(),
        chain_id,
        operators: OperatorPolicy {
            threshold: 1,
            keys: vec![ACCOUNT_KEY.into()],
        },
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let mut config = EmbeddedConfig::new(directory, genesis, listen_address());
    config.worker_threads = Some(1);
    config.max_blocking_threads = Some(16);
    config.verification_threads = 2;
    config
}

/// Creates a policy through the in-process method table, waits for its certified
/// receipt and returns the submission.
#[track_caller]
pub(crate) fn finalize_a_write(node: &EmbeddedNode, signer: &BlsSigner) -> B256 {
    let call = IAcp::createPolicyCall {
        policy: POLICY.as_bytes().to_vec().into(),
        marshalType: 1,
        nonce: vera_client::random_policy_nonce().0.into(),
    };
    let wire = signer
        .sign_native_tx(ACP_ADDRESS, call.abi_encode().into())
        .unwrap();
    let submission: B256 = block_on(node.rpc().request(
        "vera_sendNativeTx",
        vec![json!(format!("0x{}", hex::encode(wire)))],
    ))
    .unwrap();
    await_certified_receipt(node, submission);
    submission
}

/// Waits until the node serves a receipt for `submission` that verifies under the home's committees.
#[track_caller]
pub(crate) fn await_certified_receipt(node: &EmbeddedNode, submission: B256) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let proof: Option<ReceiptResponse> = block_on(
            node.rpc()
                .request("vera_getReceiptProof", vec![json!(submission)]),
        )
        .unwrap();
        if let Some(proof) = proof {
            let receipt = proof
                .verify_with_finality(submission, &HomeTrust::of(node))
                .unwrap();
            assert!(receipt.success(), "policy creation must succeed");
            return;
        }
        assert!(Instant::now() < deadline, "certified receipt deadline");
        std::thread::sleep(Duration::from_millis(50));
    }
}
