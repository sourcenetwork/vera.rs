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
    let listen = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut config = EmbeddedConfig::new(directory, genesis, listen);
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

/// The committees of the home `node` runs, rooted in its genesis record and
/// extended from the node's committee evidence as a revision needs them.
pub(crate) struct HomeTrust {
    rpc: vera_jsonrpc::LocalRpc,
    anchor: vera_client::administration::Mldsa65ScheduleAnchor,
    store: vera_client::administration::Mldsa65EvidenceStore,
    schedule: std::sync::Mutex<vera_domain::Mldsa65TransitionTrust>,
    _directory: tempfile::TempDir,
}

impl HomeTrust {
    pub(crate) fn of(node: &EmbeddedNode) -> Self {
        let root = vera_node::home_trust_root(&node.record().unwrap(), node.genesis_id())
            .unwrap()
            .expect("an embedded node runs a home");
        let directory = tempfile::tempdir().unwrap();
        let store = vera_client::administration::Mldsa65EvidenceStore::new(directory.path());
        store
            .store_genesis_activation(&root.anchor, &root.committee)
            .unwrap();
        let schedule = store.restore(&root.anchor, 0).unwrap();
        Self {
            rpc: node.rpc().clone(),
            anchor: root.anchor,
            store,
            schedule: std::sync::Mutex::new(schedule),
            _directory: directory,
        }
    }

    /// Install the committees through `epoch` the node serves evidence for.
    fn reach(&self, epoch: u64) {
        let mut schedule = self.schedule.lock().unwrap();
        while schedule.latest_epoch() < epoch {
            let next = schedule.latest_epoch() + 1;
            let evidence: Option<serde_json::Value> = block_on(self.rpc.request(
                "vera_getMldsa65CommitteeEvidence",
                vec![json!(format!("{next:#x}"))],
            ))
            .unwrap();
            let Some(evidence) = evidence else {
                return;
            };
            self.store
                .store_successor(&self.anchor, next, &serde_json::to_vec(&evidence).unwrap())
                .unwrap();
            *schedule = self.store.restore(&self.anchor, next).unwrap();
        }
    }
}

impl vera_domain::FinalityTrust for HomeTrust {
    fn finalized_block(
        &self,
        light: &vera_domain::LightBlock,
    ) -> Result<vera_domain::Block, vera_domain::LightBlockError> {
        self.finalized_block_signed(light).map(|(block, _)| block)
    }

    fn finalized_block_signed(
        &self,
        light: &vera_domain::LightBlock,
    ) -> Result<(vera_domain::Block, Option<vera_domain::HomeSigner>), vera_domain::LightBlockError>
    {
        let result = self.schedule.lock().unwrap().finalized_block_signed(light);
        let Err(vera_domain::LightBlockError::UntrustedFinalityEpoch(epoch)) = result else {
            return result;
        };
        self.reach(epoch);
        self.schedule.lock().unwrap().finalized_block_signed(light)
    }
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
