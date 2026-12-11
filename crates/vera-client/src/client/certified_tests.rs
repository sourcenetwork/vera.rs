//! Waiting for certified receipts and revisions against a scripted node.

use std::time::Duration;

use alloy_primitives::{B256, Bytes, Log, LogData, keccak256};
use alloy_sol_types::{SolCall as _, SolEvent as _};
use serde_json::{Value, json};
use vera_domain::testing::TestDeployment;
use vera_domain::{
    ExecutionReceipt, GenesisTrust, LightBlockError, ReceiptResponse, Refusal, RefusalKind,
    RefusingModule, Tx, receipt_commitment,
};
use vera_modules::acp::abi::IAcp;

use crate::client::stub::{Reply, Stub};
use crate::{
    ACP_ADDRESS, BlsSigner, PolicyMarshalingType, PolicyNonce, TransactionReceipt,
    predict_policy_id,
};
use crate::{ClientError, VeraClient};

const BUDGET: Duration = Duration::from_secs(5);
const GAS_LIMIT: u64 = 1_000_000;

fn trust(deployment: &TestDeployment) -> GenesisTrust {
    GenesisTrust {
        chain_id: 7,
        consensus_key: deployment.key(),
        epoch_length: std::num::NonZeroU64::new(192).unwrap(),
    }
}

/// Certified evidence of a revision at `height` holding `receipt` alone; with
/// `forged`, its certificate carries the deployment's signature of another block.
fn evidence(deployment: &TestDeployment, receipt: ExecutionReceipt, forged: bool) -> Value {
    let receipts = vec![receipt];
    let mut block = deployment.block(12, B256::repeat_byte(1), 0, B256::repeat_byte(2));
    block.txs = vec![Tx::new(Bytes::from_static(b"request"))];
    block.receipt_commitment = receipt_commitment(GAS_LIMIT, &receipts);
    let revision = if forged {
        let other = deployment.block(13, B256::repeat_byte(1), 0, B256::repeat_byte(2));
        deployment.light_block_signed_for(&block, &other)
    } else {
        deployment.light_block(&block)
    };
    serde_json::to_value(ReceiptResponse {
        revision,
        gas_limit: GAS_LIMIT,
        receipts,
    })
    .unwrap()
}

fn executed(tx_hash: B256, logs: Vec<Log>) -> ExecutionReceipt {
    ExecutionReceipt::new(tx_hash, true, 5_000, 5_000, logs)
}

fn pending() -> Reply {
    Reply::Error(json!({"code": -32006, "message": "pending", "data": {"retryable": true}}))
}

fn status(finalized: Option<u64>) -> Reply {
    Reply::Result(json!({
        "chainId": 7, "validatorIndex": 0, "uptimeSecs": 1, "finalizedCount": 0,
        "proposedCount": 0, "finalizedHeight": finalized, "headHeight": finalized.unwrap_or(0),
    }))
}

#[tokio::test]
async fn a_certified_receipt_is_awaited_through_absence_pending_finality_and_outages() {
    let deployment = TestDeployment::new(21);
    let tx_hash = B256::repeat_byte(4);
    let stub = Stub::serve(vec![
        Reply::Result(Value::Null),
        pending(),
        Reply::Disconnect,
        Reply::Result(evidence(&deployment, executed(tx_hash, vec![]), false)),
    ]);
    let client = VeraClient::new(stub.url.clone());
    let certified = client
        .wait_for_certified_receipt(tx_hash, 9, &trust(&deployment), BUDGET)
        .await
        .unwrap();
    assert_eq!(certified.tx_hash, tx_hash);
    assert_eq!(certified.height, 12);
    assert!(certified.receipt.success());
    for request in stub.requests() {
        assert_eq!(request["method"], "vera_getReceiptProof");
        assert_eq!(request["params"], json!([format!("{tx_hash:?}"), "0x9"]));
    }
}

#[tokio::test]
async fn a_signature_of_another_block_under_the_trusted_key_is_refused() {
    let deployment = TestDeployment::new(22);
    let tx_hash = B256::repeat_byte(5);
    let stub = Stub::serve(vec![Reply::Result(evidence(
        &deployment,
        executed(tx_hash, vec![]),
        true,
    ))]);
    let client = VeraClient::new(stub.url.clone());
    let outcome = client
        .wait_for_certified_receipt(tx_hash, 0, &trust(&deployment), BUDGET)
        .await;
    match outcome {
        Err(ClientError::ReceiptUnavailable {
            tx_hash: named,
            source,
        }) => {
            assert_eq!(named, tx_hash);
            assert!(
                matches!(
                    *source,
                    ClientError::Receipt(vera_domain::ReceiptResponseError::Finality(
                        LightBlockError::InvalidCertificate
                    ))
                ),
                "{source:?}"
            );
        }
        other => panic!("expected the forged signature to be refused, got {other:?}"),
    }
    stub.requests();
}

#[tokio::test]
async fn a_certified_refusal_and_a_spent_budget_name_the_submission() {
    let deployment = TestDeployment::new(23);
    let tx_hash = B256::repeat_byte(6);
    let refusal = Refusal::new(RefusingModule::Acp, RefusalKind::InvalidPolicy, "no");
    let refused = ExecutionReceipt::new(tx_hash, false, 5_000, 5_000, vec![])
        .with_refusal(Some(refusal.clone()));
    let stub = Stub::serve(vec![Reply::Result(evidence(&deployment, refused, false))]);
    let client = VeraClient::new(stub.url.clone());
    match client
        .wait_for_certified_receipt(tx_hash, 0, &trust(&deployment), BUDGET)
        .await
    {
        Err(ClientError::RefusedCertified {
            refusal: reported,
            receipt,
        }) => {
            assert_eq!(reported, refusal);
            assert_eq!(receipt.tx_hash, tx_hash);
        }
        other => panic!("expected a certified refusal, got {other:?}"),
    }
    stub.requests();
    let unreachable = VeraClient::new("http://127.0.0.1:1");
    assert!(matches!(
        unreachable
            .wait_for_certified_receipt(tx_hash, 0, &trust(&deployment), Duration::from_millis(300))
            .await,
        Err(ClientError::ReceiptTimeout { tx_hash: named, attempts }) if named == tx_hash && attempts >= 1
    ));
}

#[tokio::test]
async fn a_created_policy_returns_the_id_its_certified_event_reports() {
    const POLICY: &str = "name: sdk\nresources:\n  - name: document\n";
    let deployment = TestDeployment::new(24);
    let signer = BlsSigner::random(7).unwrap();
    let nonce = PolicyNonce([3; 32]);
    let id = predict_policy_id(
        POLICY,
        PolicyMarshalingType::ShortYaml,
        &nonce,
        signer.did(),
    )
    .unwrap();
    let calldata = IAcp::createPolicyCall {
        policy: POLICY.as_bytes().to_vec().into(),
        marshalType: PolicyMarshalingType::ShortYaml.code(),
        nonce: nonce.0.into(),
    }
    .abi_encode();
    let wire = signer
        .sign_native_tx_with_sequence(ACP_ADDRESS, calldata.into(), 0)
        .unwrap();
    let tx_hash = vera_domain::NativeTx::decode_wire(&wire).unwrap().tx_id().0;
    let event = |id: &str| Log {
        address: ACP_ADDRESS,
        data: LogData::new_unchecked(
            vec![
                IAcp::PolicyCreated::SIGNATURE_HASH,
                keccak256(id.as_bytes()),
            ],
            Bytes::new(),
        ),
    };
    let stub = Stub::serve(vec![
        status(Some(11)),
        Reply::Admit,
        Reply::Result(evidence(
            &deployment,
            executed(tx_hash, vec![event(&id)]),
            false,
        )),
        status(Some(11)),
        Reply::Admit,
        Reply::Result(evidence(
            &deployment,
            executed(tx_hash, vec![event("another")]),
            false,
        )),
    ]);
    let client = VeraClient::new(stub.url.clone());
    let created = client
        .native_create_policy_certified(
            &signer,
            POLICY,
            PolicyMarshalingType::ShortYaml,
            nonce,
            &trust(&deployment),
            BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(created.policy_id, crate::parse_policy_id(&id).unwrap());
    assert_eq!(created.receipt.height, 12);

    signer.set_next_sequence(0);
    assert!(matches!(
        client
            .native_create_policy_certified(
                &signer,
                POLICY,
                PolicyMarshalingType::ShortYaml,
                nonce,
                &trust(&deployment),
                BUDGET,
            )
            .await,
        Err(ClientError::PolicyIdMismatch(reported)) if reported == created.policy_id
    ));
    let requests = stub.requests();
    assert_eq!(requests[2]["params"][1], "0xb");
}

#[tokio::test]
async fn an_unproven_creation_receipt_must_report_the_predicted_id() {
    const POLICY: &str = "name: sdk\nresources:\n  - name: document\n";
    let signer = BlsSigner::random(7).unwrap();
    let nonce = PolicyNonce([4; 32]);
    let id = predict_policy_id(
        POLICY,
        PolicyMarshalingType::ShortYaml,
        &nonce,
        signer.did(),
    )
    .unwrap();
    let receipt = |topic: B256| {
        serde_json::to_value(TransactionReceipt {
            success: true,
            logs: vec![crate::Log {
                address: ACP_ADDRESS,
                topics: vec![IAcp::PolicyCreated::SIGNATURE_HASH, topic],
                ..crate::Log::default()
            }],
            ..TransactionReceipt::default()
        })
        .unwrap()
    };
    let stub = Stub::serve(vec![
        Reply::Admit,
        Reply::Result(receipt(keccak256(id.as_bytes()))),
        Reply::Admit,
        Reply::Result(receipt(B256::ZERO)),
    ]);
    let client = VeraClient::new(stub.url.clone());
    let created = client
        .native_create_policy(&signer, POLICY, PolicyMarshalingType::ShortYaml, nonce)
        .await
        .unwrap();
    assert_eq!(created.policy_id, crate::parse_policy_id(&id).unwrap());
    assert!(matches!(
        client
            .native_create_policy(
                &signer,
                POLICY,
                PolicyMarshalingType::ShortYaml,
                PolicyNonce([5; 32])
            )
            .await,
        Err(ClientError::PolicyIdMismatch(_))
    ));
    stub.requests();
}

#[tokio::test]
async fn a_policy_that_does_not_compile_is_still_submitted_for_the_nodes_refusal() {
    let signer = BlsSigner::random(7).unwrap();
    let refusal = Refusal::new(RefusingModule::Acp, RefusalKind::InvalidPolicy, "invalid");
    let refused = serde_json::to_value(TransactionReceipt {
        success: false,
        refusal: Some(refusal.clone()),
        ..TransactionReceipt::default()
    })
    .unwrap();
    let stub = Stub::serve(vec![Reply::Admit, Reply::Result(refused)]);
    let client = VeraClient::new(stub.url.clone());
    assert!(matches!(
        client
            .native_create_policy(
                &signer,
                "not: [a policy",
                PolicyMarshalingType::ShortYaml,
                PolicyNonce([6; 32])
            )
            .await,
        Err(ClientError::Refused { refusal: reported, .. }) if reported == refusal
    ));
    assert_eq!(signer.nonce(), 1);
    stub.requests();
}

#[tokio::test]
async fn the_first_finalized_height_and_its_certified_revision_are_awaited() {
    let deployment = TestDeployment::new(25);
    let block = deployment.block(4, B256::repeat_byte(1), 0, B256::repeat_byte(2));
    let stub = Stub::serve(vec![
        status(None),
        Reply::Disconnect,
        status(Some(2)),
        status(Some(4)),
        pending(),
        Reply::Result(serde_json::to_value(deployment.light_block(&block)).unwrap()),
    ]);
    let client = VeraClient::new(stub.url.clone());
    let revision = client
        .wait_for_finalized_revision(3, &trust(&deployment), BUDGET)
        .await
        .unwrap();
    assert_eq!(revision.height, 4);
    stub.requests();
    assert!(matches!(
        VeraClient::new("http://127.0.0.1:1")
            .wait_for_finalized_height(1, Duration::from_millis(300))
            .await,
        Err(ClientError::FinalizedHeightTimeout {
            minimum: 1,
            observed: None
        })
    ));
}
