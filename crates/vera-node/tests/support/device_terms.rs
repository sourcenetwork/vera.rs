//! The account key's device changes and the devices' own term approvals.

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use alloy_sol_types::SolCall as _;
use serde_json::json;
use vera_client::{
    BlsSigner, Secp256k1SigningKey, VERA_ADDRESS,
    administration::{
        AdministrativeCommand, AdministrativeRequest, SignedAdministrativeRequest,
        approve_administration,
    },
};
use vera_domain::{ExecutionReceipt, PublicKey, ReceiptResponse, TermChange};
use vera_modules::vera::{abi::IVera, devices::DeviceEntry};
use vera_node::EmbeddedNode;

use super::{devices::block, short_epochs, support::block_on};

/// The key state lists `device` under.
pub(crate) fn listed_key(device: &PublicKey) -> [u8; 32] {
    <[u8; 32]>::try_from(device.as_ref()).unwrap()
}

/// The record of `device` in the list `node` holds.
pub(crate) fn record(node: &EmbeddedNode, device: &PublicKey) -> Option<DeviceEntry> {
    node.devices().unwrap().get(&listed_key(device)).copied()
}

/// The administrative request number `sequence` of the deployment `node` runs.
pub(crate) fn request(
    node: &EmbeddedNode,
    sequence: u64,
    command: AdministrativeCommand,
) -> AdministrativeRequest {
    short_epochs::run_until(node, |height| height >= 1);
    AdministrativeRequest {
        genesis_id: block(node, 1).parent.0.0,
        sequence,
        expires_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300,
        command,
    }
}

/// Submit `signed` to `node` and return its certified receipt and submission.
pub(crate) fn submit(
    node: &EmbeddedNode,
    signer: &BlsSigner,
    signed: &SignedAdministrativeRequest,
) -> (ExecutionReceipt, B256) {
    let call = IVera::applyAdministrationCall {
        request: serde_json::to_vec(signed).unwrap().into(),
    };
    let wire = signer
        .sign_native_tx(VERA_ADDRESS, call.abi_encode().into())
        .unwrap();
    let submission: B256 = block_on(node.rpc().request(
        "vera_sendNativeTx",
        vec![json!(format!("0x{}", hex::encode(wire)))],
    ))
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let proof: Option<ReceiptResponse> = block_on(
            node.rpc()
                .request("vera_getReceiptProof", vec![json!(submission)]),
        )
        .unwrap();
        if let Some(proof) = proof {
            let receipt = proof
                .verify_with_finality(submission, &super::support::HomeTrust::of(node))
                .unwrap();
            return (receipt.clone(), submission);
        }
        assert!(Instant::now() < deadline, "certified receipt deadline");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Apply `command` as the deployment's only operator, whose secret key is 1,
/// and return the submission.
pub(crate) fn administer(
    node: &EmbeddedNode,
    signer: &BlsSigner,
    sequence: u64,
    command: AdministrativeCommand,
) -> B256 {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    let account = Secp256k1SigningKey::from_bytes((&secret).into()).unwrap();
    let request = request(node, sequence, command);
    let approvals = vec![approve_administration(&request, 0, &account).unwrap()];
    let (receipt, submission) = submit(
        node,
        signer,
        &SignedAdministrativeRequest { request, approvals },
    );
    assert!(receipt.success, "{:?}", receipt.refusal);
    submission
}

/// The approval of `change` by the device `node` runs on.
pub(crate) fn approve(node: &EmbeddedNode, change: &TermChange) -> vera_domain::DeviceApproval {
    block_on(node.approve_term(change)).unwrap()
}

/// Stop `active` once every backup holds its newest block, and return the
/// index of the backup with the newest block: the others are at or below it.
pub(crate) fn stop_followed(active: EmbeddedNode, backups: &[&EmbeddedNode]) -> usize {
    let reached = short_epochs::height(&active);
    for backup in backups {
        short_epochs::run_until(backup, |height| height >= reached);
    }
    block_on(active.stop()).unwrap();
    // A stop finalizes the views in flight, and those blocks are still arriving.
    std::thread::sleep(Duration::from_secs(2));
    (0..backups.len())
        .max_by_key(|backup| short_epochs::height(backups[*backup]))
        .unwrap()
}
