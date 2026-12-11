//! Term changes of a registered deployment approved by a majority of its
//! registered devices.

use vera_domain::{DeviceApproval, TermCertificate, TermChange, TermCut};

use super::*;

const fn seed(device: u8) -> [u8; 32] {
    [device; 32]
}

fn device(device: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&seed(device))
        .verifying_key()
        .to_bytes()
}

/// A change to `term` that hands the role to device `holder` at `cut`,
/// approved by `approvers`.
fn device_term_call(
    deployment: &TestDeployment,
    term: u64,
    holder: u8,
    cut: &Block,
    approvers: &[u8],
) -> Vec<u8> {
    let change = TermChange {
        genesis_id: B256::repeat_byte(9),
        term,
        holder: B256::from(device(holder)),
        cut: TermCut {
            height: cut.height,
            block: cut.id().0,
        },
    };
    let approvals = approvers
        .iter()
        .map(|&approver| DeviceApproval::sign(&seed(approver), &change))
        .collect();
    IAnchor::changeTermCall {
        deployment: deployment_id(&deployment.key().encode()),
        certificate: serde_json::to_vec(&TermCertificate::by_devices(change, approvals))
            .unwrap()
            .into(),
    }
    .abi_encode()
}

fn execute_with_devices(
    deployment: &TestDeployment,
    devices: &[u8],
    calls: Vec<Vec<u8>>,
) -> Vec<ExecutionReceipt> {
    let mut devices: Vec<_> = devices.iter().map(|&seed| device(seed)).collect();
    devices.sort_unstable();
    let txs: Vec<Bytes> = calls
        .into_iter()
        .enumerate()
        .map(|(nonce, call)| native(nonce as u64, call))
        .collect();
    let executor = VeraExecutor::new(9001);
    executor.set_base_modules(registered_with(&[deployment], None, &devices));
    let (outcome, _) = executor
        .execute_with_modules(
            &BlockContext::new(1, 100, 30_000_000),
            &txs,
            executor.snapshot(),
        )
        .unwrap();
    outcome.receipts
}

#[test]
fn two_of_three_registered_devices_change_the_term_and_the_operators_still_do() {
    let deployment = TestDeployment::new(28);
    let chain = deployment.chain(12, 1);
    let receipts = execute_with_devices(
        &deployment,
        &[1, 2, 3],
        vec![
            anchor_call(&deployment, &chain, 5, 5),
            // One approval, an approval by a device that is not registered,
            // and a holder that is not registered.
            device_term_call(&deployment, 1, 1, &chain[10], &[2]),
            device_term_call(&deployment, 1, 1, &chain[10], &[2, 4]),
            device_term_call(&deployment, 1, 4, &chain[10], &[2, 3]),
            device_term_call(&deployment, 1, 1, &chain[10], &[2, 3]),
            term_call(&deployment, 9, 1, 2, &chain[10]),
        ],
    );
    assert!(receipts[0].success(), "{:?}", receipts[0].refusal);
    assert_eq!(refusals(&receipts[1..4]), [RefusalKind::InvalidProof; 3]);
    let reasons: Vec<_> = receipts[1..4]
        .iter()
        .map(|receipt| receipt.refusal.as_ref().unwrap().message().to_owned())
        .collect();
    assert!(
        reasons[0].contains("needs 2 device approvals"),
        "{reasons:?}"
    );
    assert!(
        reasons[1].contains("term approval by device"),
        "{reasons:?}"
    );
    assert!(reasons[2].contains("approved the holder"), "{reasons:?}");
    for (index, term) in [(4, 1), (5, 2)] {
        assert!(receipts[index].success(), "{:?}", receipts[index].refusal);
        let event = IAnchor::TermChanged::decode_log_data(&receipts[index].logs()[0].data).unwrap();
        assert_eq!((event.term, event.cutHeight), (term, 10));
    }
}

#[test]
fn a_deployment_registered_without_devices_takes_only_operator_approvals() {
    let deployment = TestDeployment::new(29);
    let chain = deployment.chain(12, 1);
    let receipts = execute_with_devices(
        &deployment,
        &[],
        vec![
            anchor_call(&deployment, &chain, 5, 5),
            device_term_call(&deployment, 1, 1, &chain[10], &[2, 3]),
            term_call(&deployment, 9, 1, 1, &chain[10]),
        ],
    );
    assert_eq!(refusals(&receipts[1..2]), [RefusalKind::InvalidProof]);
    assert!(receipts[2].success(), "{:?}", receipts[2].refusal);
}

#[test]
fn a_minority_of_the_registered_devices_is_refused_and_charged_in_full() {
    let deployment = TestDeployment::new(30);
    let chain = deployment.chain(12, 1);
    let receipts = execute_with_devices(
        &deployment,
        &[1, 2, 3, 4, 5],
        vec![
            anchor_call(&deployment, &chain, 5, 5),
            device_term_call(&deployment, 1, 1, &chain[10], &[1, 2]),
            device_term_call(&deployment, 1, 4, &chain[10], &[4, 5]),
            device_term_call(&deployment, 1, 1, &chain[10], &[1, 2, 5]),
        ],
    );
    assert!(receipts[0].success(), "{:?}", receipts[0].refusal);
    assert_eq!(refusals(&receipts[1..3]), [RefusalKind::InvalidProof; 2]);
    for receipt in &receipts[1..3] {
        let reason = receipt.refusal.as_ref().unwrap().message();
        assert!(reason.contains("needs 3 device approvals"), "{reason}");
    }
    assert!(receipts[3].success(), "{:?}", receipts[3].refusal);
    let event = IAnchor::TermChanged::decode_log_data(&receipts[3].logs()[0].data).unwrap();
    assert_eq!((event.term, event.cutHeight), (1, 10));
}

#[test]
fn two_registered_devices_both_approve() {
    let deployment = TestDeployment::new(31);
    let chain = deployment.chain(12, 1);
    let receipts = execute_with_devices(
        &deployment,
        &[1, 2],
        vec![
            anchor_call(&deployment, &chain, 5, 5),
            device_term_call(&deployment, 1, 1, &chain[10], &[1]),
            device_term_call(&deployment, 1, 1, &chain[10], &[1, 2]),
        ],
    );
    assert_eq!(refusals(&receipts[1..2]), [RefusalKind::InvalidProof]);
    assert!(receipts[2].success(), "{:?}", receipts[2].refusal);
}
