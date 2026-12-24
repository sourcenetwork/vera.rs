//! Term certificates approved by devices, against a list and against certified state.

use super::*;
use crate::client::stub::Stub;
use crate::devices::fixture::{Certified, key, minimum, operator, record, seed, transport};

const GENESIS: B256 = B256::repeat_byte(7);
const CUT: u64 = 10;

/// A change with its cut at height 10 that hands the role to device 1.
fn change() -> TermChange {
    TermChange {
        genesis_id: GENESIS,
        term: 1,
        holder: key(1),
        cut: TermCut {
            height: CUT,
            block: B256::repeat_byte(3),
        },
    }
}

fn by_devices(devices: &[u8]) -> TermCertificate {
    let approvals = devices
        .iter()
        .map(|&device| device_term_approval(&seed(device), &change()))
        .collect();
    TermCertificate::by_devices(change(), approvals)
}

fn listed(records: Vec<(Vec<u8>, Vec<u8>)>) -> DeviceSet {
    let mut records = records;
    records.sort();
    DeviceSet::decode_records(
        records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice())),
    )
    .unwrap()
}

fn verify(certificate: &TermCertificate, devices: &DeviceSet) -> Result<(), TermError> {
    let operators = OperatorPolicy {
        threshold: 1,
        keys: vec![hex::encode(operator().verifying_key().to_sec1_bytes())],
    };
    verify_term_certificate(
        certificate,
        &GENESIS,
        &TermPolicy {
            operators: &operators,
            devices: TermDevices::Listed {
                devices,
                term: 0,
                hybrid_only: false,
            },
        },
    )
}

#[test]
fn two_listed_devices_approve_a_term() {
    let approval = device_term_approval(&seed(2), &change());
    assert_eq!(approval.device, key(2));
    let devices = listed(vec![record(1, 0, None), record(2, 0, None)]);
    verify(&by_devices(&[1, 2]), &devices).unwrap();
}

#[test]
fn one_device_alone_approves_nothing() {
    let devices = listed(vec![record(1, 0, None), record(2, 0, None)]);
    assert_eq!(
        verify(&by_devices(&[1]), &devices),
        Err(TermError::Devices { required: 2 })
    );
}

#[test]
fn a_removed_device_approves_nothing() {
    let devices = listed(vec![
        record(1, 0, None),
        record(2, 0, Some(CUT)),
        record(3, 0, None),
    ]);
    assert_eq!(
        verify(&by_devices(&[1, 2]), &devices),
        Err(TermError::Device(key(2)))
    );
    verify(&by_devices(&[1, 3]), &devices).unwrap();
}

#[test]
fn a_device_approval_is_not_an_approval_of_another_change() {
    let devices = listed(vec![record(1, 0, None), record(2, 0, None)]);
    let mut moved = by_devices(&[1, 2]);
    moved.change.cut.height += 1;
    assert!(matches!(
        verify(&moved, &devices),
        Err(TermError::Device(_))
    ));
}

/// Verify `certificate` against `state`, with the operator policy served at
/// height 12 and the device list at height 13 in `term`.
async fn certified(
    state: &Certified,
    certificate: &TermCertificate,
    term: u64,
) -> (Result<u64, ClientError>, Vec<serde_json::Value>) {
    let stub = Stub::serve(vec![
        state.administration(12, term),
        state.devices(13, term),
    ]);
    let client = VeraClient::new(stub.url.clone());
    let outcome = client
        .verify_term_certificate(certificate, &GENESIS, 11, &state.key())
        .await;
    (outcome, stub.requests())
}

#[tokio::test]
async fn a_device_approved_certificate_verifies_against_certified_state() {
    let state = Certified::new(vec![record(1, 0, None), record(2, 0, None)]);
    let (outcome, requests) = certified(&state, &by_devices(&[1, 2]), 1).await;
    assert_eq!(outcome.unwrap(), 12);
    assert_eq!(requests[0]["method"], "vera_getCurrentRecordProof");
    assert_eq!(requests[1]["method"], "vera_getCurrentPrefixProof");
    // The device list is read at the policy's revision or later.
    assert_eq!((minimum(&requests[0]), minimum(&requests[1])), (11, 12));
}

#[tokio::test]
async fn an_operator_approved_certificate_still_verifies() {
    let state = Certified::new(vec![record(1, 0, None), record(2, 0, None)]);
    let approval = approve_term(&change(), 0, &operator()).unwrap();
    let certificate = TermCertificate::by_operators(change(), vec![approval]);
    assert_eq!(certified(&state, &certificate, 0).await.0.unwrap(), 12);
}

#[tokio::test]
async fn certified_state_refuses_one_device_an_unlisted_one_and_a_holder_it_does_not_list() {
    let state = Certified::new(vec![record(1, 0, None), record(2, 0, None)]);
    let (alone, _) = certified(&state, &by_devices(&[1]), 1).await;
    assert!(matches!(
        alone,
        Err(ClientError::Term(TermError::Devices { required: 2 }))
    ));
    let (stranger, _) = certified(&state, &by_devices(&[1, 3]), 1).await;
    assert!(
        matches!(stranger, Err(ClientError::Term(TermError::Device(device))) if device == key(3))
    );

    let without_holder = Certified::new(vec![record(2, 0, None), record(3, 0, None)]);
    let (unlisted, _) = certified(&without_holder, &by_devices(&[2, 3]), 1).await;
    assert!(
        matches!(unlisted, Err(ClientError::Term(TermError::Holder(device))) if device == key(1))
    );
}

#[tokio::test]
async fn a_device_removed_at_the_cut_is_refused_in_every_term() {
    let state = Certified::new(vec![record(1, 0, None), record(2, 0, Some(CUT))]);
    for term in [0, 1] {
        let (outcome, _) = certified(&state, &by_devices(&[1, 2]), term).await;
        assert!(
            matches!(outcome, Err(ClientError::Term(TermError::Device(device))) if device == key(2))
        );
    }
}

#[tokio::test]
async fn a_removal_above_the_cut_binds_only_state_below_the_certificates_term() {
    let state = Certified::new(vec![record(1, 0, None), record(2, 0, Some(CUT + 1))]);
    let (below, _) = certified(&state, &by_devices(&[1, 2]), 0).await;
    assert!(matches!(below, Err(ClientError::Term(TermError::Device(device))) if device == key(2)));
    let (entered, _) = certified(&state, &by_devices(&[1, 2]), 1).await;
    assert_eq!(entered.unwrap(), 12);
}

#[tokio::test]
async fn a_device_admitted_above_the_cut_is_refused() {
    let state = Certified::new(vec![record(1, 0, None), record(2, CUT + 1, None)]);
    let (outcome, _) = certified(&state, &by_devices(&[1, 2]), 1).await;
    assert!(
        matches!(outcome, Err(ClientError::Term(TermError::Device(device))) if device == key(2))
    );
}

#[tokio::test]
async fn devices_that_all_hold_transport_keys_approve_only_hybrid_certificates() {
    let state = Certified::new(vec![
        record(1, 0, None),
        record(2, 0, None),
        transport(1),
        transport(2),
    ]);
    let (outcome, _) = certified(&state, &by_devices(&[1, 2]), 1).await;
    assert!(matches!(
        outcome,
        Err(ClientError::Term(TermError::HybridDevices { listed: 2 }))
    ));
    let approval = approve_term(&change(), 0, &operator()).unwrap();
    let certificate = TermCertificate::by_operators(change(), vec![approval]);
    assert_eq!(certified(&state, &certificate, 1).await.0.unwrap(), 12);

    let partly = Certified::new(vec![record(1, 0, None), record(2, 0, None), transport(1)]);
    assert_eq!(
        certified(&partly, &by_devices(&[1, 2]), 1).await.0.unwrap(),
        12
    );
}
