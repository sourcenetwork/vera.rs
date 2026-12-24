//! Term certificates approved by devices.

use vera_domain::DeviceApproval;
use vera_modules::vera::devices::DeviceSet;

use super::*;

fn seed(device: u8) -> [u8; 32] {
    [device; 32]
}

fn key(device: u8) -> B256 {
    DeviceApproval::sign(&seed(device), &change()).device
}

/// A change with its cut at height 70 that hands the role to device 1.
fn handover() -> TermChange {
    TermChange {
        holder: key(1),
        ..change()
    }
}

fn by_devices(devices: &[u8]) -> TermCertificate {
    let approvals = devices
        .iter()
        .map(|&device| DeviceApproval::sign(&seed(device), &handover()))
        .collect();
    TermCertificate::by_devices(handover(), approvals)
}

/// A device list of `(device, admitted, removed)` records.
fn listed(records: &[(u8, u64, Option<u64>)]) -> DeviceSet {
    let mut entries: Vec<_> = records
        .iter()
        .enumerate()
        .map(|(admission, &(device, admitted, removed))| {
            serde_json::json!({
                "device": key(device),
                "admission": admission,
                "admitted": admitted,
                "removed": removed,
            })
        })
        .collect();
    entries.sort_by_key(|entry| entry["device"].as_str().unwrap().to_owned());
    serde_json::from_value(serde_json::Value::Array(entries)).unwrap()
}

/// An operator policy of the Ed25519 key that device 9 also signs with.
fn operators() -> OperatorPolicy {
    OperatorPolicy {
        threshold: 1,
        keys: vec![vera_crypto::actor::ed25519_did(&key(9).0).unwrap()],
    }
}

fn verify(certificate: &TermCertificate, devices: TermDevices<'_>) -> Result<(), TermError> {
    verify_term_certificate(
        certificate,
        &GENESIS,
        &TermPolicy {
            operators: &operators(),
            devices,
        },
    )
}

#[test]
fn two_devices_listed_at_the_cut_approve_a_term() {
    let devices = listed(&[(1, 0, None), (2, 70, None), (3, 0, None)]);
    let term = TermDevices::Listed {
        devices: &devices,
        term: 0,
        hybrid_only: false,
    };
    let certificate = by_devices(&[2, 3]);
    assert_eq!(verify(&certificate, term), Ok(()));
    let decoded: TermCertificate =
        serde_json::from_slice(&serde_json::to_vec(&certificate).unwrap()).unwrap();
    assert_eq!(verify(&decoded, term), Ok(()));
    assert_eq!(
        verify(&by_devices(&[2]), term),
        Err(TermError::Devices { required: 2 })
    );
    assert_eq!(
        verify(&by_devices(&[2, 4]), term),
        Err(TermError::Device(key(4)))
    );
}

#[test]
fn the_list_at_the_cut_judges_approvers_and_the_holder() {
    let certificate = by_devices(&[2, 3]);
    let verify_at = |records: &[(u8, u64, Option<u64>)], term| {
        verify(
            &certificate,
            TermDevices::Listed {
                devices: &listed(records),
                term,
                hybrid_only: false,
            },
        )
    };
    let admitted_late = [(1, 0, None), (2, 71, None), (3, 0, None)];
    assert_eq!(verify_at(&admitted_late, 3), Err(TermError::Device(key(2))));
    let removed_before = [(1, 0, None), (2, 0, Some(70)), (3, 0, None)];
    assert_eq!(
        verify_at(&removed_before, 3),
        Err(TermError::Device(key(2)))
    );
    let removed_after = [(1, 0, None), (2, 0, Some(71)), (3, 0, None)];
    assert_eq!(verify_at(&removed_after, 2), Err(TermError::Device(key(2))));
    assert_eq!(verify_at(&removed_after, 3), Ok(()));
    let holder_removed = [(1, 0, Some(71)), (2, 0, None), (3, 0, None)];
    assert_eq!(
        verify_at(&holder_removed, 2),
        Err(TermError::Holder(key(1)))
    );
    assert_eq!(verify_at(&holder_removed, 3), Ok(()));
    let holder_unlisted = [(2, 0, None), (3, 0, None)];
    assert_eq!(
        verify_at(&holder_unlisted, 3),
        Err(TermError::Holder(key(1)))
    );
}

#[test]
fn every_registered_device_counts_at_any_cut() {
    let certificate = by_devices(&[2, 3]);
    let registered = [key(1), key(2), key(3)];
    assert_eq!(
        verify(&certificate, TermDevices::Registered(&registered)),
        Ok(())
    );
    assert_eq!(
        verify(&certificate, TermDevices::Registered(&registered[..2])),
        Err(TermError::Device(key(3)))
    );
    assert_eq!(
        verify(&certificate, TermDevices::Registered(&registered[1..])),
        Err(TermError::Holder(key(1)))
    );
    assert_eq!(
        verify(&certificate, TermDevices::Registered(&[])),
        Err(TermError::Holder(key(1)))
    );
}

#[test]
fn one_key_listed_as_operator_and_as_device_signs_each_approval_apart() {
    let registered = [key(1), key(2), key(9)];
    let devices = TermDevices::Registered(&registered);
    let (_, as_operator) =
        vera_crypto::actor::ed25519_sign_digest(&seed(9), &handover().signing_digest());
    let as_device = DeviceApproval::sign(&seed(9), &handover());
    let by_operator = |signature: FixedBytes<64>| {
        TermCertificate::by_operators(
            handover(),
            vec![TermApproval {
                signer: 0,
                signature,
                webauthn: None,
            }],
        )
    };
    assert_eq!(verify(&by_operator(as_operator.into()), devices), Ok(()));
    assert_eq!(
        verify(&by_operator(as_device.signature), devices),
        Err(TermError::Signature(0))
    );

    let mut certificate = by_devices(&[2, 9]);
    assert_eq!(verify(&certificate, devices), Ok(()));
    let operator = certificate
        .devices
        .iter()
        .position(|approval| approval.device == key(9))
        .unwrap();
    certificate.devices[operator].signature = as_operator.into();
    assert_eq!(
        verify(&certificate, devices),
        Err(TermError::Device(key(9)))
    );

    let mut mixed = by_devices(&[2, 9]);
    mixed.approvals = by_operator(as_operator.into()).approvals;
    assert_eq!(verify(&mixed, devices), Err(TermError::Mixed));
}

#[test]
fn a_majority_of_the_devices_listed_at_the_cut_approves() {
    let records = [(1, 0, None), (2, 0, None), (3, 0, None), (4, 0, None)];
    let devices = listed(&records);
    let term = TermDevices::Listed {
        devices: &devices,
        term: 0,
        hybrid_only: false,
    };
    assert_eq!(term.required(&by_devices(&[2, 3])), 3);
    assert_eq!(
        verify(&by_devices(&[2, 3]), term),
        Err(TermError::Devices { required: 3 })
    );
    assert_eq!(
        verify(&by_devices(&[1, 4]), term),
        Err(TermError::Devices { required: 3 })
    );
    assert_eq!(verify(&by_devices(&[2, 3, 4]), term), Ok(()));
}

#[test]
fn a_device_removed_at_or_below_the_cut_neither_approves_nor_counts() {
    for removed in [60, 70] {
        let records = [
            (1, 0, None),
            (2, 0, None),
            (3, 0, None),
            (4, 0, Some(removed)),
        ];
        let devices = listed(&records);
        let term = TermDevices::Listed {
            devices: &devices,
            term: 3,
            hybrid_only: false,
        };
        assert_eq!(term.counting(&by_devices(&[2])), 3);
        assert_eq!(
            verify(&by_devices(&[2, 4]), term),
            Err(TermError::Device(key(4)))
        );
        assert_eq!(
            verify(&by_devices(&[1, 2, 4]), term),
            Err(TermError::Device(key(4)))
        );
        assert_eq!(verify(&by_devices(&[1, 2]), term), Ok(()));
    }
}

#[test]
fn a_majority_of_the_registered_devices_approves() {
    let registered = [key(1), key(2), key(3), key(4), key(5)];
    let devices = TermDevices::Registered(&registered);
    assert_eq!(
        verify(&by_devices(&[2, 3]), devices),
        Err(TermError::Devices { required: 3 })
    );
    assert_eq!(verify(&by_devices(&[2, 3, 5]), devices), Ok(()));
    assert_eq!(
        verify(&by_devices(&[1]), TermDevices::Registered(&registered[..1])),
        Err(TermError::Devices { required: 2 })
    );
}

#[test]
fn devices_that_all_hold_transport_keys_approve_only_hybrid_certificates() {
    let devices = listed(&[(1, 0, None), (2, 0, None), (3, 0, Some(10))]);
    let term = TermDevices::Listed {
        devices: &devices,
        term: 0,
        hybrid_only: true,
    };
    assert_eq!(
        verify(&by_devices(&[1, 2]), term),
        Err(TermError::HybridDevices { listed: 2 })
    );
    let (_, signature) =
        vera_crypto::actor::ed25519_sign_digest(&seed(9), &handover().signing_digest());
    let by_operator = TermCertificate::by_operators(
        handover(),
        vec![TermApproval {
            signer: 0,
            signature: signature.into(),
            webauthn: None,
        }],
    );
    assert_eq!(verify(&by_operator, term), Ok(()));
    assert_eq!(
        verify(
            &by_devices(&[1, 2]),
            TermDevices::Listed {
                devices: &devices,
                term: 0,
                hybrid_only: false,
            }
        ),
        Ok(())
    );
}
