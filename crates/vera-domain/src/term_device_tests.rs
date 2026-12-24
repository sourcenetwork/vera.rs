use super::*;
use crate::term_certificate::{TermApproval, TermCut};

const GENESIS: B256 = B256::repeat_byte(1);

fn seed(device: u8) -> [u8; 32] {
    [device; 32]
}

fn key(device: u8) -> B256 {
    DeviceApproval::sign(&seed(device), &change()).device
}

fn change() -> TermChange {
    TermChange {
        genesis_id: GENESIS,
        term: 2,
        holder: B256::repeat_byte(2),
        cut: TermCut {
            height: 40,
            block: B256::repeat_byte(3),
        },
    }
}

/// A change that hands the role to device 1, approved by `devices`.
fn certificate(devices: &[u8]) -> TermCertificate {
    certificate_for(1, devices)
}

/// A change that hands the role to `holder`, approved by `devices`.
fn certificate_for(holder: u8, devices: &[u8]) -> TermCertificate {
    let change = TermChange {
        holder: key(holder),
        ..change()
    };
    let approvals = devices
        .iter()
        .map(|&device| DeviceApproval::sign(&seed(device), &change))
        .collect();
    TermCertificate::by_devices(change, approvals)
}

fn verify(certificate: &TermCertificate, listed: &[u8]) -> Result<(), TermError> {
    let listed: Vec<B256> = listed.iter().map(|&device| key(device)).collect();
    certificate.verify(
        &GENESIS,
        1,
        1,
        |_, _| false,
        listed.len(),
        |device| listed.contains(device),
    )
}

#[test]
fn the_device_digest_covers_every_field_under_its_own_namespace() {
    let change = change();
    let digest = change.device_digest();
    assert_eq!(
        hex::encode(digest),
        "c8a4f9b868875f8cc5dbc9a4e0815069011121f40711ec0b92511eb797204993",
        "the device digest is a fixed format"
    );
    assert_ne!(digest, change.signing_digest());
    let mut other = change;
    other.genesis_id.0[0] ^= 1;
    assert_ne!(other.device_digest(), digest);
    other = change;
    other.term += 1;
    assert_ne!(other.device_digest(), digest);
    other = change;
    other.holder.0[31] ^= 1;
    assert_ne!(other.device_digest(), digest);
    other = change;
    other.cut.height += 1;
    assert_ne!(other.device_digest(), digest);
    other = change;
    other.cut.block.0[0] ^= 1;
    assert_ne!(other.device_digest(), digest);
}

#[test]
fn a_majority_is_half_the_counting_devices_and_one_and_never_below_two() {
    let required: Vec<usize> = (0..=16).map(crate::term_device_quorum).collect();
    assert_eq!(
        required,
        [2, 2, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9]
    );
}

#[test]
fn two_of_three_listed_devices_approve_a_listed_holder() {
    assert_eq!(verify(&certificate(&[1, 2]), &[1, 2, 3]), Ok(()));
    assert_eq!(verify(&certificate(&[3, 2]), &[1, 2, 3]), Ok(()));
    assert_eq!(verify(&certificate(&[1, 2, 3]), &[1, 2, 3]), Ok(()));
    for alone in [1, 2, 3] {
        assert_eq!(
            verify(&certificate(&[alone]), &[1, 2, 3]),
            Err(TermError::Devices { required: 2 })
        );
    }
}

#[test]
fn two_listed_devices_both_approve() {
    assert_eq!(
        verify(&certificate(&[1]), &[1, 2]),
        Err(TermError::Devices { required: 2 })
    );
    assert_eq!(
        verify(&certificate(&[2]), &[1, 2]),
        Err(TermError::Devices { required: 2 })
    );
    assert_eq!(verify(&certificate(&[1, 2]), &[1, 2]), Ok(()));
}

#[test]
fn one_listed_device_cannot_certify_alone() {
    assert_eq!(
        verify(&certificate(&[1]), &[1]),
        Err(TermError::Devices { required: 2 })
    );
}

#[test]
fn neither_half_of_four_devices_certifies() {
    let listed = [1, 2, 3, 4];
    assert_eq!(
        verify(&certificate_for(1, &[1, 2]), &listed),
        Err(TermError::Devices { required: 3 })
    );
    assert_eq!(
        verify(&certificate_for(3, &[3, 4]), &listed),
        Err(TermError::Devices { required: 3 })
    );
    assert_eq!(verify(&certificate_for(1, &[1, 2, 4]), &listed), Ok(()));
}

#[test]
fn three_of_five_devices_certify_and_two_do_not() {
    let listed = [1, 2, 3, 4, 5];
    assert_eq!(verify(&certificate(&[1, 4, 5]), &listed), Ok(()));
    assert_eq!(
        verify(&certificate(&[4, 5]), &listed),
        Err(TermError::Devices { required: 3 })
    );
}

#[test]
fn duplicate_unordered_and_too_many_device_approvals_are_refused() {
    let ordered = certificate(&[1, 2]);
    let mut duplicate = ordered.clone();
    duplicate.devices[1] = duplicate.devices[0];
    let mut unordered = ordered;
    unordered.devices.reverse();
    let all: Vec<u8> = (1..=17).collect();
    for refused in [duplicate, unordered, certificate(&all)] {
        assert_eq!(
            verify(&refused, &all[..16]),
            Err(TermError::Devices { required: 9 })
        );
    }
    assert_eq!(verify(&certificate(&all[..9]), &all[..16]), Ok(()));
    assert_eq!(verify(&certificate(&all[..16]), &all[..16]), Ok(()));
}

#[test]
fn every_approval_must_be_by_a_device_that_counts() {
    assert_eq!(
        verify(&certificate(&[1, 2, 3]), &[1, 2, 4]),
        Err(TermError::Device(key(3)))
    );
}

#[test]
fn every_approval_must_be_the_devices_signature_of_the_change() {
    let mut forged = certificate(&[1, 2, 3]);
    let last = forged.devices.len() - 1;
    forged.devices[last].signature.0[0] ^= 1;
    assert_eq!(
        verify(&forged, &[1, 2, 3]),
        Err(TermError::Device(forged.devices[last].device))
    );

    let mut other = certificate(&[1, 2]);
    other.change.term += 1;
    assert!(matches!(verify(&other, &[1, 2]), Err(TermError::Device(_))));
}

#[test]
fn devices_cannot_hand_the_role_to_a_device_that_does_not_count() {
    assert_eq!(
        verify(&certificate(&[2, 3]), &[2, 3]),
        Err(TermError::Holder(key(1)))
    );
}

#[test]
fn a_certificate_with_both_kinds_of_approval_is_refused() {
    let mut mixed = certificate(&[1, 2]);
    mixed.approvals.push(TermApproval {
        signer: 0,
        signature: FixedBytes::ZERO,
        webauthn: None,
    });
    let listed = [key(1), key(2)];
    assert_eq!(
        mixed.verify(
            &GENESIS,
            1,
            1,
            |_, _| true,
            listed.len(),
            |device| listed.contains(device)
        ),
        Err(TermError::Mixed)
    );
}

#[test]
fn a_device_signature_is_not_an_operator_approval_nor_the_reverse() {
    let change = certificate(&[]).change;
    let did = |device: &B256| vera_crypto::actor::ed25519_did(&device.0).unwrap();
    let operator = |approval: &TermApproval, digest: &[u8; 32]| {
        vera_crypto::actor::verify_digest(&did(&key(2)), digest, approval.signature.as_slice())
            .is_ok()
    };
    let as_device = DeviceApproval::sign(&seed(2), &change);
    let (_, as_operator) =
        vera_crypto::actor::ed25519_sign_digest(&seed(2), &change.signing_digest());
    let by_operator = |signature: FixedBytes<64>| {
        TermCertificate::by_operators(
            change,
            vec![TermApproval {
                signer: 0,
                signature,
                webauthn: None,
            }],
        )
    };
    assert_eq!(
        by_operator(as_operator.into()).verify(&GENESIS, 1, 1, operator, 0, |_| false),
        Ok(())
    );
    assert_eq!(
        by_operator(as_device.signature).verify(&GENESIS, 1, 1, operator, 0, |_| false),
        Err(TermError::Signature(0))
    );

    let mut reversed = certificate(&[1, 2]);
    let second = reversed
        .devices
        .iter()
        .position(|approval| approval.device == key(2))
        .unwrap();
    reversed.devices[second].signature = as_operator.into();
    assert_eq!(verify(&reversed, &[1, 2]), Err(TermError::Device(key(2))));
}

#[test]
fn the_json_form_names_one_kind_of_approval() {
    let certificate = certificate(&[1, 2]);
    let json = serde_json::to_value(&certificate).unwrap();
    assert!(json.get("approvals").is_none());
    assert_eq!(
        json["devices"][0]["device"],
        format!("{}", certificate.devices[0].device)
    );
    assert_eq!(
        serde_json::from_value::<TermCertificate>(json.clone()).unwrap(),
        certificate
    );
    let mut unknown = json;
    unknown["devices"][0]["signer"] = 0.into();
    assert!(serde_json::from_value::<TermCertificate>(unknown).is_err());

    let operators = TermCertificate::by_operators(certificate.change, Vec::new());
    let json = serde_json::to_value(&operators).unwrap();
    assert!(json.get("devices").is_none());
}
