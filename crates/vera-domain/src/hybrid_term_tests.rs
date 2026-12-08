use super::*;
use crate::{DeviceApproval, TermCut};

const GENESIS: B256 = B256::repeat_byte(11);
const ADMISSION: u64 = 27;

fn fixture(pq_seeds: [u8; 2]) -> (HybridTermCertificate, [[u8; mldsa65::PUBLIC_KEY_BYTES]; 2]) {
    let mut change = TermChange {
        genesis_id: GENESIS,
        term: 2,
        holder: B256::ZERO,
        cut: TermCut {
            height: 40,
            block: B256::repeat_byte(42),
        },
    };
    change.holder = DeviceApproval::sign(&[1; 32], &change).device;
    let mut approvals = [1, 2]
        .into_iter()
        .zip(pq_seeds)
        .map(|(device, pq_seed)| {
            let key = mldsa65::SigningKey::from_seed(&[pq_seed; 32]);
            (
                HybridDeviceApproval::sign(
                    &[device; 32],
                    &change,
                    ADMISSION,
                    &key,
                    &mut commonware_utils::sys_rng(),
                )
                .unwrap(),
                key.public_key(),
            )
        })
        .collect::<Vec<_>>();
    approvals.sort_by_key(|(approval, _)| approval.device);
    let [(first, first_key), (second, second_key)] = approvals.try_into().unwrap();
    (
        HybridTermCertificate {
            change,
            devices: vec![first, second],
        },
        [first_key, second_key],
    )
}

#[test]
fn hybrid_term_authenticates_each_signer_under_its_enrolled_admission() {
    let (certificate, keys) = fixture([51, 52]);
    let device_ids = [certificate.devices[0].device, certificate.devices[1].device];
    let enrolled = |device: &B256| {
        device_ids
            .iter()
            .position(|id| id == device)
            .map(|i| HybridTermDevice {
                admission: ADMISSION,
                public_key: &keys[i],
            })
    };
    let encoded = serde_json::to_vec(&certificate).unwrap();
    let decoded: HybridTermCertificate = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(certificate, decoded);
    assert_eq!(decoded.verify(&GENESIS, 2, enrolled), Ok(()));
    assert_eq!(
        decoded.verify(&B256::ZERO, 2, enrolled),
        Err(TermError::Deployment)
    );
    assert!(matches!(
        decoded.verify(&GENESIS, 2, |device| enrolled(device).map(|credential| {
            HybridTermDevice {
                admission: ADMISSION + 1,
                ..credential
            }
        })),
        Err(TermError::Device(_))
    ));
    let mut changed = decoded.clone();
    changed.change.cut.height += 1;
    assert!(matches!(
        changed.verify(&GENESIS, 2, enrolled),
        Err(TermError::Device(_))
    ));
    for field in ["ed25519", "mldsa65"] {
        let mut changed = serde_json::to_value(&decoded).unwrap();
        changed["devices"][0].as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<HybridTermCertificate>(changed).is_err());
    }
    let mut changed = decoded;
    changed.devices[0].mldsa65.0[0] ^= 1;
    assert_eq!(
        changed.verify(&GENESIS, 2, enrolled),
        Err(TermError::Device(changed.devices[0].device))
    );
}

#[test]
fn hybrid_term_requires_distinct_keys_and_an_enrolled_holder() {
    let (mut certificate, keys) = fixture([51, 51]);
    let devices = [certificate.devices[0].device, certificate.devices[1].device];
    let enrolled = |device: &B256| {
        devices.contains(device).then_some(HybridTermDevice {
            admission: ADMISSION,
            public_key: &keys[0],
        })
    };
    assert_eq!(
        certificate.verify(&GENESIS, 2, enrolled),
        Err(TermError::Device(devices[1]))
    );
    certificate.change.holder = B256::ZERO;
    assert_eq!(
        certificate.verify(&GENESIS, 2, enrolled),
        Err(TermError::Holder(B256::ZERO))
    );
    certificate.devices[1] = certificate.devices[0].clone();
    assert_eq!(
        certificate.verify(&GENESIS, 2, enrolled),
        Err(TermError::Devices { required: 2 })
    );
}

#[test]
fn hybrid_devices_need_a_majority_of_the_counting_devices() {
    let (certificate, keys) = fixture([51, 52]);
    let device_ids = [certificate.devices[0].device, certificate.devices[1].device];
    let enrolled = |device: &B256| {
        device_ids
            .iter()
            .position(|id| id == device)
            .map(|i| HybridTermDevice {
                admission: ADMISSION,
                public_key: &keys[i],
            })
    };
    assert_eq!(certificate.verify(&GENESIS, 3, enrolled), Ok(()));
    assert_eq!(
        certificate.verify(&GENESIS, 4, enrolled),
        Err(TermError::Devices { required: 3 })
    );
    assert_eq!(
        certificate.verify(&GENESIS, 5, enrolled),
        Err(TermError::Devices { required: 3 })
    );
}

#[test]
fn the_largest_hybrid_term_fits_its_byte_limit() {
    let (mut certificate, _) = fixture([51, 52]);
    certificate
        .devices
        .resize(MAX_HYBRID_APPROVALS, certificate.devices[0].clone());
    certificate.change.term = u64::MAX;
    certificate.change.cut.height = u64::MAX;
    for approval in &mut certificate.devices {
        approval.admission = u64::MAX;
    }
    assert!(
        serde_json::to_vec(&certificate).unwrap().len() <= crate::MAX_HYBRID_TERM_CERTIFICATE_BYTES
    );
    assert!(
        crate::term_device_quorum(crate::MAX_TERM_DEVICE_APPROVALS) <= MAX_HYBRID_APPROVALS,
        "a majority of the most devices listed fits"
    );
    certificate.devices.push(certificate.devices[0].clone());
    assert_eq!(
        certificate.verify(&GENESIS, 16, |_| None),
        Err(TermError::TooLarge)
    );
}
