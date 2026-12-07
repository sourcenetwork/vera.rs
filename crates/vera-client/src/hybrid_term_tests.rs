use alloy_primitives::B256;
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{HybridDeviceApproval, HybridTermCertificate, TermChange, TermCut};
use vera_modules::vera::devices::{DeviceTransportKey, device_transport_key};

use crate::devices::fixture;

const GENESIS: B256 = B256::repeat_byte(41);
const HEIGHT: u64 = 30;

#[test]
fn a_hybrid_term_requires_all_credentials_at_the_exact_finalized_cut() {
    use commonware_utils::sys_rng;

    let signers = [1, 2, 3];
    let mut credentials = Vec::new();
    let mut targets = Vec::new();
    let mut ordered = signers;
    ordered.sort_by_key(|device| fixture::key(*device));
    for device in ordered {
        let public_key = SigningKey::from_seed(&[device + 10; 32]).public_key();
        let key = device_transport_key(&fixture::key(device).0);
        let value = DeviceTransportKey {
            genesis_id: GENESIS.0,
            admission: u64::from(device),
            public_key,
        };
        targets.push(key.clone());
        credentials.push((key, borsh::to_vec(&value).unwrap()));
        credentials.push(fixture::record(device, 0, None));
    }
    let state = fixture::Certified::with_record_proofs(credentials.clone(), targets.clone());
    let evidence = state.hybrid_term_evidence(HEIGHT, 1);
    let block = evidence.revision.block_hash.parse().unwrap();
    let change = TermChange {
        genesis_id: GENESIS,
        term: 2,
        holder: fixture::key(3),
        cut: TermCut {
            height: HEIGHT,
            block,
        },
    };
    let signed = |change: TermChange| {
        let mut devices: Vec<_> = [1, 2]
            .into_iter()
            .map(|device| {
                HybridDeviceApproval::sign(
                    &fixture::seed(device),
                    &change,
                    u64::from(device),
                    &SigningKey::from_seed(&[device + 10; 32]),
                    &mut sys_rng(),
                )
                .unwrap()
            })
            .collect();
        devices.sort_by_key(|approval| approval.device);
        HybridTermCertificate { change, devices }
    };
    let certificate = signed(change);
    evidence
        .verify(&certificate, &GENESIS, &state.key())
        .unwrap();

    let after_cut = state.hybrid_term_evidence(HEIGHT + 1, 1);
    assert!(
        after_cut
            .verify(&certificate, &GENESIS, &state.key())
            .unwrap_err()
            .to_string()
            .contains("revision differs from term cut")
    );
    let mut incorrect_hash = certificate.clone();
    incorrect_hash.change.cut.block = B256::ZERO;
    assert!(
        evidence
            .verify(&incorrect_hash, &GENESIS, &state.key())
            .is_err()
    );
    let mut incomplete = evidence.clone();
    incomplete.credentials.pop();
    assert!(
        incomplete
            .verify(&certificate, &GENESIS, &state.key())
            .is_err()
    );
    let mut shuffled = evidence.clone();
    shuffled.credentials.swap(0, 1);
    assert!(
        shuffled
            .verify(&certificate, &GENESIS, &state.key())
            .is_err()
    );

    // The same consensus key and height cannot make a different branch's
    // credential proofs verify against the original cut.
    credentials.retain(|(key, _)| *key != device_transport_key(&fixture::key(3).0));
    let removed = fixture::Certified::with_record_proofs(credentials, targets);
    let removed_evidence = removed.hybrid_term_evidence(HEIGHT, 1);
    let removed_cut = signed(TermChange {
        cut: TermCut {
            height: HEIGHT,
            block: removed_evidence.revision.block_hash.parse().unwrap(),
        },
        ..change
    });
    assert!(
        removed_evidence
            .verify(&removed_cut, &GENESIS, &removed.key())
            .unwrap_err()
            .to_string()
            .contains("missing enrolled term credential")
    );
    let mut mixed = evidence;
    mixed.credentials = removed_evidence.credentials;
    assert!(mixed.verify(&certificate, &GENESIS, &state.key()).is_err());
}

type Records = Vec<(Vec<u8>, Vec<u8>)>;

/// Identity state at the cut listing `listed` as `(device, removed)`, with an
/// enrolled hybrid key for each device not removed, and a change handing the
/// role to `holder`.
fn listed_state(listed: &[(u8, Option<u64>)], holder: u8) -> (Records, TermChange) {
    let mut records = Vec::new();
    for &(device, removed) in listed {
        records.push(fixture::record(device, 0, removed));
        if removed.is_none() {
            let value = DeviceTransportKey {
                genesis_id: GENESIS.0,
                admission: u64::from(device),
                public_key: SigningKey::from_seed(&[device + 10; 32]).public_key(),
            };
            let key = device_transport_key(&fixture::key(device).0);
            records.push((key, borsh::to_vec(&value).unwrap()));
        }
    }
    let block = fixture::Certified::new(records.clone())
        .hybrid_term_evidence(HEIGHT, 1)
        .revision
        .block_hash
        .parse()
        .unwrap();
    let change = TermChange {
        genesis_id: GENESIS,
        term: 2,
        holder: fixture::key(holder),
        cut: TermCut {
            height: HEIGHT,
            block,
        },
    };
    (records, change)
}

/// `signers` approve `change`; the evidence proves the holder's and the
/// signers' credentials and the device list at the cut.
fn verify_approved(
    records: &Records,
    change: TermChange,
    signers: &[u8],
) -> Option<vera_domain::TermError> {
    let mut devices: Vec<_> = signers
        .iter()
        .map(|&device| {
            HybridDeviceApproval::sign(
                &fixture::seed(device),
                &change,
                u64::from(device),
                &SigningKey::from_seed(&[device + 10; 32]),
                &mut commonware_utils::sys_rng(),
            )
            .unwrap()
        })
        .collect();
    devices.sort_by_key(|approval| approval.device);
    let mut wanted: Vec<_> = signers.iter().map(|&device| fixture::key(device)).collect();
    wanted.push(change.holder);
    wanted.sort_unstable();
    wanted.dedup();
    let targets = wanted
        .iter()
        .map(|device| device_transport_key(&device.0))
        .collect();
    let state = fixture::Certified::with_record_proofs(records.clone(), targets);
    let evidence = state.hybrid_term_evidence(HEIGHT, 1);
    let certificate = HybridTermCertificate { change, devices };
    match evidence.verify(&certificate, &GENESIS, &state.key()) {
        Ok(()) => None,
        Err(vera_permission::HybridTermProofError::Certificate(error)) => Some(error),
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_hybrid_term_needs_a_majority_of_the_devices_listed_at_the_cut() {
    use vera_domain::TermError;

    let (records, change) = listed_state(&[(1, None), (2, None), (3, None), (4, None)], 3);
    assert_eq!(
        verify_approved(&records, change, &[3, 4]),
        Some(TermError::Devices { required: 3 })
    );
    let other = TermChange {
        holder: fixture::key(1),
        ..change
    };
    assert_eq!(
        verify_approved(&records, other, &[1, 2]),
        Some(TermError::Devices { required: 3 })
    );
    assert_eq!(verify_approved(&records, change, &[1, 3, 4]), None);
}

#[test]
fn a_hybrid_device_removed_at_the_cut_neither_approves_nor_counts() {
    use vera_domain::TermError;

    let (records, change) = listed_state(&[(1, None), (2, None), (3, None), (4, Some(HEIGHT))], 3);
    assert_eq!(verify_approved(&records, change, &[1, 3]), None);
    assert_eq!(
        verify_approved(&records, change, &[3]),
        Some(TermError::Devices { required: 2 })
    );
}
