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

#[test]
fn devices_removed_above_the_cut_do_not_certify_for_a_verifier_that_finalized_the_removal() {
    use vera_domain::TermError;
    use vera_modules::vera::devices::DeviceSet;

    let (records, change) = listed_state(&[(1, None), (2, None), (3, None)], 3);
    let devices = |removed: Option<u64>| {
        let mut list: Vec<_> = [1, 2, 3]
            .into_iter()
            .map(|device| fixture::record(device, 0, removed.filter(|_| device != 3)))
            .collect();
        list.sort();
        DeviceSet::decode_records(
            list.iter()
                .map(|(key, value)| (key.as_slice(), value.as_slice())),
        )
        .unwrap()
    };
    let mut approvals: Vec<_> = [1, 2]
        .into_iter()
        .map(|device| {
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
    approvals.sort_by_key(|approval| approval.device);
    let certificate = HybridTermCertificate {
        change,
        devices: approvals,
    };

    // A list from before admission cannot decide who voted at the cut.
    // A later observation must still veto the change at installation time.
    let client = crate::VeraClient::new("http://127.0.0.1:1");
    let mut observed = crate::devices::DeviceList {
        revision: HEIGHT - 1,
        timestamp: 0,
        term: 1,
        devices: DeviceSet::decode_records(std::iter::empty()).unwrap(),
        hybrid_only: false,
    };
    client.held_term.observe_devices(&observed);
    client.held_term.check_devices(&certificate).unwrap();
    observed.revision = HEIGHT + 5;
    observed.devices = devices(Some(observed.revision));
    client.held_term.observe_devices(&observed);
    assert!(matches!(
        client.held_term.hold_hybrid(&certificate),
        Err(crate::ClientError::Term(TermError::Device(_)))
    ));

    // The evidence holds the list at the cut, where devices 1 and 2 are
    // listed: it cannot show that they were removed after it.
    assert_eq!(verify_approved(&records, change, &[1, 2]), None);
    assert_eq!(
        vera_permission::judge_hybrid_term_devices(&certificate, &devices(None), 1),
        Ok(())
    );

    // A verifier that finalized their removal above the cut in a lower term
    // refuses them, as it refuses a classical certificate of theirs.
    let removed = devices(Some(HEIGHT + 5));
    let refused = vera_permission::judge_hybrid_term_devices(&certificate, &removed, 1);
    assert!(
        matches!(refused, Err(TermError::Device(device)) if device == fixture::key(1) || device == fixture::key(2)),
        "{refused:?}"
    );

    // In the certificate's term the removal happened after the switch.
    assert_eq!(
        vera_permission::judge_hybrid_term_devices(&certificate, &removed, change.term),
        Ok(())
    );

    // A holder removed above the cut does not take over either.
    let handed = HybridTermCertificate {
        change: TermChange {
            holder: fixture::key(1),
            ..change
        },
        devices: Vec::new(),
    };
    assert_eq!(
        vera_permission::judge_hybrid_term_devices(&handed, &removed, 1),
        Err(TermError::Holder(fixture::key(1)))
    );
}

#[test]
fn account_holder_transport_requires_the_active_admission_at_the_exact_cut() {
    let holder = fixture::key(3);
    let target = device_transport_key(&holder.0);
    let binding = DeviceTransportKey {
        genesis_id: GENESIS.0,
        admission: 3,
        public_key: SigningKey::from_seed(&[13; 32]).public_key(),
    };
    let state = |removed, binding: &DeviceTransportKey| {
        fixture::Certified::with_record_proofs(
            vec![
                fixture::record(3, 0, removed),
                (target.clone(), borsh::to_vec(binding).unwrap()),
            ],
            vec![target.clone()],
        )
    };
    let change = |evidence: &crate::HybridTermEvidence| TermChange {
        genesis_id: GENESIS,
        term: 2,
        holder,
        cut: TermCut {
            height: HEIGHT,
            block: evidence.revision.block_hash.parse().unwrap(),
        },
    };
    let active = state(None, &binding);
    let evidence = active.hybrid_term_evidence(HEIGHT, 1);
    assert_eq!(
        evidence
            .verify_account_holder_transport(&change(&evidence), &GENESIS, &active.key())
            .unwrap(),
        binding
    );
    assert!(
        active
            .hybrid_term_evidence(HEIGHT + 1, 1)
            .verify_account_holder_transport(&change(&evidence), &GENESIS, &active.key())
            .is_err()
    );

    let removed = state(Some(HEIGHT), &binding);
    let evidence = removed.hybrid_term_evidence(HEIGHT, 1);
    assert!(matches!(
        evidence.verify_account_holder_transport(&change(&evidence), &GENESIS, &removed.key()),
        Err(vera_permission::HybridTermProofError::Certificate(
            vera_domain::TermError::Holder(device)
        )) if device == holder
    ));

    let stale = state(
        None,
        &DeviceTransportKey {
            admission: 2,
            ..binding
        },
    );
    let evidence = stale.hybrid_term_evidence(HEIGHT, 1);
    assert!(
        evidence
            .verify_account_holder_transport(&change(&evidence), &GENESIS, &stale.key())
            .is_err()
    );
}

#[test]
fn account_cut_can_carry_a_distinct_credential_for_the_former_holder() {
    let devices = [fixture::key(1), fixture::key(2)];
    let mut records = Vec::new();
    let mut targets = Vec::new();
    for (seed, device) in [1u8, 2].into_iter().zip(devices) {
        let key = device_transport_key(&device.0);
        targets.push(key.clone());
        let binding = DeviceTransportKey {
            genesis_id: GENESIS.0,
            admission: u64::from(seed),
            public_key: SigningKey::from_seed(&[seed + 10; 32]).public_key(),
        };
        records.push((key, borsh::to_vec(&binding).unwrap()));
        records.push(fixture::record(seed, 0, None));
    }
    let state = fixture::Certified::with_record_proofs(records, targets);
    let mut evidence = state.hybrid_term_evidence(HEIGHT, 1);
    let change = TermChange {
        genesis_id: GENESIS,
        term: 2,
        holder: devices[1],
        cut: TermCut {
            height: HEIGHT,
            block: evidence.revision.block_hash.parse().unwrap(),
        },
    };
    let trust = state.key();
    evidence
        .verify_account_holder_transport(&change, &GENESIS, &trust)
        .unwrap();
    let (proof, binding) = evidence
        .account_device_transport(&change, &GENESIS, &devices[0], &trust)
        .unwrap()
        .unwrap();
    assert_eq!(binding.admission, 1);
    let mut forged = proof.clone();
    forged.value = evidence
        .credentials
        .iter()
        .find(|record| record.key != forged.key)
        .unwrap()
        .value
        .clone();
    let target = evidence
        .credentials
        .iter_mut()
        .find(|record| record.key == forged.key)
        .unwrap();
    *target = forged;
    assert!(
        evidence
            .verify_account_holder_transport(&change, &GENESIS, &trust)
            .is_err()
    );
    assert!(
        evidence
            .account_device_transport(&change, &GENESIS, &devices[0], &trust)
            .is_err()
    );
}
