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
