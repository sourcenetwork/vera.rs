use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;

use super::super::{KeyPurpose, PublishedCheckpoint};
use crate::kv_store::ModuleKvStore as _;
use crate::validator_registry::consensus_address;
use crate::vera::{
    VeraError, VeraModule,
    devices::{DeviceError, DeviceVoterEnrollment, device_voter_key},
};

const GENESIS: [u8; 32] = [0x44; 32];
const FINGERPRINT: [u8; 32] = [0x33; 32];

fn device(index: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[index; 32])
        .verifying_key()
        .to_bytes()
}

fn voter(index: u8) -> SigningKey {
    SigningKey::from_seed(&[index.wrapping_add(100); 32])
}

fn enrollment(module: &VeraModule, index: u8, sequence: u64) -> DeviceVoterEnrollment {
    let admission = module
        .devices()
        .unwrap()
        .get(&device(index))
        .unwrap()
        .admission;
    DeviceVoterEnrollment::sign(
        &GENESIS,
        sequence,
        device(index),
        admission,
        &voter(index),
        &mut StdRng::seed_from_u64(u64::from(index)),
    )
    .unwrap()
}

fn home(devices: &[u8]) -> VeraModule {
    let mut module = VeraModule::new();
    module
        .seed_validators([(
            consensus_address(&device(devices[0])),
            device(devices[0]),
            "127.0.0.1:9000".into(),
        )])
        .unwrap();
    module
        .seed_devices(devices.iter().map(|&index| device(index)))
        .unwrap();
    let voters: Vec<_> = devices
        .iter()
        .map(|&index| (device(index), voter(index).public_key()))
        .collect();
    module.seed_home_voters(FINGERPRINT, &voters).unwrap();
    module
}

fn record(module: &VeraModule, epoch: u64) -> Vec<u8> {
    let key = if epoch == 0 {
        super::CURRENT_KEY.to_vec()
    } else {
        KeyPurpose::Finality.directory().successor_key(epoch)
    };
    module.store.get_ref(&key).unwrap().to_vec()
}

fn listed(module: &VeraModule, epoch: u64) -> Vec<[u8; 32]> {
    PublishedCheckpoint::decode(&record(module, epoch))
        .unwrap()
        .validators
        .into_iter()
        .map(|validator| validator.identity)
        .collect()
}

fn sorted(mut devices: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    devices.sort_unstable();
    devices
}

#[test]
fn genesis_lists_every_device_voter_under_the_home_rule() {
    let mut module = home(&[1, 2]);
    assert!(module.is_home().unwrap());
    assert!(
        !module.store.has(KeyPurpose::Finality.directory().initial),
        "the genesis record, not state, carries the committee of epoch 0"
    );
    assert!(module.seed_home_voters(FINGERPRINT, &[]).is_err());
    let genesis = PublishedCheckpoint::decode(&record(&module, 0)).unwrap();
    assert_eq!(genesis.epoch, 0);
    assert_eq!(genesis.scheme, super::super::CommitteeScheme::HomeMlDsa65);
    assert_eq!(listed(&module, 0), sorted(vec![device(1), device(2)]));
    assert!(!VeraModule::new().is_home().unwrap());
    assert!(
        module
            .publish_mldsa65_checkpoint(GENESIS, 1, [0; 32], KeyPurpose::Finality)
            .is_err(),
        "a home publishes no operator-approved committee"
    );
}

#[test]
fn a_home_executes_without_a_sole_finality_identity() {
    let module = home(&[1, 2]);
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 0).unwrap(),
        None
    );
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 1).unwrap(),
        None
    );
}

#[test]
fn a_genesis_voter_must_be_a_listed_device_with_a_fresh_key() {
    let mut module = VeraModule::new();
    module.seed_devices([device(1)]).unwrap();
    assert!(
        module
            .seed_home_voters(FINGERPRINT, &[(device(2), voter(2).public_key())])
            .is_err()
    );
    let mut module = VeraModule::new();
    module.seed_devices([device(1), device(2)]).unwrap();
    let key = voter(1).public_key();
    assert!(
        module
            .seed_home_voters(FINGERPRINT, &[(device(1), key), (device(2), key)])
            .is_err()
    );
}

#[test]
fn a_device_counts_from_the_epoch_after_the_one_that_enrolled_it() {
    let mut module = home(&[1]);
    module.close_membership_epoch(0, GENESIS).unwrap();
    assert_eq!(
        record(&module, 1).len(),
        32,
        "an unchanged committee is a digest"
    );

    module.add_device(&device(2), 300).unwrap();
    let enrolled = enrollment(&module, 2, 7).encode();
    module.enroll_device_voter(&enrolled, &GENESIS, 7).unwrap();
    assert_eq!(
        module.device_voter(&device(2)).unwrap().unwrap().public_key,
        voter(2).public_key()
    );
    module.close_membership_epoch(1, GENESIS).unwrap();
    assert_eq!(listed(&module, 2), sorted(vec![device(1), device(2)]));

    module.remove_device(&device(1), 700).unwrap();
    assert!(module.device_voter(&device(1)).unwrap().is_none());
    assert!(!module.store.has(&device_voter_key(&device(1))));
    module.close_membership_epoch(2, GENESIS).unwrap();
    assert_eq!(listed(&module, 3), vec![device(2)]);
    module.validate_restored_device_voters().unwrap();
}

#[test]
fn enrollment_needs_the_key_the_admission_and_a_fresh_key() {
    let mut module = home(&[1]);
    module.add_device(&device(2), 300).unwrap();
    let enrolled = enrollment(&module, 2, 7).encode();
    for (bytes, sequence) in [(enrolled.clone(), 8), (enrolled[1..].to_vec(), 7)] {
        assert!(matches!(
            module.enroll_device_voter(&bytes, &GENESIS, sequence),
            Err(VeraError::InvalidAdministrativeRequest { .. })
        ));
    }
    let mut other = enrollment(&module, 2, 7);
    other.key.admission += 1;
    assert!(
        module
            .enroll_device_voter(&other.encode(), &GENESIS, 7)
            .is_err()
    );
    assert!(
        module
            .enroll_device_voter(&enrolled, &[0x45; 32], 7)
            .is_err()
    );
    module.enroll_device_voter(&enrolled, &GENESIS, 7).unwrap();
    assert!(module.enroll_device_voter(&enrolled, &GENESIS, 7).is_err());

    // A removed device's key is never enrolled again, under any admission.
    module.remove_device(&device(2), 400).unwrap();
    module.add_device(&device(2), 500).unwrap();
    let reused = enrollment(&module, 2, 9);
    assert!(
        module
            .enroll_device_voter(&reused.encode(), &GENESIS, 9)
            .is_err()
    );
}

#[test]
fn the_last_voter_of_a_home_is_not_removed() {
    let mut module = home(&[1]);
    module.add_device(&device(2), 300).unwrap();
    assert_eq!(
        module.remove_device(&device(1), 301),
        Err(DeviceError::LastVoter)
    );
    module.remove_device(&device(2), 302).unwrap();
}

/// The validator of a home with an ML-DSA key of `purpose` signed for `sequence`.
fn validator_enrollment(
    module: &VeraModule,
    key: &SigningKey,
    purpose: KeyPurpose,
) -> super::super::ValidatorKeyEnrollment {
    let identity = device(1);
    let address = consensus_address(&identity);
    let admission = module
        .registry_member(address)
        .unwrap()
        .unwrap()
        .admission;
    let mut rng = StdRng::seed_from_u64(9);
    match purpose {
        KeyPurpose::Finality => super::super::ValidatorKeyEnrollment::sign(
            &GENESIS,
            1,
            address.into(),
            identity,
            admission,
            key,
            &mut rng,
        ),
        KeyPurpose::Transport => super::super::ValidatorKeyEnrollment::sign_transport(
            &GENESIS,
            1,
            address.into(),
            identity,
            admission,
            key,
            &mut rng,
        ),
    }
    .unwrap()
}

#[test]
fn no_operator_command_changes_a_homes_finality_committee() {
    let mut module = home(&[1, 2]);
    let key = SigningKey::from_seed(&[0x77; 32]);
    let refused = |result: std::result::Result<(), crate::vera::VeraError>| {
        let error = result.unwrap_err();
        assert!(
            error.to_string().contains("a home's committee is its device voter keys"),
            "{error}"
        );
    };
    let enrollment = validator_enrollment(&module, &key, KeyPurpose::Finality);
    refused(module.enroll_mldsa65_validator_key(&enrollment, &GENESIS, 1, KeyPurpose::Finality));
    module.record_consensus_roster(1, &[device(1)]).unwrap();
    let forged = PublishedCheckpoint {
        genesis_id: GENESIS,
        epoch: 1,
        scheme: super::super::CommitteeScheme::MlDsa65,
        validators: vec![super::super::ValidatorKey {
            identity: device(1),
            public_key: key.public_key(),
        }],
    };
    refused(module.publish_mldsa65_successor(
        GENESIS,
        1,
        forged.publication_digest().unwrap(),
        KeyPurpose::Finality,
    ));
    // The home publishes its own committee at the boundary, undisturbed.
    module.publish_home_committee(0, GENESIS).unwrap();
}
