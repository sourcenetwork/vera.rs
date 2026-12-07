use super::super::{PUBLIC_KEY_BYTES, ValidatorKey, successor_checkpoint_key};
use super::*;
use crate::kv_store::ModuleKvStore as _;

const GENESIS: [u8; 32] = [9; 32];

fn validator(seed: u8) -> ValidatorKey {
    ValidatorKey {
        identity: ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
        public_key: [seed; PUBLIC_KEY_BYTES],
    }
}

fn checkpoint(epoch: u64, mut validators: Vec<ValidatorKey>) -> PublishedCheckpoint {
    validators.sort_by_key(|validator| validator.identity);
    PublishedCheckpoint {
        genesis_id: GENESIS,
        epoch,
        scheme: crate::vera::mldsa65::CommitteeScheme::MlDsa65,
        validators,
    }
}

fn store_full(module: &mut VeraModule, checkpoint: &PublishedCheckpoint, initial: bool) {
    let directory = KeyPurpose::Finality.directory();
    let successor = directory.successor_key(checkpoint.epoch);
    let key = if initial {
        directory.initial
    } else {
        &successor
    };
    module.store.put(key, borsh::to_vec(checkpoint).unwrap());
    module
        .record_authority(
            checkpoint.epoch,
            &ApprovedAuthority {
                directory_epoch: checkpoint.epoch,
                admissions_digest: [1; 32],
            },
            directory,
        )
        .unwrap();
}

fn carry(module: &mut VeraModule, source: &PublishedCheckpoint, epoch: u64) {
    let mut current = source.clone();
    current.epoch = epoch;
    let directory = KeyPurpose::Finality.directory();
    module.store.put(
        &directory.successor_key(epoch),
        current.publication_digest().unwrap().to_vec(),
    );
    module
        .store
        .put(directory.head, epoch.to_be_bytes().to_vec());
}

#[test]
fn exact_checkpoint_does_not_inherit_another_epochs_committee() {
    let mut module = VeraModule::new();
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 4).unwrap(),
        None
    );
    let old = validator(2);
    let initial = checkpoint(4, vec![old.clone()]);
    store_full(&mut module, &initial, true);
    let next = checkpoint(5, vec![validator(3), validator(4)]);
    store_full(&mut module, &next, false);

    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 3).unwrap(),
        None
    );
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 4).unwrap(),
        Some(old.identity)
    );
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 5).unwrap(),
        None
    );
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 6).unwrap(),
        None
    );
    assert!(matches!(
        module.current_solo_mldsa65_identity([0; 32], 4),
        Err(VeraError::Corrupt(_))
    ));
}

#[test]
fn legacy_continuity_remains_current_when_the_head_already_names_the_successor() {
    let mut module = VeraModule::new();
    let incumbent = validator(2);
    let destination = validator(3);
    let initial = checkpoint(4, vec![incumbent.clone()]);
    store_full(&mut module, &initial, true);
    module
        .record_consensus_roster(5, &[incumbent.identity])
        .unwrap();
    carry(&mut module, &initial, 5);
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 5).unwrap(),
        Some(incumbent.identity)
    );

    store_full(
        &mut module,
        &checkpoint(6, vec![destination.clone()]),
        false,
    );
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 5).unwrap(),
        Some(incumbent.identity)
    );
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 6).unwrap(),
        Some(destination.identity)
    );
}

#[test]
fn device_continuity_uses_its_full_record_instead_of_the_legacy_roster() {
    let mut module = VeraModule::new();
    let initial = checkpoint(4, vec![validator(2)]);
    store_full(&mut module, &initial, true);
    let destination = validator(3);
    let rotated = checkpoint(5, vec![destination.clone()]);
    store_full(&mut module, &rotated, false);
    module
        .record_consensus_roster(6, &[initial.validators[0].identity])
        .unwrap();
    store_full(
        &mut module,
        &checkpoint(6, vec![destination.clone()]),
        false,
    );
    store_full(&mut module, &checkpoint(7, vec![validator(4)]), false);
    assert_eq!(
        module.current_solo_mldsa65_identity(GENESIS, 6).unwrap(),
        Some(destination.identity)
    );
}

#[test]
fn refuses_missing_and_malformed_records_below_the_head() {
    let mut module = VeraModule::new();
    let initial = checkpoint(4, vec![validator(2)]);
    store_full(&mut module, &initial, true);
    carry(&mut module, &initial, 5);
    let key = successor_checkpoint_key(5);
    module.store.put(&key, vec![7; 32]);
    assert!(matches!(
        module.current_solo_mldsa65_identity(GENESIS, 5),
        Err(VeraError::Corrupt(_))
    ));
    module.store.delete(&key);
    assert!(matches!(
        module.current_solo_mldsa65_identity(GENESIS, 5),
        Err(VeraError::Corrupt(_))
    ));
}
