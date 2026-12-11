use super::*;
use rand10::{SeedableRng, rngs::StdRng};

const GENESIS: [u8; 32] = [4; 32];

fn signer() -> [u8; 48] {
    blst::min_pk::SecretKey::key_gen(&[7; 32], &[])
        .unwrap()
        .sk_to_pk()
        .to_bytes()
}

fn change(generation: u64, seed: u8) -> CommandKeyChange {
    let mut rng = StdRng::from_seed([seed; 32]);
    let key = SigningKey::from_seed(&[seed; 32]);
    CommandKeyChange::sign(&GENESIS, signer(), generation, &key, &mut rng).unwrap()
}

#[test]
fn enrollment_and_rotation_preserve_generation_and_exact_signer() {
    let mut module = VeraModule::new();
    let initial = change(0, 10);
    let rotated = change(1, 11);
    let did = validate_signer(&initial.signer).unwrap();
    assert!(module.enroll_command_key(&initial, &[3; 32], 7).is_err());
    assert!(module.command_key(&initial.signer).unwrap().is_none());
    module.enroll_command_key(&initial, &GENESIS, 7).unwrap();
    assert!(
        module
            .enroll_command_key(&change(0, 12), &GENESIS, 9)
            .is_err()
    );
    assert!(
        module
            .rotate_command_key(&rotated, &GENESIS, 7, &did)
            .is_err()
    );
    assert!(
        module
            .rotate_command_key(&rotated, &GENESIS, 8, "did:key:other")
            .is_err()
    );
    assert!(
        module
            .rotate_command_key(&change(1, 10), &GENESIS, 8, &did)
            .is_err()
    );
    assert_eq!(
        module
            .command_key(&initial.signer)
            .unwrap()
            .unwrap()
            .public_key,
        initial.public_key
    );
    module
        .rotate_command_key(&rotated, &GENESIS, 8, &did)
        .unwrap();
    assert!(
        module
            .rotate_command_key(&rotated, &GENESIS, 9, &did)
            .is_err()
    );
    assert_eq!(
        module.command_key(&initial.signer).unwrap().unwrap(),
        CommandKeyRecord {
            public_key: rotated.public_key,
            generation: 2,
            changed_at: 8
        }
    );
}

#[test]
fn malformed_proofs_and_genesis_bindings_leave_no_partial_state() {
    let mut module = VeraModule::new();
    let mut invalid = change(0, 13);
    invalid.proof[0] ^= 1;
    assert!(module.enroll_command_key(&invalid, &GENESIS, 4).is_err());
    assert!(module.command_key(&invalid.signer).unwrap().is_none());

    let initial = change(0, 14);
    let record = (initial.signer, initial.public_key);
    assert!(module.seed_command_keys([record, record]).is_err());
    assert!(module.command_key(&initial.signer).unwrap().is_none());
    module.seed_command_keys([record]).unwrap();
    assert_eq!(
        module
            .command_key(&initial.signer)
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    assert!(module.seed_command_keys([record]).is_err());
}
