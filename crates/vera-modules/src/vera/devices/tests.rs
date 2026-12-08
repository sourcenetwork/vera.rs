use alloy_primitives::B256;

use super::*;
use crate::kv_store::ModuleKvStore as _;
use crate::vera::VeraModule;

fn key(device: u16) -> [u8; 32] {
    let mut seed = [7; 32];
    seed[..2].copy_from_slice(&device.to_be_bytes());
    ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes()
}

fn record(module: &VeraModule, device: u16) -> Option<DeviceRecord> {
    module
        .devices()
        .unwrap()
        .get(&key(device))
        .map(DeviceEntry::record)
}

#[test]
fn a_removal_never_lowers_the_admission_count() {
    let mut module = VeraModule::new();
    module.add_device(&key(1), 5).unwrap();
    module.add_device(&key(2), 6).unwrap();
    module.remove_device(&key(2), 7).unwrap();
    module.add_device(&key(3), 8).unwrap();
    let admissions: Vec<_> = (1..=3)
        .map(|device| record(&module, device).unwrap().admission)
        .collect();
    assert_eq!(admissions, [0, 1, 2]);
    assert_eq!(
        record(&module, 2).unwrap(),
        DeviceRecord {
            admission: 1,
            admitted: 6,
            removed: Some(7),
        }
    );
    let mut listed = [key(1), key(3)];
    listed.sort_unstable();
    assert_eq!(
        module.devices().unwrap().listed().collect::<Vec<_>>(),
        listed
    );
}

#[test]
fn a_removed_device_is_admitted_again_under_a_new_admission() {
    let mut module = VeraModule::new();
    module.add_device(&key(1), 5).unwrap();
    module.remove_device(&key(1), 6).unwrap();
    module.add_device(&key(1), 9).unwrap();
    assert_eq!(
        record(&module, 1).unwrap(),
        DeviceRecord {
            admission: 1,
            admitted: 9,
            removed: None,
        }
    );
    assert_eq!(module.devices().unwrap().entries().len(), 1);
}

#[test]
fn invalid_listed_and_unlisted_keys_are_refused() {
    let mut module = VeraModule::new();
    for invalid in [[0; 32], [0xdd; 32]] {
        assert_eq!(module.add_device(&invalid, 1), Err(DeviceError::InvalidKey));
    }
    module.add_device(&key(1), 1).unwrap();
    assert_eq!(
        module.add_device(&key(1), 2),
        Err(DeviceError::AlreadyListed)
    );
    assert_eq!(
        module.remove_device(&key(2), 2),
        Err(DeviceError::NotListed)
    );
    module.remove_device(&key(1), 3).unwrap();
    assert_eq!(
        module.remove_device(&key(1), 4),
        Err(DeviceError::NotListed)
    );
    assert_eq!(record(&module, 1).unwrap().removed, Some(3));
}

#[test]
fn a_seventeenth_device_is_refused_and_the_last_one_may_be_removed() {
    let mut module = VeraModule::new();
    for device in 0..16 {
        module.add_device(&key(device), 1).unwrap();
    }
    assert_eq!(module.add_device(&key(16), 2), Err(DeviceError::Full));
    module.remove_device(&key(0), 3).unwrap();
    assert_eq!(module.add_device(&key(0), 4), Ok(()));
    assert_eq!(module.add_device(&key(16), 4), Err(DeviceError::Full));
    for device in 0..16 {
        module.remove_device(&key(device), 5).unwrap();
    }
    assert_eq!(module.devices().unwrap().listed().count(), 0);
}

#[test]
fn a_record_beyond_the_most_kept_evicts_the_removed_one_admitted_first() {
    let mut module = VeraModule::new();
    for device in 0..MAX_DEVICE_RECORDS as u16 {
        module.add_device(&key(device), 1).unwrap();
        module.remove_device(&key(device), 2).unwrap();
    }
    // Device 0 now holds the newest admission; device 1 holds the lowest.
    module.add_device(&key(0), 3).unwrap();
    module.remove_device(&key(0), 4).unwrap();
    module.add_device(&key(100), 5).unwrap();
    let devices = module.devices().unwrap();
    assert_eq!(devices.entries().len(), MAX_DEVICE_RECORDS);
    assert!(devices.get(&key(1)).is_none());
    assert!(devices.get(&key(0)).is_some());
    assert!(devices.get(&key(2)).is_some());
    assert_eq!(
        devices.get(&key(100)).unwrap().admission,
        MAX_DEVICE_RECORDS as u64 + 1
    );
}

#[test]
fn genesis_devices_are_seeded_in_order_and_checked() {
    let mut module = VeraModule::new();
    module.seed_devices([key(2), key(1)]).unwrap();
    assert_eq!(
        record(&module, 2).unwrap(),
        DeviceRecord {
            admission: 0,
            admitted: 0,
            removed: None,
        }
    );
    assert_eq!(record(&module, 1).unwrap().admission, 1);
    assert_eq!(module.seed_devices([key(3)]), Err(DeviceError::Seeded));

    for (devices, error) in [
        (vec![key(1), key(1)], DeviceError::AlreadyListed),
        (vec![key(1), [0xdd; 32]], DeviceError::InvalidKey),
        ((0..17).map(key).collect(), DeviceError::Full),
    ] {
        assert_eq!(VeraModule::new().seed_devices(devices), Err(error));
    }
}

/// A list holding device 1 admitted at 10, and device 2 admitted at 10 and
/// removed at 20.
fn judged() -> DeviceSet {
    let mut module = VeraModule::new();
    module.add_device(&key(1), 10).unwrap();
    module.add_device(&key(2), 10).unwrap();
    module.remove_device(&key(2), 20).unwrap();
    module.devices().unwrap()
}

#[test]
fn a_device_counts_when_the_list_at_the_cut_holds_it() {
    let devices = judged();
    assert!(devices.counts(&key(1), 10, 3, 0));
    assert!(devices.counts(&key(1), 30, 3, 5));
    assert!(!devices.counts(&key(3), 30, 3, 5), "never listed");
}

#[test]
fn a_device_admitted_above_the_cut_does_not_count() {
    let devices = judged();
    assert!(!devices.counts(&key(1), 9, 3, 2));
    assert!(!devices.counts(&key(1), 9, 3, 3));
}

#[test]
fn a_device_removed_at_or_below_the_cut_does_not_count() {
    let devices = judged();
    for read_term in [2, 3, 4] {
        assert!(!devices.counts(&key(2), 20, 3, read_term));
        assert!(!devices.counts(&key(2), 25, 3, read_term));
    }
}

#[test]
fn a_removal_above_the_cut_binds_a_reader_below_the_certificates_term() {
    let devices = judged();
    assert!(!devices.counts(&key(2), 19, 3, 2));
    assert!(devices.counts(&key(2), 19, 3, 3));
    assert!(devices.counts(&key(2), 19, 3, 4));
}

#[test]
fn stored_records_decode_strictly() {
    let mut module = VeraModule::new();
    module.add_device(&key(1), 1).unwrap();
    let stored = module.store.get(&device_key(&key(1))).unwrap();
    let decode = |key: &[u8], value: &[u8]| DeviceSet::decode_records([(key, value)].into_iter());
    assert_eq!(decode(&device_key(&key(1)), &stored), module.devices());

    let mut long = stored.clone();
    long.push(0);
    let mut inverted = module.clone();
    inverted.put_device(
        &key(1),
        &DeviceRecord {
            admission: 0,
            admitted: 5,
            removed: Some(4),
        },
    );
    let inverted = inverted.store.get(&device_key(&key(1))).unwrap();
    for (key, value) in [
        (device_key(&key(1)), long),
        (device_key(&key(1)), stored[..stored.len() - 1].to_vec()),
        (device_key(&key(1)), inverted),
        (device_key(&[0xdd; 32]), stored.clone()),
        (device_key(&key(1))[1..].to_vec(), stored.clone()),
        ([DEVICE_PREFIX, &[1; 31]].concat(), stored.clone()),
    ] {
        assert!(
            matches!(decode(&key, &value), Err(DeviceError::Corrupt(_))),
            "{key:?}"
        );
    }

    let mut second = device_key(&key(2));
    let mut first = device_key(&key(1));
    if first > second {
        std::mem::swap(&mut first, &mut second);
    }
    let unordered = [(&second[..], &stored[..]), (&first[..], &stored[..])];
    assert!(matches!(
        DeviceSet::decode_records(unordered.into_iter()),
        Err(DeviceError::Corrupt(_))
    ));

    module.store.put(&device_key(&key(2)), vec![1, 2, 3]);
    assert!(matches!(module.devices(), Err(DeviceError::Corrupt(_))));
    assert!(matches!(
        module.add_device(&key(3), 2),
        Err(DeviceError::Corrupt(_))
    ));
}

#[test]
fn the_json_form_lists_every_record_in_key_order() {
    let devices = judged();
    let json = serde_json::to_value(&devices).unwrap();
    let entries = json.as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let removed = entries
        .iter()
        .find(|entry| entry["device"] == B256::from(key(2)).to_string())
        .unwrap();
    assert_eq!(removed["admitted"], 10);
    assert_eq!(removed["removed"], 20);
    assert_eq!(
        serde_json::from_value::<DeviceSet>(json.clone()).unwrap(),
        devices
    );
    let mut reversed = json;
    reversed.as_array_mut().unwrap().reverse();
    assert!(serde_json::from_value::<DeviceSet>(reversed).is_err());
}

#[test]
fn hybrid_device_enrollment_binds_the_deployment_sequence_identity_and_admission() {
    use rand10::{SeedableRng as _, rngs::StdRng};
    use vera_crypto::mldsa65::SigningKey;

    let mut module = VeraModule::new();
    let device = key(1);
    let genesis = [4; 32];
    let signer = SigningKey::from_seed(&[16; 32]);
    let mut rng = StdRng::from_seed([33; 32]);
    let first = DeviceTransportEnrollment::sign(&genesis, 7, device, 0, &signer, &mut rng).unwrap();
    module.add_device(&device, 5).unwrap();
    module.add_device(&key(2), 5).unwrap();
    assert!(
        module
            .enroll_device_transport(&first.encode(), &[8; 32], 7)
            .is_err()
    );
    assert!(
        module
            .enroll_device_transport(&first.encode(), &genesis, 8)
            .is_err()
    );
    let mut altered = first.clone();
    altered.device = key(2);
    altered.key.admission = 1;
    assert!(
        module
            .enroll_device_transport(&altered.encode(), &genesis, 7)
            .is_err()
    );
    assert_eq!(module.device_transport(&device).unwrap(), None);
    module
        .enroll_device_transport(&first.encode(), &genesis, 7)
        .unwrap();
    assert_eq!(module.device_transport(&device).unwrap(), Some(first.key));
    module.validate_restored_device_transport().unwrap();

    let replacement = SigningKey::from_seed(&[17; 32]);
    let rotate =
        DeviceTransportEnrollment::sign(&genesis, 8, device, 0, &replacement, &mut rng).unwrap();
    module
        .enroll_device_transport(&rotate.encode(), &genesis, 8)
        .unwrap();
    let prior = DeviceTransportEnrollment::sign(&genesis, 9, device, 0, &signer, &mut rng).unwrap();
    assert!(
        module
            .enroll_device_transport(&prior.encode(), &genesis, 9)
            .is_err()
    );
    assert_eq!(module.device_transport(&device).unwrap(), Some(rotate.key));

    module.remove_device(&device, 10).unwrap();
    assert!(!module.store.has(&device_transport_key(&device)));
    assert!(
        module
            .enroll_device_transport(&prior.encode(), &genesis, 9)
            .is_err()
    );
    module.add_device(&device, 11).unwrap();
    assert!(
        module
            .enroll_device_transport(&prior.encode(), &genesis, 9)
            .is_err()
    );
    let rebind =
        DeviceTransportEnrollment::sign(&genesis, 9, device, 2, &replacement, &mut rng).unwrap();
    assert!(
        module
            .enroll_device_transport(&rebind.encode(), &genesis, 9)
            .is_err()
    );
    assert_eq!(module.device_transport(&device).unwrap(), None);
    module.validate_restored_device_transport().unwrap();
}

#[test]
fn hybrid_device_transport_cannot_reuse_an_existing_validator_key() {
    use rand10::{SeedableRng as _, rngs::StdRng};
    use vera_crypto::mldsa65::SigningKey;

    let mut module = VeraModule::new();
    let device = key(3);
    let signer = SigningKey::from_seed(&[20; 32]);
    module.add_device(&device, 5).unwrap();
    module
        .seed_validator_transport_keys([(key(1), signer.public_key())])
        .unwrap();
    let genesis = [8; 32];
    let mut rng = StdRng::from_seed([44; 32]);
    let enrollment =
        DeviceTransportEnrollment::sign(&genesis, 0, device, 0, &signer, &mut rng).unwrap();
    assert!(
        module
            .enroll_device_transport(&enrollment.encode(), &genesis, 0)
            .is_err()
    );
    assert_eq!(module.device_transport(&device).unwrap(), None);
}

#[test]
fn hybrid_device_transport_and_command_enrollment_require_distinct_keys() {
    use rand10::{SeedableRng as _, rngs::StdRng};
    use vera_crypto::mldsa65::SigningKey;

    let mut module = VeraModule::new();
    let device = key(5);
    let signer = SigningKey::from_seed(&[26; 32]);
    let command_signer = blst::min_pk::SecretKey::key_gen(&[7; 32], &[])
        .unwrap()
        .sk_to_pk()
        .to_bytes();
    let genesis = [8; 32];
    let mut rng = StdRng::from_seed([44; 32]);
    let enrollment =
        DeviceTransportEnrollment::sign(&genesis, 0, device, 0, &signer, &mut rng).unwrap();

    module.add_device(&device, 5).unwrap();
    module
        .enroll_device_transport(&enrollment.encode(), &genesis, 0)
        .unwrap();
    assert!(
        module
            .seed_command_keys([(command_signer, signer.public_key())])
            .is_err()
    );
    assert!(module.command_key(&command_signer).unwrap().is_none());

    let mut module = VeraModule::new();
    module.add_device(&device, 5).unwrap();
    module
        .seed_command_keys([(command_signer, signer.public_key())])
        .unwrap();
    assert!(
        module
            .enroll_device_transport(&enrollment.encode(), &genesis, 0)
            .is_err()
    );
    assert!(module.device_transport(&device).unwrap().is_none());
}

#[test]
fn validator_and_command_keys_require_distinct_keys() {
    use vera_crypto::mldsa65::SigningKey;

    let command_signer = blst::min_pk::SecretKey::key_gen(&[7; 32], &[])
        .unwrap()
        .sk_to_pk()
        .to_bytes();
    let validator = [9; 32];
    let transport = SigningKey::from_seed(&[27; 32]).public_key();

    // A validator's transport key does not become a command key.
    let mut module = VeraModule::new();
    module
        .seed_validator_transport_keys([(validator, transport)])
        .unwrap();
    assert!(
        module
            .seed_command_keys([(command_signer, transport)])
            .is_err()
    );
    assert!(module.command_key(&command_signer).unwrap().is_none());

    // Nor does a validator's finality voter key.
    let mut module = VeraModule::new();
    let mut finality = [0; 33];
    finality[1..].copy_from_slice(&validator);
    assert!(module.claim_mldsa65_key(&transport, &finality).unwrap());
    assert!(
        module
            .seed_command_keys([(command_signer, transport)])
            .is_err()
    );

    // A command key does not become a validator's transport key.
    let mut module = VeraModule::new();
    module
        .seed_command_keys([(command_signer, transport)])
        .unwrap();
    assert!(
        module
            .seed_validator_transport_keys([(validator, transport)])
            .is_err()
    );
    assert!(module.mldsa65_key_binding(&transport).is_none());
}

#[test]
fn the_device_that_holds_the_term_is_not_removed() {
    let mut module = VeraModule::new();
    for device in 0..2 {
        module.add_device(&key(device), 1).unwrap();
    }
    module.set_block_proposer(Some(key(0)));
    assert_eq!(
        module.remove_device(&key(0), 2),
        Err(DeviceError::TermHolder)
    );
    assert_eq!(record(&module, 0).unwrap().removed, None);
    module.remove_device(&key(1), 2).unwrap();

    // Once the term moved, the block's proposer is the other device.
    module.add_device(&key(1), 3).unwrap();
    module.set_block_proposer(Some(key(1)));
    module.remove_device(&key(0), 4).unwrap();
}
