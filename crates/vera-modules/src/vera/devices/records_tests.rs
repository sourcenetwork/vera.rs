use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;

use super::super::DeviceTransportEnrollment;
use crate::vera::VeraModule;

const GENESIS: [u8; 32] = [4; 32];

fn key(device: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[device; 32])
        .verifying_key()
        .to_bytes()
}

fn enroll(module: &mut VeraModule, device: u8, admission: u64, sequence: u64) {
    let signer = SigningKey::from_seed(&[device.wrapping_add(sequence as u8); 32]);
    let mut rng = StdRng::from_seed([device; 32]);
    let enrollment = DeviceTransportEnrollment::sign(
        &GENESIS,
        sequence,
        key(device),
        admission,
        &signer,
        &mut rng,
    )
    .unwrap();
    module
        .enroll_device_transport(&enrollment.encode(), &GENESIS, sequence)
        .unwrap();
}

#[test]
fn a_list_is_hybrid_only_once_every_listed_device_holds_a_transport_key() {
    let mut module = VeraModule::new();
    assert!(!module.device_records().unwrap().hybrid_only(), "no device");
    module.add_device(&key(1), 1).unwrap();
    module.add_device(&key(2), 2).unwrap();
    enroll(&mut module, 1, 0, 0);
    let records = module.device_records().unwrap();
    assert_eq!(records.devices, module.devices().unwrap());
    assert!(!records.hybrid_only(), "device 2 holds no transport key");

    enroll(&mut module, 2, 1, 1);
    assert!(module.device_records().unwrap().hybrid_only());

    // A device admitted without a key reopens device certificates until it enrolls one.
    module.add_device(&key(3), 3).unwrap();
    assert!(!module.device_records().unwrap().hybrid_only());
    module.remove_device(&key(3), 4).unwrap();
    assert!(module.device_records().unwrap().hybrid_only());
}
