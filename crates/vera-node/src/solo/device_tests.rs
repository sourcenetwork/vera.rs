//! The devices a home's genesis lists are part of the deployment's identity.

use std::path::Path;

use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use vera_config::{NetworkConfig, NodeConfig};
use vera_modules::vera::administration::OperatorPolicy;

use super::{PublicKey, SoloError, SoloGenesis, follow_solo, prepare_home};
use crate::DeviceKey;

const LISTEN: &str = "127.0.0.1:30303";

fn device(seed: u64) -> PublicKey {
    PrivateKey::from_seed(seed).public_key()
}

fn config(directory: &Path) -> NodeConfig {
    NodeConfig {
        chain_id: 9_274,
        data_dir: directory.to_path_buf(),
        network: NetworkConfig {
            listen_addr: LISTEN.into(),
            ..NetworkConfig::default()
        },
        ..NodeConfig::default()
    }
}

fn identity(devices: &[u64]) -> SoloGenesis {
    SoloGenesis {
        blocks_per_epoch: crate::SOLO_BLOCKS_PER_EPOCH,
        sealed_bulletin: false,
        chain_id: 9_274,
        operators: OperatorPolicy {
            threshold: 1,
            keys: vec!["0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into()],
        },
        timestamp: 1_800_000_000,
        policies: Vec::new(),
        devices: devices.iter().copied().map(device).collect(),
    }
}

#[test]
fn the_record_carries_the_devices_in_the_order_given_then_the_creator() {
    let directory = tempfile::tempdir().unwrap();
    let creator = DeviceKey::generate().unwrap();
    let (genesis, _) =
        prepare_home(&config(directory.path()), &identity(&[2, 1]), &creator).unwrap();
    let key = |key: PublicKey| <[u8; 32]>::try_from(key.as_ref()).unwrap();
    assert_eq!(
        genesis.device_keys().unwrap(),
        [key(device(2)), key(device(1)), key(creator.public_key())]
    );
}

#[test]
fn a_device_listed_twice_is_refused_before_a_genesis_is_stored() {
    let directory = tempfile::tempdir().unwrap();
    let creator = DeviceKey::generate().unwrap();
    assert!(matches!(
        prepare_home(&config(directory.path()), &identity(&[1, 1]), &creator),
        Err(SoloError::Genesis(_))
    ));
    for name in ["solo-genesis.json", "solo-genesis.pending", "secrets.json"] {
        assert!(!directory.path().join(name).exists(), "{name}");
    }
}

#[test]
fn a_directory_whose_record_lists_other_devices_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let creator = DeviceKey::generate().unwrap();
    prepare_home(&config(directory.path()), &identity(&[1]), &creator).unwrap();
    for other in [&[2][..], &[1, 2]] {
        assert!(matches!(
            prepare_home(&config(directory.path()), &identity(other), &creator),
            Err(SoloError::Mismatch("devices"))
        ));
    }
    prepare_home(&config(directory.path()), &identity(&[1]), &creator).unwrap();
}

#[test]
fn a_backup_checks_the_devices_of_the_record() {
    let (active, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let creator = DeviceKey::generate().unwrap();
    prepare_home(&config(active.path()), &identity(&[1, 2]), &creator).unwrap();
    let record = std::fs::read(active.path().join("solo-genesis.json")).unwrap();
    assert!(matches!(
        follow_solo(
            &config(backup.path()),
            &identity(&[1]),
            &record,
            LISTEN.parse().unwrap(),
        ),
        Err(SoloError::Mismatch("devices"))
    ));
    assert!(std::fs::read_dir(backup.path()).unwrap().next().is_none());
    follow_solo(
        &config(backup.path()),
        &identity(&[1, 2]),
        &record,
        LISTEN.parse().unwrap(),
    )
    .unwrap();
}
