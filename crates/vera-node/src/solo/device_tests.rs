//! The devices a solo genesis lists are part of the deployment's identity.

use std::path::Path;

use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use vera_config::{NetworkConfig, NodeConfig};
use vera_modules::vera::administration::OperatorPolicy;

use super::{PublicKey, SoloDeployment, SoloError, SoloGenesis, adopt_solo, follow_solo};
use crate::prepare_solo;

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
fn the_record_carries_the_devices_as_public_keys_in_the_order_given() {
    let deployment = SoloDeployment::create(&identity(&[2, 1]), LISTEN.parse().unwrap()).unwrap();
    let genesis = deployment.genesis().unwrap();
    assert_eq!(
        genesis.device_keys().unwrap(),
        [device(2), device(1)].map(|key| <[u8; 32]>::try_from(key.as_ref()).unwrap())
    );
    assert_eq!(deployment.identity().unwrap(), identity(&[2, 1]));
}

#[test]
fn a_device_listed_twice_is_refused_before_a_genesis_or_share_is_stored() {
    let directory = tempfile::tempdir().unwrap();
    assert!(matches!(
        prepare_solo(&config(directory.path()), &identity(&[1, 1])),
        Err(SoloError::Genesis(_))
    ));
    for name in ["solo-genesis.json", "solo-genesis.pending", "secrets.json"] {
        assert!(!directory.path().join(name).exists(), "{name}");
    }
}

#[test]
fn a_directory_whose_record_lists_other_devices_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    prepare_solo(&config(directory.path()), &identity(&[1])).unwrap();
    for other in [&[][..], &[2], &[1, 2]] {
        assert!(matches!(
            prepare_solo(&config(directory.path()), &identity(other)),
            Err(SoloError::Mismatch("devices"))
        ));
    }
    prepare_solo(&config(directory.path()), &identity(&[1])).unwrap();
}

#[test]
fn a_held_deployment_and_a_backup_check_the_devices_of_the_record() {
    let deployment = SoloDeployment::create(&identity(&[1, 2]), LISTEN.parse().unwrap()).unwrap();
    let (active, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    assert!(matches!(
        adopt_solo(&config(active.path()), &identity(&[2, 1]), &deployment),
        Err(SoloError::Mismatch("devices"))
    ));
    assert!(matches!(
        follow_solo(
            &config(backup.path()),
            &identity(&[1]),
            deployment.record(),
            LISTEN.parse().unwrap(),
        ),
        Err(SoloError::Mismatch("devices"))
    ));
    for directory in [&active, &backup] {
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }
    adopt_solo(&config(active.path()), &identity(&[1, 2]), &deployment).unwrap();
    follow_solo(
        &config(backup.path()),
        &identity(&[1, 2]),
        deployment.record(),
        LISTEN.parse().unwrap(),
    )
    .unwrap();
}
