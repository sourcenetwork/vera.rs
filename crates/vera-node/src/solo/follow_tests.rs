use std::path::Path;

use vera_config::{NetworkConfig, NodeConfig};
use vera_modules::vera::administration::OperatorPolicy;

use super::follow_solo;
use crate::{DeviceKey, SoloError, SoloGenesis, solo::prepare_home};

const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const LISTEN: &str = "127.0.0.1:30303";
const ACTIVE: &str = "127.0.0.1:30304";

fn config(directory: &Path) -> NodeConfig {
    NodeConfig {
        chain_id: 9_271,
        data_dir: directory.to_path_buf(),
        network: NetworkConfig {
            listen_addr: LISTEN.into(),
            ..NetworkConfig::default()
        },
        ..NodeConfig::default()
    }
}

fn identity() -> SoloGenesis {
    SoloGenesis {
        blocks_per_epoch: crate::SOLO_BLOCKS_PER_EPOCH,
        sealed_bulletin: false,
        chain_id: 9_271,
        operators: OperatorPolicy {
            threshold: 1,
            keys: vec![ACCOUNT_KEY.into()],
        },
        timestamp: 1_800_000_000,
        policies: Vec::new(),
        devices: Vec::new(),
    }
}

/// A home another device created, its record and its creator's key.
fn created() -> (Vec<u8>, DeviceKey) {
    let directory = tempfile::tempdir().unwrap();
    let creator = DeviceKey::generate().unwrap();
    prepare_home(&config(directory.path()), &identity(), &creator).unwrap();
    let record = std::fs::read(directory.path().join("solo-genesis.json")).unwrap();
    (record, creator)
}

/// [`identity`] as a home created by `creator` records it.
fn recorded(creator: &DeviceKey) -> SoloGenesis {
    let mut identity = identity();
    identity.devices.push(creator.public_key());
    identity
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_backup_stores_the_record_and_dials_the_creator_at_the_active_address() {
    let directory = tempfile::tempdir().unwrap();
    let (record, creator) = created();

    let (genesis, peers) = follow_solo(
        &config(directory.path()),
        &recorded(&creator),
        &record,
        ACTIVE.parse().unwrap(),
    )
    .unwrap();

    assert_eq!(names(directory.path()), ["solo-genesis.json"]);
    assert_eq!(genesis.chain_id, 9_271);
    let validator = creator.public_key();
    assert_eq!(peers.participants, std::slice::from_ref(&validator));
    assert_eq!(peers.bootstrappers, [(validator, ACTIVE.parse().unwrap())]);
}

#[test]
fn a_directory_that_keeps_a_validators_key_material_is_not_a_backup() {
    let directory = tempfile::tempdir().unwrap();
    let (record, creator) = created();
    std::fs::write(directory.path().join("validator.key"), b"{}").unwrap();

    assert!(matches!(
        follow_solo(
            &config(directory.path()),
            &recorded(&creator),
            &record,
            ACTIVE.parse().unwrap()
        ),
        Err(SoloError::Incomplete(_))
    ));
}

#[test]
fn another_deployment_is_refused_in_a_backups_directory() {
    let directory = tempfile::tempdir().unwrap();
    let active = ACTIVE.parse().unwrap();
    let (record, creator) = created();
    follow_solo(
        &config(directory.path()),
        &recorded(&creator),
        &record,
        active,
    )
    .unwrap();
    let (other, other_creator) = created();

    assert!(
        follow_solo(
            &config(directory.path()),
            &recorded(&other_creator),
            &other,
            active
        )
        .is_err()
    );
}

#[test]
fn a_transport_key_is_created_once_and_read_back() {
    let directory = tempfile::tempdir().unwrap();

    let created_key = DeviceKey::load_or_create(directory.path()).unwrap();
    let reopened = DeviceKey::load_or_create(directory.path()).unwrap();

    assert_eq!(names(directory.path()), ["transport.key"]);
    assert_eq!(created_key.public_key(), reopened.public_key());
    assert_eq!(
        DeviceKey::decode(&created_key.encode())
            .unwrap()
            .public_key(),
        created_key.public_key()
    );
    assert!(!format!("{created_key:?}").contains(&hex::encode(&created_key.encode()[..])));
    let (record, creator) = created();
    follow_solo(
        &config(directory.path()),
        &recorded(&creator),
        &record,
        ACTIVE.parse().unwrap(),
    )
    .unwrap();
}
