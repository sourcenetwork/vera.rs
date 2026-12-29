use std::path::Path;

use vera_config::{NetworkConfig, NodeConfig};
use vera_modules::vera::administration::OperatorPolicy;

use super::{GENESIS_FILE, PENDING_FILE, SoloError, SoloGenesis, prepare_home};
use crate::DeviceKey;

const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn config(directory: &Path) -> NodeConfig {
    NodeConfig {
        chain_id: 9_271,
        data_dir: directory.to_path_buf(),
        network: NetworkConfig {
            listen_addr: "127.0.0.1:30303".into(),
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

fn seeds(directory: &Path) -> usize {
    std::fs::read_dir(directory.join(crate::voter_key::VOTER_DIRECTORY)).map_or(0, Iterator::count)
}

#[test]
fn creation_lists_the_devices_own_voter_key_and_keeps_no_share() {
    let directory = tempfile::tempdir().unwrap();
    let device = DeviceKey::generate().unwrap();
    let (created, _) = prepare_home(&config(directory.path()), &identity(), &device).unwrap();

    assert!(directory.path().join(GENESIS_FILE).exists());
    assert!(!directory.path().join(PENDING_FILE).exists());
    assert!(!directory.path().join("secrets.json").exists());
    assert!(!directory.path().join("validator.key").exists());
    assert_eq!(seeds(directory.path()), 1);
    let voter = crate::device_voter_key(directory.path()).unwrap();
    let local: [u8; 32] = device.public_key().as_ref().try_into().unwrap();
    assert_eq!(
        created.home_voter_keys().unwrap(),
        vec![(local, voter.public_key())]
    );
    assert_eq!(super::creator(&created).unwrap(), device.public_key());

    let (reopened, _) = prepare_home(&config(directory.path()), &identity(), &device).unwrap();
    assert_eq!(reopened.epoch_info, created.epoch_info);
    assert_eq!(reopened.home_voters, created.home_voters);
    assert_eq!(seeds(directory.path()), 1);
}

#[test]
fn sealed_bulletin_is_fixed_at_solo_genesis() {
    for enabled in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let device = DeviceKey::generate().unwrap();
        let config = config(directory.path());
        let identity = SoloGenesis {
            sealed_bulletin: enabled,
            ..identity()
        };
        let (created, _) = prepare_home(&config, &identity, &device).unwrap();
        assert_eq!(created.sealed_bulletin, enabled);
        let record = std::fs::read(directory.path().join(GENESIS_FILE)).unwrap();
        let mut recorded = identity.clone();
        recorded.devices.push(device.public_key());
        assert_eq!(super::record_identity(&record).unwrap(), recorded);

        let changed = SoloGenesis {
            sealed_bulletin: !enabled,
            ..identity.clone()
        };
        assert!(matches!(
            prepare_home(&config, &changed, &device),
            Err(SoloError::Mismatch("sealed bulletin setting"))
        ));
        let (reopened, _) = prepare_home(&config, &identity, &device).unwrap();
        assert_eq!(reopened.sealed_bulletin, enabled);
    }
}

#[test]
fn a_start_interrupted_before_publication_keeps_its_voter_key_and_genesis() {
    let directory = tempfile::tempdir().unwrap();
    let device = DeviceKey::generate().unwrap();
    let (created, _) = prepare_home(&config(directory.path()), &identity(), &device).unwrap();
    std::fs::rename(
        directory.path().join(GENESIS_FILE),
        directory.path().join(PENDING_FILE),
    )
    .unwrap();

    let (resumed, _) = prepare_home(&config(directory.path()), &identity(), &device).unwrap();

    assert_eq!(resumed.epoch_info, created.epoch_info);
    assert_eq!(resumed.home_voters, created.home_voters);
    assert_eq!(seeds(directory.path()), 1);
    assert!(directory.path().join(GENESIS_FILE).exists());
    assert!(!directory.path().join(PENDING_FILE).exists());
}

#[test]
fn a_start_interrupted_after_the_voter_seed_lists_that_seed() {
    let directory = tempfile::tempdir().unwrap();
    let device = DeviceKey::generate().unwrap();
    let voter = crate::device_voter_key(directory.path()).unwrap();

    let (genesis, _) = prepare_home(&config(directory.path()), &identity(), &device).unwrap();

    assert_eq!(genesis.home_voter_keys().unwrap()[0].1, voter.public_key());
    assert_eq!(seeds(directory.path()), 1);
}

#[test]
fn a_directory_with_a_classical_validators_key_material_is_refused() {
    for file in ["validator.key", "secrets.json"] {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(file), b"{}").unwrap();
        let device = DeviceKey::generate().unwrap();
        assert!(matches!(
            prepare_home(&config(directory.path()), &identity(), &device),
            Err(SoloError::Incomplete(_))
        ));
        assert!(!directory.path().join(GENESIS_FILE).exists());
    }
}

#[test]
fn a_directory_holding_several_voter_keys_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let voters = directory.path().join(crate::voter_key::VOTER_DIRECTORY);
    std::fs::create_dir_all(&voters).unwrap();
    for byte in [1u8, 2] {
        let key = vera_crypto::mldsa65::SigningKey::from_seed(&[byte; 32]);
        let name = hex::encode(crate::activation::voter_key_id(&key.public_key()));
        std::fs::write(voters.join(format!("{name}.seed")), [byte; 32]).unwrap();
    }
    let device = DeviceKey::generate().unwrap();

    assert!(prepare_home(&config(directory.path()), &identity(), &device).is_err());
    assert!(!directory.path().join(GENESIS_FILE).exists());
}

#[test]
fn a_resumed_start_still_rejects_a_different_identity() {
    let directory = tempfile::tempdir().unwrap();
    let device = DeviceKey::generate().unwrap();
    prepare_home(&config(directory.path()), &identity(), &device).unwrap();
    std::fs::rename(
        directory.path().join(GENESIS_FILE),
        directory.path().join(PENDING_FILE),
    )
    .unwrap();
    let other = SoloGenesis {
        chain_id: 9_272,
        ..identity()
    };

    assert!(matches!(
        prepare_home(&config(directory.path()), &other, &device),
        Err(SoloError::Mismatch("chain identifier"))
    ));
}

#[test]
fn the_epoch_length_is_fixed_at_solo_genesis() {
    let directory = tempfile::tempdir().unwrap();
    let device = DeviceKey::generate().unwrap();
    let config = config(directory.path());
    let identity = SoloGenesis {
        blocks_per_epoch: 32,
        ..identity()
    };
    let (created, _) = prepare_home(&config, &identity, &device).unwrap();
    assert_eq!(created.blocks_per_epoch, 32);
    let record = std::fs::read(directory.path().join(GENESIS_FILE)).unwrap();
    assert_eq!(
        super::record_identity(&record).unwrap().blocks_per_epoch,
        32
    );

    assert!(matches!(
        prepare_home(&config, &self::identity(), &device),
        Err(SoloError::Mismatch("epoch length"))
    ));
    let (reopened, _) = prepare_home(&config, &identity, &device).unwrap();
    assert_eq!(reopened.blocks_per_epoch, 32);
}

#[test]
fn the_default_epoch_length_is_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let device = DeviceKey::generate().unwrap();
    let (created, _) = prepare_home(&config(directory.path()), &identity(), &device).unwrap();
    assert_eq!(crate::SOLO_BLOCKS_PER_EPOCH, 256);
    assert_eq!(created.blocks_per_epoch, 256);
}

#[test]
fn an_epoch_length_without_a_committee_creates_no_home() {
    for length in [0, 1, 3] {
        let directory = tempfile::tempdir().unwrap();
        let device = DeviceKey::generate().unwrap();
        let identity = SoloGenesis {
            blocks_per_epoch: length,
            ..identity()
        };
        assert!(matches!(
            prepare_home(&config(directory.path()), &identity, &device),
            Err(SoloError::Genesis(_))
        ));
        assert!(!directory.path().join(GENESIS_FILE).exists());
        assert!(!directory.path().join(PENDING_FILE).exists());
        assert_eq!(seeds(directory.path()), 0);
    }
    let directory = tempfile::tempdir().unwrap();
    let device = DeviceKey::generate().unwrap();
    let identity = SoloGenesis {
        blocks_per_epoch: 4,
        ..identity()
    };
    let (created, _) = prepare_home(&config(directory.path()), &identity, &device).unwrap();
    assert_eq!(created.blocks_per_epoch, 4);
}

#[test]
fn a_record_with_an_epoch_length_without_a_committee_is_refused_unstored() {
    let creating = tempfile::tempdir().unwrap();
    let creator = DeviceKey::generate().unwrap();
    prepare_home(&config(creating.path()), &identity(), &creator).unwrap();
    let stored = std::fs::read(creating.path().join(GENESIS_FILE)).unwrap();
    let mut record: serde_json::Value = serde_json::from_slice(&stored).unwrap();
    for length in [0, 1, 3] {
        record["blocks_per_epoch"] = length.into();
        let record = serde_json::to_vec(&record).unwrap();
        let identity = super::record_identity(&record).unwrap();
        assert_eq!(identity.blocks_per_epoch, length);
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            super::follow_solo(
                &config(directory.path()),
                &identity,
                &record,
                "127.0.0.1:30304".parse().unwrap(),
            ),
            Err(SoloError::Genesis(_))
        ));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);

        // A validator's directory holding such a record is refused as well.
        std::fs::write(directory.path().join(GENESIS_FILE), &record).unwrap();
        assert!(matches!(
            prepare_home(&config(directory.path()), &identity, &creator),
            Err(SoloError::Genesis(_))
        ));
    }
}
