use std::path::Path;

use vera_config::{NetworkConfig, NodeConfig};
use vera_modules::vera::administration::OperatorPolicy;

use super::{GENESIS_FILE, PENDING_FILE, SoloError, SoloGenesis, prepare_solo};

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

#[test]
fn creation_publishes_the_genesis_and_leaves_nothing_pending() {
    let directory = tempfile::tempdir().unwrap();
    let (created, _) = prepare_solo(&config(directory.path()), &identity()).unwrap();

    assert!(directory.path().join(GENESIS_FILE).exists());
    assert!(!directory.path().join(PENDING_FILE).exists());
    let (reopened, _) = prepare_solo(&config(directory.path()), &identity()).unwrap();
    assert_eq!(reopened.epoch_info, created.epoch_info);
}

#[test]
fn sealed_bulletin_is_fixed_at_solo_genesis() {
    for enabled in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let identity = SoloGenesis {
            sealed_bulletin: enabled,
            ..identity()
        };
        let (created, _) = prepare_solo(&config, &identity).unwrap();
        assert_eq!(created.sealed_bulletin, enabled);
        let record = std::fs::read(directory.path().join(GENESIS_FILE)).unwrap();
        assert_eq!(super::record_identity(&record).unwrap(), identity);

        let changed = SoloGenesis {
            sealed_bulletin: !enabled,
            ..identity.clone()
        };
        assert!(matches!(
            prepare_solo(&config, &changed),
            Err(SoloError::Mismatch("sealed bulletin setting"))
        ));
        let (reopened, _) = prepare_solo(&config, &identity).unwrap();
        assert_eq!(reopened.sealed_bulletin, enabled);
    }
}

#[test]
fn a_start_interrupted_after_the_share_is_stored_keeps_that_share_and_its_genesis() {
    let directory = tempfile::tempdir().unwrap();
    let (created, _) = prepare_solo(&config(directory.path()), &identity()).unwrap();
    let secrets = std::fs::read(directory.path().join("secrets.json")).unwrap();
    std::fs::rename(
        directory.path().join(GENESIS_FILE),
        directory.path().join(PENDING_FILE),
    )
    .unwrap();

    let (resumed, _) = prepare_solo(&config(directory.path()), &identity()).unwrap();

    assert_eq!(resumed.epoch_info, created.epoch_info);
    assert_eq!(
        std::fs::read(directory.path().join("secrets.json")).unwrap(),
        secrets
    );
    assert!(directory.path().join(GENESIS_FILE).exists());
    assert!(!directory.path().join(PENDING_FILE).exists());
}

#[test]
fn a_start_interrupted_before_the_share_is_stored_deals_again() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join(PENDING_FILE), b"{").unwrap();

    let (genesis, _) = prepare_solo(&config(directory.path()), &identity()).unwrap();

    assert!(genesis.epoch_info.is_some());
    assert!(directory.path().join(GENESIS_FILE).exists());
    assert!(!directory.path().join(PENDING_FILE).exists());
}

#[test]
fn shares_without_any_genesis_are_never_replaced() {
    let directory = tempfile::tempdir().unwrap();
    prepare_solo(&config(directory.path()), &identity()).unwrap();
    let secrets = std::fs::read(directory.path().join("secrets.json")).unwrap();
    std::fs::remove_file(directory.path().join(GENESIS_FILE)).unwrap();

    assert!(matches!(
        prepare_solo(&config(directory.path()), &identity()),
        Err(SoloError::Incomplete(
            "consensus shares exist without a genesis"
        ))
    ));
    assert_eq!(
        std::fs::read(directory.path().join("secrets.json")).unwrap(),
        secrets
    );
}

#[test]
fn a_genesis_without_its_share_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    prepare_solo(&config(directory.path()), &identity()).unwrap();
    std::fs::remove_file(directory.path().join("secrets.json")).unwrap();

    assert!(matches!(
        prepare_solo(&config(directory.path()), &identity()),
        Err(SoloError::Incomplete("consensus share is missing"))
    ));
}

#[test]
fn a_resumed_start_still_rejects_a_different_identity() {
    let directory = tempfile::tempdir().unwrap();
    prepare_solo(&config(directory.path()), &identity()).unwrap();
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
        prepare_solo(&config(directory.path()), &other),
        Err(SoloError::Mismatch("chain identifier"))
    ));
}

#[test]
fn hybrid_genesis_reopens_only_with_its_transport_seed_after_interruption() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    let identity = identity();
    let seed = crate::TransportSeed::new(zeroize::Zeroizing::new([17; 32]));
    let wrong = crate::TransportSeed::new(zeroize::Zeroizing::new([18; 32]));
    let (created, _) = super::prepare_solo_with_transport(&config, &identity, Some(&seed)).unwrap();
    let directory_keys = created.validator_transport_keys().unwrap().unwrap();
    assert_eq!(directory_keys.len(), 1);
    let genesis = directory.path().join(GENESIS_FILE);
    let pending = directory.path().join(PENDING_FILE);
    let record = std::fs::read(&genesis).unwrap();
    std::fs::rename(&genesis, &pending).unwrap();
    for refused in [None, Some(&wrong)] {
        assert!(matches!(
            super::prepare_solo_with_transport(&config, &identity, refused),
            Err(SoloError::Mismatch("validator transport key"))
        ));
        assert!(!genesis.exists());
        assert_eq!(std::fs::read(&pending).unwrap(), record);
    }
    super::prepare_solo_with_transport(&config, &identity, Some(&seed)).unwrap();
    assert_eq!(std::fs::read(&genesis).unwrap(), record);
}

#[cfg(feature = "post-quantum")]
#[test]
fn transport_capture_preparation_checks_the_stopped_home_and_boundary() {
    use alloy_primitives::B256;
    use commonware_glue::dkg::types::Payload;
    use commonware_runtime::{Runner as _, buffer::paged::CacheRef, tokio};
    use commonware_utils::{NZU16, NZU64, NZUsize};

    let directory = tempfile::tempdir().unwrap();
    let home = directory.path();
    let seed = crate::TransportSeed::new(zeroize::Zeroizing::new([21; 32]));
    let (mut genesis, _) =
        super::prepare_solo_with_transport(&config(home), &identity(), Some(&seed)).unwrap();
    genesis.blocks_per_epoch = 4;
    std::fs::write(
        home.join(GENESIS_FILE),
        serde_json::to_vec(&genesis).unwrap(),
    )
    .unwrap();
    let epoch = genesis.decode_epoch_info().unwrap().unwrap();
    let block =
        tokio::Runner::new(tokio::Config::new().with_storage_directory(home.join("commonware")))
            .start(|context| async move {
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                crate::native_genesis::load_or_create(&context, home, &genesis, &cache)
                    .await
                    .unwrap()
            })
            .with_payload(Payload::EpochInfo(epoch));
    let genesis_id = block.id().0;
    let expected_commitment = B256::repeat_byte(8);
    let prepare = |genesis, commitment| {
        crate::prepare_solo_transport_pin(home, genesis, NZU64!(1), commitment)
    };
    let pin = home.join("transport-activation.json");
    let history_path = home.join("history");
    std::fs::create_dir(&history_path).unwrap();
    assert!(prepare(genesis_id, expected_commitment).is_err());
    assert!(!history_path.join("regolith").exists());
    assert!(!pin.exists());
    drop(crate::FinalizedHistory::open(&history_path, &block).unwrap());

    assert!(
        prepare(B256::repeat_byte(9), expected_commitment)
            .unwrap_err()
            .to_string()
            .contains("another solo deployment")
    );
    assert!(prepare(genesis_id, B256::ZERO).is_err());
    assert!(!pin.exists());
    prepare(genesis_id, expected_commitment).unwrap();
    let installed = std::fs::read(&pin).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&installed).unwrap();
    assert!(json["through_epoch"].is_null());
    assert!(json["archive_url"].is_null());
    assert_eq!(json["capture_only"], false);
    assert!(!home.join("transport-evidence").exists());
    prepare(genesis_id, expected_commitment).unwrap();
    assert!(prepare(genesis_id, B256::repeat_byte(10)).is_err());
    assert_eq!(std::fs::read(&pin).unwrap(), installed);

    let history = crate::FinalizedHistory::open(&history_path, &block).unwrap();
    let mut parent = genesis_id;
    for height in 1..=2 {
        let mut next =
            vera_domain::testing::TestDeployment::new(55).block(height, parent, 0, B256::ZERO);
        next.txs.clear();
        next.receipt_commitment = vera_executor::receipt_commitment(100, &[]);
        history.append_finalized(&next, &[], 100, None).unwrap();
        parent = next.id().0;
    }
    drop(history);
    std::fs::remove_file(&pin).unwrap();
    assert!(
        prepare(genesis_id, expected_commitment)
            .unwrap_err()
            .to_string()
            .contains("activation boundary is already due")
    );
    assert!(!pin.exists());
}
