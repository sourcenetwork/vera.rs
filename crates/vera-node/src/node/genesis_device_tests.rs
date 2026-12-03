use super::*;
use commonware_cryptography::Signer as _;
use commonware_runtime::Runner as _;
use commonware_utils::{NZU16, NZUsize};

fn device(seed: u64) -> String {
    hex::encode(
        commonware_cryptography::ed25519::PrivateKey::from_seed(seed)
            .public_key()
            .encode(),
    )
}

fn create(path: &Path, genesis: &VeraGenesis) -> anyhow::Result<Block> {
    let runtime = tokio::Config::new().with_storage_directory(path.join("commonware"));
    tokio::Runner::new(runtime).start(|context| async move {
        let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
        load_or_create(&context, path, genesis, &cache).await
    })
}

#[test]
fn genesis_devices_are_seeded_into_state_and_bind_the_genesis_identity() {
    let mut blocks = Vec::new();
    for devices in [vec![], vec![device(1)], vec![device(1), device(2)]] {
        let directory = tempfile::tempdir().unwrap();
        let mut genesis = VeraGenesis::devnet();
        genesis.devices = devices;
        let block = create(directory.path(), &genesis).unwrap();
        assert_eq!(block.parent.0, fingerprint(&genesis).unwrap());

        genesis.devices.push(device(3));
        let error = create(directory.path(), &genesis).unwrap_err();
        assert!(error.to_string().contains("does not match this node"));
        blocks.push(block);
    }
    for (one, other) in [(0, 1), (1, 2)] {
        assert_ne!(blocks[one].parent, blocks[other].parent);
        assert_ne!(
            blocks[one].module_state_root,
            blocks[other].module_state_root
        );
    }
}

#[test]
fn a_genesis_with_an_invalid_device_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let mut genesis = VeraGenesis::devnet();
    genesis.devices = vec![device(1), device(1)];
    let error = create(directory.path(), &genesis).unwrap_err();
    assert!(
        error.to_string().contains("duplicate device key"),
        "{error}"
    );
    assert!(!directory.path().join("native-genesis.bin").exists());
}
