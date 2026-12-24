use std::{fs, path::Path};

use alloy_primitives::keccak256;
use anyhow::ensure;
use commonware_codec::{Decode as _, Encode as _};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Supervisor as _, buffer::paged::CacheRef, tokio};
use vera_backend::native::{self, NativeStateSet, STATE_LAYOUT_VERSION};
use vera_domain::{Block, UnsupportedVersion};
use vera_genesis::VeraGenesis;
use vera_modules::ModuleState;

/// Deployment fingerprint: the genesis configuration under the state layout
/// this node runs.
pub(super) fn fingerprint(genesis: &VeraGenesis) -> anyhow::Result<alloy_primitives::B256> {
    let mut bytes = b"vera/native-genesis/v3\0".to_vec();
    bytes.push(STATE_LAYOUT_VERSION);
    bytes.extend_from_slice(&serde_json::to_vec(genesis)?);
    Ok(keccak256(bytes))
}

/// Bind a bootstrap connection to the launch configuration before DKG output exists.
pub(super) fn bootstrap_transport_id(
    genesis: &VeraGenesis,
) -> anyhow::Result<alloy_primitives::B256> {
    let mut launch = genesis.clone();
    launch.epoch_info = None;
    fingerprint(&launch)
}

/// Leading bytes of the genesis record and the whole of the initialization
/// intent: the state layout version, then the fingerprint.
pub(super) fn layout_identity(fingerprint: &alloy_primitives::B256) -> Vec<u8> {
    let mut bytes = vec![STATE_LAYOUT_VERSION];
    bytes.extend_from_slice(fingerprint.as_slice());
    bytes
}

/// Refuse a marker written under another state layout, then return what
/// follows its layout version.
fn after_layout_version(marker: &[u8]) -> anyhow::Result<&[u8]> {
    let (&found, rest) = marker
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("native genesis marker is empty"))?;
    UnsupportedVersion::check("state layout", found, STATE_LAYOUT_VERSION)?;
    Ok(rest)
}

/// Initialize the four journals once, with a durable intent for interrupted first boots.
pub(super) async fn load_or_create(
    context: &tokio::Context,
    data_dir: &Path,
    genesis: &VeraGenesis,
    cache: &CacheRef,
) -> anyhow::Result<Block> {
    genesis.simplex.validate().map_err(anyhow::Error::msg)?;
    let command_keys = genesis.hybrid_command_keys()?;
    let fingerprint = fingerprint(genesis)?;
    let path = data_dir.join("native-genesis.bin");
    if marker_exists(&path)? {
        return stored(&path, genesis, &fingerprint);
    }
    ensure!(
        !marker_exists(&data_dir.join("history"))?,
        "genesis record missing from a node with finalized history"
    );
    fs::create_dir_all(data_dir)?;
    let intent = data_dir.join("native-genesis.intent");
    let interrupted = marker_exists(&intent)?;
    if interrupted {
        ensure!(
            after_layout_version(&fs::read(&intent)?)? == fingerprint.as_slice(),
            "interrupted genesis has different configuration"
        );
    }
    let native = NativeStateSet::init(
        context.child("genesis_modules"),
        native::state_config(super::node::PARTITION_PREFIX, cache.clone()),
        interrupted.then(NativeStateSet::initial_sync_targets),
    )
    .await;
    if !interrupted {
        ensure!(
            native.committed_targets().await == NativeStateSet::initial_sync_targets(),
            "existing journals have no native genesis or initialization intent"
        );
        vera_cli::write_durable(&intent, &layout_identity(&fingerprint))?;
    }
    let mut modules = ModuleState::default();
    if let Some(policy) = &genesis.operators {
        modules.vera.initialize_administration(policy.clone())?;
    }
    modules.vera.seed_validators(genesis.registry_members()?)?;
    modules.vera.seed_devices(genesis.device_keys()?)?;
    modules.vera.seed_command_keys(command_keys)?;
    if genesis.is_home() {
        modules
            .vera
            .seed_home_voters(fingerprint.0, &genesis.home_voter_keys()?)?;
    }
    if let Some(directory) = genesis.validator_transport_keys()? {
        let keys = directory.into_iter().map(|(identity, key)| {
            (
                identity
                    .as_ref()
                    .try_into()
                    .expect("32-byte Ed25519 identity"),
                key.as_ref()
                    .try_into()
                    .expect("fixed-width ML-DSA-65 public key"),
            )
        });
        modules.vera.seed_validator_transport_keys(keys)?;
    }
    if genesis.sealed_bulletin {
        modules.bulletin.seed_sealed_bulletin();
    }
    if !genesis.policies.is_empty() {
        // Attribution and the policy ids: nothing else checks this DID; the
        // live `ring_policy` object/`creator` relation a ring actually needs
        // is granted separately, after boot.
        let creator = vera_identity::Did::new(vera_modules::acp::GENESIS_POLICY_CREATOR)?;
        modules
            .acp
            .initialize_policies(&creator, &genesis.policies)?;
    }
    if !genesis.placed_policies.is_empty() {
        ensure!(
            genesis.policies.is_empty(),
            "genesis seeds policies under the genesis creator or under chosen owners, not both"
        );
        modules
            .acp
            .initialize_placed_policies(&genesis.placed_policies)?;
    }
    if !genesis.node_demerits.is_empty() {
        modules
            .vera
            .initialize_node_demerits(&genesis.node_demerits)?;
    }
    let sealed = native::prepare(
        NativeStateSet::new_batches(&native.readers()).await?,
        modules.diff_from(&ModuleState::default()),
    )
    .await?;
    let module_root = native::state_root(&sealed);
    let (native, _, barrier) = native.apply(sealed).await.finalize().await;
    ensure!(
        barrier.durable().await,
        "native genesis did not become durable"
    );
    let native_targets = native.committed_targets().await;
    #[cfg(feature = "fault-injection")]
    crate::crash::point(data_dir, "native-genesis");
    let native_targets = [
        &native_targets.0,
        &native_targets.1,
        &native_targets.2,
        &native_targets.3,
    ]
    .map(|target| vera_domain::DbTarget {
        root: target.root,
        floor: *target.range.start(),
        tip: *target.range.end(),
    });
    let mut block = vera_app::genesis_block(
        module_root,
        native_targets,
        vera_executor::receipt_commitment(0, &[]),
    );
    block.timestamp = genesis.timestamp;
    // The genesis block has no parent: its parent field binds the native schema
    // and consensus parameters into the deployment identity.
    block.parent = vera_domain::BlockId(fingerprint);
    let mut record = layout_identity(&fingerprint);
    record.extend_from_slice(&block.encode());
    vera_cli::write_durable(&path, &record)?;
    fs::remove_file(intent)?;
    fs::File::open(data_dir)?.sync_all()?;
    Ok(block)
}

/// The genesis block recorded at `path`, checked against `genesis`.
fn stored(
    path: &Path,
    genesis: &VeraGenesis,
    fingerprint: &alloy_primitives::B256,
) -> anyhow::Result<Block> {
    let record = fs::read(path)?;
    let record = after_layout_version(&record)?;
    ensure!(
        record.get(..32) == Some(fingerprint.as_slice()),
        "native genesis configuration does not match this node"
    );
    let block = Block::decode_cfg(
        commonware_codec::Copying(&record[32..]),
        &crate::node::block_cfg(),
    )?;
    ensure!(
        block.timestamp == genesis.timestamp,
        "native genesis timestamp does not match configuration"
    );
    ensure!(
        block.receipt_commitment == vera_executor::receipt_commitment(0, &[]),
        "native genesis receipt commitment is invalid"
    );
    Ok(block)
}

/// The identifier of the genesis block a node that started in `data_dir`
/// recorded: the parent of its block 1, with the genesis epoch's material.
pub(crate) fn stored_id(
    data_dir: &Path,
    genesis: &VeraGenesis,
) -> anyhow::Result<alloy_primitives::B256> {
    let epoch_info = genesis
        .decode_epoch_info()?
        .ok_or_else(|| anyhow::anyhow!("genesis.json is missing epoch_info"))?;
    let block = stored(
        &data_dir.join("native-genesis.bin"),
        genesis,
        &fingerprint(genesis)?,
    )?;
    Ok(block
        .with_payload(vera_epoch::dkg::types::Payload::EpochInfo(epoch_info))
        .id()
        .0)
}

fn marker_exists(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[path = "node/genesis_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "node/genesis_device_tests.rs"]
mod device_tests;

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn bootstrap_id_binds_launch_settings_and_excludes_dkg_output() {
        let mut genesis = VeraGenesis::devnet();
        genesis.timestamp = 10;
        let bootstrap = bootstrap_transport_id(&genesis).unwrap();

        genesis.epoch_info = Some("completed ceremony".to_owned());
        assert_eq!(bootstrap_transport_id(&genesis).unwrap(), bootstrap);
        assert_ne!(fingerprint(&genesis).unwrap(), bootstrap);
        genesis.timestamp += 1;
        assert_ne!(bootstrap_transport_id(&genesis).unwrap(), bootstrap);
    }
}
