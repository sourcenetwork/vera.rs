//! A home with epochs short enough for a test to cross several.
//!
//! Every device of the home votes under its own ML-DSA-65 key, which only its
//! own directory holds. The fixture creates each device's key and voter seed
//! from a test seed instead of operating-system randomness, so the genesis
//! record can list them before any directory exists; [`Home::install`] puts
//! a device's seed into that device's directory alone.

use std::path::Path;

use commonware_codec::Encode as _;
use commonware_cryptography::{Hasher as _, Sha256};
use vera_genesis::{HomeVoter, ValidatorConfig, VeraGenesis};
use vera_jsonrpc::NodeStatus;
use vera_modules::vera::administration::OperatorPolicy;
use vera_node::{DeviceKey, EmbeddedConfig, EmbeddedNode, SOLO_STALL_TIMEOUT_MS, SoloGenesis};

use super::support::block_on;

pub(crate) const BLOCKS_PER_EPOCH: u64 = 32;

/// How many devices a home's genesis lists with voter keys unless a test
/// names another count.
pub(crate) const LISTED: usize = 2;

const ACCOUNT_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// A home's genesis record and its listed devices; device 0 created it.
#[derive(Clone)]
pub(crate) struct Home {
    record: Vec<u8>,
    devices: Vec<(DeviceKey, [u8; 32])>,
}

impl Home {
    /// The home whose record is `record`, created by [`home`] from `seed`
    /// with `listed` devices: what a test's child process rebuilds.
    pub(crate) fn restore(record: Vec<u8>, seed: u64, listed: usize) -> Self {
        Self {
            record,
            devices: listed_devices(seed, listed),
        }
    }

    pub(crate) fn record(&self) -> &[u8] {
        &self.record
    }

    pub(crate) fn genesis(&self) -> VeraGenesis {
        serde_json::from_slice(&self.record).unwrap()
    }

    pub(crate) fn identity(&self) -> SoloGenesis {
        SoloGenesis::of_record(&self.record).unwrap()
    }

    /// This home with `genesis` as its record, its devices unchanged.
    pub(crate) fn with_genesis(&self, genesis: &VeraGenesis) -> Self {
        Self {
            record: serde_json::to_vec_pretty(genesis).unwrap(),
            devices: self.devices.clone(),
        }
    }

    /// The transport key of listed device `index`.
    pub(crate) fn device(&self, index: usize) -> &DeviceKey {
        &self.devices[index].0
    }

    /// How many devices the genesis lists with voter keys.
    pub(crate) const fn listed(&self) -> usize {
        self.devices.len()
    }

    /// The device that created the home and holds term 0.
    pub(crate) fn creator(&self) -> &DeviceKey {
        self.device(0)
    }

    /// Give `directory` the voter key of listed device `index`, as that device
    /// created it there, and the device's transport key, unless it holds them.
    pub(crate) fn install(&self, directory: &Path, index: usize) {
        let (key, seed) = &self.devices[index];
        let public = vera_crypto::mldsa65::SigningKey::from_seed(seed).public_key();
        let voters = directory.join("mldsa65-voters");
        std::fs::create_dir_all(&voters).unwrap();
        let name = hex::encode(Sha256::hash(&[public.as_slice()]).0);
        let seed_file = voters.join(format!("{name}.seed"));
        if !seed_file.exists() {
            vera_cli::write_private(seed_file, seed).unwrap();
        }
        let transport = directory.join("transport.key");
        if !transport.exists() {
            vera_cli::write_private(transport, &key.encode()).unwrap();
        }
    }
}

fn seeded(seed: u64, index: usize, purpose: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[8] = u8::try_from(index).unwrap();
    bytes[9] = purpose;
    Sha256::hash(&[bytes.as_slice()]).0
}

fn listed_devices(seed: u64, listed: usize) -> Vec<(DeviceKey, [u8; 32])> {
    (0..listed)
        .map(|index| {
            (
                DeviceKey::decode(&seeded(seed, index, 1)).unwrap(),
                seeded(seed, index, 2),
            )
        })
        .collect()
}

/// A home created from `seed` with [`LISTED`] devices.
pub(crate) fn deployment(chain_id: u64, seed: u64) -> Home {
    deployment_under(
        chain_id,
        seed,
        OperatorPolicy {
            threshold: 1,
            keys: vec![ACCOUNT_KEY.into()],
        },
    )
}

/// [`deployment`] listing `listed` devices.
pub(crate) fn deployment_listing(chain_id: u64, seed: u64, listed: usize) -> Home {
    home(
        chain_id,
        seed,
        OperatorPolicy {
            threshold: 1,
            keys: vec![ACCOUNT_KEY.into()],
        },
        listed,
        &[],
    )
}

/// [`deployment`], administered by `operators`.
pub(crate) fn deployment_under(chain_id: u64, seed: u64, operators: OperatorPolicy) -> Home {
    home(chain_id, seed, operators, LISTED, &[])
}

/// A home whose genesis lists `listed` devices with voter keys and `others`
/// as devices without one.
pub(crate) fn home(
    chain_id: u64,
    seed: u64,
    operators: OperatorPolicy,
    listed: usize,
    others: &[vera_domain::PublicKey],
) -> Home {
    let devices = listed_devices(seed, listed);
    let creator = devices[0].0.public_key();
    let (epoch_info, _) = vera_node::trusted_setup(seed, [creator.clone()]).unwrap();
    let genesis = VeraGenesis {
        chain_id,
        operators: Some(operators),
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        devices: devices
            .iter()
            .map(|(key, _)| key.public_key())
            .chain(others.iter().cloned())
            .map(|key| hex::encode(key.encode()))
            .collect(),
        sealed_bulletin: false,
        hybrid_command_keys: Vec::new(),
        validator_transport: None,
        home_voters: devices
            .iter()
            .map(|(key, seed)| HomeVoter {
                device: hex::encode(key.public_key().encode()),
                mldsa65_public_key: hex::encode(
                    vera_crypto::mldsa65::SigningKey::from_seed(seed).public_key(),
                ),
            })
            .collect(),
        validators: vec![ValidatorConfig {
            address: format!("{:?}", vera_node::validator_address(&creator)),
            consensus_pubkey: hex::encode(creator.encode()),
            p2p_address: "127.0.0.1:0".into(),
        }],
        policies: Vec::new(),
        placed_policies: Vec::new(),
        node_demerits: Vec::new(),
        epoch_info: Some(vera_node::epoch_info_hex(&epoch_info)),
        blocks_per_epoch: BLOCKS_PER_EPOCH,
        simplex: vera_domain::SimplexParameters {
            stall_timeout_ms: SOLO_STALL_TIMEOUT_MS,
            ..Default::default()
        },
        timestamp_step_secs: Some(u64::MAX),
    };
    Home {
        record: serde_json::to_vec_pretty(&genesis).unwrap(),
        devices,
    }
}

/// The creator's settings for `home` in `directory`, at the daemon's cadence,
/// which crosses an epoch in seconds.
pub(crate) fn settings(directory: &Path, home: &Home) -> EmbeddedConfig {
    device_settings(directory, home, 0)
}

/// The settings of listed device `index` of `home` in `directory`. Only the
/// creator's directory starts with the genesis record; another device takes
/// it as a backup before it validates.
pub(crate) fn device_settings(directory: &Path, home: &Home, index: usize) -> EmbeddedConfig {
    std::fs::create_dir_all(directory).unwrap();
    home.install(directory, index);
    let stored = directory.join("solo-genesis.json");
    if index == 0 && !stored.exists() {
        std::fs::write(stored, home.record()).unwrap();
    }
    let mut config = super::support::config(directory, 0);
    config.genesis = home.identity();
    config.pacing = None;
    config
}

pub(crate) fn height(node: &EmbeddedNode) -> u64 {
    let status: NodeStatus = block_on(node.rpc().call_empty("vera_nodeStatus")).unwrap();
    status.finalized_height.unwrap_or(0)
}

/// Wait until the node has finalized a block for which `reached` holds, and return its height.
pub(crate) fn run_until(node: &EmbeddedNode, reached: impl Fn(u64) -> bool) -> u64 {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    loop {
        let height = height(node);
        if reached(height) {
            return height;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "stalled at height {height}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
