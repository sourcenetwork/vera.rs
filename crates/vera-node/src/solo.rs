//! Single-validator deployments owned by one account.

use std::path::{Path, PathBuf};

use commonware_cryptography::ed25519::PublicKey;
use vera_config::NodeConfig;
use vera_genesis::{ValidatorConfig, VeraGenesis};
use vera_modules::vera::administration::OperatorPolicy;

use crate::PeerSet;

mod device_key;
mod follow;
mod home;
mod record;

pub use device_key::DeviceKey;
pub(crate) use follow::follow_solo;
pub(crate) use home::{creator, prepare_home};
pub(crate) use record::record_identity;

/// Epoch length that leaves dealing slots for eight validators with default pipelined terms.
///
/// What a host states as [`SoloGenesis::blocks_per_epoch`] unless it needs another length.
pub const SOLO_BLOCKS_PER_EPOCH: u64 = 256;

/// Finality stall, in milliseconds, after which a leader's term is abandoned in a solo deployment.
///
/// A lone validator has no successor, so this only bounds the timeouts and the
/// idle wait a host may configure. It leaves room for a heartbeat well inside
/// the 30 seconds a verifying client accepts a finalized state for.
pub const SOLO_STALL_TIMEOUT_MS: u64 = 30_000;

const GENESIS_FILE: &str = "solo-genesis.json";
/// A genesis written before its share is stored, published once the share is durable.
const PENDING_FILE: &str = "solo-genesis.pending";

/// Identity of a deployment that starts with this device as its only validator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoloGenesis {
    /// Deployment chain identifier.
    pub chain_id: u64,
    /// Enable sealed bulletin operations at genesis.
    pub sealed_bulletin: bool,
    /// The account's administrative keys; they authorize later membership changes.
    pub operators: OperatorPolicy,
    /// Genesis timestamp in Unix seconds, used only when the deployment is first created.
    pub timestamp: u64,
    /// ACP policies the deployment starts with, under the owners and nonces given.
    pub policies: Vec<vera_modules::acp::PlacedPolicy>,
    /// Transport keys of the account's first devices, normally this device's
    /// [`DeviceKey`] alone. A majority of the listed devices approves a
    /// switch of the active device; the operators admit and remove devices
    /// afterwards.
    pub devices: Vec<PublicKey>,
    /// Blocks in each epoch, fixed when the deployment is created:
    /// [`SOLO_BLOCKS_PER_EPOCH`] unless the host needs another length.
    ///
    /// A home writes the next epoch's committee in the last block of each
    /// epoch, so a device's voter key counts sooner with shorter epochs,
    /// which is what a test that crosses epochs wants. The length also sizes
    /// the peer sets a node tracks: 32 blocks leave room for the active
    /// device and three others, 256 for all sixteen listed devices.
    /// Creation refuses a length that supports no committee
    /// ([`SoloError::Genesis`]); retention is checked against it at start.
    pub blocks_per_epoch: u64,
}

impl SoloGenesis {
    /// The identity a home's genesis `record` was created with, its creator
    /// among the devices: what a device that joins the home configures.
    pub fn of_record(record: &[u8]) -> Result<Self, SoloError> {
        record::record_identity(record)
    }
}

/// Failure to create or reopen a single-validator deployment.
#[derive(Debug, thiserror::Error)]
pub enum SoloError {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// File or directory involved.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The validator key could not be loaded or created.
    #[error("validator key: {0}")]
    ValidatorKey(#[from] vera_config::ConfigError),
    /// The stored genesis is unreadable or inconsistent.
    #[error("stored genesis: {0}")]
    Genesis(String),
    /// A seeded policy does not compile, or two share an identifier.
    #[error("seeded policies: {0}")]
    Policies(String),
    /// The directory belongs to a deployment with a different identity.
    #[error("data directory holds a different deployment: {0}")]
    Mismatch(&'static str),
    /// The directory holds validator state but no deployment record, or the reverse.
    #[error("data directory is incomplete: {0}")]
    Incomplete(&'static str),
    /// The listen address is not a socket address.
    #[error("invalid listen address {0}")]
    ListenAddress(String),
    /// Key material could not be dealt or stored.
    #[error("consensus share: {0}")]
    Share(String),
    /// Key material supplied by the host does not decode.
    #[error("key material: {0}")]
    KeyMaterial(&'static str),
    /// The consensus share is not the one the deployment's genesis was dealt with.
    #[error("consensus share does not match the deployment's genesis")]
    ShareMismatch,
}

/// Public bootstrap material read from an initialized embedded deployment.
#[derive(Debug)]
pub struct SoloPublicGenesis {
    /// Genesis record as stored by the validator.
    pub record: Vec<u8>,
    /// Native genesis block identifier.
    pub genesis_id: [u8; 32],
    /// Deployed chain identifier.
    pub chain_id: u64,
    /// Number of blocks in each epoch, as recorded in genesis.
    pub blocks_per_epoch: std::num::NonZeroU64,
    /// Historical finality key.
    pub consensus_key: vera_domain::ConsensusPublicKey,
}

impl SoloPublicGenesis {
    /// Read the deployment configuration without opening any validator credentials.
    pub fn identity(&self) -> Result<SoloGenesis, SoloError> {
        record_identity(&self.record)
    }
}

/// Read and verify the installed solo genesis without opening its consensus secrets.
pub fn read_solo_public_genesis(directory: &Path) -> Result<SoloPublicGenesis, SoloError> {
    let path = directory.join(GENESIS_FILE);
    let record = std::fs::read(&path).map_err(|source| io(&path, source))?;
    let genesis = record::decode(&record)?;
    let epoch = genesis
        .decode_epoch_info()
        .map_err(|error| SoloError::Genesis(error.to_string()))?
        .ok_or_else(|| SoloError::Genesis("genesis record is missing epoch info".into()))?;
    let genesis_id = crate::native_genesis::stored_id(directory, &genesis)
        .map_err(|error| SoloError::Genesis(error.to_string()))?;
    Ok(SoloPublicGenesis {
        record,
        genesis_id: genesis_id.0,
        chain_id: genesis.chain_id,
        blocks_per_epoch: std::num::NonZeroU64::new(genesis.blocks_per_epoch)
            .ok_or_else(|| SoloError::Genesis("genesis epoch length is zero".into()))?,
        consensus_key: *epoch.output.public().public(),
    })
}

/// Refuse a genesis that is not `identity`'s deployment validated by `local`.
fn check_identity(
    genesis: &VeraGenesis,
    identity: &SoloGenesis,
    local: &PublicKey,
) -> Result<(), SoloError> {
    if genesis.chain_id != identity.chain_id {
        return Err(SoloError::Mismatch("chain identifier"));
    }
    if genesis.operators.as_ref() != Some(&identity.operators) {
        return Err(SoloError::Mismatch("operator policy"));
    }
    if genesis.placed_policies != identity.policies {
        return Err(SoloError::Mismatch("seeded policies"));
    }
    if genesis.sealed_bulletin != identity.sealed_bulletin {
        return Err(SoloError::Mismatch("sealed bulletin setting"));
    }
    if genesis.devices != record::device_keys(&identity.devices) {
        return Err(SoloError::Mismatch("devices"));
    }
    if genesis.blocks_per_epoch != identity.blocks_per_epoch {
        return Err(SoloError::Mismatch("epoch length"));
    }
    let same_validator = matches!(genesis.validators.as_slice(), [only]
        if only.consensus_pubkey == consensus_pubkey(local)
            && only.address == address(local));
    if !same_validator {
        return Err(SoloError::Mismatch("validator key"));
    }
    Ok(())
}

fn lone_peer(local: PublicKey, listen: std::net::SocketAddr) -> PeerSet {
    PeerSet {
        participants: vec![local.clone()],
        bootstrappers: vec![(local, listen)],
    }
}

fn listen_address(config: &NodeConfig) -> Result<std::net::SocketAddr, SoloError> {
    config
        .network
        .listen_addr
        .parse()
        .map_err(|_| SoloError::ListenAddress(config.network.listen_addr.clone()))
}

fn encode(genesis: &VeraGenesis) -> Result<Vec<u8>, SoloError> {
    serde_json::to_vec_pretty(genesis).map_err(|error| SoloError::Genesis(error.to_string()))
}

/// The registry entry for a deployment's only validator.
#[must_use]
fn validator(key: &PublicKey, listen_addr: &str) -> ValidatorConfig {
    ValidatorConfig {
        address: address(key),
        consensus_pubkey: consensus_pubkey(key),
        p2p_address: listen_addr.into(),
    }
}

fn address(key: &PublicKey) -> String {
    format!("{:?}", crate::validator_address(key))
}

fn consensus_pubkey(key: &PublicKey) -> String {
    hex::encode(commonware_codec::Encode::encode(key))
}

fn io(path: &Path, source: std::io::Error) -> SoloError {
    SoloError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
#[path = "solo_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "solo/device_tests.rs"]
mod device_tests;
