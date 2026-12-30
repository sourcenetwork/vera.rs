//! Creating and reopening a home on the device that validates it.
//!
//! A home is a single-validator deployment that finalizes with one ML-DSA-65
//! signature by any device key its epoch's committee lists. The device that
//! creates it generates its own voter key, lists it in the genesis record as
//! the committee of epoch 0 and keeps no other key material: the BLS sharing
//! the genesis record carries is dealt and its only share dropped, so no
//! device ever holds it. Every later holder of the deployment's term opens
//! the same record and votes under its own listed key.

use std::path::Path;

use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::ed25519::PublicKey;
use vera_config::NodeConfig;
use vera_genesis::{HomeVoter, VeraGenesis};

use super::{
    GENESIS_FILE, PENDING_FILE, SOLO_STALL_TIMEOUT_MS, SoloError, SoloGenesis, io, listen_address,
    lone_peer, record,
};
use crate::{DeviceKey, PeerSet};

/// Key material of a validator of the classical solo layout, which a home's
/// directory never holds.
const FOREIGN_FILES: [&str; 2] = ["validator.key", "secrets.json"];

/// Create the home in `config.data_dir` with `device` as its first device and
/// term 0's holder, or reopen the one already there for `device` to validate.
///
/// The first call checks the epoch length, creates this device's voter seed, then records the
/// genesis under its pending name and publishes it; a call interrupted
/// between those steps is finished by the next with the same seed. A device
/// that opens a home another device created holds the record from the time
/// it followed as a backup.
pub(crate) fn prepare_home(
    config: &NodeConfig,
    identity: &SoloGenesis,
    device: &DeviceKey,
) -> Result<(VeraGenesis, PeerSet), SoloError> {
    let directory = &config.data_dir;
    std::fs::create_dir_all(directory).map_err(|source| io(directory, source))?;
    refuse_foreign_files(directory)?;
    let local = device.public_key();
    let listen = listen_address(config)?;
    let stored = directory.join(GENESIS_FILE);
    let pending = directory.join(PENDING_FILE);
    if !stored.exists() {
        if !pending.exists() {
            check_epoch_length(identity.blocks_per_epoch, &simplex())?;
            let voter = crate::device_voter_key(directory).map_err(voter_error)?;
            let genesis = create(identity, &local, &config.network.listen_addr, &voter)?;
            vera_cli::write_durable(&pending, &super::encode(&genesis)?)
                .map_err(|source| io(&pending, source))?;
            #[cfg(feature = "fault-injection")]
            crate::crash::point(directory, "solo-dealt");
        }
        let genesis =
            VeraGenesis::load(&pending).map_err(|error| SoloError::Genesis(error.to_string()))?;
        check_home(&genesis, identity)?;
        std::fs::rename(&pending, &stored).map_err(|source| io(&stored, source))?;
        vera_cli::sync_parent(&stored).map_err(|source| io(directory, source))?;
    }
    let genesis =
        VeraGenesis::load(&stored).map_err(|error| SoloError::Genesis(error.to_string()))?;
    check_home(&genesis, identity)?;
    genesis
        .validate_timestamp()
        .map_err(|error| SoloError::Genesis(error.to_string()))?;
    Ok((genesis, lone_peer(local, listen)))
}

/// The device a home's genesis names as its creator: the registry's only
/// member, the holder of term 0.
pub(crate) fn creator(genesis: &VeraGenesis) -> Result<PublicKey, SoloError> {
    let [only] = genesis.validators.as_slice() else {
        return Err(SoloError::Genesis(
            "a home's registry has one member".into(),
        ));
    };
    let bytes = hex::decode(&only.consensus_pubkey)
        .map_err(|_| SoloError::Genesis("invalid creator key".into()))?;
    PublicKey::decode(commonware_codec::Copying(bytes.as_slice()))
        .map_err(|_| SoloError::Genesis("invalid creator key".into()))
}

/// Refuse a directory that keeps a classical validator's key or share.
pub(crate) fn refuse_foreign_files(directory: &Path) -> Result<(), SoloError> {
    if FOREIGN_FILES
        .iter()
        .any(|name| directory.join(name).symlink_metadata().is_ok())
    {
        return Err(SoloError::Incomplete(
            "a home's directory holds no validator key or consensus share",
        ));
    }
    Ok(())
}

/// `identity` as the genesis records it: the creator among its devices.
fn with_creator(identity: &SoloGenesis, creator: &PublicKey) -> SoloGenesis {
    let mut identity = identity.clone();
    if !identity.devices.contains(creator) {
        identity.devices.push(creator.clone());
    }
    identity
}

/// Refuse a genesis that is not a home with `identity`.
pub(super) fn check_home(genesis: &VeraGenesis, identity: &SoloGenesis) -> Result<(), SoloError> {
    if !genesis.is_home() {
        return Err(SoloError::Mismatch("a home lists device voter keys"));
    }
    check_epoch_length(genesis.blocks_per_epoch, &genesis.simplex)?;
    let creator = creator(genesis)?;
    super::check_identity(genesis, &with_creator(identity, &creator), &creator)
}

/// The genesis of a new home created by `local`, whose voter key is `voter`.
fn create(
    identity: &SoloGenesis,
    local: &PublicKey,
    listen_addr: &str,
    voter: &vera_crypto::mldsa65::SigningKey,
) -> Result<VeraGenesis, SoloError> {
    let identity = with_creator(identity, local);
    identity
        .operators
        .validate()
        .map_err(|error| SoloError::Genesis(error.to_string()))?;
    vera_modules::ModuleState::default()
        .acp
        .initialize_placed_policies(&identity.policies)
        .map_err(|error| SoloError::Policies(error.to_string()))?;
    // The sharing is the historical key of a deployment that never signs
    // with it; its only share is dropped here.
    let (epoch_info, _) = crate::bootstrap::random_setup([local.clone()])
        .map_err(|error| SoloError::Share(format!("{error:#}")))?;
    let genesis = VeraGenesis {
        chain_id: identity.chain_id,
        operators: Some(identity.operators.clone()),
        timestamp: identity.timestamp,
        devices: record::device_keys(&identity.devices),
        sealed_bulletin: identity.sealed_bulletin,
        hybrid_command_keys: Vec::new(),
        validator_transport: None,
        home_voters: vec![HomeVoter {
            device: hex::encode(local.encode()),
            mldsa65_public_key: hex::encode(voter.public_key()),
        }],
        validators: vec![super::validator(local, listen_addr)],
        policies: Vec::new(),
        placed_policies: identity.policies.clone(),
        node_demerits: Vec::new(),
        epoch_info: Some(crate::epoch_info_hex(&epoch_info)),
        blocks_per_epoch: identity.blocks_per_epoch,
        simplex: simplex(),
        timestamp_step_secs: Some(u64::MAX),
    };
    genesis
        .home_voter_keys()
        .map_err(|error| SoloError::Genesis(error.to_string()))?;
    Ok(genesis)
}

/// The consensus parameters a new home records.
fn simplex() -> vera_domain::SimplexParameters {
    vera_domain::SimplexParameters {
        stall_timeout_ms: SOLO_STALL_TIMEOUT_MS,
        ..Default::default()
    }
}

/// Refuse an epoch length the node would not start on: its lone validator
/// must fit the committee an epoch of that length supports.
fn check_epoch_length(
    blocks_per_epoch: u64,
    simplex: &vera_domain::SimplexParameters,
) -> Result<(), SoloError> {
    let length = std::num::NonZeroU64::new(blocks_per_epoch)
        .ok_or_else(|| SoloError::Genesis("epoch length must be nonzero".into()))?;
    let term_length = std::num::NonZeroU64::new(simplex.term_length)
        .ok_or_else(|| SoloError::Genesis("leader term length must be nonzero".into()))?;
    crate::peer_capacity::PeerCapacity::new(length, term_length)
        .map(|_| ())
        .map_err(|error| SoloError::Genesis(error.to_string()))
}

fn voter_error(error: crate::VoterKeyError) -> SoloError {
    SoloError::Share(error.to_string())
}
