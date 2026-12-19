//! Opening a deployment on a device that follows it as a backup.

use std::{net::SocketAddr, path::Path};

use commonware_cryptography::ed25519::PublicKey;
use vera_config::NodeConfig;
use vera_genesis::VeraGenesis;

use super::{
    GENESIS_FILE, PENDING_FILE, SoloError, SoloGenesis, home::check_home, io, record::decode,
};
use crate::PeerSet;

/// Open the deployment `record` describes in `config.data_dir` without any of
/// its key material, to follow the validator listening at `active`.
///
/// The record is stored if the directory is empty. A directory that keeps a
/// validator's key or share is refused: a backup holds neither.
pub(crate) fn follow_solo(
    config: &NodeConfig,
    identity: &SoloGenesis,
    record: &[u8],
    active: SocketAddr,
) -> Result<(VeraGenesis, PeerSet), SoloError> {
    let directory = &config.data_dir;
    let (genesis, validator) = verify_solo_backup(directory, identity, record)?;
    store_record(directory, identity, &genesis, record)?;
    Ok((
        genesis,
        PeerSet {
            participants: vec![validator.clone()],
            bootstrappers: vec![(validator, active)],
        },
    ))
}

/// What a directory holds once a node has run in it, or keeps its keys in it.
const VALIDATOR_STATE: [&str; 5] = [
    "validator.key",
    "secrets.json",
    "native-genesis.bin",
    "history",
    "commonware",
];

/// Verify a backup's public record without opening or updating its directory.
pub(crate) fn verify_solo_backup(
    directory: &Path,
    identity: &SoloGenesis,
    record: &[u8],
) -> Result<(VeraGenesis, PublicKey), SoloError> {
    let genesis = decode(record)?;
    check_home(&genesis, identity)?;
    genesis
        .validate_timestamp()
        .map_err(|error| SoloError::Genesis(error.to_string()))?;
    super::home::refuse_foreign_files(directory)?;
    Ok((genesis.clone(), super::creator(&genesis)?))
}

/// Store `record` in an empty `directory`, or accept the same record already there.
fn store_record(
    directory: &Path,
    identity: &SoloGenesis,
    genesis: &VeraGenesis,
    record: &[u8],
) -> Result<(), SoloError> {
    let stored = directory.join(GENESIS_FILE);
    if stored.exists() {
        let held =
            VeraGenesis::load(&stored).map_err(|error| SoloError::Genesis(error.to_string()))?;
        check_home(&held, identity)?;
        if json(&held)? != json(genesis)? {
            return Err(SoloError::Mismatch("genesis record"));
        }
    } else {
        if VALIDATOR_STATE
            .iter()
            .any(|name| directory.join(name).symlink_metadata().is_ok())
        {
            return Err(SoloError::Incomplete(
                "validator state exists without a genesis",
            ));
        }
        std::fs::create_dir_all(directory).map_err(|source| io(directory, source))?;
        let pending = directory.join(PENDING_FILE);
        vera_cli::write_durable(&pending, record).map_err(|source| io(&pending, source))?;
        #[cfg(feature = "fault-injection")]
        crate::crash::point(directory, "solo-record");
        std::fs::rename(&pending, &stored).map_err(|source| io(&stored, source))?;
        vera_cli::sync_parent(&stored).map_err(|source| io(directory, source))?;
    }
    Ok(())
}

fn json(genesis: &VeraGenesis) -> Result<serde_json::Value, SoloError> {
    serde_json::to_value(genesis).map_err(|error| SoloError::Genesis(error.to_string()))
}

#[cfg(test)]
#[path = "follow_tests.rs"]
mod tests;
