//! A deployment's genesis record, read without its key material.

use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::ed25519::PublicKey;
use vera_genesis::VeraGenesis;

use super::{SoloError, SoloGenesis};

/// The genesis a record describes.
pub(super) fn decode(record: &[u8]) -> Result<VeraGenesis, SoloError> {
    serde_json::from_slice(record).map_err(|error| SoloError::Genesis(error.to_string()))
}

/// Device keys as a genesis record lists them.
pub(super) fn device_keys(devices: &[PublicKey]) -> Vec<String> {
    devices
        .iter()
        .map(|device| hex::encode(device.encode()))
        .collect()
}

fn devices(genesis: &VeraGenesis) -> Result<Vec<PublicKey>, SoloError> {
    genesis
        .device_keys()
        .map_err(|error| SoloError::Genesis(error.to_string()))?
        .iter()
        .map(|device| {
            PublicKey::decode(commonware_codec::Copying(device.as_slice()))
                .map_err(|_| SoloError::Genesis("device key does not decode".into()))
        })
        .collect()
}

/// The identity a genesis describes.
pub(super) fn identity(genesis: VeraGenesis) -> Result<SoloGenesis, SoloError> {
    Ok(SoloGenesis {
        sealed_bulletin: genesis.sealed_bulletin,
        devices: devices(&genesis)?,
        chain_id: genesis.chain_id,
        operators: genesis
            .operators
            .ok_or_else(|| SoloError::Genesis("missing operator policy".into()))?,
        timestamp: genesis.timestamp,
        policies: genesis.placed_policies,
        blocks_per_epoch: genesis.blocks_per_epoch,
    })
}

/// The identity of the deployment `record` describes.
pub(crate) fn record_identity(record: &[u8]) -> Result<SoloGenesis, SoloError> {
    identity(decode(record)?)
}
