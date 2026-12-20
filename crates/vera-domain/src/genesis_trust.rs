//! The finality trust a deployment's genesis record establishes.
//!
//! The genesis record (`genesis.json`) carries the epoch-0 output of the
//! bootstrap DKG as `epoch_info`. Its group key is the consensus key every
//! BLS finality certificate of the deployment verifies under. Decoding it here
//! keeps consumers off Commonware's codec and DKG types, on every target this
//! crate builds for.

use std::num::NonZeroU64;
use std::path::Path;

use bytes::Buf as _;
use commonware_codec::{Copying, DecodeExt as _, Encode as _, RangeCfg, Read, ReadExt as _};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    bls12381::{dkg::feldman_desmedt::Output, primitives::group::G2},
    ed25519,
};
use commonware_utils::ordered::Set;

use crate::{Block, ConsensusPublicKey, DKG_PAYLOAD_CFG, DkgVariant, FinalityTrust, LightBlock};

/// Blocks per epoch of a genesis record that does not name them.
pub const DEFAULT_BLOCKS_PER_EPOCH: u64 = 192;

/// Largest genesis record [`GenesisTrust::read`] accepts, in bytes.
pub const MAX_GENESIS_RECORD_BYTES: u64 = 4 << 20;

/// The finality trust a deployment's genesis record establishes: its chain,
/// the consensus key of its BLS certificates and its fixed epoch length.
///
/// Obtain the record through a channel independent of the nodes it will
/// verify: a node cannot vouch for its own key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisTrust {
    /// Chain identifier of the deployment.
    pub chain_id: u64,
    /// Group key of the deployment's epoch-0 BLS threshold sharing.
    pub consensus_key: ConsensusPublicKey,
    /// Blocks in each epoch, fixed at genesis.
    pub epoch_length: NonZeroU64,
}

/// A genesis record did not yield finality trust.
#[derive(Debug, thiserror::Error)]
pub enum GenesisTrustError {
    /// The record could not be read.
    #[error("cannot read the genesis record: {0}")]
    Io(#[from] std::io::Error),
    /// The record exceeds [`MAX_GENESIS_RECORD_BYTES`].
    #[error("genesis record exceeds {MAX_GENESIS_RECORD_BYTES} bytes")]
    TooLarge,
    /// The record is not JSON with a numeric `chain_id`.
    #[error("invalid genesis record: {0}")]
    Json(#[from] serde_json::Error),
    /// The record holds no epoch-0 consensus material, as before the
    /// bootstrap DKG has run.
    #[error("genesis record has no epoch_info")]
    MissingEpochInfo,
    /// The record's `blocks_per_epoch` is zero.
    #[error("genesis blocks_per_epoch must be positive")]
    ZeroEpochLength,
    /// A hexadecimal field does not decode.
    #[error("invalid {field} hex: {source}")]
    Hex {
        /// The field.
        field: &'static str,
        /// The decoding failure.
        source: hex::FromHexError,
    },
    /// `epoch_info` is not an encoded epoch-0 DKG output.
    #[error("invalid epoch_info encoding: {0}")]
    EpochInfo(commonware_codec::Error),
    /// `epoch_info` describes an epoch other than 0.
    #[error("genesis epoch_info describes epoch {0}, not epoch 0")]
    NotGenesisEpoch(u64),
    /// A consensus key does not decode.
    #[error("invalid consensus key: {0}")]
    ConsensusKey(commonware_codec::Error),
}

#[derive(serde::Deserialize)]
struct GenesisRecord {
    chain_id: u64,
    #[serde(default)]
    epoch_info: Option<String>,
    #[serde(default)]
    blocks_per_epoch: Option<u64>,
}

impl GenesisTrust {
    /// Read the trust from a genesis record on disk.
    pub fn read(path: &Path) -> Result<Self, GenesisTrustError> {
        if std::fs::metadata(path)?.len() > MAX_GENESIS_RECORD_BYTES {
            return Err(GenesisTrustError::TooLarge);
        }
        Self::from_json(&std::fs::read(path)?)
    }

    /// Take the trust from a genesis record's JSON. Fields other than
    /// `chain_id`, `epoch_info` and `blocks_per_epoch` are not read.
    pub fn from_json(record: &[u8]) -> Result<Self, GenesisTrustError> {
        let record: GenesisRecord = serde_json::from_slice(record)?;
        let epoch_info = record
            .epoch_info
            .ok_or(GenesisTrustError::MissingEpochInfo)?;
        let epoch_length =
            NonZeroU64::new(record.blocks_per_epoch.unwrap_or(DEFAULT_BLOCKS_PER_EPOCH))
                .ok_or(GenesisTrustError::ZeroEpochLength)?;
        Ok(Self {
            chain_id: record.chain_id,
            consensus_key: consensus_key_from_epoch_info(&epoch_info)?,
            epoch_length,
        })
    }
}

impl FinalityTrust for GenesisTrust {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, crate::LightBlockError> {
        self.consensus_key.finalized_block(light)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<crate::HomeSigner>), crate::LightBlockError> {
        self.consensus_key.finalized_block_signed(light)
    }
}

// Named by its group: the `ConsensusPublicKey` projection does not normalize here.
impl From<GenesisTrust> for G2 {
    fn from(trust: GenesisTrust) -> Self {
        trust.consensus_key
    }
}

/// The consensus key of a genesis record's hex-encoded `epoch_info`.
pub fn consensus_key_from_epoch_info(
    epoch_info: &str,
) -> Result<ConsensusPublicKey, GenesisTrustError> {
    let bytes = decode_hex("epoch_info", epoch_info)?;
    let mut input = Copying(bytes.as_slice());
    let output = read_epoch_zero(&mut input).map_err(GenesisTrustError::EpochInfo)?;
    if input.has_remaining() {
        return Err(GenesisTrustError::EpochInfo(
            commonware_codec::Error::ExtraData(input.remaining()),
        ));
    }
    let epoch = output.0.get();
    if epoch != 0 {
        return Err(GenesisTrustError::NotGenesisEpoch(epoch));
    }
    Ok(*output.1.public().public())
}

/// Commonware Glue's `EpochInfo` wire format with Vera's zero-byte directory:
/// outcome, epoch, output, players and next players.
fn read_epoch_zero(
    input: &mut impl commonware_codec::Buf,
) -> Result<(Epoch, Output<DkgVariant, ed25519::PublicKey>), commonware_codec::Error> {
    match u8::read(input)? {
        0 | 1 => {}
        tag => return Err(commonware_codec::Error::InvalidEnum(tag)),
    }
    let epoch = Epoch::read(input)?;
    let output = Output::read_cfg(input, &DKG_PAYLOAD_CFG)?;
    let bounds = (RangeCfg::new(0..=DKG_PAYLOAD_CFG.0.get() as usize), ());
    Set::<ed25519::PublicKey>::read_cfg(input, &bounds)?;
    Set::<ed25519::PublicKey>::read_cfg(input, &bounds)?;
    Ok((epoch, output))
}

/// Decode a consensus key from hexadecimal, with or without `0x`, as
/// configuration files carry it.
pub fn decode_consensus_key(hex: &str) -> Result<ConsensusPublicKey, GenesisTrustError> {
    let bytes = decode_hex("consensus key", hex)?;
    ConsensusPublicKey::decode(Copying(bytes.as_slice())).map_err(GenesisTrustError::ConsensusKey)
}

/// Encode a consensus key as lowercase hexadecimal without `0x`, the form
/// [`decode_consensus_key`] reads.
#[must_use]
pub fn encode_consensus_key(key: &ConsensusPublicKey) -> String {
    hex::encode(key.encode())
}

fn decode_hex(field: &'static str, value: &str) -> Result<Vec<u8>, GenesisTrustError> {
    let value = value.trim();
    hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|source| GenesisTrustError::Hex { field, source })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "genesis_trust_tests.rs"]
mod tests;
