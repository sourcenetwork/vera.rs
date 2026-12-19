//! A revision of another deployment whose finality the caller has verified.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

/// What finalized an anchored or reported block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "scheme", deny_unknown_fields)]
pub enum CertifiedBy {
    /// The deployment's BLS threshold certificate under its consensus key.
    Threshold,
    /// A quorum of the ML-DSA-65 committee of `epoch`.
    Committee {
        /// Epoch of the certificate.
        epoch: u64,
        /// Commitment of the epoch's committee.
        committee: B256,
    },
    /// One device key of a home's committee of `epoch`.
    Home {
        /// Epoch of the certificate.
        epoch: u64,
        /// Commitment of the epoch's committee.
        committee: B256,
        /// Identity (transport key) of the device whose voter key signed.
        device: B256,
    },
}

impl CertifiedBy {
    /// The home device whose key signed, when a home's device finalized the block.
    #[must_use]
    pub const fn device(&self) -> Option<B256> {
        match self {
            Self::Home { device, .. } => Some(*device),
            Self::Threshold | Self::Committee { .. } => None,
        }
    }
}

/// The fields of a finalized block of another deployment that an anchor records.
///
/// The module does not verify finality: it holds no consensus types. The
/// caller verifies the block's finalization against the deployment's
/// consensus key, or the committee of the block's epoch, and builds this
/// from the verified block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedRevision {
    /// Height of the block.
    pub height: u64,
    /// Identifier of the block.
    pub block_hash: B256,
    /// Term of the block.
    pub term: u64,
    /// Timestamp of the block.
    pub timestamp: u64,
    /// Native module state root of the block.
    pub module_state_root: B256,
    /// Height and identifier of a block that the caller verified, against the
    /// block's commitment to its ancestors, to be an ancestor of it.
    pub ancestor: Option<(u64, B256)>,
    /// What finalized the block, as the caller verified it.
    pub certified_by: CertifiedBy,
}
