//! Why a device change is refused.

/// Errors of the device list.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DeviceError {
    /// The key is not an Ed25519 key.
    #[error("device key is not an Ed25519 key")]
    InvalidKey,
    /// The device is listed already.
    #[error("device is already listed")]
    AlreadyListed,
    /// The list holds the most devices it may.
    #[error("at most {} devices are listed", super::MAX_DEVICES)]
    Full,
    /// The device is not listed.
    #[error("device is not listed")]
    NotListed,
    /// The genesis devices are seeded into a list that holds records.
    #[error("device list already holds records")]
    Seeded,
    /// The device holds the only voter key of a home, which would then have no voter.
    #[error("the device holds the home's only voter key")]
    LastVoter,
    /// The device proposed the block: it holds the term, and the term moves
    /// to another device before its holder is removed.
    #[error("the device holds the current term; change the term to another device first")]
    TermHolder,
    /// The device is committed to take over as the sole validator.
    #[error("the device is the pending solo successor")]
    PendingSoloSuccessor,
    /// Every admission number is taken.
    #[error("device admissions are exhausted")]
    Exhausted,
    /// Stored device state that does not read back: the node's own fault.
    #[error("device state is unreadable: {0}")]
    Corrupt(&'static str),
}
