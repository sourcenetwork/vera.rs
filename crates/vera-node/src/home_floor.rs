//! Which probed floor a home's backup may synchronize its state from.
//!
//! A backup restarted behind the active device's retention takes its state
//! from the newest finalization the device it follows reports. Synchronizing
//! skips the term checks that run block by block, so the floor must be one
//! the backup would have accepted block by block: its epoch's committee is
//! certified, its signer is listed there, and its signer holds the newest
//! term the backup knows.

use vera_domain::PublicKey;

use crate::term::TermHolders;

/// Why a home's backup does not synchronize from a probed floor.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum FloorRefusal {
    #[error("the committee of the floor's epoch {epoch} is not certified")]
    Uncovered { epoch: u64 },
    #[error("the floor of epoch {epoch} is not signed by a device its committee lists")]
    NotListed { epoch: u64 },
    #[error("the floor of epoch {epoch} lies above the cut at {cut} of term {term}")]
    AboveCut { epoch: u64, cut: u64, term: u64 },
    #[error("the floor is signed by a device that does not hold term {term}")]
    NotHolder { term: u64 },
}

/// The floor a backup was offered, and what the backup knows to judge it.
pub(crate) struct Floor<'a> {
    pub epoch: u64,
    /// The device the floor's signature names in its epoch's committee;
    /// `None` when the committee lists no device at that index.
    pub signer: Option<&'a PublicKey>,
    /// The epoch after the newest committee the backup verified.
    pub next_committee_epoch: u64,
    pub blocks_per_epoch: u64,
}

/// Refuse `floor` unless the backup may take its state from it, given the
/// term holders it knows and the cut of its newest certificate.
pub(crate) fn judge(
    floor: &Floor<'_>,
    holders: &TermHolders,
    cut: Option<(u64, u64)>,
) -> Result<(), FloorRefusal> {
    let epoch = floor.epoch;
    if floor.next_committee_epoch <= epoch {
        return Err(FloorRefusal::Uncovered { epoch });
    }
    let signer = floor.signer.ok_or(FloorRefusal::NotListed { epoch })?;
    if signer == holders.current() {
        return Ok(());
    }
    let first_height = epoch.saturating_mul(floor.blocks_per_epoch);
    match cut {
        Some((term, cut)) if first_height > cut => Err(FloorRefusal::AboveCut { epoch, cut, term }),
        Some((term, _)) => Err(FloorRefusal::NotHolder { term }),
        None => Err(FloorRefusal::NotHolder { term: 0 }),
    }
}

#[cfg(test)]
#[path = "home_floor_tests.rs"]
mod tests;
