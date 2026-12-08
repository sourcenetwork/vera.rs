//! Which floor a home's node may start consensus on or synchronize from.
//!
//! A node starts consensus on the finalization of a block, its own newest or
//! one a peer reported, and synchronizing skips the term checks that run
//! block by block. The floor must be one the node would have accepted block
//! by block: its epoch's committee is certified, its signer is listed there,
//! and its signer holds the term of the floor's block. That is the newest
//! term the node knows, or, for the block the newest certificate cuts at,
//! the term that block was finalized in.

use vera_domain::{BlockId, ConsensusDigest, PublicKey, TermChange};

use crate::{FinalizedHistory, term::TermHolders};

/// Why a home's node does not start on, or synchronize from, a floor.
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

/// The floor a node was offered, and what the node knows to judge it.
pub(crate) struct Floor<'a> {
    pub epoch: u64,
    /// The device the floor's signature names in its epoch's committee;
    /// `None` when the committee lists no device at that index.
    pub signer: Option<&'a PublicKey>,
    /// The epoch after the newest committee the node verified.
    pub next_committee_epoch: u64,
    pub blocks_per_epoch: u64,
    /// The term of the floor's block when the floor is the block the
    /// newest certificate cuts at and the node knows that block's term.
    pub cut_block_term: Option<u64>,
}

/// Refuse `floor` unless the node may start on it, given the term holders it
/// knows and the cut of its newest certificate.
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
    if let Some(term) = floor.cut_block_term {
        return match holders.of(term) {
            Some(holder) if holder == signer => Ok(()),
            _ => Err(FloorRefusal::NotHolder { term }),
        };
    }
    let first_height = epoch.saturating_mul(floor.blocks_per_epoch);
    match cut {
        Some((term, cut)) if first_height > cut => Err(FloorRefusal::AboveCut { epoch, cut, term }),
        Some((term, _)) => Err(FloorRefusal::NotHolder { term }),
        None => Err(FloorRefusal::NotHolder { term: 0 }),
    }
}

/// The term of the block `digest` names, when it is the block `change` cuts
/// at and this node knows the term that block was finalized in: from the
/// block its history keeps, or, below the first certificate, term 0.
pub(crate) fn cut_block_term(
    history: &FinalizedHistory,
    digest: &ConsensusDigest,
    change: Option<&TermChange>,
) -> anyhow::Result<Option<u64>> {
    let Some(change) = change else {
        return Ok(None);
    };
    if BlockId(change.cut.block).digest() != *digest {
        return Ok(None);
    }
    if let Some(block) = history.stored_block(change.cut.height)?
        && block.id().0 == change.cut.block
    {
        return Ok(Some(block.term));
    }
    Ok((change.term == 1).then_some(0))
}

#[cfg(test)]
#[path = "home_floor_tests.rs"]
mod tests;
