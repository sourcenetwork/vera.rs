//! Which floor a home's node may start consensus on or synchronize from.
//!
//! A node starts consensus on the finalization of a block, its own newest or
//! one a peer reported, and synchronizing skips the term checks that run
//! block by block. The floor must be one the node would have accepted block
//! by block: its epoch's committee is certified, its signer is listed there,
//! and its signer holds the newest term the node knows. The block the newest
//! certificate cuts at was finalized in an earlier term: the certificate
//! names it, and its signer must be the holder of that block's term when the
//! node knows that holder.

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
    /// Whether the floor is the block the newest certificate cuts at.
    pub at_cut: bool,
    /// The term that block was finalized in, when the node knows it.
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
    if floor.at_cut {
        return match floor
            .cut_block_term
            .and_then(|term| holders.of(term).map(|holder| (term, holder)))
        {
            Some((term, holder)) if holder != signer => Err(FloorRefusal::NotHolder { term }),
            _ => Ok(()),
        };
    }
    let first_height = epoch.saturating_mul(floor.blocks_per_epoch);
    match cut {
        Some((term, cut)) if first_height > cut => Err(FloorRefusal::AboveCut { epoch, cut, term }),
        Some((term, _)) => Err(FloorRefusal::NotHolder { term }),
        None => Err(FloorRefusal::NotHolder { term: 0 }),
    }
}

/// Whether `digest` names the block `change` cuts at, and the term that
/// block was finalized in when this node knows it: from the block its
/// history keeps, or, below the first certificate, term 0.
pub(crate) fn cut_block(
    history: &FinalizedHistory,
    digest: &ConsensusDigest,
    change: Option<&TermChange>,
) -> anyhow::Result<(bool, Option<u64>)> {
    let Some(change) = change.filter(|change| BlockId(change.cut.block).digest() == *digest) else {
        return Ok((false, None));
    };
    if let Some(block) = history.stored_block(change.cut.height)?
        && block.id().0 == change.cut.block
    {
        return Ok((true, Some(block.term)));
    }
    Ok((true, (change.term == 1).then_some(0)))
}

#[cfg(test)]
#[path = "home_floor_tests.rs"]
mod tests;
