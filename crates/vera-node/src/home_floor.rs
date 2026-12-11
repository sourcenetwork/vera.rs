//! Which floor a home's node may start consensus on or synchronize from.
//!
//! A node starts consensus on the finalization of a block, its own newest or
//! one a peer reported, and synchronizing skips the term checks that run
//! block by block. The floor must be one the node would have accepted block
//! by block: its epoch's committee is certified, its signer is listed there,
//! and its signer holds the term of its block. A node that holds the block,
//! its own newest, judges the signer against the block's term and height. A
//! finalization carries neither, so a floor a peer reported is judged by its
//! epoch: the holder of the newest term signs no floor of an epoch below
//! the cut's, and the block the newest certificate cuts at, which the
//! certificate names, lies in the cut's epoch and is signed by the holder of
//! its term when the node knows that holder. The block is judged again, by
//! term and height, once synchronization fetched it.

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
    #[error("the floor of epoch {epoch} lies below the cut at {cut} of term {term}")]
    BelowCut { epoch: u64, cut: u64, term: u64 },
    #[error("the floor of epoch {epoch} is not the block the certificate cuts at {cut}")]
    CutEpoch { epoch: u64, cut: u64 },
    #[error("the floor's block is not one the holder of its term signed: {reason}")]
    Unheld { reason: String },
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
    /// The term and height of the floor's block, when the node holds it.
    pub block: Option<(u64, u64)>,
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
    if let Some((term, height)) = floor.block {
        let signer = vera_domain::HomeSigner {
            device: signer.clone(),
            term,
            height,
        };
        // A block of a term whose holder the node never learned is one it
        // applied already: the floor is its own newest block.
        return holders
            .terms()
            .judge(&signer)
            .map(|_| ())
            .map_err(|reason| FloorRefusal::Unheld {
                reason: reason.to_string(),
            });
    }
    let cut_epoch = cut.map(|(term, cut)| (term, cut, cut / floor.blocks_per_epoch.max(1)));
    if floor.at_cut {
        if let Some((_, cut, cut_epoch)) = cut_epoch
            && epoch != cut_epoch
        {
            return Err(FloorRefusal::CutEpoch { epoch, cut });
        }
        if signer == holders.current() {
            return Ok(());
        }
        return match floor
            .cut_block_term
            .and_then(|term| holders.of(term).map(|holder| (term, holder)))
        {
            Some((term, holder)) if holder != *signer => Err(FloorRefusal::NotHolder { term }),
            _ => Ok(()),
        };
    }
    if signer == holders.current() {
        return match cut_epoch {
            Some((term, cut, cut_epoch)) if epoch < cut_epoch => {
                Err(FloorRefusal::BelowCut { epoch, cut, term })
            }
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

/// The term and height of the block `digest` names, when it is the newest
/// block this node's history holds.
pub(crate) fn held_block(
    history: &FinalizedHistory,
    digest: &ConsensusDigest,
) -> anyhow::Result<Option<(u64, u64)>> {
    Ok(history
        .stored_block(history.head_height())?
        .filter(|block| block.id().digest() == *digest)
        .map(|block| (block.term, block.height)))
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
