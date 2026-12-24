//! What consensus is seated on when a device starts: a finalized block's
//! certificate, and the epoch artifact of the block before its epoch.

use super::*;

impl regolith_store::Snapshot {
    pub(super) fn finalization(&self, height: u64) -> Result<Option<Vec<u8>>> {
        let stored = self
            .get(key(CERTIFICATE, height))?
            .map(|bytes| borsh::from_slice::<Option<(u64, Vec<u8>)>>(&bytes))
            .transpose()?
            .flatten();
        if let Some((_, finalization)) = stored {
            return Ok(Some(finalization));
        }
        Ok(self
            .get(key(IMPORTED_FINALITY, height))?
            .map(|bytes| borsh::from_slice::<proof::ImportedFinality>(&bytes))
            .transpose()?
            .map(|imported| imported.certificate))
    }

    pub(super) fn held_block(&self, height: u64) -> Result<Option<Block>> {
        let Some(record) = self.get_pinned(key(RECORD, height))? else {
            return Ok(None);
        };
        let record: Record = borsh::from_slice(&record)?;
        Ok(Some(Block::decode_cfg(
            commonware_codec::Copying(record.block.as_slice()),
            &crate::node::block_cfg(),
        )?))
    }
}

impl FinalizedHistory {
    /// The finalization marshal stored for this block, or its imported certificate.
    pub(crate) fn finalization(&self, height: u64) -> Result<Option<Vec<u8>>> {
        self.db.snapshot().finalization(height)
    }

    /// The block at `height`, or `None` when the store does not hold it.
    /// A height below the floor fails with [`HistoryPruned`]: the block was
    /// held, and is not known to differ from anyone's.
    pub(crate) fn stored_block(&self, height: u64) -> Result<Option<Block>> {
        let snapshot = self.db.snapshot();
        check_retained(
            height,
            floor::floor_height(snapshot.get(FLOOR)?.as_deref())?,
        )?;
        snapshot.held_block(height)
    }

    /// As [`Self::stored_block`], also for the floor's parent: the last
    /// block of the epoch before the floor's, kept for its verifier material.
    pub(crate) fn boundary_block(&self, height: u64) -> Result<Option<Block>> {
        let snapshot = self.db.snapshot();
        let floor = floor::floor_height(snapshot.get(FLOOR)?.as_deref())?;
        if height.saturating_add(1) < floor {
            return Err(HistoryPruned { height, floor }.into());
        }
        snapshot.held_block(height)
    }
}
