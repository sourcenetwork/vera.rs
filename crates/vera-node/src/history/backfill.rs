//! Importing finalized history below the floor while the node serves.
//!
//! A backup that starts on an empty directory imports only the records of
//! its synchronized revision's epoch before it publishes its state, and
//! stores a floor at that epoch's first block (see `startup`). The
//! `backfill` key then names the floor and the next record below the
//! floor's parent. A record is staged below the floor's parent, where no
//! reader serves it, once it decodes, matches its receipt commitment, is
//! the block the record above names as parent and verifies against its
//! finality proof. When the staged records reach the last block of the
//! previous epoch, one write lowers the floor to that epoch's first block,
//! and maps the hashes of the revisions it adds unless a later revision
//! maps the same hash. Reaching genesis removes the floor. A restart
//! resumes at the stored record.
//!
//! A backfill ends at genesis, when no peer serves the next record, or
//! before an epoch below `lowest`, the floor retention would raise again.
//! Ending it early, raising the floor and starting an import leave the
//! staged records to the sweep: the sweep cursor moves down to the lowest.

use std::num::NonZeroU64;

use super::*;
use commonware_codec::DecodeExt as _;
use vera_domain::{ConsensusPublicKey, LightBlock, verify_finalized_block};

pub(super) const BACKFILL: &[u8] = b"backfill";

#[derive(BorshSerialize, BorshDeserialize)]
struct Backfill {
    /// The floor whose parent the staged records lead down from.
    floor: u64,
    /// Height and identifier of the next record to stage.
    next: (u64, [u8; 32]),
    trusted: Vec<u8>,
}

impl FinalizedHistory {
    fn backfill(&self) -> Result<Option<Backfill>> {
        self.db
            .get(BACKFILL)?
            .map(|bytes| Ok(borsh::from_slice(&bytes)?))
            .transpose()
    }

    /// Stage a backfill below `floor`, whose parent the store holds and
    /// names `next` as its parent.
    pub(super) fn start_backfill(
        &self,
        floor: u64,
        next: (u64, [u8; 32]),
        trusted: &[u8],
        batch: &mut WriteBatch,
    ) -> Result<()> {
        let backfill = Backfill {
            floor,
            next,
            trusted: trusted.to_vec(),
        };
        batch.put(BACKFILL, borsh::to_vec(&backfill)?);
        Ok(())
    }

    /// Stage ending the backfill, if one runs, and handing its staged
    /// records to the sweep. The caller holds the head lock.
    pub(super) fn end_backfill(&self, batch: &mut WriteBatch) -> Result<()> {
        if let Some(backfill) = self.backfill()? {
            let lowest = backfill.next.0 + 1;
            if lowest < self.sweep_cursor()? {
                batch.put(sweep::SWEEP, lowest.to_be_bytes());
            }
            for prefix in [CERTIFICATE, IMPORTED_FINALITY, PROOF_BLOCK] {
                batch.delete_range(key(prefix, 0), key(prefix, backfill.floor));
            }
            batch.delete(BACKFILL);
        }
        Ok(())
    }

    /// The next record the backfill needs, `None` when none runs. A
    /// backfill whose next floor would lie below `lowest` ends here.
    pub(crate) fn backfill_next(
        &self,
        lowest: u64,
        epoch_length: NonZeroU64,
    ) -> Result<Option<(u64, BlockId)>> {
        {
            let _head = self.head.lock();
            let Some(backfill) = self.backfill()? else {
                return Ok(None);
            };
            if backfill.floor.saturating_sub(epoch_length.get()) >= lowest {
                return Ok(Some((backfill.next.0, BlockId(backfill.next.1.into()))));
            }
        }
        self.finish_backfill()?;
        Ok(None)
    }

    /// End the backfill where it stands and sweep what it staged.
    pub(crate) fn finish_backfill(&self) -> Result<()> {
        {
            let _head = self.head.lock();
            let mut batch = WriteBatch::default();
            self.end_backfill(&mut batch)?;
            write(&self.db, batch)?;
        }
        while !self.sweep(u64::MAX, &mut write)? {}
        Ok(())
    }

    /// Verify and stage the next record of the backfill, and lower the floor
    /// when it completes an epoch. Returns the floor, or `None` when no
    /// backfill runs any longer.
    pub(crate) fn backfill_record(
        &self,
        bytes: &[u8],
        limits: HistoryLimits,
        proof: &LightBlock,
        epoch_length: NonZeroU64,
    ) -> Result<Option<u64>> {
        let head = self.head.lock();
        let Some(mut backfill) = self.backfill()? else {
            return Ok(None);
        };
        let block = transfer::decode_record(bytes, limits)?;
        let id = block.id();
        ensure!(
            (block.height, id.0.0) == backfill.next && block.height > 0,
            "history backfill ancestry mismatch"
        );
        let trusted =
            ConsensusPublicKey::decode(commonware_codec::Copying(backfill.trusted.as_slice()))?;
        ensure!(
            verify_finalized_block(proof, &trusted)? == block,
            "history finality does not match record"
        );
        let mut batch = WriteBatch::default();
        self.stage_finality(proof, &block, head.0, &mut batch)?;
        batch.put(key(RECORD, block.height), bytes);
        batch.put(key(BLOCK_ID, block.height), id.0.0);
        // Imported proofs supply finality without consulting the local marshal archive.
        batch.put(
            key(CERTIFICATE, block.height),
            borsh::to_vec(&None::<(u64, Vec<u8>)>)?,
        );
        backfill.next = (block.height - 1, block.parent.0.0);
        let floor = if block.height == 1 {
            let genesis = self.db.get(GENESIS)?.context("missing history genesis")?;
            ensure!(
                genesis.as_slice() == block.parent.0.as_slice(),
                "history backfill does not reach genesis"
            );
            self.map_revisions(block.height, backfill.floor - 1, Some(bytes), &mut batch)?;
            batch.delete(FLOOR);
            batch.delete(sweep::SWEEP);
            batch.delete(BACKFILL);
            Some(1)
        } else if (block.height + 1).is_multiple_of(epoch_length.get()) {
            let floor = block.height + 1;
            self.map_revisions(floor, backfill.floor - 1, None, &mut batch)?;
            let id = alloy_primitives::keccak256(&self.record(floor)?.block);
            batch.put(FLOOR, borsh::to_vec(&(floor, id.0))?);
            batch.put(sweep::SWEEP, block.height.to_be_bytes());
            backfill.floor = floor;
            batch.put(BACKFILL, borsh::to_vec(&backfill)?);
            Some(floor)
        } else {
            batch.put(BACKFILL, borsh::to_vec(&backfill)?);
            None
        };
        write(&self.db, batch)?;
        match floor {
            Some(floor) => Ok(Some(floor)),
            None => Ok(Some(self.floor_height()?)),
        }
    }

    /// Stage the hash mappings of the records from `from` through `through`,
    /// the newest first, leaving a hash a later revision maps. `staged` is
    /// the record at `from` when this batch writes it. The record at
    /// `through`, the parent of the floor being lowered, lost its finality
    /// with the floor; a descendant's certificate proves it.
    fn map_revisions(
        &self,
        from: u64,
        through: u64,
        staged: Option<&[u8]>,
        batch: &mut WriteBatch,
    ) -> Result<()> {
        if self.db.get(key(CERTIFICATE, through))?.is_none() {
            batch.put(
                key(CERTIFICATE, through),
                borsh::to_vec(&None::<(u64, Vec<u8>)>)?,
            );
        }
        let mut mapped = std::collections::HashSet::new();
        for height in (from..=through).rev() {
            let record: Record = match staged.filter(|_| height == from) {
                Some(bytes) => borsh::from_slice(bytes)?,
                None => self.record(height)?,
            };
            let id = alloy_primitives::keccak256(&record.block);
            batch.put(query::hash_key(BLOCK_HASH, &id.0), height.to_be_bytes());
            for receipt in &record.receipts {
                let key = query::hash_key(SUBMISSION_HASH, &receipt.hash);
                if mapped.insert(receipt.hash) && self.db.get(key)?.is_none() {
                    query::index_submission(batch, &receipt.hash, height);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "backfill_tests.rs"]
mod tests;
