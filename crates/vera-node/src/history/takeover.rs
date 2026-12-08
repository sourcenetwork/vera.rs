//! Retain the active takeover cut's inclusion proof across history pruning.

use vera_domain::{Ancestry, AncestryProof, MAX_ANCESTRY_PROOF_BYTES, TermCut};

use super::*;

const TAKEOVER_PROOF: &[u8] = b"takeover_proof";
const BATCH_IDS: u64 = 512;

impl FinalizedHistory {
    pub(crate) const fn with_takeover_cut(mut self, cut: TermCut) -> Self {
        self.takeover_cut = Some(cut);
        self
    }

    pub(super) fn preserve_takeover_proof(
        &self,
        floor: u64,
        target: u64,
        batch: &mut WriteBatch,
    ) -> Result<()> {
        let Some(cut) = self.takeover_cut.filter(|cut| cut.height < target) else {
            return Ok(());
        };
        let proof = self.takeover_proof_at(cut, floor, target)?;
        batch.put(
            TAKEOVER_PROOF,
            borsh::to_vec(&(cut.height, cut.block.0, target, proof.encode()))?,
        );
        Ok(())
    }

    /// Build the proof while the history head and floor are stable.
    pub(crate) fn takeover_proof(&self, cut: TermCut, height: u64) -> Result<AncestryProof> {
        let head = self.head.lock();
        ensure!(
            height <= head.0,
            "takeover proof target exceeds the finalized head"
        );
        self.takeover_proof_at(cut, self.floor_height()?, height)
    }

    fn takeover_proof_at(&self, cut: TermCut, floor: u64, target: u64) -> Result<AncestryProof> {
        ensure!(
            cut.height < target && floor <= target,
            "invalid takeover proof range"
        );
        let id = BlockId(cut.block);
        let (mut from, mut proof) = if cut.height >= floor.saturating_sub(1) {
            let ancestry = if cut.height == 0 {
                ensure!(
                    self.db.get(GENESIS)?.as_deref() == Some(id.0.as_slice()),
                    "history differs from the accepted genesis cut"
                );
                Ancestry::genesis()
            } else {
                let block = self.block(cut.height)?;
                ensure!(
                    block.id() == id,
                    "history differs from the accepted takeover cut"
                );
                block.ancestry
            };
            (
                cut.height + 1,
                ancestry.prove(cut.height, &[id], cut.height)?,
            )
        } else {
            let bytes = self
                .db
                .get(TAKEOVER_PROOF)?
                .context("missing takeover proof at the history floor")?;
            ensure!(
                bytes.len() <= MAX_ANCESTRY_PROOF_BYTES + 52,
                "takeover proof exceeds its bound"
            );
            let (height, hash, at, proof): (u64, [u8; 32], u64, Vec<u8>) =
                borsh::from_slice(&bytes)?;
            ensure!(
                height == cut.height && hash == cut.block.0 && (floor..=target).contains(&at),
                "retained takeover proof names a different cut or is outside the retained proof range"
            );
            (at, AncestryProof::decode(&proof)?)
        };
        while from < target {
            let ancestry = self.block(from)?.ancestry;
            let through = from.saturating_add(BATCH_IDS).min(target);
            let ids = (from..through)
                .map(|height| {
                    let bytes = self
                        .db
                        .get(key(BLOCK_ID, height))?
                        .with_context(|| format!("missing block identifier {height}"))?;
                    let id: [u8; 32] = bytes
                        .as_slice()
                        .try_into()
                        .context("block identifier is not 32 bytes")?;
                    Ok(BlockId(id.into()))
                })
                .collect::<Result<Vec<_>>>()?;
            proof = ancestry.extend_proof(from, &ids, cut.height, &id, &proof)?;
            from = through;
        }
        ensure!(
            self.block(target)?.has_ancestor(cut.height, &id, &proof),
            "history does not descend from the accepted takeover cut"
        );
        Ok(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::tests::chain;

    #[test]
    fn takeover_proof_survives_successive_pruning_and_reopen() {
        let blocks = chain(34);
        let cut = TermCut {
            height: 3,
            block: blocks[3].id().0,
        };
        let len = std::num::NonZeroU64::new(4).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let history = FinalizedHistory::open(directory.path(), &blocks[0])
            .unwrap()
            .with_takeover_cut(TermCut {
                block: B256::ZERO,
                ..cut
            });
        for block in &blocks[1..] {
            history.append_finalized(block, &[], 100, None).unwrap();
        }
        assert!(history.prune_below(20, len).is_err());
        assert_eq!(history.floor_height().unwrap(), 1);
        drop(history);

        let history = FinalizedHistory::open(directory.path(), &blocks[0]).unwrap();
        assert_eq!(history.prune_below(4, len).unwrap(), 4);
        assert!(history.db.get(TAKEOVER_PROOF).unwrap().is_none());
        let history = history.with_takeover_cut(cut);
        assert_eq!(history.prune_below(20, len).unwrap(), 20);
        drop(history);

        let history = FinalizedHistory::open(directory.path(), &blocks[0])
            .unwrap()
            .with_takeover_cut(cut);
        assert_eq!(history.prune_below(28, len).unwrap(), 28);
        drop(history);

        let history = FinalizedHistory::open(directory.path(), &blocks[0]).unwrap();
        assert!(history.ancestry_proof(cut.height, 34).is_err());
        let proof = history.takeover_proof(cut, 34).unwrap();
        assert!(blocks[34].has_ancestor(cut.height, &BlockId(cut.block), &proof));

        let mut saved = history.db.get(TAKEOVER_PROOF).unwrap().unwrap();
        *saved.last_mut().unwrap() ^= 1;
        let mut batch = WriteBatch::default();
        batch.put(TAKEOVER_PROOF, saved);
        write(&history.db, batch).unwrap();
        assert!(history.takeover_proof(cut, 34).is_err());
    }
}
