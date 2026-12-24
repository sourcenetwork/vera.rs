//! Durable hash lookups over finalized execution history.

use super::*;
use vera_indexer::IndexQuery;

// Keep the marker key shared with block-ID indexes. Replacing its value
// invalidates the other layout even if the chain head has not advanced.
const DIGEST_INDEX: &[u8] = &[1];

pub(super) fn marker(head: &[u8]) -> Vec<u8> {
    [DIGEST_INDEX, head].concat()
}

pub(super) fn indexed_head(marker: Option<&[u8]>) -> Option<&[u8]> {
    marker?.strip_prefix(DIGEST_INDEX)
}

/// One retained revision and its execution results.
/// Finality evidence must be obtained and verified separately.
#[derive(Debug)]
pub struct HistoricalExecution {
    /// Canonical retained revision.
    pub block: Block,
    /// Results in execution order.
    pub receipts: Vec<ExecutionReceipt>,
    /// Execution budget committed by the receipt root.
    pub gas_limit: u64,
}

pub(super) fn hash_key(prefix: u8, hash: &[u8; 32]) -> [u8; 33] {
    let mut key = [prefix; 33];
    key[1..].copy_from_slice(hash);
    key
}

impl regolith_store::Snapshot {
    pub(super) fn indexed_height(&self, key: [u8; 33]) -> Result<Option<u64>> {
        self.get(key)?
            .map(|height| {
                height
                    .as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .context("invalid history query height")
            })
            .transpose()
    }
}

pub(super) fn index_execution(
    batch: &mut WriteBatch,
    height: u64,
    id: &BlockId,
    receipts: &[StoredReceipt],
) {
    batch.put(hash_key(BLOCK_DIGEST, &id.digest().0), height.to_be_bytes());
    for receipt in receipts {
        index_submission(batch, &receipt.hash, height);
    }
}

pub(super) fn index_submission(batch: &mut WriteBatch, hash: &[u8; 32], height: u64) {
    batch.put(hash_key(SUBMISSION_HASH, hash), height.to_be_bytes());
}

pub(super) fn unindex_execution(batch: &mut WriteBatch, block: &Block, receipts: &[StoredReceipt]) {
    batch.delete(hash_key(BLOCK_DIGEST, &block.id().digest().0));
    for receipt in receipts {
        batch.delete(hash_key(SUBMISSION_HASH, &receipt.hash));
    }
}

impl FinalizedHistory {
    #[cfg(test)]
    pub(super) fn execution_by_hash(&self, hash: B256) -> Result<Option<HistoricalExecution>> {
        self.execution(IndexQuery::RevisionHash(hash))
    }

    /// Assemble complete receipt evidence from durable execution and finality records.
    ///
    /// `None` means retained history holds no such submission, or its revision
    /// has no certificate yet. With `after`, a submission that is not found
    /// fails with [`HistoryPruned`] as [`Self::execution_bounded`] describes.
    pub fn receipt_proof(
        &self,
        hash: B256,
        after: Option<u64>,
        epochs: &LightBlockIndex,
    ) -> Result<Option<vera_domain::ReceiptResponse>> {
        let Some(execution) = self.execution(IndexQuery::Submission { hash, after })? else {
            return Ok(None);
        };
        let Some(revision) = self.certified_light_block(execution.block.height, epochs)? else {
            return Ok(None);
        };
        ensure!(
            revision.block_hash.parse::<B256>()? == execution.block.id().0,
            "receipt finality differs from execution record"
        );
        Ok(Some(vera_domain::ReceiptResponse {
            revision,
            gas_limit: execution.gas_limit,
            receipts: execution.receipts,
        }))
    }

    #[cfg(test)]
    pub(super) fn execution_by_submission(
        &self,
        hash: B256,
    ) -> Result<Option<HistoricalExecution>> {
        self.execution(IndexQuery::Submission { hash, after: None })
    }

    /// One record's bytes are bounded by the block and receipt limits.
    fn execution(&self, query: IndexQuery) -> Result<Option<HistoricalExecution>> {
        let mut remaining_bytes = usize::MAX;
        self.execution_bounded(query, &mut remaining_bytes)
    }

    /// Charge encoded record bytes before decoding, across a caller's whole query.
    ///
    /// A revision below the floor fails with [`HistoryPruned`]. A hash names
    /// retained records only: one whose record is below the floor is not
    /// found, whether or not the sweep has removed its mapping yet. A
    /// submission that is not found and carries `after` fails with
    /// [`HistoryPruned`] when the floor is above the revision following
    /// `after`, since a pruned revision may have held it; otherwise every
    /// revision that could hold it is retained and it is not finalized.
    pub fn execution_bounded(
        &self,
        query: IndexQuery,
        remaining_bytes: &mut usize,
    ) -> Result<Option<HistoricalExecution>> {
        let snapshot = self.db.snapshot();
        ensure!(
            snapshot.get(transfer::IMPORT)?.is_none(),
            "history import is not published"
        );
        let head = snapshot.get(HEAD)?.context("missing history head")?;
        ensure!(
            indexed_head(snapshot.get(QUERY_HEAD)?.as_deref()) == Some(head.as_slice()),
            "history query index requires recovery"
        );
        let (maximum, _): (u64, [u8; 32]) = borsh::from_slice(&head)?;
        let floor = floor::floor_height(snapshot.get(FLOOR)?.as_deref())?;
        let height = match query {
            IndexQuery::Revision(height) => {
                if height == 0 || height > maximum {
                    return Ok(None);
                }
                check_retained(height, floor)?;
                height
            }
            IndexQuery::RevisionHash(hash) | IndexQuery::Submission { hash, .. } => {
                let key = if matches!(query, IndexQuery::RevisionHash(_)) {
                    hash_key(BLOCK_DIGEST, &BlockId(hash).digest().0)
                } else {
                    hash_key(SUBMISSION_HASH, &hash.0)
                };
                match snapshot.indexed_height(key)? {
                    Some(height) if height >= floor => height,
                    _ => {
                        if let IndexQuery::Submission {
                            after: Some(after), ..
                        } = query
                        {
                            check_retained(after.saturating_add(1), floor)?;
                        }
                        return Ok(None);
                    }
                }
            }
        };
        ensure!(
            height > 0 && height <= maximum,
            "history query exceeds published head"
        );
        let bytes = snapshot
            .get_pinned(key(RECORD, height))?
            .context("missing indexed execution record")?;
        *remaining_bytes = remaining_bytes
            .checked_sub(bytes.len())
            .ok_or(vera_indexer::IndexerError::ReadLimit)?;
        let record: Record = borsh::from_slice(&bytes)?;
        let (block, receipts) = record.decode()?;
        ensure!(block.height == height, "indexed execution height mismatch");
        let matches = match query {
            IndexQuery::Revision(_) => true,
            IndexQuery::RevisionHash(hash) => block.id().0 == hash,
            IndexQuery::Submission { hash, .. } => {
                receipts.iter().any(|receipt| receipt.tx_hash == hash)
            }
        };
        ensure!(matches, "execution record differs from its query key");
        Ok(Some(HistoricalExecution {
            block,
            receipts,
            gas_limit: record.gas_limit,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::tests::block;
    use std::{num::NonZeroU64, sync::Arc};

    #[test]
    fn uncertified_revision_is_pending_evidence_not_a_failed_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let genesis = block(0, BlockId(B256::ZERO));
        let mut first = block(1, genesis.id());
        first.txs.push(vera_domain::Tx::new(vec![1].into()));
        let receipt = ExecutionReceipt::new(B256::repeat_byte(7), true, 3, 3, vec![]);
        first.native_targets = [vera_domain::DbTarget::default(); 4];
        first.receipt_commitment =
            vera_executor::receipt_commitment(100, std::slice::from_ref(&receipt));
        let history = FinalizedHistory::open(dir.path(), &genesis).unwrap();
        history
            .append_finalized(&first, std::slice::from_ref(&receipt), 100, None)
            .unwrap();
        let epochs = LightBlockIndex::new(NonZeroU64::new(20).unwrap());
        assert!(history.certified_light_block(1, &epochs).unwrap().is_none());
        assert!(
            history
                .receipt_proof(receipt.tx_hash, None, &epochs)
                .unwrap()
                .is_none()
        );
        // Clients match this text; added context must not hide the condition.
        let error = history.light_block(1, &epochs).unwrap_err();
        assert_eq!(
            error.to_string(),
            "finalization certificate not found for height 1 within retained proof limits"
        );
        assert!(
            error
                .context("assemble proof")
                .is::<proof::CertificateNotFound>()
        );
        assert!(history.certified_light_block(2, &epochs).is_err());
    }

    #[tokio::test]
    async fn durable_queries_survive_reopen_rebuild_and_rewind() {
        let dir = tempfile::tempdir().unwrap();
        let genesis = block(0, BlockId(B256::ZERO));
        let mut first = block(1, genesis.id());
        first.txs.push(vera_domain::Tx::new(vec![1].into()));
        let receipt = ExecutionReceipt::new(B256::repeat_byte(7), false, 5_000, 5_000, vec![])
            .with_refusal(Some(vera_domain::Refusal::new(
                vera_domain::RefusingModule::Vera,
                vera_domain::RefusalKind::NotFound,
                "JWS token not found: missing",
            )));
        first.native_targets = [vera_domain::DbTarget::default(); 4];
        first.receipt_commitment =
            vera_executor::receipt_commitment(100, std::slice::from_ref(&receipt));
        let second = block(2, first.id());
        {
            let history = FinalizedHistory::open(dir.path(), &genesis).unwrap();
            assert!(
                history
                    .append(&first, std::slice::from_ref(&receipt), 101)
                    .is_err()
            );
            assert!(history.execution_by_hash(first.id().0).unwrap().is_none());
            history
                .append(&first, std::slice::from_ref(&receipt), 100)
                .unwrap();
            history.append(&second, &[], 100).unwrap();
        }
        let history = FinalizedHistory::open(dir.path(), &genesis).unwrap();
        let memory = history.memory_usage().unwrap();
        assert!(memory["memtables"].is_some_and(|bytes| bytes > 0));
        assert!(memory["memtable_reserved"].is_some());
        assert!(memory["arena_pool"].is_some());
        assert!(memory["block_cache"].is_some());

        assert_eq!(
            history
                .execution(IndexQuery::Revision(1))
                .unwrap()
                .unwrap()
                .block,
            first
        );
        assert!(
            history
                .execution(IndexQuery::Revision(0))
                .unwrap()
                .is_none()
        );
        assert!(
            history
                .execution(IndexQuery::Revision(u64::MAX))
                .unwrap()
                .is_none()
        );
        let first_size = history.db.get(key(RECORD, 1)).unwrap().unwrap().len();
        let mut budget = first_size;
        assert!(
            history
                .execution_bounded(IndexQuery::Revision(1), &mut budget)
                .unwrap()
                .is_some()
        );
        assert_eq!(budget, 0);
        assert!(
            history
                .execution_bounded(IndexQuery::Revision(2), &mut budget)
                .unwrap_err()
                .downcast_ref::<vera_indexer::IndexerError>()
                .is_some()
        );
        let mut short = first_size - 1;
        assert!(
            history
                .execution_bounded(IndexQuery::Revision(1), &mut short)
                .is_err()
        );
        let restored = history
            .execution_by_submission(receipt.tx_hash)
            .unwrap()
            .unwrap();
        assert_eq!(restored.block, first);
        assert_eq!(restored.gas_limit, 100);
        assert!(!restored.receipts[0].success());
        assert_eq!(restored.receipts[0].tx_hash, receipt.tx_hash);
        assert_eq!(restored.receipts[0].refusal, receipt.refusal);
        assert_eq!(
            history
                .execution_by_hash(second.id().0)
                .unwrap()
                .unwrap()
                .block,
            second
        );
        assert!(
            history
                .execution_by_submission(B256::ZERO)
                .unwrap()
                .is_none()
        );
        history
            .db
            .put(
                hash_key(BLOCK_DIGEST, &first.id().digest().0),
                2_u64.to_be_bytes(),
            )
            .unwrap();
        assert!(
            history
                .execution_by_hash(first.id().0)
                .unwrap_err()
                .to_string()
                .contains("query key")
        );
        history.db.delete(QUERY_HEAD).unwrap();
        assert!(history.execution_by_hash(B256::ZERO).is_err());
        assert!(history.append(&second, &[], 100).is_err());
        let lookup: FinalizationLookup = Arc::new(|_| Box::pin(async { None }));
        let epochs = LightBlockIndex::new(NonZeroU64::new(20).unwrap());
        history
            .recover(&genesis, &second, &BlockIndex::new(), &epochs, &lookup)
            .await
            .unwrap();
        assert_eq!(
            history
                .execution_by_hash(first.id().0)
                .unwrap()
                .unwrap()
                .block,
            first
        );
        history
            .recover(&genesis, &first, &BlockIndex::new(), &epochs, &lookup)
            .await
            .unwrap();
        assert!(history.execution_by_hash(second.id().0).unwrap().is_none());
        assert!(
            history
                .execution_by_submission(receipt.tx_hash)
                .unwrap()
                .is_some()
        );
    }
}
