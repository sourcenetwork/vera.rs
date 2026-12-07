//! Durable execution records used to restore query indexes after restart.

use std::path::Path;

use alloy_primitives::{B256, Log};
use alloy_rlp::Decodable as _;
use anyhow::{Context as _, Result, ensure};
use borsh::{BorshDeserialize, BorshSerialize};
use commonware_codec::{Decode as _, Encode as _};
use commonware_glue::dkg::types::Payload;
use parking_lot::Mutex;
use vera_domain::{Block, BlockId, EpochMaterial, Refusal, RefusalKind, RefusingModule};
use vera_executor::ExecutionReceipt;
use vera_indexer::{
    BlockIndex, LightBlockIndex, MAX_CACHED_FINALIZATIONS, MAX_CACHED_REVISIONS,
    StoredEpochMaterial, StoredFinalization,
};
mod memory;
pub use memory::HistoryMemory;
mod regolith_store;
pub(crate) use regolith_store::BACKGROUND_THREADS;
use regolith_store::{HistoryDb as DB, WriteBatch};
mod statistics;
use statistics::HistoryWriteStatistics;

use crate::{FinalizationArtifacts, FinalizationLookup, index_finalized_block};

const RECORD: u8 = 1;
const CERTIFICATE: u8 = 2;
const IMPORTED_FINALITY: u8 = 3;
const PROOF_BLOCK: u8 = 4;
const BLOCK_HASH: u8 = 5;
const SUBMISSION_HASH: u8 = 6;
/// Identifier of the block at each height, which ancestry proofs read
/// without the record.
const BLOCK_ID: u8 = 7;
const QUERY_HEAD: &[u8] = b"query_head";
const GENESIS: &[u8] = b"genesis";
const HEAD: &[u8] = b"head";

mod ancestry;
mod backfill;
pub(crate) use ancestry::ancestry_rpc_error;
mod cut;
pub use cut::DiscardedSubmission;
pub(crate) use cut::Standing;
mod finality;
#[cfg(feature = "post-quantum")]
pub use finality::HistoryFinalityError;
mod floor;
pub use floor::HistoryPruned;
mod format;
pub(crate) use floor::rpc_error;
use floor::{FLOOR, check_cut, check_retained};
pub use format::UnsupportedHistoryFormat;
use format::{FORMAT, FORMAT_APPENDED, FORMAT_IMPORTED};
mod retention;
mod sweep;
#[cfg(feature = "post-quantum")]
mod takeover;
pub(crate) use retention::HistoryRetention;
pub use retention::{
    HISTORY_MAINTENANCE_INTERVAL, RetentionTooShort, check_history_retention,
    minimum_history_retention,
};
mod membership;
pub(crate) use membership::roster_from_boundary;
mod query;
pub use query::HistoricalExecution;
mod peer;
mod proof;
mod rewind;
mod seat;
mod startup;
pub use peer::{HistoryPeer, start_history_peer};
pub(crate) use startup::SnapshotHistory;
mod transfer;
pub(crate) use transfer::DISCONNECTED;
mod validated;
pub use transfer::{HISTORY_CHUNK_BYTES, HistoryChunk, HistoryLimits};
use validated::VALIDATED;

#[derive(BorshSerialize, BorshDeserialize)]
struct StoredReceipt {
    hash: [u8; 32],
    gas_used: u64,
    success: bool,
    cumulative_gas_used: u64,
    logs: Vec<Vec<u8>>,
    refusal: Option<StoredRefusal>,
}

/// A refusal as history stores it: committed codes and the uncommitted message.
#[derive(BorshSerialize, BorshDeserialize)]
struct StoredRefusal {
    module: u8,
    kind: u8,
    message: String,
}

impl StoredRefusal {
    fn new(refusal: &Refusal) -> Self {
        Self {
            module: refusal.module.code(),
            kind: refusal.kind.code(),
            message: refusal.message().to_owned(),
        }
    }

    fn decode(&self) -> Result<Refusal> {
        let module = RefusingModule::from_code(self.module).context("unknown refusing module")?;
        let kind = RefusalKind::from_code(self.kind).context("unknown refusal kind")?;
        Ok(Refusal::with_message(module, kind, self.message.clone())?)
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
struct Record {
    block: Vec<u8>,
    gas_limit: u64,
    receipts: Vec<StoredReceipt>,
}

impl Record {
    fn decode(&self) -> Result<(Block, Vec<ExecutionReceipt>)> {
        let block = Block::decode_cfg(
            commonware_codec::Copying(self.block.as_slice()),
            &crate::node::block_cfg(),
        )?;
        let receipts = self
            .receipts
            .iter()
            .map(|r| {
                let logs = r
                    .logs
                    .iter()
                    .map(|bytes| {
                        let mut encoded = bytes.as_slice();
                        let log = Log::decode(&mut encoded)?;
                        ensure!(encoded.is_empty(), "trailing log bytes");
                        Ok(log)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let refusal = r.refusal.as_ref().map(StoredRefusal::decode).transpose()?;
                Ok(ExecutionReceipt::new(
                    B256::from(r.hash),
                    r.success,
                    r.gas_used,
                    r.cumulative_gas_used,
                    logs,
                )
                .with_refusal(refusal))
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            receipts.len() == block.txs.len(),
            "incomplete execution record"
        );
        check_receipts(&block, &receipts, self.gas_limit)?;
        Ok((block, receipts))
    }
}

/// Synced records of executed finalizations, independent of RPC process memory.
///
/// Startup must reconcile this store before opening the RPC server. The query
/// indexes are derived from its retained records; they are not recovery metadata.
#[derive(Debug)]
pub struct FinalizedHistory {
    db: DB,
    head: Mutex<(u64, BlockId)>,
    #[cfg(feature = "post-quantum")]
    transition: Option<finality::Transition>,
    #[cfg(feature = "post-quantum")]
    takeover_cut: Option<vera_domain::TermCut>,
    metrics: Option<std::sync::Arc<crate::finalization_metrics::FinalizationMetrics>>,
}

impl FinalizedHistory {
    pub(crate) fn with_metrics(
        mut self,
        metrics: Option<std::sync::Arc<crate::finalization_metrics::FinalizationMetrics>>,
    ) -> Self {
        self.metrics = metrics;
        self
    }

    pub(crate) fn wal_statistics(&self) -> Option<regolith::HistogramSnapshot> {
        self.db.wal_statistics()
    }

    /// Independently sampled backend write counters, absent when statistics are disabled.
    pub(crate) fn write_statistics(&self) -> Option<HistoryWriteStatistics> {
        self.db.write_statistics()
    }

    /// Height of the durable history head (zero before the first record).
    pub fn head_height(&self) -> u64 {
        self.head.lock().0
    }

    /// Non-atomic backend memory counters; unsupported properties remain absent.
    pub(crate) fn memory_usage(
        &self,
    ) -> Result<std::collections::BTreeMap<&'static str, Option<u64>>> {
        [
            ("memtables", "regolith.cur-size-all-mem-tables"),
            ("memtable_reserved", "regolith.memtable-reserved-bytes"),
            ("arena_pool", "regolith.arena-pool-bytes"),
            ("block_cache", "regolith.block-cache-usage"),
            ("pinned_table_metadata", "regolith.pinned-metadata-bytes"),
        ]
        .into_iter()
        .map(|(label, property)| Ok((label, self.db.property_int_value(property)?)))
        .collect()
    }

    /// Open the history for a specific genesis identity.
    pub fn open(path: impl AsRef<Path>, genesis: &Block) -> Result<Self> {
        Self::open_with(path, genesis, None)
    }

    /// Open the history with explicit memory budgets. `None` keeps the store's defaults.
    pub fn open_with(
        path: impl AsRef<Path>,
        genesis: &Block,
        memory: Option<HistoryMemory>,
    ) -> Result<Self> {
        Self::open_identified(path.as_ref(), &genesis.id().0, memory)
    }

    fn open_identified(path: &Path, genesis: &B256, memory: Option<HistoryMemory>) -> Result<Self> {
        let db = DB::open_default(path, memory)?;
        match db.get(FORMAT)? {
            Some(version) => {
                format::check(&version)?;
                ensure!(
                    db.get(GENESIS)?.as_deref() == Some(genesis.as_slice()),
                    "finalized history belongs to another genesis"
                );
            }
            None => {
                ensure!(store_is_empty(&db)?, "missing finalized history format");
                let mut batch = WriteBatch::default();
                batch.put(FORMAT, FORMAT_APPENDED);
                batch.put(GENESIS, genesis);
                let head = borsh::to_vec(&(0u64, genesis.0))?;
                batch.put(HEAD, &head);
                batch.put(QUERY_HEAD, &head);
                batch.put(VALIDATED, &head);
                write(&db, batch)?;
            }
        }
        let (height, hash): (u64, [u8; 32]) =
            borsh::from_slice(&db.get(HEAD)?.context("missing history head")?)?;
        Ok(Self {
            db,
            head: Mutex::new((height, BlockId(hash.into()))),
            #[cfg(feature = "post-quantum")]
            transition: None,
            #[cfg(feature = "post-quantum")]
            takeover_cut: None,
            metrics: None,
        })
    }

    #[cfg(test)]
    fn append(&self, block: &Block, receipts: &[ExecutionReceipt], gas_limit: u64) -> Result<()> {
        self.append_batch(block, receipts, gas_limit, WriteBatch::default())
    }

    /// Persist execution and marshal's certificate lookup in one durable batch.
    pub fn append_finalized(
        &self,
        block: &Block,
        receipts: &[ExecutionReceipt],
        gas_limit: u64,
        artifacts: Option<&FinalizationArtifacts>,
    ) -> Result<()> {
        self.append_batch(
            block,
            receipts,
            gas_limit,
            Self::finalization_batch(block.height, artifacts)?,
        )
    }

    fn append_batch(
        &self,
        block: &Block,
        receipts: &[ExecutionReceipt],
        gas_limit: u64,
        batch: WriteBatch,
    ) -> Result<()> {
        self.append_batch_with_write(block, receipts, gas_limit, batch, write)
    }

    fn append_batch_with_write(
        &self,
        block: &Block,
        receipts: &[ExecutionReceipt],
        gas_limit: u64,
        mut batch: WriteBatch,
        persist: impl FnOnce(&DB, WriteBatch) -> Result<()>,
    ) -> Result<()> {
        let started = self.metrics.as_ref().map(|_| std::time::Instant::now());
        ensure!(
            receipts.len() == block.txs.len(),
            "incomplete execution record"
        );
        check_receipts(block, receipts, gas_limit)?;
        let record = Record {
            block: block.encode().to_vec(),
            gas_limit,
            receipts: receipts
                .iter()
                .map(|r| StoredReceipt {
                    hash: r.tx_hash.0,
                    gas_used: r.gas_used,
                    success: r.success(),
                    cumulative_gas_used: r.cumulative_gas_used(),
                    logs: r.logs().iter().map(alloy_rlp::encode).collect(),
                    refusal: r.refusal.as_ref().map(StoredRefusal::new),
                })
                .collect(),
        };
        let bytes = borsh::to_vec(&record)?;
        let prepared = started.map(|started| started.elapsed());
        let locking = self.metrics.as_ref().map(|_| std::time::Instant::now());
        let mut head = self.head.lock();
        if let Some(((metrics, prepared), locking)) =
            self.metrics.as_ref().zip(prepared).zip(locking)
        {
            metrics.history_prepare.observe(prepared.as_secs_f64());
            metrics
                .history_lock
                .observe(locking.elapsed().as_secs_f64());
        }
        ensure!(
            self.db.get(transfer::IMPORT)?.is_none(),
            "history import is pending"
        );
        ensure!(
            self.db.get(QUERY_HEAD)?.as_deref()
                == Some(borsh::to_vec(&(head.0, head.1.0.0))?.as_slice()),
            "history query index requires recovery"
        );
        if block.height <= head.0 {
            ensure!(
                self.db.get(key(RECORD, block.height))?.as_deref() == Some(bytes.as_slice()),
                "conflicting finalized history record"
            );
            if !batch.is_empty() {
                persist(&self.db, batch)?;
            }
            return Ok(());
        }
        ensure!(
            block.height == head.0 + 1 && block.parent == head.1,
            "finalized history is not contiguous"
        );
        if let Some(proof) = self.db.get(key(PROOF_BLOCK, block.height))? {
            ensure!(
                proof == record.block,
                "execution conflicts with finalized proof block"
            );
        }
        // The identifier is the hash of the encoding the record already holds.
        let id = BlockId(alloy_primitives::keccak256(&record.block));
        query::index_execution(&mut batch, block.height, &id, &record.receipts);
        batch.put(key(RECORD, block.height), bytes);
        batch.put(key(BLOCK_ID, block.height), id.0.0);
        batch.delete(key(PROOF_BLOCK, block.height));
        let head_bytes = borsh::to_vec(&(block.height, id.0.0))?;
        batch.put(HEAD, &head_bytes);
        batch.put(QUERY_HEAD, &head_bytes);
        self.extend_validated(&head, &head_bytes, &mut batch)?;
        let writing = self.metrics.as_ref().map(|_| std::time::Instant::now());
        persist(&self.db, batch)?;
        if let Some((metrics, writing)) = self.metrics.as_ref().zip(writing) {
            metrics
                .history_batch
                .observe(writing.elapsed().as_secs_f64());
        }
        *head = (block.height, id);
        Ok(())
    }

    /// Persist marshal's lookup result before publishing a light-client proof.
    /// An ancestor finalized through a descendant may have no direct certificate.
    pub fn store_finalization(
        &self,
        height: u64,
        artifacts: Option<&FinalizationArtifacts>,
    ) -> Result<()> {
        write(&self.db, Self::finalization_batch(height, artifacts)?)
    }

    fn finalization_batch(
        height: u64,
        artifacts: Option<&FinalizationArtifacts>,
    ) -> Result<WriteBatch> {
        let mut batch = WriteBatch::default();
        batch.put(
            key(CERTIFICATE, height),
            borsh::to_vec(&artifacts.map(|a| (a.epoch, &a.finalization)))?,
        );
        Ok(batch)
    }

    /// Restore indexes through the same anchor as application state. Later
    /// records are discarded and will be regenerated by Commonware replay.
    ///
    /// When the query mappings need no rebuild and the stored chain was
    /// validated through the anchor, only the resident window is reread, with
    /// the epoch boundaries before it. Otherwise every record from the floor
    /// is checked, the first against the block the floor names. An anchor
    /// below the floor fails with [`HistoryPruned`].
    pub async fn recover(
        &self,
        genesis: &Block,
        anchor: &Block,
        index: &BlockIndex,
        light: &LightBlockIndex,
        lookup: &FinalizationLookup,
    ) -> Result<()> {
        self.check_import_recovery(anchor)?;
        let floor = self.floor()?;
        let floor_height = floor.map_or(1, |(height, _)| height);
        check_cut(anchor.height, floor_height)?;
        let anchor_id = anchor.id();
        let anchor_bytes = borsh::to_vec(&(anchor.height, anchor_id.0.0))?;
        let indexed = self.db.get(QUERY_HEAD)?;
        let rewind = if indexed.as_deref() == Some(anchor_bytes.as_slice()) {
            Some(rewind::SuffixRewind::default())
        } else {
            self.suffix_rewind(anchor.height, indexed.as_deref())?
        };
        let rebuild_queries = rewind.is_none();
        let rewind::SuffixRewind {
            batch: mut query_batch,
            displaced,
        } = rewind.unwrap_or_default();
        if rebuild_queries {
            query_batch.delete_range([BLOCK_HASH], [SUBMISSION_HASH + 1]);
            query_batch.delete(QUERY_HEAD);
            write(&self.db, std::mem::take(&mut query_batch))?;
        }
        // Older executions remain validated and available through durable history.
        let cache_start = anchor
            .height
            .saturating_sub(MAX_CACHED_REVISIONS as u64 - 1);
        let finality_start = anchor
            .height
            .saturating_sub(MAX_CACHED_FINALIZATIONS as u64 - 1);
        let window_start = cache_start.min(finality_start).max(floor_height);
        let validated = !rebuild_queries
            && displaced.is_empty()
            && self.validated_through(genesis, anchor.height)?;
        let start = if validated {
            window_start
        } else {
            floor_height
        };
        // A walk from genesis caches the epochs it passes; one from above
        // genesis reads them from the boundaries below its start.
        if start > 1 {
            self.restore_epochs_before(start, light)?;
        }
        tracing::info!(
            anchor = anchor.height,
            floor = floor_height,
            from = start,
            validated,
            "checking finalized history"
        );
        // The first record of a shortened walk follows a validated predecessor.
        let mut previous = (start == 1).then(|| genesis.id());
        for height in start..=anchor.height {
            let bytes = self
                .db
                .get(key(RECORD, height))?
                .context("missing finalized execution history; restore a complete node backup")?;
            let record: Record = borsh::from_slice(&bytes)?;
            let (block, receipts) = record.decode()?;
            ensure!(
                block.height == height && previous.is_none_or(|parent| block.parent == parent),
                "finalized history ancestry mismatch"
            );
            let id = block.id();
            if let Some((floor_height, floor_id)) = floor
                && height == floor_height
            {
                ensure!(
                    id.0 == floor_id,
                    "finalized history does not match its floor"
                );
            }
            if height == anchor.height {
                ensure!(
                    id == anchor_id,
                    "finalized history does not match recovery anchor"
                );
            }
            if rebuild_queries {
                query::index_execution(&mut query_batch, height, &id, &record.receipts);
                query_batch.put(key(BLOCK_ID, height), id.0.0);
                if query_batch.size_in_bytes() >= 1 << 20 {
                    write(&self.db, std::mem::take(&mut query_batch))?;
                }
            } else {
                rewind::restore_displaced(&mut query_batch, height, &record.receipts, &displaced);
            }
            if height >= cache_start {
                let gas_used = receipts.iter().map(|r| r.gas_used).sum();
                index_finalized_block(index, &block, id.0, record.gas_limit, &receipts, gas_used);
            }
            restore_epoch(light, &block);
            // Earlier certificates would be evicted at once; they stay readable in the store.
            if height >= finality_start {
                let finalization = match self.db.get(key(CERTIFICATE, height))? {
                    Some(bytes) => borsh::from_slice::<Option<(u64, Vec<u8>)>>(&bytes)?,
                    None => {
                        let artifacts = lookup(height).await;
                        self.store_finalization(height, artifacts.as_ref())?;
                        artifacts.map(|a| (a.epoch, a.finalization))
                    }
                };
                if let Some((epoch, bytes)) = finalization {
                    light.insert_finalization(
                        id.digest().0,
                        StoredFinalization {
                            epoch,
                            bytes,
                            block: record.block,
                        },
                    );
                }
            }
            previous = Some(id);
        }
        let mut head = self.head.lock();
        ensure!(
            head.0 >= anchor.height,
            "finalized history is behind application state"
        );
        let mut batch = query_batch;
        batch.put(QUERY_HEAD, &anchor_bytes);
        self.retain_proof_suffix(anchor.height, head.0, &mut batch)?;
        for prefix in [RECORD, CERTIFICATE, BLOCK_ID] {
            if let Some(next) = anchor.height.checked_add(1) {
                batch.delete_range(key(prefix, next).as_slice(), &[prefix + 1]);
            }
        }
        batch.put(HEAD, &anchor_bytes);
        batch.put(VALIDATED, &anchor_bytes);
        batch.delete(transfer::IMPORT);
        write(&self.db, batch)?;
        *head = (anchor.height, anchor_id);
        Ok(())
    }
}

pub(crate) fn restore_epoch(index: &LightBlockIndex, block: &Block) {
    if let Some(Payload::EpochInfo(info)) = &block.payload {
        let material =
            EpochMaterial::new(info.output.players().clone(), info.output.public().clone());
        index.insert_epoch_material(
            info.epoch.get(),
            StoredEpochMaterial {
                bytes: material.encode().into(),
            },
        );
    }
}

fn check_receipts(block: &Block, receipts: &[ExecutionReceipt], gas_limit: u64) -> Result<()> {
    ensure!(
        !receipts.iter().any(|r| r.success() && r.refusal.is_some()),
        "refusal on a successful receipt"
    );
    ensure!(
        vera_executor::receipt_commitment(gas_limit, receipts) == block.receipt_commitment,
        "execution receipt commitment mismatch"
    );
    Ok(())
}

fn key(prefix: u8, height: u64) -> [u8; 9] {
    let mut key = [prefix; 9];
    key[1..].copy_from_slice(&height.to_be_bytes());
    key
}

fn store_is_empty(db: &DB) -> Result<bool> {
    db.is_empty()
}

fn write(db: &DB, batch: WriteBatch) -> Result<()> {
    db.write_sync(batch).context("persist finalized history")
}

#[cfg(test)]
mod tests;
