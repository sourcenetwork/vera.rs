//! Node-side handling of proposals and finalized blocks: indexing,
//! subscriptions, gossip headers, node status, and mempool recheck.

use std::{future::Future, pin::Pin, sync::Arc};

use commonware_codec::Encode as _;
use tokio::sync::broadcast;
use tracing::trace;
use vera_app::FinalizedSink;
use vera_consensus::components::InMemoryMempool;
use vera_domain::{Block, GossipHeader, ModuleId};
use vera_executor::{ExecutionReceipt, VeraExecutor};
use vera_indexer::{BlockIndex, LightBlockIndex, StoredFinalization};
use vera_jsonrpc::NodeState;
use vera_permission::RecordProof;

use crate::{
    FinalizedHistory,
    checkpoint_capture::CheckpointCapture,
    finalize::index_finalized_block,
    history::{HistoryRetention, restore_epoch},
    tx_gossip::{SharedValidator, recheck},
};

/// Encoded finalization artifacts fetched from marshal after a block commits.
#[derive(Clone, Debug)]
pub struct FinalizationArtifacts {
    /// Epoch whose public material verifies the certificate.
    pub epoch: u64,
    /// Canonical full finalization bytes served to light clients.
    pub finalization: Vec<u8>,
    /// Canonical recovered certificate bytes gossiped with the header.
    pub certificate: Vec<u8>,
}

/// Async lookup for the finalization marshal persisted at a block height.
pub type FinalizationLookup = Arc<
    dyn Fn(u64) -> Pin<Box<dyn Future<Output = Option<FinalizationArtifacts>> + Send>>
        + Send
        + Sync,
>;

/// Async lookup for a finalized block above a height that marshal holds
/// together with its finalization: it certifies every block below it.
pub(crate) type CertifierLookup = Arc<
    dyn Fn(u64) -> Pin<Box<dyn Future<Output = Option<(Block, FinalizationArtifacts)>> + Send>>
        + Send
        + Sync,
>;

/// What a home's sink checks every finalized block against.
#[derive(Clone)]
struct HeldTerms {
    holders: crate::term::TermHolders,
    certifier: CertifierLookup,
    /// Height through which a finalization by its term's holder certifies
    /// the blocks this sink was handed.
    vouched: Arc<std::sync::atomic::AtomicU64>,
}

/// Everything the node does with a finalized block once its state is readable.
#[derive(Clone)]
pub struct NodeSink {
    history: Arc<FinalizedHistory>,
    index: Arc<BlockIndex>,
    light_index: Arc<LightBlockIndex>,
    headers: broadcast::Sender<GossipHeader>,
    node_state: NodeState,
    finalization_lookup: FinalizationLookup,
    chain_id: u64,
    publisher_index: u32,
    gas_limit: u64,
    executor: VeraExecutor,
    mempool: InMemoryMempool,
    validator: SharedValidator,
    metrics: Option<Arc<crate::finalization_metrics::FinalizationMetrics>>,
    retention: Option<HistoryRetention>,
    devices: Option<crate::DeviceRoster>,
    checkpoint_capture: Option<CheckpointCapture>,
    transport_archive: Option<crate::validator_transport::TransportArchive>,
    device_transport: Option<crate::validator_transport::ValidatorUpgrader>,
    term_holders: Option<HeldTerms>,
    refused: Option<tokio::sync::mpsc::UnboundedSender<crate::TermRefusal>>,
    #[cfg(feature = "fault-injection")]
    crash_directory: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for NodeSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSink").finish_non_exhaustive()
    }
}

/// Inputs to [`NodeSink::new`].
pub struct SinkParts {
    /// Durable execution history used to restore the query indexes.
    pub history: Arc<FinalizedHistory>,
    /// Block, transaction, and receipt index served over RPC.
    pub index: Arc<BlockIndex>,
    /// Public consensus artifacts served to light clients.
    pub light_index: Arc<LightBlockIndex>,
    /// `vera_subscribeHeaders` subscribers.
    pub headers: broadcast::Sender<GossipHeader>,
    /// Node status counters.
    pub node_state: NodeState,
    /// Retrieves marshal's canonical finalization for a committed height.
    pub finalization_lookup: FinalizationLookup,
    /// Chain id stamped on gossip headers.
    pub chain_id: u64,
    /// This node's index in the validator set.
    pub publisher_index: u32,
    /// Block gas limit for indexed headers.
    pub gas_limit: u64,
    /// Executor whose module state is read for native nonces.
    pub executor: VeraExecutor,
    /// Mempool to recheck after each finalized block.
    pub mempool: InMemoryMempool,
    /// Validator to reset after each finalized block.
    pub validator: SharedValidator,
}

impl std::fmt::Debug for SinkParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkParts").finish_non_exhaustive()
    }
}

impl NodeSink {
    /// Let a test stop the process at a crash point; see `crate::crash`.
    #[cfg(feature = "fault-injection")]
    pub(crate) fn with_crash_directory(mut self, directory: std::path::PathBuf) -> Self {
        self.crash_directory = Some(directory);
        self
    }

    pub(crate) fn with_checkpoint_capture(mut self, capture: Option<CheckpointCapture>) -> Self {
        self.checkpoint_capture = capture;
        self
    }

    pub(crate) fn with_transport_archive(
        mut self,
        archive: Option<crate::validator_transport::TransportArchive>,
    ) -> Self {
        self.transport_archive = archive;
        self
    }

    pub(crate) fn with_device_transport(
        mut self,
        upgrader: Option<crate::validator_transport::ValidatorUpgrader>,
    ) -> Self {
        self.device_transport = upgrader;
        self
    }

    pub(crate) fn with_metrics(
        mut self,
        metrics: Option<Arc<crate::finalization_metrics::FinalizationMetrics>>,
    ) -> Self {
        self.metrics = metrics;
        self
    }

    /// Remove finalized history below a retained window after the revisions
    /// the retention's interval selects. `None` keeps all of it.
    pub(crate) const fn with_history_retention(
        mut self,
        retention: Option<HistoryRetention>,
    ) -> Self {
        self.retention = retention;
        self
    }

    /// Admit the account's devices by the list in finalized state, read
    /// again after every block that carries requests.
    pub(crate) fn with_devices(mut self, devices: Option<crate::DeviceRoster>) -> Self {
        self.devices = devices;
        self
    }

    /// Refuse a home's finalized block unless the device holding its term
    /// certified it, sending the refusal to `refused`, whose receiver ends
    /// the node. `certifier` names the finalization that certifies a block
    /// without one of its own.
    pub(crate) fn with_term_holders(
        mut self,
        holders: Option<crate::term::TermHolders>,
        refused: tokio::sync::mpsc::UnboundedSender<crate::TermRefusal>,
        certifier: CertifierLookup,
    ) -> Self {
        self.refused = Some(refused);
        self.term_holders = holders.map(|holders| HeldTerms {
            holders,
            certifier,
            vouched: Arc::default(),
        });
        self
    }

    /// End the node with `refusal`, leaving the block unacknowledged.
    async fn refuse(&self, refusal: crate::TermRefusal) {
        tracing::error!(%refusal, "refusing a finalized block");
        let refused = self
            .refused
            .as_ref()
            .expect("a sink that refuses blocks reports the refusal");
        let _ = refused.send(refusal);
        std::future::pending::<()>().await;
    }

    /// The refusal of a home block that the holder of its term did not
    /// certify.
    ///
    /// A block with a finalization of its own needs the holder's signature
    /// on it. A block that marshal took as an ancestor has none: the
    /// finalization that certifies it is the highest marshal holds, and the
    /// holder of that block's term must have signed it. Nothing is applied
    /// on a signature that cannot be named.
    #[cfg(feature = "post-quantum")]
    async fn unheld(
        &self,
        block: &Block,
        artifacts: Option<&FinalizationArtifacts>,
    ) -> Option<crate::TermRefusal> {
        use std::sync::atomic::Ordering;

        let held = self.term_holders.as_ref()?;
        let capture = self.checkpoint_capture.as_ref()?;
        let name = |block: &Block, artifacts: &FinalizationArtifacts| {
            capture
                .home_signer(block, &artifacts.finalization)
                .map_err(|reason| crate::TermRefusal::Unheld {
                    height: block.height,
                    reason,
                })
        };
        if let Some(artifacts) = artifacts {
            return match name(block, artifacts) {
                Ok(signer) => held.holders.refusal(&signer),
                Err(refusal) => Some(refusal),
            };
        }
        if let Some(refusal) = held.holders.misplaced(block.term, block.height) {
            return Some(refusal);
        }
        if block.height <= held.vouched.load(Ordering::Acquire) {
            return None;
        }
        let uncertified = crate::TermRefusal::Uncertified {
            height: block.height,
        };
        let Some((certifier, artifacts)) = (held.certifier)(block.height).await else {
            return Some(uncertified);
        };
        if certifier.height <= block.height {
            return Some(uncertified);
        }
        match name(&certifier, &artifacts) {
            Ok(signer) => held.holders.refusal(&signer).or_else(|| {
                held.vouched.store(certifier.height, Ordering::Release);
                None
            }),
            Err(refusal) => Some(refusal),
        }
    }

    /// Build the sink from its parts.
    pub fn new(parts: SinkParts) -> Self {
        Self {
            history: parts.history,
            index: parts.index,
            light_index: parts.light_index,
            headers: parts.headers,
            node_state: parts.node_state,
            finalization_lookup: parts.finalization_lookup,
            chain_id: parts.chain_id,
            publisher_index: parts.publisher_index,
            gas_limit: parts.gas_limit,
            executor: parts.executor,
            mempool: parts.mempool,
            validator: parts.validator,
            metrics: None,
            retention: None,
            devices: None,
            checkpoint_capture: None,
            transport_archive: None,
            device_transport: None,
            term_holders: None,
            refused: None,
            #[cfg(feature = "fault-injection")]
            crash_directory: None,
        }
    }
}

/// The refusal a node ends with when the committee a boundary block
/// publishes cannot be kept. A failure of the node's own storage is no
/// refusal: finalization stops before the block is acknowledged.
fn committee_refusal(
    block: &Block,
    error: crate::checkpoint_capture::CaptureError,
) -> crate::TermRefusal {
    use crate::checkpoint_capture::CaptureError;

    let height = block.height;
    match error {
        CaptureError::KeptConflict { epoch } => {
            crate::TermRefusal::CommitteeConflict { epoch, height }
        }
        CaptureError::Uncertified { .. } => crate::TermRefusal::Uncertified { height },
        error if error.is_local() => {
            panic!(
                "save authenticated committee evidence before acknowledging its boundary: {error}"
            )
        }
        error => crate::TermRefusal::CommitteeRefused {
            height,
            reason: error.to_string(),
        },
    }
}

impl FinalizedSink for NodeSink {
    fn finalized_height(&self) -> u64 {
        self.index.head_block_number()
    }

    fn proposed(&self, _block: &Block) {
        self.node_state.inc_proposed();
    }

    fn records_to_capture(&self, block: &Block) -> Vec<(ModuleId, Vec<u8>)> {
        [
            self.checkpoint_capture
                .as_ref()
                .and_then(|capture| capture.record_key(block)),
            self.checkpoint_capture
                .as_ref()
                .and_then(|capture| capture.backup_device_record_key(block)),
            self.transport_archive
                .as_ref()
                .and_then(|archive| archive.record_key(block)),
        ]
        .into_iter()
        .flatten()
        .map(|key| (ModuleId::Vera, key))
        .collect()
    }

    async fn finalized(
        &self,
        block: &Block,
        receipts: Vec<ExecutionReceipt>,
        records: Vec<RecordProof>,
    ) {
        let started = (tracing::enabled!(target: "vera_diagnostics", tracing::Level::DEBUG)
            || tracing::enabled!(target: "vera_publication_diagnostics", tracing::Level::DEBUG)
            || self.metrics.is_some())
        .then(std::time::Instant::now);
        tracing::debug!(target: "vera_diagnostics", height = block.height, "finalized sink started");
        tracing::debug!(target: "vera_publication_diagnostics", height = block.height, "finalized sink started");
        let completed = || {
            if let Some(started) = started {
                let elapsed = started.elapsed();
                if let Some(metrics) = &self.metrics {
                    metrics.callback.observe(elapsed.as_secs_f64());
                }
                let total_us = elapsed.as_micros();
                tracing::debug!(target: "vera_diagnostics", height = block.height, total_us,
                    "finalized sink completed");
                tracing::debug!(target: "vera_publication_diagnostics", height = block.height, total_us,
                    "finalized sink completed");
            }
        };
        // Marshal serves lookups independently of the stateful callback.
        let artifacts = (self.finalization_lookup)(block.height).await;
        #[cfg(feature = "post-quantum")]
        if let Some(refusal) = self.unheld(block, artifacts.as_ref()).await {
            self.refuse(refusal).await;
        }
        let mut records = records.into_iter();
        if let Some(capture) = &self.checkpoint_capture
            && capture.record_key(block).is_some()
        {
            let record = records
                .next()
                .expect("checkpoint boundary has a captured record");
            let backup_device = capture.backup_device_record_key(block).map(|_| {
                records
                    .next()
                    .expect("successor boundary has a captured backup device record")
            });
            // A boundary that marshal took as an ancestor has no
            // finalization of its own: the committee it publishes must be
            // the one a later finalization already certified.
            let outcome = match artifacts.as_ref() {
                Some(artifacts) => {
                    let material = self.light_index.get_epoch_material(artifacts.epoch);
                    capture
                        .persist(
                            block,
                            &artifacts.finalization,
                            material.as_ref(),
                            record,
                            backup_device,
                        )
                        .await
                }
                None => capture.agree(block, &record),
            };
            if let Err(error) = outcome {
                self.refuse(committee_refusal(block, error)).await;
            }
        }
        if let (Some(archive), Some(record)) = (&self.transport_archive, records.next()) {
            if let Some(artifacts) = &artifacts {
                let material = if self
                    .checkpoint_capture
                    .as_ref()
                    .is_some_and(|capture| artifacts.epoch >= capture.activation_epoch().get())
                {
                    None
                } else {
                    self.light_index.get_epoch_material(artifacts.epoch)
                };
                let epoch_material = material
                    .as_ref()
                    .map_or(&[][..], |entry| entry.bytes.as_ref());
                let revision = vera_domain::LightBlock::from_parts(
                    block,
                    &artifacts.finalization,
                    epoch_material,
                );
                if let Err(error) = archive.persist(revision, record).await {
                    tracing::warn!(%error, height = block.height, "cannot retain transport proof");
                }
            } else {
                archive.reject_uncertified_boundary(block.height);
                tracing::warn!(
                    height = block.height,
                    "transport boundary has no finalization proof"
                );
            }
        }
        let lookup_elapsed = started.map(|started| started.elapsed());
        if let Some((metrics, lookup_elapsed)) = self.metrics.as_ref().zip(lookup_elapsed) {
            metrics.lookup.observe(lookup_elapsed.as_secs_f64());
        }
        let history = self.history.clone();
        let persisted = block.clone();
        let gas_limit = self.gas_limit;
        let metrics = self.metrics.clone();
        let enqueued = metrics.as_ref().map(|_| std::time::Instant::now());
        let (receipts, artifacts) = ::tokio::task::spawn_blocking(move || {
            if let Some((metrics, enqueued)) = metrics.as_ref().zip(enqueued) {
                metrics
                    .blocking_queue
                    .observe(enqueued.elapsed().as_secs_f64());
            }
            let writing = metrics.as_ref().map(|_| std::time::Instant::now());
            history.append_finalized(&persisted, &receipts, gas_limit, artifacts.as_ref())?;
            if let Some((metrics, writing)) = metrics.as_ref().zip(writing) {
                metrics
                    .history_append
                    .observe(writing.elapsed().as_secs_f64());
            }
            Ok::<_, anyhow::Error>((receipts, artifacts))
        })
        .await
        .expect("finalized history writer stopped")
        .expect("persist finalized execution before publication");
        #[cfg(feature = "fault-injection")]
        if let Some(directory) = &self.crash_directory
            && !block.txs.is_empty()
        {
            crate::crash::point(directory, "history-before-index");
        }
        let persisted_elapsed = started.map(|started| started.elapsed());
        self.node_state.inc_finalized();
        // Before the receipt is served: a host that saw a device change
        // finalize finds it applied.
        if let Some(upgrader) = &self.device_transport
            && (!block.txs.is_empty()
                || upgrader.device_transport_proof_height() == Some(block.height))
        {
            upgrader.refresh_device_transports(self.executor.modules(), block.height);
        }
        if !block.txs.is_empty()
            && let Some(devices) = &self.devices
        {
            devices.read(self.executor.modules());
        }

        let gas_used = receipts.iter().map(|r| r.gas_used).sum();
        // One identifier serves indexing, subscriptions, the header and the light index.
        let id = block.id();
        index_finalized_block(
            &self.index,
            block,
            id.0,
            self.gas_limit,
            &receipts,
            gas_used,
        );
        self.node_state.record_finalized(
            block.height,
            block.context.round.epoch().get(),
            block.context.round.view().get(),
        );
        self.node_state.notify_proof_progress();
        if let Some(((started, lookup), persisted)) =
            started.zip(lookup_elapsed).zip(persisted_elapsed)
        {
            let index_us = (started.elapsed() - persisted).as_micros();
            tracing::debug!(target: "vera_publication_diagnostics", height = block.height,
                transactions = block.txs.len(), lookup_us = lookup.as_micros(),
                history_us = (persisted - lookup).as_micros(), index_us,
                "finalized revision publication");
            tracing::debug!(target: "vera_diagnostics", height = block.height,
                transactions = block.txs.len(), lookup_us = lookup.as_micros(),
                history_us = (persisted - lookup).as_micros(), index_us,
                "finalized revision publication");
        }
        restore_epoch(&self.light_index, block);
        let height = block.height;
        if let Some(artifacts) = artifacts {
            let mut header = GossipHeader::from_block_with_hash(
                block,
                id.0,
                self.chain_id,
                self.publisher_index,
            );
            header.set_signature(&artifacts.certificate);
            self.light_index.insert_finalization(
                id.digest().0,
                StoredFinalization {
                    epoch: artifacts.epoch,
                    bytes: artifacts.finalization,
                    block: block.encode().to_vec(),
                },
            );
            if self.headers.send(header).is_err() {
                trace!(height, "no headers subscribers");
            }
        } else {
            trace!(height, "no direct finalization certificate in marshal");
        }
        self.node_state.notify_proof_progress();
        if let Some(retention) = self.retention.filter(|retention| retention.due(height)) {
            let history = self.history.clone();
            // A store that fails this write would fail the next append too.
            let floor = ::tokio::task::spawn_blocking(move || history.maintain(&retention))
                .await
                .expect("finalized history pruner stopped")
                .expect("prune finalized history below the retained window");
            self.node_state.set_history_floor(floor);
        }

        let nonces = self
            .executor
            .modules()
            .read()
            .map(|m| m.nonces.clone())
            .unwrap_or_default();
        recheck(&self.mempool, &self.validator, nonces).await;
        completed();
    }
}
