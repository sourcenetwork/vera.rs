//! Ordered module persistence with query-state publication after database transitions.

use commonware_cryptography::sha256::Digest;
use commonware_glue::stateful::db::{
    Anchor, Barrier, Closed, DatabaseSet, Single, StateSyncSet, SyncEngineConfig, TipUpdate,
};
use commonware_utils::channel::ring;
use vera_backend::{
    Ctx,
    native::{self, NativeConfig, NativeDb, NativeReaders},
};
use vera_domain::Tx;
use vera_executor::{
    BlockContext, ExecutionOutcome, ExecutionReceipt, ModuleSnapshot, VeraExecutor,
};

use crate::AppError;

type SyncHandoff = Box<
    dyn FnOnce(Anchor<Digest>) -> futures::future::BoxFuture<'static, Result<(), String>> + Send,
>;

/// The ordered native partitions and their commitment, coordinated by Commonware as one set.
pub type OrderedDatabases = (
    Single<NativeDb>,
    Single<NativeDb>,
    Single<NativeDb>,
    Single<NativeDb>,
    Single<commitment::Commitment>,
);
type Pending = (
    partition::PartitionPending,
    partition::PartitionPending,
    partition::PartitionPending,
    partition::PartitionPending,
);
type Sealed = (
    partition::PartitionSealed,
    partition::PartitionSealed,
    partition::PartitionSealed,
    partition::PartitionSealed,
    commitment::Commitment,
);
type Config = <OrderedDatabases as DatabaseSet<Ctx>>::Config;
/// Four operation-log targets and the commitment selected by one authenticated revision.
pub type OrderedTargets = <OrderedDatabases as DatabaseSet<Ctx>>::SyncTargets;

mod commitment;
mod durability;
#[cfg(feature = "fault-injection")]
mod faults;
mod partition;
pub use commitment::Commitment;
mod checkpoint;
pub use checkpoint::OrderedCheckpoint;

/// Storage configuration and the trusted startup recovery selection.
pub struct OrderedConfig {
    databases: Config,
    executor: VeraExecutor,
    recovery: Option<OrderedTargets>,
    marshal_recovery: bool,
    sync_handoff: Option<SyncHandoff>,
}

impl std::fmt::Debug for OrderedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderedConfig")
            .field("recovery", &self.recovery)
            .finish_non_exhaustive()
    }
}

impl OrderedConfig {
    /// Finish dependent durable recovery before synced databases reach the processor.
    /// The callback receives the final selected anchor, which may advance during transfer.
    #[must_use]
    pub fn with_sync_handoff<F, Fut>(mut self, handoff: F) -> Self
    where
        F: FnOnce(Anchor<Digest>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        self.sync_handoff = Some(Box::new(move |anchor| Box::pin(handoff(anchor))));
        self
    }

    /// Let the stateful actor align journals to marshal's durable anchor before publication.
    /// The in-memory commitment starts unset, forcing its startup target comparison to rewind.
    #[must_use]
    pub const fn recover_from_marshal(mut self) -> Self {
        self.recovery = None;
        self.marshal_recovery = true;
        self
    }

    /// Recover existing journals to targets authenticated by the caller before publication.
    /// Sync uses the targets supplied to `StateSyncSet::sync` instead of this startup selection.
    #[must_use]
    pub const fn recover_to(mut self, targets: OrderedTargets) -> Self {
        self.recovery = Some(targets);
        self.marshal_recovery = false;
        self
    }
}

/// Pending storage and logical module state from the same parent.
pub struct OrderedPending {
    databases: Pending,
    modules: ModuleSnapshot,
}

/// Sealed storage and the corresponding logical module state.
#[derive(Clone)]
pub struct OrderedSealed {
    databases: Sealed,
    modules: ModuleSnapshot,
    height: u64,
    pub(crate) receipts: Option<std::sync::Arc<[ExecutionReceipt]>>,
}

/// Ordered storage lifecycle for native execution, independent of application callbacks.
///
/// Database mutations must not overlap, as required by `DatabaseSet`. Queries over
/// logical modules keep the previous snapshot until all partition mutations finish.
pub struct OrderedState {
    databases: OrderedDatabases,
    executor: VeraExecutor,
    diagnostic_height: std::sync::Arc<parking_lot::Mutex<Option<u64>>>,
    durability_metrics: durability::DurabilityMetrics,
}

impl std::fmt::Debug for OrderedPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderedPending").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for OrderedSealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderedSealed")
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for OrderedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderedState")
            .field("deployment", &self.executor.chain_id())
            .finish_non_exhaustive()
    }
}

impl OrderedSealed {
    /// Operation-log targets authenticated by the revision that selects these batches.
    pub fn sync_targets(&self) -> <OrderedState as DatabaseSet<Ctx>>::SyncTargets {
        let db = &self.databases;
        (
            db.0.sync_target(),
            db.1.sync_target(),
            db.2.sync_target(),
            db.3.sync_target(),
            db.4.0,
        )
    }
}

#[cfg(test)]
mod tests;

/// Configure the authenticated native journals alongside their executor.
pub fn ordered_config(native: NativeConfig, executor: VeraExecutor) -> OrderedConfig {
    OrderedConfig {
        databases: (native.0, native.1, native.2, native.3, ()),
        executor,
        recovery: None,
        marshal_recovery: false,
        sync_handoff: None,
    }
}

impl OrderedState {
    /// Shared ordered module partitions for verified reads and peer serving.
    pub fn native_databases(&self) -> NativeReaders {
        (
            self.databases.0.reader(),
            self.databases.1.reader(),
            self.databases.2.reader(),
            self.databases.3.reader(),
        )
    }

    /// Open fresh storage, or rewind existing journals before publishing query state.
    ///
    /// Unanchored existing state is rejected. A failed partition rewind is fatal,
    /// matching Commonware's `DatabaseSet` recovery contract.
    pub async fn open(context: Ctx, config: OrderedConfig) -> Result<Self, AppError> {
        if config.marshal_recovery {
            return Err(AppError::Execution(
                "marshal recovery requires the stateful actor".into(),
            ));
        }
        let durability_metrics = durability::DurabilityMetrics::register(&context);
        let databases = Box::pin(OrderedDatabases::init(
            context,
            config.databases,
            config.recovery.clone(),
        ))
        .await;
        match config.recovery {
            Some(targets) => {
                if databases.committed_targets().await != targets {
                    return Err(AppError::RootMismatch("ordered recovery targets"));
                }
            }
            None if databases.committed_targets().await
                != OrderedDatabases::initial_sync_targets() =>
            {
                return Err(AppError::Execution(
                    "existing ordered state requires an authenticated recovery target".into(),
                ));
            }
            None => {}
        }
        Self::restore(databases, config.executor, durability_metrics).await
    }

    async fn restore(
        databases: OrderedDatabases,
        executor: VeraExecutor,
        durability_metrics: durability::DurabilityMetrics,
    ) -> Result<Self, AppError> {
        Self::check_module_root(&databases).await?;
        Self::hydrate(databases, executor, durability_metrics).await
    }

    async fn hydrate(
        databases: OrderedDatabases,
        executor: VeraExecutor,
        durability_metrics: durability::DurabilityMetrics,
    ) -> Result<Self, AppError> {
        let set = Self {
            databases,
            executor,
            diagnostic_height: std::sync::Arc::default(),
            durability_metrics,
        };
        set.reload().await?;
        Ok(set)
    }

    async fn check_module_root(databases: &OrderedDatabases) -> Result<(), AppError> {
        let expected = databases
            .4
            .reader()
            .read()
            .await
            .expect("live partition writer")
            .0;
        match expected {
            Some(root) if Self::module_root(databases).await.0 == root.0 => Ok(()),
            None if databases.committed_targets().await
                == OrderedDatabases::initial_sync_targets() =>
            {
                Ok(())
            }
            _ => Err(AppError::RootMismatch("ordered recovery module root")),
        }
    }

    async fn module_root(databases: &OrderedDatabases) -> alloy_primitives::B256 {
        vera_modules::module_state::combine_module_roots(&[
            databases
                .0
                .reader()
                .read()
                .await
                .expect("live partition writer")
                .root()
                .0,
            databases
                .1
                .reader()
                .read()
                .await
                .expect("live partition writer")
                .root()
                .0,
            databases
                .2
                .reader()
                .read()
                .await
                .expect("live partition writer")
                .root()
                .0,
            databases
                .3
                .reader()
                .read()
                .await
                .expect("live partition writer")
                .root()
                .0,
        ])
    }

    async fn reload(&self) -> Result<(), AppError> {
        let modules = native::load_modules(&self.native_databases()).await?;
        self.executor.set_base_modules(modules);
        Ok(())
    }

    /// Execute and seal a branch without changing applied storage or query maps.
    pub async fn execute(
        &self,
        parent: OrderedPending,
        context: &BlockContext,
        txs: &[Tx],
    ) -> Result<(OrderedSealed, ExecutionOutcome), AppError> {
        Self::execute_on(&self.executor, parent, context, txs).await
    }

    pub(crate) async fn execute_on(
        executor: &VeraExecutor,
        parent: OrderedPending,
        context: &BlockContext,
        txs: &[Tx],
    ) -> Result<(OrderedSealed, ExecutionOutcome), AppError> {
        let (acp, bulletin, vera, nonces) = parent.databases;
        let tx_bytes: Vec<alloy_primitives::Bytes> =
            txs.iter().map(|tx| tx.bytes.clone()).collect();
        let (mut outcome, modules) =
            executor.execute_with_modules(context, &tx_bytes, parent.modules.clone())?;
        let changes = modules.changes_from(&parent.modules);
        native::validate_changes(&changes)?;
        let [acp_changes, bulletin_changes, vera_changes, nonces_changes] = changes;
        let (acp, bulletin, vera, nonces) = futures::try_join!(
            acp.seal(acp_changes),
            bulletin.seal(bulletin_changes),
            vera.seal(vera_changes),
            nonces.seal(nonces_changes),
        )?;
        outcome.module_state_root = vera_modules::module_state::combine_module_roots(&[
            acp.root().0,
            bulletin.root().0,
            vera.root().0,
            nonces.root().0,
        ]);
        if context
            .expected_module_state_root
            .is_some_and(|root| root != outcome.module_state_root)
        {
            return Err(AppError::RootMismatch("ordered module state"));
        }
        Ok((
            OrderedSealed {
                databases: (
                    acp,
                    bulletin,
                    vera,
                    nonces,
                    commitment::Commitment(Some(Digest::from(outcome.module_state_root.0))),
                ),
                modules,
                height: context.height,
                receipts: None,
            },
            outcome,
        ))
    }
}

type Wire = vera_backend::p2p::WireDatabase<NativeDb>;
/// Immutable peer-serving revisions from one complete apply.
pub type OrderedSnapshots = (Wire, Wire, Wire, Wire);
fn wire_snapshots(s: <OrderedDatabases as DatabaseSet<Ctx>>::Snapshots) -> OrderedSnapshots {
    (
        Wire::new(s.0),
        Wire::new(s.1),
        Wire::new(s.2),
        Wire::new(s.3),
    )
}

impl DatabaseSet<Ctx> for OrderedState {
    type Snapshots = OrderedSnapshots;
    type Unmerkleized = OrderedPending;
    type Merkleized = OrderedSealed;
    type Readers = (NativeReaders, VeraExecutor);
    type Config = OrderedConfig;
    type SyncTargets = OrderedTargets;

    async fn init(
        context: Ctx,
        mut config: Self::Config,
        expected: Option<Self::SyncTargets>,
    ) -> Self {
        if config.marshal_recovery {
            let durability_metrics = durability::DurabilityMetrics::register(&context);
            let databases =
                Box::pin(OrderedDatabases::init(context, config.databases, expected)).await;
            return Self::restore(databases, config.executor, durability_metrics)
                .await
                .expect("restore authenticated module state");
        }
        if let Some(expected) = expected {
            if let Some(configured) = &config.recovery {
                assert_eq!(
                    configured, &expected,
                    "conflicting ordered recovery targets"
                );
            }
            config.recovery = Some(expected);
        }
        Box::pin(Self::open(context, config))
            .await
            .expect("recover ordered module state")
    }

    fn initial_sync_targets() -> Self::SyncTargets {
        OrderedDatabases::initial_sync_targets()
    }

    async fn new_batches((db, executor): &Self::Readers) -> Result<OrderedPending, Closed> {
        let [acp, bulletin, vera, nonces] =
            native::read_partitions([&db.0, &db.1, &db.2, &db.3]).await?;
        let databases = (
            partition::PartitionPending::from_base(&db.0, &acp),
            partition::PartitionPending::from_base(&db.1, &bulletin),
            partition::PartitionPending::from_base(&db.2, &vera),
            partition::PartitionPending::from_base(&db.3, &nonces),
        );
        let modules = executor.snapshot();
        drop((acp, bulletin, vera, nonces));
        Ok(OrderedPending { databases, modules })
    }

    fn fork_batches(parent: &OrderedSealed) -> OrderedPending {
        OrderedPending {
            databases: (
                parent.databases.0.fork(),
                parent.databases.1.fork(),
                parent.databases.2.fork(),
                parent.databases.3.fork(),
            ),
            modules: parent.modules.clone(),
        }
    }

    fn matches_sync_targets(batches: &OrderedSealed, targets: &Self::SyncTargets) -> bool {
        batches.databases.0.matches_sync_target(&targets.0)
            && batches.databases.1.matches_sync_target(&targets.1)
            && batches.databases.2.matches_sync_target(&targets.2)
            && batches.databases.3.matches_sync_target(&targets.3)
            && batches.databases.4.0 == targets.4
    }

    fn readers(&self) -> Self::Readers {
        (self.native_databases(), self.executor.clone())
    }

    async fn apply(mut self, batches: OrderedSealed) -> Self {
        let started = (tracing::enabled!(target: "vera_diagnostics", tracing::Level::DEBUG)
            || tracing::enabled!(target: "vera_publication_diagnostics", tracing::Level::DEBUG)
            || tracing::enabled!(target: "vera_resource_diagnostics", tracing::Level::DEBUG))
        .then(std::time::Instant::now);
        #[cfg(feature = "fault-injection")]
        let changed = batches
            .modules
            .changes_from(&self.executor.snapshot())
            .iter()
            .any(|changes| !changes.is_empty());
        #[cfg(feature = "fault-injection")]
        {
            self =
                Box::pin(self.apply_with_faults(batches.databases, batches.height, changed)).await;
        }
        #[cfg(not(feature = "fault-injection"))]
        {
            self.databases = Box::pin(async {
                futures::join!(
                    batches.databases.0.apply(self.databases.0),
                    batches.databases.1.apply(self.databases.1),
                    batches.databases.2.apply(self.databases.2),
                    batches.databases.3.apply(self.databases.3),
                    self.databases.4.apply(batches.databases.4),
                )
            })
            .await;
        }
        let applied = started.map(|started| started.elapsed());
        self.executor.publish_snapshot(batches.modules);
        if let Some((started, applied)) = started.zip(applied) {
            let publication = started.elapsed() - applied;
            self.durability_metrics.apply.observe(applied.as_secs_f64());
            *self.diagnostic_height.lock() = Some(batches.height);
            tracing::debug!(target: "vera_diagnostics", height = batches.height,
                database_apply_us = applied.as_micros(),
                publication_us = publication.as_micros(),
                "finalized state apply");
            tracing::debug!(target: "vera_publication_diagnostics", height = batches.height,
                database_apply_us = applied.as_micros(),
                publication_us = publication.as_micros(),
                "finalized state apply");
        }
        self
    }

    async fn snapshot(mut self) -> (Self, Self::Snapshots) {
        let (db, snapshots) = self.databases.snapshot().await;
        self.databases = db;
        (self, wire_snapshots(snapshots))
    }

    async fn finalize(mut self) -> (Self, Self::Snapshots, Barrier) {
        let started = (tracing::enabled!(target: "vera_diagnostics", tracing::Level::DEBUG)
            || tracing::enabled!(target: "vera_publication_diagnostics", tracing::Level::DEBUG)
            || tracing::enabled!(target: "vera_resource_diagnostics", tracing::Level::DEBUG))
        .then(std::time::Instant::now);
        let (db, snapshots, barrier) = Box::pin(self.databases.finalize()).await;
        self.databases = db;
        let snapshots = wire_snapshots(snapshots);
        let Some(started) = started else {
            return (self, snapshots, barrier);
        };
        let height = *self.diagnostic_height.lock();
        let sync_start_us = started.elapsed().as_micros();
        tracing::debug!(target: "vera_diagnostics", ?height, sync_start_us,
            "finalized state synchronization started");
        tracing::debug!(target: "vera_publication_diagnostics", ?height, sync_start_us,
            "finalized state synchronization started");
        let barrier = durability::observe(
            barrier,
            height,
            started,
            Some(self.durability_metrics.clone()),
        );
        (self, snapshots, barrier)
    }

    async fn prune(mut self, targets: &Self::SyncTargets) -> Self {
        self.databases = self.databases.prune(targets).await;
        tracing::info!(target: "vera_storage", "pruned state journals");
        self
    }

    async fn committed_targets(&self) -> Self::SyncTargets {
        self.databases.committed_targets().await
    }
}

impl<R: Send + 'static> StateSyncSet<Ctx, R> for OrderedState
where
    OrderedDatabases: StateSyncSet<Ctx, R, Error = String>,
{
    type Error = String;

    async fn sync<H: commonware_cryptography::Digest>(
        context: Ctx,
        config: Self::Config,
        sources: R,
        anchor: Anchor<H>,
        targets: Self::SyncTargets,
        tip_updates: ring::Receiver<TipUpdate<H, Self::SyncTargets>>,
        sync_config: SyncEngineConfig,
    ) -> Result<(Self, Anchor<H>), String> {
        tracing::debug!(target: "vera_diagnostics", height = %anchor.height,
            "snapshot database transfer started");
        let durability_metrics = durability::DurabilityMetrics::register(&context);
        let (databases, anchor) = Box::pin(OrderedDatabases::sync(
            context,
            config.databases,
            sources,
            anchor,
            targets,
            tip_updates,
            sync_config,
        ))
        .await?;
        tracing::debug!(target: "vera_diagnostics", height = %anchor.height,
            "snapshot database transfer completed");
        Self::check_module_root(&databases)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(handoff) = config.sync_handoff {
            tracing::debug!(target: "vera_diagnostics", height = %anchor.height,
                "snapshot history handoff started");
            let digest = anchor
                .digest
                .as_ref()
                .try_into()
                .map_err(|_| "invalid anchor digest length")?;
            handoff(Anchor {
                height: anchor.height,
                round: anchor.round,
                digest: Digest(digest),
            })
            .await?;
            tracing::debug!(target: "vera_diagnostics", height = %anchor.height,
                "snapshot history handoff completed");
        }
        let state = Self::hydrate(databases, config.executor, durability_metrics)
            .await
            .map_err(|e| e.to_string())?;
        tracing::debug!(target: "vera_diagnostics", height = %anchor.height,
            "snapshot query state hydrated");
        Ok((state, anchor))
    }
}
