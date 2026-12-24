//! Per-partition speculative transitions that skip empty QMDB commits.
//!
//! Calling `UnmerkleizedBatch::merkleize` on Commonware's `current` QMDB
//! unconditionally appends a `Commit` operation to the partition's
//! operation log, mutating both `ops_root` and the canonical current-state
//! root even when zero keys changed. Carrying forward an unchanged partition's
//! parent commitment keeps its root and sync target constant across empty
//! blocks and partial-partition writes while preserving speculative batch
//! lineage for pipelined consensus.

use commonware_cryptography::sha256::Digest;
use commonware_glue::stateful::db::{DatabaseSet as _, ManagedDb, Merkleized as _, Reader, Single};
use commonware_storage::{
    merkle::mmr,
    qmdb::{Error as QmdbError, sync::Target},
};
use commonware_utils::non_empty_range;
use vera_backend::{
    BackendError, Ctx,
    native::{self, NativeDb},
};

pub(super) type NativeMerkleized = <NativeDb as ManagedDb<Ctx>>::Merkleized;
pub(super) type NativeTarget = <NativeDb as ManagedDb<Ctx>>::SyncTarget;

/// Pending state for one native QMDB partition.
pub(super) enum PartitionPending {
    /// Built over an applied partition state, either directly from `new_batches`
    /// or forked across unchanged ancestors above that applied state.
    Base {
        db: Reader<NativeDb>,
        root: Digest,
        target: NativeTarget,
    },
    /// Forked from an unapplied merkleized ancestor batch.
    Child {
        db: Reader<NativeDb>,
        parent: NativeMerkleized,
    },
}

/// Sealed state for one native QMDB partition.
#[derive(Clone)]
pub(super) enum PartitionSealed {
    /// This revision mutated the partition and produced a new batch to apply.
    Changed {
        db: Reader<NativeDb>,
        batch: NativeMerkleized,
    },
    /// This revision did not mutate the partition; its state matches an unapplied ancestor.
    UnchangedChild {
        db: Reader<NativeDb>,
        parent: NativeMerkleized,
    },
    /// This revision did not mutate the partition; its state matches the applied base.
    UnchangedBase {
        db: Reader<NativeDb>,
        root: Digest,
        target: NativeTarget,
    },
}

impl PartitionPending {
    pub(super) fn from_base(db: &Reader<NativeDb>, guard: &NativeDb) -> Self {
        Self::Base {
            db: db.clone(),
            root: guard.root(),
            target: guard.sync_target(),
        }
    }

    /// Seal logical changes for this partition without appending an empty `Commit`.
    pub(super) async fn seal(
        self,
        entries: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) -> Result<PartitionSealed, BackendError> {
        if entries.is_empty() {
            return match self {
                Self::Base { db, root, target } => {
                    let guard = db.read().await?;
                    if guard.sync_target() != target || guard.root() != root {
                        return Err(BackendError::Storage(
                            QmdbError::<mmr::Family>::StaleBatch.to_string(),
                        ));
                    }
                    drop(guard);
                    Ok(PartitionSealed::UnchangedBase { db, root, target })
                }
                Self::Child { db, parent } => {
                    // Release the ancestor batch once it has already been applied so continuous
                    // empty pipelining does not pin historical CurrentMerkleized handles in RAM.
                    let applied = {
                        let guard = db.read().await?;
                        let current = guard.sync_target();
                        (NativeDb::matches_sync_target(&parent, &current)
                            && guard.root() == parent.root())
                        .then_some(current)
                    };
                    if let Some(target) = applied {
                        let root = parent.root();
                        drop(parent);
                        return Ok(PartitionSealed::UnchangedBase { db, root, target });
                    }
                    Ok(PartitionSealed::UnchangedChild { db, parent })
                }
            };
        }
        match self {
            Self::Base { db, root, target } => {
                {
                    let guard = db.read().await?;
                    if guard.sync_target() != target || guard.root() != root {
                        return Err(BackendError::Storage(
                            QmdbError::<mmr::Family>::StaleBatch.to_string(),
                        ));
                    }
                }
                let batch = <NativeDb as ManagedDb<Ctx>>::new_batch(db.clone()).await?;
                let merkleized = native::seal_partition(batch, entries).await?;
                if merkleized.bounds().base.size != *target.range.end()
                    || merkleized.bounds().base.root != target.root
                {
                    return Err(BackendError::Storage(
                        QmdbError::<mmr::Family>::StaleBatch.to_string(),
                    ));
                }
                Ok(PartitionSealed::Changed {
                    db,
                    batch: merkleized,
                })
            }
            Self::Child { db, parent } => {
                // Keep the parent handle alive until merkleize finishes reading ancestor state.
                let batch = parent.new_batch();
                let merkleized = native::seal_partition(batch, entries).await?;
                drop(parent);
                Ok(PartitionSealed::Changed {
                    db,
                    batch: merkleized,
                })
            }
        }
    }
}

impl PartitionSealed {
    #[cfg(test)]
    pub(super) const fn is_unchanged_base(&self) -> bool {
        matches!(self, Self::UnchangedBase { .. })
    }

    pub(super) fn root(&self) -> Digest {
        match self {
            Self::Changed { batch, .. } | Self::UnchangedChild { parent: batch, .. } => {
                batch.root()
            }
            Self::UnchangedBase { root, .. } => *root,
        }
    }

    pub(super) fn sync_target(&self) -> NativeTarget {
        match self {
            Self::Changed { batch, .. } | Self::UnchangedChild { parent: batch, .. } => Target {
                root: batch.ops_root(),
                range: non_empty_range!(batch.sync_boundary(), batch.bounds().tip.size),
            },
            Self::UnchangedBase { target, .. } => target.clone(),
        }
    }

    pub(super) fn matches_sync_target(&self, target: &NativeTarget) -> bool {
        match self {
            Self::Changed { batch, .. } | Self::UnchangedChild { parent: batch, .. } => {
                NativeDb::matches_sync_target(batch, target)
            }
            Self::UnchangedBase {
                target: current, ..
            } => current == target,
        }
    }

    pub(super) fn fork(&self) -> PartitionPending {
        match self {
            Self::Changed { db, batch } | Self::UnchangedChild { db, parent: batch } => {
                PartitionPending::Child {
                    db: db.clone(),
                    parent: batch.clone(),
                }
            }
            Self::UnchangedBase { db, root, target } => PartitionPending::Base {
                db: db.clone(),
                root: *root,
                target: target.clone(),
            },
        }
    }

    pub(super) async fn apply(self, db: Single<NativeDb>) -> Single<NativeDb> {
        match self {
            Self::Changed { batch, .. } => {
                return db.apply(batch).await;
            }
            Self::UnchangedChild { parent, .. } => {
                let reader = db.reader();
                let guard = reader.read().await.expect("live partition writer");
                let current = guard.sync_target();
                assert!(
                    NativeDb::matches_sync_target(&parent, &current)
                        && guard.root() == parent.root(),
                    "unchanged child batch does not match applied partition state",
                );
            }
            Self::UnchangedBase { root, target, .. } => {
                let reader = db.reader();
                let guard = reader.read().await.expect("live partition writer");
                assert_eq!(
                    guard.sync_target(),
                    target,
                    "unchanged base batch target does not match applied partition state",
                );
                assert_eq!(
                    guard.root(),
                    root,
                    "unchanged base batch root does not match applied partition state",
                );
            }
        }
        db
    }
}
