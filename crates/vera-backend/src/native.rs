use std::{collections::hash_map::RandomState, hash::BuildHasher};

use bytes::Bytes;
use commonware_codec::RangeCfg;
use commonware_cryptography::Sha256;
use commonware_glue::stateful::db::{
    DatabaseSet, ManagedDb, Merkleized as _, ReadGuard, Reader, Single, Unmerkleized as _,
};
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::{
    journal::{authenticated, contiguous::variable},
    merkle::mmr,
    qmdb::current::ordered::variable::{Config, Db},
    translator::{OrderedTranslator, Translator},
};
use commonware_utils::{NZU64, NZUsize, bitmap::Readable as _};
use futures::{FutureExt as _, StreamExt as _};
use vera_modules::{
    ModuleState,
    kv_store::InMemoryKvStore,
    module_state::{ModuleChanges, combine_module_roots},
};

use crate::{BackendError, Ctx};

/// Bounded peer transport for native operation-log synchronization.
pub mod p2p;

mod sync_proof;
pub use sync_proof::SyncProof;

pub use vera_permission::current::{MAX_KEY_BYTES, MAX_VALUE_BYTES};

mod evidence;
mod record;
pub use record::record_proof_at;
mod prefix;
pub use prefix::{prefix_page_at, prefix_proof_at};
mod policy;
pub use policy::{policy_prefix_page_at, policy_prefix_proof_at};

mod permission;
pub use permission::{permission_proof, permission_proof_at};
mod snapshot;
pub use snapshot::policy_snapshot_at;

/// Prefix bytes retained by the index; 64-byte prefixes end inside ACP policy IDs.
pub const INDEX_PREFIX_BYTES: usize = 256;

/// Ordered index prefix. Longer shared prefixes remain distinct but scan one bucket.
#[derive(Clone, Debug, Default)]
pub struct KeyPrefix(RandomState);

impl Translator for KeyPrefix {
    type Key = [u8; INDEX_PREFIX_BYTES];
    fn transform(&self, key: &[u8]) -> Self::Key {
        let mut prefix = [0; INDEX_PREFIX_BYTES];
        let len = key.len().min(prefix.len());
        prefix[..len].copy_from_slice(&key[..len]);
        prefix
    }
}

impl OrderedTranslator for KeyPrefix {}

#[cfg(test)]
mod translator_tests {
    use super::{INDEX_PREFIX_BYTES, KeyPrefix, Translator};

    #[test]
    fn translated_prefixes_preserve_order_and_allow_collisions() {
        let translator = KeyPrefix::default();
        let long = vec![1; INDEX_PREFIX_BYTES];
        let mut longer = long.clone();
        longer.push(1);
        let keys = [vec![], vec![0], vec![0, 1], vec![1], long, longer];
        for pair in keys.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(translator.transform(&pair[0]) <= translator.transform(&pair[1]));
        }
        assert_eq!(
            translator.transform(&keys[0]),
            translator.transform(&keys[1])
        );
        assert_eq!(
            translator.transform(&keys[4]),
            translator.transform(&keys[5])
        );
    }
}

impl BuildHasher for KeyPrefix {
    type Hasher = <RandomState as BuildHasher>::Hasher;
    fn build_hasher(&self) -> Self::Hasher {
        self.0.build_hasher()
    }
}

/// One ordered module partition with current-state and operation-log commitments.
pub type NativeDbFor<E> = Db<mmr::Family, E, Vec<u8>, Bytes, Sha256, KeyPrefix, 32, Sequential>;
/// The native partition database over the production tokio context.
pub type NativeDb = NativeDbFor<Ctx>;
type Operation = <NativeDb as commonware_storage::qmdb::sync::Database>::Op;

pub(crate) fn operation_config() -> <Operation as commonware_codec::Read>::Cfg {
    (
        (RangeCfg::new(0..=MAX_KEY_BYTES), ()),
        RangeCfg::new(0..=MAX_VALUE_BYTES),
    )
}
/// ACP, bulletin, identity and native sequence partitions over any qualifying context.
pub type NativeSetFor<E> = (
    Single<NativeDbFor<E>>,
    Single<NativeDbFor<E>>,
    Single<NativeDbFor<E>>,
    Single<NativeDbFor<E>>,
);
/// ACP, bulletin, identity and native sequence partitions.
pub type NativeStateSet = NativeSetFor<Ctx>;
/// Read-only access to the four partitions held by the state processor.
pub type NativeReaders = <NativeStateSet as DatabaseSet<Ctx>>::Readers;
/// Operation-log targets for the four native namespaces.
pub type NativeTargets = <NativeStateSet as DatabaseSet<Ctx>>::SyncTargets;
/// Sealed native records with authenticated current-state roots.
pub type NativeMerkleized = <NativeStateSet as DatabaseSet<Ctx>>::Merkleized;
/// Configuration for the four ordered partitions.
pub type NativeConfig = <NativeStateSet as DatabaseSet<Ctx>>::Config;

#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod faulty_ctx;

/// Acquire partition readers without holding partial guards across a writer wait.
pub async fn read_partitions<T>(
    databases: [&Reader<T>; 4],
) -> Result<[ReadGuard<'_, T>; 4], commonware_glue::stateful::db::Closed> {
    loop {
        // A closed writer invalidates the whole set, even if another writer is busy.
        let [a, b, c, d] = databases.map(|db| db.read().now_or_never().transpose());
        let guards = [a?, b?, c?, d?];
        let Some(busy) = guards.iter().position(Option::is_none) else {
            return Ok(guards.map(Option::unwrap));
        };
        drop(guards);
        drop(databases[busy].read().await?);
    }
}

/// Version of the authenticated state layout: four ordered current-QMDB
/// partitions named `acp`, `bulletin`, `vera` and `nonces`, sealed into each
/// block in that order, in the storage format of the pinned Commonware. A
/// layout with another partition set, order, record placement or storage
/// format takes another version, and a node refuses a data directory
/// initialized under one it does not run.
///
/// Version 2 was the same partitions under Commonware 2026.10, whose QMDB
/// operation encoding and journal differ from the post-quantum stack's.
pub const STATE_LAYOUT_VERSION: u8 = 3;

/// Configure independent journals for the four native namespaces.
pub fn state_config(prefix: &str, cache: CacheRef) -> NativeConfig {
    (
        config(prefix, "acp", cache.clone()),
        config(prefix, "bulletin", cache.clone()),
        config(prefix, "vera", cache.clone()),
        config(prefix, "nonces", cache),
    )
}

fn config(prefix: &str, module: &str, cache: CacheRef) -> <NativeDb as ManagedDb<Ctx>>::Config {
    let prefix = format!("{prefix}-native-{module}");
    Config {
        merkle: authenticated::Config {
            partition: format!("{prefix}-mmr-meta"),
            replay_buffer: NZUsize!(1 << 20),
            strategy: Sequential,
            resident_height: Default::default(),
        },
        log: variable::Config {
            partition: format!("{prefix}-log"),
            items_per_section: NZU64!(1024),
            compression: None,
            codec_config: operation_config(),
            page_cache: cache,
            write_buffer: NZUsize!(1 << 20),
            replay_buffer: NZUsize!(1 << 20),
        },
        grafted_metadata_partition: format!("{prefix}-graft"),
        translator: KeyPrefix::default(),
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
    }
}

/// Validate record size limits and strict key ordering for all four native partitions.
pub fn validate_changes(changes: &ModuleChanges) -> Result<(), BackendError> {
    for entries in changes {
        if entries.iter().any(|(key, value)| {
            key.len() > MAX_KEY_BYTES || value.as_ref().is_some_and(|v| v.len() > MAX_VALUE_BYTES)
        }) {
            return Err(BackendError::InvalidModuleChange(
                "native record exceeds storage limits",
            ));
        }
        if entries.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
            return Err(BackendError::InvalidModuleChange(
                "native change keys must be unique and ordered",
            ));
        }
    }
    Ok(())
}

/// Stage and seal ordered logical changes without modifying committed records.
pub async fn prepare<E>(
    batches: <NativeSetFor<E> as DatabaseSet<E>>::Unmerkleized,
    changes: ModuleChanges,
) -> Result<<NativeSetFor<E> as DatabaseSet<E>>::Merkleized, BackendError>
where
    E: commonware_runtime::Spawner
        + commonware_runtime::Storage
        + commonware_runtime::Clock
        + commonware_runtime::Metrics,
{
    validate_changes(&changes)?;
    let [acp, bulletin, vera, nonces] = changes;
    futures::try_join!(
        seal_partition(batches.0, acp),
        seal_partition(batches.1, bulletin),
        seal_partition(batches.2, vera),
        seal_partition(batches.3, nonces)
    )
}

/// Write `entries` into a single native partition batch and merkleize it.
pub async fn seal_partition<E>(
    mut batch: <NativeDbFor<E> as ManagedDb<E>>::Unmerkleized,
    entries: Vec<(Vec<u8>, Option<Vec<u8>>)>,
) -> Result<<NativeDbFor<E> as ManagedDb<E>>::Merkleized, BackendError>
where
    E: commonware_runtime::Spawner
        + commonware_runtime::Storage
        + commonware_runtime::Clock
        + commonware_runtime::Metrics,
{
    for (key, value) in entries {
        batch = batch.write(key, value.map(Bytes::from));
    }
    batch
        .merkleize()
        .await
        .map_err(|e| BackendError::Storage(e.to_string()))
}

/// Combine current-state roots; operation-log sync targets are a separate commitment.
pub fn state_root(batches: &NativeMerkleized) -> alloy_primitives::B256 {
    combine_module_roots(&[
        batches.0.root().0,
        batches.1.root().0,
        batches.2.root().0,
        batches.3.root().0,
    ])
}

/// Rebuild module query state while the caller excludes concurrent apply/rewind operations.
pub async fn load_modules(set: &NativeReaders) -> Result<ModuleState, BackendError> {
    let (acp, bulletin, vera, nonces) =
        futures::try_join!(load(&set.0), load(&set.1), load(&set.2), load(&set.3))?;
    let modules = ModuleState::from_stores([acp, bulletin, vera, nonces]);
    modules
        .acp
        .validate_restored_state()
        .map_err(|e| BackendError::Storage(e.to_string()))?;
    modules
        .bulletin
        .validate_storage_keys()
        .map_err(|e| BackendError::Storage(e.to_string()))?;
    modules
        .vera
        .validate_restored_tokens()
        .map_err(|e| BackendError::Storage(e.to_string()))?;
    modules
        .vera
        .validate_restored_command_keys()
        .map_err(|error| BackendError::Storage(error.to_string()))?;
    modules
        .vera
        .validate_restored_device_transport()
        .map_err(|error| BackendError::Storage(error.to_string()))?;
    modules
        .vera
        .validate_restored_device_voters()
        .map_err(|error| BackendError::Storage(error.to_string()))?;
    Ok(modules)
}

async fn load(db: &Reader<NativeDb>) -> Result<InMemoryKvStore, BackendError> {
    let db = db.read().await?;
    let end = db.bounds().end;
    let db = &*db;
    let records = futures::stream::try_unfold(
        (db.sync_boundary(), Vec::new().into_iter()),
        move |(mut next, mut pending)| async move {
            loop {
                if let Some(record) = pending.next() {
                    return Ok(Some((record, (next, pending))));
                }
                if next >= end {
                    return Ok(None);
                }
                // The public log reader also returns a proof; avoid materializing index buckets.
                let (_, operations) = db
                    .ops_historical_proof(end, next, NZU64!(32))
                    .await
                    .map_err(|e| BackendError::Storage(e.to_string()))?;
                let mut active = Vec::new();
                for operation in operations {
                    let live = db.bitmap().get_bit(*next);
                    next = next.saturating_add(1);
                    if !live {
                        continue;
                    }
                    match operation {
                        Operation::Update(record) => active.push((record.key, record.value)),
                        Operation::Commit(_, _) => {}
                        Operation::Delete(_) => {
                            return Err(BackendError::Storage(
                                "active deletion in native operation log".into(),
                            ));
                        }
                    }
                }
                pending = active.into_iter();
            }
        },
    );
    InMemoryKvStore::try_from_stream(records.boxed()).await
}

#[cfg(test)]
mod proof_read_tests;

#[cfg(test)]
mod read_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn native_reload_rejects_corrupt_sealed_reader() {
        use commonware_runtime::{Runner as _, Supervisor as _, tokio as runtime};
        use commonware_utils::NZU16;
        use vera_modules::bulletin::keys::sealed_reader_key;

        let directory = tempfile::tempdir().unwrap();
        runtime::Runner::new(runtime::Config::new().with_storage_directory(directory.path()))
            .start(|context| async move {
                let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
                let set = NativeStateSet::init(
                    context.child("reload"),
                    state_config("reload", cache),
                    None,
                )
                .await;
                let readers = set.readers();
                assert!(load_modules(&readers).await.is_ok());
                let changes = [
                    vec![],
                    vec![(
                        sealed_reader_key("bulletin/team", &[1; 32]),
                        Some(vec![255]),
                    )],
                    vec![],
                    vec![],
                ];
                let batch = NativeStateSet::new_batches(&readers).await.unwrap();
                let set = set.apply(prepare(batch, changes).await.unwrap()).await;
                let (_owner, _, barrier) = set.finalize().await;
                assert!(barrier.durable().await);
                let Err(error) = load_modules(&readers).await else {
                    panic!("native reload accepted a corrupt sealed reader");
                };
                assert!(
                    matches!(&error, BackendError::Storage(message)
                        if message.contains("sealed reader state is unreadable")),
                    "{error}"
                );
            });
    }

    #[tokio::test]
    async fn a_closed_partition_fails_the_read_even_when_another_is_busy() {
        use commonware_glue::stateful::db::Writer;
        for closed in [0, 3] {
            let mut owners =
                std::array::from_fn::<_, 4, _>(|_| Some(Writer::new("query-test", ())));
            let readers = owners.each_ref().map(|db| db.as_ref().unwrap().reader());
            let mutation = owners[1]
                .take()
                .unwrap()
                .mutate(|_| std::future::pending::<((), ())>());
            tokio::pin!(mutation);
            assert!(futures::poll!(&mut mutation).is_pending());
            drop(owners[closed].take());
            assert!(matches!(
                read_partitions(readers.each_ref()).now_or_never(),
                Some(Err(_))
            ));
        }
    }

    #[tokio::test]
    async fn partial_partition_reads_never_hold_up_other_writers() {
        use commonware_glue::stateful::db::Writer;
        for blocked in 0..4 {
            let mut owners =
                std::array::from_fn::<_, 4, _>(|_| Some(Writer::new("query-test", ())));
            let databases = owners.each_ref().map(|db| db.as_ref().unwrap().reader());
            let (release, wait) = futures::channel::oneshot::channel();
            let mutation = owners[blocked].take().unwrap().mutate(|db| async move {
                wait.await.unwrap();
                (db, ())
            });
            tokio::pin!(mutation);
            assert!(futures::poll!(&mut mutation).is_pending());
            let readers = read_partitions(databases.each_ref());
            tokio::pin!(readers);
            assert!(futures::poll!(&mut readers).is_pending());
            for owner in owners.iter_mut().filter(|o| o.is_some()) {
                let change = owner.take().unwrap().mutate(|db| async move { (db, ()) });
                *owner = Some(
                    tokio::time::timeout(Duration::from_secs(1), change)
                        .await
                        .unwrap()
                        .0,
                );
            }
            release.send(()).unwrap();
            owners[blocked] = Some(mutation.await.0);
            assert!(matches!(
                futures::poll!(&mut readers),
                std::task::Poll::Ready(Ok(_))
            ));
            drop(owners[blocked].take());
            assert!(read_partitions(databases.each_ref()).await.is_err());
        }
    }
}
