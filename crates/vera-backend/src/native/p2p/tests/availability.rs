use super::*;
use commonware_glue::stateful::db::ManagedDb as _;

async fn write_revision(source: Single<NativeDb>, revision: u8) -> Single<NativeDb> {
    let mut batch = Single::<NativeDb>::new_batches(&source.reader())
        .await
        .unwrap();
    for i in 0..128 {
        batch = batch.write(
            format!("key/{i:04}").into_bytes(),
            Some(Bytes::from(vec![revision; 256])),
        );
    }
    commit(source, batch).await.0
}

#[test]
fn peer_sync_retries_after_pruning_without_a_target_update() {
    let directory = tempfile::tempdir().unwrap();
    let config = tokio::Config::new().with_storage_directory(directory.path());
    tokio::Runner::new(config).start(|context| async move {
        ::tokio::time::timeout(Duration::from_secs(30), async {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            let available = Single::<NativeDb>::init(
                context.child("available"),
                state_config("available", cache.clone()).0,
                None,
            )
            .await;
            let available = write_revision(available, 0).await;
            let target = available.committed_targets().await;
            let root = available.reader().read().await.unwrap().root();
            let pruned = Single::<NativeDb>::init(
                context.child("pruned"),
                state_config("pruned", cache.clone()).0,
                None,
            )
            .await;
            let mut pruned = write_revision(pruned, 0).await;
            assert_eq!(pruned.committed_targets().await, target);
            for revision in 1..11 {
                pruned = write_revision(pruned, revision).await;
            }
            let floor = pruned.committed_targets().await;
            assert!(floor.range.start() > target.range.start());
            let (_pruned, pruned) = pruned.prune(&floor).await.snapshot().await;
            assert!(
                pruned
                    .serve(Request::Boundary {
                        size: target.range.end(),
                        start: target.range.start(),
                    })
                    .await
                    .is_err()
            );

            let peers = testing::Peers::start(&context, [WireDatabase::new(pruned)]);
            let (_updates, updates_rx) = ring::channel(NZUsize!(1));
            let sync = NativeDb::sync_db(
                context.child("replica"),
                state_config("replica", cache).0,
                peers.resolvers[0].clone(),
                target.clone(),
                updates_rx,
                None,
                None,
                SyncEngineConfig {
                    fetch_batch_size: NZU64!(64),
                    apply_batch_size: NZU64!(64),
                    max_outstanding_requests: NZUsize!(1),
                },
            );
            let (_available, snapshot) = available.snapshot().await;
            let restore = async {
                peers.unavailable().await;
                peers.publish([WireDatabase::new(snapshot)]);
            };
            let (replica, ()) = ::tokio::join!(sync, restore);
            let replica = replica.unwrap();
            assert_eq!(replica.root(), root);
            assert_eq!(replica.sync_target(), target);
            for i in 0..128 {
                assert_eq!(
                    replica
                        .get(&format!("key/{i:04}").into_bytes())
                        .await
                        .unwrap(),
                    Some(Bytes::from(vec![0; 256])),
                );
            }
        })
        .await
        .expect("an unavailable peer stranded a retained target");
    });
}
