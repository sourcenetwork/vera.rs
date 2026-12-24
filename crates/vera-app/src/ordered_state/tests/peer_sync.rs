use super::*;

use vera_backend::native::p2p::{MAX_FETCH_OPS, testing::Peers};

#[test]
fn all_partitions_sync_over_authenticated_peers_and_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = tokio::Config::new().with_storage_directory(directory.path());
    let (target, checkpoint) = tokio::Runner::new(runtime.clone()).start(|context| {
        Box::pin(async move {
            ::tokio::time::timeout(Duration::from_secs(30), async {
                let source = OrderedState::init(
                    context.child("source"),
                    config(&context, "source", VeraExecutor::new(DEPLOYMENT)),
                    None,
                )
                .await;
                let sealed = recovery::revision(&source, 1).await;
                let (mut source, (a, b, c, d), barrier) =
                    source.apply(sealed).await.finalize().await;
                assert!(barrier.durable().await);
                let peers = Peers::start(&context, [a, b, c, d]);
                let [a, b, c, d] = peers.resolvers.clone();
                let resolvers = (a, b, c, d, ());
                let mut final_target = source.committed_targets().await;
                let mut final_checkpoint = None;
                assert_ne!(final_target.0, OrderedDatabases::initial_sync_targets().0);
                assert_ne!(final_target.1, OrderedDatabases::initial_sync_targets().1);
                assert_ne!(final_target.2, OrderedDatabases::initial_sync_targets().2);
                for version in 1..=2 {
                    if version == 2 {
                        let revision = recovery::revision(&source, version).await;
                        let (next, (a, b, c, d), barrier) =
                            source.apply(revision).await.finalize().await;
                        assert!(barrier.durable().await);
                        peers.publish([a, b, c, d]);
                        source = next;
                        final_target = source.committed_targets().await;
                    }
                    let executor = VeraExecutor::new(DEPLOYMENT);
                    executor
                        .modules()
                        .write()
                        .unwrap()
                        .nonces
                        .check_and_increment("stale", 0)
                        .unwrap();
                    let block = checkpoint::block(&source, u64::from(version)).await;
                    let proof = native::SyncProof::capture(
                        &source.native_databases(),
                        block.module_state_root,
                    )
                    .await
                    .unwrap();
                    let (light, key) = checkpoint::certify(&block, 42);
                    let checkpoint = OrderedCheckpoint::verify(&light, &key, &proof).unwrap();
                    let expected_anchor = *checkpoint.anchor();
                    final_checkpoint = Some(checkpoint.clone());
                    let sync_config = SyncEngineConfig {
                        fetch_batch_size: MAX_FETCH_OPS,
                        apply_batch_size: NZU64!(64),
                        max_outstanding_requests: commonware_utils::NZUsize!(2),
                    };
                    if version == 1 {
                        let failed = OrderedState::sync_checkpoint(
                            context.child("rejected_handoff"),
                            config(&context, "replica", executor.clone())
                                .with_sync_handoff(|_| async { Err("history unavailable".into()) }),
                            resolvers.clone(),
                            checkpoint.clone(),
                            sync_config,
                        )
                        .await
                        .unwrap_err();
                        assert_eq!(failed, "history unavailable");
                        assert_eq!(
                            executor
                                .modules()
                                .read()
                                .unwrap()
                                .nonces
                                .get_nonce("stale")
                                .unwrap(),
                            1
                        );
                        assert!(
                            executor
                                .modules()
                                .read()
                                .unwrap()
                                .acp
                                .query_policy_ids()
                                .unwrap()
                                .is_empty()
                        );
                    }
                    let (replica, reached) = OrderedState::sync_checkpoint(
                        context.child(if version == 1 {
                            "replica_first"
                        } else {
                            "replica_second"
                        }),
                        config(&context, "replica", executor),
                        resolvers.clone(),
                        checkpoint,
                        sync_config,
                    )
                    .await
                    .unwrap();
                    assert_eq!(reached, expected_anchor);
                    assert_eq!(replica.committed_targets().await, final_target);
                    recovery::assert_records(&replica, version).await;
                    assert_eq!(
                        empty_blocks::partition_roots(&source).await,
                        empty_blocks::partition_roots(&replica).await
                    );
                    drop(durable(replica).await);
                }
                (final_target, final_checkpoint.unwrap())
            })
            .await
            .expect("partition synchronization deadline")
        })
    });
    tokio::Runner::new(runtime).start(|context| {
        Box::pin(async move {
            let replica = OrderedState::open(
                context.child("reopen"),
                config(&context, "replica", VeraExecutor::new(DEPLOYMENT))
                    .recover_checkpoint(checkpoint),
            )
            .await
            .unwrap();
            assert_eq!(replica.committed_targets().await, target);
            recovery::assert_records(&replica, 2).await;
        })
    });
}
