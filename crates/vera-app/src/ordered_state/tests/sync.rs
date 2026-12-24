use super::*;
use commonware_storage::qmdb::sync::{Feedback, Request, Response, Source};
use commonware_utils::sync::AsyncRwLock;
use futures::SinkExt as _;

type Published = Arc<AsyncRwLock<Snapshot>>;

struct PausedSource {
    db: Published,
    gate: ::tokio::sync::Semaphore,
    requested: ::tokio::sync::Notify,
}

impl Source for PausedSource {
    type Family = <Snapshot as Source>::Family;
    type Digest = <Snapshot as Source>::Digest;
    type Op = <Snapshot as Source>::Op;
    type Error = <Snapshot as Source>::Error;

    async fn serve(
        &self,
        request: Request<Self::Family>,
    ) -> Result<
        (
            Response<Self::Family, Self::Op, Self::Digest>,
            Option<Feedback<Response<Self::Family, Self::Op, Self::Digest>>>,
        ),
        Self::Error,
    > {
        self.requested.notify_one();
        let _permit = self.gate.acquire().await.unwrap();
        self.db.serve(request).await
    }
}

#[test]
fn sync_publishes_selected_modules_before_suffix_execution() {
    sync_modules_before_suffix_execution(false);
}

#[test]
fn sync_follows_a_queued_tip_before_suffix_execution() {
    sync_modules_before_suffix_execution(true);
}

fn sync_modules_before_suffix_execution(follow_tip: bool) {
    let selected_height = if follow_tip { 2 } else { 1 };
    let directory = tempfile::tempdir().unwrap();
    let runtime = tokio::Config::new().with_storage_directory(directory.path());
    let (expected, target) = tokio::Runner::new(runtime.clone()).start(|context| {
        Box::pin(async move {
            let source_executor = VeraExecutor::new(DEPLOYMENT);
            let source = OrderedState::init(
                context.child("source"),
                config(&context, "source", source_executor.clone()),
                None,
            )
            .await;
            let signer = BlsSigner::new(1u64.into(), DEPLOYMENT).unwrap();
            let (first, outcome) = source
                .execute(
                    OrderedState::new_batches(&source.readers()).await.unwrap(),
                    &block(1),
                    &[policy(&signer, "first")],
                )
                .await
                .unwrap();
            assert!(outcome.receipts[0].success());
            assert!(
                source_executor
                    .modules()
                    .read()
                    .unwrap()
                    .acp
                    .query_policy_ids()
                    .unwrap()
                    .is_empty()
            );
            let sealed_target = first.sync_targets();
            assert!(OrderedState::matches_sync_targets(&first, &sealed_target));
            let mut wrong_target = sealed_target.clone();
            wrong_target.0.root = Digest::from([0; 32]);
            assert!(!OrderedState::matches_sync_targets(&first, &wrong_target));
            let second_tx = policy(&signer, "second");
            let (second, second_outcome) = source
                .execute(
                    OrderedState::fork_batches(&first),
                    &block(2),
                    std::slice::from_ref(&second_tx),
                )
                .await
                .unwrap();
            assert!(second_outcome.receipts[0].success());
            let source = durable(source.apply(first).await).await;
            let initial = source.committed_targets().await;
            assert_eq!(initial, sealed_target);
            let initial_stores = source_executor.modules().read().unwrap().serialize_stores();
            let destination_executor = VeraExecutor::new(DEPLOYMENT);
            destination_executor
                .modules()
                .write()
                .unwrap()
                .nonces
                .check_and_increment("stale", 0)
                .unwrap();

            let (source, db) = sources(source).await;
            let published =
                [db.0, db.1, db.2, db.3].map(|snapshot| Arc::new(AsyncRwLock::new(snapshot)));
            let paused = Arc::new(PausedSource {
                db: published[3].clone(),
                gate: ::tokio::sync::Semaphore::new(0),
                requested: ::tokio::sync::Notify::new(),
            });
            let resolvers = (
                published[0].clone(),
                published[1].clone(),
                published[2].clone(),
                paused.clone(),
                (),
            );
            let (mut tip_tx, tip_rx) = ring::channel(NZUsize!(4));
            let handoff_entered = Arc::new(::tokio::sync::Notify::new());
            let handoff_release = Arc::new(::tokio::sync::Notify::new());
            let entered = handoff_entered.clone();
            let release = handoff_release.clone();
            let sync = OrderedState::sync(
                context.child("destination"),
                config(&context, "destination", destination_executor.clone()).with_sync_handoff(
                    move |reached| async move {
                        assert_eq!(reached, anchor(selected_height));
                        entered.notify_one();
                        release.notified().await;
                        Ok(())
                    },
                ),
                resolvers,
                anchor(1),
                initial.clone(),
                tip_rx,
                SyncEngineConfig {
                    fetch_batch_size: NZU64!(16),
                    apply_batch_size: NZU64!(32),
                    max_outstanding_requests: commonware_utils::NZUsize!(2),
                },
            );
            let advance = async {
                paused.requested.notified().await;
                assert_eq!(
                    destination_executor
                        .modules()
                        .read()
                        .unwrap()
                        .nonces
                        .get_nonce("stale")
                        .unwrap(),
                    1
                );
                assert!(
                    destination_executor
                        .modules()
                        .read()
                        .unwrap()
                        .acp
                        .query_policy_ids()
                        .unwrap()
                        .is_empty()
                );
                let source = durable(source.apply(second).await).await;
                let (source, next) = sources(source).await;
                for (slot, snapshot) in published.iter().zip([next.0, next.1, next.2, next.3]) {
                    *slot.write().await = snapshot;
                }
                let (target, module_root, stores) = if follow_tip {
                    let target = source.committed_targets().await;
                    tip_tx
                        .send(TipUpdate::new(anchor(2), target.clone()))
                        .await
                        .unwrap();
                    (
                        target,
                        second_outcome.module_state_root,
                        source_executor.modules().read().unwrap().serialize_stores(),
                    )
                } else {
                    (initial, outcome.module_state_root, initial_stores.clone())
                };
                paused.gate.add_permits(2);
                handoff_entered.notified().await;
                assert_eq!(
                    destination_executor
                        .modules()
                        .read()
                        .unwrap()
                        .nonces
                        .get_nonce("stale")
                        .unwrap(),
                    1
                );
                assert!(
                    destination_executor
                        .modules()
                        .read()
                        .unwrap()
                        .acp
                        .query_policy_ids()
                        .unwrap()
                        .is_empty()
                );
                handoff_release.notify_one();
                (source, target, module_root, stores)
            };
            let (synced, (source, target, module_root, synced_stores)) =
                ::tokio::time::timeout(Duration::from_secs(30), async {
                    ::tokio::join!(sync, advance)
                })
                .await
                .expect("sync deadline");
            let (destination, reached) = synced.unwrap();
            assert_eq!(reached, anchor(selected_height));
            assert_eq!(destination.committed_targets().await, target);
            assert_eq!(
                destination_executor
                    .modules()
                    .read()
                    .unwrap()
                    .serialize_stores(),
                synced_stores
            );
            let readers = destination.native_databases();
            assert_eq!(
                vera_modules::module_state::combine_module_roots(&[
                    readers.0.read().await.unwrap().root().0,
                    readers.1.read().await.unwrap().root().0,
                    readers.2.read().await.unwrap().root().0,
                    readers.3.read().await.unwrap().root().0,
                ]),
                module_root
            );

            let destination = if !follow_tip {
                let (replayed, replay_outcome) = destination
                    .execute(
                        OrderedState::new_batches(&destination.readers())
                            .await
                            .unwrap(),
                        &block(2),
                        &[second_tx],
                    )
                    .await
                    .unwrap();
                assert!(replay_outcome.receipts[0].success());
                assert_eq!(
                    replay_outcome.module_state_root,
                    second_outcome.module_state_root
                );
                assert_eq!(
                    destination_executor
                        .modules()
                        .read()
                        .unwrap()
                        .serialize_stores(),
                    initial_stores
                );
                durable(destination.apply(replayed).await).await
            } else {
                destination
            };
            let target = source.committed_targets().await;
            assert_eq!(destination.committed_targets().await, target);
            let expected = source_executor.modules().read().unwrap().serialize_stores();
            assert_eq!(
                destination_executor
                    .modules()
                    .read()
                    .unwrap()
                    .serialize_stores(),
                expected
            );

            let tx = policy(&signer, "third");
            let wrong_root = destination
                .execute(
                    OrderedState::new_batches(&destination.readers())
                        .await
                        .unwrap(),
                    &block(3)
                        .with_verification()
                        .with_expected_module_state_root(B256::ZERO),
                    std::slice::from_ref(&tx),
                )
                .await;
            assert!(matches!(wrong_root, Err(AppError::RootMismatch(_))));
            let (suffix, outcome) = destination
                .execute(
                    OrderedState::new_batches(&destination.readers())
                        .await
                        .unwrap(),
                    &block(3),
                    std::slice::from_ref(&tx),
                )
                .await
                .unwrap();
            let (_, source_outcome) = source
                .execute(
                    OrderedState::new_batches(&source.readers()).await.unwrap(),
                    &block(3),
                    &[tx],
                )
                .await
                .unwrap();
            assert!(outcome.receipts[0].success());
            assert_eq!(outcome.module_state_root, source_outcome.module_state_root);
            assert_eq!(
                destination_executor
                    .modules()
                    .read()
                    .unwrap()
                    .serialize_stores(),
                expected
            );
            let old_acp_root = readers.0.read().await.unwrap().root();
            let held = readers.3.read().await.unwrap();
            let observe = async {
                while readers.0.read().await.unwrap().root() == old_acp_root {
                    ::tokio::task::yield_now().await;
                }
                assert_eq!(
                    destination_executor
                        .modules()
                        .read()
                        .unwrap()
                        .serialize_stores(),
                    expected
                );
                drop(held);
            };
            let (destination, ()) = ::tokio::time::timeout(Duration::from_secs(30), async {
                ::tokio::join!(destination.apply(suffix), observe)
            })
            .await
            .expect("apply publication deadline");
            let destination = durable(destination).await;
            assert_eq!(
                destination_executor
                    .modules()
                    .read()
                    .unwrap()
                    .nonces
                    .get_nonce(signer.did())
                    .unwrap(),
                3
            );
            drop(readers);
            drop(destination);
            let destination = OrderedState::init(
                context.child("recovered"),
                config(&context, "destination", destination_executor.clone()),
                Some(target.clone()),
            )
            .await;
            assert_eq!(destination.committed_targets().await, target);
            assert_eq!(
                destination_executor
                    .modules()
                    .read()
                    .unwrap()
                    .serialize_stores(),
                expected
            );
            (expected, target)
        })
    });
    tokio::Runner::new(runtime).start(|context| async move {
        let executor = VeraExecutor::new(DEPLOYMENT);
        let state = OrderedState::init(
            context.child("reopen"),
            config(&context, "destination", executor.clone()).recover_to(target.clone()),
            None,
        )
        .await;
        assert_eq!(state.committed_targets().await, target);
        assert_eq!(
            executor.modules().read().unwrap().serialize_stores(),
            expected
        );
    });
}
