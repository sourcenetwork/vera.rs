use super::*;

pub(super) async fn partition_roots(state: &OrderedState) -> [Digest; 4] {
    let db = state.native_databases();
    [
        db.0.read().await.unwrap().root(),
        db.1.read().await.unwrap().root(),
        db.2.read().await.unwrap().root(),
        db.3.read().await.unwrap().root(),
    ]
}

pub(super) async fn apply_empty(
    state: OrderedState,
    height: u64,
) -> (OrderedState, ExecutionOutcome) {
    let (sealed, outcome) = state
        .execute(
            OrderedState::new_batches(&state.readers()).await.unwrap(),
            &block(height),
            &[],
        )
        .await
        .unwrap();
    assert!(outcome.receipts.is_empty());
    let state = durable(state.apply(sealed).await).await;
    (state, outcome)
}

#[test]
fn consecutive_empty_blocks_and_partial_writes_preserve_unchanged_roots() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = tokio::Config::new().with_storage_directory(directory.path());
    tokio::Runner::new(runtime).start(|context| {
        Box::pin(async move {
            let mut state = OrderedState::init(
                context.child("empty_blocks"),
                config(&context, "empty_blocks", VeraExecutor::new(DEPLOYMENT)),
                None,
            )
            .await;
            let initial_targets = state.committed_targets().await;
            let initial_roots = partition_roots(&state).await;
            let initial_combined = vera_modules::module_state::combine_module_roots(
                &initial_roots.map(|digest| digest.0),
            );

            for height in 1..=5 {
                let outcome;
                (state, outcome) = apply_empty(state, height).await;
                assert_eq!(outcome.module_state_root, initial_combined);
                assert_eq!(partition_roots(&state).await, initial_roots);
                let committed = state.committed_targets().await;
                assert_eq!(committed.0, initial_targets.0);
                assert_eq!(committed.1, initial_targets.1);
                assert_eq!(committed.2, initial_targets.2);
                assert_eq!(committed.3, initial_targets.3);
                assert_eq!(committed.4, Some(Digest::from(initial_combined.0)));
            }

            let signer = BlsSigner::new(1u64.into(), DEPLOYMENT).unwrap();
            let (sealed_write, write_outcome) = state
                .execute(
                    OrderedState::new_batches(&state.readers()).await.unwrap(),
                    &block(6),
                    &[policy(&signer, "alpha")],
                )
                .await
                .unwrap();
            assert!(write_outcome.receipts[0].success());
            assert_ne!(write_outcome.module_state_root, initial_combined);
            state = durable(state.apply(sealed_write).await).await;

            let after_write_roots = partition_roots(&state).await;
            let after_write_targets = state.committed_targets().await;
            assert_ne!(after_write_roots[0], initial_roots[0]);
            assert_eq!(after_write_roots[1], initial_roots[1]);
            assert_eq!(after_write_roots[2], initial_roots[2]);
            assert_ne!(after_write_roots[3], initial_roots[3]);
            assert_eq!(after_write_targets.1, initial_targets.1);
            assert_eq!(after_write_targets.2, initial_targets.2);

            for height in 7..=12 {
                let outcome;
                (state, outcome) = apply_empty(state, height).await;
                assert_eq!(outcome.module_state_root, write_outcome.module_state_root);
                assert_eq!(partition_roots(&state).await, after_write_roots);
                assert_eq!(state.committed_targets().await, after_write_targets);
            }

            let state = state.prune(&after_write_targets).await;
            assert_eq!(partition_roots(&state).await, after_write_roots);
            assert_eq!(state.committed_targets().await, after_write_targets);
        })
    });
}

#[test]
fn pipelined_mixed_empty_and_mutating_batches_reject_stale_base_on_write_and_empty() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = tokio::Config::new().with_storage_directory(directory.path());
    tokio::Runner::new(runtime).start(|context| {
        Box::pin(async move {
            let mut state = OrderedState::init(
                context.child("pipelined"),
                config(&context, "pipelined", VeraExecutor::new(DEPLOYMENT)),
                None,
            )
            .await;
            let signer = BlsSigner::new(7u64.into(), DEPLOYMENT).unwrap();
            let stale_mutating = OrderedState::new_batches(&state.readers()).await.unwrap();
            let stale_empty = OrderedState::new_batches(&state.readers()).await.unwrap();

            // Build a 6-block pipeline BEFORE applying any of them:
            // empty (Base) -> empty (Base) -> write -> empty (Child) -> write -> empty (Child)
            let (b1, o1) = state
                .execute(
                    OrderedState::new_batches(&state.readers()).await.unwrap(),
                    &block(1),
                    &[],
                )
                .await
                .unwrap();
            let (b2, o2) = state
                .execute(OrderedState::fork_batches(&b1), &block(2), &[])
                .await
                .unwrap();
            assert_eq!(o1.module_state_root, o2.module_state_root);
            assert_eq!(b1.sync_targets(), b2.sync_targets());

            let (b3, o3) = state
                .execute(
                    OrderedState::fork_batches(&b2),
                    &block(3),
                    &[policy(&signer, "p1")],
                )
                .await
                .unwrap();
            assert!(o3.receipts[0].success());
            assert_ne!(o3.module_state_root, o2.module_state_root);

            let (b4, o4) = state
                .execute(OrderedState::fork_batches(&b3), &block(4), &[])
                .await
                .unwrap();
            assert_eq!(o4.module_state_root, o3.module_state_root);
            assert_eq!(b4.sync_targets(), b3.sync_targets());

            let (b5, o5) = state
                .execute(
                    OrderedState::fork_batches(&b4),
                    &block(5),
                    &[policy(&signer, "p2")],
                )
                .await
                .unwrap();
            assert!(o5.receipts[0].success());
            assert_ne!(o5.module_state_root, o4.module_state_root);

            let (b6, o6) = state
                .execute(OrderedState::fork_batches(&b5), &block(6), &[])
                .await
                .unwrap();
            assert_eq!(o6.module_state_root, o5.module_state_root);
            assert_eq!(b6.sync_targets(), b5.sync_targets());

            for (sealed, expected_root) in [
                (b1, o1.module_state_root),
                (b2, o2.module_state_root),
                (b3, o3.module_state_root),
                (b4, o4.module_state_root),
                (b5, o5.module_state_root),
                (b6, o6.module_state_root),
            ] {
                let expected_targets = sealed.sync_targets();
                assert!(OrderedState::matches_sync_targets(
                    &sealed,
                    &expected_targets
                ));
                state = state.apply(sealed).await;
                assert_eq!(state.committed_targets().await, expected_targets);
                let combined = vera_modules::module_state::combine_module_roots(
                    &partition_roots(&state).await.map(|digest| digest.0),
                );
                assert_eq!(combined, expected_root);
            }
            let state = durable(state).await;
            assert_eq!(
                state
                    .executor
                    .modules()
                    .read()
                    .unwrap()
                    .acp
                    .query_policy_ids()
                    .unwrap()
                    .len(),
                2
            );

            // Both mutating and empty executions over a stale Base snapshot must fail with StaleBatch.
            let stale_signer = BlsSigner::new(9u64.into(), DEPLOYMENT).unwrap();
            let err = state
                .execute(stale_mutating, &block(1), &[policy(&stale_signer, "stale")])
                .await
                .unwrap_err();
            assert!(
                matches!(err, AppError::State(vera_backend::BackendError::Storage(_))),
                "expected storage stale-batch error on write, got {err:?}"
            );
            let empty_err = state
                .execute(stale_empty, &block(1), &[])
                .await
                .unwrap_err();
            assert!(
                matches!(
                    empty_err,
                    AppError::State(vera_backend::BackendError::Storage(_))
                ),
                "expected storage stale-batch error on empty block, got {empty_err:?}"
            );
        })
    });
}

#[test]
fn child_downgrades_to_unchanged_base_after_parent_apply() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = tokio::Config::new().with_storage_directory(directory.path());
    tokio::Runner::new(runtime).start(|context| {
        Box::pin(async move {
            let state = OrderedState::init(
                context.child("downgrade"),
                config(&context, "downgrade", VeraExecutor::new(DEPLOYMENT)),
                None,
            )
            .await;
            let signer = BlsSigner::new(11u64.into(), DEPLOYMENT).unwrap();
            let (parent, parent_outcome) = state
                .execute(
                    OrderedState::new_batches(&state.readers()).await.unwrap(),
                    &block(1),
                    &[policy(&signer, "parent")],
                )
                .await
                .unwrap();
            assert!(parent_outcome.receipts[0].success());

            // Before `parent` is applied, an empty child keeps UnchangedChild on mutated partitions.
            let (before_apply, _) = state
                .execute(OrderedState::fork_batches(&parent), &block(2), &[])
                .await
                .unwrap();
            assert!(!before_apply.databases.0.is_unchanged_base());
            assert!(before_apply.databases.1.is_unchanged_base());
            assert!(before_apply.databases.2.is_unchanged_base());
            assert!(!before_apply.databases.3.is_unchanged_base());

            // Fork another child from `parent`, apply `parent`, then seal the empty child:
            // all four partitions must downgrade to UnchangedBase and release the ancestor batch.
            let forked_before_apply = OrderedState::fork_batches(&parent);
            let parent_targets = parent.sync_targets();
            let state = state.apply(parent).await;
            let (after_apply, after_outcome) = state
                .execute(forked_before_apply, &block(2), &[])
                .await
                .unwrap();
            assert_eq!(
                after_outcome.module_state_root,
                parent_outcome.module_state_root
            );
            assert_eq!(after_apply.sync_targets(), parent_targets);
            assert!(after_apply.databases.0.is_unchanged_base());
            assert!(after_apply.databases.1.is_unchanged_base());
            assert!(after_apply.databases.2.is_unchanged_base());
            assert!(after_apply.databases.3.is_unchanged_base());

            // A subsequent write forked from the downgraded UnchangedBase executes and applies cleanly.
            let (next, next_outcome) = state
                .execute(
                    OrderedState::fork_batches(&after_apply),
                    &block(3),
                    &[policy(&signer, "followup")],
                )
                .await
                .unwrap();
            assert!(next_outcome.receipts[0].success());
            let state = state.apply(after_apply).await;
            let state = durable(state.apply(next).await).await;
            assert_eq!(
                state
                    .executor
                    .modules()
                    .read()
                    .unwrap()
                    .acp
                    .query_policy_ids()
                    .unwrap()
                    .len(),
                2
            );
        })
    });
}

#[test]
fn competing_mutating_and_empty_forks_at_same_height_stay_isolated() {
    for empty_wins in [true, false] {
        let directory = tempfile::tempdir().unwrap();
        let runtime = tokio::Config::new().with_storage_directory(directory.path());
        tokio::Runner::new(runtime).start(|context| {
            Box::pin(async move {
                let state = OrderedState::init(
                    context.child("forks"),
                    config(&context, "forks", VeraExecutor::new(DEPLOYMENT)),
                    None,
                )
                .await;
                let initial_targets = state.committed_targets().await;
                let initial_roots = partition_roots(&state).await;
                let initial_combined = vera_modules::module_state::combine_module_roots(
                    &initial_roots.map(|digest| digest.0),
                );
                let signer = BlsSigner::new(13u64.into(), DEPLOYMENT).unwrap();

                let (mutating, mutating_outcome) = state
                    .execute(
                        OrderedState::new_batches(&state.readers()).await.unwrap(),
                        &block(1),
                        &[policy(&signer, "forked")],
                    )
                    .await
                    .unwrap();
                let (empty, empty_outcome) = state
                    .execute(
                        OrderedState::new_batches(&state.readers()).await.unwrap(),
                        &block(1),
                        &[],
                    )
                    .await
                    .unwrap();

                assert!(mutating_outcome.receipts[0].success());
                assert_eq!(empty_outcome.module_state_root, initial_combined);
                assert_ne!(mutating_outcome.module_state_root, initial_combined);
                assert_eq!(empty.sync_targets().0, initial_targets.0);
                assert_ne!(mutating.sync_targets().0, initial_targets.0);

                if empty_wins {
                    let expected_targets = empty.sync_targets();
                    let state = state.apply(empty).await;
                    drop(mutating);
                    let state = durable(state).await;
                    assert_eq!(state.committed_targets().await, expected_targets);
                    assert_eq!(partition_roots(&state).await, initial_roots);
                    assert!(
                        state
                            .executor
                            .modules()
                            .read()
                            .unwrap()
                            .acp
                            .query_policy_ids()
                            .unwrap()
                            .is_empty()
                    );
                } else {
                    let expected_targets = mutating.sync_targets();
                    let state = state.apply(mutating).await;
                    drop(empty);
                    let state = durable(state).await;
                    assert_eq!(state.committed_targets().await, expected_targets);
                    assert_eq!(
                        state
                            .executor
                            .modules()
                            .read()
                            .unwrap()
                            .acp
                            .query_policy_ids()
                            .unwrap()
                            .len(),
                        1
                    );
                }
            })
        });
    }
}
