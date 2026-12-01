use super::empty_blocks::{apply_empty, partition_roots};
use super::permission::{POLICY, apply, index_block, signed};
use super::*;
use std::{collections::BTreeMap, sync::RwLock};

use commonware_codec::{DecodeExt as _, Encode as _};
use futures::SinkExt as _;
use vera_client::{
    AccessRequest, Actor, ModuleId, Object, Operation, PERMISSION_LIMITS, RECORD_PROOF_BYTES,
    VeraClient,
};
use vera_indexer::BlockIndex;
use vera_jsonrpc::{NodeState, RpcServer};
use vera_modules::acp::keys;

#[test]
fn certified_proofs_sync_and_recovery_work_across_empty_blocks() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = tokio::Config::new().with_storage_directory(directory.path());
    let (h3_target, h3_root, h3_stores, h4_tx, h4_root) = tokio::Runner::new(runtime.clone())
        .start(|context| {
            Box::pin(async move {
                ::tokio::time::timeout(Duration::from_secs(30), async {
                    let source = OrderedState::init(
                        context.child("source"),
                        config(&context, "source", VeraExecutor::new(DEPLOYMENT)),
                        None,
                    )
                    .await;
                    let owner = BlsSigner::new(1u64.into(), DEPLOYMENT).unwrap();
                    let reader = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

                    // Height 1-2: create policy, register object, grant reader.
                    apply(
                        &source,
                        1,
                        signed(
                            &owner,
                            IAcp::createPolicyCall {
                                policy: POLICY.as_bytes().to_vec().into(),
                                marshalType: 1,
                                nonce: Default::default(),
                            },
                        ),
                    )
                    .await;
                    let policy_id = source
                        .executor
                        .modules()
                        .read()
                        .unwrap()
                        .acp
                        .query_policy_ids()
                        .unwrap()
                        .remove(0);
                    apply(
                        &source,
                        2,
                        signed(
                            &owner,
                            IAcp::batchCallsCall {
                                calls: vec![
                                    IAcp::registerObjectCall {
                                        policyId: policy_id.parse().unwrap(),
                                        resource: "document".into(),
                                        objectId: "report".into(),
                                    }
                                    .abi_encode()
                                    .into(),
                                    IAcp::setRelationshipCall {
                                        policyId: policy_id.parse().unwrap(),
                                        resource: "document".into(),
                                        objectId: "report".into(),
                                        relation: "reader".into(),
                                        actor: reader.into(),
                                    }
                                    .abi_encode()
                                    .into(),
                                ],
                            },
                        ),
                    )
                    .await;
                    let b2 = checkpoint::block(&source, 2).await;

                    // Height 3: empty block preserves height 2's module_state_root and targets.
                    let o3 = apply_empty(&source, 3).await;
                    assert_eq!(o3.module_state_root, b2.module_state_root);
                    let b3 = checkpoint::block(&source, 3).await;
                    assert_eq!(b3.module_state_root, b2.module_state_root);
                    assert_eq!(b3.native_targets, b2.native_targets);

                    // Checkpoint + SyncProof at height 3 (with bulletin & vera untouched at 0..1).
                    let db = &source.databases;
                    let proof = native::SyncProof::capture(
                        &(db.0.clone(), db.1.clone(), db.2.clone(), db.3.clone()),
                        b3.module_state_root,
                    )
                    .await
                    .unwrap();
                    let proof = native::SyncProof::decode(proof.encode()).unwrap();
                    let (light2, trusted) = checkpoint::certify(&b2, 42);
                    let (light3, _) = checkpoint::certify(&b3, 42);
                    let cp = OrderedCheckpoint::verify(&light3, &trusted, &proof).unwrap();

                    // Live StateSync following an empty tip update (height 2 -> 3) with identical targets.
                    let h2_target = source.committed_targets().await;
                    let (mut tip_tx, tip_rx) = ring::channel(NZUsize!(4));
                    tip_tx
                        .send(TipUpdate::new(anchor(3), h2_target.clone()))
                        .await
                        .unwrap();
                    drop(tip_tx);
                    let (synced, reached) = OrderedState::sync(
                        context.child("synced_empty_tip"),
                        config(&context, "synced_empty_tip", VeraExecutor::new(DEPLOYMENT)),
                        sources(&source),
                        anchor(2),
                        h2_target.clone(),
                        tip_rx,
                        SyncEngineConfig {
                            fetch_batch_size: NZU64!(64),
                            apply_batch_size: NZU64!(64),
                            max_outstanding_requests: NZUsize!(2),
                        },
                    )
                    .await
                    .unwrap();
                    assert_eq!(reached, anchor(3));
                    assert_eq!(synced.committed_targets().await, h2_target);

                    // Checkpoint sync to height 3.
                    let (replica, reached) = OrderedState::sync_checkpoint(
                        context.child("replica"),
                        config(&context, "replica", VeraExecutor::new(DEPLOYMENT)),
                        sources(&source),
                        cp,
                        SyncEngineConfig {
                            fetch_batch_size: NZU64!(64),
                            apply_batch_size: NZU64!(64),
                            max_outstanding_requests: NZUsize!(2),
                        },
                    )
                    .await
                    .unwrap();
                    assert_eq!(reached.height, Height::new(3));

                    // Serve certified record & permission proofs from replica after empty block 3.
                    let history = Arc::new(RwLock::new(BTreeMap::from([
                        (2u64, light2.clone()),
                        (3u64, light3.clone()),
                    ])));
                    let lookup = history.clone();
                    let index = Arc::new(BlockIndex::new());
                    index_block(&index, &b2);
                    index_block(&index, &b3);
                    let rdb = &replica.databases;
                    let (server, _local) = RpcServer::with_state_provider(
                        NodeState::new(DEPLOYMENT, 0, 4),
                        "127.0.0.1:0".parse().unwrap(),
                        vera_jsonrpc::NoopStateProvider,
                    )
                    .with_vera_index_and_modules(index, replica.executor.modules().clone())
                    .with_vera_native_modules(
                        (rdb.0.clone(), rdb.1.clone(), rdb.2.clone(), rdb.3.clone()),
                        replica.executor.modules().clone(),
                    )
                    .with_vera_light_block_lookup(Arc::new(move |height| {
                        lookup
                            .read()
                            .unwrap()
                            .get(&height)
                            .cloned()
                            .map(Some)
                            .ok_or_else(|| {
                                vera_jsonrpc::RpcError::Internal("revision unavailable".into())
                            })
                    }))
                    .start_with_local(None)
                    .unwrap();
                    let client = VeraClient::new(format!("http://{}", server.local_addr()));
                    let key = keys::policy_key(&policy_id);

                    let rec = client
                        .read_current_record(ModuleId::Acp, &key, 3, &trusted, RECORD_PROOF_BYTES)
                        .await
                        .unwrap();
                    assert!(rec.record.value.is_some());
                    assert_eq!(rec.revision.height, 3);
                    assert_eq!(rec.revision.module_state_root, light2.module_state_root);

                    let absent = client
                        .read_current_record(
                            ModuleId::Acp,
                            b"nonexistent",
                            3,
                            &trusted,
                            RECORD_PROOF_BYTES,
                        )
                        .await
                        .unwrap();
                    assert!(absent.record.value.is_none());

                    let access = AccessRequest {
                        actor: Actor(reader.parse().unwrap()),
                        operations: vec![Operation {
                            object: Object {
                                resource: "document".into(),
                                id: "report".into(),
                            },
                            permission: "read".into(),
                        }],
                    };
                    let (rev, allowed) = client
                        .verify_current_access(&policy_id, &access, 3, &trusted, PERMISSION_LIMITS)
                        .await
                        .unwrap();
                    assert_eq!(rev.height, 3);
                    assert!(allowed);
                    assert!(
                        client
                            .verify_access_at(
                                &policy_id,
                                &access,
                                &light2,
                                &trusted,
                                PERMISSION_LIMITS
                            )
                            .await
                            .unwrap()
                    );
                    server.stop();
                    server.stopped().await;

                    // Height 4: another write on source so we can test rewind back to height 3.
                    let h3_target = source.committed_targets().await;
                    let h3_root = b3.module_state_root;
                    let h3_stores = source.executor.modules().read().unwrap().serialize_stores();
                    let h4_tx = policy(&owner, "after-empty");
                    let (s4, o4) = source
                        .execute(
                            source.new_batches().await,
                            &block(4),
                            std::slice::from_ref(&h4_tx),
                        )
                        .await
                        .unwrap();
                    assert!(o4.receipts[0].success());
                    assert_ne!(o4.module_state_root, h3_root);
                    source.apply(s4).await;
                    assert!(source.finalize().await.durable().await);

                    (h3_target, h3_root, h3_stores, h4_tx, o4.module_state_root)
                })
                .await
                .expect("empty block proof/sync/recovery deadline")
            })
        });

    // Crash recovery / rewind back to height 3 (empty block), then replay height 4.
    tokio::Runner::new(runtime).start(|context| {
        Box::pin(async move {
            let executor = VeraExecutor::new(DEPLOYMENT);
            let recovered = OrderedState::open(
                context.child("rewind_to_empty"),
                config(&context, "source", executor.clone()).recover_to(h3_target.clone()),
            )
            .await
            .unwrap();
            assert_eq!(recovered.committed_targets().await, h3_target);
            assert_eq!(
                executor.modules().read().unwrap().serialize_stores(),
                h3_stores
            );
            let combined = vera_modules::module_state::combine_module_roots(
                &partition_roots(&recovered).await.map(|digest| digest.0),
            );
            assert_eq!(combined, h3_root);

            let (replayed, replay_outcome) = recovered
                .execute(recovered.new_batches().await, &block(4), &[h4_tx])
                .await
                .unwrap();
            assert!(replay_outcome.receipts[0].success());
            assert_eq!(replay_outcome.module_state_root, h4_root);
            recovered.apply(replayed).await;
            assert!(recovered.finalize().await.durable().await);
        })
    });
}
