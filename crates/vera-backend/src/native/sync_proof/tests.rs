use super::*;
use commonware_codec::DecodeExt as _;
use commonware_runtime::{Runner as _, Supervisor as _, tokio};
use commonware_storage::qmdb::sync::{Request, Source as _};
use commonware_utils::NZU16;

async fn root(set: &NativeStateSet) -> B256 {
    combine_module_roots(&[
        set.0.reader().read().await.unwrap().root().0,
        set.1.reader().read().await.unwrap().root().0,
        set.2.reader().read().await.unwrap().root().0,
        set.3.reader().read().await.unwrap().root().0,
    ])
}

#[test]
fn proofs_bind_all_namespaces_and_commit_ranges_after_pruning() {
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
            let mut set =
                NativeStateSet::init(context.child("source"), state_config("source", cache), None)
                    .await;
            let initial_root = root(&set).await;
            let initial = SyncProof::capture(&set.readers(), initial_root)
                .await
                .unwrap();
            assert_eq!(
                initial.verify(initial_root).unwrap(),
                set.committed_targets().await
            );
            for revision in 0..11 {
                let changes = std::array::from_fn(|module| {
                    (0..128)
                        .map(|i| {
                            (
                                format!("key/{i:04}").into_bytes(),
                                Some(vec![revision ^ u8::try_from(module).unwrap(); 64]),
                            )
                        })
                        .collect()
                });
                let batches = NativeStateSet::new_batches(&set.readers()).await.unwrap();
                let (next, _, barrier) = set
                    .apply(prepare(batches, changes).await.unwrap())
                    .await
                    .finalize()
                    .await;
                assert!(barrier.durable().await);
                set = next;
            }
            let target = set.committed_targets().await;
            let (set, snapshots) = set.prune(&target).await.snapshot().await;
            for (db, target) in [
                (&snapshots.0, &target.0),
                (&snapshots.1, &target.1),
                (&snapshots.2, &target.2),
                (&snapshots.3, &target.3),
            ] {
                assert!(*target.range.start() > 0);
                assert!(
                    db.serve(Request::Operations {
                        size: target.range.end(),
                        start: Location::new(0),
                        max_ops: NZU64!(1)
                    })
                    .await
                    .is_err()
                );
            }
            let expected = root(&set).await;
            assert!(
                SyncProof::capture(&set.readers(), initial_root)
                    .await
                    .is_err()
            );
            let proof = SyncProof::capture(&set.readers(), expected).await.unwrap();
            let bytes = proof.encode();
            assert_eq!(bytes.len(), proof.encode_size());
            assert_eq!(
                SyncProof::decode(bytes.clone())
                    .unwrap()
                    .verify(expected)
                    .unwrap(),
                target
            );
            assert!(SyncProof::decode(bytes.slice(..bytes.len() - 1)).is_err());
            let mut trailing = bytes.to_vec();
            trailing.push(0);
            assert!(SyncProof::decode(commonware_codec::Copying(trailing.as_slice())).is_err());
            assert!(proof.verify(initial_root).is_err());
            for i in 0..4 {
                let mut changed = proof.clone();
                changed.0[i].ops_root.0[0] ^= 1;
                assert!(changed.verify(expected).is_err());
                let mut changed = proof.clone();
                changed.0[i].witness.grafted_root.0[0] ^= 1;
                assert!(changed.verify(expected).is_err());
                let mut changed = proof.clone();
                changed.0[i].proof.leaves = changed.0[i].proof.leaves.saturating_add(1);
                assert!(changed.verify(expected).is_err());
                let mut changed = proof.clone();
                let Operation::Commit(_, floor) = &mut changed.0[i].commit.0 else {
                    panic!("missing commit")
                };
                *floor = floor.saturating_add(1);
                assert!(changed.verify(expected).is_err());
                let mut changed = proof.clone();
                changed.0[i] = initial.0[i].clone();
                assert!(changed.verify(expected).is_err());
            }
            let mut changed = proof.clone();
            changed.0.swap(0, 1);
            assert!(changed.verify(expected).is_err());
            let mut changed = proof.clone();
            changed.0[0].proof.digests =
                vec![Digest::from([0; 32]); MAX_PROOF_DIGESTS_PER_ELEMENT + 1];
            assert!(SyncProof::decode(changed.encode()).is_err());
            let mut changed = proof;
            changed.0[0].commit.0 = Operation::Commit(
                Some(Bytes::from(vec![0; MAX_VALUE_BYTES + 1])),
                Location::new(0),
            );
            assert!(SyncProof::decode(changed.encode()).is_err());
        },
    );
}
