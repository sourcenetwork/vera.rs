use super::*;
use crate::native::state_config;
use bytes::Bytes;
use commonware_glue::stateful::db::{DatabaseSet as _, Single, Unmerkleized as _};
use commonware_runtime::{
    Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio as runtime_tokio,
};
use commonware_utils::{NZU16, NZUsize};

#[::tokio::test]
async fn feedback_translation_preserves_verdicts_and_cancels_candidates() {
    use commonware_utils::channel::{mpsc, oneshot};
    ::tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (verdict, first) = oneshot::channel();
        let (candidates, receiver) = mpsc::channel(1);
        let feedback = translate_feedback::<NativeDb>(Feedback::new(verdict, receiver));
        let (verdict, second) = oneshot::channel();
        candidates
            .send((
                Response::Operations {
                    proof: commonware_storage::merkle::Proof {
                        leaves: commonware_storage::merkle::Location::new(7),
                        inactive_peaks: 0,
                        digests: Vec::new(),
                    },
                    operations: Vec::new(),
                },
                verdict,
            ))
            .await
            .unwrap();
        let (response, feedback) = feedback.reject().await.unwrap();
        assert!(!first.await.unwrap());
        assert!(
            matches!(response, Response::Operations { proof, operations }
            if *proof.leaves == 7 && operations.is_empty())
        );
        feedback.accept();
        assert!(second.await.unwrap());
        candidates.closed().await;
    })
    .await
    .expect("feedback translation stalled");
}

#[::tokio::test]
async fn dropping_translated_feedback_cancels_without_a_verdict() {
    use commonware_utils::channel::{mpsc, oneshot};
    ::tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (verdict, result) = oneshot::channel();
        let (candidates, receiver) = mpsc::channel(1);
        let feedback = translate_feedback::<NativeDb>(Feedback::new(verdict, receiver));
        drop(feedback);
        assert!(result.await.is_err());
        candidates.closed().await;
    })
    .await
    .expect("dropping feedback left the request open");
}

#[::tokio::test]
async fn cancelling_translated_retry_closes_the_original_request() {
    use commonware_utils::channel::{mpsc, oneshot};
    ::tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (verdict, result) = oneshot::channel();
        let (candidates, receiver) = mpsc::channel(1);
        let feedback = translate_feedback::<NativeDb>(Feedback::new(verdict, receiver));
        let retry = ::tokio::spawn(feedback.reject());
        assert!(!result.await.unwrap());
        retry.abort();
        assert!(matches!(retry.await, Err(error) if error.is_cancelled()));
        candidates.closed().await;
    })
    .await
    .expect("cancelling a retry left the source request open");
}

async fn write_record(
    db: Single<NativeDb>,
    byte: u8,
) -> (Single<NativeDb>, WireDatabase<NativeDb>) {
    let batch = Single::<NativeDb>::new_batches(&db.reader())
        .await
        .unwrap()
        .write(vec![byte; 32], Some(Bytes::from(vec![byte; 8])))
        .merkleize()
        .await
        .unwrap();
    let (db, snapshot, barrier) = db.apply(batch).await.finalize().await;
    assert!(barrier.durable().await);
    (db, WireDatabase::new(snapshot))
}

#[test]
fn a_published_snapshot_never_serves_a_later_revision() {
    let directory = tempfile::tempdir().unwrap();
    runtime_tokio::Runner::new(
        runtime_tokio::Config::new().with_storage_directory(directory.path()),
    )
    .start(|context| async move {
        let cache = CacheRef::new(NZU16!(4084), NZUsize!(64));
        let db = Single::<NativeDb>::init(
            context.child("records"),
            state_config("records", cache).0,
            None,
        )
        .await;
        let (db, first) = write_record(db, 1).await;
        let initial = db.committed_targets().await;
        let (db, second) = write_record(db, 2).await;
        let next = db.committed_targets().await;
        assert!(next.range.end() > initial.range.end());
        let request = Request::Operations {
            size: next.range.end(),
            start: next.range.start(),
            max_ops: MAX_FETCH_OPS,
        };
        assert!(first.serve(request).await.is_err());
        assert!(second.serve(request).await.is_ok());
        assert!(
            first
                .serve(Request::Operations {
                    size: initial.range.end(),
                    start: initial.range.start(),
                    max_ops: MAX_FETCH_OPS
                })
                .await
                .is_ok()
        );
    });
}
