use super::*;
use alloy_primitives::FixedBytes;
use commonware_actor::{Feedback, Unreliable};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_p2p::{CheckedSender, LimitedSender};
use commonware_runtime::{IoBufs, Runner as _, Supervisor as _, tokio as runtime};
use futures::FutureExt as _;
use std::time::{Duration, SystemTime};
use vera_crypto::bls;
use vera_domain::NativeTx;
use vera_executor::{ExecutionConfig, dispatch::ACP_ADDRESS};

const CHAIN_ID: u64 = 9001;

#[derive(Clone, Default)]
struct RecordingSender(Arc<parking_lot::Mutex<Vec<Vec<u8>>>>);

impl LimitedSender for RecordingSender {
    type PublicKey = ed25519::PublicKey;
    type Checked<'a> = Self;

    fn check(&mut self, recipients: Recipients<Self::PublicKey>) -> Result<Self, SystemTime> {
        assert!(matches!(recipients, Recipients::All));
        Ok(self.clone())
    }
}

impl CheckedSender for RecordingSender {
    type PublicKey = ed25519::PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        vec![ed25519::PrivateKey::from_seed(1).public_key()]
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        assert!(!priority);
        self.0
            .lock()
            .push(message.into().coalesce().as_ref().to_vec());
        Unreliable::new(Feedback::Ok)
    }
}

fn signed_request(nonce: u64) -> Bytes {
    let mut request = NativeTx {
        chain_id: CHAIN_ID,
        nonce,
        // The compressed G1 generator is the public key for scalar one.
        bls_pubkey: alloy_primitives::hex!(
            "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        )
        .into(),
        target: ACP_ADDRESS,
        calldata: Bytes::new(),
        signature: FixedBytes::ZERO,
    };
    request.signature =
        FixedBytes::from_slice(&bls::sign(&1u64.into(), &request.signing_data()).unwrap());
    request.encode_wire().into()
}

#[test]
fn concurrent_duplicate_submissions_preserve_nonces_and_local_retry_tracking() {
    let directory = tempfile::tempdir().unwrap();
    runtime::Runner::new(runtime::Config::new().with_storage_directory(directory.path())).start(
        |context| {
            Box::pin(async move {
                let validator: SharedValidator = Arc::new(OnceLock::new());
                validator
                    .set(Mutex::new(Admission::new(MempoolValidator::new(
                        ExecutionConfig::new(CHAIN_ID),
                    ))))
                    .unwrap();
                let pool = InMemoryMempool::new();
                let sender = RecordingSender::default();
                let gossip = TxGossip::new(
                    context.child("tx_clock"),
                    pool.clone(),
                    validator.clone(),
                    ExecutionConfig::new(CHAIN_ID),
                    None,
                    sender.clone(),
                );
                let first = signed_request(0);
                let first_tx = Tx::new(first.clone());
                let signer = MempoolValidator::pre_validate_native(
                    &ExecutionConfig::new(CHAIN_ID),
                    &first,
                    None,
                )
                .unwrap()
                .signer_did;

                // Both submissions pass the unlocked duplicate check before either inserts.
                let admission = validator.get().unwrap().lock().await;
                let mut submitting = Box::pin(gossip.submit(first.clone()));
                let mut duplicate = Box::pin(gossip.submit(first.clone()));
                assert!(submitting.as_mut().now_or_never().is_none());
                assert!(duplicate.as_mut().now_or_never().is_none());
                drop(admission);
                let (inserted, repeated) = futures::join!(submitting, duplicate);
                assert!(inserted.unwrap());
                assert!(!repeated.unwrap());
                assert!(!gossip.submit(first.clone()).await.unwrap());
                assert_eq!(pool.len(), 1);
                assert_eq!(sender.0.lock().as_slice(), &[first.to_vec()]);
                assert_eq!(
                    pool.local_reannouncement(
                        context.current() + Duration::from_secs(2),
                        16,
                        vera_domain::MAX_TX_BYTES,
                    ),
                    vec![first_tx.clone()]
                );

                let pending = signed_request(1);
                assert!(gossip.submit(pending.clone()).await.unwrap());
                assert_eq!(validator.get().unwrap().lock().await.remembered(), 2);
                pool.prune(&[first_tx.id()]);
                let mut finalized_nonces = NativeNonceStore::default();
                finalized_nonces.check_and_increment(&signer, 0).unwrap();
                recheck(&pool, &validator, finalized_nonces).await;
                // The finalized request's admission result is released; the
                // pending one is replayed from it without being decoded again.
                assert_eq!(validator.get().unwrap().lock().await.remembered(), 1);
                let stale = gossip.submit(first).await.unwrap_err();
                assert!(
                    matches!(&stale, vera_jsonrpc::TxSubmitError::Rejected(message)
                        if message.contains("expected 2, got 0")),
                    "{stale}"
                );
                assert!(!pool.contains(&first_tx.id()));
                assert_eq!(pool.len(), 1);

                let peer = signed_request(2);
                assert!(
                    admit(
                        &pool,
                        &validator,
                        &ExecutionConfig::new(CHAIN_ID),
                        None,
                        peer.clone(),
                    )
                    .await
                    .unwrap()
                );
                assert!(!gossip.submit(peer.clone()).await.unwrap());
                assert_eq!(pool.len(), 2);
                assert_eq!(sender.0.lock().len(), 2);
                assert_eq!(
                    pool.local_reannouncement(
                        context.current() + Duration::from_secs(10),
                        16,
                        vera_domain::MAX_TX_BYTES,
                    ),
                    vec![Tx::new(pending.clone())]
                );
                pool.prune(&[Tx::new(pending).id(), Tx::new(peer).id()]);
                assert!(
                    pool.local_reannouncement(
                        context.current() + Duration::from_secs(20),
                        16,
                        vera_domain::MAX_TX_BYTES,
                    )
                    .is_empty()
                );

                let mut filler: Vec<_> = (0..5)
                    .map(|byte| Tx::new(vec![byte; vera_domain::MAX_TX_BYTES].into()))
                    .collect();
                filler.push(Tx::new(
                    vec![0xff; (64 << 20) - 5 * vera_domain::MAX_TX_BYTES].into(),
                ));
                for tx in &filler {
                    assert!(pool.insert(tx.clone()));
                }
                let blocked = signed_request(3);
                assert!(matches!(
                    gossip.submit(blocked.clone()).await,
                    Err(vera_jsonrpc::TxSubmitError::AtCapacity)
                ));
                assert_eq!(pool.len(), filler.len());
                assert_eq!(sender.0.lock().len(), 2);
                assert!(!pool.contains(&Tx::new(blocked.clone()).id()));
                pool.prune(&[filler[0].id()]);
                assert!(gossip.submit(blocked.clone()).await.unwrap());
                assert!(pool.contains(&Tx::new(blocked).id()));
                assert_eq!(sender.0.lock().len(), 3);
            })
        },
    );
}

#[test]
fn a_request_that_is_not_native_is_refused_at_admission() {
    runtime::Runner::default().start(|_| {
        Box::pin(async move {
            let validator: SharedValidator = Arc::new(OnceLock::new());
            validator
                .set(Mutex::new(Admission::new(MempoolValidator::new(
                    ExecutionConfig::new(CHAIN_ID),
                ))))
                .unwrap();
            let pool = InMemoryMempool::new();
            for bytes in [Bytes::from_static(&[0x02, 0xc0]), Bytes::new()] {
                let refused = admit(
                    &pool,
                    &validator,
                    &ExecutionConfig::new(CHAIN_ID),
                    None,
                    bytes,
                )
                .await
                .unwrap_err();
                assert!(matches!(refused, TxSubmitError::Rejected(_)), "{refused}");
            }
            assert_eq!(pool.len(), 0);
            // The signer's sequence is untouched by the refusals.
            assert!(
                admit(
                    &pool,
                    &validator,
                    &ExecutionConfig::new(CHAIN_ID),
                    None,
                    signed_request(0),
                )
                .await
                .unwrap()
            );
        })
    });
}
