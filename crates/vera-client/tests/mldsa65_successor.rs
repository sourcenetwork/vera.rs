//! Verify a successor committee against a certified native state record.

#![cfg(feature = "post-quantum")]

use alloy_primitives::B256;
use commonware_codec::Encode as _;
use commonware_consensus::{
    simplex::{scheme::Namespace, types::Proposal},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Digestible as _, Signer as _, certificate::Signers, ed25519};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZU64, NZUsize, Participant, union_unique};
use rand10::{SeedableRng as _, rngs::StdRng};
use vera_backend::native::{self, NativeStateSet};
use vera_client::ClientError;
use vera_client::administration::{
    Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65ScheduleAnchor, PublishedCheckpoint,
    ValidatorKey, restore_mldsa65_schedule, verify_mldsa65_successor,
};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{
    Block, BlockId, FinalityTrust as _, LightBlock, LightBlockError, Mldsa65Checkpoint,
    Mldsa65EpochTrust, Mldsa65TransitionTrust, ModuleId,
};
use vera_modules::vera::mldsa65::{CHECKPOINT_KEY, successor_checkpoint_key};
use vera_permission::RecordResponse;

fn certify(block: &Block, namespace: &Namespace, key: &SigningKey) -> LightBlock {
    let proposal = Proposal::new(block.context.round, block.context.parent.0, block.digest());
    let message = union_unique(&namespace.finalize, &proposal.encode());
    let signature = key.sign(&message, &mut StdRng::seed_from_u64(73)).unwrap();
    let mut finalization = proposal.encode().to_vec();
    finalization.extend_from_slice(&Signers::new(1, [Participant::new(0)]).unwrap().encode());
    finalization.extend_from_slice(&vec![signature].encode());
    LightBlock::from_parts(block, &finalization, &[])
}

#[test]
fn certified_predecessors_restore_a_contiguous_schedule() {
    let directory = tempfile::tempdir().unwrap();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(directory.path())).start(
        |context| async move {
            let deployment = vera_domain::testing::TestDeployment::new(71);
            let genesis = BlockId(B256::repeat_byte(7));
            let identity = ed25519::PrivateKey::from_seed(72).public_key();
            let first = SigningKey::from_seed(&[1; 32]);
            let rotated = SigningKey::from_seed(&[2; 32]);
            let activation = Mldsa65Checkpoint {
                genesis,
                epoch: 1,
                validators: vec![(identity.clone(), first.public_key())],
            };
            let namespace = Namespace::new(&activation.simplex_namespace());
            let anchor = Mldsa65ScheduleAnchor {
                genesis,
                epoch_length: NZU64!(2),
                historical_key: deployment.key(),
                activation_commitment: activation.commitment(),
            };
            let activation =
                Mldsa65EpochTrust::new(anchor.activation_commitment, activation).unwrap();
            let trust = Mldsa65TransitionTrust::post_quantum_only(activation, NZU64!(2));
            let published = |epoch, signing_key: &SigningKey| PublishedCheckpoint {
                genesis_id: genesis.0.0,
                epoch,
                validators: vec![ValidatorKey {
                    identity: identity.as_ref().try_into().unwrap(),
                    public_key: signing_key.public_key(),
                }],
            };
            let second_key = successor_checkpoint_key(2);
            let third_key = successor_checkpoint_key(3);
            let wrong_key = successor_checkpoint_key(4);
            let set = NativeStateSet::init(
                context.child("successor"),
                native::state_config("successor", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let entries = [
                vec![],
                vec![],
                vec![
                    (
                        CHECKPOINT_KEY.to_vec(),
                        Some(borsh::to_vec(&published(1, &first)).unwrap()),
                    ),
                    (
                        second_key.clone(),
                        Some(borsh::to_vec(&published(2, &rotated)).unwrap()),
                    ),
                    (
                        third_key.clone(),
                        Some(
                            published(3, &rotated)
                                .publication_digest()
                                .unwrap()
                                .to_vec(),
                        ),
                    ),
                    (wrong_key.clone(), Some([0xff; 32].to_vec())),
                ],
                vec![],
            ];
            set.apply(
                native::prepare(set.new_batches().await, entries)
                    .await
                    .unwrap(),
            )
            .await;
            let states = futures::join!(set.0.read(), set.1.read(), set.2.read(), set.3.read());
            let roots = [
                states.0.root().0,
                states.1.root().0,
                states.2.root().0,
                states.3.root().0,
            ];
            let root = vera_modules::module_state::combine_module_roots(&roots);
            let record = |key| {
                native::record_proof_at(
                    [&states.0, &states.1, &states.2, &states.3],
                    root,
                    ModuleId::Vera,
                    key,
                )
            };
            let initial = deployment.block(1, genesis.0, 0, root);
            let first_evidence = serde_json::to_vec(&RecordResponse {
                revision: deployment.light_block(&initial),
                record: record(CHECKPOINT_KEY).await.unwrap(),
            })
            .unwrap();
            let mut block = deployment.block(2, genesis.0, 0, root);
            block.context.round = Round::new(Epoch::new(1), View::new(2));
            block.context.leader = identity.clone();
            let mut response = RecordResponse {
                revision: certify(&block, &namespace, &first),
                record: record(&second_key).await.unwrap(),
            };
            let bytes = serde_json::to_vec(&response).unwrap();
            let authorized = verify_mldsa65_successor(&bytes, &trust, 2).unwrap();
            assert_eq!(
                authorized.checkpoint().validators[0].1,
                rotated.public_key()
            );
            assert!(verify_mldsa65_successor(&bytes, &trust, 3).is_err());
            let mut second = deployment.block(4, genesis.0, 0, root);
            second.context.round = Round::new(Epoch::new(2), View::new(4));
            second.context.leader = identity.clone();
            let third_evidence = serde_json::to_vec(&RecordResponse {
                revision: certify(&second, &namespace, &rotated),
                record: record(&third_key).await.unwrap(),
            })
            .unwrap();
            let restore = |sources: &[&[u8]], through| {
                restore_mldsa65_schedule(
                    &anchor,
                    &first_evidence,
                    sources.iter().copied().map(Ok),
                    through,
                )
            };
            assert!(matches!(
                restore(&[&bytes], 3),
                Err(ClientError::Finalization(
                    LightBlockError::UntrustedFinalityEpoch(3)
                ))
            ));
            assert!(restore(&[&third_evidence, &bytes], 3).is_err());
            assert!(restore(&[&bytes, &bytes, &third_evidence], 3).is_err());
            let restored = restore(&[&bytes, &third_evidence], 3).unwrap();
            let evidence_dir = tempfile::tempdir().unwrap();
            let disk = Mldsa65EvidenceStore::new(evidence_dir.path());
            assert!(disk.restore_for_startup(&anchor, 1, 0).unwrap().is_none());
            assert!(matches!(
                disk.restore_for_startup(&anchor, 1, 1),
                Err(Mldsa65EvidenceError::Read { .. })
            ));
            assert!(disk.store_successor(&anchor, 2, &bytes).is_err());
            disk.store_activation(&anchor, &first_evidence).unwrap();
            disk.store_activation(&anchor, &first_evidence).unwrap();
            assert!(matches!(
                disk.restore_for_startup(&anchor, 2, 0),
                Err(Mldsa65EvidenceError::ActivationEpoch {
                    configured: 2,
                    certified: 1,
                })
            ));
            assert!(disk.store_successor(&anchor, 3, &third_evidence).is_err());
            disk.store_successor(&anchor, 2, &bytes).unwrap();
            assert!(disk.restore(&anchor, 3).is_err());
            disk.store_successor(&anchor, 3, &third_evidence).unwrap();
            disk.store_successor(&anchor, 3, &third_evidence).unwrap();
            let reopened = Mldsa65EvidenceStore::new(evidence_dir.path());
            assert_eq!(
                reopened
                    .restore_for_startup(&anchor, 1, 1)
                    .unwrap()
                    .unwrap()
                    .commitment(),
                restored.commitment(),
                "evidence can be durable before the corresponding execution cursor"
            );
            assert!(matches!(
                reopened.restore_for_startup(&anchor, 1, 4),
                Err(Mldsa65EvidenceError::Read { .. })
            ));
            assert_eq!(
                reopened.restore(&anchor, 3).unwrap().commitment(),
                restored.commitment()
            );
            assert_eq!(
                reopened.restore(&anchor, 2).unwrap().commitment(),
                restore(&[&bytes], 2).unwrap().commitment()
            );
            let successor_file = evidence_dir.path().join("epoch-00000000000000000003.json");
            std::fs::write(&successor_file, b"incomplete").unwrap();
            assert!(reopened.restore_for_startup(&anchor, 1, 1).is_err());
            assert!(reopened.restore(&anchor, 3).is_err());
            assert!(
                reopened
                    .store_successor(&anchor, 3, &third_evidence)
                    .is_err()
            );
            assert_eq!(std::fs::read(&successor_file).unwrap(), b"incomplete");
            std::fs::File::create(&successor_file)
                .unwrap()
                .set_len(vera_permission::RECORD_RESPONSE_BYTES as u64 + 1)
                .unwrap();
            assert!(matches!(
                reopened.restore(&anchor, 3),
                Err(Mldsa65EvidenceError::TooLarge(_))
            ));
            assert_eq!(
                restored
                    .checkpoints()
                    .map(|entry| entry.epoch)
                    .collect::<Vec<_>>(),
                [1, 2, 3]
            );
            let mut third = deployment.block(6, genesis.0, 0, root);
            third.context.round = Round::new(Epoch::new(3), View::new(6));
            third.context.leader = identity;
            assert_eq!(
                restored
                    .finalized_block(&certify(&third, &namespace, &rotated))
                    .unwrap(),
                third
            );
            assert!(
                restored
                    .finalized_block(&certify(&third, &namespace, &first))
                    .is_err()
            );
            let wrong = serde_json::to_vec(&RecordResponse {
                revision: certify(&third, &namespace, &rotated),
                record: record(&wrong_key).await.unwrap(),
            })
            .unwrap();
            assert!(matches!(
                verify_mldsa65_successor(&wrong, &restored, 4),
                Err(ClientError::InvalidResponse(
                    "ML-DSA successor digest differs from predecessor"
                ))
            ));
            response.record.key = successor_checkpoint_key(3).into();
            assert!(
                verify_mldsa65_successor(&serde_json::to_vec(&response).unwrap(), &trust, 2)
                    .is_err()
            );
        },
    );
}
