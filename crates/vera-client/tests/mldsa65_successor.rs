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
use vera_client::administration::{PublishedCheckpoint, ValidatorKey, verify_mldsa65_successor};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{
    BlockId, LightBlock, Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust, ModuleId,
};
use vera_modules::vera::mldsa65::successor_checkpoint_key;
use vera_permission::RecordResponse;

#[test]
fn certified_predecessor_authenticates_the_exact_successor_record() {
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
            let activation = Mldsa65EpochTrust::new(activation.commitment(), activation).unwrap();
            let trust = Mldsa65TransitionTrust::post_quantum_only(activation, NZU64!(2));
            let successor = PublishedCheckpoint {
                genesis_id: genesis.0.0,
                epoch: 2,
                validators: vec![ValidatorKey {
                    identity: identity.as_ref().try_into().unwrap(),
                    public_key: rotated.public_key(),
                }],
            };
            let key = successor_checkpoint_key(successor.epoch);
            let set = NativeStateSet::init(
                context.child("successor"),
                native::state_config("successor", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                None,
            )
            .await;
            let entries = [
                vec![],
                vec![],
                vec![(key.clone(), Some(borsh::to_vec(&successor).unwrap()))],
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
            let record = native::record_proof_at(
                [&states.0, &states.1, &states.2, &states.3],
                root,
                ModuleId::Vera,
                &key,
            )
            .await
            .unwrap();
            let mut block = deployment.block(2, genesis.0, 0, root);
            block.context.round = Round::new(Epoch::new(1), View::new(2));
            block.context.leader = identity;
            let proposal =
                Proposal::new(block.context.round, block.context.parent.0, block.digest());
            let message = union_unique(&namespace.finalize, &proposal.encode());
            let signature = first
                .sign(&message, &mut StdRng::seed_from_u64(73))
                .unwrap();
            let mut finalization = proposal.encode().to_vec();
            finalization
                .extend_from_slice(&Signers::new(1, [Participant::new(0)]).unwrap().encode());
            finalization.extend_from_slice(&vec![signature].encode());
            let mut response = RecordResponse {
                revision: LightBlock::from_parts(&block, &finalization, &[]),
                record,
            };
            let bytes = serde_json::to_vec(&response).unwrap();
            let authorized = verify_mldsa65_successor(&bytes, &trust, 2).unwrap();
            assert_eq!(
                authorized.checkpoint().validators[0].1,
                rotated.public_key()
            );
            assert!(verify_mldsa65_successor(&bytes, &trust, 3).is_err());
            response.record.key = successor_checkpoint_key(3).into();
            assert!(
                verify_mldsa65_successor(&serde_json::to_vec(&response).unwrap(), &trust, 2)
                    .is_err()
            );
        },
    );
}
