use alloy_primitives::Bytes;
use commonware_consensus::{
    simplex::types::Finalize,
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Digestible as _, Signer as _, bls12381::dkg::feldman_desmedt::deal, ed25519,
};
use commonware_utils::{N3f1, TestRng, non_empty};

use super::*;
use crate::{BlockId, ConsensusContext};

fn fixture(
    seed: u64,
) -> (
    Vec<LightConsensusScheme>,
    LightConsensusScheme,
    EpochMaterial,
) {
    let keys = Set::from_iter_dedup(
        (0..4).map(|index| ed25519::PrivateKey::from_seed(seed + index).public_key()),
    );
    let mut rng = TestRng::new(seed);
    let (output, shares) = deal::<MinSig, _, N3f1>(
        &mut rng,
        commonware_cryptography::bls12381::primitives::sharing::Mode::NonZeroCounter,
        keys,
    )
    .expect("trusted deal");
    let signers = shares
        .into_iter()
        .map(|(_, share)| {
            LightConsensusScheme::signer(
                LIGHT_BLOCK_NAMESPACE,
                output.players().clone(),
                output.public().clone(),
                share,
            )
            .expect("matching share")
        })
        .collect();
    let verifier = LightConsensusScheme::verifier(
        LIGHT_BLOCK_NAMESPACE,
        output.players().clone(),
        output.public().clone(),
    );
    let material = EpochMaterial::new(output.players().clone(), output.public().clone());
    (signers, verifier, material)
}

fn light_fixture(seed: u64) -> LightBlock {
    light_fixture_with(seed, |_| {})
}

fn light_fixture_with(seed: u64, configure: impl FnOnce(&mut Block)) -> LightBlock {
    let (block, finalization, material) = artifacts(seed, configure);
    LightBlock::from_parts(&block, &finalization, &material)
}

fn artifacts(seed: u64, configure: impl FnOnce(&mut Block)) -> (Block, Vec<u8>, Vec<u8>) {
    let (signers, verifier, material) = fixture(seed);
    let leader = material
        .participants
        .iter()
        .next()
        .expect("participants are non-empty")
        .clone();
    let round = Round::new(Epoch::new(3), View::new(17));
    let mut block = Block {
        context: ConsensusContext {
            round,
            leader,
            parent: (View::new(16), ConsensusDigest::from([0x44; 32])),
        },
        parent: BlockId(B256::repeat_byte(0x07)),
        height: 100,
        ancestry: crate::testing::ancestry(100),
        timestamp: 1_700_000_000,
        term: 0,
        module_state_root: B256::repeat_byte(0x02),
        txs: vec![crate::Tx::new(Bytes::from_static(b"light-block"))],
        payload: None,
        native_targets: Default::default(),
        receipt_commitment: B256::repeat_byte(9),
    };
    configure(&mut block);
    let proposal = Proposal::new(round, View::new(16), block.digest());
    let votes: Vec<_> = signers
        .iter()
        .take(3)
        .map(|signer| Finalize::sign(signer, proposal.clone()).expect("sign vote"))
        .collect();
    let finalization =
        Finalization::from_finalizes(&verifier, non_empty![@votes.iter()], &Sequential)
            .expect("assemble quorum");
    (
        block,
        finalization.encode().to_vec(),
        material.encode().to_vec(),
    )
}

mod encoded;
#[cfg(feature = "post-quantum")]
mod home;

fn trusted_key() -> ConsensusPublicKey {
    *fixture(42).2.sharing.public()
}

#[test]
fn unrelated_consensus_group_is_rejected() {
    let light = light_fixture(100);
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::UntrustedConsensusKey)
    );
}

#[test]
fn valid_light_block_verifies() {
    let light = light_fixture(42);
    assert_eq!(
        verify_light_block(&light, &trusted_key()).unwrap(),
        B256::repeat_byte(0x02)
    );
}

#[test]
fn displayed_header_tampering_fails() {
    let mut light = light_fixture(42);
    light.module_state_root = encode_hex(B256::repeat_byte(0x99).as_slice());
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::BlockFieldMismatch("module_state_root"))
    );
}

#[test]
fn proposal_payload_tampering_fails() {
    let mut light = light_fixture(42);
    let encoded = decode_hex("finalization", &light.finalization).unwrap();
    let mut finalization: Finalization<LightConsensusScheme, ConsensusDigest> =
        Finalization::decode(commonware_codec::Copying(encoded.as_slice())).unwrap();
    finalization.proposal.payload = ConsensusDigest::from([0x99; 32]);
    light.finalization = encode_hex(&finalization.encode());
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::ProposalMismatch)
    );
}

#[test]
fn malformed_finalization_fails() {
    let mut light = light_fixture(42);
    light.finalization = "0xdeadbeef".into();
    assert!(matches!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::Codec(_))
    ));
}

#[test]
fn wrong_epoch_material_fails() {
    let mut light = light_fixture(42);
    let (_, _, other) = fixture(100);
    light.epoch_material = encode_hex(&other.encode());
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::UntrustedConsensusKey)
    );
}

#[test]
fn substituted_certificate_is_rejected() {
    let mut light = light_fixture(42);
    let mut finalization: Finalization<LightConsensusScheme, ConsensusDigest> =
        Finalization::decode(commonware_codec::Copying(
            decode_hex("finalization", &light.finalization)
                .unwrap()
                .as_slice(),
        ))
        .unwrap();
    let unrelated: Finalization<LightConsensusScheme, ConsensusDigest> =
        Finalization::decode(commonware_codec::Copying(
            decode_hex("finalization", &light_fixture(100).finalization)
                .unwrap()
                .as_slice(),
        ))
        .unwrap();
    finalization.certificate = unrelated.certificate;
    light.finalization = encode_hex(&finalization.encode());
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::InvalidCertificate)
    );
}

#[test]
fn signatures_shifted_along_predictable_weights_are_rejected() {
    use commonware_cryptography::bls12381::primitives::group::SmallScalar;

    let mut light = light_fixture(42);
    let mut finalization: Finalization<LightConsensusScheme, ConsensusDigest> =
        Finalization::decode(commonware_codec::Copying(
            decode_hex("finalization", &light.finalization)
                .unwrap()
                .as_slice(),
        ))
        .unwrap();
    let mut pair = finalization.certificate.get().unwrap().clone();
    let mut rng = TestRng::new(0);
    let vote_weight = SmallScalar::random(&mut rng);
    let seed_weight = SmallScalar::random(&mut rng);
    let shift = pair.vote_signature;
    pair.vote_signature += &(shift * &seed_weight);
    pair.seed_signature -= &(shift * &vote_weight);
    finalization.certificate.signature = pair.into();
    light.finalization = encode_hex(&finalization.encode());
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::InvalidCertificate)
    );
}

#[test]
fn json_round_trip_preserves_verifiability() {
    let light = light_fixture(42);
    let json = serde_json::to_string(&light).unwrap();
    let decoded: LightBlock = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, light);
    verify_light_block(&decoded, &trusted_key()).unwrap();
}

fn indirect_fixture(count: usize) -> LightBlock {
    let mut light = light_fixture(42);
    let mut parent = decode_block(&decode_hex("block", &light.block).unwrap()).unwrap();
    for index in 0..count {
        let mut child = parent.clone();
        child.parent = parent.id();
        child.height += 1;
        child.ancestry = crate::testing::ancestry(child.height);
        child.timestamp += 1;
        child.module_state_root = B256::repeat_byte(0x40);
        child.context.parent = (parent.context.round.view(), parent.digest());
        child.context.round = Round::new(Epoch::new(4), View::new(index as u64 + 1));
        light.descendants.push(encode_hex(&child.encode()));
        parent = child;
    }
    light.finalization = signed_finalization(&parent, 42);
    light
}

fn signed_finalization(block: &Block, seed: u64) -> String {
    signed_proposal(
        Proposal::new(block.context.round, block.context.parent.0, block.digest()),
        seed,
    )
}

fn signed_proposal(proposal: Proposal<ConsensusDigest>, seed: u64) -> String {
    let (signers, verifier, _) = fixture(seed);
    let votes: Vec<_> = signers
        .iter()
        .take(3)
        .map(|signer| Finalize::sign(signer, proposal.clone()).unwrap())
        .collect();
    let finalization =
        Finalization::from_finalizes(&verifier, non_empty![@votes.iter()], &Sequential).unwrap();
    encode_hex(&finalization.encode())
}

#[test]
fn descendant_certificate_authenticates_the_requested_roots_across_epochs() {
    let light = indirect_fixture(3);
    assert_eq!(light.epoch, 3);
    let requested = verify_finalized_block(&light, &trusted_key()).unwrap();
    assert_eq!(requested.height, light.height);
    assert_eq!(requested.context.round.epoch().get(), light.epoch);
    assert_eq!(
        requested,
        decode_block(&decode_hex("block", &light.block).unwrap()).unwrap()
    );
    assert_eq!(
        verify_light_block(&light, &trusted_key()).unwrap(),
        B256::repeat_byte(2)
    );
    let decoded: LightBlock =
        serde_json::from_str(&serde_json::to_string(&light).unwrap()).unwrap();
    assert_eq!(decoded, light);
    verify_light_block(&decoded, &trusted_key()).unwrap();
    let direct = serde_json::to_value(light_fixture(42)).unwrap();
    assert!(direct.get("descendants").is_none());
    verify_light_block(&serde_json::from_value(direct).unwrap(), &trusted_key()).unwrap();
}

#[test]
fn descendant_omission_reordering_and_substitution_are_rejected() {
    let light = indirect_fixture(3);
    for index in 0..light.descendants.len() {
        let mut missing = light.clone();
        missing.descendants.remove(index);
        assert!(verify_light_block(&missing, &trusted_key()).is_err());
    }
    let mut reversed = light.clone();
    reversed.descendants.reverse();
    assert_eq!(
        verify_light_block(&reversed, &trusted_key()),
        Err(LightBlockError::AncestryMismatch)
    );
    let mut changed = light.clone();
    let mut child =
        decode_block(&decode_hex("descendant", &changed.descendants[0]).unwrap()).unwrap();
    child.module_state_root = B256::repeat_byte(0x99);
    changed.descendants[0] = encode_hex(&child.encode());
    assert_eq!(
        verify_light_block(&changed, &trusted_key()),
        Err(LightBlockError::AncestryMismatch)
    );
    let mut duplicate = light.clone();
    duplicate
        .descendants
        .insert(1, duplicate.descendants[0].clone());
    assert_eq!(
        verify_light_block(&duplicate, &trusted_key()),
        Err(LightBlockError::AncestryMismatch)
    );
    let mut disconnected = light;
    disconnected.block = light_fixture(100).block;
    disconnected.block_hash =
        encode_hex(&keccak256(decode_hex("block", &disconnected.block).unwrap()).0);
    assert_eq!(
        verify_light_block(&disconnected, &trusted_key()),
        Err(LightBlockError::AncestryMismatch)
    );
}

#[test]
fn signed_height_gaps_and_untrusted_descendant_certificates_are_rejected() {
    let mut light = indirect_fixture(1);
    let mut child =
        decode_block(&decode_hex("descendant", &light.descendants[0]).unwrap()).unwrap();
    light.finalization = signed_finalization(&child, 100);
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::InvalidCertificate)
    );
    child.height += 1;
    child.ancestry = crate::testing::ancestry(child.height);
    light.descendants[0] = encode_hex(&child.encode());
    light.finalization = signed_finalization(&child, 42);
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::AncestryMismatch)
    );
}

#[test]
fn proof_limits_apply_before_decoding() {
    let mut light = indirect_fixture(LIGHT_BLOCK_MAX_DESCENDANTS);
    verify_light_block(&light, &trusted_key()).unwrap();
    serde_json::from_str::<LightBlock>(&serde_json::to_string(&light).unwrap()).unwrap();
    light.descendants.push("invalid hex".into());
    assert!(
        serde_json::from_str::<LightBlock>(&serde_json::to_string(&light).unwrap())
            .unwrap_err()
            .to_string()
            .contains("too many light block descendants")
    );
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::LimitExceeded)
    );
    light = light_fixture(42);
    let others = light.finalization.len() - 2 + light.epoch_material.len() - 2;
    light.block = "0".repeat(LIGHT_BLOCK_MAX_ARTIFACT_BYTES * 2 - others);
    light.check_artifact_limits().unwrap();
    light.block.push('0');
    assert_eq!(
        verify_light_block(&light, &trusted_key()),
        Err(LightBlockError::LimitExceeded)
    );
}

#[test]
fn receipt_evidence_binds_results_to_finality_and_submission() {
    use crate::{ExecutionReceipt, ReceiptResponse, receipt_commitment};
    let first = B256::repeat_byte(1);
    let second = B256::repeat_byte(2);
    let receipts = vec![
        ExecutionReceipt::new(first, true, 0, 0, vec![]),
        ExecutionReceipt::new(second, false, 0, 0, vec![]),
    ];
    let revision = light_fixture_with(42, |block| {
        block
            .txs
            .push(crate::Tx::new(Bytes::from_static(b"second")));
        block.receipt_commitment = receipt_commitment(100, &receipts);
    });
    let response = ReceiptResponse {
        revision,
        gas_limit: 100,
        receipts,
    };
    assert!(response.verify(first, &trusted_key()).unwrap().success());
    assert!(!response.verify(second, &trusted_key()).unwrap().success());
    assert!(response.verify(B256::ZERO, &trusted_key()).is_err());
    assert!(
        response
            .verify(first, fixture(100).2.sharing.public())
            .is_err()
    );
    let encoded = serde_json::to_vec(&response).unwrap();
    let decoded: ReceiptResponse = serde_json::from_slice(&encoded).unwrap();
    assert!(decoded.verify(first, &trusted_key()).unwrap().success());
    let mut at_limit = response.clone();
    at_limit
        .receipts
        .resize(LIGHT_BLOCK_MAX_TXS, response.receipts[0].clone());
    let encoded = serde_json::to_vec(&at_limit).unwrap();
    assert!(serde_json::from_slice::<ReceiptResponse>(&encoded).is_ok());
    at_limit.receipts.push(response.receipts[0].clone());
    let encoded = serde_json::to_vec(&at_limit).unwrap();
    assert!(
        serde_json::from_slice::<ReceiptResponse>(&encoded)
            .unwrap_err()
            .to_string()
            .contains("too many execution receipts")
    );
    for mutation in 0..6 {
        let mut changed = response.clone();
        match mutation {
            0 => changed.gas_limit += 1,
            1 => changed.receipts[0].success = false,
            2 => changed.receipts.swap(0, 1),
            3 => {
                changed.receipts.pop();
            }
            4 => changed.receipts[0].tx_hash = B256::ZERO,
            5 => changed.revision.height += 1,
            _ => unreachable!(),
        }
        assert!(
            changed.verify(first, &trusted_key()).is_err(),
            "mutation {mutation}"
        );
    }
    let mut duplicate = response;
    duplicate.receipts[1].tx_hash = first;
    duplicate.revision = light_fixture_with(42, |block| {
        block
            .txs
            .push(crate::Tx::new(Bytes::from_static(b"second")));
        block.receipt_commitment = receipt_commitment(100, &duplicate.receipts);
    });
    assert!(duplicate.verify(first, &trusted_key()).is_err());
}

fn epoch_end(block: &mut Block) {
    use commonware_cryptography::bls12381::primitives::sharing::Mode;
    use commonware_glue::dkg::types::{EpochInfo, EpochOutcome};
    let players = fixture(42).2.participants;
    let (output, _) =
        deal::<MinSig, _, N3f1>(TestRng::new(42), Mode::NonZeroCounter, players.clone()).unwrap();
    block.payload = Some(crate::DkgPayload::EpochInfo(EpochInfo {
        outcome: EpochOutcome::Success,
        epoch: Epoch::new(block.context.round.epoch().get() + 1),
        output,
        players: players.clone(),
        next_players: players,
        directory: commonware_utils::sequence::Unit,
    }));
}

#[test]
fn epoch_end_reproposal_verifies_directly_and_through_ancestry() {
    for indirect in [false, true] {
        let mut light = light_fixture_with(42, epoch_end);
        if indirect {
            light = indirect_fixture(1);
        }
        let encoded = if indirect {
            &light.descendants[0]
        } else {
            &light.block
        };
        let mut block = decode_block(&decode_hex("block", encoded).unwrap()).unwrap();
        epoch_end(&mut block);
        if indirect {
            light.descendants[0] = encode_hex(&block.encode());
        }
        let proposal = Proposal::new(
            Round::new(
                block.context.round.epoch(),
                View::new(block.context.round.view().get() + 1),
            ),
            block.context.round.view(),
            block.digest(),
        );
        light.finalization = signed_proposal(proposal, 42);
        verify_finalized_block(&light, &trusted_key()).unwrap();
        let forged = signed_proposal(
            Proposal::new(block.context.round, block.context.parent.0, block.digest()),
            100,
        );
        let mut certificate = Finalization::<LightConsensusScheme, ConsensusDigest>::decode(
            commonware_codec::Copying(
                decode_hex("finalization", &light.finalization)
                    .unwrap()
                    .as_slice(),
            ),
        )
        .unwrap();
        certificate.certificate = Finalization::<LightConsensusScheme, ConsensusDigest>::decode(
            commonware_codec::Copying(decode_hex("finalization", &forged).unwrap().as_slice()),
        )
        .unwrap()
        .certificate;
        light.finalization = encode_hex(&certificate.encode());
        assert_eq!(
            verify_finalized_block(&light, &trusted_key()).unwrap_err(),
            LightBlockError::InvalidCertificate
        );
    }
}

#[test]
fn invalid_reproposal_contexts_are_rejected_even_with_valid_signatures() {
    for terminal in [false, true] {
        let mut light = light_fixture_with(42, |block| {
            if terminal {
                epoch_end(block);
            }
        });
        let block = decode_block(&decode_hex("block", &light.block).unwrap()).unwrap();
        for (epoch, view, parent) in [
            (3, 18, 17),
            (4, 18, 17),
            (3, 16, 15),
            (3, 18, 16),
            (3, 18, 18),
        ] {
            light.finalization = signed_proposal(
                Proposal::new(
                    Round::new(Epoch::new(epoch), View::new(view)),
                    View::new(parent),
                    block.digest(),
                ),
                42,
            );
            let result = verify_finalized_block(&light, &trusted_key());
            if terminal && (epoch, view, parent) == (3, 18, 17) {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err(), LightBlockError::ProposalMismatch);
            }
        }
    }
}

#[test]
fn receipt_evidence_commits_the_refusal_kind_but_not_its_message() {
    use crate::{
        ExecutionReceipt, ReceiptResponse, Refusal, RefusalKind, RefusingModule, receipt_commitment,
    };
    let submission = B256::repeat_byte(1);
    let refusal = |kind, message: &str| Refusal::new(RefusingModule::Acp, kind, message);
    let receipts = vec![
        ExecutionReceipt::new(submission, false, 5_000, 5_000, vec![])
            .with_refusal(Some(refusal(RefusalKind::InvalidPolicy, "invalid policy"))),
    ];
    let response = ReceiptResponse {
        revision: light_fixture_with(42, |block| {
            block.receipt_commitment = receipt_commitment(100, &receipts);
        }),
        gas_limit: 100,
        receipts,
    };
    let decoded: ReceiptResponse =
        serde_json::from_slice(&serde_json::to_vec(&response).unwrap()).unwrap();
    let verified = decoded.verify(submission, &trusted_key()).unwrap();
    let reported = verified.refusal.as_ref().unwrap();
    assert_eq!(reported.kind, RefusalKind::InvalidPolicy);
    assert_eq!(reported.module, RefusingModule::Acp);
    assert_eq!(reported.message(), "invalid policy");

    let mut reworded = response.clone();
    reworded.receipts[0].refusal = Some(refusal(RefusalKind::InvalidPolicy, "other words"));
    assert!(reworded.verify(submission, &trusted_key()).is_ok());
    let mut reclassified = response.clone();
    reclassified.receipts[0].refusal = Some(refusal(RefusalKind::OutOfGas, "invalid policy"));
    assert!(reclassified.verify(submission, &trusted_key()).is_err());
    let mut dropped = response;
    dropped.receipts[0].refusal = None;
    assert!(dropped.verify(submission, &trusted_key()).is_err());

    let succeeded = vec![
        ExecutionReceipt::new(submission, true, 5_000, 5_000, vec![])
            .with_refusal(Some(refusal(RefusalKind::InvalidPolicy, ""))),
    ];
    let contradictory = ReceiptResponse {
        revision: light_fixture_with(42, |block| {
            block.receipt_commitment = receipt_commitment(100, &succeeded);
        }),
        gas_limit: 100,
        receipts: succeeded,
    };
    assert!(contradictory.verify(submission, &trusted_key()).is_err());
}

#[cfg(feature = "post-quantum")]
mod mldsa {
    use super::*;
    use commonware_cryptography::certificate::Signers;
    use commonware_utils::Participant;
    use rand10::{SeedableRng as _, rngs::StdRng};
    use vera_crypto::mldsa65::SigningKey;

    fn epoch_committee() -> (Mldsa65Checkpoint, Vec<SigningKey>) {
        let mut identities: Vec<_> = (4..8)
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect();
        identities.sort_unstable();
        let signing_keys: Vec<_> = (1..=4)
            .map(|seed| SigningKey::from_seed(&[seed; 32]))
            .collect();
        let validators = identities
            .into_iter()
            .zip(signing_keys.iter().map(SigningKey::public_key))
            .collect();
        (
            Mldsa65Checkpoint {
                genesis: BlockId(B256::repeat_byte(0x31)),
                epoch: 4,
                scheme: crate::CommitteeScheme::MlDsa65,
                validators,
            },
            signing_keys,
        )
    }

    fn certificate(
        checkpoint: &Mldsa65Checkpoint,
        proposal: &Proposal<ConsensusDigest>,
        keys: &[SigningKey],
    ) -> Vec<u8> {
        use commonware_consensus::simplex::scheme::Namespace;
        use commonware_utils::union_unique;

        let namespace = Namespace::new(&checkpoint.simplex_namespace());
        let message = union_unique(&namespace.finalize, &proposal.encode());
        let bitmap = Signers::new(4, (0..keys.len()).map(Participant::from_usize)).unwrap();
        let mut rng = StdRng::seed_from_u64(8);
        let signatures: Vec<_> = keys
            .iter()
            .map(|key| key.sign(&message, &mut rng).unwrap())
            .collect();
        let mut bytes = proposal.encode().to_vec();
        bytes.extend_from_slice(&bitmap.encode());
        bytes.extend_from_slice(&signatures.encode());
        bytes
    }

    #[test]
    fn pinned_checkpoint_rejects_other_deployments_epochs_and_committees() {
        let (checkpoint, _) = epoch_committee();
        let pinned = checkpoint.commitment();
        let (mut different_deployment, _) = epoch_committee();
        different_deployment.genesis = BlockId(B256::repeat_byte(0x32));
        let (mut different_epoch, _) = epoch_committee();
        different_epoch.epoch += 1;
        let (mut different_committee, _) = epoch_committee();
        different_committee.validators[0].1 = SigningKey::from_seed(&[8; 32]).public_key();

        for untrusted in [different_deployment, different_epoch, different_committee] {
            assert!(matches!(
                Mldsa65EpochTrust::new(pinned, untrusted),
                Err(Mldsa65CheckpointError::CommitmentMismatch)
            ));
        }

        let (mut duplicate, _) = epoch_committee();
        duplicate.validators[1].1 = duplicate.validators[0].1;
        assert!(matches!(
            Mldsa65EpochTrust::new(duplicate.commitment(), duplicate),
            Err(Mldsa65CheckpointError::DuplicateSigningKey)
        ));
        let (mut reordered, _) = epoch_committee();
        reordered.validators.swap(0, 1);
        assert!(matches!(
            Mldsa65EpochTrust::new(reordered.commitment(), reordered),
            Err(Mldsa65CheckpointError::ValidatorOrder)
        ));
        assert!(Mldsa65EpochTrust::new(pinned, checkpoint).is_ok());
    }

    #[test]
    fn validator_replacement_requires_adjacent_committees_with_distinct_identities_and_keys() {
        use Mldsa65CheckpointError::{
            InvalidValidatorReplacement, MissingReplacementCommittee, ReusedReplacementKey,
        };

        let (predecessor, _) = epoch_committee();
        let (outgoing, old_key) = predecessor.validators[0].clone();
        let replacement = ed25519::PrivateKey::from_seed(8).public_key();
        let replacement_key = SigningKey::from_seed(&[8; 32]).public_key();

        let policy = |epoch, validators| {
            let (predecessor, _) = epoch_committee();
            let successor = Mldsa65Checkpoint {
                genesis: predecessor.genesis,
                epoch,
                scheme: crate::CommitteeScheme::MlDsa65,
                validators,
            };
            Mldsa65TransitionTrust::post_quantum_only(
                Mldsa65EpochTrust::new(predecessor.commitment(), predecessor).unwrap(),
                std::num::NonZeroU64::new(25).unwrap(),
            )
            .with_successor(Mldsa65EpochTrust::new(successor.commitment(), successor).unwrap())
            .unwrap()
        };

        let mut replaced = predecessor.validators[1..].to_vec();
        replaced.push((replacement.clone(), replacement_key));
        replaced.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        assert!(
            policy(5, replaced.clone())
                .verify_validator_replacement(5, &outgoing, &replacement)
                .is_ok()
        );
        assert_eq!(
            policy(6, replaced.clone()).verify_validator_replacement(6, &outgoing, &replacement),
            Err(MissingReplacementCommittee(5))
        );
        assert_eq!(
            policy(5, replaced.clone()).verify_validator_replacement(5, &outgoing, &outgoing),
            Err(InvalidValidatorReplacement)
        );

        let mut still_authorized = replaced.clone();
        still_authorized.push((outgoing.clone(), old_key));
        still_authorized.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        assert_eq!(
            policy(5, still_authorized).verify_validator_replacement(5, &outgoing, &replacement),
            Err(InvalidValidatorReplacement)
        );

        for validator in [replacement.clone(), predecessor.validators[1].0.clone()] {
            let mut reused = replaced.clone();
            reused
                .iter_mut()
                .find(|(identity, _)| *identity == validator)
                .unwrap()
                .1 = old_key;
            assert_eq!(
                policy(5, reused).verify_validator_replacement(5, &outgoing, &replacement),
                Err(ReusedReplacementKey)
            );
        }
    }

    #[test]
    fn successor_rejects_retired_voter_at_the_new_term_and_preserves_predecessor_history() {
        let (predecessor, mut signing_keys) = epoch_committee();
        let (boundary, _, _) = artifacts(42, |block| {
            block.height = 124;
            block.ancestry = crate::testing::ancestry(block.height);
            block.context.round = Round::new(Epoch::new(predecessor.epoch), View::new(17));
            block.term = 1;
            epoch_end(block);
        });
        let boundary_proposal = CertificationTarget::from_ancestry(&boundary, boundary.id().0, &[])
            .unwrap()
            .proposal;
        let boundary_finalization =
            certificate(&predecessor, &boundary_proposal, &signing_keys[..3]);
        let boundary_proof = LightBlock::from_parts(&boundary, &boundary_finalization, &[]);

        let mut successor = Mldsa65Checkpoint {
            epoch: predecessor.epoch + 1,
            scheme: crate::CommitteeScheme::MlDsa65,
            genesis: predecessor.genesis,
            validators: predecessor.validators.clone(),
        };
        let replacement = SigningKey::from_seed(&[8; 32]);
        successor.validators[0].1 = replacement.public_key();

        let mut next = boundary.clone();
        next.parent = boundary.id();
        next.height += 1;
        next.ancestry = crate::testing::ancestry(next.height);
        next.context.round = Round::new(Epoch::new(successor.epoch), View::new(18));
        next.context.parent.0 = boundary.context.round.view();
        next.payload = None;
        next.term = boundary.term + 1;
        let descendant = next.encode().to_vec();
        let proposal = CertificationTarget::from_ancestry(
            &boundary,
            boundary.id().0,
            std::slice::from_ref(&descendant),
        )
        .unwrap()
        .proposal;

        // The two other signing keys and the proposal are identical in both proofs.
        let retired_finalization = certificate(&successor, &proposal, &signing_keys[..3]);
        signing_keys[0] = replacement;
        let successor_finalization = certificate(&successor, &proposal, &signing_keys[..3]);
        let retired_proof = LightBlock::from_parts(&next, &retired_finalization, &[]);
        let successor_proof = LightBlock::from_parts(&next, &successor_finalization, &[]);

        let continued_predecessor = Mldsa65Checkpoint {
            epoch: successor.epoch,
            scheme: crate::CommitteeScheme::MlDsa65,
            genesis: predecessor.genesis,
            validators: predecessor.validators.clone(),
        };
        let continued_trust =
            Mldsa65EpochTrust::new(continued_predecessor.commitment(), continued_predecessor)
                .unwrap();
        assert_eq!(
            continued_trust.finalized_block(&retired_proof).unwrap(),
            next
        );

        let predecessor_trust =
            Mldsa65EpochTrust::new(predecessor.commitment(), predecessor).unwrap();
        let successor_trust = Mldsa65EpochTrust::new(successor.commitment(), successor).unwrap();
        let schedule = Mldsa65TransitionTrust::new(
            trusted_key(),
            predecessor_trust,
            commonware_utils::NZU64!(25),
        )
        .with_successor(successor_trust)
        .unwrap();
        assert_eq!(schedule.finalized_block(&successor_proof).unwrap(), next);
        assert_eq!(
            schedule.finalized_block(&retired_proof),
            Err(LightBlockError::InvalidCertificate)
        );

        let mut descendant_proof = LightBlock::from_parts(&boundary, &successor_finalization, &[]);
        descendant_proof.descendants.push(encode_hex(&descendant));
        assert_eq!(schedule.finalized_block(&boundary_proof).unwrap(), boundary);
        let mut descendant_artifacts = descendant_proof.artifacts().unwrap();
        assert_eq!(
            schedule.finalized_artifacts(&descendant_artifacts).unwrap(),
            (boundary.clone(), boundary.id().0)
        );
        descendant_artifacts.finalization = retired_finalization;
        assert_eq!(
            schedule.finalized_artifacts(&descendant_artifacts),
            Err(LightBlockError::InvalidCertificate)
        );
    }

    #[test]
    fn pinned_epoch_verifies_the_certified_descendant_and_returns_the_requested_block() {
        let (checkpoint, signing_keys) = epoch_committee();
        let (historical, historical_certificate, material) = artifacts(42, |block| {
            block.height = 99;
            block.ancestry = crate::testing::ancestry(99);
            epoch_end(block);
        });
        let mut descendant = historical.clone();
        descendant.parent = historical.id();
        descendant.height += 1;
        descendant.ancestry = crate::testing::ancestry(descendant.height);
        descendant.context.round = Round::new(Epoch::new(4), View::new(18));
        descendant.context.parent.0 = historical.context.round.view();
        descendant.payload = None;

        let bytes = descendant.encode().to_vec();
        let proposal = CertificationTarget::from_ancestry(
            &historical,
            historical.id().0,
            std::slice::from_ref(&bytes),
        )
        .unwrap()
        .proposal;
        let finalization = certificate(&checkpoint, &proposal, &signing_keys[..3]);
        let below_quorum = certificate(&checkpoint, &proposal, &signing_keys[..2]);
        let mut unbound = proposal.clone();
        unbound.round = Round::new(Epoch::new(5), proposal.round.view());
        let wrong_epoch = certificate(&checkpoint, &unbound, &signing_keys[..3]);
        let mut foreign = epoch_committee().0;
        foreign.genesis = BlockId(B256::repeat_byte(0x42));
        let wrong_deployment = certificate(&foreign, &proposal, &signing_keys[..3]);
        let trust = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap();

        let light = LightBlock::from_parts(&descendant, &finalization, &[]);
        assert_eq!(trust.finalized_block(&light).unwrap(), descendant);

        let mut historical_light = LightBlock::from_parts(&historical, &finalization, &[]);
        historical_light.descendants.push(encode_hex(&bytes));
        assert_eq!(
            trust.finalized_block(&historical_light).unwrap(),
            historical
        );
        let mut raw = historical_light.artifacts().unwrap();
        assert_eq!(
            trust.finalized_artifacts(&raw).unwrap(),
            (historical.clone(), historical.id().0)
        );
        let mut trailing = raw.finalization.clone();
        trailing.push(0);
        for rejected in [below_quorum, wrong_deployment, trailing] {
            raw.finalization = rejected;
            assert_eq!(
                trust.finalized_artifacts(&raw),
                Err(LightBlockError::InvalidCertificate)
            );
        }
        raw.finalization = wrong_epoch;
        assert_eq!(
            trust.finalized_artifacts(&raw),
            Err(LightBlockError::ProposalMismatch)
        );
        raw.finalization = finalization;
        raw.epoch_material = material.clone();
        assert!(matches!(
            trust.finalized_artifacts(&raw),
            Err(LightBlockError::EpochMaterial(_))
        ));

        let historical_light =
            LightBlock::from_parts(&historical, &historical_certificate, &material);
        assert_eq!(
            trust.finalized_block(&historical_light),
            Err(LightBlockError::UntrustedFinalityEpoch(3))
        );
        assert_eq!(
            verify_finalized_block(&historical_light, &trusted_key()).unwrap(),
            historical
        );

        let mixed = Mldsa65TransitionTrust::new(trusted_key(), trust, commonware_utils::NZU64!(25));
        assert_eq!(
            mixed.finalized_block(&historical_light).unwrap(),
            historical
        );
        assert_eq!(mixed.finalized_block(&light).unwrap(), descendant);

        raw.epoch_material.clear();
        assert_eq!(
            mixed.finalized_artifacts(&raw).unwrap(),
            (historical.clone(), historical.id().0)
        );
        let post_activation_bls = signed_finalization(&descendant, 42);
        raw.finalization = decode_hex("finalization", &post_activation_bls).unwrap();
        raw.epoch_material = material.clone();
        assert_eq!(
            verify_finalized_artifacts(&raw, &trusted_key()).unwrap().0,
            historical
        );
        assert!(matches!(
            mixed.finalized_artifacts(&raw),
            Err(LightBlockError::EpochMaterial(_))
        ));

        let mut retrograde = descendant.clone();
        retrograde.context.round = Round::new(Epoch::new(3), View::new(19));
        let retrograde = LightBlock::from_parts(
            &retrograde,
            &decode_hex("finalization", &signed_finalization(&retrograde, 42)).unwrap(),
            &material,
        );
        assert!(verify_finalized_block(&retrograde, &trusted_key()).is_ok());
        assert_eq!(
            mixed.finalized_block(&retrograde),
            Err(LightBlockError::EpochAtHeight {
                height: 100,
                expected: 4,
                actual: 3,
            })
        );

        let mut later = descendant;
        later.height = 125;
        later.ancestry = crate::testing::ancestry(125);
        later.context.round = Round::new(Epoch::new(5), View::new(20));
        let later = LightBlock::from_parts(&later, &raw.finalization, &[]);
        assert_eq!(
            mixed.finalized_block(&later),
            Err(LightBlockError::UntrustedFinalityEpoch(5))
        );
    }
}
