use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;

use super::*;
use crate::{CommitteeScheme, HomeSigner};

const TERM: u64 = 7;

fn home_committee(devices: u8) -> (Mldsa65Checkpoint, Vec<SigningKey>) {
    let mut listed: Vec<_> = (0..devices)
        .map(|index| {
            (
                ed25519::PrivateKey::from_seed(u64::from(index) + 40).public_key(),
                SigningKey::from_seed(&[index + 1; 32]),
            )
        })
        .collect();
    listed.sort_by(|left, right| left.0.cmp(&right.0));
    let validators = listed
        .iter()
        .map(|(identity, key)| (identity.clone(), key.public_key()))
        .collect();
    (
        Mldsa65Checkpoint {
            genesis: BlockId(B256::repeat_byte(0x51)),
            epoch: 4,
            scheme: CommitteeScheme::HomeMlDsa65,
            validators,
        },
        listed.into_iter().map(|(_, key)| key).collect(),
    )
}

fn home_block() -> Block {
    artifacts(42, |block| {
        block.context.round = Round::new(Epoch::new(4), View::new(17));
        block.term = TERM;
    })
    .0
}

fn signed(
    checkpoint: &Mldsa65Checkpoint,
    block: &Block,
    index: u8,
    key: &SigningKey,
) -> FinalizedArtifacts {
    use commonware_consensus::simplex::scheme::Namespace;
    use commonware_utils::union_unique;

    let proposal = CertificationTarget::from_ancestry(block, block.id().0, &[])
        .unwrap()
        .proposal;
    let namespace = Namespace::new(&checkpoint.simplex_namespace());
    let message = union_unique(&namespace.finalize, &proposal.encode());
    let signature = key.sign(&message, &mut StdRng::seed_from_u64(3)).unwrap();
    let mut finalization = proposal.encode().to_vec();
    finalization.push(index);
    finalization.extend_from_slice(&signature);
    FinalizedArtifacts {
        block: block.encode().to_vec(),
        finalization,
        epoch_material: Vec::new(),
        descendants: Vec::new(),
    }
}

fn trust(checkpoint: Mldsa65Checkpoint) -> Mldsa65TransitionTrust {
    let epoch = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap();
    Mldsa65TransitionTrust::post_quantum_only(epoch, commonware_utils::NZU64!(25))
}

#[test]
fn a_home_epoch_needs_the_independently_followed_holder() {
    let (checkpoint, keys) = home_committee(2);
    let mut block = home_block();
    block.term = 0;
    let proof = signed(&checkpoint, &block, 0, &keys[0]);
    let light = LightBlock::from_parts(&block, &proof.finalization, &[]);
    let epoch = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint.clone()).unwrap();
    assert_eq!(
        epoch.finalized_block(&light),
        Err(LightBlockError::TermHolderUnknown { term: 0 })
    );
    let terms = |index: usize| crate::HomeTerms::new(checkpoint.validators[index].0.clone());
    assert_eq!(
        epoch
            .clone()
            .with_home_terms(terms(1))
            .finalized_block(&light),
        Err(LightBlockError::NotTermHolder { term: 0 })
    );
    assert_eq!(
        epoch
            .with_home_terms(terms(0))
            .finalized_block(&light)
            .unwrap(),
        block
    );
}

#[test]
fn any_listed_device_finalizes_and_is_named() {
    let (checkpoint, keys) = home_committee(3);
    let identities: Vec<_> = checkpoint
        .validators
        .iter()
        .map(|(identity, _)| identity.clone())
        .collect();
    let block = home_block();
    let artifacts: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| signed(&checkpoint, &block, index as u8, key))
        .collect();
    let trust = trust(checkpoint);
    for (index, artifacts) in artifacts.iter().enumerate() {
        let (verified, hash, signer) = trust.finalized_artifacts_signed(artifacts).unwrap();
        assert_eq!((verified, hash), (block.clone(), block.id().0));
        let signer = signer.expect("a home names its signer");
        assert_eq!(
            signer,
            HomeSigner {
                device: identities[index].clone(),
                term: TERM,
                height: block.height,
            }
        );
        assert_eq!(signer.check_holder(&identities[index]), Ok(()));
        let other = &identities[(index + 1) % identities.len()];
        assert_eq!(
            signer.check_holder(other),
            Err(LightBlockError::NotTermHolder { term: TERM })
        );
    }
}

#[test]
fn unlisted_keys_misplaced_indices_and_stray_bytes_are_refused() {
    let (checkpoint, keys) = home_committee(2);
    let block = home_block();
    let outsider = SigningKey::from_seed(&[9; 32]);
    let mut rejected = vec![
        signed(&checkpoint, &block, 0, &outsider),
        signed(&checkpoint, &block, 1, &keys[0]),
        signed(&checkpoint, &block, 2, &keys[0]),
    ];
    let mut trailing = signed(&checkpoint, &block, 0, &keys[0]);
    trailing.finalization.push(0);
    let mut truncated = signed(&checkpoint, &block, 0, &keys[0]);
    truncated.finalization.pop();
    rejected.extend([trailing, truncated]);
    let mut foreign = home_committee(2).0;
    foreign.genesis = BlockId(B256::repeat_byte(0x52));
    rejected.push(signed(&foreign, &block, 0, &keys[0]));

    let trust = trust(checkpoint);
    for artifacts in &rejected {
        assert_eq!(
            trust.finalized_artifacts(artifacts),
            Err(LightBlockError::InvalidCertificate)
        );
    }
}

#[test]
fn the_rule_is_part_of_the_commitment_and_the_list_is_bounded() {
    let (home, _) = home_committee(2);
    let mut committee = home_committee(2).0;
    committee.scheme = CommitteeScheme::MlDsa65;
    assert_ne!(home.commitment(), committee.commitment());
    assert!(matches!(
        Mldsa65EpochTrust::new(home.commitment(), committee),
        Err(Mldsa65CheckpointError::CommitmentMismatch)
    ));

    let (crowded, _) = home_committee(MAX_HOME_VOTERS as u8 + 1);
    assert!(matches!(
        Mldsa65EpochTrust::new(crowded.commitment(), crowded),
        Err(Mldsa65CheckpointError::CommitteeSize)
    ));
    let (full, _) = home_committee(MAX_HOME_VOTERS as u8);
    assert!(Mldsa65EpochTrust::new(full.commitment(), full).is_ok());
}

#[test]
fn a_new_home_term_rechecks_committees_after_its_cut() {
    let (checkpoint, _) = home_committee(2);
    let mut trust = trust(checkpoint.clone());
    let successor = |epoch| {
        let mut checkpoint = checkpoint.clone();
        checkpoint.epoch = epoch;
        Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint)
            .unwrap()
            .with_certifying_block(B256::repeat_byte(0x52))
    };
    trust.insert_successor(successor(5)).unwrap();
    trust.insert_successor(successor(6)).unwrap();
    let change = crate::TermChange {
        genesis_id: checkpoint.genesis.0,
        term: 8,
        holder: B256::from_slice(checkpoint.validators[0].0.as_ref()),
        cut: crate::TermCut {
            height: 124,
            block: B256::repeat_byte(0x52),
        },
    };

    let mut wrong_cut = trust.clone();
    let mut other = change;
    other.cut.block = B256::repeat_byte(0x53);
    wrong_cut.hold_term(other);
    assert_eq!(wrong_cut.latest_epoch(), 4);

    // Epoch 5 was certified by the cut itself; epoch 6 was certified above it.
    let mut restored = trust.clone();
    let terms = restored.home_terms().clone().holding(change);
    restored.set_home_terms(terms.clone());
    assert_eq!(restored.latest_epoch(), 5);
    restored.insert_successor(successor(6)).unwrap();
    restored.set_home_terms(terms);
    assert_eq!(restored.latest_epoch(), 6);

    trust.hold_term(change);
    assert_eq!(trust.latest_epoch(), 5);
    assert!(trust.checkpoint_at(6).is_none());
    trust.insert_successor(successor(6)).unwrap();
    trust.hold_term(change);
    assert_eq!(trust.latest_epoch(), 6);
}
