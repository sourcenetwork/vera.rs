use std::sync::Arc;

use alloy_primitives::{B256, Bytes};
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::{
        scheme::either,
        types::{ConflictingFinalize, Finalization, Finalize, Notarize, Nullify, Proposal},
    },
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Digestible as _, certificate::Scheme as _, ed25519};
use commonware_parallel::Sequential;
use commonware_utils::{TestRng, non_empty, ordered::Quorum as _};
use vera_domain::{
    Block, BlockId, CommitteeScheme, ConsensusContext, ConsensusDigest, FinalizedArtifacts,
    HomeSigner, LightBlockError, Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust,
};

use super::*;
use crate::activation::VotingScheme;

const EPOCH: u64 = 4;

struct Home {
    checkpoint: Mldsa65Checkpoint,
    voters: Arc<[(PublicKey, VoterKey)]>,
    keys: Vec<VoterSigningKey>,
}

impl Home {
    fn new(devices: u8) -> Self {
        let mut listed: Vec<_> = (0..devices)
            .map(|index| {
                let identity = ed25519::PrivateKey::from_seed(u64::from(index) + 70).public_key();
                let key = VoterSigningKey::decode(Copying([index + 11; 32].as_slice())).unwrap();
                (identity, key)
            })
            .collect();
        listed.sort_by(|left, right| left.0.cmp(&right.0));
        let voters: Arc<[_]> = listed
            .iter()
            .map(|(identity, key)| (identity.clone(), key.public_key()))
            .collect();
        let checkpoint = Mldsa65Checkpoint {
            genesis: BlockId(B256::repeat_byte(0x61)),
            epoch: EPOCH,
            scheme: CommitteeScheme::HomeMlDsa65,
            validators: voters
                .iter()
                .map(|(identity, key)| (identity.clone(), key.as_ref().try_into().unwrap()))
                .collect(),
        };
        Self {
            checkpoint,
            voters,
            keys: listed.into_iter().map(|(_, key)| key).collect(),
        }
    }

    fn identity(&self, device: usize) -> PublicKey {
        self.voters[device].0.clone()
    }

    fn signer(&self, device: usize, removed: &RemovedDevices) -> HomeScheme {
        HomeScheme::signer(
            &self.checkpoint.simplex_namespace(),
            self.voters.clone(),
            &self.identity(device),
            self.keys[device].clone(),
            removed.clone(),
        )
        .unwrap()
    }

    fn verifier(&self, removed: &RemovedDevices) -> HomeScheme {
        HomeScheme::verifier(
            &self.checkpoint.simplex_namespace(),
            self.voters.clone(),
            None,
            removed.clone(),
        )
        .unwrap()
    }

    fn holder(&self, device: usize, removed: &RemovedDevices) -> HomeScheme {
        HomeScheme::holder(
            &self.checkpoint.simplex_namespace(),
            self.voters.clone(),
            &self.identity(device),
            removed.clone(),
        )
        .unwrap()
    }
}

fn block(leader: PublicKey, term: u64) -> Block {
    Block {
        context: ConsensusContext {
            round: Round::new(Epoch::new(EPOCH), View::new(9)),
            leader,
            parent: (View::new(8), ConsensusDigest::from([0x21; 32])),
        },
        parent: BlockId(B256::repeat_byte(0x07)),
        height: 100,
        ancestry: vera_domain::testing::ancestry(100),
        timestamp: 1_700_000_000,
        term,
        module_state_root: B256::repeat_byte(0x02),
        txs: vec![vera_domain::Tx::new(Bytes::from_static(b"home"))],
        payload: None,
        native_targets: Default::default(),
        receipt_commitment: B256::repeat_byte(9),
    }
}

fn proposal(block: &Block) -> Proposal<ConsensusDigest> {
    Proposal::new(block.context.round, block.context.parent.0, block.digest())
}

fn finalize(scheme: &HomeScheme, block: &Block) -> Finalization<HomeScheme, ConsensusDigest> {
    let votes = [Finalize::sign(scheme, proposal(block)).expect("the holder signs")];
    Finalization::from_finalizes(scheme, non_empty![@votes.iter()], &Sequential).unwrap()
}

#[test]
fn the_holder_signs_as_the_only_participant_and_any_listed_key_verifies() {
    let home = Home::new(3);
    let removed = RemovedDevices::default();
    let verifier = home.verifier(&removed);
    let mut rng = TestRng::new(1);
    for device in 0..3 {
        let signer = home.signer(device, &removed);
        assert_eq!(signer.participants().len(), 1);
        assert_eq!(
            signer.participants().key(Participant::new(0)),
            Some(&home.identity(device))
        );
        assert_eq!(signer.me(), Some(Membership::Signer(Participant::new(0))));
        let block = block(home.identity(device), 5);
        let finalization = finalize(&signer, &block);
        assert_eq!(usize::from(finalization.certificate.device), device);
        assert_eq!(
            verifier.device(&finalization.certificate),
            Some(&home.identity(device))
        );
        assert!(finalization.verify(&mut rng, &verifier, &Sequential));
        assert!(finalization.verify(&mut rng, &home.holder(device, &removed), &Sequential));

        let encoded = finalization.encode();
        assert_eq!(
            encoded.len(),
            proposal(&block).encode().len() + HomeSignature::SIZE
        );
        let decoded =
            Finalization::<HomeScheme, ConsensusDigest>::decode_cfg(encoded, &()).unwrap();
        assert_eq!(decoded, finalization);
    }
    assert_eq!(home.verifier(&removed).me(), None);
    assert_eq!(home.holder(0, &removed).me(), None);
    assert!(
        Finalize::sign(
            &home.verifier(&removed),
            proposal(&block(home.identity(0), 5))
        )
        .is_none()
    );
}

#[test]
fn a_node_that_knows_the_holder_refuses_every_other_device_and_names_it() {
    let home = Home::new(3);
    let removed = RemovedDevices::default();
    let holder = home.holder(1, &removed);
    let deposed = home.signer(0, &removed);
    let mut rng = TestRng::new(2);

    let deposed_block = block(home.identity(0), 5);
    let vote = Finalize::sign(&deposed, proposal(&deposed_block)).unwrap();
    assert!(!vote.verify(&mut rng, &holder, &Sequential));
    let notarize = Notarize::sign(&deposed, proposal(&deposed_block)).unwrap();
    assert!(!notarize.verify(&mut rng, &holder, &Sequential));
    let nullify = Nullify::sign::<ConsensusDigest>(&deposed, deposed_block.context.round).unwrap();
    assert!(!nullify.verify::<_, ConsensusDigest>(&mut rng, &holder, &Sequential));
    let certificate = finalize(&deposed, &deposed_block);
    assert!(!certificate.verify(&mut rng, &holder, &Sequential));

    // The refused signature is still a valid signature by the deposed device's own key.
    let signed = vote.attestation.signature.get().unwrap();
    assert_eq!(holder.device(signed), Some(&home.identity(0)));
    assert!(vote.verify(&mut rng, &home.verifier(&removed), &Sequential));

    let mut other = deposed_block;
    other.timestamp += 1;
    let second = Finalize::sign(&deposed, proposal(&other)).unwrap();
    let evidence = ConflictingFinalize::new(vote, second);
    assert!(evidence.verify(&mut rng, &home.verifier(&removed), &Sequential));
}

#[test]
fn the_holder_accepts_an_earlier_holders_finalization_of_the_floor_alone() {
    let home = Home::new(3);
    let removed = RemovedDevices::default();
    let earlier = home.signer(0, &removed);
    let floor_block = block(home.identity(0), 5);
    let floor = finalize(&earlier, &floor_block);
    let mut later = floor_block.clone();
    later.height += 1;
    let above = finalize(&earlier, &later);
    let mut rng = TestRng::new(4);

    let holder = home
        .holder(1, &removed)
        .with_floor(Some(proposal(&floor_block).encode()));
    assert!(floor.verify(&mut rng, &holder, &Sequential));
    assert!(!above.verify(&mut rng, &holder, &Sequential));
    let notarize = Notarize::sign(&earlier, proposal(&floor_block)).unwrap();
    assert!(!notarize.verify(&mut rng, &holder, &Sequential));
    assert!(!floor.verify(&mut rng, &home.holder(1, &removed), &Sequential));

    let removed_earlier = RemovedDevices::default();
    removed_earlier.remove(home.identity(0));
    let holder = home
        .holder(1, &removed_earlier)
        .with_floor(Some(proposal(&floor_block).encode()));
    assert!(!floor.verify(&mut rng, &holder, &Sequential));
}

#[test]
fn a_floor_signed_by_a_key_the_home_never_listed_is_refused() {
    let home = Home::new(3);
    let removed = RemovedDevices::default();
    let floor_block = block(home.identity(0), 5);
    let holder = home
        .holder(1, &removed)
        .with_floor(Some(proposal(&floor_block).encode()));
    let outsider = ed25519::PrivateKey::from_seed(90).public_key();
    let key = VoterSigningKey::decode(Copying([77; 32].as_slice())).unwrap();
    let mut wider: Vec<_> = home.voters.iter().cloned().collect();
    wider.push((outsider.clone(), key.public_key()));
    wider.sort_by(|left, right| left.0.cmp(&right.0));
    let signer = HomeScheme::signer(
        &home.checkpoint.simplex_namespace(),
        wider.into(),
        &outsider,
        key,
        RemovedDevices::default(),
    )
    .unwrap();
    let floor = finalize(&signer, &floor_block);
    let mut rng = TestRng::new(6);
    assert!(!floor.verify(&mut rng, &holder, &Sequential));
    for device in 0..=3 {
        let mut claimed = floor.clone();
        claimed.certificate.device = device;
        assert!(!claimed.verify(&mut rng, &holder, &Sequential));
    }
}

#[test]
fn a_removed_device_is_refused_at_once_and_unlisted_keys_never_count() {
    let home = Home::new(2);
    let removed = RemovedDevices::default();
    let verifier = home.verifier(&removed);
    let signer = home.signer(0, &removed);
    let mut rng = TestRng::new(3);
    let finalization = finalize(&signer, &block(home.identity(0), 5));
    assert!(finalization.verify(&mut rng, &verifier, &Sequential));
    removed.remove(home.identity(0));
    assert!(!finalization.verify(&mut rng, &verifier, &Sequential));

    let outsider = VoterSigningKey::decode(Copying([99; 32].as_slice())).unwrap();
    assert_eq!(
        HomeScheme::signer(
            &home.checkpoint.simplex_namespace(),
            home.voters.clone(),
            &home.identity(1),
            outsider,
            RemovedDevices::default(),
        )
        .unwrap_err(),
        HomeSchemeError::WrongKey
    );
    let mut forged = finalize(&home.signer(1, &removed), &block(home.identity(1), 5));
    forged.certificate.device = 0;
    assert!(!forged.verify(&mut rng, &verifier, &Sequential));
    forged.certificate.device = 2;
    assert!(!forged.verify(&mut rng, &verifier, &Sequential));
    let stranger = ed25519::PrivateKey::from_seed(5).public_key();
    assert_eq!(
        HomeScheme::holder(
            &home.checkpoint.simplex_namespace(),
            home.voters,
            &stranger,
            RemovedDevices::default(),
        )
        .unwrap_err(),
        HomeSchemeError::HolderNotListed
    );
}

#[test]
fn the_portable_verifier_reads_the_certificate_the_node_assembles() {
    let home = Home::new(3);
    let removed = RemovedDevices::default();
    let block = block(home.identity(2), 5);
    let finalization = finalize(&home.signer(2, &removed), &block);
    let artifacts = FinalizedArtifacts {
        block: block.encode().to_vec(),
        descendants: Vec::new(),
        finalization: finalization.encode().to_vec(),
        epoch_material: Vec::new(),
    };
    let checkpoint = Mldsa65Checkpoint {
        genesis: home.checkpoint.genesis,
        epoch: home.checkpoint.epoch,
        scheme: home.checkpoint.scheme,
        validators: home.checkpoint.validators.clone(),
    };
    let trust = Mldsa65TransitionTrust::post_quantum_only(
        Mldsa65EpochTrust::new(home.checkpoint.commitment(), checkpoint).unwrap(),
        commonware_utils::NZU64!(25),
    );
    let (verified, _, signer) = trust.finalized_artifacts_signed(&artifacts).unwrap();
    assert_eq!(verified, block);
    let signer = signer.unwrap();
    assert_eq!(
        signer,
        HomeSigner {
            device: home.identity(2),
            term: 5,
            height: block.height,
        }
    );
    assert_eq!(
        signer.check_holder(&home.identity(0)),
        Err(LightBlockError::NotTermHolder { term: 5 })
    );
}

#[test]
fn a_home_epoch_nests_under_the_committee_scheme_and_decodes_by_epoch() {
    type Committee = either::Scheme<VotingScheme, HomeScheme>;
    let home = Home::new(2);
    let removed = RemovedDevices::default();
    let block = block(home.identity(0), 5);
    let finalization = finalize(&home.signer(0, &removed), &block);
    let lifted = Finalization::<Committee, ConsensusDigest> {
        proposal: finalization.proposal.clone(),
        certificate: either::Certificate::Right(finalization.certificate),
    };
    let mut rng = TestRng::new(4);
    let scheme = Committee::Right(Arc::new(home.verifier(&removed)));
    assert!(lifted.verify(&mut rng, &scheme, &Sequential));
    assert!(Committee::max_certificate_size(1) >= HomeSignature::SIZE);

    let schedule = either::Schedule::new();
    schedule.set(Epoch::new(EPOCH), either::Side::Right);
    let config = either::Config::Select {
        selector: Arc::new(schedule),
        left: VotingScheme::certificate_codec_config_unbounded(),
        right: (),
    };
    let scoped = Committee::certificate_codec_config_scoped(&config, &Epoch::new(EPOCH));
    let decoded =
        Finalization::<Committee, ConsensusDigest>::decode_cfg(lifted.encode(), &scoped).unwrap();
    assert_eq!(decoded, lifted);
    let unscheduled = either::Config::Select {
        selector: Arc::new(either::Schedule::new()),
        left: VotingScheme::certificate_codec_config_unbounded(),
        right: (),
    };
    assert!(
        Finalization::<Committee, ConsensusDigest>::decode_cfg(lifted.encode(), &unscheduled)
            .is_err()
    );
}

#[test]
fn marshal_takes_a_finalization_from_the_holder_alone_past_the_cut() {
    use commonware_consensus::simplex::types::Subject;
    use commonware_cryptography::certificate::{Provider as _, Verifier as _};

    let home = Home::new(3);
    let removed = RemovedDevices::default();
    let checkpoint = Mldsa65Checkpoint {
        genesis: home.checkpoint.genesis,
        epoch: home.checkpoint.epoch,
        scheme: home.checkpoint.scheme,
        validators: home.checkpoint.validators.clone(),
    };
    let trust = Mldsa65TransitionTrust::post_quantum_only(
        Mldsa65EpochTrust::new(home.checkpoint.commitment(), checkpoint).unwrap(),
        commonware_utils::NZU64!(25),
    );
    let epoch = Epoch::new(EPOCH);
    let runtime = crate::runtime_scheme::RuntimeSchedule::new(Some(epoch), None);
    runtime.install(&trust).unwrap();
    let taken = |runtime: &crate::runtime_scheme::RuntimeSchedule, device: usize| {
        let block = block(home.identity(device), 5);
        let finalization = finalize(&home.signer(device, &removed), &block);
        runtime.scoped(epoch).unwrap().verify_certificate(
            &mut TestRng::new(6),
            Subject::Finalize {
                proposal: &finalization.proposal,
            },
            &either::Certificate::Right(finalization.certificate),
            &Sequential,
        )
    };

    // Before the node knows a holder, a block fetched from a peer stands on
    // any listed key.
    assert!(taken(&runtime, 0));

    // The listed device 0 does not hold the term: what it finalized is not
    // stored, whichever peer served it.
    runtime.hold_term(home.identity(1), None);
    assert!(!taken(&runtime, 0));
    assert!(!taken(&runtime, 2));
    assert!(taken(&runtime, 1));

    let historical = block(home.identity(0), 5);
    let finalization = finalize(&home.signer(0, &removed), &historical);
    let probe = runtime.probe_archive(crate::provider::DynamicProvider::default());
    assert!(probe.scoped(epoch).unwrap().verify_certificate(
        &mut TestRng::new(6),
        Subject::Finalize {
            proposal: &finalization.proposal,
        },
        &either::Certificate::Right(either::Certificate::Right(finalization.certificate)),
        &Sequential,
    ));

    // A node below the term's cut still fetches the earlier holders' blocks
    // of the epochs through the cut; the sink judges each by its own term.
    runtime.hold_term(home.identity(1), Some(epoch));
    assert!(taken(&runtime, 0));
    runtime.hold_term(home.identity(1), Some(Epoch::new(EPOCH - 1)));
    assert!(!taken(&runtime, 0));

    // A holder the committee does not list signs nothing there.
    let unlisted = ed25519::PrivateKey::from_seed(999).public_key();
    runtime.hold_term(unlisted, None);
    assert!((0..3).all(|device| !taken(&runtime, device)));
}
