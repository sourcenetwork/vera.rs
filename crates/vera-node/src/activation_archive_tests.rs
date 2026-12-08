use alloy_primitives::B256;
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::{
        scheme::either,
        types::{Finalization, Finalize, Proposal},
    },
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Digestible as _, Sha256, Signer as _, certificate::Provider as _, ed25519, ml_dsa,
};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_storage::archive::{Archive as _, Identifier, prunable};
use commonware_utils::{NZU16, NZUsize, TestRng, non_empty};
use vera_client::administration::{
    Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65ScheduleAnchor, PublishedCheckpoint,
    ValidatorKey,
};
use vera_client::validator_transport::{TransportAnchor, TransportEvidenceStore};
use vera_domain::{
    Block, BlockId, ConsensusDigest, EpochMaterial, LightBlock, Mldsa65Checkpoint, ModuleId,
};
use vera_modules::vera::mldsa65::{
    CHECKPOINT_KEY, TRANSPORT_CHECKPOINT_KEY, successor_checkpoint_key,
    successor_transport_checkpoint_key,
};
use vera_permission::RecordResponse;

use super::{DynamicProvider, Scheme as Bls, signer_scheme};

use crate::activation::{Activation, ActivationError, EpochScheme, VotingScheme as Pq};
type Mixed = either::Scheme<Bls, EpochScheme>;

fn committee_voter(scheme: EpochScheme) -> Pq {
    match scheme {
        EpochScheme::Left(scheme) => scheme.as_ref().clone(),
        EpochScheme::Right(_) => panic!("a committee epoch signs with the committee scheme"),
    }
}
type MixedFinality = Finalization<Mixed, ConsensusDigest>;

fn assert_mixed_application<A>()
where
    A: commonware_glue::stateful::Application<
            vera_backend::Ctx,
            SigningScheme = Mixed,
            Block = vera_domain::Block,
        >,
{
}

fn certificate<S: commonware_consensus::simplex::scheme::Scheme<ConsensusDigest>>(
    epoch: Epoch,
    signers: &[S],
) -> Finalization<S, ConsensusDigest> {
    let proposal = Proposal::new(
        Round::new(epoch, View::new(9)),
        View::new(8),
        Sha256::fill(epoch.get().try_into().unwrap()),
    );
    sign_proposal(proposal, signers)
}

fn sign_proposal<S: commonware_consensus::simplex::scheme::Scheme<ConsensusDigest>>(
    proposal: Proposal<ConsensusDigest>,
    signers: &[S],
) -> Finalization<S, ConsensusDigest> {
    let votes: Vec<_> = signers[..3]
        .iter()
        .map(|signer| Finalize::sign(signer, proposal.clone()).unwrap())
        .collect();
    Finalization::from_finalizes(&signers[0], non_empty![@votes.iter()], &Sequential).unwrap()
}

#[test]
fn activation_checkpoint_selects_certificate_codec_before_archive_reopen() {
    assert_mixed_application::<
        vera_app::StatefulVeraApp<vera_app::NoopSink, vera_app::ordered_state::OrderedState, Mixed>,
    >();
    let identities: Vec<_> = (0..4)
        .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
        .collect();
    let (info, shares) = crate::trusted_setup(733, identities).unwrap();
    let sharing = info.output.public().clone();
    let bls_signers: Vec<_> = info
        .players
        .iter()
        .map(|identity| {
            signer_scheme(
                identity,
                info.players.clone(),
                sharing.clone(),
                shares.get_value(identity).unwrap().clone(),
            )
            .unwrap()
        })
        .collect();
    let pq_keys: Vec<_> = (1..=4)
        .map(|seed| ml_dsa::PrivateKey::<ml_dsa::MlDsa65>::decode(Copying(&[seed; 32])).unwrap())
        .collect();
    let checkpoint = Mldsa65Checkpoint {
        genesis: BlockId(B256::repeat_byte(31)),
        epoch: 4,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: info
            .players
            .iter()
            .cloned()
            .zip(
                pq_keys
                    .iter()
                    .map(|key| key.public_key().encode().as_ref().try_into().unwrap()),
            )
            .collect(),
    };
    let activation = Epoch::new(checkpoint.epoch);
    let successor_epoch = Epoch::new(5);
    let successor_keys: Vec<_> = (9..13)
        .map(|seed| ml_dsa::PrivateKey::<ml_dsa::MlDsa65>::decode(Copying(&[seed; 32])).unwrap())
        .collect();
    let successor = Mldsa65Checkpoint {
        genesis: checkpoint.genesis,
        epoch: successor_epoch.get(),
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: info
            .players
            .iter()
            .cloned()
            .zip(
                successor_keys
                    .iter()
                    .map(|key| key.public_key().encode().as_ref().try_into().unwrap()),
            )
            .collect(),
    };
    let anchor = Mldsa65ScheduleAnchor {
        genesis: checkpoint.genesis,
        epoch_length: commonware_utils::NZU64!(25),
        historical_key: *sharing.public(),
        activation_commitment: checkpoint.commitment(),
    };
    let evidence_home = tempfile::tempdir().unwrap();
    let state_home = tempfile::tempdir().unwrap();
    let evidence = Mldsa65EvidenceStore::new(evidence_home.path());
    let published = |checkpoint: Mldsa65Checkpoint| PublishedCheckpoint {
        genesis_id: checkpoint.genesis.0.0,
        epoch: checkpoint.epoch,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: checkpoint
            .validators
            .into_iter()
            .map(|(identity, public_key)| ValidatorKey {
                identity: identity.as_ref().try_into().unwrap(),
                public_key,
            })
            .collect(),
    };
    let transport_seeds: Vec<_> = (21..25)
        .map(|seed| crate::TransportSeed::new(zeroize::Zeroizing::new([seed; 32])))
        .collect();
    let transport_keys = |seeds: &[crate::TransportSeed]| {
        info.players
            .iter()
            .zip(seeds)
            .map(|(identity, seed)| ValidatorKey {
                identity: identity.as_ref().try_into().unwrap(),
                public_key: seed.public_key(),
            })
            .collect()
    };
    let mut prior_transport_seeds = transport_seeds.clone();
    prior_transport_seeds[0] = crate::TransportSeed::new(zeroize::Zeroizing::new([25; 32]));
    let transport_checkpoint = PublishedCheckpoint {
        genesis_id: anchor.genesis.0.0,
        epoch: activation.get(),
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: transport_keys(&prior_transport_seeds),
    };
    let transport_successor = PublishedCheckpoint {
        genesis_id: anchor.genesis.0.0,
        epoch: successor_epoch.get(),
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: transport_keys(&transport_seeds),
    };
    let transport_anchor = TransportAnchor {
        genesis: anchor.genesis,
        epoch_length: anchor.epoch_length,
        activation_epoch: activation.get(),
        commitment: B256::from(transport_checkpoint.transport_publication_digest().unwrap()),
    };
    let (root, initial_record, successor_record, transport_record, transport_successor_record) =
        tokio::Runner::new(tokio::Config::new().with_storage_directory(state_home.path())).start(
            |context| async move {
                use vera_backend::native::{self, NativeStateSet};
                let set = NativeStateSet::init(
                    context.child("schedule"),
                    native::state_config("schedule", CacheRef::new(NZU16!(4084), NZUsize!(64))),
                    None,
                )
                .await;
                let key = successor_checkpoint_key(successor.epoch);
                let transport_key = successor_transport_checkpoint_key(transport_successor.epoch);
                let changes = vec![
                    (
                        CHECKPOINT_KEY.to_vec(),
                        Some(borsh::to_vec(&published(checkpoint)).unwrap()),
                    ),
                    (
                        key.clone(),
                        Some(borsh::to_vec(&published(successor)).unwrap()),
                    ),
                    (
                        TRANSPORT_CHECKPOINT_KEY.to_vec(),
                        Some(borsh::to_vec(&transport_checkpoint).unwrap()),
                    ),
                    (
                        transport_key.clone(),
                        Some(borsh::to_vec(&transport_successor).unwrap()),
                    ),
                ];
                set.apply(
                    native::prepare(set.new_batches().await, [vec![], vec![], changes, vec![]])
                        .await
                        .unwrap(),
                )
                .await;
                let (a, b, h, n) =
                    futures::join!(set.0.read(), set.1.read(), set.2.read(), set.3.read());
                let roots = [a.root().0, b.root().0, h.root().0, n.root().0];
                let root = vera_modules::module_state::combine_module_roots(&roots);
                let initial =
                    native::record_proof_at([&a, &b, &h, &n], root, ModuleId::Vera, CHECKPOINT_KEY)
                        .await
                        .unwrap();
                let successor =
                    native::record_proof_at([&a, &b, &h, &n], root, ModuleId::Vera, &key)
                        .await
                        .unwrap();
                let transport = native::record_proof_at(
                    [&a, &b, &h, &n],
                    root,
                    ModuleId::Vera,
                    TRANSPORT_CHECKPOINT_KEY,
                )
                .await
                .unwrap();
                let transport_successor =
                    native::record_proof_at([&a, &b, &h, &n], root, ModuleId::Vera, &transport_key)
                        .await
                        .unwrap();
                (root, initial, successor, transport, transport_successor)
            },
        );
    let fixture = vera_domain::testing::TestDeployment::new(901);
    let block_at = |height: u64, epoch: Epoch| {
        let mut block = fixture.block(height, anchor.genesis.0, 0, root);
        block.context.round = Round::new(epoch, View::new(height));
        block
    };
    let proposal =
        |block: &Block| Proposal::new(block.context.round, block.context.parent.0, block.digest());
    let before = block_at(99, Epoch::new(3));
    let finalization = sign_proposal(proposal(&before), &bls_signers);
    let material = EpochMaterial::new(info.players.clone(), sharing.clone());
    let initial_revision =
        LightBlock::from_parts(&before, &finalization.encode(), &material.encode());
    evidence
        .store_activation(
            &anchor,
            &serde_json::to_vec(&RecordResponse {
                revision: initial_revision.clone(),
                record: initial_record,
            })
            .unwrap(),
        )
        .unwrap();
    let initial = evidence.restore(&anchor, activation.get()).unwrap();
    let plan = Activation::from_verified_schedule(&initial).unwrap();
    let before_rotation = plan.clone();
    assert!(before_rotation.scoped(successor_epoch).is_none());
    let pq_signers: Vec<_> = info
        .players
        .iter()
        .zip(&pq_keys)
        .map(|(identity, key)| {
            committee_voter(plan.voter(activation, identity, key.clone()).unwrap())
        })
        .collect();
    let after = block_at(124, activation);
    let finalization = sign_proposal(proposal(&after), &pq_signers);
    evidence
        .store_successor(
            &anchor,
            successor_epoch.get(),
            &serde_json::to_vec(&RecordResponse {
                revision: LightBlock::from_parts(&after, &finalization.encode(), &[]),
                record: successor_record,
            })
            .unwrap(),
        )
        .unwrap();
    let fresh = Mldsa65EvidenceStore::new(evidence_home.path());
    let restored = fresh.restore(&anchor, successor_epoch.get()).unwrap();
    let transport_home = tempfile::tempdir().unwrap();
    let transport_path = transport_home.path().join("transport-evidence");
    let transport_store = TransportEvidenceStore::new(&transport_path);
    let cut = vera_domain::TermCut {
        height: after.height,
        block: after.id().0,
    };
    let local = info.players.get(0).unwrap();
    let preflight = |cut, seed| {
        crate::validator_transport::verify_planned_promotion(
            transport_home.path(),
            (anchor.genesis, anchor.epoch_length),
            cut,
            local,
            None,
            seed,
            &restored,
        )
    };
    assert!(preflight(cut, None).is_ok());
    assert!(preflight(cut, Some(&transport_seeds[0])).is_err());
    let genesis_key = ml_dsa::PublicKey::<ml_dsa::MlDsa65>::decode(Copying(
        &prior_transport_seeds[0].public_key(),
    ))
    .unwrap();
    let genesis_preflight = |seed| {
        crate::validator_transport::verify_planned_promotion(
            transport_home.path(),
            (anchor.genesis, anchor.epoch_length),
            cut,
            local,
            Some(&genesis_key),
            Some(seed),
            &restored,
        )
    };
    assert!(genesis_preflight(&prior_transport_seeds[0]).is_ok());
    assert!(genesis_preflight(&transport_seeds[0]).is_err());
    let transport_pin = transport_home.path().join("transport-activation.json");
    let through = std::num::NonZeroU64::new(successor_epoch.get()).unwrap();
    let early = block_at(after.height - 1, activation);
    let early_finalization = sign_proposal(proposal(&early), &pq_signers);
    let publication = serde_json::to_vec(&RecordResponse {
        revision: LightBlock::from_parts(&early, &early_finalization.encode(), &[]),
        record: transport_successor_record.clone(),
    })
    .unwrap();
    let mut successor_response = RecordResponse {
        revision: LightBlock::from_parts(&after, &finalization.encode(), &[]),
        record: transport_successor_record,
    };
    let proofs = [
        serde_json::to_vec(&RecordResponse {
            revision: initial_revision,
            record: transport_record,
        })
        .unwrap(),
        serde_json::to_vec(&successor_response).unwrap(),
    ];
    let install = |anchor, proofs: &[Vec<u8>]| {
        crate::validator_transport::install_pin_bundle(
            transport_home.path(),
            anchor,
            through,
            proofs,
            &restored,
        )
    };
    assert!(install(&transport_anchor, &proofs[1..]).is_err());
    assert!(!transport_pin.exists());
    assert!(!transport_path.exists());
    let foreign = TransportAnchor {
        genesis: BlockId(B256::repeat_byte(92)),
        ..transport_anchor
    };
    assert!(install(&foreign, &proofs).is_err());
    assert!(!transport_pin.exists());
    assert!(!transport_path.exists());

    successor_response.record.value = Some(alloy_primitives::Bytes::from_static(b"tampered"));
    let tampered = [
        proofs[0].clone(),
        serde_json::to_vec(&successor_response).unwrap(),
    ];
    assert!(install(&transport_anchor, &tampered).is_err());
    assert!(!transport_pin.exists());
    assert!(!transport_path.exists());

    let first = std::num::NonZeroU64::new(transport_anchor.activation_epoch).unwrap();
    let install_activation = || {
        crate::validator_transport::install_pin_bundle(
            transport_home.path(),
            &transport_anchor,
            first,
            &proofs[..1],
            &restored,
        )
    };
    install_activation().unwrap();
    let verify_retirement = |term, evidence| {
        crate::validator_transport::verify_retirement_successor(
            transport_home.path(),
            anchor.epoch_length,
            local,
            term,
            through.get(),
            evidence,
            &restored,
        )
    };
    assert!(verify_retirement(early.term, None).is_err());
    assert!(verify_retirement(early.term, Some(proofs[1].as_slice())).is_err());
    assert!(verify_retirement(early.term + 1, Some(publication.as_slice())).is_err());
    verify_retirement(early.term, Some(publication.as_slice())).unwrap();

    assert!(
        transport_store
            .restore(&transport_anchor, through.get(), &restored)
            .is_err()
    );
    let pin_before_extension = std::fs::read(&transport_pin).unwrap();
    assert!(install(&transport_anchor, &tampered[1..]).is_err());
    assert_eq!(std::fs::read(&transport_pin).unwrap(), pin_before_extension);
    install(&transport_anchor, &proofs[1..]).unwrap();
    let directory = transport_store
        .restore(&transport_anchor, through.get(), &restored)
        .unwrap();
    assert_eq!(directory.epoch(), through.get());
    install(&transport_anchor, &proofs[1..]).unwrap();
    assert!(
        install_activation()
            .unwrap_err()
            .to_string()
            .contains("cannot lower")
    );
    let conflicting = TransportAnchor {
        commitment: B256::ZERO,
        ..transport_anchor
    };
    assert!(
        install(&conflicting, &proofs)
            .unwrap_err()
            .to_string()
            .contains("existing transport pin differs")
    );
    std::fs::remove_file(transport_path.join(format!("epoch-{:020}.json", through.get()))).unwrap();
    assert!(
        preflight(cut, Some(&transport_seeds[0]))
            .unwrap_err()
            .to_string()
            .contains("local certified transport boundary evidence")
    );
    install(&transport_anchor, &proofs).unwrap();
    assert!(
        preflight(cut, None)
            .unwrap_err()
            .to_string()
            .contains("host transport seed")
    );
    assert!(
        preflight(cut, Some(&prior_transport_seeds[0]))
            .unwrap_err()
            .to_string()
            .contains("differs from certified key")
    );
    assert!(
        preflight(
            vera_domain::TermCut {
                block: B256::ZERO,
                ..cut
            },
            Some(&transport_seeds[0])
        )
        .unwrap_err()
        .to_string()
        .contains("differs from the takeover cut")
    );
    assert!(preflight(cut, Some(&transport_seeds[0])).is_ok());
    plan.extend_verified_schedule(&restored).unwrap();
    assert!(before_rotation.scoped(successor_epoch).is_some());
    assert!(matches!(
        plan.extend_verified_schedule(&initial),
        Err(ActivationError::ScheduleConflict)
    ));
    assert!(before_rotation.scoped(activation).is_some());
    assert!(before_rotation.scoped(successor_epoch).is_some());
    drop(before_rotation);
    let provider_for = |plan: &Activation| {
        let historical = DynamicProvider::default();
        historical.register(
            Epoch::zero(),
            Bls::verifier(crate::NAMESPACE, info.players.clone(), sharing.clone()),
        );
        plan.archive_provider(historical)
    };
    let provider = || provider_for(&plan);
    let local = info.players.get(0).unwrap();
    let other = info.players.get(1).unwrap();
    assert!(matches!(
        plan.voter(activation, local, pq_keys[1].clone()),
        Err(ActivationError::WrongKey)
    ));
    assert!(matches!(
        plan.voter(
            activation,
            &ed25519::PrivateKey::from_seed(11).public_key(),
            pq_keys[0].clone()
        ),
        Err(ActivationError::UnknownValidator)
    ));
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), [1u8; 32]).unwrap();
    assert!(plan.load_voter(activation, local, secret.path()).is_ok());
    assert!(matches!(
        plan.load_voter(activation, other, secret.path()),
        Err(ActivationError::WrongKey)
    ));
    for length in [31, 33] {
        std::fs::write(secret.path(), vec![1u8; length]).unwrap();
        assert!(matches!(
            plan.load_voter(activation, local, secret.path()),
            Err(ActivationError::SeedLength)
        ));
    }
    let previous = certificate(Epoch::new(3), &bls_signers);
    let current = certificate(activation, &pq_signers);
    let late_legacy = certificate(activation, &bls_signers);
    let rotated_signers: Vec<_> = info
        .players
        .iter()
        .zip(&successor_keys)
        .map(|(identity, key)| {
            committee_voter(plan.voter(successor_epoch, identity, key.clone()).unwrap())
        })
        .collect();
    assert!(matches!(
        plan.voter(successor_epoch, local, pq_keys[0].clone()),
        Err(ActivationError::WrongKey)
    ));
    let successor_cert = certificate(successor_epoch, &rotated_signers);
    let unpinned = certificate(Epoch::new(6), &pq_signers);
    let codec = provider().certificate_codec_config_unbounded();
    let previous_bytes = previous.encode();
    let current_bytes = current.encode();
    assert!(MixedFinality::decode_cfg(late_legacy.encode(), &codec).is_err());
    assert!(MixedFinality::decode_cfg(unpinned.encode(), &codec).is_err());
    let current_mixed = MixedFinality::decode_cfg(current_bytes.clone(), &codec).unwrap();
    assert!(current_mixed.verify(
        &mut TestRng::new(41),
        &provider().scoped(activation).unwrap(),
        &Sequential
    ));
    let successor_mixed = MixedFinality::decode_cfg(successor_cert.encode(), &codec).unwrap();
    assert!(successor_mixed.verify(
        &mut TestRng::new(43),
        &provider().scoped(successor_epoch).unwrap(),
        &Sequential
    ));
    let home = tempfile::tempdir().unwrap();
    let runtime = || tokio::Runner::new(tokio::Config::new().with_storage_directory(home.path()));
    let cache = || CacheRef::new(NZU16!(4084), NZUsize!(64));
    runtime().start(|context| async move {
        let archive: prunable::Archive<_, _, ConsensusDigest, Finalization<Bls, ConsensusDigest>> =
            prunable::Archive::init(
                context.child("bls"),
                crate::node::archive_config("activation-test", cache(), ()),
            )
            .await
            .unwrap();
        let archive = archive
            .put(99, previous.proposal.payload, &previous)
            .await
            .unwrap();
        archive.sync().await.unwrap();
    });
    let bls_archive_bytes = previous_bytes.clone();
    runtime().start(|context| async move {
        let archive: prunable::Archive<_, _, ConsensusDigest, MixedFinality> =
            prunable::Archive::init(
                context.child("activation"),
                crate::node::archive_config(
                    "activation-test",
                    cache(),
                    provider().certificate_codec_config_unbounded(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(
            archive
                .get(Identifier::Index(99))
                .await
                .unwrap()
                .unwrap()
                .encode(),
            bls_archive_bytes
        );
        let archive = archive
            .put(100, current.proposal.payload, &current_mixed)
            .await
            .unwrap();
        let archive = archive
            .put(125, successor_cert.proposal.payload, &successor_mixed)
            .await
            .unwrap();
        archive.sync().await.unwrap();
    });
    let successor_file = evidence_home.path().join("epoch-00000000000000000005.json");
    let withheld = evidence_home.path().join("withheld.json");
    std::fs::rename(&successor_file, &withheld).unwrap();
    assert!(matches!(
        Mldsa65EvidenceStore::new(evidence_home.path()).restore_for_startup(
            &anchor,
            activation.get(),
            successor_epoch.get(),
        ),
        Err(Mldsa65EvidenceError::Read { path, source })
            if path == successor_file && source.kind() == std::io::ErrorKind::NotFound
    ));
    std::fs::rename(&withheld, &successor_file).unwrap();
    drop(plan);
    runtime().start(|context| async move {
        let store = Mldsa65EvidenceStore::new(evidence_home.path());
        // The execution cursor may lag the already-durable archive and committee proof.
        let restored = store
            .restore_for_startup(&anchor, activation.get(), activation.get())
            .unwrap()
            .unwrap();
        let plan = Activation::from_verified_schedule(&restored).unwrap();
        let provider = provider_for(&plan);
        let archive: prunable::Archive<_, _, ConsensusDigest, MixedFinality> =
            prunable::Archive::init(
                context.child("restarted"),
                crate::node::archive_config(
                    "activation-test",
                    cache(),
                    provider.certificate_codec_config_unbounded(),
                ),
            )
            .await
            .unwrap();
        for (height, epoch, expected) in [
            (99, Epoch::new(3), previous_bytes),
            (100, activation, current_bytes),
            (125, successor_epoch, successor_cert.encode()),
        ] {
            let finalization = archive
                .get(Identifier::Index(height))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(finalization.encode(), expected);
            assert!(finalization.verify(
                &mut TestRng::new(42),
                &provider.scoped(epoch).unwrap(),
                &Sequential
            ));
        }
    });
}
