//! Deployments that finalize with ML-DSA-65: registration by the first
//! committee, committees followed epoch by epoch, and a home's device checked
//! against the recorded term.

use vera_crypto::mldsa65::PUBLIC_KEY_BYTES;

use super::*;
use crate::vera::mldsa65::{CommitteeScheme, PublishedCheckpoint, ValidatorKey};

const GENESIS: [u8; 32] = [7; 32];

fn member(identity: u8) -> ValidatorKey {
    ValidatorKey {
        identity: [identity; 32],
        public_key: [identity; PUBLIC_KEY_BYTES],
    }
}

fn committee(epoch: u64, scheme: CommitteeScheme, members: &[u8]) -> PublishedCheckpoint {
    PublishedCheckpoint {
        genesis_id: GENESIS,
        epoch,
        scheme,
        validators: members.iter().copied().map(member).collect(),
    }
}

fn home(members: &[u8]) -> PublishedCheckpoint {
    committee(0, CommitteeScheme::HomeMlDsa65, members)
}

/// A registration of a deployment by its first committee and no consensus key.
fn keyless(first: &PublishedCheckpoint) -> DeploymentRegistration {
    DeploymentRegistration {
        consensus_key: None,
        finality: Some(FinalityRegistration {
            epoch_length: 4,
            checkpoint: hex::encode(borsh::to_vec(first).unwrap()),
            creator: (first.scheme == CommitteeScheme::HomeMlDsa65)
                .then(|| first.validators[0].identity),
        }),
        ..registration(&key(1))
    }
}

fn keyless_id(first: &PublishedCheckpoint) -> B256 {
    keyless_deployment_id(&B256::from(GENESIS), &B256::from(first.commitment()))
}

fn signed_by(revision: VerifiedRevision, epoch: u64, device: u8) -> VerifiedRevision {
    VerifiedRevision {
        certified_by: CertifiedBy::Home {
            epoch,
            committee: B256::repeat_byte(0xcc),
            device: B256::repeat_byte(device),
        },
        ..revision
    }
}

#[test]
fn a_home_is_registered_by_its_genesis_block_and_first_committee() {
    let first = home(&[1, 2]);
    let mut module = VeraModule::new();
    let record = module.register_deployment(&keyless(&first), 100).unwrap();
    let deployment = keyless_id(&first);
    assert_eq!(record.deployment, deployment);
    assert_eq!(record.consensus_key, None);
    assert!(record.is_home());
    assert_eq!(
        record.finality,
        Some(RegisteredFinality {
            epoch_length: 4,
            activation_epoch: 0,
            scheme: CommitteeScheme::HomeMlDsa65,
            root: B256::from(first.commitment()),
            known_epoch: 0,
            creator: Some(B256::from(first.validators[0].identity)),
        })
    );
    assert_eq!(module.committee_at(&record, 0), Ok(first.clone()));
    assert_eq!(
        module.committee_at(&record, 1),
        Err(AnchorError::CommitteeUnknown { epoch: 1, known: 0 })
    );
    assert_eq!(
        DeploymentRecord::decode(&deployment, &record.encode()),
        Ok(record.clone())
    );
    // The identifier binds the first committee: another record does not decode under it.
    let mut other_root = record;
    other_root.finality.as_mut().unwrap().root = B256::repeat_byte(1);
    assert_eq!(
        DeploymentRecord::decode(&deployment, &other_root.encode()),
        Err(AnchorError::MalformedRecord)
    );
    // Registering it again keeps the committees it holds and only replaces the operators.
    assert_eq!(
        module
            .register_deployment(&keyless(&first), 200)
            .unwrap()
            .registered_at,
        100
    );
}

#[test]
fn an_ml_dsa_registration_is_checked() {
    let first = home(&[1, 2]);
    let mut module = VeraModule::new();
    let mut with_devices = keyless(&first);
    with_devices.devices = vec![
        ed25519_dalek::SigningKey::from_bytes(&[1; 32])
            .verifying_key()
            .to_bytes(),
    ];
    let mut foreign = home(&[1, 2]);
    foreign.genesis_id = [8; 32];
    let mut no_epoch_length = keyless(&first);
    no_epoch_length.finality.as_mut().unwrap().epoch_length = 0;
    let mut upper = keyless(&home(&[0xab, 0xcd]));
    let checkpoint = &mut upper.finality.as_mut().unwrap().checkpoint;
    *checkpoint = checkpoint.to_uppercase();
    let mut garbled = keyless(&first);
    garbled.finality.as_mut().unwrap().checkpoint.truncate(90);
    let later = committee(3, CommitteeScheme::MlDsa65, &[1, 2, 3, 4]);
    let too_many = home(&(1..=17).collect::<Vec<_>>());
    let mut neither = keyless(&first);
    neither.finality = None;
    for invalid in [
        with_devices,
        keyless(&foreign),
        no_epoch_length,
        upper,
        garbled,
        // A first committee after epoch 0 follows BLS epochs, which need the key.
        keyless(&later),
        keyless(&too_many),
        neither,
    ] {
        assert_eq!(
            module.register_deployment(&invalid, 1),
            Err(AnchorError::InvalidRegistration)
        );
    }
    let committee = home(&(1..=16).collect::<Vec<_>>());
    module.register_deployment(&keyless(&committee), 1).unwrap();
}

#[test]
fn a_deployment_registered_by_its_key_takes_its_activation_committee_once() {
    let key = key(3);
    let deployment = deployment_id(&key);
    let mut module = registered(&[&key]);
    let activation = committee(2, CommitteeScheme::MlDsa65, &[1, 2, 3, 4]);
    let activated = DeploymentRegistration {
        finality: keyless(&activation).finality,
        ..registration(&key)
    };
    let record = module.register_deployment(&activated, 5).unwrap();
    assert_eq!(record.deployment, deployment);
    let finality = record.finality.unwrap();
    assert_eq!((finality.activation_epoch, finality.known_epoch), (2, 2));
    assert!(!record.is_home());
    assert_eq!(module.committee_at(&record, 2), Ok(activation));
    assert_eq!(
        module.committee_at(&record, 1),
        Err(AnchorError::CommitteeUnknown { epoch: 1, known: 2 })
    );
    // The committee is neither dropped nor replaced by a later registration.
    let other = committee(2, CommitteeScheme::MlDsa65, &[1, 2, 3, 5]);
    for refused in [
        registration(&key),
        DeploymentRegistration {
            finality: keyless(&other).finality,
            ..registration(&key)
        },
    ] {
        assert_eq!(
            module.register_deployment(&refused, 6),
            Err(AnchorError::InvalidRegistration)
        );
    }
    module.register_deployment(&activated, 7).unwrap();
}

#[test]
fn committees_are_followed_one_epoch_at_a_time_and_stored_when_they_change() {
    let first = home(&[1, 2]);
    let deployment = keyless_id(&first);
    let mut module = VeraModule::new();
    module.register_deployment(&keyless(&first), 1).unwrap();
    let stored = |module: &VeraModule| {
        module
            .store
            .prefix_scan(&committee_prefix(&deployment))
            .len()
    };

    let changed = home(&[1, 2, 3]);
    let at = |epoch: u64, checkpoint: &PublishedCheckpoint| PublishedCheckpoint {
        epoch,
        ..checkpoint.clone()
    };
    assert_eq!(
        module.record_committee(&deployment, &at(2, &changed)),
        Err(AnchorError::CommitteeGap { known: 0, epoch: 2 })
    );
    let mut foreign = at(1, &first);
    foreign.genesis_id = [8; 32];
    assert_eq!(
        module.record_committee(&deployment, &foreign),
        Err(AnchorError::InvalidRegistration)
    );
    assert_eq!(module.record_committee(&deployment, &at(1, &first)), Ok(1));
    assert_eq!(
        stored(&module),
        1,
        "an unchanged committee writes no record"
    );
    assert_eq!(
        module.record_committee(&deployment, &at(2, &changed)),
        Ok(2)
    );
    assert_eq!(
        module.record_committee(&deployment, &at(3, &changed)),
        Ok(3)
    );
    assert_eq!(stored(&module), 2);

    let record = module.registered_deployment(&deployment).unwrap();
    assert_eq!(record.finality.unwrap().known_epoch, 3);
    assert_eq!(module.committee_at(&record, 0), Ok(first.clone()));
    assert_eq!(module.committee_at(&record, 1), Ok(at(1, &first)));
    assert_eq!(module.committee_at(&record, 2), Ok(at(2, &changed)));
    assert_eq!(module.committee_at(&record, 3), Ok(at(3, &changed)));
    assert_eq!(
        module.committee_at(&record, 4),
        Err(AnchorError::CommitteeUnknown { epoch: 4, known: 3 })
    );

    let key = key(4);
    module.register_deployment(&registration(&key), 1).unwrap();
    assert_eq!(
        module.record_committee(&deployment_id(&key), &at(1, &first)),
        Err(AnchorError::NoCommittee)
    );
}

#[test]
fn a_home_anchor_names_its_device_and_a_recorded_term_admits_only_its_holder() {
    let first = home(&[1, 2]);
    let deployment = keyless_id(&first);
    let mut module = VeraModule::new();
    module.register_deployment(&keyless(&first), 1).unwrap();

    // Term 0 is the creator's: a block of it signed by another listed device
    // is not anchored.
    assert_eq!(
        module.record_anchor(
            &context(1),
            &deployment,
            &signed_by(revision(5, 0, 1), 1, 2),
        ),
        Err(AnchorError::NotTermHolder { term: 0 })
    );
    let anchored = module
        .record_anchor(
            &context(1),
            &deployment,
            &signed_by(revision(5, 0, 1), 1, 1),
        )
        .unwrap();
    assert_eq!(anchored.record.consensus_key, None);
    assert_eq!(
        anchored.record.certified_by.device(),
        Some(B256::repeat_byte(1))
    );
    assert_eq!(
        AnchorRecord::decode(&deployment, &anchored.record.encode()),
        Ok(anchored.record.clone())
    );
    assert_eq!(
        module
            .anchor_entry(&deployment, 1)
            .unwrap()
            .unwrap()
            .certified_by,
        anchored.record.certified_by
    );

    module
        .record_term(
            &context(2),
            &deployment,
            &VerifiedTerm {
                term: 1,
                holder: B256::repeat_byte(2),
                cut_height: 5,
                cut_block: B256::repeat_byte(1),
            },
        )
        .unwrap();
    // A block of the term signed by a listed device that does not hold it.
    assert_eq!(
        module.record_anchor(
            &context(3),
            &deployment,
            &signed_by(descendant(8, 1, 3, 5, 1), 2, 1)
        ),
        Err(AnchorError::NotTermHolder { term: 1 })
    );
    let held = module
        .record_anchor(
            &context(3),
            &deployment,
            &signed_by(descendant(8, 1, 3, 5, 1), 2, 2),
        )
        .unwrap();
    assert_eq!(
        held.record.certified_by.device(),
        Some(B256::repeat_byte(2))
    );

    // A fork signed by the other device is evidence, recorded with its signer.
    let fork = module
        .record_fork(
            &context(4),
            &deployment,
            &signed_by(revision(8, 1, 9), 2, 1),
        )
        .unwrap();
    assert_eq!(fork.certified_by.device(), Some(B256::repeat_byte(1)));
}

#[test]
fn only_a_threshold_anchor_needs_the_consensus_key() {
    let first = home(&[1, 2]);
    let deployment = keyless_id(&first);
    let mut module = VeraModule::new();
    module.register_deployment(&keyless(&first), 1).unwrap();
    let anchored = module
        .record_anchor(
            &context(1),
            &deployment,
            &signed_by(revision(5, 0, 1), 1, 1),
        )
        .unwrap()
        .record;
    let threshold = AnchorRecord {
        certified_by: CertifiedBy::Threshold,
        ..anchored
    };
    assert_eq!(
        AnchorRecord::decode(&deployment, &threshold.encode()),
        Err(AnchorError::MalformedRecord)
    );
}

#[test]
fn a_home_relearns_committees_after_a_cut_and_refuses_a_regressing_cut() {
    let first = home(&[1, 2]);
    let deployment = keyless_id(&first);
    let mut module = VeraModule::new();
    module.register_deployment(&keyless(&first), 1).unwrap();
    for epoch in 1..=3 {
        let checkpoint = PublishedCheckpoint {
            epoch,
            ..home(&[1, 2, 3])
        };
        module.record_committee(&deployment, &checkpoint).unwrap();
    }
    let cut = VerifiedTerm {
        term: 2,
        holder: B256::repeat_byte(2),
        cut_height: 3,
        cut_block: B256::repeat_byte(8),
    };
    module.record_term(&context(2), &deployment, &cut).unwrap();
    let registered = module.registered_deployment(&deployment).unwrap();
    assert_eq!(registered.finality.unwrap().known_epoch, 0);
    assert_eq!(
        module
            .store
            .prefix_scan(&committee_prefix(&deployment))
            .len(),
        1
    );
    let replacement = PublishedCheckpoint { epoch: 1, ..first };
    module.record_committee(&deployment, &replacement).unwrap();
    let registered = module.registered_deployment(&deployment).unwrap();
    assert_eq!(module.committee_at(&registered, 1), Ok(replacement));
    for stale in [
        VerifiedTerm {
            cut_height: 2,
            ..cut
        },
        VerifiedTerm {
            cut_block: B256::ZERO,
            ..cut
        },
    ] {
        assert!(matches!(
            module.record_term(&context(3), &deployment, &VerifiedTerm { term: 5, ..stale }),
            Err(AnchorError::NotDescendant { .. })
        ));
    }
    module
        .record_term(
            &context(4),
            &deployment,
            &VerifiedTerm {
                term: 7,
                cut_height: 9,
                ..cut
            },
        )
        .unwrap();
    assert_eq!(
        module
            .next_term_record(&deployment, 0)
            .unwrap()
            .unwrap()
            .term,
        2
    );
    assert_eq!(
        module
            .next_term_record(&deployment, 2)
            .unwrap()
            .unwrap()
            .term,
        7
    );
}

#[test]
fn rollback_bounds_cleanup_without_reactivating_sparse_committees() {
    let first = home(&[1, 2]);
    let deployment = keyless_id(&first);
    let mut module = VeraModule::new();
    module.register_deployment(&keyless(&first), 1).unwrap();
    for epoch in 1..=66 {
        let next = committee(
            epoch,
            CommitteeScheme::HomeMlDsa65,
            &[1, 2, epoch as u8 + 2],
        );
        module.record_committee(&deployment, &next).unwrap();
    }
    module
        .record_term(
            &context(2),
            &deployment,
            &VerifiedTerm {
                term: 2,
                holder: B256::repeat_byte(2),
                cut_height: 3,
                cut_block: B256::repeat_byte(8),
            },
        )
        .unwrap();
    assert_eq!(
        module
            .store
            .prefix_scan(&committee_prefix(&deployment))
            .len(),
        3
    );
    for epoch in 1..=66 {
        let unchanged = PublishedCheckpoint {
            epoch,
            ..first.clone()
        };
        module.record_committee(&deployment, &unchanged).unwrap();
        let registered = module.registered_deployment(&deployment).unwrap();
        assert_eq!(module.committee_at(&registered, epoch), Ok(unchanged));
    }
}
