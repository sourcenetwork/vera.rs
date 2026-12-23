use std::num::NonZeroU64;

use ed25519_dalek::SigningKey as Ed25519Key;
use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;

use vera_identity::Did;

use super::super::{ADMISSIONS_DOMAIN, hash_admission};
use super::*;
use crate::{
    acp::AcpModule,
    types::Timestamp,
    validator_registry::{MemberRecord, MembershipLimits, consensus_address, member_key},
    vera::{
        devices::{DeviceError, DeviceTransportEnrollment},
        solo_successor::{SoloSuccessor, SoloSuccessorContext, SoloSuccessorScope},
    },
};

const GENESIS: [u8; 32] = [9; 32];
const EPOCH_LENGTH: u64 = 32;
const ACTIVATION: u64 = 4;
const SUCCESSOR: u64 = 7;

fn identity(seed: u8) -> [u8; 32] {
    Ed25519Key::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

struct Deployment {
    module: VeraModule,
    outgoing: [u8; 32],
    device: [u8; 32],
}

/// A solo deployment whose only validator votes with ML-DSA from `ACTIVATION`,
/// with the finality directory and, when `transport`, a transport directory.
fn deployment(transport: bool) -> Deployment {
    let outgoing = identity(3);
    let device = identity(2);
    let mut module = VeraModule::new();
    module
        .seed_validators([(
            consensus_address(&outgoing),
            outgoing,
            "127.0.0.1:9000".into(),
        )])
        .unwrap();
    let mut admissions = Sha256::new();
    admissions.update(ADMISSIONS_DOMAIN);
    hash_admission(&mut admissions, &outgoing, &consensus_address(&outgoing), 0);
    let authority = ApprovedAuthority {
        directory_epoch: ACTIVATION,
        admissions_digest: admissions.finalize().into(),
    };
    let purposes: &[KeyPurpose] = if transport {
        &[KeyPurpose::Finality, KeyPurpose::Transport]
    } else {
        &[KeyPurpose::Finality]
    };
    for (index, purpose) in purposes.iter().enumerate() {
        let directory = purpose.directory();
        let checkpoint = PublishedCheckpoint {
            genesis_id: GENESIS,
            epoch: ACTIVATION,
            scheme: CommitteeScheme::MlDsa65,
            validators: vec![ValidatorKey {
                identity: outgoing,
                public_key: SigningKey::from_seed(&[30 + index as u8; 32]).public_key(),
            }],
        };
        module
            .store
            .put(directory.initial, borsh::to_vec(&checkpoint).unwrap());
        module
            .record_authority(ACTIVATION, &authority, directory)
            .unwrap();
    }
    module.add_device(&device, 1).unwrap();
    let enrollment = DeviceTransportEnrollment::sign(
        &GENESIS,
        0,
        device,
        0,
        &SigningKey::from_seed(&[6; 32]),
        &mut StdRng::from_seed([7; 32]),
    )
    .unwrap();
    module
        .enroll_device_transport(&enrollment.encode(), &GENESIS, 0)
        .unwrap();
    for completed in 1..ACTIVATION {
        module.close_membership_epoch(completed, GENESIS).unwrap();
    }
    Deployment {
        module,
        outgoing,
        device,
    }
}

fn nomination(deployment: &Deployment, epoch: u64) -> SoloSuccessor {
    SoloSuccessor::sign(
        SoloSuccessorScope {
            genesis_id: GENESIS,
            operator_sequence: 0,
            nominated_device: deployment.device,
            admission: 0,
            holder_term: 1,
            successor_epoch: epoch,
            outgoing_identity: deployment.outgoing,
        },
        &Ed25519Key::from_bytes(&[2; 32]),
        &SigningKey::from_seed(&[4; 32]),
        &SigningKey::from_seed(&[5; 32]),
        &SigningKey::from_seed(&[6; 32]),
        &mut StdRng::from_seed([7; 32]),
    )
    .unwrap()
}

fn stage(deployment: &mut Deployment, nomination: &SoloSuccessor, height: u64) -> Result<()> {
    let context = SoloSuccessorContext {
        blocks_per_epoch: NonZeroU64::new(EPOCH_LENGTH).unwrap(),
        holder_term: 1,
        outgoing_identity: deployment.outgoing,
    };
    deployment.module.stage_solo_successor(
        &nomination.encode(),
        GENESIS,
        0,
        &Timestamp {
            seconds: 1_000,
            block_height: height,
        },
        &context,
    )
}

fn successor(module: &VeraModule, purpose: KeyPurpose, epoch: u64) -> Option<Vec<u8>> {
    module
        .store
        .get_ref(&purpose.directory().successor_key(epoch))
        .map(<[u8]>::to_vec)
}

#[test]
fn a_staged_nomination_becomes_the_committee_of_its_epoch_and_the_registry_follows() {
    for transport in [false, true] {
        let mut deployment = deployment(transport);
        let staged = nomination(&deployment, SUCCESSOR);
        stage(&mut deployment, &staged, ACTIVATION * EPOCH_LENGTH + 5).unwrap();
        let module = &mut deployment.module;
        let (outgoing, device) = (deployment.outgoing, deployment.device);

        for completed in ACTIVATION..SUCCESSOR - 1 {
            module.close_membership_epoch(completed, GENESIS).unwrap();
        }
        assert_eq!(module.consensus_roster(SUCCESSOR), Some(device.as_slice()));
        assert_eq!(
            module.consensus_roster(SUCCESSOR + 1),
            Some(device.as_slice())
        );
        assert!(successor(module, KeyPurpose::Finality, SUCCESSOR).is_none());
        assert_eq!(module.active_consensus_keys().unwrap(), vec![outgoing]);
        assert_eq!(
            module
                .current_solo_mldsa65_identity(GENESIS, SUCCESSOR - 1)
                .unwrap(),
            Some(outgoing)
        );

        module
            .close_membership_epoch(SUCCESSOR - 1, GENESIS)
            .unwrap();
        assert!(module.pending_solo_successor().unwrap().is_none());
        assert_eq!(module.active_consensus_keys().unwrap(), vec![device]);
        let member = module
            .registry_member(consensus_address(&device))
            .unwrap()
            .unwrap();
        assert_eq!(
            (member.admission, member.p2p_address.as_str()),
            (1, "127.0.0.1:9000")
        );
        assert!(
            module
                .registry_member(consensus_address(&outgoing))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            module.consensus_roster(SUCCESSOR + 2),
            Some(device.as_slice())
        );
        let published = |purpose| {
            PublishedCheckpoint::decode(&successor(module, purpose, SUCCESSOR).unwrap())
                .unwrap()
                .validators
        };
        assert_eq!(
            published(KeyPurpose::Finality),
            vec![ValidatorKey {
                identity: device,
                public_key: staged.binding.voter_key,
            }]
        );
        if transport {
            assert_eq!(
                published(KeyPurpose::Transport),
                vec![ValidatorKey {
                    identity: device,
                    public_key: staged.binding.transport_key,
                }]
            );
        } else {
            assert!(successor(module, KeyPurpose::Transport, SUCCESSOR).is_none());
        }
        assert_eq!(
            module
                .current_solo_mldsa65_identity(GENESIS, SUCCESSOR)
                .unwrap(),
            Some(device)
        );

        // The new committee carries on under the device's admission.
        module.close_membership_epoch(SUCCESSOR, GENESIS).unwrap();
        assert_eq!(
            successor(module, KeyPurpose::Finality, SUCCESSOR + 1).map(|bytes| bytes.len()),
            Some(32)
        );
        assert_eq!(
            module
                .current_solo_mldsa65_identity(GENESIS, SUCCESSOR + 1)
                .unwrap(),
            Some(device)
        );
    }
}

#[test]
fn a_pending_solo_successor_cannot_be_removed_before_publication() {
    let mut deployment = deployment(true);
    let staged = nomination(&deployment, SUCCESSOR);
    let height = ACTIVATION * EPOCH_LENGTH + 5;
    stage(&mut deployment, &staged, height).unwrap();
    let module = &mut deployment.module;
    let device = deployment.device;
    let other = identity(4);
    module.add_device(&other, height).unwrap();
    module.remove_device(&other, height + 1).unwrap();
    for completed in ACTIVATION..SUCCESSOR {
        assert_eq!(
            module.remove_device(&device, completed * EPOCH_LENGTH + 6),
            Err(DeviceError::PendingSoloSuccessor)
        );
        assert!(module.device_transport(&device).unwrap().is_some());
        module.close_membership_epoch(completed, GENESIS).unwrap();
    }
    assert_eq!(module.active_consensus_keys().unwrap(), vec![device]);
    assert!(module.pending_solo_successor().unwrap().is_none());
}

#[test]
fn staging_keeps_the_roster_lead_one_pending_nomination_and_its_keys() {
    let mut deployment = deployment(true);
    let staged = nomination(&deployment, SUCCESSOR);
    for height in [
        (SUCCESSOR - 1) * EPOCH_LENGTH,
        (SUCCESSOR - 2) * EPOCH_LENGTH + EPOCH_LENGTH - 1,
    ] {
        assert!(matches!(
            stage(&mut deployment, &staged, height),
            Err(VeraError::InvalidAdministrativeRequest { .. })
        ));
    }
    stage(
        &mut deployment,
        &staged,
        (SUCCESSOR - 3) * EPOCH_LENGTH + EPOCH_LENGTH - 1,
    )
    .unwrap();
    let later = nomination(&deployment, SUCCESSOR + 1);
    assert!(matches!(
        stage(&mut deployment, &later, ACTIVATION * EPOCH_LENGTH),
        Err(VeraError::InvalidAdministrativeRequest { .. })
    ));
    for (purpose, key) in [
        (KeyPurpose::Finality, staged.binding.voter_key),
        (KeyPurpose::Transport, staged.binding.transport_key),
    ] {
        let mut other = [0; 33];
        other[0] = purpose.tag();
        other[1..].copy_from_slice(&deployment.outgoing);
        assert!(deployment.module.claim_mldsa65_key(&key, &other).is_err());
    }
}

#[test]
fn membership_stays_fixed_until_the_nomination_is_published() {
    let mut deployment = deployment(false);
    let staged = nomination(&deployment, SUCCESSOR);
    stage(&mut deployment, &staged, ACTIVATION * EPOCH_LENGTH).unwrap();
    let acp = AcpModule::new();
    let caller = Did::new(vera_crypto::actor::ed25519_did(&identity(8)).unwrap()).unwrap();
    let limits = MembershipLimits {
        members: 8,
        active: 8,
    };
    let add = |module: &mut VeraModule| {
        module.add_validator(
            &acp,
            &caller,
            limits,
            consensus_address(&identity(12)),
            identity(12),
            "127.0.0.1:9001",
        )
    };
    let pending = |error| matches!(error, Err(ValidatorRegistryError::State(_)));
    assert!(pending(add(&mut deployment.module)));
    assert!(pending(deployment.module.remove_validator(
        &acp,
        &caller,
        consensus_address(&deployment.outgoing),
    )));
    for completed in ACTIVATION..SUCCESSOR {
        deployment
            .module
            .close_membership_epoch(completed, GENESIS)
            .unwrap();
    }
    assert!(matches!(
        add(&mut deployment.module),
        Err(ValidatorRegistryError::Unauthorized(_))
    ));
}

#[test]
fn a_nomination_needs_the_outgoing_voter_as_the_only_member() {
    let mut deployment = deployment(false);
    let staged = nomination(&deployment, SUCCESSOR);
    let address = consensus_address(&identity(14));
    deployment.module.store.put(
        &member_key(address),
        borsh::to_vec(&MemberRecord {
            consensus_key: identity(14),
            p2p_address: "127.0.0.1:9002".into(),
            active: true,
            admission: 5,
            address_sequence: 0,
        })
        .unwrap(),
    );
    assert!(matches!(
        stage(&mut deployment, &staged, ACTIVATION * EPOCH_LENGTH),
        Err(VeraError::InvalidAdministrativeRequest { .. })
    ));
    deployment.module.store.delete(&member_key(address));
    stage(&mut deployment, &staged, ACTIVATION * EPOCH_LENGTH).unwrap();
}

#[test]
fn a_solo_successor_cannot_reuse_either_command_key() {
    let signer = blst::min_pk::SecretKey::key_gen(&[7; 32], &[])
        .unwrap()
        .sk_to_pk()
        .to_bytes();
    for seed in [4, 5] {
        let mut home = deployment(true);
        let request = nomination(&home, SUCCESSOR);
        let key = SigningKey::from_seed(&[seed; 32]).public_key();
        home.module.seed_command_keys([(signer, key)]).unwrap();
        let error = stage(&mut home, &request, ACTIVATION * EPOCH_LENGTH).unwrap_err();
        assert!(error.to_string().contains("command key"), "{error}");
    }
}
