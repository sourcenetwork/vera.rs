//! Operator authorization and persisted ML-DSA-65 checkpoint coverage.

use alloy_primitives::Address;
use k256::ecdsa::{Signature, SigningKey as OperatorKey, signature::hazmat::PrehashSigner as _};
use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;
use vera_modules::{
    acp::AcpModule,
    kv_store::{InMemoryKvStore, ModuleKvStore},
    types::Timestamp,
    vera::{
        VeraModule,
        administration::{
            AdministrativeCommand, AdministrativeRequest, OperatorApproval, OperatorPolicy,
            SignedAdministrativeRequest,
        },
        error::VeraError,
        mldsa65::{
            CHECKPOINT_KEY, PublishedCheckpoint, ValidatorKey, ValidatorKeyEnrollment,
            successor_checkpoint_key,
        },
    },
};

const GENESIS: [u8; 32] = [7; 32];

fn apply(
    module: &mut VeraModule,
    operator: &OperatorKey,
    sequence: u64,
    command: AdministrativeCommand,
) -> Result<(), VeraError> {
    let request = AdministrativeRequest {
        genesis_id: GENESIS,
        sequence,
        expires_at: 300,
        command,
    };
    let signature: Signature = operator.sign_prehash(&request.signing_digest()?).unwrap();
    module.apply_administrative_request(
        &mut AcpModule::new(),
        GENESIS,
        &Timestamp {
            seconds: 100,
            block_height: 42,
        },
        &SignedAdministrativeRequest {
            request,
            approvals: vec![OperatorApproval {
                signer: 0,
                signature: hex::encode(signature.to_bytes()),
                webauthn: None,
            }],
        },
    )
}

fn refused(
    module: &mut VeraModule,
    operator: &OperatorKey,
    sequence: u64,
    command: AdministrativeCommand,
) {
    let before = module.store().serialize();
    assert!(apply(module, operator, sequence, command).is_err());
    assert_eq!(module.store().serialize(), before);
}

fn enrollment(
    address: Address,
    identity: [u8; 32],
    admission: u64,
    sequence: u64,
    key: &SigningKey,
) -> AdministrativeCommand {
    let request = ValidatorKeyEnrollment::sign(
        &GENESIS,
        sequence,
        address.into(),
        identity,
        admission,
        key,
        &mut StdRng::seed_from_u64(17),
    )
    .unwrap();
    AdministrativeCommand::EnrollMldsa65ValidatorKey(request.encode())
}

#[test]
fn operators_publish_immutable_directories_for_contiguous_frozen_epochs() {
    let operator = OperatorKey::from_slice(&[3; 32]).unwrap();
    let outsider = OperatorKey::from_slice(&[4; 32]).unwrap();
    let mut module = VeraModule::new();
    module
        .initialize_administration(OperatorPolicy {
            threshold: 1,
            keys: vec![hex::encode(operator.verifying_key().to_sec1_bytes())],
        })
        .unwrap();
    let members: Vec<_> = (1..=3)
        .map(|index| {
            let address = Address::repeat_byte(index);
            let identity = ed25519_dalek::SigningKey::from_bytes(&[index; 32])
                .verifying_key()
                .to_bytes();
            (address, identity, format!("127.0.0.1:3030{index}"))
        })
        .collect();
    module.seed_validators(members.clone()).unwrap();
    let mut roster = [members[0].1, members[1].1];
    roster.sort_unstable();
    let first = SigningKey::from_seed(&[11; 32]);
    let second = SigningKey::from_seed(&[12; 32]);
    let replacement = SigningKey::from_seed(&[13; 32]);
    let publish = |epoch| {
        let directory = PublishedCheckpoint {
            genesis_id: GENESIS,
            epoch,
            validators: roster
                .iter()
                .map(|&identity| ValidatorKey {
                    identity,
                    public_key: if identity == members[0].1 {
                        first.public_key()
                    } else {
                        second.public_key()
                    },
                })
                .collect(),
        };
        AdministrativeCommand::PublishMldsa65Checkpoint {
            epoch,
            checkpoint_digest: directory.publication_digest().unwrap(),
        }
    };
    refused(
        &mut module,
        &operator,
        0,
        AdministrativeCommand::PublishMldsa65Successor {
            epoch: 3,
            checkpoint_digest: [0; 32],
        },
    );
    refused(&mut module, &operator, 0, publish(3));
    module.record_consensus_roster(3, &roster).unwrap();

    let stage_first =
        |admission, sequence, key| enrollment(members[0].0, members[0].1, admission, sequence, key);
    let stage_second = |sequence, key| enrollment(members[1].0, members[1].1, 1, sequence, key);

    refused(&mut module, &outsider, 0, stage_first(0, 0, &first));
    refused(&mut module, &operator, 0, stage_first(1, 0, &first));
    refused(&mut module, &operator, 0, stage_first(0, 1, &first));
    apply(&mut module, &operator, 0, stage_first(0, 0, &first)).unwrap();
    refused(&mut module, &operator, 1, publish(3));
    apply(&mut module, &operator, 1, stage_second(1, &first)).unwrap();
    refused(&mut module, &operator, 2, publish(3));
    apply(&mut module, &operator, 2, stage_second(2, &second)).unwrap();

    module.record_consensus_roster(4, &roster).unwrap();
    refused(&mut module, &operator, 3, publish(3));
    refused(&mut module, &outsider, 3, publish(4));
    refused(
        &mut module,
        &operator,
        3,
        AdministrativeCommand::PublishMldsa65Checkpoint {
            epoch: 4,
            checkpoint_digest: [0; 32],
        },
    );
    apply(&mut module, &operator, 3, publish(4)).unwrap();
    let bytes = module.store().get_ref(CHECKPOINT_KEY).unwrap().to_vec();
    let checkpoint = PublishedCheckpoint::decode(&bytes).unwrap();
    assert_eq!(checkpoint.genesis_id, GENESIS);
    assert_eq!(checkpoint.epoch, 4);
    assert_eq!(
        checkpoint
            .validators
            .iter()
            .map(|key| key.identity)
            .collect::<Vec<_>>(),
        roster
    );
    for member in &checkpoint.validators {
        let expected = if member.identity == members[0].1 {
            &first
        } else {
            &second
        };
        assert_eq!(member.public_key, expected.public_key());
    }

    apply(&mut module, &operator, 4, stage_first(0, 4, &replacement)).unwrap();
    module.record_consensus_roster(5, &roster).unwrap();
    let mut unchanged = module.clone();
    unchanged.carry_mldsa65_committee(4).unwrap();
    unchanged.carry_mldsa65_committee(4).unwrap();
    let continued = PublishedCheckpoint {
        epoch: 5,
        ..checkpoint.clone()
    };
    assert_eq!(
        unchanged.store().get_ref(&successor_checkpoint_key(5)),
        Some(continued.publication_digest().unwrap().as_slice()),
        "staging a key does not change the approved directory",
    );
    assert_eq!(unchanged.administration().unwrap().unwrap().sequence, 5);
    let mut readmitted_store = InMemoryKvStore::deserialize(&module.store().serialize()).unwrap();
    let mut member = module.registry_member(members[0].0).unwrap().unwrap();
    member.admission += 100;
    let member_key = [b"registry/member/".as_slice(), members[0].0.as_slice()].concat();
    readmitted_store.put(&member_key, borsh::to_vec(&member).unwrap());
    let mut readmitted = VeraModule::from_store(readmitted_store);
    readmitted.carry_mldsa65_committee(4).unwrap();
    assert!(
        readmitted
            .store()
            .get_ref(&successor_checkpoint_key(5))
            .is_none(),
        "the same identity cannot bypass approval under a new admission",
    );
    let mut changed_roster = [members[1].1, members[2].1];
    changed_roster.sort_unstable();
    unchanged
        .record_consensus_roster(6, &changed_roster)
        .unwrap();
    unchanged.carry_mldsa65_committee(5).unwrap();
    assert!(
        unchanged
            .store()
            .get_ref(&successor_checkpoint_key(6))
            .is_none()
    );

    refused(&mut module, &operator, 5, publish(5));
    let mut successor = checkpoint;
    successor.epoch = 5;
    successor
        .validators
        .iter_mut()
        .find(|key| key.identity == members[0].1)
        .unwrap()
        .public_key = replacement.public_key();
    let digest = successor.publication_digest().unwrap();
    let next = AdministrativeCommand::PublishMldsa65Successor {
        epoch: 5,
        checkpoint_digest: digest,
    };
    module.record_consensus_roster(6, &roster).unwrap();
    refused(
        &mut module,
        &operator,
        5,
        AdministrativeCommand::PublishMldsa65Successor {
            epoch: 6,
            checkpoint_digest: digest,
        },
    );
    refused(
        &mut module,
        &operator,
        5,
        AdministrativeCommand::PublishMldsa65Successor {
            epoch: 5,
            checkpoint_digest: [0; 32],
        },
    );
    refused(&mut module, &outsider, 5, next.clone());
    apply(&mut module, &operator, 5, next.clone()).unwrap();
    refused(&mut module, &operator, 6, next);
    let mut after_rotation = module.clone();
    after_rotation.carry_mldsa65_committee(5).unwrap();
    let continued = PublishedCheckpoint {
        epoch: 6,
        ..successor.clone()
    };
    assert_eq!(
        after_rotation.store().get_ref(&successor_checkpoint_key(6)),
        Some(continued.publication_digest().unwrap().as_slice()),
        "continuity after rotation must use the latest approved signing keys",
    );
    after_rotation.record_consensus_roster(7, &roster).unwrap();
    after_rotation.carry_mldsa65_committee(6).unwrap();
    let continued = PublishedCheckpoint {
        epoch: 7,
        ..continued
    };
    assert_eq!(
        after_rotation.store().get_ref(&successor_checkpoint_key(7)),
        Some(continued.publication_digest().unwrap().as_slice()),
        "consecutive carry records keep referring to the latest explicit directory",
    );
    let restored =
        VeraModule::from_store(InMemoryKvStore::deserialize(&module.store().serialize()).unwrap());
    assert_eq!(
        restored.store().get_ref(CHECKPOINT_KEY),
        Some(bytes.as_slice())
    );
    assert_eq!(restored.administration().unwrap().unwrap().sequence, 6);
    assert_eq!(
        PublishedCheckpoint::decode(
            restored
                .store()
                .get_ref(&successor_checkpoint_key(5))
                .unwrap()
        )
        .unwrap(),
        successor
    );
    assert!(
        restored
            .store()
            .get_ref(&successor_checkpoint_key(6))
            .is_none()
    );
    assert!(PublishedCheckpoint::decode(&bytes[..bytes.len() - 1]).is_err());
}
