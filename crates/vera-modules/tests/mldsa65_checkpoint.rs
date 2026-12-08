//! Operator authorization and persisted ML-DSA-65 checkpoint coverage.

use alloy_primitives::Address;
use k256::ecdsa::{Signature, SigningKey as OperatorKey, signature::hazmat::PrehashSigner as _};
use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;
use vera_modules::{
    acp::AcpModule,
    kv_store::InMemoryKvStore,
    types::Timestamp,
    vera::{
        VeraModule,
        administration::{
            AdministrativeCommand, AdministrativeRequest, OperatorApproval, OperatorPolicy,
            SignedAdministrativeRequest,
        },
        error::VeraError,
        mldsa65::{CHECKPOINT_KEY, PublishedCheckpoint, ValidatorKey, ValidatorKeyEnrollment},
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
fn operators_publish_one_immutable_checkpoint_for_a_frozen_epoch() {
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
    let staged = SigningKey::from_seed(&[14; 32]);
    let publish = |epoch| {
        let directory = PublishedCheckpoint {
            genesis_id: GENESIS,
            epoch,
            scheme: vera_modules::vera::mldsa65::CommitteeScheme::MlDsa65,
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
    apply(&mut module, &operator, 1, stage_second(1, &staged)).unwrap();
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
    refused(&mut module, &operator, 5, publish(5));
    let restored =
        VeraModule::from_store(InMemoryKvStore::deserialize(&module.store().serialize()).unwrap());
    assert_eq!(
        restored.store().get_ref(CHECKPOINT_KEY),
        Some(bytes.as_slice())
    );
    assert_eq!(restored.administration().unwrap().unwrap().sequence, 5);
    assert!(PublishedCheckpoint::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn a_validator_stages_again_only_its_current_key() {
    let operator = OperatorKey::from_slice(&[3; 32]).unwrap();
    let mut module = VeraModule::new();
    module
        .initialize_administration(OperatorPolicy {
            threshold: 1,
            keys: vec![hex::encode(operator.verifying_key().to_sec1_bytes())],
        })
        .unwrap();
    let address = Address::repeat_byte(1);
    let identity = ed25519_dalek::SigningKey::from_bytes(&[1; 32])
        .verifying_key()
        .to_bytes();
    module
        .seed_validators([(address, identity, "127.0.0.1:30301".to_owned())])
        .unwrap();
    let retired = SigningKey::from_seed(&[21; 32]);
    let current = SigningKey::from_seed(&[22; 32]);
    let stage = |sequence, key| enrollment(address, identity, 0, sequence, key);

    apply(&mut module, &operator, 0, stage(0, &retired)).unwrap();
    apply(&mut module, &operator, 1, stage(1, &retired)).unwrap();
    apply(&mut module, &operator, 2, stage(2, &current)).unwrap();
    let before = module.store().serialize();
    match apply(&mut module, &operator, 3, stage(3, &retired)) {
        Err(VeraError::InvalidAdministrativeRequest { reason }) => assert_eq!(
            reason,
            "a validator ML-DSA key it retired cannot be staged again"
        ),
        other => panic!("expected the retired key to be refused, got {other:?}"),
    }
    assert_eq!(module.store().serialize(), before);
    apply(&mut module, &operator, 3, stage(3, &current)).unwrap();
}
