use ed25519_dalek::SigningKey as Ed25519Key;
use rand10::{SeedableRng as _, rngs::StdRng};

use super::*;
use crate::{
    acp::AcpModule,
    kv_store::ModuleKvStore as _,
    types::Timestamp,
    vera::{
        VeraModule,
        administration::{
            AdministrativeCommand, AdministrativeRequest, OperatorApproval, OperatorPolicy,
            SignedAdministrativeRequest,
        },
        devices::DeviceTransportEnrollment,
        mldsa65::{CHECKPOINT_KEY, TRANSPORT_CHECKPOINT_KEY},
    },
};

fn identity(seed: u8) -> [u8; 32] {
    Ed25519Key::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn nomination() -> SoloSuccessorScope {
    SoloSuccessorScope {
        genesis_id: [1; 32],
        operator_sequence: 12,
        nominated_device: identity(2),
        admission: 0,
        holder_term: 0,
        successor_epoch: 8,
        outgoing_identity: identity(3),
    }
}

fn fixture() -> (SoloSuccessor, DeviceTransportKey) {
    let scope = nomination();
    let device_transport = SigningKey::from_seed(&[6; 32]);
    let credential = DeviceTransportKey {
        genesis_id: scope.genesis_id,
        admission: scope.admission,
        public_key: device_transport.public_key(),
    };
    let payload = SoloSuccessor::sign(
        scope,
        &Ed25519Key::from_bytes(&[2; 32]),
        &SigningKey::from_seed(&[4; 32]),
        &SigningKey::from_seed(&[5; 32]),
        &device_transport,
        &mut StdRng::from_seed([7; 32]),
    )
    .unwrap();
    (payload, credential)
}

#[test]
fn fixed_versioned_encoding_round_trips_and_refuses_extra_bytes() {
    let (payload, credential) = fixture();
    let mut encoded = payload.encode();
    assert_eq!(encoded.len(), SoloSuccessor::ENCODED_BYTES);
    assert_eq!(encoded[0], VERSION);
    let decoded = SoloSuccessor::decode(&encoded).unwrap();
    assert_eq!(decoded, payload);
    decoded.verify(&nomination(), &credential).unwrap();
    assert!(matches!(
        SoloSuccessor::decode(&encoded[..encoded.len() - 1]),
        Err(SoloSuccessorError::Encoding)
    ));
    encoded.push(0);
    assert!(matches!(
        SoloSuccessor::decode(&encoded),
        Err(SoloSuccessorError::Encoding)
    ));
    encoded.pop();
    encoded[0] = 2;
    assert!(matches!(
        SoloSuccessor::decode(&encoded),
        Err(SoloSuccessorError::Version(2))
    ));
}

#[test]
fn every_scope_field_and_the_current_device_credential_are_required() {
    let (payload, credential) = fixture();
    let scope = nomination();
    let different_scopes = [
        SoloSuccessorScope {
            genesis_id: [18; 32],
            ..scope
        },
        SoloSuccessorScope {
            operator_sequence: 13,
            ..scope
        },
        SoloSuccessorScope {
            nominated_device: identity(19),
            ..scope
        },
        SoloSuccessorScope {
            admission: 1,
            ..scope
        },
        SoloSuccessorScope {
            holder_term: 1,
            ..scope
        },
        SoloSuccessorScope {
            successor_epoch: 9,
            ..scope
        },
        SoloSuccessorScope {
            outgoing_identity: identity(20),
            ..scope
        },
    ];
    for expected in different_scopes {
        assert!(matches!(
            payload.verify(&expected, &credential),
            Err(SoloSuccessorError::Scope)
        ));
        let mut edited = payload.clone();
        edited.binding.scope = expected;
        let current_credential = DeviceTransportKey {
            genesis_id: expected.genesis_id,
            admission: expected.admission,
            public_key: credential.public_key,
        };
        // The device's own key is the new identity, so naming another
        // device breaks the binding before any proof is checked.
        let refusal = edited.verify(&expected, &current_credential);
        if expected.nominated_device == scope.nominated_device {
            assert!(matches!(refusal, Err(SoloSuccessorError::DestinationProof)));
        } else {
            assert!(matches!(refusal, Err(SoloSuccessorError::Binding)));
        }
    }

    let rotated = DeviceTransportKey {
        public_key: SigningKey::from_seed(&[21; 32]).public_key(),
        ..credential
    };
    assert!(matches!(
        payload.verify(&scope, &rotated),
        Err(SoloSuccessorError::DestinationProof)
    ));
    let different_admission = DeviceTransportKey {
        admission: scope.admission + 1,
        ..credential
    };
    assert!(matches!(
        payload.verify(&scope, &different_admission),
        Err(SoloSuccessorError::DeviceCredential)
    ));
}

#[test]
fn all_four_purpose_specific_proofs_are_verified() {
    let (payload, credential) = fixture();
    let scope = nomination();

    let mut edited = payload.clone();
    edited.destination_proof[0] ^= 1;
    assert!(matches!(
        edited.verify(&scope, &credential),
        Err(SoloSuccessorError::DestinationProof)
    ));

    let mut edited = payload.clone();
    let wrong_purpose = payload
        .binding
        .message(Proof::Transport, &credential.public_key);
    edited.voter_proof = SigningKey::from_seed(&[4; 32])
        .sign(&wrong_purpose, &mut StdRng::from_seed([8; 32]))
        .unwrap();
    assert!(matches!(
        edited.verify(&scope, &credential),
        Err(SoloSuccessorError::VoterProof(_))
    ));

    let mut edited = payload.clone();
    edited.transport_proof[0] ^= 1;
    assert!(matches!(
        edited.verify(&scope, &credential),
        Err(SoloSuccessorError::TransportProof(_))
    ));

    let mut edited = payload;
    edited.device_proof[0] ^= 1;
    assert!(matches!(
        edited.verify(&scope, &credential),
        Err(SoloSuccessorError::DeviceProof(_))
    ));
}

#[test]
fn rejects_an_incumbent_identity_or_reuse_of_a_transport_key() {
    let scope = nomination();
    let destination = Ed25519Key::from_bytes(&[2; 32]);
    let incumbent = Ed25519Key::from_bytes(&[3; 32]);
    let voter = SigningKey::from_seed(&[4; 32]);
    let transport = SigningKey::from_seed(&[5; 32]);
    let device_transport = SigningKey::from_seed(&[6; 32]);
    let another = Ed25519Key::from_bytes(&[12; 32]);
    let mut rng = StdRng::from_seed([7; 32]);
    for (identity, voting, validator_transport) in [
        (&incumbent, &voter, &transport),
        // A key other than the nominated device's own is never the new identity.
        (&another, &voter, &transport),
        (&destination, &voter, &voter),
        (&destination, &device_transport, &transport),
        (&destination, &voter, &device_transport),
    ] {
        assert!(matches!(
            SoloSuccessor::sign(
                scope,
                identity,
                voting,
                validator_transport,
                &device_transport,
                &mut rng,
            ),
            Err(SoloSuccessorError::Binding)
        ));
    }
}

fn staging_request(sequence: u64) -> SignedAdministrativeRequest {
    let scope = SoloSuccessorScope {
        operator_sequence: sequence,
        ..nomination()
    };
    let payload = SoloSuccessor::sign(
        scope,
        &Ed25519Key::from_bytes(&[2; 32]),
        &SigningKey::from_seed(&[4; 32]),
        &SigningKey::from_seed(&[5; 32]),
        &SigningKey::from_seed(&[6; 32]),
        &mut StdRng::from_seed([7; 32]),
    )
    .unwrap();
    let request = AdministrativeRequest {
        genesis_id: scope.genesis_id,
        sequence,
        expires_at: 1_001,
        command: AdministrativeCommand::StageSoloSuccessor(payload.encode()),
    };
    let signature = Ed25519Key::from_bytes(&[9; 32]).sign(&request.signing_digest().unwrap());
    SignedAdministrativeRequest {
        request,
        approvals: vec![OperatorApproval {
            signer: 0,
            signature: hex::encode(signature.to_bytes()),
            webauthn: None,
        }],
    }
}

#[test]
fn wire_command_requires_canonical_base64_and_keeps_the_signed_bytes() {
    let signed = staging_request(0);
    let command = &signed.request.command;
    let mut json = serde_json::to_value(command).unwrap();
    assert_eq!(
        serde_json::from_value::<AdministrativeCommand>(json.clone()).unwrap(),
        *command
    );
    assert!(serde_json::to_vec(&signed).unwrap().len() < 32_768);
    let text = json["StageSoloSuccessor"].as_str().unwrap().to_owned();
    json["StageSoloSuccessor"] = serde_json::Value::String(text.trim_end_matches('=').to_owned());
    assert!(serde_json::from_value::<AdministrativeCommand>(json).is_err());
    let wrong = AdministrativeRequest {
        command: AdministrativeCommand::StageSoloSuccessor(vec![
            0;
            SoloSuccessor::ENCODED_BYTES + 1
        ]),
        ..signed.request
    };
    assert!(wrong.signing_digest().is_err());
    assert!(serde_json::to_vec(&wrong).is_err());
}

#[test]
fn staging_requires_the_quorum_and_live_context_and_keeps_one_nomination_per_epoch() {
    let scope = nomination();
    let mut module = VeraModule::new();
    let mut acp = AcpModule::new();
    module
        .initialize_administration(OperatorPolicy {
            threshold: 1,
            keys: vec![vera_crypto::actor::ed25519_did(&identity(9)).unwrap()],
        })
        .unwrap();
    module
        .seed_validators([(
            crate::validator_registry::consensus_address(&scope.outgoing_identity),
            scope.outgoing_identity,
            "127.0.0.1:9000".into(),
        )])
        .unwrap();
    module.add_device(&scope.nominated_device, 1).unwrap();
    let enrollment = DeviceTransportEnrollment::sign(
        &scope.genesis_id,
        0,
        scope.nominated_device,
        scope.admission,
        &SigningKey::from_seed(&[6; 32]),
        &mut StdRng::from_seed([7; 32]),
    )
    .unwrap();
    module
        .enroll_device_transport(&enrollment.encode(), &scope.genesis_id, 0)
        .unwrap();

    let signed = staging_request(0);
    let context = SoloSuccessorContext {
        blocks_per_epoch: NonZeroU64::new(32).unwrap(),
        holder_term: scope.holder_term,
        outgoing_identity: scope.outgoing_identity,
    };
    let block = Timestamp {
        seconds: 1_000,
        block_height: (scope.successor_epoch - SOLO_SUCCESSOR_LEAD)
            * context.blocks_per_epoch.get()
            + 1,
    };
    let stage = |module: &mut VeraModule,
                 acp: &mut AcpModule,
                 block: &Timestamp,
                 signed: &SignedAdministrativeRequest,
                 context: &SoloSuccessorContext| {
        module.apply_administrative_request_with_solo_context(
            acp,
            scope.genesis_id,
            block,
            signed,
            Some(context),
        )
    };

    assert!(
        module
            .apply_administrative_request(&mut acp, scope.genesis_id, &block, &signed)
            .is_err()
    );
    let mut unapproved = signed.clone();
    unapproved.approvals.clear();
    assert!(stage(&mut module, &mut acp, &block, &unapproved, &context).is_err());
    let different_term = SoloSuccessorContext {
        holder_term: 1,
        ..context
    };
    assert!(stage(&mut module, &mut acp, &block, &signed, &different_term).is_err());
    let different_incumbent = SoloSuccessorContext {
        outgoing_identity: identity(11),
        ..context
    };
    assert!(stage(&mut module, &mut acp, &block, &signed, &different_incumbent).is_err());
    for late in [scope.successor_epoch, scope.successor_epoch - 2] {
        let late = Timestamp {
            block_height: late * context.blocks_per_epoch.get(),
            ..block
        };
        assert!(stage(&mut module, &mut acp, &late, &signed, &context).is_err());
    }
    let mut removed = module.clone();
    removed
        .remove_device(&scope.nominated_device, block.block_height - 1)
        .unwrap();
    assert!(stage(&mut removed, &mut acp, &block, &signed, &context).is_err());
    assert_eq!(module.administration().unwrap().unwrap().sequence, 0);
    assert!(
        module
            .staged_solo_successor(scope.successor_epoch)
            .unwrap()
            .is_none()
    );

    stage(&mut module, &mut acp, &block, &signed, &context).unwrap();
    let AdministrativeCommand::StageSoloSuccessor(expected) = signed.request.command else {
        unreachable!();
    };
    let key = staged_solo_successor_key(scope.successor_epoch);
    assert_eq!(module.store().get_ref(&key), Some(expected.as_slice()));
    assert_eq!(
        module
            .staged_solo_successor(scope.successor_epoch)
            .unwrap()
            .unwrap()
            .encode(),
        expected,
    );
    assert_eq!(module.administration().unwrap().unwrap().sequence, 1);
    assert!(stage(&mut module, &mut acp, &block, &staging_request(1), &context).is_err());
    assert_eq!(module.administration().unwrap().unwrap().sequence, 1);
    assert_eq!(module.store().get_ref(&key), Some(expected.as_slice()));
    assert!(!module.store().has(CHECKPOINT_KEY));
    assert!(!module.store().has(TRANSPORT_CHECKPOINT_KEY));
    assert!(module.consensus_roster(scope.successor_epoch).is_none());
}
