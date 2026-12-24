use super::*;
use crate::acp::types::{Object, PolicyCmd, PolicyMarshalingType};
use crate::acp::{AcpModule, PermissionBudget, delegated_operation::DelegatedOperation};
use crate::kv_store::ModuleKvStore;
use crate::types::{BlockExecCtx, Timestamp, TxExecCtx};
use crate::vera::error::VeraError;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use k256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use vera_crypto::jwt::JwtClaims;
use vera_crypto::operation::{OperationClaim, OperationId};
use vera_identity::Did;

const TEST_POLICY: &str = "name: zk ticket auth test policy\nresources:\n  - name: resource\n    relations:\n      - name: zk_ticket_auth_updater\n        types: [actor]\n    permissions:\n      - name: update_zk_ticket_auth\n        expr: zk_ticket_auth_updater\n";

const TEST_POLICY_NO_PERMISSION: &str =
    "name: zk ticket auth test policy without delegation\nresources:\n  - name: resource\n";

fn create_test_policy(acp: &mut AcpModule, owner: &Did, policy_yaml: &str) -> String {
    acp.create_policy(
        owner,
        policy_yaml,
        PolicyMarshalingType::ShortYaml,
        Default::default(),
    )
    .unwrap()
    .policy
    .id
    .to_string()
}

fn register_zk_ticket_auth_target(
    acp: &mut AcpModule,
    owner: &Did,
    policy_id: &str,
    object_id: &str,
) {
    acp.direct_policy_cmd(
        owner,
        policy_id,
        PolicyCmd::RegisterObject(Object {
            resource: "resource".into(),
            id: object_id.to_string(),
        }),
    )
    .unwrap();
}

fn grant_zk_ticket_auth_updater(
    acp: &mut AcpModule,
    owner: &Did,
    policy_id: &str,
    object_id: &str,
    delegate: &Did,
) {
    acp.direct_policy_cmd(
        owner,
        policy_id,
        PolicyCmd::SetRelationship(
            crate::acp::relationship_values::actor_relationship(
                "resource",
                object_id,
                "zk_ticket_auth_updater",
                delegate,
            )
            .unwrap(),
        ),
    )
    .unwrap();
}

fn secret(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn did_for(key: &SigningKey) -> Did {
    Did::new(
        vera_crypto::secp256k1::did_from_secp256k1_pubkey(
            key.verifying_key().to_sec1_bytes().as_ref(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn context() -> BlockExecCtx {
    BlockExecCtx {
        genesis_id: [1; 32],
        deployment_id: 9001,
        timestamp: Timestamp {
            seconds: 100,
            block_height: 2,
        },
    }
}

fn submission() -> TxExecCtx {
    TxExecCtx {
        signer: "did:key:worker".into(),
        sequence: 0,
        tx_hash: vec![8; 32],
    }
}

fn delegated_token(operation: DelegatedOperation<'_>, entropy: u8, key: &SigningKey) -> String {
    let at = context();
    let issuer = did_for(key).to_string();
    let mut id = [entropy; 32];
    id[..8].copy_from_slice(&(at.timestamp.seconds + 100).to_be_bytes());
    let claims = JwtClaims {
        iss: issuer,
        sub: submission().signer,
        exp: at.timestamp.seconds + 100,
        aud: "vera:9001".into(),
        scope: operation.scope(),
        iat: at.timestamp.seconds,
        nbf: at.timestamp.seconds,
        relay: None,
        request: Some(OperationClaim {
            id: OperationId(id),
            digest: operation.digest().unwrap(),
            genesis_id: at.genesis_id,
        }),
    };
    let message = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256K","typ":"vera-delegation-v1+jwt"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let signature: Signature = key.sign(message.as_bytes());
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn seed_key_derivation(vera: &mut VeraModule, creator: &str, policy_id: &str) -> String {
    let object = ThresholdObject::KeyDerivation(KeyDerivation {
        ring_id: "e".repeat(64),
        derivation: "m/0/1".into(),
        policy_id: policy_id.to_string(),
        resource: "resource".into(),
        permission: "derive".into(),
    });
    let id = object.validated_id().unwrap();
    let record = ObjectRecord {
        id: id.clone(),
        deployment_root: context().genesis_id,
        creator: creator.to_string(),
        revision: context().timestamp,
        object,
    };
    vera.store.put(
        &object_key(ObjectKind::KeyDerivation, &id).unwrap(),
        serde_json::to_vec(&record).unwrap(),
    );
    id
}

fn payload(commitment: &str) -> ZkTicketAuthPayload {
    ZkTicketAuthPayload {
        owner_secret_commitment: commitment.into(),
        suite_id: "groth16-bls12-381-v1".into(),
        circuit_version: 1,
        verifying_key: "bb".into(),
        proving_artifacts_digest: Some("cc".into()),
        require_ticket_and_acp: false,
    }
}

fn set_request(
    object_id: &str,
    expected_revision: u64,
    commitment: &str,
) -> SetZkTicketAuthRequest {
    SetZkTicketAuthRequest {
        object_id: object_id.to_string(),
        expected_revision,
        payload: payload(commitment),
    }
}

fn retire_request(object_id: &str, expected_revision: u64) -> RetireZkTicketAuthRequest {
    RetireZkTicketAuthRequest {
        object_id: object_id.to_string(),
        expected_revision,
    }
}

#[test]
fn require_ticket_and_acp_defaults_to_false_when_absent_from_already_stored_json() {
    // Simulates a record written before `require_ticket_and_acp` existed: no such key
    // in the JSON at all, not even `"require_ticket_and_acp":false`. `#[serde(default)]`
    // is what makes this still deserialize, as `false`, rather than fail on
    // a missing-field error.
    let json = r#"{
        "owner_secret_commitment": "aa",
        "suite_id": "groth16-bls12-381-v1",
        "circuit_version": 1,
        "verifying_key": "bb",
        "proving_artifacts_digest": null
    }"#;
    let decoded: ZkTicketAuthPayload = serde_json::from_str(json).unwrap();
    assert!(!decoded.require_ticket_and_acp);
}

#[test]
fn require_ticket_and_acp_true_round_trips_through_json() {
    let mut value = payload("aa");
    value.require_ticket_and_acp = true;
    let json = serde_json::to_string(&value).unwrap();
    let decoded: ZkTicketAuthPayload = serde_json::from_str(&json).unwrap();
    assert!(decoded.require_ticket_and_acp);
}

#[test]
fn set_zk_ticket_auth_installs_updates_and_rejects_non_owners_and_stale_revisions() {
    let mut vera = VeraModule::new();
    let mut acp = AcpModule::new();
    let owner = secret(1);
    let other = secret(2);
    let owner_did = did_for(&owner);
    let policy_id = create_test_policy(&mut acp, &owner_did, TEST_POLICY);
    let object_id = seed_key_derivation(&mut vera, owner_did.as_str(), &policy_id);
    register_zk_ticket_auth_target(&mut acp, &owner_did, &policy_id, &object_id);

    // Target doesn't exist.
    let missing_object_id = "f".repeat(64);
    let request = set_request(&missing_object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 10, &owner);
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );

    // Non-owner cannot install.
    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 11, &other);
    let before = vera.store().serialize();
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );
    assert_eq!(vera.store().serialize(), before);

    // Owner installs for the first time.
    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 12, &owner);
    let record = vera
        .set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX),
        )
        .unwrap();
    assert_eq!(record.revision, 1);
    assert_eq!(record.payload.owner_secret_commitment, "aa");
    assert_eq!(vera.zk_ticket_auth(&object_id).unwrap().unwrap(), record);

    // Stale expected_revision is rejected and leaves the record untouched.
    let request = set_request(&object_id, 0, "dd");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 13, &owner);
    let before = vera.store().serialize();
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );
    assert_eq!(vera.store().serialize(), before);

    // Correctly-sequenced update bumps the revision.
    let request = set_request(&object_id, 1, "dd");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 14, &owner);
    let record2 = vera
        .set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX),
        )
        .unwrap();
    assert_eq!(record2.revision, 2);
    assert_eq!(record2.payload.owner_secret_commitment, "dd");
}

#[test]
fn retire_zk_ticket_auth_requires_ownership_and_matching_revision() {
    let mut vera = VeraModule::new();
    let mut acp = AcpModule::new();
    let owner = secret(1);
    let other = secret(2);
    let owner_did = did_for(&owner);
    let policy_id = create_test_policy(&mut acp, &owner_did, TEST_POLICY);
    let object_id = seed_key_derivation(&mut vera, owner_did.as_str(), &policy_id);
    register_zk_ticket_auth_target(&mut acp, &owner_did, &policy_id, &object_id);

    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 20, &owner);
    vera.set_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();

    // Retiring with the wrong owner is rejected.
    let request = retire_request(&object_id, 1);
    let op = DelegatedOperation::RetireZkTicketAuth(&request);
    let token = delegated_token(op, 21, &other);
    assert!(
        vera.retire_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );
    assert!(vera.zk_ticket_auth(&object_id).unwrap().is_some());

    // Retiring with a stale expected_revision is rejected.
    let request = retire_request(&object_id, 0);
    let op = DelegatedOperation::RetireZkTicketAuth(&request);
    let token = delegated_token(op, 22, &owner);
    assert!(
        vera.retire_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );

    // The owner retires it.
    let request = retire_request(&object_id, 1);
    let op = DelegatedOperation::RetireZkTicketAuth(&request);
    let token = delegated_token(op, 23, &owner);
    vera.retire_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();
    assert!(vera.zk_ticket_auth(&object_id).unwrap().is_none());

    // Retiring again (already gone) is an error.
    let request = retire_request(&object_id, 0);
    let op = DelegatedOperation::RetireZkTicketAuth(&request);
    let token = delegated_token(op, 24, &owner);
    assert!(
        vera.retire_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );
}

#[test]
fn set_zk_ticket_auth_allows_policy_delegated_updater() {
    let mut vera = VeraModule::new();
    let mut acp = AcpModule::new();
    let owner = secret(1);
    let delegate = secret(2);
    let other = secret(3);
    let owner_did = did_for(&owner);
    let delegate_did = did_for(&delegate);
    let policy_id = create_test_policy(&mut acp, &owner_did, TEST_POLICY);
    let object_id = seed_key_derivation(&mut vera, owner_did.as_str(), &policy_id);
    register_zk_ticket_auth_target(&mut acp, &owner_did, &policy_id, &object_id);

    // Before any delegation is granted, the delegate-to-be is rejected
    // just like any other non-owner.
    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 30, &delegate);
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );

    // Owner installs the record.
    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 31, &owner);
    vera.set_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();

    // Owner delegates update_zk_ticket_auth on the object to a different
    // actor, purely through the policy's own relation graph -- no bespoke
    // field on the record itself.
    grant_zk_ticket_auth_updater(&mut acp, &owner_did, &policy_id, &object_id, &delegate_did);

    // The delegate can now update it.
    let request = set_request(&object_id, 1, "ee");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 32, &delegate);
    let record = vera
        .set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX),
        )
        .unwrap();
    assert_eq!(record.revision, 2);
    assert_eq!(record.payload.owner_secret_commitment, "ee");

    // A third actor, with no relation on the object at all, is still
    // rejected.
    let request = set_request(&object_id, 2, "ff");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 33, &other);
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );

    // The delegate can retire it too, without being the object's owner.
    let request = retire_request(&object_id, 2);
    let op = DelegatedOperation::RetireZkTicketAuth(&request);
    let token = delegated_token(op, 34, &delegate);
    vera.retire_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();
    assert!(vera.zk_ticket_auth(&object_id).unwrap().is_none());
}

#[test]
fn set_zk_ticket_auth_undeclared_permission_has_no_delegation() {
    // A policy that registers its objects in ACP (as require_ticket_and_acp's own
    // secondary-identity check already demands) but never declares
    // update_zk_ticket_auth on its resource type at all: the owner is
    // still unaffected (no schema change needed for that baseline case),
    // but a non-owner has no way to be authorized -- a clean rejection,
    // not a leaked ACP "permission not found" error.
    let mut vera = VeraModule::new();
    let mut acp = AcpModule::new();
    let owner = secret(1);
    let other = secret(2);
    let owner_did = did_for(&owner);
    let policy_id = create_test_policy(&mut acp, &owner_did, TEST_POLICY_NO_PERMISSION);
    let object_id = seed_key_derivation(&mut vera, owner_did.as_str(), &policy_id);
    register_zk_ticket_auth_target(&mut acp, &owner_did, &policy_id, &object_id);

    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 40, &owner);
    vera.set_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();

    let request = set_request(&object_id, 1, "bb");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 41, &other);
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );
}

#[test]
fn set_zk_ticket_auth_after_retirement_continues_the_revision_counter() {
    // Retiring a record used to delete its only trace of `revision`,
    // resetting a reinstalled record back to revision 1 -- see
    // `zk_ticket_auth_tombstone_key`'s doc comment. A stale pending
    // install prepared against the pre-retirement state (expected_revision:
    // 0, as a first-time install would use, or 1, the revision retirement
    // itself read) must not silently apply to the replacement record; only
    // the value `last_known_revision` reads after retirement (one past the
    // revision it was retired at) should.
    let mut vera = VeraModule::new();
    let mut acp = AcpModule::new();
    let owner = secret(1);
    let owner_did = did_for(&owner);
    let policy_id = create_test_policy(&mut acp, &owner_did, TEST_POLICY);
    let object_id = seed_key_derivation(&mut vera, owner_did.as_str(), &policy_id);
    register_zk_ticket_auth_target(&mut acp, &owner_did, &policy_id, &object_id);

    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 50, &owner);
    vera.set_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();

    let request = retire_request(&object_id, 1);
    let op = DelegatedOperation::RetireZkTicketAuth(&request);
    let token = delegated_token(op, 51, &owner);
    vera.retire_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();
    assert!(vera.zk_ticket_auth(&object_id).unwrap().is_none());

    let request = set_request(&object_id, 0, "11");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 52, &owner);
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );

    // A set signed against exactly the revision retirement itself read (1)
    // -- as a request prepared and held back right before retirement would
    // be -- must also be rejected: that exact revision is the one
    // retirement's tombstone deliberately burns, precisely so a delayed
    // request like this one can never reinstall the retired authorization.
    let request = set_request(&object_id, 1, "ff");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 53, &owner);
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX)
        )
        .is_err()
    );
    assert!(vera.zk_ticket_auth(&object_id).unwrap().is_none());

    // Only the value `last_known_revision` now actually reads (one past
    // the retired revision) reinstalls it, continuing the counter past
    // both the pre-retirement revision and retirement's own burned slot.
    let request = set_request(&object_id, 2, "22");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 54, &owner);
    let record = vera
        .set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX),
        )
        .unwrap();
    assert_eq!(record.revision, 3);
    assert_eq!(record.payload.owner_secret_commitment, "22");
}

#[test]
fn set_zk_ticket_auth_denied_actor_keeps_its_own_error_variant() {
    // A denied actor's refusal must stay distinguishable from a malformed-
    // request refusal (`VeraError::InvalidZkTicketAuth`) -- see `outcome`'s
    // doc comment and `Refuse for VeraError` in `dispatch/refusal.rs`,
    // which map the two to different `RefusalKind`s.
    let mut vera = VeraModule::new();
    let mut acp = AcpModule::new();
    let owner = secret(1);
    let other = secret(2);
    let owner_did = did_for(&owner);
    let policy_id = create_test_policy(&mut acp, &owner_did, TEST_POLICY);
    let object_id = seed_key_derivation(&mut vera, owner_did.as_str(), &policy_id);
    register_zk_ticket_auth_target(&mut acp, &owner_did, &policy_id, &object_id);

    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 60, &other);
    let error = vera
        .set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &PermissionBudget::new(u64::MAX),
        )
        .unwrap_err();
    assert!(
        matches!(error, VeraError::Unauthorized { .. }),
        "expected Unauthorized, got {error:?}"
    );
}

#[test]
fn set_zk_ticket_auth_delegate_fallback_check_consumes_and_respects_budget() {
    // `ensure_zk_ticket_auth_authorized`'s policy-fallback check (taken
    // only when the actor isn't the object's owner) runs a real
    // policy-graph traversal and must be metered through the caller's own
    // budget, not evaluated for free -- see that function's doc comment
    // and `dispatch/vera.rs`'s `setZkTicketAuthCall`/`retireZkTicketAuthCall`
    // handlers, which size `budget` from the caller's own remaining gas.
    let mut vera = VeraModule::new();
    let mut acp = AcpModule::new();
    let owner = secret(1);
    let delegate = secret(2);
    let owner_did = did_for(&owner);
    let delegate_did = did_for(&delegate);
    let policy_id = create_test_policy(&mut acp, &owner_did, TEST_POLICY);
    let object_id = seed_key_derivation(&mut vera, owner_did.as_str(), &policy_id);
    register_zk_ticket_auth_target(&mut acp, &owner_did, &policy_id, &object_id);

    let request = set_request(&object_id, 0, "aa");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 70, &owner);
    vera.set_zk_ticket_auth(
        &mut acp,
        &context(),
        &submission(),
        &token,
        &request,
        &PermissionBudget::new(u64::MAX),
    )
    .unwrap();
    grant_zk_ticket_auth_updater(&mut acp, &owner_did, &policy_id, &object_id, &delegate_did);

    let request = set_request(&object_id, 1, "ee");
    let op = DelegatedOperation::SetZkTicketAuth(&request);
    let token = delegated_token(op, 71, &delegate);

    // Measure what the delegate's own fallback check actually costs, from
    // a cloned starting point so the real attempt below still sees fresh
    // state.
    let unlimited = PermissionBudget::new(u64::MAX);
    let mut measured_vera = vera.clone();
    let mut measured_acp = acp.clone();
    measured_vera
        .set_zk_ticket_auth(
            &mut measured_acp,
            &context(),
            &submission(),
            &token,
            &request,
            &unlimited,
        )
        .unwrap();
    let consumed = unlimited.consumed();
    assert!(
        consumed > 0,
        "the policy-fallback traversal should cost something"
    );

    // The identical call, with just short of that much allowance, is
    // refused rather than evaluated for free.
    let tight = PermissionBudget::new(consumed - 1);
    let before = vera.store().serialize();
    assert!(
        vera.set_zk_ticket_auth(
            &mut acp,
            &context(),
            &submission(),
            &token,
            &request,
            &tight
        )
        .is_err()
    );
    assert_eq!(vera.store().serialize(), before);
}
