use super::*;

/// `update_ring` permission on the `ring` resource, granted per-ring below --
/// same shape the existing ACP-authority tests use.
fn operator_policy() -> String {
    POLICY.replace(
        "  - name: ring\n",
        "  - name: ring\n    relations:\n      - name: operator\n    permissions:\n      - name: update_ring\n        expr: operator\n",
    )
}

fn grant_operator(acp: &mut AcpModule, policy_id: &str, ring_id: &str) {
    acp.direct_policy_cmd(
        &actor(),
        policy_id,
        PolicyCmd::SetRelationship(
            crate::acp::relationship_values::actor_relationship(
                "ring",
                ring_id,
                "operator",
                &actor(),
            )
            .unwrap(),
        ),
    )
    .unwrap();
}

/// An active 2-of-2 ring (nodes 2, 3) with the operator relation already
/// granted to `actor()`, and the BLS key that stands in for its group key --
/// matching `reshare_finalization_preserves_key_and_rejects_replay_and_changed_authority`'s
/// use of a single `blst` key as the ring's threshold public key.
fn active_governable_ring() -> (VeraModule, AcpModule, RingRecord, blst::min_pk::SecretKey) {
    let (mut vera, mut acp, config) = fixture(&operator_policy());
    let key = blst::min_pk::SecretKey::key_gen(&[77; 32], &[]).unwrap();
    let public_key = hex::encode(key.sk_to_pk().to_bytes());
    let created = apply(&mut vera, &mut acp, &RingCommand::Create(config), 1).unwrap();
    for node in [2, 3] {
        vera.apply_ring_participant_request(&context(), &confirm(&created.id, node, &public_key))
            .unwrap();
    }
    let active = vera.threshold_ring(&created.id).unwrap().unwrap();
    grant_operator(&mut acp, &active.config.policy_id, &active.id);
    (vera, acp, active, key)
}

fn sign(key: &blst::min_pk::SecretKey, message: &[u8]) -> String {
    hex::encode(
        key.sign(
            message,
            b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_AUG_",
            &key.sk_to_pk().to_bytes(),
        )
        .to_bytes(),
    )
}

#[test]
fn handover_requires_only_acp_authority() {
    let (mut vera, mut acp, active, _key) = active_governable_ring();
    let update_cmd = |sequence, update| RingCommand::Update {
        ring_id: active.id.clone(),
        expected_sequence: sequence,
        update,
    };

    // No `update_ring` permission -- rejected, no mutation.
    let command = update_cmd(active.sequence, RingUpdate::EnableSelfGovernance);
    let outsider = token_from(&command, 2, &context(), &secret(4));
    let before = vera.store().serialize();
    assert!(
        vera.apply_ring_command(&mut acp, &context(), &submission(), &outsider, &command)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);

    // ACP-authorized -> self-governance flips, sequence advances. No
    // signature of any kind is involved in this transaction.
    let handed_over = apply(&mut vera, &mut acp, &command, 3).unwrap();
    assert!(handed_over.current_settings().self_governed);
    assert_eq!(handed_over.sequence, active.sequence + 1);

    // The exact same request cannot be replayed -- sequence already moved on.
    assert!(
        apply(
            &mut vera,
            &mut acp,
            &update_cmd(active.sequence, RingUpdate::EnableSelfGovernance),
            4
        )
        .is_err()
    );
}

#[test]
fn acp_cannot_bypass_self_governance_after_handover() {
    let (mut vera, mut acp, active, _key) = active_governable_ring();
    let update_cmd = |sequence, update| RingCommand::Update {
        ring_id: active.id.clone(),
        expected_sequence: sequence,
        update,
    };
    let handed_over = apply(
        &mut vera,
        &mut acp,
        &update_cmd(active.sequence, RingUpdate::EnableSelfGovernance),
        2,
    )
    .unwrap();
    assert!(handed_over.current_settings().self_governed);

    let refresh = update_cmd(handed_over.sequence, RingUpdate::SetPssInterval(90000));
    let before = vera.store().serialize();
    let error = vera
        .apply_ring_command(
            &mut acp,
            &context(),
            &submission(),
            &token(&refresh, 3),
            &refresh,
        )
        .unwrap_err();
    assert!(error.to_string().contains("governs itself"));
    assert_eq!(vera.store().serialize(), before);
}

#[test]
fn governance_update_applies_with_valid_threshold_signature_and_advances_sequence() {
    let (mut vera, mut acp, active, key) = active_governable_ring();
    let update_cmd = |sequence, update| RingCommand::Update {
        ring_id: active.id.clone(),
        expected_sequence: sequence,
        update,
    };
    let handed_over = apply(
        &mut vera,
        &mut acp,
        &update_cmd(active.sequence, RingUpdate::EnableSelfGovernance),
        2,
    )
    .unwrap();

    let update = RingUpdate::SetPssInterval(90000);
    let expires_at = 1_000;
    let message = handed_over
        .governance_update_signing_bytes(
            context().deployment_id,
            &update,
            handed_over.sequence,
            expires_at,
        )
        .unwrap();
    let request = RingGovernanceUpdateRequest {
        deployment_root: context().genesis_id,
        deployment_id: context().deployment_id,
        ring_id: handed_over.id.clone(),
        expected_sequence: handed_over.sequence,
        expires_at,
        scheme: ThresholdScheme::Bls12381AugV1,
        signature: sign(&key, &message),
        update,
    };
    let applied = vera
        .apply_ring_governance_update(&context(), &request)
        .unwrap();
    assert_eq!(applied.current_settings().pss_interval, 90000);
    assert_eq!(applied.sequence, handed_over.sequence + 1);
    let restored = VeraModule::from_store(vera.store().clone());
    assert_eq!(
        restored.threshold_ring(&active.id).unwrap().unwrap(),
        applied
    );

    // Same request again -- the sequence already moved on.
    let before = vera.store().serialize();
    assert!(
        vera.apply_ring_governance_update(&context(), &request)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);
}

#[test]
fn governance_update_requires_self_governance_to_already_be_enabled() {
    let (mut vera, _acp, active, key) = active_governable_ring();
    let update = RingUpdate::SetPssInterval(90000);
    let expires_at = 1_000;
    let message = active
        .governance_update_signing_bytes(
            context().deployment_id,
            &update,
            active.sequence,
            expires_at,
        )
        .unwrap();
    let request = RingGovernanceUpdateRequest {
        deployment_root: context().genesis_id,
        deployment_id: context().deployment_id,
        ring_id: active.id.clone(),
        expected_sequence: active.sequence,
        expires_at,
        scheme: ThresholdScheme::Bls12381AugV1,
        signature: sign(&key, &message),
        update,
    };
    let before = vera.store().serialize();
    assert!(
        vera.apply_ring_governance_update(&context(), &request)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);
}

#[test]
fn governance_update_rejects_expired_stale_tampered_or_substituted_requests() {
    let (mut vera, mut acp, active, key) = active_governable_ring();
    let update_cmd = |sequence, update| RingCommand::Update {
        ring_id: active.id.clone(),
        expected_sequence: sequence,
        update,
    };
    let handed_over = apply(
        &mut vera,
        &mut acp,
        &update_cmd(active.sequence, RingUpdate::EnableSelfGovernance),
        2,
    )
    .unwrap();

    let make = |sequence: u64, expires_at: u64, update: RingUpdate| {
        let message = handed_over
            .governance_update_signing_bytes(context().deployment_id, &update, sequence, expires_at)
            .unwrap();
        RingGovernanceUpdateRequest {
            deployment_root: context().genesis_id,
            deployment_id: context().deployment_id,
            ring_id: handed_over.id.clone(),
            expected_sequence: sequence,
            expires_at,
            scheme: ThresholdScheme::Bls12381AugV1,
            signature: sign(&key, &message),
            update,
        }
    };
    let before = vera.store().serialize();

    // `context().timestamp.seconds == 100` -- `expires_at` must be strictly greater.
    let expired = make(handed_over.sequence, 100, RingUpdate::SetPssInterval(90000));
    assert!(
        vera.apply_ring_governance_update(&context(), &expired)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);

    let stale = make(
        handed_over.sequence + 1,
        1_000,
        RingUpdate::SetPssInterval(90000),
    );
    assert!(
        vera.apply_ring_governance_update(&context(), &stale)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);

    let mut tampered = make(
        handed_over.sequence,
        1_000,
        RingUpdate::SetPssInterval(90000),
    );
    tampered.signature = "00".repeat(96);
    assert!(
        vera.apply_ring_governance_update(&context(), &tampered)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);

    // The signature was released over a 90000 update; swapping in a
    // different one after the fact must not verify.
    let mut substituted = make(
        handed_over.sequence,
        1_000,
        RingUpdate::SetPssInterval(90000),
    );
    substituted.update = RingUpdate::SetPssInterval(90001);
    assert!(
        vera.apply_ring_governance_update(&context(), &substituted)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);

    for variant in 0..2 {
        let mut bad = make(
            handed_over.sequence,
            1_000,
            RingUpdate::SetPssInterval(90000),
        );
        match variant {
            0 => bad.deployment_root[0] ^= 1,
            _ => bad.deployment_id += 1,
        }
        assert!(vera.apply_ring_governance_update(&context(), &bad).is_err());
        assert_eq!(vera.store().serialize(), before);
    }
}

#[test]
fn governance_update_cannot_apply_a_handover_update() {
    let (mut vera, mut acp, active, key) = active_governable_ring();
    let update_cmd = |sequence, update| RingCommand::Update {
        ring_id: active.id.clone(),
        expected_sequence: sequence,
        update,
    };
    let handed_over = apply(
        &mut vera,
        &mut acp,
        &update_cmd(active.sequence, RingUpdate::EnableSelfGovernance),
        2,
    )
    .unwrap();

    // Defensive: the threshold-only path must refuse a second handover too,
    // even though it's otherwise a validly-signed request (the ring is
    // already self-governed, and this update needs no ACP check).
    let update = RingUpdate::EnableSelfGovernance;
    let expires_at = 1_000;
    let message = handed_over
        .governance_update_signing_bytes(
            context().deployment_id,
            &update,
            handed_over.sequence,
            expires_at,
        )
        .unwrap();
    let request = RingGovernanceUpdateRequest {
        deployment_root: context().genesis_id,
        deployment_id: context().deployment_id,
        ring_id: handed_over.id.clone(),
        expected_sequence: handed_over.sequence,
        expires_at,
        scheme: ThresholdScheme::Bls12381AugV1,
        signature: sign(&key, &message),
        update,
    };
    let before = vera.store().serialize();
    assert!(
        vera.apply_ring_governance_update(&context(), &request)
            .is_err()
    );
    assert_eq!(vera.store().serialize(), before);
}
