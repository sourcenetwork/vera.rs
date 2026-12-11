use super::*;

fn certificate(signers: &[u16]) -> TermCertificate {
    TermCertificate::by_operators(
        TermChange {
            genesis_id: B256::repeat_byte(1),
            term: 2,
            holder: B256::repeat_byte(2),
            cut: TermCut {
                height: 40,
                block: B256::repeat_byte(3),
            },
        },
        signers
            .iter()
            .map(|&signer| TermApproval {
                signer,
                signature: FixedBytes::repeat_byte(signer as u8),
                webauthn: None,
            })
            .collect(),
    )
}

/// No device counts: these certificates are approved by operators.
fn no_device(_: &B256) -> bool {
    false
}

/// Accepts the signature `certificate` gives the operator at each index.
fn matching(approval: &TermApproval, _: &[u8; 32]) -> bool {
    approval.signature.0 == [approval.signer as u8; 64]
}

#[test]
fn the_digest_covers_every_field() {
    let change = certificate(&[]).change;
    let digest = change.signing_digest();
    assert_eq!(
        hex::encode(digest),
        "5cf1b99be00fbad5b194bee6e0dd32f523f43a7ff0babea6803c742fbc7687ef",
        "the signing digest is a fixed format"
    );
    let mut other = change;
    other.genesis_id.0[0] ^= 1;
    assert_ne!(other.signing_digest(), digest);
    other = change;
    other.term += 1;
    assert_ne!(other.signing_digest(), digest);
    other = change;
    other.holder.0[31] ^= 1;
    assert_ne!(other.signing_digest(), digest);
    other = change;
    other.cut.height += 1;
    assert_ne!(other.signing_digest(), digest);
    other = change;
    other.cut.block.0[0] ^= 1;
    assert_ne!(other.signing_digest(), digest);
}

#[test]
fn a_certificate_verifies_at_any_threshold_the_policy_sets() {
    let genesis = B256::repeat_byte(1);
    assert_eq!(
        certificate(&[0]).verify(&genesis, 1, 1, matching, 0, no_device),
        Ok(())
    );
    assert_eq!(
        certificate(&[0, 2]).verify(&genesis, 2, 3, matching, 0, no_device),
        Ok(())
    );
    assert_eq!(
        certificate(&[0]).verify(&genesis, 2, 3, matching, 0, no_device),
        Err(TermError::Approvals { threshold: 2 })
    );
    assert_eq!(
        certificate(&[]).verify(&genesis, 0, 3, matching, 0, no_device),
        Err(TermError::Approvals { threshold: 0 })
    );
}

#[test]
fn an_operator_counts_once_and_every_approval_must_verify() {
    let genesis = B256::repeat_byte(1);
    for signers in [&[1, 1][..], &[2, 1], &[0, 1, 2, 3]] {
        assert_eq!(
            certificate(signers).verify(&genesis, 2, 3, matching, 0, no_device),
            Err(TermError::Approvals { threshold: 2 }),
            "{signers:?}"
        );
    }
    assert_eq!(
        certificate(&[0, 3]).verify(&genesis, 1, 3, matching, 0, no_device),
        Err(TermError::Signature(3))
    );
    let mut forged = certificate(&[0, 1]);
    forged.approvals[1].signature = FixedBytes::repeat_byte(9);
    assert_eq!(
        forged.verify(&genesis, 1, 3, matching, 0, no_device),
        Err(TermError::Signature(1))
    );
}

#[test]
fn another_deployment_and_term_zero_are_refused() {
    let certificate = certificate(&[0]);
    assert_eq!(
        certificate.verify(&B256::repeat_byte(9), 1, 1, matching, 0, no_device),
        Err(TermError::Deployment)
    );
    let mut initial = certificate;
    initial.change.term = 0;
    assert_eq!(
        initial.verify(&B256::repeat_byte(1), 1, 1, matching, 0, no_device),
        Err(TermError::Term)
    );
}

#[test]
fn only_an_operator_certificate_follows_a_hybrid_term() {
    let operators = certificate(&[0]);
    assert_eq!(operators.check_after_hybrid(1), Ok(()));
    let devices = TermCertificate::by_devices(
        operators.change,
        vec![DeviceApproval {
            device: B256::repeat_byte(2),
            signature: FixedBytes::repeat_byte(5),
        }],
    );
    assert_eq!(
        devices.check_after_hybrid(1),
        Err(TermError::AfterHybridTerm { term: 1 })
    );
}

#[test]
fn blocks_above_the_cut_need_the_term_and_earlier_ones_are_kept() {
    let certificate = certificate(&[0]);
    assert!(certificate.admits(40, 1));
    assert!(!certificate.admits(41, 1));
    assert!(certificate.admits(41, 2));
    assert!(certificate.keeps(39, &B256::ZERO));
    assert!(certificate.keeps(40, &B256::repeat_byte(3)));
    assert!(!certificate.keeps(40, &B256::repeat_byte(4)));
    assert!(!certificate.keeps(41, &B256::repeat_byte(3)));
}

#[test]
fn the_json_form_is_stable() {
    let certificate = certificate(&[1]);
    let json = serde_json::to_value(&certificate).unwrap();
    assert_eq!(json["change"]["term"], 2);
    assert_eq!(json["change"]["cut"]["height"], 40);
    assert_eq!(json["approvals"][0]["signer"], 1);
    assert_eq!(
        json["approvals"][0]["signature"],
        format!("0x{}", "01".repeat(64))
    );
    assert!(json["approvals"][0].get("webauthn").is_none());
    assert_eq!(
        serde_json::from_value::<TermCertificate>(json).unwrap(),
        certificate
    );
}

#[test]
fn a_passkey_approval_carries_its_assertion_in_hex() {
    let mut certificate = certificate(&[0]);
    certificate.approvals[0].webauthn = Some(TermPasskeyAssertion {
        authenticator_data: Bytes::from(vec![0xab; 37]),
        client_data_json: Bytes::from_static(b"{}"),
    });
    let json = serde_json::to_value(&certificate).unwrap();
    assert_eq!(
        json["approvals"][0]["webauthn"],
        serde_json::json!({
            "authenticator_data": format!("0x{}", "ab".repeat(37)),
            "client_data_json": "0x7b7d",
        })
    );
    assert_eq!(
        serde_json::from_value::<TermCertificate>(json.clone()).unwrap(),
        certificate
    );
    let mut unknown = json.clone();
    unknown["approvals"][0]["webauthn"]["credential_id"] = "0x00".into();
    assert!(serde_json::from_value::<TermCertificate>(unknown).is_err());
    let mut null = json;
    null["approvals"][0]["webauthn"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<TermCertificate>(null).is_err());
}

/// Hexadecimal fields decode as `alloy_primitives` decodes them, with or
/// without `0x` and in either case; verification compares the bytes.
#[test]
fn hex_fields_compare_as_decoded_bytes() {
    let mut certificate = certificate(&[0]);
    certificate.approvals[0].webauthn = Some(TermPasskeyAssertion {
        authenticator_data: Bytes::from(vec![0xab; 37]),
        client_data_json: Bytes::from_static(b"{}"),
    });
    let mut json = serde_json::to_value(&certificate).unwrap();
    json["change"]["holder"] = "02".repeat(32).into();
    json["approvals"][0]["signature"] = format!("0X{}", "00".repeat(64)).into();
    json["approvals"][0]["webauthn"]["authenticator_data"] = "AB".repeat(37).into();
    json["approvals"][0]["webauthn"]["client_data_json"] = "0x7B7D".into();
    assert_eq!(
        serde_json::from_value::<TermCertificate>(json).unwrap(),
        certificate
    );
}
