use super::*;

fn key(seed: u8) -> (DeviceEncryptionKey, RegisteredKey) {
    let private = DeviceEncryptionKey::from_seed(&[seed; 32]);
    let public_key = private.public_key();
    let registered = RegisteredKey {
        recipient: Recipient {
            device: [seed; 32],
            admission: u64::from(seed),
            key_epoch: 1,
            key_digest: Sha256::digest(public_key).into(),
        },
        public_key,
        revoked: false,
    };
    (private, registered)
}

fn header(keys: &[RegisteredKey]) -> Header {
    Header {
        deployment_id: 7,
        genesis_id: [3; 32],
        namespace: "bulletin/team".into(),
        publisher: "did:key:owner".into(),
        envelope_id: [0; 32],
        nonce: [0; 12],
        recipients: keys.iter().map(|key| key.recipient.clone()).collect(),
    }
}

#[test]
fn two_readers_open_a_roundtripped_envelope_and_tampering_fails() {
    let (first, a) = key(1);
    let (second, b) = key(2);
    let keys = [a, b];
    let body = b"private bulletin content";
    let post = seal(header(&keys), &keys, body).unwrap();
    let encoded = post.encode().unwrap();
    assert!(!encoded.windows(body.len()).any(|slice| slice == body));
    let mut post = SealedPost::decode(&encoded).unwrap();
    for (private, registered) in [&first, &second].into_iter().zip(&keys) {
        let plaintext = private
            .open(
                &post,
                &registered.recipient,
                7,
                &[3; 32],
                "bulletin/team",
                "did:key:owner",
            )
            .unwrap();
        assert_eq!(plaintext, body);
    }
    assert!(
        first
            .open(
                &post,
                &keys[0].recipient,
                7,
                &[4; 32],
                "bulletin/team",
                "did:key:owner",
            )
            .is_err()
    );
    assert!(
        second
            .open(
                &post,
                &keys[0].recipient,
                7,
                &[3; 32],
                "bulletin/team",
                "did:key:owner",
            )
            .is_err()
    );
    post.ciphertext[0] ^= 1;
    assert!(
        first
            .open(
                &post,
                &keys[0].recipient,
                7,
                &[3; 32],
                "bulletin/team",
                "did:key:owner",
            )
            .is_err()
    );
}

#[test]
fn noncanonical_recipients_revoked_keys_and_oversized_envelopes_fail() {
    let (_, a) = key(1);
    let (_, b) = key(2);
    let keys = [b, a];
    assert!(seal(header(&keys), &keys, b"body").is_err());
    let [mut b, a] = keys;
    let keys = [a, b.clone()];
    assert!(seal(header(&keys), &keys, &vec![0; MAX_POST_PAYLOAD_BYTES]).is_err());
    b.revoked = true;
    let keys = [b];
    assert!(matches!(
        seal(header(&keys), &keys, b"body"),
        Err(SealedPostError::RecipientKeys)
    ));
}

#[test]
fn opens_ietf_hpke_pq_draft_05_appendix_a5() {
    // Appendix A.5.1, sequence zero. Fields are info, skRm, enc, pt, aad, ct.
    // https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt
    let fields: Vec<_> = include_str!("hpke-pq-05-a5.txt")
        .lines()
        .map(|line| hex::decode(line).unwrap())
        .collect();
    let [info, secret, encapsulated, plaintext, aad, ciphertext] = fields.as_slice() else {
        panic!("incomplete HPKE test vector");
    };
    let secret = <XWing as Kem>::PrivateKey::from_bytes(secret).unwrap();
    let encapsulated = <XWing as Kem>::EncappedKey::from_bytes(encapsulated).unwrap();
    let opened = hpke::single_shot_open::<HpkeAead, HkdfSha256, XWing>(
        &OpModeR::Base,
        &secret,
        &encapsulated,
        info,
        ciphertext,
        aad,
    )
    .unwrap();
    assert_eq!(&opened, plaintext);
}

mod eligibility;
