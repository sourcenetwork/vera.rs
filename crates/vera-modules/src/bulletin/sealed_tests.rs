//! Fixed encodings of the version 2 envelope and refusal of other versions.

use super::*;

fn header() -> Header {
    Header {
        deployment_id: 7,
        genesis_id: [3; 32],
        namespace: "bulletin/team".into(),
        publisher: "did:key:owner".into(),
        envelope_id: [4; 32],
        nonce: [5; 12],
        key_commitment: key_commitment(&[6; 32]),
        recipients: vec![Recipient {
            device: [1; 32],
            admission: 2,
            key_epoch: 3,
            key_digest: [8; 32],
        }],
    }
}

fn post() -> SealedPost {
    SealedPost {
        header: header(),
        wraps: vec![KeyWrap {
            encapsulated: [9; 1120],
            ciphertext: [10; 48],
        }],
        ciphertext: vec![11; 17],
    }
}

#[test]
fn the_key_commitment_is_fixed() {
    assert_eq!(hex::encode(key_commitment(&[6; 32])), KEY_COMMITMENT);
    assert_ne!(key_commitment(&[6; 32]), key_commitment(&[7; 32]));
}

/// SHA-256 of `vera/bulletin/sealed/v2/key-commitment\0` and `[6; 32]`.
const KEY_COMMITMENT: &str = "dd0acc5f6f5812e945c1d42ab498392897bbe59bb30572f3a011d887e64fbb0c";

#[test]
fn the_header_encoding_is_fixed() {
    let bytes = header().authenticated_bytes().unwrap();
    assert_eq!(&bytes[..4], b"VSB2");
    assert_eq!(hex::encode(&bytes), HEADER);
}

/// `VSB2`, then the Borsh fields in order: deployment, genesis, namespace,
/// publisher, envelope ID, nonce, key commitment and the recipients.
const HEADER: &str = concat!(
    "56534232",
    "0700000000000000",
    "0303030303030303030303030303030303030303030303030303030303030303",
    "0d00000062756c6c6574696e2f7465616d",
    "0d0000006469643a6b65793a6f776e6572",
    "0404040404040404040404040404040404040404040404040404040404040404",
    "050505050505050505050505",
    "dd0acc5f6f5812e945c1d42ab498392897bbe59bb30572f3a011d887e64fbb0c",
    "01000000",
    "0101010101010101010101010101010101010101010101010101010101010101",
    "0200000000000000",
    "0300000000000000",
    "0808080808080808080808080808080808080808080808080808080808080808",
);

#[test]
fn a_header_without_a_key_commitment_is_invalid() {
    let mut header = header();
    header.key_commitment = [0; 32];
    assert!(matches!(
        header.authenticated_bytes(),
        Err(EnvelopeError::Invalid)
    ));
}

#[test]
fn an_envelope_of_another_version_is_refused_by_its_version() {
    let encoded = post().encode().unwrap();
    assert_eq!(SealedPost::decode(&encoded).unwrap(), post());
    for version in [b'1', b'3'] {
        let mut other = encoded.clone();
        other[3] = version;
        assert!(has_format_prefix(&other));
        assert!(matches!(
            SealedPost::decode(&other),
            Err(EnvelopeError::UnsupportedVersion { found }) if found == version
        ));
    }
    assert!(!has_format_prefix(b"VSB"));
    assert!(!has_format_prefix(b"VSBx ordinary text"));
}
