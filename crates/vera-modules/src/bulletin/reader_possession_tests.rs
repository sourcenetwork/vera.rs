use super::*;

fn scope() -> ReaderPossessionScope {
    ReaderPossessionScope::new(
        [1; 32],
        "team",
        SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
        3,
        &[4; 1216],
    )
}

#[test]
fn the_signed_message_is_fixed() {
    let scope = scope();
    assert_eq!(scope.namespace, keys::namespace_id("team"));
    assert_eq!(hex::encode(scope.message()), MESSAGE);
}

/// The domain, then genesis `[1; 32]`, namespace `bulletin/team`, the
/// Ed25519 key of seed `[2; 32]`, admission 3 and SHA-256 of `[4; 1216]`.
const MESSAGE: &str = concat!(
    "766572612f62756c6c6574696e2f7365616c65642f76322f7265616465722d706f7373657373696f6e00",
    "0101010101010101010101010101010101010101010101010101010101010101",
    "0d00000062756c6c6574696e2f7465616d",
    "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
    "0300000000000000",
    "57681e2cf2340d91a2836c09f52817022d07b6d8b16a3511ef49d3ac5c619860",
);

#[test]
fn only_the_listed_device_signs_and_its_proof_verifies() {
    let scope = scope();
    let device = SigningKey::from_bytes(&[2; 32]);
    let proof = scope.sign(&device).unwrap();
    scope.verify(&proof).unwrap();
    assert_eq!(
        scope.sign(&SigningKey::from_bytes(&[5; 32])),
        Err(ReaderPossessionError::SigningKey)
    );
    assert_eq!(
        scope.verify(&proof[..63]),
        Err(ReaderPossessionError::Length(63))
    );
    let mut other = scope;
    other.device = SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes();
    assert_eq!(other.verify(&proof), Err(ReaderPossessionError::Signature));
}
