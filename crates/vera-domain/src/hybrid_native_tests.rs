use alloy_primitives::{Address, FixedBytes};
use rand10::{SeedableRng, rngs::StdRng};

use super::*;
use crate::{NativeRequest, NativeRequestError};

const GENESIS: [u8; 32] = [3; 32];
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

fn bls_key() -> blst::min_pk::SecretKey {
    blst::min_pk::SecretKey::key_gen(&[11; 32], &[]).unwrap()
}

fn sign_bls(message: &[u8]) -> Result<Vec<u8>, bls::BlsError> {
    Ok(bls_key().sign(message, DST, &[]).to_bytes().to_vec())
}

fn native() -> NativeTx {
    NativeTx {
        chain_id: 77,
        nonce: 49,
        bls_pubkey: FixedBytes::from(bls_key().sk_to_pk().to_bytes()),
        target: Address::repeat_byte(5),
        calldata: vec![0xbb; 32].into(),
        signature: FixedBytes::ZERO,
    }
}

fn context(genesis_id: [u8; 32], generation: u64) -> HybridSigningContext {
    HybridSigningContext {
        genesis_id,
        generation,
    }
}

fn signed(native: NativeTx, genesis_id: [u8; 32], generation: u64) -> HybridNativeTx {
    let key = SigningKey::from_seed(&[15; 32]);
    let mut rng = StdRng::from_seed([17; 32]);
    HybridNativeTx::sign(
        native,
        &context(genesis_id, generation),
        sign_bls,
        &key,
        &mut rng,
    )
    .unwrap()
}

fn fixture() -> (HybridNativeTx, [u8; PUBLIC_KEY_BYTES]) {
    (
        signed(native(), GENESIS, 1),
        SigningKey::from_seed(&[15; 32]).public_key(),
    )
}

#[test]
fn roundtrip_preserves_native_identity_and_hash() {
    let (hybrid, public_key) = fixture();
    let wire = hybrid.encode_wire().unwrap();
    assert_eq!(wire[0], 0x47);
    let decoded = HybridNativeTx::decode_wire(&wire).unwrap();
    let native = native();
    assert_eq!(decoded.native().tx_id(), native.tx_id());
    assert_eq!(decoded.encode_wire().unwrap(), wire);
    assert_eq!(
        decoded.verify(&GENESIS, &public_key).unwrap(),
        bls::did_from_compressed_pubkey(native.bls_pubkey.as_slice()).unwrap()
    );
    assert!(NativeTx::decode_wire(&wire).is_err());
}

#[test]
fn the_signing_message_is_fixed() {
    let message = HybridNativeTx::signing_message(&native(), &context(GENESIS, 2)).unwrap();
    let mut expected = b"vera/native-command-hybrid/v2\0".to_vec();
    expected.push(0x47);
    expected.extend_from_slice(&GENESIS);
    expected.extend_from_slice(&2u64.to_be_bytes());
    expected.extend_from_slice(&native().signing_data());
    assert_eq!(message, expected);
    assert_eq!(hex::encode(&message), HYBRID_MESSAGE);
}

/// Domain, type `0x47`, genesis `[3; 32]`, generation 2 and the native
/// signing data of [`native`].
const HYBRID_MESSAGE: &str = concat!(
    "766572612f6e61746976652d636f6d6d616e642d6879627269642f763200",
    "47",
    "0303030303030303030303030303030303030303030303030303030303030303",
    "0000000000000002",
    "45f8694d31b0957467ef01661798515186269581fd323fc8fd8fb05215d6944b2f2e742400c92778fe84fd1347b97f4159be4451966b940505050505050505050505050505050505050505a0bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
);

#[test]
fn the_bls_half_is_bound_to_the_genesis() {
    let (hybrid, public_key) = fixture();
    // Stripped of its ML-DSA half, the BLS half is no BLS-only request.
    assert!(matches!(
        bls::verify_and_identify(
            hybrid.native().bls_pubkey.as_slice(),
            &hybrid.native().signing_data(),
            hybrid.native().signature.as_slice(),
        ),
        Err(bls::BlsError::InvalidSignature)
    ));
    let stripped = hybrid.native().encode_wire();
    assert!(matches!(
        NativeRequest::decode_wire(&stripped),
        Ok(NativeRequest::Bls(_))
    ));
    // The BLS half of a command signed for another genesis does not verify
    // here, even when the ML-DSA half would.
    let other = signed(native(), [4; 32], 1);
    let mut mixed = hybrid.clone();
    mixed.native.signature = other.native.signature;
    assert!(matches!(
        mixed.verify(&GENESIS, &public_key),
        Err(HybridNativeError::Bls(bls::BlsError::InvalidSignature))
    ));
    // A BLS half over the plain native signing data, as type 0x46 carried it.
    let mut plain = hybrid;
    plain.native.signature = sign_bls(&plain.native.signing_data())
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    assert!(matches!(
        plain.verify(&GENESIS, &public_key),
        Err(HybridNativeError::Bls(bls::BlsError::InvalidSignature))
    ));
}

#[test]
fn verification_binds_genesis_key_sequence_and_both_signatures() {
    let (hybrid, public_key) = fixture();
    let other_key = SigningKey::from_seed(&[20; 32]).public_key();
    assert!(matches!(
        hybrid.verify(&[0; 32], &public_key),
        Err(HybridNativeError::Genesis)
    ));
    assert!(matches!(
        hybrid.verify(&GENESIS, &other_key),
        Err(HybridNativeError::PostQuantum(_))
    ));
    assert!(matches!(
        hybrid.verify(&[4; 32], &public_key),
        Err(HybridNativeError::Bls(_))
    ));
    let mut wrong_generation = hybrid.clone();
    wrong_generation.generation += 1;
    assert!(matches!(
        wrong_generation.verify(&GENESIS, &public_key),
        Err(HybridNativeError::Bls(_))
    ));
    // Both halves re-made for another sequence, with the ML-DSA half kept.
    let mut moved = native();
    moved.nonce += 1;
    let mut changed = hybrid.clone();
    changed.native = signed(moved, GENESIS, 1).native;
    assert!(matches!(
        changed.verify(&GENESIS, &public_key),
        Err(HybridNativeError::PostQuantum(_))
    ));
    let mut changed = hybrid.clone();
    changed.native.signature[5] ^= 1;
    assert!(matches!(
        changed.verify(&GENESIS, &public_key),
        Err(HybridNativeError::Bls(_))
    ));
    let mut changed = hybrid;
    changed.signature[5] ^= 1;
    assert!(matches!(
        changed.verify(&GENESIS, &public_key),
        Err(HybridNativeError::PostQuantum(_))
    ));
}

#[test]
fn a_bls_signer_with_a_malformed_signature_is_refused() {
    let key = SigningKey::from_seed(&[15; 32]);
    let mut rng = StdRng::from_seed([17; 32]);
    assert!(matches!(
        HybridNativeTx::sign(
            native(),
            &context(GENESIS, 1),
            |_| Ok(vec![0; 95]),
            &key,
            &mut rng
        ),
        Err(HybridNativeError::BlsSignatureLength(95))
    ));
}

#[test]
fn rejects_malformed_envelopes_and_the_earlier_type() {
    let (hybrid, _) = fixture();
    let mut wire = hybrid.encode_wire().unwrap();
    assert!(HybridNativeTx::decode_wire(&wire[..SIGNATURE_BYTES]).is_err());
    wire.push(0);
    assert!(HybridNativeTx::decode_wire(&wire).is_err());
    assert!(HybridNativeTx::decode_wire(&native().encode_wire()).is_err());
    wire.pop();
    wire[0] = 0x46;
    assert!(!NativeRequest::is_request_type(0x46));
    assert!(matches!(
        NativeRequest::decode_wire(&wire),
        Err(NativeRequestError::Bls(
            NativeTxDecodeError::UnsupportedType { found: 0x46 }
        ))
    ));
}
