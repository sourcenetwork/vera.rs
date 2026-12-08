use alloy_primitives::{Address, FixedBytes};
use rand10::{SeedableRng, rngs::StdRng};

use super::*;

const GENESIS: [u8; 32] = [3; 32];

fn native() -> NativeTx {
    let key = blst::min_pk::SecretKey::key_gen(&[11; 32], &[]).unwrap();
    let mut tx = NativeTx {
        chain_id: 77,
        nonce: 49,
        bls_pubkey: FixedBytes::from(key.sk_to_pk().to_bytes()),
        target: Address::repeat_byte(5),
        calldata: vec![0xbb; 32].into(),
        signature: FixedBytes::ZERO,
    };
    sign_bls(&mut tx);
    tx
}

fn sign_bls(native: &mut NativeTx) {
    let key = blst::min_pk::SecretKey::key_gen(&[11; 32], &[]).unwrap();
    native.signature = FixedBytes::from(
        key.sign(
            &native.signing_data(),
            b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_",
            &[],
        )
        .to_bytes(),
    );
}

fn fixture() -> (HybridNativeTx, [u8; PUBLIC_KEY_BYTES]) {
    let key = SigningKey::from_seed(&[15; 32]);
    let mut rng = StdRng::from_seed([17; 32]);
    (
        HybridNativeTx::sign(
            native(),
            &HybridSigningContext {
                genesis_id: GENESIS,
                generation: 1,
            },
            &key,
            &mut rng,
        )
        .unwrap(),
        key.public_key(),
    )
}

#[test]
fn roundtrip_preserves_native_identity_and_hash() {
    let (hybrid, public_key) = fixture();
    let wire = hybrid.encode_wire().unwrap();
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
        Err(HybridNativeError::PostQuantum(_))
    ));
    let mut wrong_generation = hybrid.clone();
    wrong_generation.generation += 1;
    assert!(matches!(
        wrong_generation.verify(&GENESIS, &public_key),
        Err(HybridNativeError::PostQuantum(_))
    ));
    let mut changed = hybrid.clone();
    changed.native.nonce += 1;
    sign_bls(&mut changed.native);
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
fn rejects_malformed_envelopes() {
    let (hybrid, _) = fixture();
    let mut wire = hybrid.encode_wire().unwrap();
    assert!(HybridNativeTx::decode_wire(&wire[..SIGNATURE_BYTES]).is_err());
    wire.push(0);
    assert!(HybridNativeTx::decode_wire(&wire).is_err());
    assert!(HybridNativeTx::decode_wire(&native().encode_wire()).is_err());
}
