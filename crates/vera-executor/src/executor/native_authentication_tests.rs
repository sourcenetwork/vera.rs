//! Hybrid command signing refusals at authentication: downgrade, replay
//! into another deployment, another signer's key and a stale generation.

use alloy_primitives::{Bytes, FixedBytes};
use rand10::{SeedableRng as _, rngs::StdRng};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{HybridNativeTx, HybridSigningContext};

use super::*;

const CHAIN_ID: u64 = 9_001;
const GENESIS: [u8; 32] = [4; 32];

fn config(genesis_id: [u8; 32]) -> ExecutionConfig {
    let mut config = ExecutionConfig::new(CHAIN_ID);
    config.genesis_id = genesis_id;
    config
}

fn bls_signer(seed: u64) -> (ark_bls12_381::Fr, FixedBytes<48>) {
    use ark_bls12_381::{Fr, G1Affine, G1Projective};
    use ark_ec::{AffineRepr as _, CurveGroup as _};
    use ark_serialize::CanonicalSerialize as _;

    let secret = Fr::from(seed);
    let public = (G1Projective::from(G1Affine::generator()) * secret).into_affine();
    let mut bytes = Vec::with_capacity(48);
    public.serialize_compressed(&mut bytes).unwrap();
    (secret, FixedBytes::from_slice(&bytes))
}

fn native(seed: u64, nonce: u64) -> NativeTx {
    let (secret, public) = bls_signer(seed);
    let mut tx = NativeTx {
        chain_id: CHAIN_ID,
        nonce,
        bls_pubkey: public,
        target: ACP_ADDRESS,
        calldata: Bytes::from_static(&[1, 2, 3]),
        signature: FixedBytes::ZERO,
    };
    tx.signature = FixedBytes::from_slice(&bls::sign(&secret, &tx.signing_data()).unwrap());
    tx
}

fn hybrid(native: NativeTx, genesis_id: [u8; 32], generation: u64, key: &SigningKey) -> Vec<u8> {
    let (secret, public) = bls_signer(signer_seed(&native.bls_pubkey));
    assert_eq!(public, native.bls_pubkey);
    HybridNativeTx::sign(
        native,
        &HybridSigningContext {
            genesis_id,
            generation,
        },
        |message| bls::sign(&secret, message),
        key,
        &mut StdRng::from_seed([9; 32]),
    )
    .unwrap()
    .encode_wire()
    .unwrap()
}

fn signer_seed(public: &FixedBytes<48>) -> u64 {
    (1..=16)
        .find(|seed| &bls_signer(*seed).1 == public)
        .expect("a test signer")
}

fn record(key: &SigningKey, generation: u64) -> CommandKeyRecord {
    CommandKeyRecord {
        public_key: key.public_key(),
        generation,
        changed_at: 0,
    }
}

fn refusal(result: Result<AuthenticatedNativeTx, ExecutionError>) -> String {
    match result {
        Ok(_) => panic!("the request authenticated"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn an_enrolled_signers_command_needs_both_halves_under_its_current_key() {
    let enrolled = SigningKey::from_seed(&[21; 32]);
    let other = SigningKey::from_seed(&[22; 32]);
    let lookup =
        |signer: &[u8; 48]| Ok((signer == &bls_signer(5).1.0).then(|| record(&enrolled, 2)));
    let command = native(5, 0);
    let accepted = authenticate_native_tx(
        &config(GENESIS),
        &hybrid(command.clone(), GENESIS, 2, &enrolled),
        lookup,
    )
    .unwrap();
    assert_eq!(accepted.native_tx.tx_id(), command.tx_id());
    assert_eq!(accepted.command_key, Some(binding(&record(&enrolled, 2))));

    // The BLS half alone, stripped from a hybrid command, is refused.
    let stripped = stripped(&hybrid(command.clone(), GENESIS, 2, &enrolled));
    assert!(
        refusal(authenticate_native_tx(&config(GENESIS), &stripped, lookup))
            .contains("must use a hybrid command signature")
    );
    // A command signed for another deployment does not verify here.
    assert!(
        refusal(authenticate_native_tx(
            &config([5; 32]),
            &hybrid(command.clone(), GENESIS, 2, &enrolled),
            lookup,
        ))
        .contains("hybrid signature")
    );
    // Another key's signature, or the enrolled key's at an older generation.
    assert!(
        refusal(authenticate_native_tx(
            &config(GENESIS),
            &hybrid(command.clone(), GENESIS, 2, &other),
            lookup,
        ))
        .contains("hybrid signature")
    );
    assert!(
        refusal(authenticate_native_tx(
            &config(GENESIS),
            &hybrid(command.clone(), GENESIS, 1, &enrolled),
            lookup,
        ))
        .contains("generation changed")
    );
    // The ML-DSA half covers the sequence: it does not carry over to a
    // command with another one.
    let mut wire = hybrid(command, GENESIS, 2, &enrolled);
    let replayed = native(5, 1).encode_wire();
    let offset = wire.len() - replayed.len();
    wire.truncate(offset);
    wire.extend_from_slice(&replayed);
    assert!(
        refusal(authenticate_native_tx(&config(GENESIS), &wire, lookup))
            .contains("hybrid signature")
    );
}

#[test]
fn a_hybrid_command_is_refused_from_a_signer_that_is_not_enrolled() {
    let key = SigningKey::from_seed(&[23; 32]);
    let lookup = |_: &[u8; 48]| Ok(None);
    assert!(
        refusal(authenticate_native_tx(
            &config(GENESIS),
            &hybrid(native(6, 0), GENESIS, 1, &key),
            lookup,
        ))
        .contains("not enrolled")
    );
    // Its BLS half is an ordinary request of an unenrolled signer.
    authenticate_native_tx(&config(GENESIS), &native(6, 0).encode_wire(), lookup).unwrap();
}

#[test]
fn another_signers_enrolled_key_does_not_authenticate_a_command() {
    let first = SigningKey::from_seed(&[24; 32]);
    let second = SigningKey::from_seed(&[25; 32]);
    let lookup = |signer: &[u8; 48]| {
        Ok(Some(if signer == &bls_signer(7).1.0 {
            record(&first, 1)
        } else {
            record(&second, 1)
        }))
    };
    // Signer 8's command co-signed by signer 7's enrolled key.
    assert!(
        refusal(authenticate_native_tx(
            &config(GENESIS),
            &hybrid(native(8, 0), GENESIS, 1, &first),
            lookup,
        ))
        .contains("hybrid signature")
    );
}

fn stripped(hybrid: &[u8]) -> Vec<u8> {
    HybridNativeTx::decode_wire(hybrid)
        .unwrap()
        .into_native()
        .encode_wire()
}

#[test]
fn a_stripped_bls_half_is_no_request_in_a_deployment_that_shares_the_chain_id() {
    let enrolled = SigningKey::from_seed(&[26; 32]);
    let command = hybrid(native(9, 0), GENESIS, 1, &enrolled);
    // Another deployment with the same chain ID, where the signer is not
    // enrolled and its sequence matches: the BLS half covers the genesis, so
    // it does not verify as the signer's BLS-only request.
    let unenrolled = |_: &[u8; 48]| Ok(None);
    for genesis in [GENESIS, [6; 32]] {
        assert!(matches!(
            authenticate_native_tx(&config(genesis), &stripped(&command), unenrolled),
            Err(ExecutionError::BlsVerification(_))
        ));
    }
    // The signer's own BLS-only request still authenticates there.
    authenticate_native_tx(&config([6; 32]), &native(9, 0).encode_wire(), unenrolled).unwrap();
}
