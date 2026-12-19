//! FIPS 204 ML-DSA-65 with fixed-width raw keys and signatures.

pub use ml_dsa::signature::rand_core::TryCryptoRng;
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa65, Signature, Verifier, VerifyingKey};

/// Byte length of a raw ML-DSA-65 verification key.
pub const PUBLIC_KEY_BYTES: usize = 1952;
/// Byte length of a raw ML-DSA-65 signature.
pub const SIGNATURE_BYTES: usize = 3309;

/// A private signing key derived from a seed kept in the caller's key store.
pub struct SigningKey(ml_dsa::SigningKey<MlDsa65>);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

/// Errors from constructing or checking ML-DSA-65 signatures.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    /// Signing could not obtain fresh randomness.
    #[error("ML-DSA-65 signing failed")]
    Signing,
    /// The signature is malformed or does not authenticate the message.
    #[error("invalid ML-DSA-65 signature")]
    Invalid,
}

impl SigningKey {
    /// Derive a key from a dedicated, uniformly random ML-DSA seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ml_dsa::SigningKey::from_seed(seed.into()))
    }

    /// Return the raw verification key.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.0.verifying_key().encode().into()
    }

    /// Sign a message using randomized pure ML-DSA with an empty FIPS context.
    /// Callers must domain-separate their protocol messages.
    pub fn sign(
        &self,
        message: &[u8],
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<[u8; SIGNATURE_BYTES], SignatureError> {
        self.0
            .expanded_key()
            .sign_randomized(message, &[], rng)
            .map(|signature| signature.encode().into())
            .map_err(|_| SignatureError::Signing)
    }
}

/// Verify against the expected raw public key supplied by the caller.
pub fn verify(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Result<(), SignatureError> {
    let encoded: &EncodedVerifyingKey<MlDsa65> = public_key.into();
    let signature = Signature::<MlDsa65>::try_from(signature.as_slice())
        .map_err(|_| SignatureError::Invalid)?;
    VerifyingKey::decode(encoded)
        .verify(message, &signature)
        .map_err(|_| SignatureError::Invalid)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
    };
    use ml_dsa::Signer;

    #[test]
    fn raw_keys_and_signatures_interoperate_with_aws_lc() {
        let seed = [42; 32];
        let message = b"vera interoperability fixture";
        let rust = SigningKey::from_seed(&seed);
        let aws = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        assert_eq!(&rust.public_key(), aws.public_key().as_ref());
        let signature: [u8; SIGNATURE_BYTES] = rust.0.try_sign(message).unwrap().encode().into();
        UnparsedPublicKey::new(&ML_DSA_65, aws.public_key().as_ref())
            .verify(message, &signature)
            .unwrap();
        let mut signature = [0; SIGNATURE_BYTES];
        assert_eq!(aws.sign(message, &mut signature).unwrap(), SIGNATURE_BYTES);
        verify(&rust.public_key(), message, &signature).unwrap();
        assert_eq!(
            verify(&rust.public_key(), b"changed", &signature),
            Err(SignatureError::Invalid)
        );
        signature[0] ^= 1;
        assert_eq!(
            verify(&rust.public_key(), message, &signature),
            Err(SignatureError::Invalid)
        );
    }
}
