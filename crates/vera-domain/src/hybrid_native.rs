//! Dual-signature native envelope for pre-enrolled ML-DSA command keys.

use mldsa65::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SignatureError, SigningKey, TryCryptoRng};
use vera_crypto::{bls, mldsa65};

use crate::{MAX_TX_BYTES, NativeTx, NativeTxDecodeError};

const DOMAIN: &[u8] = b"vera/native-command-hybrid/v1\0";
/// Wire discriminator for a BLS request with an ML-DSA-65 co-signature.
pub const HYBRID_NATIVE_TX_TYPE: u8 = 0x46;

/// One native command with two signatures and one sequence number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridNativeTx {
    native: NativeTx,
    generation: u64,
    signature: Box<[u8; SIGNATURE_BYTES]>,
}

/// The authenticated deployment and enrolled key generation for a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridSigningContext {
    /// Identifier of the deployment's genesis record.
    pub genesis_id: [u8; 32],
    /// Current certified ML-DSA-65 key generation.
    pub generation: u64,
}

/// Failures while encoding or authenticating a hybrid request.
#[derive(Debug, thiserror::Error)]
pub enum HybridNativeError {
    /// The outer tag or length is invalid.
    #[error("invalid hybrid native envelope")]
    Envelope,
    /// No authenticated genesis identifier was supplied.
    #[error("hybrid native request requires a genesis identifier")]
    Genesis,
    /// A hybrid signature did not name a valid key generation.
    #[error("hybrid native request requires a nonzero key generation")]
    Generation,
    /// The inner native request did not decode.
    #[error(transparent)]
    Native(#[from] NativeTxDecodeError),
    /// The BLS signature failed verification.
    #[error(transparent)]
    Bls(#[from] bls::BlsError),
    /// The post-quantum signature failed.
    #[error(transparent)]
    PostQuantum(#[from] SignatureError),
}

impl HybridNativeTx {
    /// Add a signature that binds the exact native signing data to this genesis.
    pub fn sign(
        native: NativeTx,
        context: &HybridSigningContext,
        key: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<Self, HybridNativeError> {
        let signature = key.sign(
            &message(
                &native.signing_data(),
                &context.genesis_id,
                context.generation,
            )?,
            rng,
        )?;
        Ok(Self {
            native,
            generation: context.generation,
            signature: Box::new(signature),
        })
    }

    /// Encode the fixed signature followed by the canonical BLS envelope.
    pub fn encode_wire(&self) -> Result<Vec<u8>, HybridNativeError> {
        let wire = self.native.encode_wire();
        let len = 1 + 8 + SIGNATURE_BYTES + wire.len();
        if len > MAX_TX_BYTES {
            return Err(HybridNativeError::Envelope);
        }
        let mut encoded = Vec::with_capacity(len);
        encoded.push(HYBRID_NATIVE_TX_TYPE);
        encoded.extend_from_slice(&self.generation.to_be_bytes());
        encoded.extend_from_slice(self.signature.as_slice());
        encoded.extend_from_slice(&wire);
        Ok(encoded)
    }

    /// Decode exactly one bounded hybrid request.
    pub fn decode_wire(wire: &[u8]) -> Result<Self, HybridNativeError> {
        if wire.len() > MAX_TX_BYTES || wire.first() != Some(&HYBRID_NATIVE_TX_TYPE) {
            return Err(HybridNativeError::Envelope);
        }
        let (generation, body) = wire[1..]
            .split_first_chunk::<8>()
            .ok_or(HybridNativeError::Envelope)?;
        let generation = u64::from_be_bytes(*generation);
        if generation == 0 {
            return Err(HybridNativeError::Generation);
        }
        let (signature, native) = body
            .split_first_chunk::<SIGNATURE_BYTES>()
            .ok_or(HybridNativeError::Envelope)?;
        Ok(Self {
            native: NativeTx::decode_wire(native)?,
            generation,
            signature: Box::new(*signature),
        })
    }

    /// Access the native command and its unchanged receipt identifier.
    pub const fn native(&self) -> &NativeTx {
        &self.native
    }

    /// Key generation covered by the ML-DSA signature.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Extract the native command for execution or receipt indexing.
    pub fn into_native(self) -> NativeTx {
        self.native
    }

    /// Verify both signatures. The caller obtains the expected signing key from
    /// an authenticated binding for the native signer.
    pub fn verify(
        &self,
        genesis_id: &[u8; 32],
        public_key: &[u8; PUBLIC_KEY_BYTES],
    ) -> Result<String, HybridNativeError> {
        let signing_data = self.native.signing_data();
        let did = bls::verify_and_identify(
            self.native.bls_pubkey.as_slice(),
            &signing_data,
            self.native.signature.as_slice(),
        )?;
        mldsa65::verify(
            public_key,
            &message(&signing_data, genesis_id, self.generation)?,
            &self.signature,
        )?;
        Ok(did)
    }
}

fn message(
    signing_data: &[u8],
    genesis_id: &[u8; 32],
    generation: u64,
) -> Result<Vec<u8>, HybridNativeError> {
    if genesis_id == &[0; 32] {
        return Err(HybridNativeError::Genesis);
    }
    if generation == 0 {
        return Err(HybridNativeError::Generation);
    }
    let mut bytes = Vec::with_capacity(DOMAIN.len() + genesis_id.len() + 8 + signing_data.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(genesis_id);
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(signing_data);
    Ok(bytes)
}

#[cfg(test)]
#[path = "hybrid_native_tests.rs"]
mod tests;
