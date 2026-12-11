//! A device's proof that it accepts a sealed reader key.
//!
//! The namespace owner registers a device's X-Wing reader key with
//! `setSealedReader`. The device signs the registration with its Ed25519
//! device key, the key the device set names, so the owner cannot bind a
//! device to a reader key the device never accepted, such as one the owner
//! holds itself.

use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use super::keys;

const DOMAIN: &[u8] = b"vera/bulletin/sealed/v2/reader-possession\0";
/// Byte length of a reader possession proof: one Ed25519 signature.
pub const READER_POSSESSION_BYTES: usize = 64;

/// What a device signs to accept a reader key in one namespace.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ReaderPossessionScope {
    /// Identifier of the deployment's genesis record.
    pub genesis_id: [u8; 32],
    /// The canonical stored namespace identifier.
    pub namespace: String,
    /// The device's Ed25519 key, as the device set lists it.
    pub device: [u8; 32],
    /// The device's current admission.
    pub admission: u64,
    /// SHA-256 of the registered X-Wing public key.
    pub key_digest: [u8; 32],
}

/// A reader possession proof that cannot be made or does not verify.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReaderPossessionError {
    /// The proof is not a 64-byte Ed25519 signature.
    #[error("reader possession proof must be {READER_POSSESSION_BYTES} bytes, not {0}")]
    Length(usize),
    /// The listed device is not a valid Ed25519 key.
    #[error("reader device is not an Ed25519 key")]
    Device,
    /// The signing key is not the listed device's key.
    #[error("reader possession signing key is not the device's key")]
    SigningKey,
    /// The signature does not verify under the device's key for this
    /// genesis, namespace, admission and reader key.
    #[error("reader possession proof does not verify")]
    Signature,
}

impl ReaderPossessionScope {
    /// The scope for `public_key`, with the namespace in its canonical form.
    #[must_use]
    pub fn new(
        genesis_id: [u8; 32],
        namespace: &str,
        device: [u8; 32],
        admission: u64,
        public_key: &[u8; 1216],
    ) -> Self {
        Self {
            genesis_id,
            namespace: keys::namespace_id(namespace),
            device,
            admission,
            key_digest: Sha256::digest(public_key).into(),
        }
    }

    /// The signed bytes: a domain string, then the Borsh encoding of the scope.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        self.serialize(&mut bytes)
            .expect("writing to a vector does not fail");
        bytes
    }

    /// Sign with the device's own Ed25519 key.
    pub fn sign(
        &self,
        device: &SigningKey,
    ) -> Result<[u8; READER_POSSESSION_BYTES], ReaderPossessionError> {
        if device.verifying_key().to_bytes() != self.device {
            return Err(ReaderPossessionError::SigningKey);
        }
        Ok(device.sign(&self.message()).to_bytes())
    }

    /// Verify a proof under the device's key.
    pub fn verify(&self, proof: &[u8]) -> Result<(), ReaderPossessionError> {
        let proof: &[u8; READER_POSSESSION_BYTES] = proof
            .try_into()
            .map_err(|_| ReaderPossessionError::Length(proof.len()))?;
        let device =
            VerifyingKey::from_bytes(&self.device).map_err(|_| ReaderPossessionError::Device)?;
        device
            .verify_strict(&self.message(), &Signature::from_bytes(proof))
            .map_err(|_| ReaderPossessionError::Signature)
    }
}

#[cfg(test)]
#[path = "reader_possession_tests.rs"]
mod tests;
