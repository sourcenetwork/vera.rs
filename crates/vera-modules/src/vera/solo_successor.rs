//! Device-bound proof of possession for a solo validator successor.
//!
//! A single-validator deployment moves its only vote to another of the
//! account's devices at an epoch boundary. The device generates its keys
//! itself and proves possession of each; the operator policy approves the
//! nomination with `StageSoloSuccessor`, and the deployment publishes the
//! successor committee at the boundary (`mldsa65::solo`). The device's
//! Ed25519 key, the one the device list names, becomes the consensus
//! identity: no key leaves the device that made it.

use std::num::NonZeroU64;

use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, VerifyingKey};
use vera_crypto::mldsa65::{self, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SigningKey, TryCryptoRng};

use super::devices::DeviceTransportKey;

const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"vera/solo-validator-successor-possession/v1\0";
const ED25519_SIGNATURE_BYTES: usize = 64;
const BINDING_BYTES: usize = 4 * 32 + 4 * 8 + 2 * PUBLIC_KEY_BYTES;
pub(super) const STAGED_PREFIX: &[u8] = b"solo-successor/staged/v1/";

/// Epochs between the epoch a nomination is staged in and the first epoch
/// it may name: the roster of epoch `E` is frozen at the last block of epoch
/// `E - 3`, and a nomination replaces the rosters from `E` on.
pub const SOLO_SUCCESSOR_LEAD: u64 = 3;

/// Consensus context for a block executed under an authenticated solo ML-DSA committee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoloSuccessorContext {
    /// Genesis-configured block count per epoch.
    pub blocks_per_epoch: NonZeroU64,
    /// Holder term established by the block being executed.
    pub holder_term: u64,
    /// Sole validator identity in the authenticated current ML-DSA committee.
    pub outgoing_identity: [u8; 32],
}

/// Native record key for the operator-approved nomination for an epoch.
#[must_use]
pub fn staged_solo_successor_key(epoch: u64) -> Vec<u8> {
    [STAGED_PREFIX, &epoch.to_be_bytes()].concat()
}

/// Deployment, nomination and epoch selected by the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SoloSuccessorScope {
    /// Genesis block identifier of the deployment.
    pub genesis_id: [u8; 32],
    /// Sequence of the operator request that will authorize the successor.
    pub operator_sequence: u64,
    /// Ed25519 identity of the nominated device in the device set.
    pub nominated_device: [u8; 32],
    /// Admission under which that device holds its current transport credential.
    pub admission: u64,
    /// Term of the current holder authorizing the successor.
    pub holder_term: u64,
    /// First epoch to use the new consensus identity and keys.
    pub successor_epoch: u64,
    /// Ed25519 consensus identity of the outgoing voter.
    pub outgoing_identity: [u8; 32],
}

/// Public keys that the destination will use in the successor epoch.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SoloSuccessorBinding {
    /// Nomination and deployment this binding authorizes.
    pub scope: SoloSuccessorScope,
    /// New Ed25519 consensus and discovery identity: the nominated device's
    /// own key, so the device keeps one network identity in every role.
    pub destination_identity: [u8; 32],
    /// Raw FIPS 204 ML-DSA-65 voter verification key.
    pub voter_key: [u8; PUBLIC_KEY_BYTES],
    /// Raw FIPS 204 ML-DSA-65 validator transport verification key.
    pub transport_key: [u8; PUBLIC_KEY_BYTES],
}

/// Public nomination and proofs made by the destination's local keys.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SoloSuccessor {
    version: u8,
    /// Exact public successor binding covered by every proof.
    pub binding: SoloSuccessorBinding,
    destination_proof: [u8; ED25519_SIGNATURE_BYTES],
    voter_proof: [u8; SIGNATURE_BYTES],
    transport_proof: [u8; SIGNATURE_BYTES],
    device_proof: [u8; SIGNATURE_BYTES],
}

/// Failure to decode, sign, or verify a successor nomination.
#[derive(Debug, thiserror::Error)]
pub enum SoloSuccessorError {
    /// Input has an unexpected length or cannot be decoded.
    #[error("invalid solo successor encoding")]
    Encoding,
    /// Input uses an unsupported format version.
    #[error("unsupported solo successor version {0}")]
    Version(u8),
    /// The binding differs from the independently established nomination.
    #[error("solo successor scope differs from the expected nomination")]
    Scope,
    /// The deployment, identities or purpose-specific keys are invalid.
    #[error("invalid solo successor binding")]
    Binding,
    /// The trusted device credential does not match the deployment and admission.
    #[error("solo successor device credential differs from its admission")]
    DeviceCredential,
    /// The destination did not authenticate the new Ed25519 identity.
    #[error("invalid solo successor Ed25519 identity proof")]
    DestinationProof,
    /// The voter key could not sign or verify its purpose-specific proof.
    #[error("solo successor voter proof failed")]
    VoterProof(#[source] mldsa65::SignatureError),
    /// The validator transport key could not sign or verify its proof.
    #[error("solo successor validator transport proof failed")]
    TransportProof(#[source] mldsa65::SignatureError),
    /// The certified device transport key could not sign or verify its proof.
    #[error("solo successor certified device transport proof failed")]
    DeviceProof(#[source] mldsa65::SignatureError),
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum Proof {
    Destination = 0,
    Voter = 1,
    Transport = 2,
    Device = 3,
}

impl SoloSuccessor {
    /// Exact byte length of the version 1 wire format.
    pub const ENCODED_BYTES: usize =
        1 + BINDING_BYTES + ED25519_SIGNATURE_BYTES + 3 * SIGNATURE_BYTES;

    /// Sign the nomination with the three proposed keys and the device's
    /// current certified transport key.
    pub fn sign(
        scope: SoloSuccessorScope,
        destination: &ed25519_dalek::SigningKey,
        voter: &SigningKey,
        transport: &SigningKey,
        device_transport: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<Self, SoloSuccessorError> {
        let binding = SoloSuccessorBinding {
            scope,
            destination_identity: destination.verifying_key().to_bytes(),
            voter_key: voter.public_key(),
            transport_key: transport.public_key(),
        };
        let device_key = device_transport.public_key();
        binding.validate(&device_key)?;
        let message = |proof| binding.message(proof, &device_key);
        let destination_proof = destination.sign(&message(Proof::Destination)).to_bytes();
        let voter_proof = voter
            .sign(&message(Proof::Voter), rng)
            .map_err(SoloSuccessorError::VoterProof)?;
        let transport_proof = transport
            .sign(&message(Proof::Transport), rng)
            .map_err(SoloSuccessorError::TransportProof)?;
        let device_proof = device_transport
            .sign(&message(Proof::Device), rng)
            .map_err(SoloSuccessorError::DeviceProof)?;
        Ok(Self {
            version: VERSION,
            binding,
            destination_proof,
            voter_proof,
            transport_proof,
            device_proof,
        })
    }

    /// Encode the fixed-width versioned nomination.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("fixed solo successor fields always encode")
    }

    /// Decode a nomination before verifying it against trusted context.
    pub fn decode(bytes: &[u8]) -> Result<Self, SoloSuccessorError> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(SoloSuccessorError::Encoding);
        }
        let decoded: Self = borsh::from_slice(bytes).map_err(|_| SoloSuccessorError::Encoding)?;
        decoded.check_version()?;
        Ok(decoded)
    }

    /// Verify all four proofs against the expected nomination and device credential.
    ///
    /// Obtain `expected` from the operator request and authenticated predecessor
    /// state. Look up `device_transport` by `expected.nominated_device` in that
    /// same state, under the device's current admission.
    pub fn verify(
        &self,
        expected: &SoloSuccessorScope,
        device_transport: &DeviceTransportKey,
    ) -> Result<(), SoloSuccessorError> {
        self.check_version()?;
        if &self.binding.scope != expected {
            return Err(SoloSuccessorError::Scope);
        }
        if device_transport.genesis_id != expected.genesis_id
            || device_transport.admission != expected.admission
            || device_transport.public_key == [0; PUBLIC_KEY_BYTES]
        {
            return Err(SoloSuccessorError::DeviceCredential);
        }
        let device_key = &device_transport.public_key;
        let destination_key = self.binding.validate(device_key)?;
        let message = |proof| self.binding.message(proof, device_key);
        destination_key
            .verify_strict(
                &message(Proof::Destination),
                &Ed25519Signature::from_bytes(&self.destination_proof),
            )
            .map_err(|_| SoloSuccessorError::DestinationProof)?;
        mldsa65::verify(
            &self.binding.voter_key,
            &message(Proof::Voter),
            &self.voter_proof,
        )
        .map_err(SoloSuccessorError::VoterProof)?;
        mldsa65::verify(
            &self.binding.transport_key,
            &message(Proof::Transport),
            &self.transport_proof,
        )
        .map_err(SoloSuccessorError::TransportProof)?;
        mldsa65::verify(device_key, &message(Proof::Device), &self.device_proof)
            .map_err(SoloSuccessorError::DeviceProof)
    }

    const fn check_version(&self) -> Result<(), SoloSuccessorError> {
        if self.version != VERSION {
            return Err(SoloSuccessorError::Version(self.version));
        }
        Ok(())
    }
}

impl SoloSuccessorBinding {
    fn validate(
        &self,
        device_transport: &[u8; PUBLIC_KEY_BYTES],
    ) -> Result<VerifyingKey, SoloSuccessorError> {
        let scope = &self.scope;
        let destination =
            verifying_identity(&self.destination_identity).ok_or(SoloSuccessorError::Binding)?;
        if scope.genesis_id == [0; 32]
            || scope.successor_epoch == 0
            || scope.outgoing_identity == self.destination_identity
            || scope.nominated_device != self.destination_identity
            || verifying_identity(&scope.nominated_device).is_none()
            || verifying_identity(&scope.outgoing_identity).is_none()
            || self.voter_key == [0; PUBLIC_KEY_BYTES]
            || self.transport_key == [0; PUBLIC_KEY_BYTES]
            || self.voter_key == self.transport_key
            || &self.voter_key == device_transport
            || &self.transport_key == device_transport
        {
            return Err(SoloSuccessorError::Binding);
        }
        Ok(destination)
    }

    fn message(&self, proof: Proof, device_transport: &[u8; PUBLIC_KEY_BYTES]) -> Vec<u8> {
        let mut message = Vec::with_capacity(DOMAIN.len() + 2 + BINDING_BYTES + PUBLIC_KEY_BYTES);
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&[VERSION, proof as u8]);
        self.serialize(&mut message)
            .expect("fixed solo successor binding always encodes");
        message.extend_from_slice(device_transport);
        message
    }
}

fn verifying_identity(bytes: &[u8; 32]) -> Option<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).ok()?;
    (!key.is_weak() && key.to_edwards().compress().as_bytes() == bytes).then_some(key)
}

pub(super) mod encoded {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize as _, Deserializer, Serializer, de, ser};

    use super::SoloSuccessor;

    const TEXT_BYTES: usize = 4 * SoloSuccessor::ENCODED_BYTES.div_ceil(3);

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if bytes.len() != SoloSuccessor::ENCODED_BYTES {
            return Err(ser::Error::custom("invalid solo successor length"));
        }
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() != TEXT_BYTES {
            return Err(de::Error::custom("invalid solo successor base64 length"));
        }
        let bytes = STANDARD.decode(&text).map_err(de::Error::custom)?;
        if bytes.len() != SoloSuccessor::ENCODED_BYTES || STANDARD.encode(&bytes) != text {
            return Err(de::Error::custom("invalid solo successor base64 encoding"));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
#[path = "solo_successor_tests.rs"]
mod tests;
