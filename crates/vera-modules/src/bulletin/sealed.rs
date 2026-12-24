//! Wire format for client-encrypted bulletin posts.

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

use super::MAX_POST_PAYLOAD_BYTES;

const FAMILY: &[u8; 3] = b"VSB";
/// Envelope format version, the fourth byte of the wire prefix `VSB2`.
///
/// Version 2 added the content-key commitment to the header. An envelope of
/// any other version is refused with [`EnvelopeError::UnsupportedVersion`].
pub const FORMAT_VERSION: u8 = b'2';
const FORMAT: &[u8; 4] = &[FAMILY[0], FAMILY[1], FAMILY[2], FORMAT_VERSION];
/// Maximum recipient key wraps in one envelope.
pub const MAX_RECIPIENTS: usize = 16;
const KEY_COMMITMENT_DOMAIN: &[u8] = b"vera/bulletin/sealed/v2/key-commitment\0";

/// Whether a payload carries a sealed envelope prefix of any version, so an
/// envelope of an earlier or later version is not stored as an ordinary post.
pub(super) fn has_format_prefix(payload: &[u8]) -> bool {
    payload.len() >= FORMAT.len()
        && payload.starts_with(FAMILY)
        && payload[FAMILY.len()].is_ascii_digit()
}

/// Commitment to a post's content key: SHA-256 over a domain string and the
/// 32-byte key. A recipient whose unwrapped key does not match the header's
/// commitment refuses the post, so every recipient that opens a post opens
/// it under the same key and reads the same body.
#[must_use]
pub fn key_commitment(content_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(KEY_COMMITMENT_DOMAIN);
    hasher.update(content_key);
    hasher.finalize().into()
}

/// The certified transport device and encryption-key version selected by the publisher.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct Recipient {
    /// The admitted transport public key.
    pub device: [u8; 32],
    /// The current admission of that transport key.
    pub admission: u64,
    /// The namespace encryption key generation.
    pub key_epoch: u64,
    /// SHA-256 of the registered protocol public key.
    pub key_digest: [u8; 32],
}

/// Inputs authenticated by the encrypted body and every recipient wrap.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Header {
    /// The deployment's native command domain.
    pub deployment_id: u64,
    /// The deployment's authenticated genesis identifier.
    pub genesis_id: [u8; 32],
    /// The canonical stored namespace identifier.
    pub namespace: String,
    /// The canonical DID of the authorizing publisher.
    pub publisher: String,
    /// A random identifier generated before deriving the final post ID.
    pub envelope_id: [u8; 32],
    /// The content AEAD nonce.
    pub nonce: [u8; 12],
    /// [`key_commitment`] of the content key. Sealing sets it.
    pub key_commitment: [u8; 32],
    /// Recipient bindings sorted by transport public key.
    pub recipients: Vec<Recipient>,
}

/// One HPKE base-mode encapsulation and wrapped 32-byte content key.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct KeyWrap {
    /// The HPKE encapsulation for this recipient.
    pub encapsulated: [u8; 1120],
    /// The encrypted content key including its authentication tag.
    pub ciphertext: [u8; 48],
}

/// The current registered encryption key of a device in this namespace.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct RegisteredKey {
    /// The certified binding.
    pub recipient: Recipient,
    /// The encoded X-Wing public key.
    pub public_key: [u8; 1216],
    /// Whether the namespace owner withdrew this binding.
    pub revoked: bool,
}

/// Ciphertext and its key wraps in the same order as the recipient list.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SealedPost {
    /// Metadata authenticated by the content key and all wraps.
    pub header: Header,
    /// One wrap per header recipient.
    pub wraps: Vec<KeyWrap>,
    /// The encrypted body including its authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Structural errors in a sealed bulletin payload.
#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    /// The envelope is malformed or noncanonical.
    #[error("invalid encrypted bulletin envelope")]
    Invalid,
    /// The complete envelope is larger than a bulletin payload.
    #[error("encrypted bulletin envelope exceeds {MAX_POST_PAYLOAD_BYTES} bytes")]
    TooLarge,
    /// The envelope names a format version this build does not read.
    #[error(
        "unsupported encrypted bulletin envelope version {}; this build reads {}",
        char::from(*found),
        char::from(FORMAT_VERSION)
    )]
    UnsupportedVersion {
        /// The version byte the envelope carries.
        found: u8,
    },
}

impl Header {
    /// The wire version also selects the body and wrapping suites.
    pub fn authenticated_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        self.validate()?;
        let mut bytes = FORMAT.to_vec();
        self.serialize(&mut bytes)
            .map_err(|_| EnvelopeError::Invalid)?;
        Ok(bytes)
    }

    fn validate(&self) -> Result<(), EnvelopeError> {
        if self.genesis_id == [0; 32]
            || self.namespace.is_empty()
            || self.namespace.len() > super::MAX_NAMESPACE_ID_BYTES
            || self.publisher.is_empty()
            || self.publisher.len() > super::MAX_COLLABORATOR_DID_BYTES
            || self.envelope_id == [0; 32]
            || self.key_commitment == [0; 32]
            || !(1..=MAX_RECIPIENTS).contains(&self.recipients.len())
            || self.recipients.iter().any(|recipient| {
                recipient.device == [0; 32]
                    || recipient.key_epoch == 0
                    || recipient.key_digest == [0; 32]
            })
            || self
                .recipients
                .windows(2)
                .any(|pair| pair[0].device >= pair[1].device)
        {
            return Err(EnvelopeError::Invalid);
        }
        Ok(())
    }
}

impl SealedPost {
    /// Decode exactly one canonical, bounded envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_POST_PAYLOAD_BYTES {
            return Err(EnvelopeError::TooLarge);
        }
        if has_format_prefix(bytes) && bytes[FAMILY.len()] != FORMAT_VERSION {
            return Err(EnvelopeError::UnsupportedVersion {
                found: bytes[FAMILY.len()],
            });
        }
        let body = bytes.strip_prefix(FORMAT).ok_or(EnvelopeError::Invalid)?;
        let post = Self::try_from_slice(body).map_err(|_| EnvelopeError::Invalid)?;
        post.validate()?;
        Ok(post)
    }

    /// Encode the envelope for submission to the bulletin.
    pub fn encode(&self) -> Result<Vec<u8>, EnvelopeError> {
        self.validate()?;
        let mut bytes = FORMAT.to_vec();
        self.serialize(&mut bytes)
            .map_err(|_| EnvelopeError::Invalid)?;
        if bytes.len() > MAX_POST_PAYLOAD_BYTES {
            return Err(EnvelopeError::TooLarge);
        }
        Ok(bytes)
    }

    /// Check the canonical recipient order and the complete encoded size.
    pub fn validate(&self) -> Result<(), EnvelopeError> {
        let header_len = self.header.authenticated_bytes()?.len();
        if self.wraps.len() != self.header.recipients.len() || self.ciphertext.len() <= 16 {
            return Err(EnvelopeError::Invalid);
        }
        let overhead = header_len + 8 + self.wraps.len() * (1120 + 48);
        if self.ciphertext.len() > MAX_POST_PAYLOAD_BYTES - overhead {
            return Err(EnvelopeError::TooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "sealed_tests.rs"]
mod tests;
