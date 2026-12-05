//! Client-side encryption and decryption of bulletin payloads.

use alloy_sol_types::SolCall;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hpke::aead::ChaCha20Poly1305 as HpkeAead;
use hpke::kdf::HkdfSha256;
use hpke::kem::{Kem, XWingRejectNonContrib as XWing};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use rand::RngCore;
use rand10::SeedableRng;
use sha2::{Digest, Sha256};
use vera_domain::{ConsensusPublicKey, FinalityTrust};
use vera_modules::bulletin::MAX_POST_PAYLOAD_BYTES;
pub use vera_modules::bulletin::sealed::RegisteredKey;
use vera_modules::bulletin::sealed::{EnvelopeError, KeyWrap, MAX_RECIPIENTS};
pub use vera_modules::bulletin::sealed::{Header, Recipient, SealedPost};
use vera_modules::bulletin::{abi::IBulletin, keys};
use zeroize::Zeroizing;

const WRAP_DOMAIN: &[u8] = b"vera/bulletin/sealed/v1/wrap";

/// Caller-trusted identity of the destination and the authorizing publisher.
#[derive(Debug)]
pub struct Publication<'a> {
    /// Deployment ID used for native request signing.
    pub deployment_id: u64,
    /// Genesis identifier obtained from authenticated deployment configuration.
    pub genesis_id: [u8; 32],
    /// Destination namespace, with or without the bulletin prefix.
    pub namespace: &'a str,
    /// Canonical DID that will submit the publication.
    pub publisher: &'a str,
}

impl crate::VeraClient {
    /// Read the recipient key from certified storage. Publication separately checks current eligibility.
    pub async fn read_sealed_bulletin_reader(
        &self,
        namespace: &str,
        device: &[u8; 32],
        minimum: u64,
        trusted: &ConsensusPublicKey,
    ) -> Result<super::BulletinRecord<RegisteredKey>, crate::ClientError> {
        self.read_sealed_bulletin_reader_with_trust(
            namespace,
            device,
            minimum,
            &self.established(trusted),
        )
        .await
    }

    /// Read a certified sealed-bulletin recipient key under deployment trust.
    pub async fn read_sealed_bulletin_reader_with_trust(
        &self,
        namespace: &str,
        device: &[u8; 32],
        minimum: u64,
        trusted: &(impl FinalityTrust + Sync),
    ) -> Result<super::BulletinRecord<RegisteredKey>, crate::ClientError> {
        let namespace = super::namespace_id(namespace)?;
        self.bulletin_record(
            keys::sealed_reader_key(&namespace, device),
            minimum,
            trusted,
            |record: &RegisteredKey| {
                record.recipient.device == *device
                    && record.recipient.key_digest
                        == <[u8; 32]>::from(Sha256::digest(record.public_key))
            },
        )
        .await
    }

    /// Resolve certified reader keys and seal a body for those exact bindings.
    ///
    /// The trust key must belong to the supplied deployment. Publication rechecks every binding
    /// against execution state. If a key changed, prepare a fresh envelope before retrying.
    pub async fn prepare_sealed_bulletin_post(
        &self,
        publication: Publication<'_>,
        devices: &[[u8; 32]],
        minimum: u64,
        trusted: &ConsensusPublicKey,
        plaintext: &[u8],
    ) -> Result<SealedPost, SealedPostError> {
        self.prepare_sealed_bulletin_post_with_trust(
            publication,
            devices,
            minimum,
            &self.established(trusted),
            plaintext,
        )
        .await
    }

    /// Seal a body for recipient bindings certified under deployment trust.
    /// The publication's deployment and genesis must match the supplied trust.
    pub async fn prepare_sealed_bulletin_post_with_trust(
        &self,
        publication: Publication<'_>,
        devices: &[[u8; 32]],
        minimum: u64,
        trusted: &(impl FinalityTrust + Sync),
        plaintext: &[u8],
    ) -> Result<SealedPost, SealedPostError> {
        if !(1..=MAX_RECIPIENTS).contains(&devices.len()) {
            return Err(SealedPostError::RecipientKeys);
        }
        let namespace = super::namespace_id(publication.namespace)?;
        let mut devices = devices.to_vec();
        devices.sort_unstable();
        if devices.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(SealedPostError::RecipientKeys);
        }
        let mut recipients = Vec::with_capacity(devices.len());
        for device in devices {
            let record = self
                .read_sealed_bulletin_reader_with_trust(&namespace, &device, minimum, trusted)
                .await?;
            recipients.push(
                record
                    .value
                    .filter(|key| !key.revoked)
                    .ok_or(SealedPostError::RecipientKeys)?,
            );
        }
        let header = Header {
            deployment_id: publication.deployment_id,
            genesis_id: publication.genesis_id,
            namespace,
            publisher: publication.publisher.into(),
            envelope_id: [0; 32],
            nonce: [0; 12],
            recipients: recipients.iter().map(|key| key.recipient.clone()).collect(),
        };
        seal(header, &recipients, plaintext)
    }

    /// Read a post and verify that it passed the sealed publication operation.
    pub async fn read_sealed_bulletin_post(
        &self,
        namespace: &str,
        id: &str,
        minimum: u64,
        trusted: &ConsensusPublicKey,
    ) -> Result<super::BulletinRecord<super::Post>, crate::ClientError> {
        self.read_sealed_bulletin_post_with_trust(
            namespace,
            id,
            minimum,
            &self.established(trusted),
        )
        .await
    }

    /// Authenticate the post and its sealed marker under the same deployment trust.
    pub async fn read_sealed_bulletin_post_with_trust(
        &self,
        namespace: &str,
        id: &str,
        minimum: u64,
        trusted: &(impl FinalityTrust + Sync),
    ) -> Result<super::BulletinRecord<super::Post>, crate::ClientError> {
        let post = self
            .read_bulletin_post_with_trust(namespace, id, minimum, trusted)
            .await?;
        if let Some(record) = &post.value {
            let marker = self
                .bulletin_record(
                    keys::sealed_post_key(&record.namespace, &record.id),
                    post.revision,
                    trusted,
                    |value: &u8| *value == 1,
                )
                .await?;
            if marker.value.is_none() {
                return Err(crate::ClientError::InvalidResponse(
                    "post was not published as sealed",
                ));
            }
        }
        Ok(post)
    }
}

/// Native bulletin calldata for enabling the sealed-reader policy.
pub fn encode_enable_namespace(namespace: &str) -> Vec<u8> {
    IBulletin::enableSealedNamespaceCall {
        namespace: namespace.into(),
    }
    .abi_encode()
}

/// Native bulletin calldata for registering or rotating a device key.
/// Pass no key to withdraw the device's encrypted reader permission.
pub fn encode_set_reader(
    namespace: &str,
    device: [u8; 32],
    public_key: Option<&[u8; 1216]>,
) -> Vec<u8> {
    IBulletin::setSealedReaderCall {
        namespace: namespace.into(),
        device: device.into(),
        publicKey: public_key.map_or_else(Vec::new, |key| key.to_vec()).into(),
    }
    .abi_encode()
}

/// Native bulletin calldata for publishing the authenticated ciphertext.
pub fn encode_publish(post: &SealedPost) -> Result<Vec<u8>, EnvelopeError> {
    Ok(IBulletin::publishSealedPostCall {
        namespace: post.header.namespace.clone(),
        payload: post.encode()?.into(),
    }
    .abi_encode())
}

/// Device-local key material. Persist the seed in the caller's key store.
pub struct DeviceEncryptionKey {
    private: <XWing as Kem>::PrivateKey,
    public: <XWing as Kem>::PublicKey,
}

impl std::fmt::Debug for DeviceEncryptionKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceEncryptionKey")
            .finish_non_exhaustive()
    }
}

/// Errors in local sealing or opening. Authentication failures expose no plaintext.
#[derive(Debug, thiserror::Error)]
pub enum SealedPostError {
    /// The certified reader lookup failed.
    #[error(transparent)]
    ReaderProof(#[from] crate::ClientError),
    /// The envelope is noncanonical or exceeds its size limit.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The OS could not provide fresh randomness.
    #[error("operating system randomness unavailable")]
    Entropy,
    /// The requested recipient or its public key differs from the binding.
    #[error("recipient keys do not match the envelope")]
    RecipientKeys,
    /// The supplied public key did not decode.
    #[error("invalid recipient encryption key")]
    PublicKey,
    /// One of the authenticated decryptions failed.
    #[error("encrypted bulletin authentication failed")]
    Authentication,
    /// The caller expected a different publication context.
    #[error("encrypted bulletin deployment, namespace, or publisher differs")]
    Context,
}

impl DeviceEncryptionKey {
    /// Derive a device key from a secret seed generated from OS randomness.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (private, public) = XWing::derive_keypair(seed);
        Self { private, public }
    }

    /// Serialize the public key for registration.
    pub fn public_key(&self) -> [u8; 1216] {
        self.public.to_bytes().into()
    }

    /// Open one post, using the deployment and identity from the verified bulletin read.
    pub fn open(
        &self,
        post: &SealedPost,
        recipient: &Recipient,
        deployment_id: u64,
        genesis_id: &[u8; 32],
        namespace: &str,
        publisher: &str,
    ) -> Result<Vec<u8>, SealedPostError> {
        let header = &post.header;
        if header.deployment_id != deployment_id
            || &header.genesis_id != genesis_id
            || header.namespace != namespace
            || header.publisher != publisher
        {
            return Err(SealedPostError::Context);
        }
        post.validate()?;
        if <[u8; 32]>::from(Sha256::digest(self.public_key())) != recipient.key_digest {
            return Err(SealedPostError::RecipientKeys);
        }
        let index = header
            .recipients
            .binary_search(recipient)
            .map_err(|_| SealedPostError::RecipientKeys)?;
        let wrap = &post.wraps[index];
        let encapsulated = <XWing as Kem>::EncappedKey::from_bytes(&wrap.encapsulated)
            .map_err(|_| SealedPostError::Authentication)?;
        let aad = header.authenticated_bytes()?;
        let ciphertext_digest = Sha256::digest(&post.ciphertext).into();
        let key = Zeroizing::new(
            hpke::single_shot_open::<HpkeAead, HkdfSha256, XWing>(
                &OpModeR::Base,
                &self.private,
                &encapsulated,
                WRAP_DOMAIN,
                &wrap.ciphertext,
                &wrap_aad(&aad, &ciphertext_digest, index),
            )
            .map_err(|_| SealedPostError::Authentication)?,
        );
        let cipher =
            ChaCha20Poly1305::new_from_slice(&key).map_err(|_| SealedPostError::Authentication)?;
        cipher
            .decrypt(
                &Nonce::from(header.nonce),
                Payload {
                    msg: &post.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SealedPostError::Authentication)
    }
}

/// Encrypt a post for the exact sorted recipient bindings in its header.
///
/// The publisher must obtain the recipient keys and epochs from verified state.
pub fn seal(
    mut header: Header,
    keys: &[RegisteredKey],
    plaintext: &[u8],
) -> Result<SealedPost, SealedPostError> {
    if plaintext.is_empty() {
        return Err(EnvelopeError::Invalid.into());
    }
    if plaintext.len() > MAX_POST_PAYLOAD_BYTES {
        return Err(EnvelopeError::TooLarge.into());
    }
    if header.recipients.len() != keys.len()
        || header.recipients.iter().zip(keys).any(|(binding, key)| {
            key.revoked
                || binding != &key.recipient
                || <[u8; 32]>::from(Sha256::digest(key.public_key)) != binding.key_digest
        })
    {
        return Err(SealedPostError::RecipientKeys);
    }

    let mut key = Zeroizing::new([0; 32]);
    let mut seed = Zeroizing::new([0; 32]);
    let mut os = rand::rngs::OsRng;
    os.try_fill_bytes(&mut *key)
        .and_then(|()| os.try_fill_bytes(&mut *seed))
        .and_then(|()| os.try_fill_bytes(&mut header.nonce))
        .and_then(|()| os.try_fill_bytes(&mut header.envelope_id))
        .map_err(|_| SealedPostError::Entropy)?;

    let aad = header.authenticated_bytes()?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(header.nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| SealedPostError::Authentication)?;
    let ciphertext_digest = Sha256::digest(&ciphertext).into();
    let mut rng = rand10::rngs::StdRng::from_seed(*seed);
    let mut wraps = Vec::with_capacity(keys.len());
    for (index, recipient) in keys.iter().enumerate() {
        let public = <XWing as Kem>::PublicKey::from_bytes(&recipient.public_key)
            .map_err(|_| SealedPostError::PublicKey)?;
        let (encapsulated, wrapped) =
            hpke::single_shot_seal_with_rng::<HpkeAead, HkdfSha256, XWing>(
                &OpModeS::Base,
                &public,
                WRAP_DOMAIN,
                &*key,
                &wrap_aad(&aad, &ciphertext_digest, index),
                &mut rng,
            )
            .map_err(|_| SealedPostError::Authentication)?;
        wraps.push(KeyWrap {
            encapsulated: encapsulated.to_bytes().into(),
            ciphertext: wrapped
                .try_into()
                .map_err(|_| SealedPostError::Authentication)?,
        });
    }
    let post = SealedPost {
        header,
        wraps,
        ciphertext,
    };
    post.validate()?;
    Ok(post)
}

fn wrap_aad(header: &[u8], ciphertext_digest: &[u8; 32], index: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(header.len() + 36);
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(ciphertext_digest);
    bytes.extend_from_slice(&(index as u32).to_le_bytes());
    bytes
}

#[cfg(test)]
mod tests;
