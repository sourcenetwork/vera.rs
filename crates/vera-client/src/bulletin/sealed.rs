//! Client-side encryption and decryption of bulletin payloads.

use alloy_primitives::B256;
use alloy_sol_types::SolCall;
use borsh::BorshDeserialize;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hpke::aead::ChaCha20Poly1305 as HpkeAead;
use hpke::kdf::HkdfSha256;
use hpke::kem::{Kem, XWingRejectNonContrib as XWing};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use rand::SeedableRng;
use rand::TryRng;
use sha2::{Digest, Sha256};
use vera_domain::{ConsensusPublicKey, FinalityTrust, ModuleId};
use vera_modules::bulletin::MAX_POST_PAYLOAD_BYTES;
pub use vera_modules::bulletin::reader_possession::{
    READER_POSSESSION_BYTES, ReaderPossessionError, ReaderPossessionScope,
};
pub use vera_modules::bulletin::sealed::RegisteredKey;
use vera_modules::bulletin::sealed::{EnvelopeError, KeyWrap, MAX_RECIPIENTS, key_commitment};
pub use vera_modules::bulletin::sealed::{Header, Recipient, SealedPost};
use vera_modules::bulletin::{abi::IBulletin, keys};
use vera_modules::vera::devices::{DeviceRecord, device_key};
use vera_permission::{
    AccessRequest, Actor, Object, Operation, PERMISSION_LIMITS, RECORD_PROOF_BYTES,
};

use crate::ClientError;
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
            |record: &RegisteredKey| matches_device_key(record, device),
        )
        .await
    }

    /// Seal for readers whose key, device admission, and permission all verify at
    /// one certified state root at or above the caller's minimum revision.
    ///
    /// The caller supplies deployment and genesis context, the deployment's
    /// consensus key, and an authenticated freshness floor. A verified proof
    /// can predate a later revocation. Retry if the proofs select different roots.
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

    /// Seal for readers whose key, device admission, and permission all verify at
    /// one certified state root at or above the caller's minimum revision.
    ///
    /// The caller supplies deployment and genesis context, finality trust for
    /// that deployment, and an authenticated freshness floor. A verified proof
    /// can predate a later revocation. Retry if the proofs select different roots.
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
        let policy = self
            .read_current_record_with_trust(
                ModuleId::Bulletin,
                &keys::sealed_namespace_policy_key(&namespace),
                minimum,
                trusted,
                RECORD_PROOF_BYTES,
            )
            .await?;
        let policy_id = policy
            .record
            .value
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or(SealedPostError::RecipientKeys)?;
        let minimum = policy.revision.height;
        let root = policy
            .revision
            .module_state_root
            .parse::<B256>()
            .map_err(|_| ClientError::InvalidResponse("invalid sealed bulletin state root"))?;
        let mut recipients = Vec::with_capacity(devices.len());
        for device in devices {
            let reader_key = keys::sealed_reader_key(&namespace, &device);
            let reader = self
                .read_current_record_with_trust(
                    ModuleId::Bulletin,
                    &reader_key,
                    minimum,
                    trusted,
                    RECORD_PROOF_BYTES,
                )
                .await?;
            require_same_root(root, &reader.revision.module_state_root)?;
            let reader = reader
                .record
                .value
                .as_deref()
                .map(|bytes| super::decode(bytes, |key| matches_device_key(key, &device)))
                .transpose()?
                .filter(|key| !key.revoked)
                .ok_or(SealedPostError::RecipientKeys)?;

            let admission = self
                .read_current_record_with_trust(
                    ModuleId::Vera,
                    &device_key(&device),
                    minimum,
                    trusted,
                    RECORD_PROOF_BYTES,
                )
                .await?;
            require_same_root(root, &admission.revision.module_state_root)?;
            admission
                .record
                .value
                .as_deref()
                .and_then(|bytes| DeviceRecord::try_from_slice(bytes).ok())
                .filter(|record| {
                    record.removed.is_none() && record.admission == reader.recipient.admission
                })
                .ok_or(SealedPostError::RecipientKeys)?;

            let request = reader_access(&namespace, &device)?;
            let (revision, allowed) = self
                .verify_current_access_with_trust(
                    policy_id,
                    &request,
                    minimum,
                    trusted,
                    PERMISSION_LIMITS,
                )
                .await?;
            require_same_root(root, &revision.module_state_root)?;
            if !allowed {
                return Err(SealedPostError::RecipientKeys);
            }
            recipients.push(reader);
        }
        let header = Header {
            deployment_id: publication.deployment_id,
            genesis_id: publication.genesis_id,
            namespace,
            publisher: publication.publisher.into(),
            envelope_id: [0; 32],
            nonce: [0; 12],
            key_commitment: [0; 32],
            recipients: recipients.iter().map(|key| key.recipient.clone()).collect(),
        };
        seal(header, &recipients, plaintext)
    }

    /// Make this device's reader proof under the deployment's consensus key.
    /// See [`Self::prepare_sealed_reader_with_trust`].
    pub async fn prepare_sealed_reader(
        &self,
        device: &ed25519_dalek::SigningKey,
        genesis_id: [u8; 32],
        namespace: &str,
        key: &DeviceEncryptionKey,
        minimum: u64,
        trusted: &ConsensusPublicKey,
    ) -> Result<ReaderPossession, SealedPostError> {
        self.prepare_sealed_reader_with_trust(
            device,
            genesis_id,
            namespace,
            key,
            minimum,
            &self.established(trusted),
        )
        .await
    }

    /// Make this device's reader proof for `key` in `namespace`, under the
    /// device's admission in certified state at `minimum` or later.
    ///
    /// The device keeps `key` and its own device key; the namespace owner
    /// submits the result with [`encode_set_reader`]. The proof stops
    /// verifying once the device is removed and admitted again.
    pub async fn prepare_sealed_reader_with_trust(
        &self,
        device: &ed25519_dalek::SigningKey,
        genesis_id: [u8; 32],
        namespace: &str,
        key: &DeviceEncryptionKey,
        minimum: u64,
        trusted: &(impl FinalityTrust + Sync),
    ) -> Result<ReaderPossession, SealedPostError> {
        let admission = self
            .read_devices_with_trust(minimum, trusted)
            .await?
            .devices
            .get(&device.verifying_key().to_bytes())
            .filter(|entry| entry.removed.is_none())
            .ok_or(SealedPostError::RecipientKeys)?
            .admission;
        Ok(ReaderPossession::sign(
            device, genesis_id, namespace, admission, key,
        )?)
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

fn matches_device_key(key: &RegisteredKey, device: &[u8; 32]) -> bool {
    key.recipient.device == *device
        && key.recipient.key_digest == <[u8; 32]>::from(Sha256::digest(key.public_key))
}

fn require_same_root(expected: B256, observed: &str) -> Result<(), SealedPostError> {
    let root = observed
        .parse::<B256>()
        .map_err(|_| ClientError::InvalidResponse("invalid sealed bulletin state root"))?;
    if root != expected {
        return Err(SealedPostError::RevisionChanged);
    }
    Ok(())
}

fn reader_access(namespace: &str, device: &[u8; 32]) -> Result<AccessRequest, SealedPostError> {
    let did =
        vera_crypto::actor::ed25519_did(device).map_err(|_| SealedPostError::RecipientKeys)?;
    let did = did.parse().map_err(|_| SealedPostError::RecipientKeys)?;
    Ok(AccessRequest {
        actor: Actor(did),
        operations: vec![Operation {
            object: Object {
                resource: "namespace".into(),
                id: namespace.into(),
            },
            permission: "receive_encrypted_post".into(),
        }],
    })
}

/// Native bulletin calldata for enabling the sealed-reader policy.
pub fn encode_enable_namespace(namespace: &str) -> Vec<u8> {
    IBulletin::enableSealedNamespaceCall {
        namespace: namespace.into(),
    }
    .abi_encode()
}

/// Native bulletin calldata for registering or rotating a device key.
///
/// A key travels with the device's [`ReaderPossession`] proof. Pass no key to
/// withdraw the device's encrypted reader permission.
pub fn encode_set_reader(
    namespace: &str,
    device: [u8; 32],
    reader: Option<&ReaderPossession>,
) -> Vec<u8> {
    IBulletin::setSealedReaderCall {
        namespace: namespace.into(),
        device: device.into(),
        publicKey: reader
            .map_or_else(Vec::new, |reader| reader.public_key.to_vec())
            .into(),
        possession: reader
            .map_or_else(Vec::new, |reader| reader.proof.to_vec())
            .into(),
    }
    .abi_encode()
}

/// A device's reader key and its proof that the device accepts it.
///
/// The device makes it with its own Ed25519 device key and hands it to the
/// namespace owner, who submits it with [`encode_set_reader`]. The proof
/// names the genesis, the namespace and the device's current admission, so a
/// device removed and admitted again signs anew.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderPossession {
    /// The device's X-Wing reader public key.
    pub public_key: [u8; 1216],
    /// The device's Ed25519 signature over the [`ReaderPossessionScope`].
    pub proof: [u8; READER_POSSESSION_BYTES],
}

impl ReaderPossession {
    /// Sign `key`'s public half for `namespace` with the device's key.
    pub fn sign(
        device: &ed25519_dalek::SigningKey,
        genesis_id: [u8; 32],
        namespace: &str,
        admission: u64,
        key: &DeviceEncryptionKey,
    ) -> Result<Self, ReaderPossessionError> {
        let public_key = key.public_key();
        let proof = ReaderPossessionScope::new(
            genesis_id,
            namespace,
            device.verifying_key().to_bytes(),
            admission,
            &public_key,
        )
        .sign(device)?;
        Ok(Self { public_key, proof })
    }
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
    /// Retry the whole selection to collect proofs at one certified revision.
    #[error("sealed bulletin proofs selected different state roots; retry")]
    RevisionChanged,
    /// Certified recipient eligibility could not be established.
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
    /// The content key wrapped for this recipient differs from the key the
    /// header commits to, so other recipients may read another body.
    #[error("encrypted bulletin content key does not match its commitment")]
    KeyCommitment,
    /// A reader proof could not be made.
    #[error(transparent)]
    Possession(#[from] ReaderPossessionError),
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
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(
            key.as_slice()
                .try_into()
                .map_err(|_| SealedPostError::Authentication)?,
        );
        if key_commitment(&key) != header.key_commitment {
            return Err(SealedPostError::KeyCommitment);
        }
        let cipher = ChaCha20Poly1305::new((&*key).into());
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
/// Sealing draws the content key, the nonce and the envelope ID from the
/// operating system and sets the header's key commitment; the values the
/// caller leaves in those header fields are replaced.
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
    let mut os = rand::rngs::SysRng;
    let mut rng =
        rand::rngs::StdRng::try_from_rng(&mut os).map_err(|_| SealedPostError::Entropy)?;
    os.try_fill_bytes(&mut *key)
        .and_then(|()| os.try_fill_bytes(&mut header.nonce))
        .and_then(|()| os.try_fill_bytes(&mut header.envelope_id))
        .map_err(|_| SealedPostError::Entropy)?;
    header.key_commitment = key_commitment(&key);
    encrypt(header, keys, plaintext, &key, &mut rng)
}

fn encrypt(
    header: Header,
    keys: &[RegisteredKey],
    plaintext: &[u8],
    key: &[u8; 32],
    rng: &mut rand::rngs::StdRng,
) -> Result<SealedPost, SealedPostError> {
    let aad = header.authenticated_bytes()?;
    let cipher = ChaCha20Poly1305::new(key.into());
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
    let mut wraps = Vec::with_capacity(keys.len());
    for (index, recipient) in keys.iter().enumerate() {
        let public = <XWing as Kem>::PublicKey::from_bytes(&recipient.public_key)
            .map_err(|_| SealedPostError::PublicKey)?;
        let (encapsulated, wrapped) =
            hpke::single_shot_seal_with_rng::<HpkeAead, HkdfSha256, XWing>(
                &OpModeS::Base,
                &public,
                WRAP_DOMAIN,
                key,
                &wrap_aad(&aad, &ciphertext_digest, index),
                rng,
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
