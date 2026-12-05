//! Operator-approved ML-DSA-65 validator directories.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::Address;
use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest as _, Sha256};
use vera_crypto::mldsa65::{self, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SigningKey, TryCryptoRng};

use super::{Result, VeraError, VeraModule};
use crate::{kv_store::ModuleKvStore as _, validator_registry::error::ValidatorRegistryError};

const KEY_PREFIX: &[u8] = b"consensus-mldsa65-key/v1/";
const POSSESSION_DOMAIN: &[u8] = b"vera/validator-mldsa65-key-possession/v1\0";
const MAX_VALIDATORS: usize = 64;
const ENROLLMENT_BYTES: usize = 20 + 32 + 8 + PUBLIC_KEY_BYTES + SIGNATURE_BYTES;

/// Native Vera record containing the immutable first ML-DSA-65 checkpoint.
pub const CHECKPOINT_KEY: &[u8] = b"consensus-mldsa65-checkpoint/v1";

const CHECKPOINT_HEAD_KEY: &[u8] = b"consensus-mldsa65-checkpoint-head/v1";
const SUCCESSOR_PREFIX: &[u8] = b"consensus-mldsa65-successor/v1/";

/// Native record key for the immutable successor directory of `epoch`.
#[must_use]
pub fn successor_checkpoint_key(epoch: u64) -> Vec<u8> {
    [SUCCESSOR_PREFIX, &epoch.to_be_bytes()].concat()
}

/// The registered identity and post-quantum signing key of one validator.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ValidatorKey {
    /// Ed25519 consensus identity in the frozen roster.
    pub identity: [u8; 32],
    /// Raw FIPS 204 ML-DSA-65 verification key.
    pub public_key: [u8; PUBLIC_KEY_BYTES],
}

/// The key directory selected by a finalized operator action.
///
/// A client that cannot independently authenticate the legacy operator history
/// needs an independently trusted commitment to this checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PublishedCheckpoint {
    /// Deployment the directory belongs to.
    pub genesis_id: [u8; 32],
    /// Frozen epoch whose identities the directory follows.
    pub epoch: u64,
    /// Validator keys in ascending consensus-identity order.
    pub validators: Vec<ValidatorKey>,
}

impl PublishedCheckpoint {
    /// Decode a published record with the same bounds and ordering used on write.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let count = bytes
            .get(40..44)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_le_bytes)
            .filter(|&count| (1..=MAX_VALIDATORS as u32).contains(&count))
            .ok_or_else(|| invalid("invalid ML-DSA checkpoint committee size"))?
            as usize;
        if bytes.len() != 44 + count * (32 + PUBLIC_KEY_BYTES) {
            return Err(invalid("invalid ML-DSA checkpoint length"));
        }
        let record: Self = borsh::from_slice(bytes).map_err(invalid)?;
        record.validate()?;
        Ok(record)
    }

    /// Digest the exact record the operator approval should authorize.
    pub fn publication_digest(&self) -> Result<[u8; 32]> {
        self.validate()?;
        Ok(publication_digest(&borsh::to_vec(self).map_err(invalid)?))
    }

    fn validate(&self) -> Result<()> {
        let validators = &self.validators;
        if self.genesis_id == [0; 32]
            || validators.is_empty()
            || validators.len() > MAX_VALIDATORS
            || !validators
                .windows(2)
                .all(|pair| pair[0].identity < pair[1].identity)
            || validators
                .iter()
                .any(|key| key.public_key == [0; PUBLIC_KEY_BYTES])
            || validators
                .iter()
                .map(|key| &key.public_key)
                .collect::<BTreeSet<_>>()
                .len()
                != validators.len()
        {
            return Err(invalid("invalid or duplicate ML-DSA checkpoint bindings"));
        }
        Ok(())
    }
}

/// A validator's proposed key and proof of possession for its current admission.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ValidatorKeyEnrollment {
    /// Registry address of the admitted validator.
    pub address: [u8; 20],
    /// Ed25519 consensus identity at this admission.
    pub identity: [u8; 32],
    /// Registry admission number.
    pub admission: u64,
    /// Raw FIPS 204 ML-DSA-65 verification key.
    pub public_key: [u8; PUBLIC_KEY_BYTES],
    /// ML-DSA-65 signature for this deployment, admission and operator sequence.
    pub proof: [u8; SIGNATURE_BYTES],
}

impl ValidatorKeyEnrollment {
    /// Prove possession for the operator sequence that will enroll this key.
    pub fn sign(
        genesis: &[u8; 32],
        operator_sequence: u64,
        address: [u8; 20],
        identity: [u8; 32],
        admission: u64,
        key: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> std::result::Result<Self, mldsa65::SignatureError> {
        let mut enrollment = Self {
            address,
            identity,
            admission,
            public_key: key.public_key(),
            proof: [0; SIGNATURE_BYTES],
        };
        enrollment.proof = key.sign(&enrollment.message(genesis, operator_sequence), rng)?;
        Ok(enrollment)
    }

    /// Encode the request payload carried by the operator administration command.
    #[must_use]
    pub fn encode(&self) -> String {
        hex::encode(borsh::to_vec(self).expect("fixed enrollment fields always encode"))
    }

    pub(super) fn decode(value: &str) -> Result<Self> {
        if value.len() != 2 * ENROLLMENT_BYTES
            || value.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err(invalid("invalid ML-DSA key enrollment encoding"));
        }
        let bytes = hex::decode(value).map_err(invalid)?;
        borsh::from_slice(&bytes).map_err(invalid)
    }

    fn message(&self, genesis: &[u8; 32], operator_sequence: u64) -> Vec<u8> {
        [
            POSSESSION_DOMAIN,
            genesis,
            &operator_sequence.to_be_bytes(),
            &self.address,
            &self.identity,
            &self.admission.to_be_bytes(),
            &self.public_key,
        ]
        .concat()
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
struct StagedKey {
    admission: u64,
    key: ValidatorKey,
}

impl VeraModule {
    pub(super) fn enroll_mldsa65_validator_key(
        &mut self,
        enrollment: &ValidatorKeyEnrollment,
        genesis: &[u8; 32],
        operator_sequence: u64,
    ) -> Result<()> {
        let address = Address::from(enrollment.address);
        let member = self.registry_member(address).map_err(registry_error)?;
        if !member.is_some_and(|member| {
            member.active
                && member.admission == enrollment.admission
                && member.consensus_key == enrollment.identity
        }) || enrollment.public_key == [0; PUBLIC_KEY_BYTES]
        {
            return Err(invalid(
                "ML-DSA enrollment must match an active validator admission",
            ));
        }
        mldsa65::verify(
            &enrollment.public_key,
            &enrollment.message(genesis, operator_sequence),
            &enrollment.proof,
        )
        .map_err(invalid)?;

        let record = StagedKey {
            admission: enrollment.admission,
            key: ValidatorKey {
                identity: enrollment.identity,
                public_key: enrollment.public_key,
            },
        };
        self.store.put(
            &staged_key(address),
            borsh::to_vec(&record).map_err(invalid)?,
        );
        Ok(())
    }

    pub(crate) fn remove_staged_mldsa65_key(&mut self, address: Address) {
        self.store.delete(&staged_key(address));
    }

    pub(super) fn publish_mldsa65_checkpoint(
        &mut self,
        genesis_id: [u8; 32],
        epoch: u64,
        checkpoint_digest: [u8; 32],
    ) -> Result<()> {
        if self.store.has(CHECKPOINT_KEY) {
            return Err(invalid("an ML-DSA checkpoint is already published"));
        }
        let roster = self
            .next_checkpoint_roster(epoch)
            .ok_or_else(|| invalid("ML-DSA checkpoint requires the newest frozen roster"))?;
        let encoded = self.authorized_checkpoint(genesis_id, epoch, roster, checkpoint_digest)?;
        self.store.put(CHECKPOINT_KEY, encoded);
        self.store
            .put(CHECKPOINT_HEAD_KEY, epoch.to_be_bytes().to_vec());
        Ok(())
    }

    pub(super) fn publish_mldsa65_successor(
        &mut self,
        genesis_id: [u8; 32],
        epoch: u64,
        checkpoint_digest: [u8; 32],
    ) -> Result<()> {
        let head = self
            .store
            .get_ref(CHECKPOINT_HEAD_KEY)
            .ok_or_else(|| invalid("publish the initial ML-DSA checkpoint before a successor"))?;
        let head = u64::from_be_bytes(
            head.try_into()
                .map_err(|_| VeraError::Corrupt("invalid ML-DSA checkpoint head".into()))?,
        );
        if head.checked_add(1) != Some(epoch) {
            return Err(invalid(
                "an ML-DSA successor must extend the checkpoint history by one epoch",
            ));
        }
        let key = successor_checkpoint_key(epoch);
        if self.store.has(&key) {
            return Err(VeraError::Corrupt(
                "ML-DSA successor already exists beyond the checkpoint head".into(),
            ));
        }
        let roster = self
            .consensus_roster(epoch)
            .ok_or_else(|| invalid("ML-DSA successor requires its frozen roster"))?;
        let encoded = self.authorized_checkpoint(genesis_id, epoch, roster, checkpoint_digest)?;
        self.store.put(&key, encoded);
        self.store
            .put(CHECKPOINT_HEAD_KEY, epoch.to_be_bytes().to_vec());
        Ok(())
    }

    fn authorized_checkpoint(
        &self,
        genesis_id: [u8; 32],
        epoch: u64,
        roster: &[u8],
        checkpoint_digest: [u8; 32],
    ) -> Result<Vec<u8>> {
        let (identities, tail) = roster.as_chunks::<32>();
        if !tail.is_empty() || identities.is_empty() || identities.len() > MAX_VALIDATORS {
            return Err(VeraError::Corrupt("invalid consensus roster size".into()));
        }

        let active: BTreeMap<_, _> = self
            .registry_members()
            .map_err(registry_error)?
            .into_iter()
            .filter(|(_, member)| member.active)
            .map(|(address, member)| (member.consensus_key, (address, member.admission)))
            .collect();
        let mut validators = Vec::with_capacity(identities.len());
        for identity in identities {
            let (address, admission) = active
                .get(identity)
                .ok_or_else(|| invalid("the frozen roster contains an inactive validator"))?;
            let bytes = self
                .store
                .get_ref(&staged_key(*address))
                .ok_or_else(|| invalid("a frozen validator is missing an ML-DSA key"))?;
            let staged: StagedKey =
                borsh::from_slice(bytes).map_err(|error| VeraError::Corrupt(error.to_string()))?;
            if staged.admission != *admission || staged.key.identity != *identity {
                return Err(invalid(
                    "an ML-DSA key belongs to a retired validator admission",
                ));
            }
            validators.push(staged.key);
        }

        let checkpoint = PublishedCheckpoint {
            genesis_id,
            epoch,
            validators,
        };
        checkpoint.validate()?;
        let encoded = borsh::to_vec(&checkpoint).map_err(invalid)?;
        if publication_digest(&encoded) != checkpoint_digest {
            return Err(invalid(
                "ML-DSA checkpoint does not match the operator approval",
            ));
        }
        Ok(encoded)
    }
}

fn publication_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"vera/publish-mldsa65-checkpoint/v1\0");
    hash.update(bytes);
    hash.finalize().into()
}

fn staged_key(address: Address) -> Vec<u8> {
    [KEY_PREFIX, address.as_slice()].concat()
}

fn invalid(reason: impl ToString) -> VeraError {
    VeraError::InvalidAdministrativeRequest {
        reason: reason.to_string(),
    }
}

fn registry_error(error: ValidatorRegistryError) -> VeraError {
    match error {
        ValidatorRegistryError::Corrupt(reason) => VeraError::Corrupt(reason),
        other => invalid(other),
    }
}
