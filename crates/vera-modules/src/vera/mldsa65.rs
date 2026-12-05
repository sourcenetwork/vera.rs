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

const CHECKPOINT_AUTHORITY_KEY: &[u8] = b"consensus-mldsa65-authority/v1";
const ADMISSIONS_DOMAIN: &[u8] = b"vera/mldsa65-committee-admissions/v1\0";
const CHECKPOINT_HEAD_KEY: &[u8] = b"consensus-mldsa65-checkpoint-head/v1";
const SUCCESSOR_PREFIX: &[u8] = b"consensus-mldsa65-successor/v1/";

/// Native record key for the immutable successor of `epoch`.
/// A full directory records an approved change. A 32-byte publication digest
/// records continuity with the previous directory.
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

#[derive(BorshSerialize, BorshDeserialize)]
struct ApprovedAuthority {
    directory_epoch: u64,
    admissions_digest: [u8; 32],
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
        let (encoded, authority) =
            self.authorized_checkpoint(genesis_id, epoch, roster, checkpoint_digest)?;
        self.store.put(CHECKPOINT_KEY, encoded);
        self.record_authority(epoch, &authority)?;
        Ok(())
    }

    pub(super) fn publish_mldsa65_successor(
        &mut self,
        genesis_id: [u8; 32],
        epoch: u64,
        checkpoint_digest: [u8; 32],
    ) -> Result<()> {
        let head = self
            .checkpoint_head()?
            .ok_or_else(|| invalid("publish the initial ML-DSA checkpoint before a successor"))?;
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
        let (encoded, authority) =
            self.authorized_checkpoint(genesis_id, epoch, roster, checkpoint_digest)?;
        self.store.put(&key, encoded);
        self.record_authority(epoch, &authority)?;
        Ok(())
    }

    /// Record continuity at the predecessor's last block when the approved
    /// directory, frozen roster and current admissions still agree.
    ///
    /// Staged keys take effect only through an operator-approved successor.
    /// Earlier checkpoints without admission evidence require an explicit
    /// approval before automatic continuity is enabled.
    pub fn carry_mldsa65_committee(&mut self, completed_epoch: u64) -> Result<()> {
        if self.checkpoint_head()? != Some(completed_epoch) {
            return Ok(());
        }
        let Some(bytes) = self.store.get_ref(CHECKPOINT_AUTHORITY_KEY) else {
            return Ok(());
        };
        let authority: ApprovedAuthority =
            borsh::from_slice(bytes).map_err(|error| VeraError::Corrupt(error.to_string()))?;
        let epoch = completed_epoch
            .checked_add(1)
            .ok_or_else(|| VeraError::State("ML-DSA successor epoch overflow".into()))?;
        let Some(roster) = self.consensus_roster(epoch) else {
            return Ok(());
        };
        let initial = self
            .store
            .get_ref(CHECKPOINT_KEY)
            .ok_or_else(|| VeraError::Corrupt("missing ML-DSA activation checkpoint".into()))?;
        let initial = PublishedCheckpoint::decode(initial)?;
        let mut directory = if initial.epoch == authority.directory_epoch {
            initial
        } else {
            let key = successor_checkpoint_key(authority.directory_epoch);
            let bytes = self
                .store
                .get_ref(&key)
                .ok_or_else(|| VeraError::Corrupt("missing approved ML-DSA directory".into()))?;
            PublishedCheckpoint::decode(bytes)?
        };
        if directory.epoch != authority.directory_epoch || directory.epoch > completed_epoch {
            return Err(VeraError::Corrupt(
                "invalid approved ML-DSA directory epoch".into(),
            ));
        }
        let (identities, tail) = roster.as_chunks::<32>();
        if !tail.is_empty()
            || identities.len() != directory.validators.len()
            || identities
                .iter()
                .zip(&directory.validators)
                .any(|(identity, validator)| *identity != validator.identity)
        {
            return Ok(());
        }
        let active = self.active_admissions()?;
        let mut admissions = Sha256::new();
        admissions.update(ADMISSIONS_DOMAIN);
        for validator in &directory.validators {
            let Some((address, admission)) = active.get(&validator.identity) else {
                return Ok(());
            };
            hash_admission(&mut admissions, &validator.identity, address, *admission);
        }
        let current: [u8; 32] = admissions.finalize().into();
        if current != authority.admissions_digest {
            return Ok(());
        }
        let key = successor_checkpoint_key(epoch);
        if self.store.has(&key) {
            return Err(VeraError::Corrupt(
                "ML-DSA successor already exists beyond the checkpoint head".into(),
            ));
        }
        directory.epoch = epoch;
        self.store
            .put(&key, directory.publication_digest()?.to_vec());
        self.store
            .put(CHECKPOINT_HEAD_KEY, epoch.to_be_bytes().to_vec());
        Ok(())
    }

    fn checkpoint_head(&self) -> Result<Option<u64>> {
        self.store
            .get_ref(CHECKPOINT_HEAD_KEY)
            .map(|head| {
                head.try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| VeraError::Corrupt("invalid ML-DSA checkpoint head".into()))
            })
            .transpose()
    }

    fn record_authority(&mut self, epoch: u64, authority: &ApprovedAuthority) -> Result<()> {
        self.store.put(
            CHECKPOINT_AUTHORITY_KEY,
            borsh::to_vec(authority).map_err(invalid)?,
        );
        self.store
            .put(CHECKPOINT_HEAD_KEY, epoch.to_be_bytes().to_vec());
        Ok(())
    }

    fn active_admissions(&self) -> Result<BTreeMap<[u8; 32], (Address, u64)>> {
        Ok(self
            .registry_members()
            .map_err(registry_error)?
            .into_iter()
            .filter(|(_, member)| member.active)
            .map(|(address, member)| (member.consensus_key, (address, member.admission)))
            .collect())
    }

    fn authorized_checkpoint(
        &self,
        genesis_id: [u8; 32],
        epoch: u64,
        roster: &[u8],
        checkpoint_digest: [u8; 32],
    ) -> Result<(Vec<u8>, ApprovedAuthority)> {
        let (identities, tail) = roster.as_chunks::<32>();
        if !tail.is_empty() || identities.is_empty() || identities.len() > MAX_VALIDATORS {
            return Err(VeraError::Corrupt("invalid consensus roster size".into()));
        }

        let active = self.active_admissions()?;
        let mut admissions = Sha256::new();
        admissions.update(ADMISSIONS_DOMAIN);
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
            hash_admission(&mut admissions, identity, address, *admission);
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
        Ok((
            encoded,
            ApprovedAuthority {
                directory_epoch: epoch,
                admissions_digest: admissions.finalize().into(),
            },
        ))
    }
}

fn hash_admission(hash: &mut Sha256, identity: &[u8; 32], address: &Address, admission: u64) {
    hash.update(identity);
    hash.update(address.as_slice());
    hash.update(admission.to_be_bytes());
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
