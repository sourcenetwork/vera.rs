//! Operator-approved ML-DSA-65 finality and transport directories.

mod current;
mod home;
mod solo;

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::Address;
use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest as _, Sha256};
use vera_crypto::mldsa65::{self, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SigningKey, TryCryptoRng};

pub use vera_crypto::committee_scheme::{CommitteeScheme, UnknownCommitteeScheme};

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

/// Native Vera record containing the immutable first ML-DSA-65 transport directory.
pub const TRANSPORT_CHECKPOINT_KEY: &[u8] = b"transport-mldsa65-checkpoint/v1";

const KEY_PURPOSE_PREFIX: &[u8] = b"mldsa65-validator-key-purpose/v1/";
const CURRENT_KEY_PREFIX: &[u8] = b"mldsa65-validator-key-current/v1/";

fn mldsa65_key_binding(key: &[u8; PUBLIC_KEY_BYTES]) -> Vec<u8> {
    let digest = Sha256::digest(key);
    [KEY_PURPOSE_PREFIX, digest.as_slice()].concat()
}

#[derive(Clone, Copy)]
pub(super) enum KeyPurpose {
    Finality,
    Transport,
}

#[derive(Clone, Copy)]
struct Directory {
    staged: &'static [u8],
    possession: &'static [u8],
    publication: &'static [u8],
    initial: &'static [u8],
    authority: &'static [u8],
    head: &'static [u8],
    successors: &'static [u8],
}

impl KeyPurpose {
    const fn directory(self) -> Directory {
        match self {
            Self::Finality => Directory {
                staged: KEY_PREFIX,
                possession: POSSESSION_DOMAIN,
                publication: b"vera/publish-mldsa65-checkpoint/v1\0",
                initial: CHECKPOINT_KEY,
                authority: CHECKPOINT_AUTHORITY_KEY,
                head: CHECKPOINT_HEAD_KEY,
                successors: SUCCESSOR_PREFIX,
            },
            Self::Transport => Directory {
                staged: b"transport-mldsa65-key/v1/",
                possession: b"vera/transport-mldsa65-key-possession/v1\0",
                publication: b"vera/publish-transport-mldsa65-checkpoint/v1\0",
                initial: TRANSPORT_CHECKPOINT_KEY,
                authority: b"transport-mldsa65-authority/v1",
                head: b"transport-mldsa65-checkpoint-head/v1",
                successors: b"transport-mldsa65-successor/v1/",
            },
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Finality => 0,
            Self::Transport => 1,
        }
    }
}

impl Directory {
    fn successor_key(self, epoch: u64) -> Vec<u8> {
        [self.successors, &epoch.to_be_bytes()].concat()
    }

    fn staged_key(self, address: Address) -> Vec<u8> {
        [self.staged, address.as_slice()].concat()
    }

    fn digest(self, bytes: &[u8]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.publication);
        hash.update(bytes);
        hash.finalize().into()
    }
}

/// Native record key for the immutable successor of `epoch`.
/// A full directory records an approved change. A 32-byte publication digest
/// records continuity with the previous directory.
#[must_use]
pub fn successor_checkpoint_key(epoch: u64) -> Vec<u8> {
    KeyPurpose::Finality.directory().successor_key(epoch)
}

/// Native record key for the transport successor of `epoch`.
#[must_use]
pub fn successor_transport_checkpoint_key(epoch: u64) -> Vec<u8> {
    KeyPurpose::Transport.directory().successor_key(epoch)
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
    /// Signature scheme of the validator keys, one byte that a reader refuses
    /// when it does not know it.
    pub scheme: CommitteeScheme,
    /// Validator keys in ascending consensus-identity order.
    pub validators: Vec<ValidatorKey>,
}

impl PublishedCheckpoint {
    /// Decode a published record with the same bounds and ordering used on write.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let scheme = bytes
            .get(40)
            .ok_or_else(|| invalid("invalid ML-DSA checkpoint length"))?;
        CommitteeScheme::try_from(*scheme).map_err(invalid)?;
        let count = bytes
            .get(41..45)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_le_bytes)
            .filter(|&count| (1..=MAX_VALIDATORS as u32).contains(&count))
            .ok_or_else(|| invalid("invalid ML-DSA checkpoint committee size"))?
            as usize;
        if bytes.len() != 45 + count * (32 + PUBLIC_KEY_BYTES) {
            return Err(invalid("invalid ML-DSA checkpoint length"));
        }
        let record: Self = borsh::from_slice(bytes).map_err(invalid)?;
        record.validate()?;
        Ok(record)
    }

    /// Digest the exact record the operator approval should authorize.
    pub fn publication_digest(&self) -> Result<[u8; 32]> {
        self.digest(KeyPurpose::Finality.directory())
    }

    /// Digest the transport directory to authorize or pin for this deployment.
    pub fn transport_publication_digest(&self) -> Result<[u8; 32]> {
        self.digest(KeyPurpose::Transport.directory())
    }

    /// Commitment to the deployment, epoch, scheme and ordered committee:
    /// the value `vera_domain::Mldsa65Checkpoint::commitment` gives for the
    /// same committee, which activation pins and verifiers trust.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut hasher = alloy_primitives::Keccak256::new();
        hasher.update(b"vera/pq-finality-checkpoint/v2");
        hasher.update(self.genesis_id);
        hasher.update(self.epoch.to_be_bytes());
        hasher.update([self.scheme.byte()]);
        hasher.update((self.validators.len() as u64).to_be_bytes());
        for validator in &self.validators {
            hasher.update(validator.identity);
            hasher.update(validator.public_key);
        }
        hasher.finalize().0
    }

    fn digest(&self, directory: Directory) -> Result<[u8; 32]> {
        self.validate()?;
        Ok(directory.digest(&borsh::to_vec(self).map_err(invalid)?))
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
        Self::sign_for(
            genesis,
            operator_sequence,
            address,
            identity,
            admission,
            key,
            rng,
            KeyPurpose::Finality,
        )
    }

    /// Prove possession of a dedicated transport key for this admission and operator sequence.
    pub fn sign_transport(
        genesis: &[u8; 32],
        operator_sequence: u64,
        address: [u8; 20],
        identity: [u8; 32],
        admission: u64,
        key: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> std::result::Result<Self, mldsa65::SignatureError> {
        Self::sign_for(
            genesis,
            operator_sequence,
            address,
            identity,
            admission,
            key,
            rng,
            KeyPurpose::Transport,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_for(
        genesis: &[u8; 32],
        operator_sequence: u64,
        address: [u8; 20],
        identity: [u8; 32],
        admission: u64,
        key: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
        purpose: KeyPurpose,
    ) -> std::result::Result<Self, mldsa65::SignatureError> {
        let mut enrollment = Self {
            address,
            identity,
            admission,
            public_key: key.public_key(),
            proof: [0; SIGNATURE_BYTES],
        };
        enrollment.proof = key.sign(
            &enrollment.message(genesis, operator_sequence, purpose),
            rng,
        )?;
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

    fn message(&self, genesis: &[u8; 32], operator_sequence: u64, purpose: KeyPurpose) -> Vec<u8> {
        [
            purpose.directory().possession,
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
    /// A home's finality committee is its devices' voter keys, published by
    /// the home itself at every epoch boundary: no operator command stages,
    /// publishes or extends it.
    fn refuse_home_finality(&self, purpose: KeyPurpose) -> Result<()> {
        if matches!(purpose, KeyPurpose::Finality) && self.is_home()? {
            return Err(invalid(
                "a home's committee is its device voter keys, published every epoch",
            ));
        }
        Ok(())
    }

    pub(super) fn enroll_mldsa65_validator_key(
        &mut self,
        enrollment: &ValidatorKeyEnrollment,
        genesis: &[u8; 32],
        operator_sequence: u64,
        purpose: KeyPurpose,
    ) -> Result<()> {
        self.refuse_home_finality(purpose)?;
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
            &enrollment.message(genesis, operator_sequence, purpose),
            &enrollment.proof,
        )
        .map_err(invalid)?;

        if self.has_command_public_key(&enrollment.public_key)? {
            return Err(invalid(
                "a validator ML-DSA key must differ from every command key",
            ));
        }
        let mut binding = [0; 33];
        binding[0] = purpose.tag();
        binding[1..].copy_from_slice(&enrollment.identity);
        self.refuse_retired_key(&enrollment.public_key, &binding)?;
        self.claim_mldsa65_key(&enrollment.public_key, &binding)?;
        self.set_current_key(&enrollment.public_key, &binding);

        let record = StagedKey {
            admission: enrollment.admission,
            key: ValidatorKey {
                identity: enrollment.identity,
                public_key: enrollment.public_key,
            },
        };
        self.store.put(
            &purpose.directory().staged_key(address),
            borsh::to_vec(&record).map_err(invalid)?,
        );
        Ok(())
    }

    /// Reserve genesis validator transport keys before device enrollment is possible.
    pub fn seed_validator_transport_keys(
        &mut self,
        keys: impl IntoIterator<Item = ([u8; 32], [u8; PUBLIC_KEY_BYTES])>,
    ) -> Result<()> {
        for (identity, key) in keys {
            if self.has_command_public_key(&key)? {
                return Err(invalid(
                    "a validator ML-DSA key must differ from every command key",
                ));
            }
            let mut binding = [0; 33];
            binding[0] = KeyPurpose::Transport.tag();
            binding[1..].copy_from_slice(&identity);
            self.claim_mldsa65_key(&key, &binding)?;
            self.set_current_key(&key, &binding);
        }
        Ok(())
    }

    /// Refuse a key the validator `binding` names held for that purpose
    /// before and no longer holds: a rotation or the validator's removal
    /// retired it, and only its current key may be staged again.
    fn refuse_retired_key(&self, key: &[u8; PUBLIC_KEY_BYTES], binding: &[u8; 33]) -> Result<()> {
        let digest = Sha256::digest(key);
        if self.mldsa65_key_binding(key) == Some(binding.as_slice())
            && self.store.get_ref(&current_key(binding)) != Some(digest.as_slice())
        {
            return Err(invalid(
                "a validator ML-DSA key it retired cannot be staged again",
            ));
        }
        Ok(())
    }

    fn set_current_key(&mut self, key: &[u8; PUBLIC_KEY_BYTES], binding: &[u8; 33]) {
        self.store
            .put(&current_key(binding), Sha256::digest(key).to_vec());
    }

    pub(in crate::vera) fn claim_mldsa65_key(
        &mut self,
        key: &[u8; PUBLIC_KEY_BYTES],
        binding: &[u8],
    ) -> Result<bool> {
        let storage_key = mldsa65_key_binding(key);
        if let Some(assigned) = self.store.get_ref(&storage_key) {
            if assigned != binding {
                return Err(invalid(
                    "ML-DSA key is already assigned to another identity or purpose",
                ));
            }
            return Ok(false);
        }
        self.store.put(&storage_key, binding.to_vec());
        Ok(true)
    }

    pub(in crate::vera) fn mldsa65_key_binding(
        &self,
        key: &[u8; PUBLIC_KEY_BYTES],
    ) -> Option<&[u8]> {
        self.store.get_ref(&mldsa65_key_binding(key))
    }

    /// Remove the staged keys of the member at `address` and retire every
    /// key it holds, so a later admission of the same identity stages new
    /// ones. Called before the member record is deleted.
    pub(crate) fn remove_staged_mldsa65_key(&mut self, address: Address) {
        let identity = self
            .registry_member(address)
            .ok()
            .flatten()
            .map(|member| member.consensus_key);
        for purpose in [KeyPurpose::Finality, KeyPurpose::Transport] {
            self.store.delete(&purpose.directory().staged_key(address));
            if let Some(identity) = identity {
                let mut binding = [0; 33];
                binding[0] = purpose.tag();
                binding[1..].copy_from_slice(&identity);
                self.store.delete(&current_key(&binding));
            }
        }
    }

    pub(super) fn publish_mldsa65_checkpoint(
        &mut self,
        genesis_id: [u8; 32],
        epoch: u64,
        checkpoint_digest: [u8; 32],
        purpose: KeyPurpose,
    ) -> Result<()> {
        let directory = purpose.directory();
        if self.store.has(directory.initial) {
            return Err(invalid("an ML-DSA checkpoint is already published"));
        }
        self.refuse_home_finality(purpose)?;
        let roster = self
            .next_checkpoint_roster(epoch)
            .ok_or_else(|| invalid("ML-DSA checkpoint requires the newest frozen roster"))?;
        let (encoded, authority) =
            self.authorized_checkpoint(genesis_id, epoch, roster, checkpoint_digest, directory)?;
        self.store.put(directory.initial, encoded);
        self.record_authority(epoch, &authority, directory)?;
        Ok(())
    }

    pub(super) fn publish_mldsa65_successor(
        &mut self,
        genesis_id: [u8; 32],
        epoch: u64,
        checkpoint_digest: [u8; 32],
        purpose: KeyPurpose,
    ) -> Result<()> {
        self.refuse_home_finality(purpose)?;
        let directory = purpose.directory();
        let head = self
            .checkpoint_head(directory)?
            .ok_or_else(|| invalid("publish the initial ML-DSA checkpoint before a successor"))?;
        if head.checked_add(1) != Some(epoch) {
            return Err(invalid(
                "an ML-DSA successor must extend the checkpoint history by one epoch",
            ));
        }
        let key = directory.successor_key(epoch);
        if self.store.has(&key) {
            return Err(VeraError::Corrupt(
                "ML-DSA successor already exists beyond the checkpoint head".into(),
            ));
        }
        let roster = self
            .consensus_roster(epoch)
            .ok_or_else(|| invalid("ML-DSA successor requires its frozen roster"))?;
        let (encoded, authority) =
            self.authorized_checkpoint(genesis_id, epoch, roster, checkpoint_digest, directory)?;
        self.store.put(&key, encoded);
        self.record_authority(epoch, &authority, directory)?;
        Ok(())
    }

    /// Record finality and transport continuity at the predecessor's last block
    /// when each approved directory, frozen roster and current admissions agree.
    ///
    /// Staged keys take effect only through an operator-approved successor.
    /// Earlier checkpoints without admission evidence require an explicit
    /// approval before automatic continuity is enabled.
    pub fn carry_mldsa65_committee(&mut self, completed_epoch: u64) -> Result<()> {
        for purpose in [KeyPurpose::Finality, KeyPurpose::Transport] {
            self.carry_directory(completed_epoch, purpose.directory())?;
        }
        Ok(())
    }

    fn carry_directory(&mut self, completed_epoch: u64, directory: Directory) -> Result<()> {
        if self.checkpoint_head(directory)? != Some(completed_epoch) {
            return Ok(());
        }
        let Some(bytes) = self.store.get_ref(directory.authority) else {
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
            .get_ref(directory.initial)
            .ok_or_else(|| VeraError::Corrupt("missing ML-DSA activation checkpoint".into()))?;
        let initial = PublishedCheckpoint::decode(initial)?;
        let mut checkpoint = if initial.epoch == authority.directory_epoch {
            initial
        } else {
            let key = directory.successor_key(authority.directory_epoch);
            let bytes = self
                .store
                .get_ref(&key)
                .ok_or_else(|| VeraError::Corrupt("missing approved ML-DSA directory".into()))?;
            PublishedCheckpoint::decode(bytes)?
        };
        if checkpoint.epoch != authority.directory_epoch || checkpoint.epoch > completed_epoch {
            return Err(VeraError::Corrupt(
                "invalid approved ML-DSA directory epoch".into(),
            ));
        }
        let (identities, tail) = roster.as_chunks::<32>();
        if !tail.is_empty()
            || identities.len() != checkpoint.validators.len()
            || identities
                .iter()
                .zip(&checkpoint.validators)
                .any(|(identity, validator)| *identity != validator.identity)
        {
            return Ok(());
        }
        let active = self.active_admissions()?;
        let mut admissions = Sha256::new();
        admissions.update(ADMISSIONS_DOMAIN);
        for validator in &checkpoint.validators {
            let Some((address, admission)) = active.get(&validator.identity) else {
                return Ok(());
            };
            hash_admission(&mut admissions, &validator.identity, address, *admission);
        }
        let current: [u8; 32] = admissions.finalize().into();
        if current != authority.admissions_digest {
            return Ok(());
        }
        let key = directory.successor_key(epoch);
        if self.store.has(&key) {
            return Err(VeraError::Corrupt(
                "ML-DSA successor already exists beyond the checkpoint head".into(),
            ));
        }
        checkpoint.epoch = epoch;
        self.store.put(&key, checkpoint.digest(directory)?.to_vec());
        self.store.put(directory.head, epoch.to_be_bytes().to_vec());
        Ok(())
    }

    /// A staged replacement or an approved future directory needs the
    /// intervening epoch boundaries even when there is no application traffic.
    pub fn transition_due(&self, epoch: u64) -> Result<bool> {
        if self.pending_solo_successor()?.is_some() {
            return Ok(true);
        }
        for purpose in [KeyPurpose::Finality, KeyPurpose::Transport] {
            if self
                .checkpoint_head(purpose.directory())?
                .is_some_and(|target| target > epoch)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn checkpoint_head(&self, directory: Directory) -> Result<Option<u64>> {
        self.store
            .get_ref(directory.head)
            .map(|head| {
                head.try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| VeraError::Corrupt("invalid ML-DSA checkpoint head".into()))
            })
            .transpose()
    }

    fn record_authority(
        &mut self,
        epoch: u64,
        authority: &ApprovedAuthority,
        directory: Directory,
    ) -> Result<()> {
        self.store.put(
            directory.authority,
            borsh::to_vec(authority).map_err(invalid)?,
        );
        self.store.put(directory.head, epoch.to_be_bytes().to_vec());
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
        directory: Directory,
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
                .get_ref(&directory.staged_key(*address))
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
            scheme: crate::vera::mldsa65::CommitteeScheme::MlDsa65,
            validators,
        };
        checkpoint.validate()?;
        let encoded = borsh::to_vec(&checkpoint).map_err(invalid)?;
        if directory.digest(&encoded) != checkpoint_digest {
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

fn current_key(binding: &[u8; 33]) -> Vec<u8> {
    [CURRENT_KEY_PREFIX, binding.as_slice()].concat()
}

fn hash_admission(hash: &mut Sha256, identity: &[u8; 32], address: &Address, admission: u64) {
    hash.update(identity);
    hash.update(address.as_slice());
    hash.update(admission.to_be_bytes());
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
