//! Certified bindings for native command co-signers.

use borsh::{BorshDeserialize, BorshSerialize};
use vera_crypto::{
    bls,
    mldsa65::{self, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SignatureError, SigningKey, TryCryptoRng},
};

use super::{Result, VeraError, VeraModule};
use crate::kv_store::ModuleKvStore;

const PREFIX: &[u8] = b"hybrid-command-key/v1/";
const POSSESSION_DOMAIN: &[u8] = b"vera/native-command-key-possession/v1\0";

/// Maximum initial and subsequently enrolled command signers in a deployment.
pub const MAX_HYBRID_COMMAND_KEYS: usize = 1024;

/// An authenticated key and its rotation generation.
#[derive(Clone, Debug, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
pub struct CommandKeyRecord {
    /// Raw FIPS 204 ML-DSA-65 verification key.
    pub public_key: [u8; PUBLIC_KEY_BYTES],
    /// Starts at one and increases with every rotation.
    pub generation: u64,
    /// Block that installed the key. It authorizes commands in the next block.
    pub changed_at: u64,
}

/// A possession proof for enrollment or rotation of a command co-signer.
///
/// The operation carrying this proof separately requires either operator
/// approval for first enrollment or authorization under the preceding key.
#[derive(Clone, Debug, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
pub struct CommandKeyChange {
    /// Compressed BLS12-381 G1 public key of the native signer.
    pub signer: [u8; 48],
    /// Current generation the request replaces. Zero means first enrollment.
    pub expected_generation: u64,
    /// Raw replacement ML-DSA-65 verification key.
    pub public_key: [u8; PUBLIC_KEY_BYTES],
    /// Proof signed by the proposed key.
    pub proof: [u8; SIGNATURE_BYTES],
}

impl CommandKeyChange {
    /// Prove possession of a proposed key for a specific signer and deployment.
    pub fn sign(
        genesis: &[u8; 32],
        signer: [u8; 48],
        expected_generation: u64,
        key: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> std::result::Result<Self, SignatureError> {
        let public_key = key.public_key();
        let proof = key.sign(
            &possession_message(genesis, &signer, expected_generation, &public_key),
            rng,
        )?;
        Ok(Self {
            signer,
            expected_generation,
            public_key,
            proof,
        })
    }

    /// The exact Borsh encoding used by the native administration and rotation calls.
    pub fn encode(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("fixed command key change fields always encode")
    }

    /// Decode a complete command-key possession proof.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::try_from_slice(bytes).map_err(invalid)
    }

    /// Verify possession for this signer, generation, and deployment.
    pub fn verify(&self, genesis: &[u8; 32]) -> Result<()> {
        if genesis == &[0; 32] || self.public_key == [0; PUBLIC_KEY_BYTES] {
            return Err(invalid("invalid genesis or hybrid command key"));
        }
        mldsa65::verify(
            &self.public_key,
            &possession_message(
                genesis,
                &self.signer,
                self.expected_generation,
                &self.public_key,
            ),
            &self.proof,
        )
        .map_err(invalid)
    }
}

impl VeraModule {
    /// Look up the command key for this BLS signer.
    pub fn command_key(&self, signer: &[u8; 48]) -> Result<Option<CommandKeyRecord>> {
        self.store
            .get_ref(&command_key_record_key(signer))
            .map(CommandKeyRecord::decode)
            .transpose()
    }

    /// Install the genesis key set in a new module store.
    pub fn seed_command_keys(
        &mut self,
        keys: impl IntoIterator<Item = ([u8; 48], [u8; PUBLIC_KEY_BYTES])>,
    ) -> Result<()> {
        if self.store.prefix_iter(PREFIX).next().is_some() {
            return Err(invalid("hybrid command keys have already been seeded"));
        }
        let mut records = std::collections::BTreeMap::new();
        for (signer, public_key) in keys {
            validate_signer(&signer)?;
            if public_key == [0; PUBLIC_KEY_BYTES] || records.insert(signer, public_key).is_some() {
                return Err(invalid("empty or duplicate hybrid command key binding"));
            }
            if records.len() > MAX_HYBRID_COMMAND_KEYS {
                return Err(invalid("hybrid command key limit reached"));
            }
        }
        for (signer, public_key) in records {
            self.put_command_key(&signer, public_key, 1, 0)?;
        }
        Ok(())
    }

    /// Install the first key after the caller verifies operator authority.
    pub fn enroll_command_key(
        &mut self,
        change: &CommandKeyChange,
        genesis: &[u8; 32],
        height: u64,
    ) -> Result<()> {
        validate_signer(&change.signer)?;
        if change.expected_generation != 0 || self.command_key(&change.signer)?.is_some() {
            return Err(invalid("hybrid command signer is already enrolled"));
        }
        if self
            .store
            .prefix_iter(PREFIX)
            .take(MAX_HYBRID_COMMAND_KEYS)
            .count()
            >= MAX_HYBRID_COMMAND_KEYS
        {
            return Err(invalid("hybrid command key limit reached"));
        }
        change.verify(genesis)?;
        self.put_command_key(&change.signer, change.public_key, 1, height)
    }

    /// Rotate a key after the caller authenticates the command under the preceding key.
    pub fn rotate_command_key(
        &mut self,
        change: &CommandKeyChange,
        genesis: &[u8; 32],
        height: u64,
        signer_did: &str,
    ) -> Result<()> {
        if validate_signer(&change.signer)? != signer_did {
            return Err(invalid("hybrid command key names another signer"));
        }
        let record = self
            .command_key(&change.signer)?
            .ok_or_else(|| invalid("hybrid command signer is not enrolled"))?;
        if record.generation != change.expected_generation || record.changed_at >= height {
            return Err(invalid(
                "hybrid command key generation is stale or already changed in this block",
            ));
        }
        if record.public_key == change.public_key {
            return Err(invalid("replacement hybrid command key must differ"));
        }
        change.verify(genesis)?;
        let generation = record
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("hybrid command key generation exhausted"))?;
        self.put_command_key(&change.signer, change.public_key, generation, height)
    }

    /// Validate the bounded command registry before publishing restored modules.
    pub fn validate_restored_command_keys(&self) -> Result<()> {
        for (index, (key, bytes)) in self.store.prefix_iter(PREFIX).enumerate() {
            if index >= MAX_HYBRID_COMMAND_KEYS {
                return Err(VeraError::Corrupt(
                    "hybrid command registry exceeds its limit".into(),
                ));
            }
            let signer = key[PREFIX.len()..].try_into().map_err(|_| {
                VeraError::Corrupt("invalid hybrid command record key width".into())
            })?;
            bls::did_from_compressed_pubkey(signer).map_err(|error| {
                VeraError::Corrupt(format!("invalid restored hybrid signer: {error}"))
            })?;
            CommandKeyRecord::decode(bytes)?;
        }
        Ok(())
    }

    pub(in crate::vera) fn has_command_public_key(
        &self,
        key: &[u8; PUBLIC_KEY_BYTES],
    ) -> Result<bool> {
        for (_, bytes) in self.store.prefix_iter(PREFIX) {
            if CommandKeyRecord::decode(bytes)?.public_key == *key {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn put_command_key(
        &mut self,
        signer: &[u8; 48],
        public_key: [u8; PUBLIC_KEY_BYTES],
        generation: u64,
        changed_at: u64,
    ) -> Result<()> {
        // A key bound to a validator's finality or transport identity, or to
        // a device's transport or voter admission, signs nothing else.
        if self.mldsa65_key_binding(&public_key).is_some() {
            return Err(invalid("hybrid command signing must use a dedicated key"));
        }
        let record = CommandKeyRecord {
            public_key,
            generation,
            changed_at,
        };
        let bytes =
            borsh::to_vec(&record).map_err(|error| VeraError::Corrupt(error.to_string()))?;
        self.store.put(&command_key_record_key(signer), bytes);
        Ok(())
    }
}

/// Storage key for a certified native command-key lookup.
pub fn command_key_record_key(signer: &[u8; 48]) -> Vec<u8> {
    [PREFIX, signer.as_slice()].concat()
}

impl CommandKeyRecord {
    /// Decode a certified record, rejecting malformed or trailing data.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let record: Self = borsh::from_slice(bytes)
            .map_err(|error| VeraError::Corrupt(format!("hybrid command key: {error}")))?;
        if record.generation == 0 || record.public_key == [0; PUBLIC_KEY_BYTES] {
            return Err(VeraError::Corrupt(
                "invalid hybrid command key record".into(),
            ));
        }
        Ok(record)
    }
}

fn validate_signer(signer: &[u8; 48]) -> Result<String> {
    bls::did_from_compressed_pubkey(signer).map_err(invalid)
}

fn possession_message(
    genesis: &[u8; 32],
    signer: &[u8; 48],
    generation: u64,
    public_key: &[u8; PUBLIC_KEY_BYTES],
) -> Vec<u8> {
    [
        POSSESSION_DOMAIN,
        genesis,
        signer,
        &generation.to_be_bytes(),
        public_key,
    ]
    .concat()
}

fn invalid(error: impl std::fmt::Display) -> VeraError {
    VeraError::InvalidAdministrativeRequest {
        reason: error.to_string(),
    }
}

#[cfg(test)]
#[path = "command_keys_tests.rs"]
mod tests;
