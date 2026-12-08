//! A device's own ML-DSA-65 voter key, scoped to one admission.
//!
//! In a home every listed device holds a voter key it generated itself. The
//! committee of an epoch lists the voter keys of the devices listed at the
//! last block of the epoch before, and any of them finalizes. The device
//! proves possession when the operator policy enrolls the key; removing the
//! device deletes it, and the key is never enrolled again.

use borsh::{BorshDeserialize, BorshSerialize};
use vera_crypto::mldsa65::{self, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SigningKey, TryCryptoRng};

use super::{DeviceError, device_key, record};
use crate::kv_store::ModuleKvStore as _;
use crate::vera::{Result, VeraError, VeraModule};

/// Prefix of the voter records; the 32-byte device key follows it.
pub const DEVICE_VOTER_PREFIX: &[u8] = b"device/home-voter/v1/";
const POSSESSION_DOMAIN: &[u8] = b"vera/device-mldsa65-voter-possession/v1\0";
pub(in crate::vera) const DEVICE_VOTER_KEY_TAG: u8 = 3;
const ENROLLMENT_BYTES: usize = 32 + 32 + 8 + PUBLIC_KEY_BYTES + SIGNATURE_BYTES;

/// A device's voter key, scoped to one admission.
#[derive(Clone, Debug, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
pub struct DeviceVoterKey {
    /// Identifier of the deployment that enrolled this key.
    pub genesis_id: [u8; 32],
    /// Admission number in the accompanying device record.
    pub admission: u64,
    /// Raw ML-DSA-65 verification key.
    pub public_key: [u8; PUBLIC_KEY_BYTES],
}

impl DeviceVoterKey {
    fn decode(bytes: &[u8]) -> std::result::Result<Self, DeviceError> {
        borsh::from_slice::<Self>(bytes)
            .ok()
            .filter(|key| key.genesis_id != [0; 32] && key.public_key != [0; PUBLIC_KEY_BYTES])
            .ok_or(DeviceError::Corrupt("invalid device voter key"))
    }

    fn binding(&self, device: &[u8; 32]) -> [u8; 41] {
        let mut binding = [0; 41];
        binding[0] = DEVICE_VOTER_KEY_TAG;
        binding[1..33].copy_from_slice(device);
        binding[33..].copy_from_slice(&self.admission.to_be_bytes());
        binding
    }
}

/// A listed device and its voter key.
pub type DeviceVoter = ([u8; 32], [u8; PUBLIC_KEY_BYTES]);

/// Storage key of the voter record of `device`.
#[must_use]
pub fn device_voter_key(device: &[u8; 32]) -> Vec<u8> {
    [DEVICE_VOTER_PREFIX, device.as_slice()].concat()
}

/// Proof that a device holds the voter key it proposes.
#[derive(Clone, Debug, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
pub struct DeviceVoterEnrollment {
    /// Ed25519 identity listed in the device set.
    pub device: [u8; 32],
    /// Proposed key and its admission binding.
    pub key: DeviceVoterKey,
    /// ML-DSA-65 signature over the deployment, request sequence and binding.
    pub proof: [u8; SIGNATURE_BYTES],
}

impl DeviceVoterEnrollment {
    /// Prove possession of `signer` before asking the operator policy to enroll it.
    ///
    /// `sequence` is the operator sequence the enrollment is approved at; a
    /// genesis device signs with sequence 0.
    pub fn sign(
        genesis: &[u8; 32],
        sequence: u64,
        device: [u8; 32],
        admission: u64,
        signer: &SigningKey,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> std::result::Result<Self, mldsa65::SignatureError> {
        let mut enrollment = Self {
            device,
            key: DeviceVoterKey {
                genesis_id: *genesis,
                admission,
                public_key: signer.public_key(),
            },
            proof: [0; SIGNATURE_BYTES],
        };
        enrollment.proof = signer.sign(&enrollment.message(sequence), rng)?;
        Ok(enrollment)
    }

    /// Encode the fixed-width payload of the administrative command.
    pub fn encode(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("fixed voter enrollment fields always encode")
    }

    /// Decode a fixed-width enrollment.
    pub fn decode(bytes: &[u8]) -> std::io::Result<Self> {
        if bytes.len() != ENROLLMENT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid device voter enrollment length",
            ));
        }
        borsh::from_slice(bytes)
    }

    /// Check that the proposed key signed the enrollment for this sequence.
    pub fn verify_possession(
        &self,
        sequence: u64,
    ) -> std::result::Result<(), mldsa65::SignatureError> {
        mldsa65::verify(&self.key.public_key, &self.message(sequence), &self.proof)
    }

    fn message(&self, sequence: u64) -> Vec<u8> {
        [
            POSSESSION_DOMAIN,
            &self.key.genesis_id,
            &sequence.to_be_bytes(),
            &self.device,
            &self.key.admission.to_be_bytes(),
            &self.key.public_key,
        ]
        .concat()
    }
}

impl VeraModule {
    /// The voter key of a listed device, if enrolled for its current admission.
    pub fn device_voter(
        &self,
        device: &[u8; 32],
    ) -> std::result::Result<Option<DeviceVoterKey>, DeviceError> {
        let membership_key = device_key(device);
        let Some(bytes) = self.store.get_ref(&membership_key) else {
            return Ok(None);
        };
        let (_, member) = record::decode(&membership_key, bytes)?;
        if member.removed.is_some() {
            return Ok(None);
        }
        Ok(self
            .store
            .get_ref(&device_voter_key(device))
            .map(DeviceVoterKey::decode)
            .transpose()?
            .filter(|key| key.admission == member.admission))
    }

    /// The voter keys of the listed devices, in device-key order.
    pub fn device_voters(&self) -> std::result::Result<Vec<DeviceVoter>, DeviceError> {
        let mut voters = Vec::new();
        for device in self.devices()?.listed() {
            if let Some(key) = self.device_voter(&device)? {
                voters.push((device, key.public_key));
            }
        }
        voters.sort_unstable();
        Ok(voters)
    }

    /// Validate that restored voter records belong to active admissions.
    pub fn validate_restored_device_voters(&self) -> std::result::Result<(), DeviceError> {
        for (storage_key, encoded) in self.store.prefix_iter(DEVICE_VOTER_PREFIX) {
            let device = storage_key[DEVICE_VOTER_PREFIX.len()..]
                .try_into()
                .map_err(|_| DeviceError::Corrupt("invalid device voter record key"))?;
            let key = DeviceVoterKey::decode(encoded)?;
            if self.device_voter(device)?.as_ref() != Some(&key)
                || self.mldsa65_key_binding(&key.public_key) != Some(key.binding(device).as_slice())
            {
                return Err(DeviceError::Corrupt(
                    "voter key has no matching device admission",
                ));
            }
        }
        Ok(())
    }

    pub(in crate::vera) fn enroll_device_voter(
        &mut self,
        bytes: &[u8],
        genesis: &[u8; 32],
        sequence: u64,
    ) -> Result<()> {
        let enrollment = DeviceVoterEnrollment::decode(bytes).map_err(invalid)?;
        self.store_device_voter(&enrollment, genesis, sequence)
    }

    /// Enroll a genesis device's voter key. The genesis author vouches for
    /// it, so it carries no possession proof; `deployment` is the genesis
    /// configuration's fingerprint, which the genesis block's identifier
    /// depends on.
    pub(in crate::vera) fn seed_device_voter(
        &mut self,
        deployment: [u8; 32],
        device: &[u8; 32],
        public_key: &[u8; PUBLIC_KEY_BYTES],
    ) -> Result<()> {
        let membership_key = device_key(device);
        let admission = self
            .store
            .get_ref(&membership_key)
            .map(|value| record::decode(&membership_key, value))
            .transpose()
            .map_err(|error| VeraError::Corrupt(error.to_string()))?
            .filter(|(_, member)| member.removed.is_none())
            .map(|(_, member)| member.admission)
            .ok_or_else(|| invalid("a home voter must be a genesis device"))?;
        let key = DeviceVoterKey {
            genesis_id: deployment,
            admission,
            public_key: *public_key,
        };
        self.put_device_voter(device, &key)
    }

    fn store_device_voter(
        &mut self,
        enrollment: &DeviceVoterEnrollment,
        genesis: &[u8; 32],
        sequence: u64,
    ) -> Result<()> {
        let membership_key = device_key(&enrollment.device);
        let member = self
            .store
            .get_ref(&membership_key)
            .map(|value| record::decode(&membership_key, value))
            .transpose()
            .map_err(|error| VeraError::Corrupt(error.to_string()))?;
        if &enrollment.key.genesis_id != genesis
            || !member.is_some_and(|(_, member)| {
                member.removed.is_none() && member.admission == enrollment.key.admission
            })
            || enrollment.key.public_key == [0; PUBLIC_KEY_BYTES]
        {
            return Err(invalid(
                "voter enrollment must match an active device admission",
            ));
        }
        if self.store.has(&device_voter_key(&enrollment.device)) {
            return Err(invalid("the device already has a voter key"));
        }
        enrollment.verify_possession(sequence).map_err(invalid)?;
        self.put_device_voter(&enrollment.device, &enrollment.key)
    }

    fn put_device_voter(&mut self, device: &[u8; 32], key: &DeviceVoterKey) -> Result<()> {
        if key.public_key == [0; PUBLIC_KEY_BYTES] || self.store.has(&device_voter_key(device)) {
            return Err(invalid("the device already has a voter key"));
        }
        if self.has_command_public_key(&key.public_key)? {
            return Err(invalid("a device voter must use a dedicated key"));
        }
        if !self.claim_mldsa65_key(&key.public_key, &key.binding(device))? {
            return Err(invalid("the voter key was enrolled before"));
        }
        let encoded = borsh::to_vec(key).map_err(|error| VeraError::Corrupt(error.to_string()))?;
        self.store.put(&device_voter_key(device), encoded);
        Ok(())
    }
}

fn invalid(reason: impl std::fmt::Display) -> VeraError {
    VeraError::InvalidAdministrativeRequest {
        reason: reason.to_string(),
    }
}
