//! Key possession and certified transport bindings for an active device admission.

use borsh::{BorshDeserialize, BorshSerialize};
use vera_crypto::mldsa65::{self, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SigningKey, TryCryptoRng};

use super::{DeviceError, device_key, record};
use crate::kv_store::ModuleKvStore as _;
use crate::vera::{Result, VeraError, VeraModule};

/// Prefix of the device transport keys in the identity partition; the
/// device's 32-byte Ed25519 key follows it.
pub const DEVICE_TRANSPORT_PREFIX: &[u8] = b"device/hybrid-transport/v1/";
const POSSESSION_DOMAIN: &[u8] = b"vera/device-mldsa65-transport-possession/v1\0";
const DEVICE_TRANSPORT_KEY_TAG: u8 = 2;
const ENROLLMENT_BYTES: usize = 32 + 32 + 8 + PUBLIC_KEY_BYTES + SIGNATURE_BYTES;

/// Current hybrid key of a device, scoped to one admission.
#[derive(Clone, Debug, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
pub struct DeviceTransportKey {
    /// Identifier of the deployment that certified this key.
    pub genesis_id: [u8; 32],
    /// Admission number in the accompanying device record.
    pub admission: u64,
    /// Raw ML-DSA-65 verification key used in the transport handshake.
    pub public_key: [u8; PUBLIC_KEY_BYTES],
}

impl DeviceTransportKey {
    /// Decode a transport key verified by a Vera record proof.
    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, DeviceError> {
        borsh::from_slice::<Self>(bytes)
            .ok()
            .filter(|key| key.genesis_id != [0; 32] && key.public_key != [0; PUBLIC_KEY_BYTES])
            .ok_or(DeviceError::Corrupt("invalid device transport key"))
    }

    fn binding(&self, device: &[u8; 32]) -> [u8; 41] {
        let mut binding = [0; 41];
        binding[0] = DEVICE_TRANSPORT_KEY_TAG;
        binding[1..33].copy_from_slice(device);
        binding[33..].copy_from_slice(&self.admission.to_be_bytes());
        binding
    }
}

/// Key to query alongside the corresponding device membership record at the same revision.
#[must_use]
pub fn device_transport_key(device: &[u8; 32]) -> Vec<u8> {
    [DEVICE_TRANSPORT_PREFIX, device.as_slice()].concat()
}

/// Proof that a device controls the proposed transport key.
#[derive(Clone, Debug, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
pub struct DeviceTransportEnrollment {
    /// Ed25519 identity listed in the device set.
    pub device: [u8; 32],
    /// Proposed key and its admission binding.
    pub key: DeviceTransportKey,
    /// ML-DSA-65 signature over the exact deployment, request sequence and binding.
    pub proof: [u8; SIGNATURE_BYTES],
}

impl DeviceTransportEnrollment {
    /// Prove possession before requesting an operator's approval.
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
            key: DeviceTransportKey {
                genesis_id: *genesis,
                admission,
                public_key: signer.public_key(),
            },
            proof: [0; SIGNATURE_BYTES],
        };
        enrollment.proof = signer.sign(&enrollment.message(sequence), rng)?;
        Ok(enrollment)
    }

    /// Encode the fixed-width payload for the operator administration command.
    pub fn encode(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("fixed transport enrollment fields always encode")
    }

    /// Decode the fixed-width enrollment carried by the joining device.
    pub fn decode(bytes: &[u8]) -> std::io::Result<Self> {
        if bytes.len() != ENROLLMENT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid device transport enrollment length",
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
    /// Return the credential of a currently listed device, if enrolled for this admission.
    pub fn device_transport(
        &self,
        device: &[u8; 32],
    ) -> std::result::Result<Option<DeviceTransportKey>, DeviceError> {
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
            .get_ref(&device_transport_key(device))
            .map(DeviceTransportKey::decode)
            .transpose()?
            .filter(|key| key.admission == member.admission))
    }

    /// Validate that snapshot records describe only keys bound to active admissions.
    pub fn validate_restored_device_transport(&self) -> std::result::Result<(), DeviceError> {
        for (storage_key, encoded) in self.store.prefix_iter(DEVICE_TRANSPORT_PREFIX) {
            let device = storage_key[DEVICE_TRANSPORT_PREFIX.len()..]
                .try_into()
                .map_err(|_| DeviceError::Corrupt("invalid device transport record key"))?;
            let key = DeviceTransportKey::decode(encoded)?;
            if self.device_transport(device)?.as_ref() != Some(&key)
                || self.mldsa65_key_binding(&key.public_key) != Some(key.binding(device).as_slice())
            {
                return Err(DeviceError::Corrupt(
                    "transport key has no matching device admission",
                ));
            }
        }
        Ok(())
    }

    pub(in crate::vera) fn enroll_device_transport(
        &mut self,
        bytes: &[u8],
        genesis: &[u8; 32],
        sequence: u64,
    ) -> Result<()> {
        let enrollment = DeviceTransportEnrollment::decode(bytes).map_err(invalid)?;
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
                "transport enrollment must match an active device admission",
            ));
        }
        enrollment.verify_possession(sequence).map_err(invalid)?;
        let encoded = borsh::to_vec(&enrollment.key)
            .map_err(|error| VeraError::Corrupt(error.to_string()))?;
        let binding = enrollment.key.binding(&enrollment.device);
        if self.has_command_public_key(&enrollment.key.public_key)? {
            return Err(invalid("device transport must use a dedicated key"));
        }
        if !self.claim_mldsa65_key(&enrollment.key.public_key, &binding)? {
            return Err(invalid("device transport key was already enrolled"));
        }
        self.store
            .put(&device_transport_key(&enrollment.device), encoded);
        Ok(())
    }
}

fn invalid(reason: impl std::fmt::Display) -> VeraError {
    VeraError::InvalidAdministrativeRequest {
        reason: reason.to_string(),
    }
}
