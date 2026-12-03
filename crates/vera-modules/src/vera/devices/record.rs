//! Stored device records and their keys.

use borsh::{BorshDeserialize, BorshSerialize};

use super::DeviceError;
use crate::kv_store::ModuleKvStore as _;
use crate::vera::VeraModule;

/// Prefix of the device records in the identity partition; the 32-byte
/// transport key follows it.
pub const DEVICE_PREFIX: &[u8] = b"device/member/";
const ADMISSIONS_KEY: &[u8] = b"device/admissions";

/// One device, stored under its transport key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DeviceRecord {
    /// Admission this record was created by. Every admission takes the next
    /// number of a count that removal never lowers.
    pub admission: u64,
    /// Height of the block that admitted the device; 0 for a genesis device.
    pub admitted: u64,
    /// Height of the block that removed the device, while its record is kept.
    pub removed: Option<u64>,
}

/// Storage key of the record of the device with transport key `device`.
#[must_use]
pub fn device_key(device: &[u8; 32]) -> Vec<u8> {
    [DEVICE_PREFIX, device.as_slice()].concat()
}

pub(super) fn decode(key: &[u8], value: &[u8]) -> Result<([u8; 32], DeviceRecord), DeviceError> {
    let device = key
        .strip_prefix(DEVICE_PREFIX)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .filter(super::valid_device_key)
        .ok_or(DeviceError::Corrupt("device key is not an Ed25519 key"))?;
    let record: DeviceRecord = borsh::from_slice(value)
        .map_err(|_| DeviceError::Corrupt("device record does not decode"))?;
    if record
        .removed
        .is_some_and(|removed| removed < record.admitted)
    {
        return Err(DeviceError::Corrupt(
            "device record is removed below its admission",
        ));
    }
    Ok((device, record))
}

impl VeraModule {
    pub(super) fn put_device(&mut self, device: &[u8; 32], record: &DeviceRecord) {
        let value = borsh::to_vec(record).expect("device records serialize");
        self.store.put(&device_key(device), value);
    }

    pub(super) fn delete_device(&mut self, device: &[u8; 32]) {
        self.store.delete(&device_key(device));
    }

    /// Take the next admission number. The count is never reset.
    pub(super) fn next_device_admission(&mut self) -> Result<u64, DeviceError> {
        let admission = match self.store.get_ref(ADMISSIONS_KEY) {
            None => 0,
            Some(value) => u64::from_be_bytes(
                value
                    .try_into()
                    .map_err(|_| DeviceError::Corrupt("admission count does not decode"))?,
            ),
        };
        let next = admission.checked_add(1).ok_or(DeviceError::Exhausted)?;
        self.store.put(ADMISSIONS_KEY, next.to_be_bytes().to_vec());
        Ok(admission)
    }
}
