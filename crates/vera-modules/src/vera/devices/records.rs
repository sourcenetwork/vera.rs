//! The device list with the transport keys its devices hold, read in one
//! complete pass over the device records.

use std::collections::BTreeMap;

use super::{DEVICE_PREFIX, DEVICE_TRANSPORT_PREFIX, DeviceError, DeviceSet, DeviceTransportKey};
use crate::vera::VeraModule;

/// Prefix of every device record: memberships, transport keys, voter keys
/// and the admission count. One complete read of it shows the device list
/// and its transport keys at one root.
pub const DEVICE_RECORDS_PREFIX: &[u8] = b"device/";

/// The device list and the admission each transport key was enrolled for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceRecords {
    /// Every device record, removed ones included.
    pub devices: DeviceSet,
    transport: BTreeMap<[u8; 32], u64>,
}

impl DeviceRecords {
    /// Decode a complete read of [`DEVICE_RECORDS_PREFIX`], as stored keys and
    /// values in key order. Records other than memberships and transport
    /// keys are skipped; a membership or transport key that does not decode
    /// is refused.
    pub fn decode_records<'a>(
        records: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<Self, DeviceError> {
        let mut members = Vec::new();
        let mut transport = BTreeMap::new();
        for (key, value) in records {
            if key.starts_with(DEVICE_PREFIX) {
                members.push((key, value));
            } else if let Some(device) = key.strip_prefix(DEVICE_TRANSPORT_PREFIX) {
                let device = <[u8; 32]>::try_from(device)
                    .map_err(|_| DeviceError::Corrupt("invalid device transport record key"))?;
                transport.insert(device, DeviceTransportKey::decode(value)?.admission);
            }
        }
        Ok(Self {
            devices: DeviceSet::decode_records(members.into_iter())?,
            transport,
        })
    }

    /// Whether at least one device is listed and every listed device holds a
    /// transport key enrolled for its current admission. Devices approve
    /// such a list's term changes with hybrid approvals only.
    #[must_use]
    pub fn hybrid_only(&self) -> bool {
        let mut listed = self
            .devices
            .entries()
            .iter()
            .filter(|entry| entry.removed.is_none())
            .peekable();
        listed.peek().is_some()
            && listed.all(|entry| self.transport.get(&entry.device.0) == Some(&entry.admission))
    }
}

impl VeraModule {
    /// Every device record and the transport keys of the listed devices.
    pub fn device_records(&self) -> Result<DeviceRecords, DeviceError> {
        DeviceRecords::decode_records(self.store.prefix_iter(DEVICE_RECORDS_PREFIX))
    }
}

#[cfg(test)]
#[path = "records_tests.rs"]
mod tests;
