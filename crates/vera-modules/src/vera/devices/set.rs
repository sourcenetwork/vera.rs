//! The device list as read from state.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use super::{DEVICE_PREFIX, DeviceError, DeviceRecord, record};
use crate::vera::VeraModule;

/// One device record with the transport key it is stored under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEntry {
    /// The device's transport key.
    pub device: B256,
    /// Admission the record was created by.
    pub admission: u64,
    /// Height of the block that admitted the device; 0 for a genesis device.
    pub admitted: u64,
    /// Height of the block that removed the device, while its record is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<u64>,
}

/// Every device record of a deployment, removed ones included, in key order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<DeviceEntry>", into = "Vec<DeviceEntry>")]
pub struct DeviceSet {
    entries: Vec<DeviceEntry>,
}

impl DeviceSet {
    /// Decode the records of a complete read of [`DEVICE_PREFIX`], as stored
    /// keys and values in key order. A key or value that is not a device
    /// record, or a key out of order, is refused.
    pub fn decode_records<'a>(
        records: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<Self, DeviceError> {
        records
            .map(|(key, value)| {
                record::decode(key, value).map(|(device, record)| DeviceEntry {
                    device: B256::from(device),
                    admission: record.admission,
                    admitted: record.admitted,
                    removed: record.removed,
                })
            })
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
    }

    /// Every record, removed ones included, in key order.
    #[must_use]
    pub fn entries(&self) -> &[DeviceEntry] {
        &self.entries
    }

    /// Transport keys of the devices listed now, in key order.
    pub fn listed(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.removed.is_none())
            .map(|entry| entry.device.0)
    }

    /// The record of `device`, listed or removed.
    #[must_use]
    pub fn get(&self, device: &[u8; 32]) -> Option<&DeviceEntry> {
        self.entries
            .binary_search_by(|entry| entry.device.0.cmp(device))
            .ok()
            .map(|index| &self.entries[index])
    }

    /// Whether `device` approves, or may hold, a term certificate with a cut
    /// at `cut_height` that starts `certificate_term`, when this list was read
    /// at a revision whose block is in `read_term`.
    ///
    /// The list that judges a certificate is the one at its cut: the device
    /// was admitted at or below the cut and not removed at or below it. A
    /// removal above the cut leaves the device counting only for a reader
    /// whose state entered the certificate's term, where the removal happened
    /// after the switch. A reader still below that term holds the removal in
    /// a block the certificate would void, and a certificate does not void
    /// the removal of a device that approved it.
    #[must_use]
    pub fn counts(
        &self,
        device: &[u8; 32],
        cut_height: u64,
        certificate_term: u64,
        read_term: u64,
    ) -> bool {
        self.get(device).is_some_and(|entry| {
            entry.admitted <= cut_height
                && entry
                    .removed
                    .is_none_or(|removed| removed > cut_height && read_term >= certificate_term)
        })
    }

    /// How many devices count for a term certificate, by [`Self::counts`]:
    /// a device certificate needs a majority of them.
    #[must_use]
    pub fn counting(&self, cut_height: u64, certificate_term: u64, read_term: u64) -> usize {
        self.entries
            .iter()
            .filter(|entry| self.counts(&entry.device.0, cut_height, certificate_term, read_term))
            .count()
    }
}

impl TryFrom<Vec<DeviceEntry>> for DeviceSet {
    type Error = DeviceError;

    fn try_from(entries: Vec<DeviceEntry>) -> Result<Self, Self::Error> {
        if entries.len() > super::MAX_DEVICE_RECORDS
            || entries
                .windows(2)
                .any(|pair| pair[0].device >= pair[1].device)
        {
            return Err(DeviceError::Corrupt("device records are not a device list"));
        }
        if entries.iter().any(|entry| {
            !super::valid_device_key(&entry.device.0)
                || entry
                    .removed
                    .is_some_and(|removed| removed < entry.admitted)
        }) {
            return Err(DeviceError::Corrupt("device record is malformed"));
        }
        Ok(Self { entries })
    }
}

impl From<DeviceSet> for Vec<DeviceEntry> {
    fn from(set: DeviceSet) -> Self {
        set.entries
    }
}

impl DeviceEntry {
    pub(super) const fn record(&self) -> DeviceRecord {
        DeviceRecord {
            admission: self.admission,
            admitted: self.admitted,
            removed: self.removed,
        }
    }
}

impl VeraModule {
    /// Every device record in key order.
    pub fn devices(&self) -> Result<DeviceSet, DeviceError> {
        DeviceSet::decode_records(self.store.prefix_iter(DEVICE_PREFIX))
    }
}
