//! Admission and removal of devices, authorized by the operator policy.

use super::{
    DeviceError, DeviceRecord, MAX_DEVICE_RECORDS, MAX_DEVICES, device_transport_key,
    device_voter_key, valid_device_key,
};
use crate::kv_store::ModuleKvStore as _;
use crate::vera::VeraModule;

type Result<T> = std::result::Result<T, DeviceError>;

impl VeraModule {
    /// List `device` from the block at `height` on.
    ///
    /// A removed device is admitted again under a new admission. A new record
    /// beyond the most the list keeps first drops the removed record with the
    /// lowest admission, so a certificate that device approved stops verifying.
    pub(in crate::vera) fn add_device(&mut self, device: &[u8; 32], height: u64) -> Result<()> {
        if !valid_device_key(device) {
            return Err(DeviceError::InvalidKey);
        }
        let devices = self.devices()?;
        let existing = devices.get(device);
        if existing.is_some_and(|entry| entry.removed.is_none()) {
            return Err(DeviceError::AlreadyListed);
        }
        if devices.listed().count() >= MAX_DEVICES {
            return Err(DeviceError::Full);
        }
        if existing.is_none() && devices.entries().len() >= MAX_DEVICE_RECORDS {
            let oldest = devices
                .entries()
                .iter()
                .filter(|entry| entry.removed.is_some())
                .min_by_key(|entry| entry.admission)
                .ok_or(DeviceError::Corrupt("device records exceed the list"))?;
            self.delete_device(&oldest.device.0);
        }
        let admission = self.next_device_admission()?;
        self.put_device(
            device,
            &DeviceRecord {
                admission,
                admitted: height,
                removed: None,
            },
        );
        Ok(())
    }

    /// Remove the listed `device` in the block at `height`, keeping its record.
    ///
    /// The device that proposed the block holds its term: removing it would
    /// take its voter key out of the next committee and leave the home
    /// without finality until a term change. The owner moves the term to
    /// another device first.
    pub(in crate::vera) fn remove_device(&mut self, device: &[u8; 32], height: u64) -> Result<()> {
        let devices = self.devices()?;
        let entry = devices
            .get(device)
            .filter(|entry| entry.removed.is_none())
            .ok_or(DeviceError::NotListed)?;
        if self.block_proposer() == Some(*device) {
            return Err(DeviceError::TermHolder);
        }
        let voters = self.device_voters()?;
        if voters.len() == 1 && voters[0].0 == *device {
            return Err(DeviceError::LastVoter);
        }
        // The successor's roster can already be frozen before the registry switches.
        if self
            .pending_solo_successor()
            .map_err(|_| DeviceError::Corrupt("unreadable staged solo successor"))?
            .is_some_and(|pending| pending.binding.scope.nominated_device == *device)
        {
            return Err(DeviceError::PendingSoloSuccessor);
        }
        self.put_device(
            device,
            &DeviceRecord {
                removed: Some(height),
                ..entry.record()
            },
        );
        self.store.delete(&device_transport_key(device));
        self.store.delete(&device_voter_key(device));
        Ok(())
    }

    /// Install the genesis devices in the order given. The list must be empty.
    pub fn seed_devices(&mut self, devices: impl IntoIterator<Item = [u8; 32]>) -> Result<()> {
        if !self.devices()?.entries().is_empty() {
            return Err(DeviceError::Seeded);
        }
        for device in devices {
            self.add_device(&device, 0)?;
        }
        Ok(())
    }
}
