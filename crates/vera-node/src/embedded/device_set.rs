//! Changing the account's devices while the node runs.

use std::collections::HashSet;

use vera_domain::PublicKey;

use super::{EmbedError, EmbeddedNode, launch::admitted};
use crate::{Device, DeviceRefusal};

impl EmbeddedNode {
    /// Replace [`super::EmbeddedConfig::backups`] and
    /// [`crate::Switching::devices`] on the running node.
    ///
    /// An active device admits a newly listed device at once, so a backup
    /// started against it catches up, and disconnects and refuses a device
    /// no longer listed. A backup admits no device; it takes the new list
    /// for the handovers, takeovers and follows it is asked for. On either,
    /// [`Self::take_over`] and [`Self::follow`] start the node again with the
    /// new list. Nothing is stored: a later [`Self::start`] takes the lists
    /// its configuration names.
    ///
    /// A refused set changes nothing. The holder of the newest term this
    /// device knows of, and the successor of a handover it announced, stay
    /// listed. A node that started with neither a backup nor switching has
    /// peer channels sized for no peer and admits no device.
    pub async fn set_devices(
        &mut self,
        backups: Vec<PublicKey>,
        devices: Vec<Device>,
    ) -> Result<(), EmbedError> {
        self.running()?;
        let config = &self.node.config;
        let switching = match &config.switching {
            Some(switching) => switching,
            None if devices.is_empty() => {
                return self.admit(backups, devices).await;
            }
            None => return Err(DeviceRefusal::NotSwitching.into()),
        };
        let this = switching.device_key.public_key();
        if devices.iter().any(|device| device.key == this) {
            return Err(DeviceRefusal::ListsItself.into());
        }
        let mut listed = HashSet::new();
        if let Some(device) = devices.iter().find(|device| !listed.insert(&device.key)) {
            return Err(DeviceRefusal::Duplicate(Box::new(device.key.clone())).into());
        }
        self.admit(backups, devices).await
    }

    async fn admit(
        &mut self,
        backups: Vec<PublicKey>,
        devices: Vec<Device>,
    ) -> Result<(), EmbedError> {
        let mut config = self.node.config.clone();
        config.backups = backups;
        if let Some(switching) = &mut config.switching {
            switching.devices = devices.clone();
        }
        let keys = admitted(&config.backups, config.switching.as_ref());
        if !self.node.backup {
            self.node.devices.check(&keys)?;
        }
        self.node.term.set_devices(devices).await?;
        if !self.node.backup {
            self.node.devices.replace(keys)?;
        }
        self.node.config = config;
        Ok(())
    }
}
