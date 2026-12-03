//! Changing the account's devices while the node runs.

use std::collections::HashSet;

use vera_domain::PublicKey;

use vera_modules::vera::devices::DeviceSet;

use super::{EmbedError, EmbeddedNode};
use crate::{Device, DeviceRefusal};

impl EmbeddedNode {
    /// Replace [`super::EmbeddedConfig::backups`] and
    /// [`crate::Switching::devices`] on the running node: the keys the host
    /// pre-admits and the addresses it reaches the account's devices at.
    ///
    /// The device list in finalized state decides for every key it holds a
    /// record of: the node admits a device state lists whether or not it is
    /// named here, and refuses one state holds as removed although it is. A
    /// key state holds no record of is admitted while it is named here, so a
    /// new device connects and catches up before the block that lists it;
    /// such a device has no say in a term change.
    ///
    /// An active device admits a newly named device at once and disconnects
    /// one that is neither named nor listed. A backup admits no device; it
    /// takes the addresses for the handovers, takeovers and follows it is
    /// asked for. On either, [`Self::take_over`] and [`Self::follow`] start
    /// the node again with the new lists. Nothing is stored: a later
    /// [`Self::start`] takes the lists its configuration names.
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
        config.backups.clone_from(&backups);
        if let Some(switching) = &mut config.switching {
            switching.devices.clone_from(&devices);
        }
        self.node.term.set_devices(devices.clone()).await?;
        self.node.roster.name(backups, devices)?;
        self.node.config = config;
        Ok(())
    }

    /// The device list in this node's finalized state: every record,
    /// removed ones included.
    ///
    /// The operators admit and remove devices with administrative requests.
    /// The node admits, asks, hands over to and follows by this list, and
    /// reads it again after each finalized block that carries requests.
    ///
    /// A start reads the list before it returns. A node whose read failed
    /// answers [`EmbedError::DeviceListUnread`] until a later read succeeds.
    pub fn devices(&self) -> Result<DeviceSet, EmbedError> {
        self.running()?;
        self.node.roster.state().ok_or(EmbedError::DeviceListUnread)
    }
}
