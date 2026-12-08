//! What a device needs to give the deployment to another device or take it.

use std::{net::SocketAddr, time::Duration};

use vera_domain::PublicKey;

use crate::DeviceKey;

/// One of the account's other devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// The device's transport key, which term certificates name it by.
    pub key: PublicKey,
    /// Where its consensus listener is reached while it is the active device.
    pub address: SocketAddr,
}

/// The account's devices, as one of them sees them.
///
/// With this set, a device can hand the deployment over, take it over with a
/// term certificate, and follow the device that holds a later term.
#[derive(Clone, Debug)]
pub struct Switching {
    /// This device's transport key: its name in term certificates and its
    /// network key while it is a backup.
    pub device_key: DeviceKey,
    /// The account's other devices and where each is reached. The active
    /// device admits each as a backup unless the device list in state holds
    /// it as removed, and asks, hands over to and follows only those.
    pub devices: Vec<Device>,
    /// Longest gap in this device's own blocks after which it asks the other
    /// devices for the current term before it proposes again. A device that
    /// lists others also asks before its first proposal after every start,
    /// whatever the age of its newest block.
    pub freshness: Duration,
    /// Longest the active device waits for an answer to that question, and
    /// for a successor to confirm it holds the final block of a handover.
    pub answer_timeout: Duration,
}

impl Switching {
    /// The gap a verifying client accepts a finalized state for.
    pub const FRESHNESS: Duration = Duration::from_secs(30);
    /// Default wait for another device's answer.
    pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(3);

    /// Defaults for a device that knows `devices` under `device_key`.
    #[must_use]
    pub const fn new(device_key: DeviceKey, devices: Vec<Device>) -> Self {
        Self {
            device_key,
            devices,
            freshness: Self::FRESHNESS,
            answer_timeout: Self::ANSWER_TIMEOUT,
        }
    }

    pub(crate) fn device(&self, key: &PublicKey) -> Option<&Device> {
        self.devices.iter().find(|device| device.key == *key)
    }
}
