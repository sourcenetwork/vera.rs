//! Why a running node keeps the devices it has.

use alloy_primitives::B256;
use vera_domain::PublicKey;

/// Why a running node refused a new set of the account's devices. A refused
/// set changes nothing.
#[derive(Debug, thiserror::Error)]
pub enum DeviceRefusal {
    /// Devices that can take the deployment over need
    /// [`crate::EmbeddedConfig::switching`].
    #[error("switching the active device is not configured")]
    NotSwitching,
    /// [`crate::Switching::devices`] names this device's own transport key.
    #[error("a device does not list itself")]
    ListsItself,
    /// A device is listed twice.
    #[error("device {0} is listed twice")]
    Duplicate(Box<PublicKey>),
    /// The device that holds the newest term this device knows of stays
    /// listed: this device follows it, or will.
    #[error("device {0} holds the newest term this device knows of")]
    Holder(B256),
    /// The successor of the handover this device announced stays listed
    /// until the handover is certified or resumed.
    #[error("device {0} is the successor of the announced handover")]
    Successor(B256),
    /// The devices and the committee exceed the peers a tracked set holds.
    #[error("{devices} devices and the committee exceed the {capacity} peers a set tracks")]
    Capacity {
        /// The devices the set would admit.
        devices: usize,
        /// The peers a tracked set holds, this node included.
        capacity: usize,
    },
    /// The node started with no peer, and its peer channels are sized for
    /// none: a device would catch up one fetch timeout per block. It is
    /// started again with [`crate::EmbeddedConfig::switching`] or a backup
    /// listed.
    #[error("the node started without peers and has no channel capacity for devices")]
    NoPeerChannels,
    /// The node stopped before it took the set.
    #[error("the node stopped")]
    Stopped,
}
