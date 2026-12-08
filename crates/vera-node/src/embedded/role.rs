//! What a device does in its account's deployment.

use std::net::SocketAddr;

use crate::DeviceKey;

/// The part an embedded node takes in the deployment it opens.
#[derive(Clone, Debug, Default)]
pub enum DeviceRole {
    /// The deployment's validator: it proposes and finalizes every block.
    #[default]
    Active,
    /// A follower of the active device. See [`Backup`].
    Backup(Box<Backup>),
    /// The validator a published committee names: the device votes under
    /// its own device key and the ML-DSA-65 voter key it generated itself.
    /// See [`Successor`].
    Successor(Box<Successor>),
}

/// What a device needs to validate after a keyless switch.
///
/// The device holds the deployment's genesis record, its device key
/// ([`crate::Switching::device_key`]) and the voter seed it staged when it
/// was nominated, in `mldsa65-voters/` of its directory. It holds no key of
/// another device and no consensus share: from ML-DSA activation the share
/// signs no finality, and the ceremonies that would deal one stay silent.
/// It validates the epochs whose committee names its device key and refuses
/// to start in any other.
#[derive(Clone, Debug)]
pub struct Successor {
    /// The deployment's genesis record, as [`crate::SoloDeployment::record`] returns it.
    pub record: Vec<u8>,
}

/// What a backup needs to follow its account's deployment.
///
/// A backup holds the deployment's genesis record and none of its key
/// material. It verifies each finalized block against the consensus key the
/// record names, re-executes it, and serves reads and proofs from the result.
/// It proposes nothing, votes for nothing and refuses submissions.
#[derive(Clone, Debug)]
pub struct Backup {
    /// The deployment's genesis record, as [`crate::SoloDeployment::record`] returns it.
    pub record: Vec<u8>,
    /// Where the active device's consensus listener is reached.
    pub active: SocketAddr,
    /// This device's transport key, which the active device lists among its
    /// backups. `None` keeps one in `transport.key` in the data directory,
    /// created on first use.
    pub transport_key: Option<DeviceKey>,
}
