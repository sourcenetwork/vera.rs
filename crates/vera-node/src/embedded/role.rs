//! What a device does in its account's deployment.

use std::net::SocketAddr;

use crate::DeviceKey;

/// The part an embedded node takes in the deployment it opens.
#[derive(Clone, Debug, Default)]
pub enum DeviceRole {
    /// The deployment's validator: it proposes and finalizes every block,
    /// under its own device key and the voter key the home's committee lists.
    #[default]
    Active,
    /// A follower of the active device. See [`Backup`].
    Backup(Box<Backup>),
}

/// What a backup needs to follow its account's deployment.
///
/// A backup holds the deployment's genesis record and no other device's key.
/// It verifies each finalized block against the committee of its epoch, which
/// starts from the genesis record, re-executes it, and serves reads and proofs
/// from the result. It proposes nothing, votes for nothing and refuses
/// submissions.
#[derive(Clone, Debug)]
pub struct Backup {
    /// The deployment's genesis record, as [`crate::EmbeddedNode::record`] returns it.
    pub record: Vec<u8>,
    /// Where the active device's consensus listener is reached.
    pub active: SocketAddr,
    /// This device's transport key, which the active device lists among its
    /// backups. `None` keeps one in `transport.key` in the data directory,
    /// created on first use.
    pub transport_key: Option<DeviceKey>,
    /// The host knows no device answers at `active`, as when the account
    /// recovers the deployment on this device while the active one is lost.
    ///
    /// A backup that reopens its directory otherwise waits for the
    /// committees the device it follows sends, until none has arrived for
    /// three seconds (at most 30 while they keep arriving), and then asks
    /// that device where the deployment stands, for up to 30 seconds, so
    /// that one that fell behind what that device retains synchronizes by
    /// snapshot again. With this set the start skips both waits and proceeds
    /// as it does when the question goes unanswered. Nothing else changes:
    /// the node verifies every block, certificate and committee as before,
    /// and still follows the active device should it answer later. A start
    /// that must synchronize (an empty directory, an interrupted
    /// synchronization) waits as before.
    ///
    /// Set it for an offline recovery start only, with
    /// `transport.proof_rpc` left `None`, and clear it for every later start
    /// with a device to follow: a backup that fell behind retention re-arms
    /// snapshot synchronization only at a start that asks.
    pub offline: bool,
}
