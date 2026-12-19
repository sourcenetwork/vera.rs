//! Where a backup's active device is reached, as that device announces it.

use std::net::SocketAddr;

use super::EmbeddedNode;

impl EmbeddedNode {
    /// The address the active device last announced for its consensus
    /// listener to this backup, or `None` before an announcement and on the
    /// active device.
    ///
    /// The active device announces itself to every device its host gave an
    /// address for ([`crate::Switching::devices`]), also to one that dials
    /// an address the active device no longer has: the backup then connects
    /// at the announced address without a call from its host. The backup
    /// takes an announcement signed by a device that the device list in its
    /// state lists and that holds the term it follows.
    ///
    /// Nothing is stored. A host that keeps the address passes it to
    /// [`super::EmbeddedConfig::backup`] and [`Self::set_devices`] at the
    /// next start; one that does not is found again by the active device, as
    /// long as its own address is the one the active device's host has.
    #[must_use]
    pub fn active_address(&self) -> Option<SocketAddr> {
        self.node.term.active_address()
    }

    /// Wait for a verified announcement, including one already received.
    /// A backup may receive the configured address without a change of address.
    /// Like [`Self::active_moved`], this stays pending on an active device.
    pub async fn wait_for_active_address(&self) -> SocketAddr {
        self.node.term.active_moved(None).await
    }

    /// Resolves once the active device has announced an address other than
    /// `known`, with that address. The host passes the address it holds for
    /// the active device and stores the one it gets.
    ///
    /// It does not resolve on the active device, nor on a node a switch left
    /// stopped.
    pub async fn active_moved(&self, known: SocketAddr) -> SocketAddr {
        self.node.term.active_moved(Some(known)).await
    }
}
