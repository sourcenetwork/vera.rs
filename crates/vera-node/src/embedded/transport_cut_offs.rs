//! The devices and validators an active device is about to cut off when a
//! transport change takes hold.

use super::EmbeddedNode;
use crate::{TransportCutOff, TransportCutOffs};

impl EmbeddedNode {
    /// The peers this node stops admitting at the next epoch: during the
    /// epoch a transport directory takes effect, each backup without a
    /// certified device transport binding, and each peer still connected
    /// only over the classical suite, with the epoch it is cut off from.
    ///
    /// A peer is listed from shortly after the epoch of the change begins
    /// until the next epoch evicts its suite; the node also logs a warning
    /// naming it and the epoch. The list is empty on a node that runs
    /// without peers. Nothing is stored. A host that wants to keep the
    /// device enrolls its transport key (`EnrollDeviceTransportKey`) and
    /// gives it the seed before the epoch named.
    #[must_use]
    pub fn transport_cut_offs(&self) -> Vec<TransportCutOff> {
        self.node.cut_offs.current()
    }

    /// Watch the peers [`Self::transport_cut_offs`] lists: read them, or
    /// wait until one is listed with [`TransportCutOffs::due`].
    ///
    /// The watch does not borrow the node. A node restarted by
    /// [`Self::take_over`] or [`Self::follow`] reports to a new watch, so
    /// the host takes it again after a switch.
    #[must_use]
    pub fn transport_cut_off_watch(&self) -> TransportCutOffs {
        self.node.cut_offs.clone()
    }
}
