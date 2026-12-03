//! A device's approval of a term change, for the host that collects two.

use vera_domain::{DeviceApproval, TermChange};

use super::EmbeddedNode;
use crate::TermRefusal;

impl EmbeddedNode {
    /// Approve `change` with this device's transport key, for a certificate
    /// two listed devices approve in place of the operators
    /// ([`vera_domain::TermCertificate::by_devices`]).
    ///
    /// The active device approves only the change of the handover it
    /// announced, and is refused with [`TermRefusal::Active`] otherwise. A
    /// backup approves a change whose holder its state lists
    /// ([`TermRefusal::UnknownDevice`]) and whose cut voids none of its
    /// blocks: its newest block is at or below the cut
    /// ([`TermRefusal::NotAtCut`]) and, at the cut's height, is the cut
    /// ([`TermRefusal::Diverged`]). Either refuses another deployment's
    /// change and a term not above the newest it holds or has seen
    /// ([`TermRefusal::Stale`]). Nothing is stored.
    pub async fn approve_term(&self, change: &TermChange) -> Result<DeviceApproval, TermRefusal> {
        if self.interrupted {
            return Err(TermRefusal::Stopped);
        }
        self.node.term.approve(*change).await
    }
}
