//! A device's approval of a term change, for the host that collects two.

use vera_domain::{DeviceApproval, TermChange};

use super::{EmbedError, EmbeddedNode};

impl EmbeddedNode {
    /// Approve `change` with this device's transport key, for a certificate
    /// two listed devices approve in place of the operators
    /// ([`vera_domain::TermCertificate::by_devices`]).
    ///
    /// The active device approves only the change of the handover it
    /// announced, and is refused with [`crate::TermRefusal::Active`] otherwise. A
    /// backup approves a change whose holder its state lists
    /// ([`crate::TermRefusal::UnknownDevice`]) and whose cut voids none of its
    /// blocks: its newest block is at or below the cut
    /// ([`crate::TermRefusal::NotAtCut`]) and, at the cut's height, is the cut
    /// ([`crate::TermRefusal::Diverged`]). Either refuses another deployment's
    /// change and a term not above the newest it holds or has seen
    /// ([`crate::TermRefusal::Stale`]).
    ///
    /// A device approves one change per term. It stores the change before
    /// it signs, returns the same approval when asked for that change again,
    /// and refuses any other change for the term and any change for a lower
    /// term with [`crate::TermRefusal::Approved`], until it accepts a certificate
    /// of that term or a later one. [`Self::hand_over`] and
    /// [`Self::takeover_change`] name a term past one the device approved
    /// another change for.
    ///
    /// After a switch that failed or was dropped midway the call fails with
    /// [`EmbedError::Interrupted`], like the other calls that switch.
    pub async fn approve_term(&self, change: &TermChange) -> Result<DeviceApproval, EmbedError> {
        self.running()?;
        Ok(self.node.term.approve(*change).await?)
    }
}
