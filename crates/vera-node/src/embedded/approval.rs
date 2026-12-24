//! A device's approval of a term change, for the host that collects a
//! majority of the account's devices.

use vera_domain::{DeviceApproval, TermChange};

use super::{EmbedError, EmbeddedNode};

impl EmbeddedNode {
    /// Approve `change` with this device's transport key, for a certificate
    /// a majority of the listed devices approves in place of the operators
    /// ([`vera_domain::TermCertificate::by_devices`]). The host collects
    /// [`Self::term_approvals_required`] approvals, this device's among
    /// them when it counts; the node signs only its own.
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

    /// How many device approvals a certificate of `change` by devices needs:
    /// a majority, `n / 2 + 1`, of the `n` devices that count at its cut,
    /// and never fewer than two ([`vera_domain::term_device_quorum`]).
    ///
    /// The count is the one this node verifies a certificate with: devices
    /// the device list in its finalized state holds as admitted at or below
    /// the cut and not removed at or below it, read in the term of its
    /// newest block. With one device counting, devices certify nothing and
    /// the operator policy approves. The operator policy may approve any
    /// change in place of the devices.
    ///
    /// A hybrid certificate counts the devices listed in state at the cut;
    /// [`vera_permission::HybridTermEvidence::required`] reads it from the
    /// evidence the approvals are made with.
    pub async fn term_approvals_required(&self, change: &TermChange) -> Result<usize, EmbedError> {
        self.running()?;
        Ok(self.node.term.required(*change).await?)
    }
}

#[cfg(feature = "post-quantum")]
impl EmbeddedNode {
    /// Approve an exact finalized cut with the device's enrolled hybrid keys.
    ///
    /// Supply credential proofs for this device and the nominated holder in
    /// ascending device order. If this device is the holder, supply one proof.
    /// Classical and hybrid approvals share the same durable term journal.
    pub async fn approve_hybrid_term(
        &self,
        change: &TermChange,
        evidence: vera_permission::HybridTermEvidence,
    ) -> Result<vera_domain::HybridDeviceApproval, EmbedError> {
        self.running()?;
        Ok(self.node.term.approve_hybrid(*change, evidence).await?)
    }
}
