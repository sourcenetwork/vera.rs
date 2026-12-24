//! Term certificates checked against a deployment's operator policy and devices.

use alloy_primitives::B256;
use vera_crypto::webauthn::Assertion;
use vera_domain::{MAX_TERM_CERTIFICATE_BYTES, TermApproval, TermCertificate, TermError};
use vera_modules::vera::administration::OperatorPolicy;
use vera_modules::vera::devices::DeviceSet;

/// What approves a deployment's term certificates.
#[derive(Clone, Copy, Debug)]
pub struct TermPolicy<'a> {
    /// The deployment's operator policy.
    pub operators: &'a OperatorPolicy,
    /// The devices a majority of which approves a certificate.
    pub devices: TermDevices<'a>,
}

/// The devices that count for a term certificate.
#[derive(Clone, Copy, Debug)]
pub enum TermDevices<'a> {
    /// The device list of a deployment's own state, read at a revision whose
    /// block is in `term`. [`DeviceSet::counts`] judges each device against
    /// the certificate's cut.
    Listed {
        /// Every device record at the revision read.
        devices: &'a DeviceSet,
        /// Term of the block of the revision read.
        term: u64,
        /// Every listed device held a transport key at the revision read
        /// ([`vera_modules::vera::devices::DeviceRecords::hybrid_only`]):
        /// devices approve only hybrid certificates, so a certificate with
        /// device approvals is refused.
        hybrid_only: bool,
    },
    /// The device keys an anchoring deployment registered for a deployment.
    /// Every one counts at any cut.
    Registered(&'a [B256]),
}

impl TermDevices<'_> {
    /// Recheck an already authenticated device certificate against a newer
    /// roster before installing it. Operator approvals do not rely on this list.
    pub fn check_classical(&self, certificate: &TermCertificate) -> Result<(), TermError> {
        if certificate.devices.is_empty() {
            return Ok(());
        }
        if let Self::Listed {
            devices,
            hybrid_only: true,
            ..
        } = self
        {
            return Err(TermError::HybridDevices {
                listed: devices.listed().count(),
            });
        }
        let holder = certificate.change.holder;
        if !self.counts(&holder, certificate) {
            return Err(TermError::Holder(holder));
        }
        for approval in &certificate.devices {
            if !self.counts(&approval.device, certificate) {
                return Err(TermError::Device(approval.device));
            }
        }
        let required = self.required(certificate);
        if certificate.devices.len() < required {
            return Err(TermError::Devices { required });
        }
        Ok(())
    }

    fn counts(&self, device: &B256, certificate: &TermCertificate) -> bool {
        match self {
            Self::Listed { devices, term, .. } => devices.counts(
                &device.0,
                certificate.change.cut.height,
                certificate.change.term,
                *term,
            ),
            Self::Registered(devices) => devices.contains(device),
        }
    }

    /// How many devices count for `certificate`: a device certificate needs
    /// [`vera_domain::term_device_quorum`] of this many approvals.
    #[must_use]
    pub fn counting(&self, certificate: &TermCertificate) -> usize {
        match self {
            Self::Listed { devices, term, .. } => devices.counting(
                certificate.change.cut.height,
                certificate.change.term,
                *term,
            ),
            Self::Registered(devices) => devices.len(),
        }
    }

    /// Device approvals a device certificate for `certificate`'s change
    /// requires: a majority of the devices that count at its cut.
    #[must_use]
    pub fn required(&self, certificate: &TermCertificate) -> usize {
        vera_domain::term_device_quorum(self.counting(certificate))
    }
}

/// Verify that `certificate` records a switch of the active device of the
/// deployment `genesis_id`, approved under `policy`: by its operators, or by
/// a majority of the devices that count at its cut
/// ([`vera_domain::term_device_quorum`]) for a holder that is one of them.
///
/// `policy` must come from state the caller has verified: the certificate
/// carries no key, so a policy taken from an unverified source lets its author
/// approve any switch. A certificate that verifies says who may propose from
/// its term on; it does not say that its cut is a finalized block.
///
/// Once every listed device holds a transport key, devices approve only
/// hybrid certificates: a certificate with device approvals is refused with
/// [`TermError::HybridDevices`], and operators still approve.
///
/// A certificate whose JSON encoding exceeds [`MAX_TERM_CERTIFICATE_BYTES`]
/// does not verify, so a device never holds or sends one that a chain
/// recording terms would refuse.
pub fn verify_term_certificate(
    certificate: &TermCertificate,
    genesis_id: &B256,
    policy: &TermPolicy<'_>,
) -> Result<(), TermError> {
    if serde_json::to_vec(certificate).map_or(true, |json| json.len() > MAX_TERM_CERTIFICATE_BYTES)
    {
        return Err(TermError::TooLarge);
    }
    if let TermDevices::Listed {
        devices,
        hybrid_only: true,
        ..
    } = policy.devices
        && !certificate.devices.is_empty()
    {
        return Err(TermError::HybridDevices {
            listed: devices.listed().count(),
        });
    }
    let operators = policy.operators;
    certificate.verify(
        genesis_id,
        operators.threshold,
        operators.keys.len(),
        |approval, digest| approves_term(operators, approval, digest),
        policy.devices.counting(certificate),
        |device| policy.devices.counts(device, certificate),
    )
}

/// Whether `approval` is the approval of `digest` by the operator it names in
/// `policy`: its signature of the digest, or, when it carries a passkey
/// assertion, its signature of that assertion.
#[must_use]
pub fn approves_term(policy: &OperatorPolicy, approval: &TermApproval, digest: &[u8; 32]) -> bool {
    let assertion = approval.webauthn.as_ref().map(|webauthn| Assertion {
        authenticator_data: &webauthn.authenticator_data,
        client_data_json: &webauthn.client_data_json,
    });
    policy.verifies(
        approval.signer,
        digest,
        &approval.signature.0,
        assertion.as_ref(),
    )
}

#[cfg(test)]
#[path = "term_tests.rs"]
mod tests;
