//! Approvals of a term change by the deployment's devices.

use alloy_primitives::{B256, FixedBytes};
use commonware_cryptography::{Hasher as _, Sha256};
use serde::{Deserialize, Serialize};

use crate::term_certificate::{TermCertificate, TermChange, TermError};

const DEVICE_NAMESPACE: &[u8] = b"vera/term/device/v1\0";

/// Most device approvals a term certificate carries.
pub const MAX_TERM_DEVICE_APPROVALS: usize = 16;

/// Device approvals a device-approved term certificate requires when
/// `counting` devices count at its cut: a majority, `counting / 2 + 1`, and
/// never fewer than two.
///
/// Two disjoint groups of devices cannot both hold a majority, and a device
/// approves one change per term, so devices certify at most one change of a
/// term. With one device counting no device certificate can be formed: the
/// operator policy certifies. With two, both approve.
#[must_use]
pub const fn term_device_quorum(counting: usize) -> usize {
    let majority = counting / 2 + 1;
    if majority < 2 { 2 } else { majority }
}

impl TermChange {
    /// The digest a device signs to approve the change: SHA-256 of the
    /// device namespace and the fields of [`Self::signing_digest`] in the
    /// same order. The namespaces differ, so a device approval is never an
    /// operator approval by the same key, nor the reverse.
    #[must_use]
    pub fn device_digest(&self) -> [u8; 32] {
        Sha256::hash(&[
            DEVICE_NAMESPACE,
            self.genesis_id.as_slice(),
            &self.term.to_be_bytes(),
            self.holder.as_slice(),
            &self.cut.height.to_be_bytes(),
            self.cut.block.as_slice(),
        ])
        .0
    }
}

/// One device's signature over [`TermChange::device_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceApproval {
    /// Transport key of the signing device.
    pub device: B256,
    /// The device's strict Ed25519 signature, with the digest as the message.
    pub signature: FixedBytes<64>,
}

impl DeviceApproval {
    /// Approve `change` with the transport key whose 32-byte seed is `seed`.
    #[must_use]
    pub fn sign(seed: &[u8; 32], change: &TermChange) -> Self {
        let (device, signature) =
            vera_crypto::actor::ed25519_sign_digest(seed, &change.device_digest());
        Self {
            device: B256::from(device),
            signature: FixedBytes::from(signature),
        }
    }

    fn verifies(&self, digest: &[u8; 32]) -> bool {
        vera_crypto::actor::ed25519_did(&self.device.0).is_ok_and(|did| {
            vera_crypto::actor::verify_digest(&did, digest, self.signature.as_slice()).is_ok()
        })
    }
}

impl TermCertificate {
    /// Verify the device approvals: `counting` devices count for this
    /// certificate, and `counts` says whether a device is one of them, as an
    /// approver or as the holder.
    pub(crate) fn verify_devices(
        &self,
        counting: usize,
        mut counts: impl FnMut(&B256) -> bool,
    ) -> Result<(), TermError> {
        let required = term_device_quorum(counting);
        if self.devices.len() < required
            || self.devices.len() > MAX_TERM_DEVICE_APPROVALS
            || self
                .devices
                .windows(2)
                .any(|pair| pair[0].device >= pair[1].device)
        {
            return Err(TermError::Devices { required });
        }
        if !counts(&self.change.holder) {
            return Err(TermError::Holder(self.change.holder));
        }
        let digest = self.change.device_digest();
        for approval in &self.devices {
            if !counts(&approval.device) || !approval.verifies(&digest) {
                return Err(TermError::Device(approval.device));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "term_device_tests.rs"]
mod tests;
