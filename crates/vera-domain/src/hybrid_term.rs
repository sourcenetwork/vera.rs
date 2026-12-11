//! Device-approved term changes with Ed25519 and ML-DSA-65 signatures.

use alloy_primitives::{B256, FixedBytes};
use commonware_cryptography::{Hasher as _, Sha256};
use serde::{Deserialize, Serialize};
use vera_crypto::{actor, mldsa65};

use crate::{MAX_HYBRID_APPROVALS, TermChange, TermError, term_device_quorum};

const DEVICE_DOMAIN: &[u8] = b"vera/term/hybrid-device/v1\0";
const MLDSA_DOMAIN: &[u8] = b"vera/term/hybrid-device/mldsa65/v1\0";

/// An enrolled device key from authenticated state at the certificate's cut.
#[derive(Clone, Copy, Debug)]
pub struct HybridTermDevice<'a> {
    /// The active admission of this device in the deployment.
    pub admission: u64,
    /// The enrolled ML-DSA-65 public key for that admission.
    pub public_key: &'a [u8; mldsa65::PUBLIC_KEY_BYTES],
}

/// A device's two signatures authorizing one change under one admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridDeviceApproval {
    /// The device's Ed25519 public key.
    pub device: B256,
    /// The admission under which the device is signing.
    pub admission: u64,
    /// The device's signature over the change and admission.
    pub ed25519: FixedBytes<64>,
    /// The enrolled key's signature over the same change and the Ed25519 signature.
    pub mldsa65: FixedBytes<{ mldsa65::SIGNATURE_BYTES }>,
}

impl HybridDeviceApproval {
    /// Sign the term change using the device identity and enrolled key.
    pub fn sign(
        seed: &[u8; 32],
        change: &TermChange,
        admission: u64,
        key: &mldsa65::SigningKey,
        rng: &mut (impl mldsa65::TryCryptoRng + ?Sized),
    ) -> Result<Self, mldsa65::SignatureError> {
        let digest = ed25519_digest(change, admission);
        let (device, ed25519) = actor::ed25519_sign_digest(seed, &digest.0);
        let mldsa65 = key.sign(&mldsa_digest(&digest, &device, &ed25519).0, rng)?;
        Ok(Self {
            device: B256::from(device),
            admission,
            ed25519: FixedBytes::from(ed25519),
            mldsa65: FixedBytes::from(mldsa65),
        })
    }

    /// Verify the approval against the device credential authenticated at the cut.
    #[must_use]
    pub fn verifies(&self, change: &TermChange, credential: HybridTermDevice<'_>) -> bool {
        if credential.admission != self.admission {
            return false;
        }
        let digest = ed25519_digest(change, self.admission);
        actor::ed25519_did(&self.device.0)
            .is_ok_and(|did| actor::verify_digest(&did, &digest.0, self.ed25519.as_slice()).is_ok())
            && mldsa65::verify(
                credential.public_key,
                &mldsa_digest(&digest, &self.device.0, &self.ed25519.0).0,
                &self.mldsa65.0,
            )
            .is_ok()
    }
}

fn ed25519_digest(change: &TermChange, admission: u64) -> B256 {
    Sha256::hash(&[
        DEVICE_DOMAIN,
        &change.device_digest(),
        &admission.to_be_bytes(),
    ])
    .0
    .into()
}

fn mldsa_digest(digest: &B256, device: &[u8; 32], ed25519: &[u8; 64]) -> B256 {
    Sha256::hash(&[MLDSA_DOMAIN, digest.as_slice(), device, ed25519])
        .0
        .into()
}

/// A term change approved by distinct hybrid device credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridTermCertificate {
    /// The exact deployment, term, holder and branch cut being approved.
    pub change: TermChange,
    /// Approvals in strictly ascending device order.
    pub devices: Vec<HybridDeviceApproval>,
}

impl HybridTermCertificate {
    /// Verify all approvals. Resolve the holder and each signer from the
    /// same authenticated device state at the proposed cut, where `counting`
    /// devices count: a majority of them must approve
    /// ([`crate::term_device_quorum`]).
    pub fn verify<'a>(
        &self,
        genesis_id: &B256,
        counting: usize,
        mut enrolled: impl FnMut(&B256) -> Option<HybridTermDevice<'a>>,
    ) -> Result<(), TermError> {
        if &self.change.genesis_id != genesis_id {
            return Err(TermError::Deployment);
        }
        if self.change.term == 0 {
            return Err(TermError::Term);
        }
        if self.devices.len() > MAX_HYBRID_APPROVALS {
            return Err(TermError::TooLarge);
        }
        let required = term_device_quorum(counting);
        if self.devices.len() < required
            || self
                .devices
                .windows(2)
                .any(|pair| pair[0].device >= pair[1].device)
        {
            return Err(TermError::Devices { required });
        }
        if enrolled(&self.change.holder).is_none() {
            return Err(TermError::Holder(self.change.holder));
        }
        let mut keys = Vec::with_capacity(self.devices.len());
        for approval in &self.devices {
            let credential = enrolled(&approval.device)
                .filter(|key| !keys.contains(&key.public_key))
                .filter(|key| approval.verifies(&self.change, *key))
                .ok_or(TermError::Device(approval.device))?;
            keys.push(credential.public_key);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "hybrid_term_tests.rs"]
mod tests;
