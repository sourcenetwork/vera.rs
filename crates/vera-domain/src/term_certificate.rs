//! The certificate that records a switch of the active device.

use alloy_primitives::{B256, Bytes, FixedBytes};
use commonware_cryptography::{Hasher as _, Sha256};
use serde::{Deserialize, Serialize};
use vera_crypto::webauthn::{AUTHENTICATOR_DATA_BYTES, MAX_CLIENT_DATA_BYTES};

use crate::term_device::DeviceApproval;

const SIGNING_NAMESPACE: &[u8] = b"vera/term/v1\0";

/// Longest JSON encoding of a term certificate, in bytes. A certificate a
/// chain records and one a device holds or sends are both bounded by it.
///
/// It holds an approval from each of the 128 operators a policy may list
/// when they sign raw, at least 13 passkey approvals with the longest
/// client data an assertion may carry, and the most device approvals.
pub const MAX_TERM_CERTIFICATE_BYTES: usize = 32 << 10;

/// The last block of the term before: the block a new term builds on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermCut {
    /// Height of the block.
    pub height: u64,
    /// Identifier of the block.
    pub block: B256,
}

impl TermCut {
    /// A subsequent cut may advance or reuse the exact same finalized block.
    /// A greater height still requires independent finality verification.
    #[must_use]
    pub fn is_at_or_after(&self, prior: &Self) -> bool {
        self.height > prior.height || self == prior
    }
}

/// A switch of the active device, as every approval signs it.
///
/// It names the device that proposes from `term` on and the block that term
/// builds on. It changes no key: the blocks of the new term verify against
/// the consensus key the deployment had before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermChange {
    /// Identifier of the deployment's genesis block.
    pub genesis_id: B256,
    /// The term that starts. The first switch of a deployment starts term 1.
    pub term: u64,
    /// Transport key of the device that is active in the term.
    pub holder: B256,
    /// The block the term builds on. Blocks above it in a lower term are void.
    pub cut: TermCut,
}

impl TermChange {
    /// SHA-256 of the signing namespace, the genesis identifier, the term,
    /// the holder, and the cut's height and block. Integers are 8 bytes,
    /// big-endian.
    #[must_use]
    pub fn signing_digest(&self) -> [u8; 32] {
        Sha256::hash(&[
            SIGNING_NAMESPACE,
            self.genesis_id.as_slice(),
            &self.term.to_be_bytes(),
            self.holder.as_slice(),
            &self.cut.height.to_be_bytes(),
            self.cut.block.as_slice(),
        ])
        .0
    }

    /// Whether a block at `height` may carry `term` once this change is
    /// accepted: above the cut, no term below this change's.
    #[must_use]
    pub const fn admits(&self, height: u64, term: u64) -> bool {
        height <= self.cut.height || term >= self.term
    }

    /// Whether a block a verifier accepted earlier is still part of the
    /// chain this change's term builds on.
    ///
    /// A block above the cut, or another block at the cut's height, was
    /// finalized by the device that was replaced and is void. A block below
    /// the cut cannot be judged from the certificate.
    #[must_use]
    pub fn keeps(&self, height: u64, block: &B256) -> bool {
        height < self.cut.height || (height == self.cut.height && *block == self.cut.block)
    }
}

/// One operator's signature over [`TermChange::signing_digest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermApproval {
    /// Index of the signing key in the deployment's operator policy.
    pub signer: u16,
    /// The 64-byte signature, in the encoding the key's type signs
    /// administrative requests with.
    pub signature: FixedBytes<64>,
    /// The passkey assertion a P-256 operator signed instead of the digest.
    /// An approval without one omits the member; `null` does not decode.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub webauthn: Option<TermPasskeyAssertion>,
}

fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<TermPasskeyAssertion>, D::Error> {
    TermPasskeyAssertion::deserialize(deserializer).map(Some)
}

/// The authenticator output of a passkey approval, as the authenticator
/// signed it: the assertion's challenge is the change's signing digest.
///
/// Decoding refuses authenticator data other than 37 bytes and client data
/// over 1,024 bytes, before any verification work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "PasskeyFields")]
pub struct TermPasskeyAssertion {
    /// The 37 bytes of authenticator data.
    pub authenticator_data: Bytes,
    /// The client data JSON, exactly as hashed, at most 1,024 bytes.
    pub client_data_json: Bytes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyFields {
    authenticator_data: Bytes,
    client_data_json: Bytes,
}

impl TryFrom<PasskeyFields> for TermPasskeyAssertion {
    type Error = &'static str;

    fn try_from(fields: PasskeyFields) -> Result<Self, Self::Error> {
        if fields.authenticator_data.len() != AUTHENTICATOR_DATA_BYTES {
            return Err("authenticator data must contain 37 bytes");
        }
        if fields.client_data_json.len() > MAX_CLIENT_DATA_BYTES {
            return Err("client data must not exceed 1,024 bytes");
        }
        Ok(Self {
            authenticator_data: fields.authenticator_data,
            client_data_json: fields.client_data_json,
        })
    }
}

/// A term change approved in one of two ways: under the deployment's
/// operator policy, or by a majority of its devices
/// ([`crate::term_device_quorum`]).
///
/// Neither the policy nor the device list is part of the certificate. A
/// verifier reads them from state it has verified and passes them to
/// [`Self::verify`]. A certificate carrying both kinds of approval does not
/// verify.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermCertificate {
    /// The switch every approval signs.
    pub change: TermChange,
    /// Approvals in ascending signer order, one for each operator that signed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvals: Vec<TermApproval>,
    /// Approvals in ascending device order, one for each device that signed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceApproval>,
}

/// Why a term certificate does not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TermError {
    /// The certificate names another deployment.
    #[error("term certificate names another deployment")]
    Deployment,
    /// Term 0 is the term a deployment starts in; no certificate starts it.
    #[error("term certificate starts term 0")]
    Term,
    /// Too few approvals, more than the policy has keys, or a signer listed twice or out of order.
    #[error("term certificate needs {threshold} approvals in ascending signer order")]
    Approvals {
        /// Approvals the operator policy requires.
        threshold: u16,
    },
    /// An approval is not a signature of the change by the operator it names.
    #[error("term approval by operator {0} does not verify")]
    Signature(u16),
    /// The certificate's JSON encoding is longer than [`MAX_TERM_CERTIFICATE_BYTES`].
    #[error("term certificate exceeds {MAX_TERM_CERTIFICATE_BYTES} bytes")]
    TooLarge,
    /// The certificate carries operator approvals and device approvals.
    #[error("term certificate is approved by operators and by devices")]
    Mixed,
    /// Fewer device approvals than a majority of the devices that count at
    /// the cut ([`crate::term_device_quorum`]), more than
    /// [`crate::MAX_TERM_DEVICE_APPROVALS`], or a device listed twice or out
    /// of order.
    #[error("term certificate needs {required} device approvals in ascending device order")]
    Devices {
        /// Device approvals the certificate requires: a majority of the
        /// devices that count at its cut, at least two.
        required: usize,
    },
    /// A device approval is by a device that does not count for the
    /// certificate, or is not that device's signature of the change.
    #[error("term approval by device {0} does not count")]
    Device(B256),
    /// Devices approved a holder that is not a device that counts.
    #[error("devices approved the holder {0}, which is not a device that counts")]
    Holder(B256),
    /// Device approvals for a term after a hybrid term: from the first
    /// hybrid term on, devices approve with hybrid approvals only.
    #[error("devices approve a term after hybrid term {term} only with hybrid approvals")]
    AfterHybridTerm {
        /// The hybrid term the verifier holds.
        term: u64,
    },
    /// Device approvals while every listed device holds an enrolled
    /// transport key: such devices approve with hybrid approvals only.
    #[error(
        "all {listed} listed devices hold transport keys and approve only with hybrid approvals"
    )]
    HybridDevices {
        /// Devices the list holds, every one with a transport key.
        listed: usize,
    },
}

impl TermCertificate {
    /// A change approved under the operator policy.
    #[must_use]
    pub const fn by_operators(change: TermChange, approvals: Vec<TermApproval>) -> Self {
        Self {
            change,
            approvals,
            devices: Vec::new(),
        }
    }

    /// A change approved by devices, whose approvals are put in device order.
    #[must_use]
    pub fn by_devices(change: TermChange, mut devices: Vec<DeviceApproval>) -> Self {
        devices.sort_by_key(|approval| approval.device);
        Self {
            change,
            approvals: Vec::new(),
            devices,
        }
    }

    /// Verify the certificate for the deployment `genesis_id`.
    ///
    /// A certificate without device approvals verifies under an operator
    /// policy of `operators` keys that requires `threshold` of them:
    /// `approved` checks one approval of the 32-byte digest, its signature
    /// and any passkey assertion, against the policy's key at the approval's
    /// signer index.
    ///
    /// A certificate with device approvals verifies when a majority of the
    /// `counting` devices that count at its cut
    /// ([`crate::term_device_quorum`]) signed [`TermChange::device_digest`]
    /// and `device` says that each of them and the holder count for the
    /// certificate.
    ///
    /// Either way every listed approval must verify, not only as many as are
    /// required.
    pub fn verify(
        &self,
        genesis_id: &B256,
        threshold: u16,
        operators: usize,
        mut approved: impl FnMut(&TermApproval, &[u8; 32]) -> bool,
        counting: usize,
        device: impl FnMut(&B256) -> bool,
    ) -> Result<(), TermError> {
        if self.change.genesis_id != *genesis_id {
            return Err(TermError::Deployment);
        }
        if self.change.term == 0 {
            return Err(TermError::Term);
        }
        if !self.devices.is_empty() {
            if !self.approvals.is_empty() {
                return Err(TermError::Mixed);
            }
            return self.verify_devices(counting, device);
        }
        if threshold == 0
            || self.approvals.len() < usize::from(threshold)
            || self.approvals.len() > operators
            || self
                .approvals
                .windows(2)
                .any(|pair| pair[0].signer >= pair[1].signer)
        {
            return Err(TermError::Approvals { threshold });
        }
        let digest = self.change.signing_digest();
        for approval in &self.approvals {
            if usize::from(approval.signer) >= operators || !approved(approval, &digest) {
                return Err(TermError::Signature(approval.signer));
            }
        }
        Ok(())
    }

    /// Refuse this certificate as the successor of the hybrid term `held`
    /// when devices approve it. An operator certificate may follow a hybrid
    /// term: the account key settles a contest and recovers a home that lost
    /// its device majority, as it does before the first hybrid term.
    pub const fn check_after_hybrid(&self, held: u64) -> Result<(), TermError> {
        if self.devices.is_empty() {
            Ok(())
        } else {
            Err(TermError::AfterHybridTerm { term: held })
        }
    }

    /// Whether a block at `height` may carry `term` once this certificate is
    /// accepted: above the cut, no term below the certificate's.
    #[must_use]
    pub const fn admits(&self, height: u64, term: u64) -> bool {
        self.change.admits(height, term)
    }

    /// Whether a block a verifier accepted earlier is still part of the
    /// chain the certificate's term builds on.
    ///
    /// A block above the cut, or another block at the cut's height, was
    /// finalized by the device that was replaced and is void. A block below
    /// the cut cannot be judged from the certificate.
    #[must_use]
    pub fn keeps(&self, height: u64, block: &B256) -> bool {
        self.change.keeps(height, block)
    }
}

#[cfg(test)]
#[path = "term_certificate_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "term_certificate_limits.rs"]
mod limits;
