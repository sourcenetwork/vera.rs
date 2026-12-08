//! Hybrid term approval credentials proved at one finalized branch cut.

#[cfg(feature = "post-quantum")]
use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
#[cfg(feature = "post-quantum")]
use vera_domain::{
    FinalityTrust, HybridTermCertificate, HybridTermDevice, MAX_HYBRID_APPROVALS, ModuleId,
    TermChange, TermError,
};
use vera_domain::{LIGHT_BLOCK_RESPONSE_BYTES, LightBlock};
#[cfg(feature = "post-quantum")]
use vera_modules::vera::devices::{DeviceTransportKey, device_transport_key};

#[cfg(feature = "post-quantum")]
use crate::{PermissionError, encoded_size};
use crate::{RECORD_PROOF_BYTES, RecordProof};

/// Wire budget for a certified cut, its bounded proofs and the RPC envelope.
pub const HYBRID_TERM_EVIDENCE_RESPONSE_BYTES: usize =
    LIGHT_BLOCK_RESPONSE_BYTES + RECORD_PROOF_BYTES + 1024;

/// Wire budget for an accepted hybrid term, its cut evidence and the RPC envelope.
#[cfg(feature = "post-quantum")]
pub const HYBRID_TERM_CERTIFICATE_RESPONSE_BYTES: usize =
    HYBRID_TERM_EVIDENCE_RESPONSE_BYTES + vera_domain::MAX_TERM_CERTIFICATE_BYTES;

/// Wire budget for the accepted hybrid term and its signed RPC route.
#[cfg(feature = "post-quantum")]
pub const HYBRID_TERM_AUTHORIZATION_RESPONSE_BYTES: usize =
    HYBRID_TERM_CERTIFICATE_RESPONSE_BYTES + (32 << 10);

/// An accepted hybrid term and the public evidence authenticating its exact cut.
#[cfg(feature = "post-quantum")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertifiedHybridTerm {
    /// The approved deployment, holder, term, and predecessor cut.
    pub certificate: HybridTermCertificate,
    /// Certified credentials for the holder and signers at that cut.
    pub evidence: HybridTermEvidence,
}

/// The finalized cut and the device transport credentials used to approve it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridTermEvidence {
    /// The exact finalized block named by the proposed cut.
    pub revision: LightBlock,
    /// Credential proofs for the holder and all signers, in device order.
    /// If the holder signed, its credential appears only once.
    pub credentials: Vec<RecordProof>,
}

/// Failure to authenticate the cut, enrolled credentials or hybrid signatures.
#[cfg(feature = "post-quantum")]
#[derive(Debug, thiserror::Error)]
pub enum HybridTermProofError {
    /// Finality or state proof verification failed.
    #[error(transparent)]
    Evidence(#[from] PermissionError),
    /// The certificate does not authorize the switch.
    #[error(transparent)]
    Certificate(#[from] TermError),
}

#[cfg(feature = "post-quantum")]
impl HybridTermEvidence {
    /// Authenticate all credentials against the exact cut's Vera state root,
    /// then verify the certificate using only those credentials.
    ///
    /// The initial deployment binding and finality policy come from the caller.
    /// Bound the response before decoding it from an untrusted source.
    pub fn verify(
        &self,
        certificate: &HybridTermCertificate,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<(), HybridTermProofError> {
        self.verify_holder(certificate, genesis, trust).map(|_| ())
    }

    /// Verify the term certificate and return the active holder’s certified key.
    pub fn verify_holder(
        &self,
        certificate: &HybridTermCertificate,
        genesis: &B256,
        trust: &impl FinalityTrust,
    ) -> Result<DeviceTransportKey, HybridTermProofError> {
        if certificate.devices.len() > MAX_HYBRID_APPROVALS {
            return Err(PermissionError::Limit.into());
        }
        let mut devices: Vec<_> = certificate
            .devices
            .iter()
            .map(|proof| proof.device)
            .collect();
        devices.push(certificate.change.holder);
        devices.sort_unstable();
        devices.dedup();
        let credentials = self.verify_credentials(&certificate.change, genesis, &devices, trust)?;
        certificate.verify(genesis, |device| {
            let key = &credentials[devices.binary_search(device).ok()?];
            Some(HybridTermDevice {
                admission: key.admission,
                public_key: &key.public_key,
            })
        })?;
        let index = devices
            .binary_search(&certificate.change.holder)
            .expect("the expected proofs include the holder");
        Ok(credentials[index].clone())
    }

    /// Verify credentials at the exact cut, in ascending order of device identity.
    pub fn verify_credentials(
        &self,
        change: &TermChange,
        genesis: &B256,
        devices: &[B256],
        trust: &impl FinalityTrust,
    ) -> Result<Vec<DeviceTransportKey>, HybridTermProofError> {
        if change.genesis_id != *genesis {
            return Err(TermError::Deployment.into());
        }
        if devices.is_empty() || devices.len() > MAX_HYBRID_APPROVALS + 1 {
            return Err(PermissionError::Limit.into());
        }
        if self.credentials.len() != devices.len()
            || devices.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(PermissionError::Invalid("incomplete term credential proofs").into());
        }

        encoded_size(&self.revision, LIGHT_BLOCK_RESPONSE_BYTES)?;
        let block = trust
            .finalized_block(&self.revision)
            .map_err(PermissionError::from)?;
        let cut = change.cut;
        if block.height != cut.height || block.id().0 != cut.block || block.term >= change.term {
            return Err(PermissionError::Invalid("revision differs from term cut").into());
        }

        encoded_size(&self.credentials, RECORD_PROOF_BYTES)?;
        let mut credentials = Vec::with_capacity(devices.len());
        for (device, proof) in devices.iter().zip(&self.credentials) {
            proof.verify(
                block.module_state_root,
                ModuleId::Vera,
                &device_transport_key(&device.0),
                RECORD_PROOF_BYTES,
            )?;
            // Vera deletes the transport record on removal and restores it
            // only after enrolling a key for an active admission.
            let credential = proof
                .value
                .as_ref()
                .and_then(|value| DeviceTransportKey::decode(value).ok())
                .filter(|key| key.genesis_id == genesis.0)
                .ok_or(PermissionError::Invalid("missing enrolled term credential"))?;
            credentials.push(credential);
        }
        Ok(credentials)
    }
}
