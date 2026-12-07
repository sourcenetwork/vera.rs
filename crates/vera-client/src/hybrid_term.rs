//! Read portable hybrid term credential evidence.

use alloy_primitives::B256;
use vera_domain::{FinalityTrust, HybridTermCertificate, MAX_HYBRID_APPROVALS};
use vera_permission::{
    HYBRID_TERM_EVIDENCE_RESPONSE_BYTES, HybridTermEvidence, HybridTermProofError,
};

use crate::{ClientError, VeraClient};

impl VeraClient {
    /// Capture and verify the device credentials for a hybrid term certificate.
    ///
    /// The node serves this proof only while the cut is current. Retain the
    /// verified evidence with the certificate if it is needed after a switch.
    pub async fn read_hybrid_term_evidence(
        &self,
        certificate: &HybridTermCertificate,
        genesis: &B256,
        trusted: &impl FinalityTrust,
    ) -> Result<HybridTermEvidence, ClientError> {
        if certificate.devices.len() > MAX_HYBRID_APPROVALS {
            return Err(ClientError::InvalidResponse(
                "too many hybrid term approvals",
            ));
        }
        let mut devices: Vec<_> = certificate
            .devices
            .iter()
            .map(|approval| approval.device)
            .collect();
        devices.push(certificate.change.holder);
        devices.sort_unstable();
        devices.dedup();
        let evidence: HybridTermEvidence = self
            .rpc_call_bounded(
                "vera_getHybridTermEvidence",
                serde_json::json!([certificate.change.cut, devices]),
                HYBRID_TERM_EVIDENCE_RESPONSE_BYTES,
            )
            .await?;
        evidence
            .verify(certificate, genesis, trusted)
            .map_err(|error| match error {
                HybridTermProofError::Evidence(error) => ClientError::Permission(error),
                HybridTermProofError::Certificate(error) => ClientError::Term(error),
            })?;
        Ok(evidence)
    }
}
