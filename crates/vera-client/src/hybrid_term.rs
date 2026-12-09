//! Read portable hybrid term credential evidence.

use alloy_primitives::B256;
use vera_domain::{FinalityTrust, HybridTermCertificate, MAX_HYBRID_APPROVALS, TermChange};
use vera_permission::{
    HYBRID_TERM_EVIDENCE_RESPONSE_BYTES, HybridTermEvidence, HybridTermProofError,
};

use crate::{ClientError, VeraClient};

impl VeraClient {
    /// Request a signed route and term authorization from the active holder.
    ///
    /// Verify the returned authorization against local trust and the original
    /// query before accepting the term or using its route.
    #[cfg(feature = "post-quantum")]
    pub async fn answer_hybrid_term_query(
        &self,
        query: &vera_domain::HybridTermQuery,
    ) -> Result<serde_json::Value, ClientError> {
        self.rpc_call_bounded(
            "vera_answerHybridTermQuery",
            serde_json::json!([query]),
            vera_permission::HYBRID_TERM_AUTHORIZATION_RESPONSE_BYTES,
        )
        .await
    }

    /// Capture the certified holder transport key while the account's cut is current.
    ///
    /// The caller must separately verify the account's authorization of the change.
    pub async fn read_account_holder_transport_evidence(
        &self,
        change: &TermChange,
        genesis: &B256,
        trusted: &impl FinalityTrust,
    ) -> Result<HybridTermEvidence, ClientError> {
        let evidence: HybridTermEvidence = self
            .rpc_call_bounded(
                "vera_getHybridTermEvidence",
                serde_json::json!([change.cut, [change.holder]]),
                HYBRID_TERM_EVIDENCE_RESPONSE_BYTES,
            )
            .await?;
        evidence
            .verify_account_holder_transport(change, genesis, trusted)
            .map_err(term_proof_error)?;
        Ok(evidence)
    }

    /// Capture and verify the device credentials for a hybrid term certificate.
    ///
    /// The node serves this proof only while the cut is current. Retain the
    /// verified evidence with the certificate if it is needed after a switch.
    /// A certificate that verifies is held ([`Self::hold_term`]).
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
            .map_err(term_proof_error)?;
        self.hold_term(certificate.change);
        Ok(evidence)
    }
}

fn term_proof_error(error: HybridTermProofError) -> ClientError {
    match error {
        HybridTermProofError::Evidence(error) => ClientError::Permission(error),
        HybridTermProofError::Certificate(error) => ClientError::Term(error),
    }
}
