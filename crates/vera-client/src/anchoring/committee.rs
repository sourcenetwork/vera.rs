//! Showing an anchoring deployment a deployment's next ML-DSA-65 committees.

use std::time::Duration;

use alloy_primitives::{B256, Bytes};
use alloy_sol_types::SolCall as _;
use vera_domain::FinalityTrust;
use vera_modules::vera::anchors::{
    ANCHOR_REQUEST_GAS, AnchorError, MAX_COMMITTEE_ADVANCE_BYTES, MAX_COMMITTEE_STEPS,
    abi::IAnchor, committee_step_price,
};
use vera_permission::{RECORD_RESPONSE_BYTES, RecordResponse};

use super::{AnchoringError, DeploymentIdentity};
use crate::{BlsSigner, ClientError, VeraClient, client::ANCHOR_ADDRESS};

/// Encode the call that shows the anchoring deployment the committees
/// `evidence` certifies: JSON record evidence of consecutive committee
/// records, from the epoch after the latest one it holds.
pub fn encode_committee_advance(
    deployment: &impl DeploymentIdentity,
    evidence: &[Vec<u8>],
) -> Bytes {
    IAnchor::advanceCommitteeCall {
        deployment: deployment.anchored_id(),
        successors: evidence.iter().cloned().map(Into::into).collect(),
    }
    .abi_encode()
    .into()
}

/// Price of the committee record in `evidence`, as the anchoring deployment charges it.
fn step_price(evidence: &[u8]) -> Result<u64, ClientError> {
    let response: RecordResponse = serde_json::from_slice(evidence)?;
    Ok(committee_step_price(
        response.revision.artifacts()?.finalization.len(),
    ))
}

impl VeraClient {
    /// The evidence that the committee of `epoch - 1` certified the record of
    /// the committee of `epoch`, from this deployment's node
    /// (`vera_getMldsa65CommitteeEvidence`). Not verified here: the anchoring
    /// deployment verifies it.
    pub async fn committee_evidence(&self, epoch: u64) -> Result<Vec<u8>, ClientError> {
        let response: Option<RecordResponse> = self
            .rpc_call_bounded(
                "vera_getMldsa65CommitteeEvidence",
                serde_json::json!([format!("{epoch:#x}")]),
                RECORD_RESPONSE_BYTES + 1024,
            )
            .await?;
        let response = response.ok_or(AnchoringError::NoCommitteeEvidence(epoch))?;
        Ok(serde_json::to_vec(&response)?)
    }

    /// On the deployment `deployment` (this client), show `anchoring` its
    /// committees up to `through`, as many per request as fit one request's
    /// size and gas, and wait for each request's certified receipt. Returns
    /// the latest epoch whose committee `anchoring` then holds.
    ///
    /// Committees `anchoring` already holds are not sent again; a request that
    /// races another submitter over the same epochs still succeeds.
    pub async fn advance_anchored_committee(
        &self,
        anchoring: &Self,
        submitter: &BlsSigner,
        deployment: &impl DeploymentIdentity,
        through: u64,
        anchoring_trust: &(impl FinalityTrust + Sync),
        timeout: Duration,
    ) -> Result<u64, ClientError> {
        let deployment: B256 = deployment.anchored_id();
        loop {
            let registered = anchoring
                .read_registered_deployment(&deployment, 0, anchoring_trust)
                .await?
                .ok_or(AnchoringError::Record(AnchorError::NotRegistered))?;
            let known = registered
                .finality
                .ok_or(AnchoringError::Record(AnchorError::NoCommittee))?
                .known_epoch;
            if known >= through {
                return Ok(known);
            }
            let mut batch = Vec::new();
            let mut gas = 0;
            for epoch in known + 1..=through {
                let evidence = self.committee_evidence(epoch).await?;
                let price = step_price(&evidence)?;
                batch.push(evidence);
                let fits = gas + price <= ANCHOR_REQUEST_GAS
                    && encode_committee_advance(&deployment, &batch).len()
                        <= MAX_COMMITTEE_ADVANCE_BYTES;
                if !fits {
                    batch.pop();
                    break;
                }
                gas += price;
                if batch.len() == MAX_COMMITTEE_STEPS {
                    break;
                }
            }
            if batch.is_empty() {
                return Err(AnchoringError::TooLarge.into());
            }
            let submission = anchoring
                .submit_native(
                    submitter,
                    ANCHOR_ADDRESS,
                    encode_committee_advance(&deployment, &batch),
                )
                .await?;
            anchoring
                .await_anchor(submission, anchoring_trust, timeout)
                .await?;
        }
    }
}
