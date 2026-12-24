//! Anchoring a deployment's revisions in another deployment, and policy snapshots
//! verified against those anchors. See `docs/anchoring.md`.

mod committee;
mod error;
mod fork;
mod history;
mod key;
mod registration;
mod snapshot;
mod term;
#[cfg(test)]
mod tests;

use std::time::Duration;

use alloy_primitives::{B256, Bytes};
use alloy_sol_types::SolCall as _;
use vera_domain::{AncestryProof, FinalityTrust, LightBlock, ModuleId};
pub use vera_modules::vera::anchors::{
    AnchorEntry, AnchorRecord, AnchorSubmitterGrant, AnchorSubmitterRevocation, DeploymentRecord,
    DeploymentRegistration, ForkRecord, Lineage, SubmitterRecord, TermRecord,
};
use vera_modules::vera::anchors::{MAX_ANCHOR_ARTIFACT_BYTES, abi::IAnchor, anchor_key};
use vera_permission::{
    POLICY_SNAPSHOT_RESPONSE_BYTES, PolicySnapshotResponse, RECORD_PROOF_BYTES, RecordResponse,
};

pub use committee::encode_committee_advance;
pub use error::AnchoringError;
pub use fork::{ForkPage, encode_fork_report};
pub use history::AnchorPage;
pub use key::{
    AnchoredDeployment, DeploymentIdentity, KeylessDeployment, anchored_key, deployment_id,
    keyless_deployment_id,
};
pub use snapshot::{ANCHORED_SNAPSHOT_BYTES, AnchoredSnapshot, VerifiedSnapshot};
pub use term::{TermPage, encode_term_change};

use crate::{BlsSigner, ClientError, VeraClient, client::ANCHOR_ADDRESS};

/// A deployment's latest anchor as read from the anchoring deployment, with its evidence.
#[derive(Clone, Debug)]
pub struct AnchorRead {
    /// The latest anchor, or `None` when the deployment has none.
    pub record: Option<AnchorRecord>,
    /// The record or its absence, proven at a finalized revision of the anchoring deployment.
    pub evidence: RecordResponse,
}

/// Encode the anchor call for `revision` of `deployment` (its consensus key or
/// identifier). `proof` shows that the deployment's latest anchor is an
/// ancestor of the revision; the first anchor has none.
pub fn encode_anchor(
    revision: &LightBlock,
    deployment: &impl DeploymentIdentity,
    proof: Option<&AncestryProof>,
) -> Result<Bytes, ClientError> {
    let artifacts = revision.artifacts()?;
    if artifacts.encoded_len() > MAX_ANCHOR_ARTIFACT_BYTES {
        return Err(AnchoringError::TooLarge.into());
    }
    Ok(IAnchor::anchorRevisionCall {
        deployment: deployment.anchored_id(),
        block: artifacts.block.into(),
        descendants: artifacts.descendants.into_iter().map(Into::into).collect(),
        finalization: artifacts.finalization.into(),
        epochMaterial: artifacts.epoch_material.into(),
        ancestryProof: proof.map(AncestryProof::encode).unwrap_or_default().into(),
    }
    .abi_encode()
    .into())
}

impl VeraClient {
    /// Capture `policy` and all its relationship, index and object records at
    /// the current finalized revision, verified under this deployment's `trusted` finality.
    pub async fn capture_policy_snapshot(
        &self,
        policy: &str,
        minimum_height: u64,
        trusted: &(impl FinalityTrust + Sync),
    ) -> Result<PolicySnapshotResponse, ClientError> {
        let response: PolicySnapshotResponse = self
            .rpc_call_bounded(
                "vera_getCurrentPolicySnapshot",
                serde_json::json!([policy, minimum_height]),
                POLICY_SNAPSHOT_RESPONSE_BYTES,
            )
            .await?;
        response.verify(policy, minimum_height, &self.holder_checked(trusted))?;
        Ok(response)
    }

    /// Ask this deployment's node for the proof that its revision at
    /// `ancestor` is an ancestor of its revision at `height`.
    ///
    /// The proof is not verified here: whoever holds the block at `height`
    /// checks it with `vera_domain::Block::has_ancestor`. The node builds it
    /// from retained history, so an ancestor below its floor fails.
    pub async fn ancestry_proof(
        &self,
        ancestor: u64,
        height: u64,
    ) -> Result<AncestryProof, ClientError> {
        self.rpc_call_bounded(
            "vera_getAncestryProof",
            serde_json::json!([format!("0x{ancestor:x}"), format!("0x{height:x}")]),
            2 * vera_domain::MAX_ANCESTRY_PROOF_BYTES + 1024,
        )
        .await
    }

    /// The proof an anchor of this deployment's revision at `height` needs
    /// when `tip` is the tip of its chain of anchors ([`Lineage::tip`]): none
    /// for the first anchor.
    pub async fn anchor_proof(
        &self,
        tip: Option<(u64, B256)>,
        height: u64,
    ) -> Result<Option<AncestryProof>, ClientError> {
        match tip {
            Some((tip, _)) if tip < height => Ok(Some(self.ancestry_proof(tip, height).await?)),
            _ => Ok(None),
        }
    }

    /// Submit an anchor of `revision`, a revision of `deployment` (its
    /// consensus key or identifier), to this deployment. `proof` shows that
    /// the deployment's latest anchor is an ancestor of the revision. Returns
    /// the submission identifier.
    pub async fn submit_anchor(
        &self,
        submitter: &BlsSigner,
        revision: &LightBlock,
        deployment: &impl DeploymentIdentity,
        proof: Option<&AncestryProof>,
    ) -> Result<B256, ClientError> {
        self.submit_native(
            submitter,
            ANCHOR_ADDRESS,
            encode_anchor(revision, deployment, proof)?,
        )
        .await
    }

    /// Wait up to `timeout` for the certified receipt of an anchor submission.
    /// Returns the height of the revision that recorded it.
    pub async fn await_anchor(
        &self,
        submission: B256,
        trusted: &(impl FinalityTrust + Sync),
        timeout: Duration,
    ) -> Result<u64, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.read_receipt(submission, trusted).await {
                Ok(Some(response)) => {
                    let receipt =
                        response.verify_with_finality(submission, &self.holder_checked(trusted))?;
                    if let Some(refusal) = &receipt.refusal {
                        return Err(AnchoringError::Refused(refusal.clone()).into());
                    }
                    return Ok(response.revision.height);
                }
                Ok(None) => {}
                Err(error) if error.is_throttled() => {}
                Err(error) => return Err(error),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(AnchoringError::Unconfirmed.into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Read the latest anchor of `deployment` from this deployment, verified
    /// under its `trusted` finality at a revision of at least `minimum_height`.
    pub async fn read_latest_anchor(
        &self,
        deployment: &B256,
        minimum_height: u64,
        trusted: &(impl FinalityTrust + Sync),
    ) -> Result<AnchorRead, ClientError> {
        let evidence = self
            .read_current_record_with_trust(
                ModuleId::Vera,
                &anchor_key(deployment),
                minimum_height,
                trusted,
                RECORD_PROOF_BYTES,
            )
            .await?;
        let record = evidence
            .record
            .value
            .as_ref()
            .map(|value| AnchorRecord::decode(deployment, value))
            .transpose()
            .map_err(AnchoringError::from)?;
        Ok(AnchorRead { record, evidence })
    }

    /// On the deployment that owns `policy` (this client), capture the policy at
    /// the current revision, anchor that revision in `anchoring`, and return the
    /// relayable snapshot with the anchor's evidence.
    ///
    /// `own` is this deployment as the anchoring one names it, with the
    /// finality its revisions verify under: its consensus key, or a
    /// [`KeylessDeployment`]. `anchoring_trust` verifies the anchoring
    /// deployment's revisions. When this deployment finalizes with ML-DSA-65
    /// and the anchoring deployment does not hold the committee of the
    /// captured revision's epoch, the committees up to it are submitted first
    /// ([`Self::advance_anchored_committee`]).
    ///
    /// Fails with [`AnchoringError::Refused`] when another anchor at or above the
    /// revision landed first, and capturing again then anchors a newer
    /// revision; when the revision does not descend from the tip of the
    /// deployment's anchors, which another device's history holds; or when it
    /// is in a term the anchoring deployment holds no certificate of.
    pub async fn publish_policy_snapshot(
        &self,
        anchoring: &Self,
        submitter: &BlsSigner,
        policy: &str,
        own: &impl AnchoredDeployment,
        anchoring_trust: &(impl FinalityTrust + Sync),
        timeout: Duration,
    ) -> Result<AnchoredSnapshot, ClientError> {
        let deployment = own.anchored_id();
        let captured = self.capture_policy_snapshot(policy, 0, own).await?;
        let registered = anchoring
            .read_registered_deployment(&deployment, 0, anchoring_trust)
            .await?;
        if let Some(finality) = registered.and_then(|registered| registered.finality) {
            let epoch = captured.revision.artifacts()?.certified_epoch()?;
            if epoch > finality.known_epoch {
                self.advance_anchored_committee(
                    anchoring,
                    submitter,
                    &deployment,
                    epoch,
                    anchoring_trust,
                    timeout,
                )
                .await?;
            }
        }
        let lineage = anchoring
            .read_anchor_lineage(&deployment, 0, anchoring_trust)
            .await?;
        let proof = self
            .anchor_proof(lineage.tip(), captured.revision.height)
            .await?;
        let submission = anchoring
            .submit_anchor(submitter, &captured.revision, &deployment, proof.as_ref())
            .await?;
        let recorded = anchoring
            .await_anchor(submission, anchoring_trust, timeout)
            .await?;
        let anchor = anchoring
            .read_latest_anchor(&deployment, recorded, anchoring_trust)
            .await?;
        let snapshot = AnchoredSnapshot {
            policy: policy.to_owned(),
            revision: captured.revision,
            proof: captured.proof,
            anchor: anchor.evidence,
        };
        snapshot.verify(&deployment, policy, anchoring_trust, recorded)?;
        Ok(snapshot)
    }
}
