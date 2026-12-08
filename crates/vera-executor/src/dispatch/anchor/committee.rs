//! `advanceCommittee`: learning an anchored deployment's next ML-DSA-65
//! committees, each certified by the committee before it.

use std::num::NonZeroU64;

use alloy_primitives::{B256, Bytes, FixedBytes};
use alloy_sol_types::SolCall as _;
use vera_domain::Mldsa65TransitionTrust;
use vera_modules::types::{BlockExecCtx, TxExecCtx};
use vera_modules::vera::VeraModule;
use vera_modules::vera::anchors::{AnchorError, MAX_COMMITTEE_STEPS, abi::IAnchor};
use vera_permission::RecordResponse;
use vera_permission::mldsa65::{EvidenceError, verify_mldsa65_successor};

use super::submission::{AnchorRefusal, committee, published};
use super::{ANCHOR_ADDRESS, DispatchResult, authorize, event_log, ok_dispatch};

/// Record the committees `successors` certify, in epoch order from the epoch
/// after the latest one held. Evidence of an epoch already held is skipped,
/// so two submitters racing over the same epochs both succeed.
pub(super) fn advance(
    module: &mut VeraModule,
    block_ctx: &BlockExecCtx,
    tx_ctx: &TxExecCtx,
    deployment: &B256,
    successors: &[Bytes],
    price: u64,
) -> Result<DispatchResult, AnchorRefusal> {
    let registered = authorize(module, block_ctx, tx_ctx, deployment)?;
    if successors.is_empty() || successors.len() > MAX_COMMITTEE_STEPS {
        return Err(AnchorError::TooLarge.into());
    }
    let finality = registered.finality.ok_or(AnchorError::NoCommittee)?;
    let epoch_length =
        NonZeroU64::new(finality.epoch_length).ok_or(AnchorError::MalformedRecord)?;
    let mut known = finality.known_epoch;
    for evidence in successors {
        let response: RecordResponse =
            serde_json::from_slice(evidence).map_err(EvidenceError::from)?;
        let certified = response.revision.artifacts()?.certified_epoch()?;
        let epoch = certified.saturating_add(1);
        if epoch <= known {
            continue;
        }
        if epoch != known + 1 {
            return Err(AnchorError::CommitteeGap { known, epoch }.into());
        }
        let registered = module.registered_deployment(deployment)?;
        let predecessor = committee(module.committee_at(&registered, known)?)?;
        let trust = Mldsa65TransitionTrust::post_quantum_only(predecessor, epoch_length);
        let successor = verify_mldsa65_successor(evidence, &trust, epoch)?;
        known = module.record_committee(deployment, &published(successor.checkpoint()))?;
    }
    let log = event_log(
        ANCHOR_ADDRESS,
        &IAnchor::CommitteeAdvanced {
            deployment: FixedBytes(deployment.0),
            epoch: known,
        },
    );
    Ok(ok_dispatch(
        price,
        IAnchor::advanceCommitteeCall::abi_encode_returns(&known),
        vec![log],
    ))
}
