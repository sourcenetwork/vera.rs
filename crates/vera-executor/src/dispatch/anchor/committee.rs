//! `advanceCommittee`: learning an anchored deployment's next ML-DSA-65
//! committees, each certified by the committee before it.
//!
//! A home's committee is certified by one device. Only the device that holds
//! the term of the certifying block counts: the creator its registration
//! names in term 0, the holder a recorded term certificate names later.

use std::num::NonZeroU64;

use alloy_primitives::{B256, Bytes, FixedBytes};
use alloy_sol_types::SolCall as _;
use commonware_codec::{Copying, DecodeExt as _};
use vera_domain::{HomeTerms, Mldsa65TransitionTrust, PublicKey, TermChange, TermCut};
use vera_modules::types::{BlockExecCtx, TxExecCtx};
use vera_modules::vera::VeraModule;
use vera_modules::vera::anchors::{
    AnchorError, DeploymentRecord, MAX_COMMITTEE_STEPS, TermRecord, abi::IAnchor,
};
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
        let certifying = response.revision.artifacts()?.certified_term()?;
        let trust = Mldsa65TransitionTrust::post_quantum_only(predecessor, epoch_length)
            .with_home_terms(home_terms(module, &registered, certifying)?);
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

/// What this deployment holds of the terms of the home `registered`: its
/// creator, the term certified last, and the term `certifying` when it was
/// recorded. A deployment of validators has none.
fn home_terms(
    module: &VeraModule,
    registered: &DeploymentRecord,
    certifying: u64,
) -> Result<HomeTerms, AnchorError> {
    let Some(creator) = registered.finality.and_then(|finality| finality.creator) else {
        return Ok(HomeTerms::unknown());
    };
    let creator =
        PublicKey::decode(Copying(creator.as_slice())).map_err(|_| AnchorError::MalformedRecord)?;
    let mut terms = HomeTerms::new(creator);
    // Cuts are monotone. The first later cut bounds this term more tightly
    // than any subsequent one, even if the term numbers have gaps.
    if let Some(next) = module.next_term_record(&registered.deployment, certifying)? {
        terms.hold(change(registered, &next));
    }
    for term in [certifying, registered.term] {
        if term == 0 || term > registered.term {
            continue;
        }
        // A term between two recorded ones may never have been recorded.
        if let Some(record) = module.term_record(&registered.deployment, term)? {
            terms.hold(change(registered, &record));
        }
    }
    Ok(terms)
}

const fn change(registered: &DeploymentRecord, record: &TermRecord) -> TermChange {
    TermChange {
        genesis_id: registered.genesis_id,
        term: record.term,
        holder: record.holder,
        cut: TermCut {
            height: record.cut_height,
            block: record.cut_block,
        },
    }
}
