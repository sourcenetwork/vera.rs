//! An anchor call decoded, and its price from its arguments alone
//! (`vera_modules::vera::anchors::anchor_price` and its kin).

use alloy_sol_types::SolCall as _;
use vera_modules::vera::anchors::{ANCHOR_GAS, abi::IAnchor, anchor_price, committee_step_price};
use vera_permission::RecordResponse;

use super::super::{ModuleError, decode_error};

/// A decoded anchor call.
pub(super) enum Call {
    ChangeTerm(IAnchor::changeTermCall),
    Anchor(IAnchor::anchorRevisionCall),
    Fork(IAnchor::reportForkCall),
    Advance(IAnchor::advanceCommitteeCall),
}

impl Call {
    /// Decode the call `selector` names; the caller checked it names a method.
    pub(super) fn decode(selector: &[u8; 4], input: &[u8]) -> Result<Self, ModuleError> {
        let call = if *selector == IAnchor::changeTermCall::SELECTOR {
            Self::ChangeTerm(IAnchor::changeTermCall::abi_decode(input).map_err(decode_error)?)
        } else if *selector == IAnchor::anchorRevisionCall::SELECTOR {
            Self::Anchor(IAnchor::anchorRevisionCall::abi_decode(input).map_err(decode_error)?)
        } else if *selector == IAnchor::reportForkCall::SELECTOR {
            Self::Fork(IAnchor::reportForkCall::abi_decode(input).map_err(decode_error)?)
        } else {
            Self::Advance(IAnchor::advanceCommitteeCall::abi_decode(input).map_err(decode_error)?)
        };
        Ok(call)
    }

    /// The call's price.
    pub(super) fn price(&self) -> u64 {
        match self {
            Self::ChangeTerm(_) => ANCHOR_GAS,
            Self::Anchor(call) => anchor_price(call.finalization.len()),
            Self::Fork(call) => anchor_price(call.finalization.len()),
            Self::Advance(call) => call
                .successors
                .iter()
                .map(|evidence| committee_step_price(evidence_finalization(evidence)))
                .fold(0, u64::saturating_add)
                .max(ANCHOR_GAS),
        }
    }
}

/// Length of the finalization in committee evidence; none when the evidence
/// does not decode, which verification then refuses.
fn evidence_finalization(evidence: &[u8]) -> usize {
    serde_json::from_slice::<RecordResponse>(evidence)
        .ok()
        .and_then(|response| response.revision.artifacts().ok())
        .map_or(0, |artifacts| artifacts.finalization.len())
}
