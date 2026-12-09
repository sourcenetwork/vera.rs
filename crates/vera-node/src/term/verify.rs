//! Checking a term certificate against this node's finalized state.

use alloy_primitives::B256;
use vera_app::TermGuard;
use vera_domain::TermCertificate;
use vera_executor::SharedModuleState;

use super::TermRefusal;

/// Verify `certificate` against the operator policy and the device list of
/// the node's finalized state, read in the term of its newest block.
pub(crate) fn verify(
    modules: &SharedModuleState,
    genesis_id: &B256,
    guard: &TermGuard,
    certificate: &TermCertificate,
) -> Result<(), TermRefusal> {
    let (operators, records) = {
        let modules = modules
            .read()
            .map_err(|_| TermRefusal::Policy("module state lock poisoned".into()))?;
        let operators = modules
            .vera
            .administration()
            .map_err(|error| TermRefusal::Policy(error.to_string()))?
            .ok_or_else(|| TermRefusal::Policy("operator authority is not configured".into()))?
            .policy;
        let records = modules
            .vera
            .device_records()
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        (operators, records)
    };
    let term = guard.tip().map_or(0, |(_, term)| term);
    vera_permission::verify_term_certificate(
        certificate,
        genesis_id,
        &vera_permission::TermPolicy {
            operators: &operators,
            devices: vera_permission::TermDevices::Listed {
                devices: &records.devices,
                term,
                hybrid_only: records.hybrid_only(),
            },
        },
    )?;
    Ok(())
}

/// Refuse a bare certificate between devices that have staged hybrid transport.
#[cfg(feature = "post-quantum")]
pub(super) fn require_holder_proof(
    modules: &SharedModuleState,
    holder: &B256,
) -> Result<(), TermRefusal> {
    let enrolled = modules
        .read()
        .map_err(|_| TermRefusal::Policy("module state lock poisoned".into()))?
        .vera
        .device_transport(&holder.0)
        .map_err(|error| TermRefusal::Policy(error.to_string()))?
        .is_some();
    if enrolled {
        return Err(TermRefusal::Policy(
            "the successor's enrolled transport key requires a certified holder proof".into(),
        ));
    }
    Ok(())
}
