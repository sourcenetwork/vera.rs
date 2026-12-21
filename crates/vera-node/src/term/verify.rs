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

/// Recheck a certificate already authenticated at its cut against the local
/// device list, which can veto a removal from the predecessor's later blocks.
#[cfg(feature = "post-quantum")]
pub(super) fn verify_hybrid_devices(
    modules: &SharedModuleState,
    guard: &TermGuard,
    certificate: &vera_domain::HybridTermCertificate,
) -> Result<(), TermRefusal> {
    let modules = modules
        .read()
        .map_err(|_| TermRefusal::Policy("module state lock poisoned".into()))?;
    let (height, term) = guard.tip().unwrap_or_default();
    // A node below the certified cut may be missing admissions at the cut.
    if height < certificate.change.cut.height {
        return Ok(());
    }
    let devices = modules
        .vera
        .devices()
        .map_err(|error| TermRefusal::Policy(error.to_string()))?;
    vera_permission::judge_hybrid_term_devices(certificate, &devices, term)?;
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

#[cfg(all(test, feature = "post-quantum"))]
mod tests {
    use commonware_cryptography::{Signer as _, ed25519};
    use vera_domain::{TermChange, TermCut, TermError};
    use vera_modules::{
        ModuleState,
        kv_store::InMemoryKvStore,
        vera::{
            VeraModule,
            devices::{DeviceRecord, device_key},
        },
    };

    use super::*;
    use crate::term::{Authorization, authorization::hybrid_fixture, device_id};

    #[test]
    fn a_lagging_node_uses_cut_evidence_but_a_removal_above_the_cut_still_vetoes() {
        let holder = device_id(&ed25519::PrivateKey::from_seed(1).public_key());
        let change = TermChange {
            genesis_id: B256::repeat_byte(1),
            term: 2,
            holder,
            cut: TermCut {
                height: 12,
                block: B256::repeat_byte(2),
            },
        };
        let other = device_id(&ed25519::PrivateKey::from_seed(2).public_key());
        let Authorization::Hybrid(mut hybrid) = hybrid_fixture(change) else {
            unreachable!()
        };
        let mut approval = hybrid.certificate.devices[0].clone();
        approval.device = other;
        approval.admission = 2;
        hybrid.certificate.devices.push(approval);
        hybrid
            .certificate
            .devices
            .sort_by_key(|approval| approval.device);
        let certificate = &hybrid.certificate;
        let modules: SharedModuleState = Default::default();
        let guard = TermGuard::default();
        guard.observe(10, 1);
        // The holder was admitted at height 11, after this node's newest block.
        assert!(verify_hybrid_devices(&modules, &guard, certificate).is_ok());
        guard.observe(12, 1);
        assert!(matches!(
            verify_hybrid_devices(&modules, &guard, certificate),
            Err(TermRefusal::Certificate(TermError::Holder(_)))
        ));
        let removed = DeviceRecord {
            admission: 1,
            admitted: 11,
            removed: Some(13),
        };
        let listed = DeviceRecord {
            admission: 2,
            admitted: 11,
            removed: None,
        };
        let store = InMemoryKvStore::from_pairs(vec![
            (device_key(&holder.0), borsh::to_vec(&removed).unwrap()),
            (device_key(&other.0), borsh::to_vec(&listed).unwrap()),
        ]);
        *modules.write().unwrap() = ModuleState {
            vera: VeraModule::from_store(store),
            ..Default::default()
        };
        guard.observe(13, 1);
        assert!(matches!(
            verify_hybrid_devices(&modules, &guard, certificate),
            Err(TermRefusal::Certificate(TermError::Holder(_)))
        ));
        // Once the removal belongs to the successor term, it cannot void the switch.
        guard.observe(14, 2);
        assert!(verify_hybrid_devices(&modules, &guard, certificate).is_ok());
    }
}
