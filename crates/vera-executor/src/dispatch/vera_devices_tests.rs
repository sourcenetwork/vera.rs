use vera_modules::kv_store::ModuleKvStore as _;
use vera_modules::vera::devices::{DeviceSet, device_key};

use super::*;
use crate::dispatch::{ModuleError, ModuleStatus};

fn key(seed: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn view(module: &mut VeraModule) -> DispatchReturn {
    dispatch(
        module,
        &mut AcpModule::new(),
        &BlockExecCtx::default(),
        &TxExecCtx {
            sequence: 0,
            tx_hash: vec![],
            signer: String::new(),
        },
        &IVera::getDevicesCall {}.abi_encode(),
        READ_GAS,
        None,
    )
}

#[test]
fn the_device_list_is_read_without_a_signer() {
    let mut module = VeraModule::new();
    module.seed_devices([key(1), key(2)]).unwrap();
    let result = view(&mut module).unwrap();
    assert!(matches!(result.output.status, ModuleStatus::Success));
    let bytes = IVera::getDevicesCall::abi_decode_returns(&result.output.bytes).unwrap();
    let devices: DeviceSet = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(devices, module.devices().unwrap());
    assert_eq!(devices.listed().count(), 2);
}

#[test]
fn an_unreadable_device_record_is_a_fault_of_the_node() {
    let mut module = VeraModule::new();
    let mut store = module.store().clone();
    store.put(&device_key(&key(1)), vec![1, 2, 3]);
    module = VeraModule::from_store(store);
    assert!(matches!(view(&mut module), Err(ModuleError::Fault(_))));

    use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner as _};
    use vera_modules::vera::administration::{
        AdministrativeCommand, AdministrativeRequest, OperatorApproval, OperatorPolicy,
    };
    let operator = SigningKey::from_bytes(&[9; 32].into()).unwrap();
    module
        .initialize_administration(OperatorPolicy {
            threshold: 1,
            keys: vec![hex::encode(operator.verifying_key().to_sec1_bytes())],
        })
        .unwrap();
    let request = AdministrativeRequest {
        genesis_id: [7; 32],
        sequence: 0,
        expires_at: 0,
        command: AdministrativeCommand::AddDevice(key(2)),
    };
    let signature: Signature = operator
        .sign_prehash(&request.signing_digest().unwrap())
        .unwrap();
    let signed = SignedAdministrativeRequest {
        request,
        approvals: vec![OperatorApproval {
            signer: 0,
            signature: hex::encode(signature.to_bytes()),
            webauthn: None,
        }],
    };
    let call = IVera::applyAdministrationCall {
        request: serde_json::to_vec(&signed).unwrap().into(),
    };
    let result = dispatch(
        &mut module,
        &mut AcpModule::new(),
        &BlockExecCtx {
            genesis_id: [7; 32],
            ..BlockExecCtx::default()
        },
        &TxExecCtx {
            sequence: 0,
            tx_hash: vec![],
            signer: String::new(),
        },
        &call.abi_encode(),
        500_000,
        None,
    );
    assert!(matches!(result, Err(ModuleError::Fault(_))));
}
