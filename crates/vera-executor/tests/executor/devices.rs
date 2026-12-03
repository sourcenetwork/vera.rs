//! Devices admitted and removed by administrative requests.

use super::native_call::member_request;
use super::*;
use alloy_sol_types::SolCall;
use ed25519_dalek::Signer as _;
use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner as _};
use vera_executor::{ModuleState, VeraExecutor, dispatch::VERA_ADDRESS};
use vera_modules::vera::{abi::IVera, administration::*, devices::DeviceSet};

const GENESIS: [u8; 32] = [7; 32];

fn operator() -> SigningKey {
    SigningKey::from_bytes(&[9; 32].into()).unwrap()
}

fn device(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

fn key(seed: u8) -> [u8; 32] {
    device(seed).verifying_key().to_bytes()
}

fn executor() -> VeraExecutor {
    let mut modules = ModuleState::default();
    modules
        .vera
        .initialize_administration(OperatorPolicy {
            threshold: 1,
            keys: vec![hex::encode(operator().verifying_key().to_sec1_bytes())],
        })
        .unwrap();
    modules.vera.seed_devices([key(1)]).unwrap();
    let executor = VeraExecutor::new(9001).with_genesis_id(GENESIS);
    executor.set_base_modules(modules);
    executor
}

const fn request(sequence: u64, command: AdministrativeCommand) -> AdministrativeRequest {
    AdministrativeRequest {
        genesis_id: GENESIS,
        sequence,
        expires_at: 100,
        command,
    }
}

fn call(request: AdministrativeRequest, signature: [u8; 64]) -> Vec<u8> {
    let signed = SignedAdministrativeRequest {
        request,
        approvals: vec![OperatorApproval {
            signer: 0,
            signature: hex::encode(signature),
            webauthn: None,
        }],
    };
    IVera::applyAdministrationCall {
        request: serde_json::to_vec(&signed).unwrap().into(),
    }
    .abi_encode()
}

fn by_operator(sequence: u64, command: AdministrativeCommand) -> Vec<u8> {
    let request = request(sequence, command);
    let signature: Signature = operator()
        .sign_prehash(&request.signing_digest().unwrap())
        .unwrap();
    call(request, signature.to_bytes().into())
}

/// Execute `calls` as the block at `height` and return whether each succeeded.
fn execute(executor: &VeraExecutor, height: u64, nonce: u64, calls: Vec<Vec<u8>>) -> Vec<bool> {
    let txs: Vec<Bytes> = calls
        .into_iter()
        .enumerate()
        .map(|(index, call)| member_request(VERA_ADDRESS, nonce + index as u64, call))
        .collect();
    let (outcome, modules) = executor
        .execute_with_modules(
            &BlockContext::new(height, 0, 30_000_000),
            &txs,
            executor.snapshot(),
        )
        .unwrap();
    executor.publish_snapshot(modules);
    outcome
        .receipts
        .iter()
        .map(vera_executor::ExecutionReceipt::success)
        .collect()
}

fn devices(executor: &VeraExecutor) -> DeviceSet {
    executor.modules().read().unwrap().vera.devices().unwrap()
}

#[test]
fn the_operator_policy_admits_and_removes_devices_at_the_blocks_height() {
    let executor = executor();
    let admitted = execute(
        &executor,
        7,
        0,
        vec![
            by_operator(0, AdministrativeCommand::AddDevice(key(2))),
            by_operator(1, AdministrativeCommand::AddDevice(key(2))),
            by_operator(1, AdministrativeCommand::AddDevice([0xdd; 32])),
            by_operator(1, AdministrativeCommand::RemoveDevice(key(3))),
        ],
    );
    assert_eq!(admitted, [true, false, false, false]);
    let listed = devices(&executor);
    let second = listed.get(&key(2)).unwrap();
    assert_eq!(
        (second.admission, second.admitted, second.removed),
        (1, 7, None)
    );
    assert_eq!(listed.get(&key(1)).unwrap().admitted, 0);

    let removed = execute(
        &executor,
        9,
        4,
        vec![by_operator(1, AdministrativeCommand::RemoveDevice(key(1)))],
    );
    assert_eq!(removed, [true]);
    let listed = devices(&executor);
    assert_eq!(listed.get(&key(1)).unwrap().removed, Some(9));
    assert_eq!(listed.listed().collect::<Vec<_>>(), [key(2)]);
    assert!(listed.counts(&key(1), 8, 1, 1));
    assert!(!listed.counts(&key(1), 9, 1, 1));
}

#[test]
fn a_device_key_does_not_approve_an_administrative_request() {
    let executor = executor();
    let request = request(0, AdministrativeCommand::AddDevice(key(2)));
    let signature = device(1)
        .sign(&request.signing_digest().unwrap())
        .to_bytes();
    assert_eq!(
        execute(&executor, 3, 0, vec![call(request, signature)]),
        [false]
    );
    assert!(devices(&executor).get(&key(2)).is_none());
    assert_eq!(
        execute(
            &executor,
            4,
            1,
            vec![by_operator(0, AdministrativeCommand::AddDevice(key(2)))]
        ),
        [true]
    );
}
