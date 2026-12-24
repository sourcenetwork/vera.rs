//! Terms approved by the deployment's devices against the device list in certified state.

use vera_domain::DeviceApproval;
use vera_modules::vera::devices::{
    DeviceRecord, DeviceTransportKey, device_key, device_transport_key,
};

use super::*;

const CUT: u64 = 10;

const fn seed(device: u8) -> [u8; 32] {
    [device; 32]
}

fn change(cut: &LightBlock) -> TermChange {
    TermChange {
        genesis_id: GENESIS,
        term: 1,
        holder: B256::ZERO,
        cut: TermCut {
            height: cut.height,
            block: cut.block_hash.parse().unwrap(),
        },
    }
}

fn key(device: u8) -> B256 {
    let unsigned = TermChange {
        genesis_id: GENESIS,
        term: 0,
        holder: B256::ZERO,
        cut: TermCut {
            height: 0,
            block: B256::ZERO,
        },
    };
    DeviceApproval::sign(&seed(device), &unsigned).device
}

/// The stored record of `device`, admitted at genesis and removed at `removed`.
fn record(device: u8, removed: Option<u64>) -> (Vec<u8>, Vec<u8>) {
    let record = DeviceRecord {
        admission: u64::from(device),
        admitted: 0,
        removed,
    };
    (device_key(&key(device).0), borsh::to_vec(&record).unwrap())
}

/// The transport key `device` enrolled for the admission [`record`] gives it.
fn transport(device: u8) -> (Vec<u8>, Vec<u8>) {
    let binding = DeviceTransportKey {
        genesis_id: GENESIS.0,
        admission: u64::from(device),
        public_key: [device; vera_crypto::mldsa65::PUBLIC_KEY_BYTES],
    };
    (
        device_transport_key(&key(device).0),
        borsh::to_vec(&binding).unwrap(),
    )
}

/// A certificate of term 1 that hands the role to device 1 at `cut`,
/// approved by `devices`.
fn by_devices(cut: &LightBlock, devices: &[u8]) -> TermCertificate {
    let change = TermChange {
        holder: key(1),
        ..change(cut)
    };
    let approvals = devices
        .iter()
        .map(|&device| DeviceApproval::sign(&seed(device), &change))
        .collect();
    TermCertificate::by_devices(change, approvals)
}

#[tokio::test]
async fn a_term_approved_by_two_listed_devices_is_followed() {
    let deployment = Deployment::with_devices(vec![record(1, None), record(2, None)]);
    let client = deployment.client();
    let cut = deployment.finalize(CUT, 0, 3);
    reaches(&client, &cut, 0).await;

    deployment.device.write().certificate = Some(by_devices(&cut, &[1, 2]));
    let first = deployment.finalize(CUT + 1, 1, 4);
    reaches(&client, &first, 1).await;
    let held = client.header_chain().term_certificate().unwrap();
    assert_eq!(held.devices.len(), 2);
    assert!(held.approvals.is_empty());
}

#[tokio::test]
async fn one_device_a_removed_one_or_an_unlisted_one_approves_no_term() {
    let deployment =
        Deployment::with_devices(vec![record(1, None), record(2, None), record(3, Some(CUT))]);
    let client = deployment.client();
    let cut = deployment.finalize(CUT, 0, 3);
    reaches(&client, &cut, 0).await;

    // One device alone, a device removed at the cut, a device the state never listed.
    for (height, devices) in [(11, &[1][..]), (12, &[1, 3]), (13, &[1, 4])] {
        deployment.device.write().certificate = Some(by_devices(&cut, devices));
        deployment.finalize(height, 1, 4);
        stays(&client, &cut).await;
        assert!(client.header_chain().term_certificate().is_none());
    }

    deployment.device.write().certificate = Some(by_devices(&cut, &[1, 2]));
    let followed = deployment.finalize(14, 1, 4);
    reaches(&client, &followed, 1).await;
}

#[tokio::test]
async fn a_holder_the_state_does_not_list_takes_no_term() {
    let deployment = Deployment::with_devices(vec![record(2, None), record(3, None)]);
    let client = deployment.client();
    let cut = deployment.finalize(CUT, 0, 3);
    reaches(&client, &cut, 0).await;

    deployment.device.write().certificate = Some(by_devices(&cut, &[2, 3]));
    deployment.finalize(CUT + 1, 1, 4);
    stays(&client, &cut).await;
}

#[tokio::test]
async fn a_removal_above_the_cut_binds_until_the_state_read_is_in_the_term() {
    let deployment = Deployment::with_devices(vec![record(1, None), record(2, Some(CUT + 1))]);
    let client = deployment.client();
    let cut = deployment.finalize(CUT, 0, 3);
    reaches(&client, &cut, 0).await;

    // The newest block the node serves state at is the replaced device's, in term 0.
    deployment.device.write().certificate = Some(by_devices(&cut, &[1, 2]));
    deployment
        .device
        .write()
        .hold(&block(deployment.root, CUT + 2, 0, 3));
    let first = block(deployment.root, CUT + 1, 1, 4);
    deployment.device.write().hold(&first);
    deployment.headers.send(header(&first, 1)).unwrap();
    stays(&client, &cut).await;

    let next = deployment.finalize(CUT + 2, 1, 4);
    reaches(&client, &next, 1).await;
}

#[tokio::test]
async fn devices_that_all_hold_transport_keys_approve_no_classical_term() {
    let deployment = Deployment::with_devices(vec![
        record(1, None),
        record(2, None),
        transport(1),
        transport(2),
    ]);
    let client = deployment.client();
    let cut = deployment.finalize(CUT, 0, 3);
    reaches(&client, &cut, 0).await;

    deployment.device.write().certificate = Some(by_devices(&cut, &[1, 2]));
    deployment.finalize(CUT + 1, 1, 4);
    stays(&client, &cut).await;
    assert!(client.header_chain().term_certificate().is_none());

    deployment.device.write().certificate = Some(certificate(1, &cut, &deployment.operator));
    let followed = deployment.finalize(CUT + 2, 1, 4);
    reaches(&client, &followed, 1).await;
}
