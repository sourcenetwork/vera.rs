//! Devices that reach each other only through forwarders, as a host that
//! tunnels between them arranges: each device is known to the other by the
//! address of a forwarder, which it announces in place of its listener.
//! Every node binds a port the system chooses and its forwarder learns it
//! once the node runs, so no port is reserved and released for a node.

#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[expect(dead_code, reason = "these tests forward, they do not relay")]
#[path = "support/proxy.rs"]
mod proxy;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::Duration;

use alloy_primitives::B256;
use devices::{Paired, certify, hand_over, pair, reach_at};
use proxy::Forwarder;
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_domain::ReceiptResponse;
use vera_node::EmbeddedNode;

const FRESHNESS: Duration = Duration::from_secs(30);

/// Have every device known to the other only at `forwarders[device]`,
/// which forwards to its listener, and announce that address. Each device
/// listens on a port the system chooses when it starts.
fn forward(devices: &mut [Paired; 2], forwarders: &[Forwarder; 2]) {
    let keys = [devices[0].key.clone(), devices[1].key.clone()];
    for (this, other) in [(0, 1), (1, 0)] {
        let device = &mut devices[this];
        for config in [&mut device.active, &mut device.backup] {
            config.p2p_listen = "127.0.0.1:0".parse().unwrap();
            config.p2p_dialable = Some(forwarders[this].address());
        }
        reach_at(device, &keys[other], forwarders[other].address());
    }
}

/// Start `config` and have `forwarder` relay to the port it bound.
fn start_behind(config: &vera_node::EmbeddedConfig, forwarder: &Forwarder) -> EmbeddedNode {
    let node = block_on(EmbeddedNode::start(config.clone())).unwrap();
    forwarder.retarget(node.p2p_addr());
    node
}

/// Have `active` finalize a write and return it if `node` still has no
/// receipt for it `quiet` later. A backup that lags behind its active device
/// goes on applying blocks it received before it was cut off, so its height
/// does not tell; a write submitted after the cut can reach it only through
/// a connection.
fn cut_off(
    node: &EmbeddedNode,
    active: &EmbeddedNode,
    signer: &BlsSigner,
    quiet: Duration,
) -> Option<B256> {
    let written = finalize_a_write(active, signer);
    std::thread::sleep(quiet);
    let receipt: Option<ReceiptResponse> = block_on(
        node.rpc()
            .request("vera_getReceiptProof", vec![serde_json::json!(written)]),
    )
    .unwrap();
    receipt.is_none().then_some(written)
}

#[test]
fn devices_known_by_forwarded_addresses_reconnect_and_switch_through_them() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_581;
    let dealt = short_epochs::deployment(chain_id, 181);
    let mut devices = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        FRESHNESS,
    );
    let forwarders = [Forwarder::pending(), Forwarder::pending()];
    forward(&mut devices, &forwarders);
    let [first, second] = &devices;
    let signer = BlsSigner::new(91u64.into(), chain_id).unwrap();

    let mut laptop = start_behind(&first.active, &forwarders[0]);
    let mut phone = start_behind(&second.backup, &forwarders[1]);
    // A switch in place binds the same ports again.
    let listeners = [laptop.p2p_addr(), phone.p2p_addr()];
    let written = finalize_a_write(&laptop, &signer);
    await_certified_receipt(&phone, written);

    // Without the forwarder the phone does not reach the laptop, also not at
    // the address the laptop listens on, and it dials the forwarder again.
    let [to_laptop, to_phone] = forwarders;
    let laptop_address = to_laptop.address();
    drop(to_laptop);
    let while_away = cut_off(&phone, &laptop, &signer, Duration::from_secs(10))
        .expect("the phone must not reach the laptop");
    let to_laptop = Forwarder::at(laptop_address, listeners[0]);
    await_certified_receipt(&phone, while_away);

    // The term exchange reaches the successor through its forwarder.
    let change = hand_over(&laptop, &second.key.public_key());
    let certificate = certify(change);
    block_on(phone.take_over(certificate.clone())).unwrap();
    block_on(laptop.follow(certificate)).unwrap();
    let after = finalize_a_write(&phone, &signer);
    await_certified_receipt(&laptop, after);

    // The device that now follows loses the forwarder to the new active
    // device the same way, and comes back through it.
    let phone_address = to_phone.address();
    drop(to_phone);
    let while_away = cut_off(&laptop, &phone, &signer, Duration::from_secs(10))
        .expect("the laptop must not reach the phone");
    let _to_phone = Forwarder::at(phone_address, listeners[1]);
    await_certified_receipt(&laptop, while_away);
    drop(to_laptop);
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn a_forwarded_address_that_changes_takes_a_restart_of_both_devices() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_582;
    let dealt = short_epochs::deployment(chain_id, 182);
    let mut devices = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        FRESHNESS,
    );
    let forwarders = [Forwarder::pending(), Forwarder::pending()];
    forward(&mut devices, &forwarders);
    let signer = BlsSigner::new(92u64.into(), chain_id).unwrap();

    let laptop = start_behind(&devices[0].active, &forwarders[0]);
    let phone = start_behind(&devices[1].backup, &forwarders[1]);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));

    // The laptop moves to a new forwarded address, and only the phone is
    // told: it connects there once, then dials the address the laptop
    // still announces.
    block_on(phone.stop()).unwrap();
    let [to_laptop, to_phone] = forwarders;
    drop(to_laptop);
    let moved = Forwarder::new(laptop.p2p_addr());
    let laptop_key = devices[0].key.clone();
    reach_at(&mut devices[1], &laptop_key, moved.address());
    let phone = start_behind(&devices[1].backup, &to_phone);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    let moved_address = moved.address();
    drop(moved);
    let moved = Forwarder::at(moved_address, laptop.p2p_addr());
    assert!(
        cut_off(&phone, &laptop, &signer, Duration::from_secs(10)).is_some(),
        "the phone must dial the address the laptop announces"
    );

    // Restarted, the laptop announces the new address, and the restarted
    // phone comes back through it after the forwarder is dropped again.
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
    devices[0].active.p2p_dialable = Some(moved.address());
    let laptop = start_behind(&devices[0].active, &moved);
    let phone = start_behind(&devices[1].backup, &to_phone);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    let address = moved.address();
    drop(moved);
    let while_away = cut_off(&phone, &laptop, &signer, Duration::from_secs(5))
        .expect("the phone must not reach the laptop");
    let _forwarders = [Forwarder::at(address, laptop.p2p_addr()), to_phone];
    await_certified_receipt(&phone, while_away);
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}
