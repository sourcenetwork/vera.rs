//! Changing the account's devices on a running embedded node.

#[expect(dead_code, reason = "these tests do not wait for heights")]
#[path = "support/backup.rs"]
mod backup;
#[expect(dead_code, reason = "these tests hand over without reading blocks")]
#[path = "support/devices.rs"]
mod devices;
#[expect(dead_code, reason = "these tests keep keys in memory")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::Duration;

use devices::{certify, devices_with, hand_over};
use short_epochs::{deployment, height};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::{Device, DeviceKey, DeviceRefusal, EmbedError, EmbeddedNode};

const FRESHNESS: Duration = Duration::from_secs(30);

/// Whether `node` finalizes nothing for `quiet` while its active device
/// keeps finalizing at the daemon's cadence.
fn cut_off(node: &EmbeddedNode, quiet: Duration) -> bool {
    // Blocks already on their way arrive first.
    std::thread::sleep(Duration::from_secs(2));
    let reached = height(node);
    std::thread::sleep(quiet);
    height(node) == reached
}

#[test]
fn a_running_active_device_admits_an_added_backup_and_drops_a_removed_one() {
    let directories = [(); 4].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_601;
    let dealt = deployment(chain_id, 201);
    let (first, second) = (
        DeviceKey::generate().unwrap(),
        DeviceKey::generate().unwrap(),
    );
    let settings = backup::active(directories[0].path(), &dealt, &[&first]);
    let mut active = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    let signer = BlsSigner::new(95u64.into(), chain_id).unwrap();
    let listed = block_on(EmbeddedNode::start(backup::backup(
        directories[1].path(),
        &dealt,
        &settings,
        &first,
    )))
    .unwrap();
    await_certified_receipt(&listed, finalize_a_write(&active, &signer));

    let mut early = backup::backup(directories[2].path(), &dealt, &settings, &second);
    early.catch_up_timeout = Duration::from_secs(5);
    let refused = block_on(EmbeddedNode::start(early)).unwrap_err();
    assert!(matches!(refused, EmbedError::Stopped(_)), "{refused}");

    block_on(active.set_devices(vec![first.public_key(), second.public_key()], Vec::new()))
        .unwrap();
    let added = block_on(EmbeddedNode::start(backup::backup(
        directories[3].path(),
        &dealt,
        &settings,
        &second,
    )))
    .unwrap();
    await_certified_receipt(&added, finalize_a_write(&active, &signer));

    block_on(active.set_devices(vec![second.public_key()], Vec::new())).unwrap();
    assert!(cut_off(&listed, Duration::from_secs(10)));
    let while_removed = finalize_a_write(&active, &signer);
    await_certified_receipt(&added, while_removed);

    // Listed again, the removed backup comes back without a restart.
    block_on(active.set_devices(vec![first.public_key(), second.public_key()], Vec::new()))
        .unwrap();
    await_certified_receipt(&listed, while_removed);
    block_on(added.stop()).unwrap();
    block_on(listed.stop()).unwrap();
    block_on(active.stop()).unwrap();
}

#[test]
fn a_node_sized_for_no_peer_admits_no_device() {
    let directory = tempfile::tempdir().unwrap();
    let dealt = deployment(9_602, 202);
    let settings = backup::active(directory.path(), &dealt, &[]);
    let mut node = block_on(EmbeddedNode::start(settings)).unwrap();
    let key = DeviceKey::generate().unwrap();

    let refused = block_on(node.set_devices(vec![key.public_key()], Vec::new()));
    assert!(matches!(
        refused,
        Err(EmbedError::Devices(DeviceRefusal::NoPeerChannels))
    ));
    let device = Device {
        key: key.public_key(),
        address: "127.0.0.1:1".parse().unwrap(),
    };
    assert!(matches!(
        block_on(node.set_devices(Vec::new(), vec![device])),
        Err(EmbedError::Devices(DeviceRefusal::NotSwitching))
    ));
    block_on(node.set_devices(Vec::new(), Vec::new())).unwrap();
    block_on(node.stop()).unwrap();
}

#[test]
fn a_device_added_at_runtime_takes_over_and_the_set_outlives_both_switches() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_603;
    let dealt = deployment(chain_id, 203);
    let keys = [
        DeviceKey::generate().unwrap(),
        DeviceKey::generate().unwrap(),
    ];
    let addresses = [0, 1]
        .map(|index| short_epochs::settings(directories[index].path(), &dealt, true).p2p_listen);
    let mut devices = devices_with(
        [directories[0].path(), directories[1].path()],
        &dealt,
        FRESHNESS,
        keys.clone(),
        addresses,
    );
    // The laptop starts as the only device; the phone lists the laptop.
    let phone_device = devices[0]
        .active
        .switching
        .as_mut()
        .unwrap()
        .devices
        .remove(0);
    let signer = BlsSigner::new(96u64.into(), chain_id).unwrap();
    let mut laptop = block_on(EmbeddedNode::start(devices[0].active.clone())).unwrap();
    let written = finalize_a_write(&laptop, &signer);

    let refused = block_on(laptop.set_devices(
        Vec::new(),
        vec![Device {
            key: keys[0].public_key(),
            address: addresses[0],
        }],
    ));
    assert!(matches!(
        refused,
        Err(EmbedError::Devices(DeviceRefusal::ListsItself))
    ));
    let refused =
        block_on(laptop.set_devices(Vec::new(), vec![phone_device.clone(), phone_device.clone()]));
    assert!(matches!(
        refused,
        Err(EmbedError::Devices(DeviceRefusal::Duplicate(_)))
    ));
    block_on(laptop.set_devices(Vec::new(), vec![phone_device])).unwrap();
    let mut phone = block_on(EmbeddedNode::start(devices[1].backup.clone())).unwrap();
    await_certified_receipt(&phone, written);

    let certificate = certify(hand_over(&laptop, &keys[1].public_key()));
    // The successor of the announced handover stays listed.
    let refused = block_on(laptop.set_devices(Vec::new(), Vec::new()));
    assert!(matches!(
        refused,
        Err(EmbedError::Devices(DeviceRefusal::Successor(_)))
    ));
    block_on(phone.take_over(dealt.keys().clone(), certificate.clone())).unwrap();
    block_on(laptop.follow(certificate)).unwrap();
    await_certified_receipt(&laptop, finalize_a_write(&phone, &signer));

    // The laptop now follows the phone, which it keeps listed.
    let refused = block_on(laptop.set_devices(Vec::new(), Vec::new()));
    assert!(matches!(
        refused,
        Err(EmbedError::Devices(DeviceRefusal::Holder(_)))
    ));

    // Started again as the active device, the laptop admits the phone from
    // the list it was given while it ran.
    let certificate = certify(hand_over(&phone, &keys[0].public_key()));
    block_on(laptop.take_over(dealt.keys().clone(), certificate.clone())).unwrap();
    block_on(phone.follow(certificate)).unwrap();
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}

#[test]
fn a_backup_added_at_runtime_dials_the_port_the_system_chose() {
    let directories = [(); 2].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_604;
    let dealt = deployment(chain_id, 204);
    let (listed, added) = (
        DeviceKey::generate().unwrap(),
        DeviceKey::generate().unwrap(),
    );
    let mut settings = backup::active(directories[0].path(), &dealt, &[&listed]);
    settings.p2p_listen = "127.0.0.1:0".parse().unwrap();
    let mut active = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    let address = active.p2p_addr();
    assert_ne!(address.port(), 0);
    let signer = BlsSigner::new(96u64.into(), chain_id).unwrap();
    let written = finalize_a_write(&active, &signer);

    block_on(active.set_devices(vec![listed.public_key(), added.public_key()], Vec::new()))
        .unwrap();
    assert_eq!(active.p2p_addr(), address);
    settings.p2p_listen = address;
    let mut following = backup::backup(directories[1].path(), &dealt, &settings, &added);
    following.p2p_listen = "127.0.0.1:0".parse().unwrap();
    let backup = block_on(EmbeddedNode::start(following)).unwrap();
    await_certified_receipt(&backup, written);
    await_certified_receipt(&backup, finalize_a_write(&active, &signer));
    block_on(backup.stop()).unwrap();
    block_on(active.stop()).unwrap();
}
