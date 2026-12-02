//! The address an embedded node's consensus listener is bound to, as a host
//! reads it to tell another device where to dial.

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

use std::{
    net::{SocketAddr, TcpListener},
    time::Duration,
};

use devices::{certify, hand_over, pair, reach_at};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::{DeviceKey, EmbedError, EmbeddedNode};

const FRESHNESS: Duration = Duration::from_secs(30);

fn any_port() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[test]
fn a_system_chosen_port_is_reported_and_a_backup_dials_it() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let chain_id = 9_591;
    let dealt = short_epochs::deployment(chain_id, 191);
    let key = DeviceKey::generate().unwrap();
    let mut settings = backup::active(first.path(), &dealt, &[&key]);
    settings.p2p_listen = any_port();
    let active = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    let address = active.p2p_addr();
    assert_eq!(address.ip(), settings.p2p_listen.ip());
    assert_ne!(address.port(), 0);
    let signer = BlsSigner::new(93u64.into(), chain_id).unwrap();
    let written = finalize_a_write(&active, &signer);

    settings.p2p_listen = address;
    let mut following = backup::backup(second.path(), &dealt, &settings, &key);
    following.p2p_listen = any_port();
    let follower = block_on(EmbeddedNode::start(following)).unwrap();
    assert_ne!(follower.p2p_addr().port(), 0);
    await_certified_receipt(&follower, written);
    await_certified_receipt(&follower, finalize_a_write(&active, &signer));
    block_on(follower.stop()).unwrap();
    block_on(active.stop()).unwrap();
}

#[test]
fn an_explicit_port_is_reported_as_given_and_one_in_use_fails_the_start() {
    let directory = tempfile::tempdir().unwrap();
    let dealt = short_epochs::deployment(9_592, 192);
    let settings = short_epochs::settings(directory.path(), &dealt, true);
    assert_ne!(settings.p2p_listen.port(), 0);
    let node = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    assert_eq!(node.p2p_addr(), settings.p2p_listen);
    block_on(node.stop()).unwrap();

    let taken = TcpListener::bind(any_port()).unwrap();
    let mut settings = settings;
    settings.p2p_listen = taken.local_addr().unwrap();
    let refused = block_on(EmbeddedNode::start(settings.clone()));
    assert!(matches!(
        refused,
        Err(EmbedError::P2pBind { address, .. }) if address == settings.p2p_listen
    ));
    drop(taken);
    let node = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    assert_eq!(node.p2p_addr(), settings.p2p_listen);
    block_on(node.stop()).unwrap();
}

#[test]
fn a_chosen_port_stays_across_a_takeover_and_a_follow() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_593;
    let dealt = short_epochs::deployment(chain_id, 193);
    let mut devices = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        FRESHNESS,
    );
    devices[0].active.p2p_listen = any_port();
    let signer = BlsSigner::new(94u64.into(), chain_id).unwrap();

    let mut laptop = block_on(EmbeddedNode::start(devices[0].active.clone())).unwrap();
    let address = laptop.p2p_addr();
    assert_ne!(address.port(), 0);
    let laptop_key = devices[0].key.clone();
    reach_at(&mut devices[1], &laptop_key, address);
    let mut phone = block_on(EmbeddedNode::start(devices[1].backup.clone())).unwrap();
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));

    let certificate = certify(hand_over(&laptop, &devices[1].key.public_key()));
    block_on(phone.take_over(dealt.keys().clone(), certificate.clone())).unwrap();
    block_on(laptop.follow(certificate)).unwrap();
    assert_eq!(laptop.p2p_addr(), address);
    await_certified_receipt(&laptop, finalize_a_write(&phone, &signer));

    // The phone follows the laptop again at the address the laptop reported
    // before either switch.
    let certificate = certify(hand_over(&phone, &laptop_key.public_key()));
    block_on(laptop.take_over(dealt.keys().clone(), certificate.clone())).unwrap();
    block_on(phone.follow(certificate)).unwrap();
    assert_eq!(laptop.p2p_addr(), address);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}
