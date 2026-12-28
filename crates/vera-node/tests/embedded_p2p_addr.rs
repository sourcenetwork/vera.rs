//! The address an embedded node's consensus listener is bound to, as a host
//! reads it to tell another device where to dial.

#[expect(dead_code, reason = "these tests do not wait for heights")]
#[path = "support/backup.rs"]
mod backup;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::{
    collections::HashSet,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Barrier},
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
    let settings = short_epochs::settings(directory.path(), &dealt);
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
    block_on(phone.take_over(certificate.clone())).unwrap();
    block_on(laptop.follow(certificate)).unwrap();
    assert_eq!(laptop.p2p_addr(), address);
    await_certified_receipt(&laptop, finalize_a_write(&phone, &signer));

    // The phone follows the laptop again at the address the laptop reported
    // before either switch.
    let certificate = certify(hand_over(&phone, &laptop_key.public_key()));
    block_on(laptop.take_over(certificate.clone())).unwrap();
    block_on(phone.follow(certificate)).unwrap();
    assert_eq!(laptop.p2p_addr(), address);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}

#[test]
fn concurrent_ephemeral_starts_bind_distinct_ports_and_accept_immediately_on_ready() {
    let barrier = Arc::new(Barrier::new(4));
    let handles: Vec<_> = (0..4u64)
        .map(|index| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let directory = tempfile::tempdir().unwrap();
                let dealt = short_epochs::deployment(9_594 + index, 194 + index);
                let mut settings = short_epochs::settings(directory.path(), &dealt);
                settings.p2p_listen = any_port();
                let node = block_on(EmbeddedNode::start(settings)).unwrap();
                let addr = node.p2p_addr();
                assert_ne!(addr.port(), 0);
                // The listener is already bound and accepting connections as soon as start returns.
                assert_eq!(
                    TcpListener::bind(addr).unwrap_err().kind(),
                    std::io::ErrorKind::AddrInUse
                );
                drop(
                    TcpStream::connect_timeout(&addr, Duration::from_secs(5))
                        .expect("bound P2P listener accepts immediately after start"),
                );
                let status: serde_json::Value =
                    block_on(node.rpc().call_empty("vera_nodeStatus")).unwrap();
                assert!(status.is_object());
                // Hold all four nodes live together so the OS cannot recycle any port before comparison.
                barrier.wait();
                block_on(node.stop()).unwrap();
                addr
            })
        })
        .collect();

    let addresses: HashSet<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    assert_eq!(addresses.len(), 4);
}

#[test]
fn an_occupied_backup_port_fails_before_mutating_durable_role() {
    let directory = tempfile::tempdir().unwrap();
    let chain_id = 9_598;
    let dealt = short_epochs::deployment(chain_id, 198);
    let key = DeviceKey::generate().unwrap();
    let mut active_settings = backup::active(directory.path(), &dealt, &[&key]);
    active_settings.p2p_listen = any_port();
    let active = block_on(EmbeddedNode::start(active_settings.clone())).unwrap();
    let signer = BlsSigner::new(98u64.into(), chain_id).unwrap();
    let _ = finalize_a_write(&active, &signer);
    block_on(active.stop()).unwrap();
    let term_before = std::fs::read(directory.path().join("term.json")).ok();

    let occupied = TcpListener::bind(any_port()).unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let mut backup_settings = backup::backup(directory.path(), &dealt, &active_settings, &key);
    backup_settings.p2p_listen = occupied_addr;
    let refused = block_on(EmbeddedNode::start(backup_settings));
    assert!(matches!(
        refused,
        Err(EmbedError::P2pBind { address, .. }) if address == occupied_addr
    ));
    assert_eq!(
        std::fs::read(directory.path().join("term.json")).ok(),
        term_before,
        "a failed bind must not mutate durable term state"
    );

    // The previously active home still reopens cleanly as Active.
    let reopened = block_on(EmbeddedNode::start(active_settings)).unwrap();
    block_on(reopened.stop()).unwrap();
    drop(occupied);
}
