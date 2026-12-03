//! An active device that starts on another address makes itself known to
//! its backups, which dial the address their hosts configured.

#[expect(dead_code, reason = "these tests switch no device")]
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

use devices::pair;
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::EmbeddedNode;

const FRESHNESS: Duration = Duration::from_secs(30);
/// Longer than the active device's announcement interval.
const ANSWERED: Duration = Duration::from_secs(7);
/// Longest a backup takes to hear of the active device's new address: the
/// active device dials a backup that does not answer at least once a minute.
const HEARD: Duration = Duration::from_secs(150);

fn free_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// The address the active device announces to `backup`, once it is not `known`.
fn moved(backup: &EmbeddedNode, known: SocketAddr) -> SocketAddr {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime
        .block_on(async { tokio::time::timeout(HEARD, backup.active_moved(known)).await })
        .expect("the backup did not hear where the active device moved")
}

#[test]
fn a_backup_finds_an_active_device_that_restarted_on_another_port() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_731;
    let dealt = short_epochs::deployment(chain_id, 331);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        FRESHNESS,
    );
    let signer = BlsSigner::new(131u64.into(), chain_id).unwrap();
    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    let before = laptop.p2p_addr();
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    // A connected backup hears the address it already dials.
    assert_eq!(moved(&phone, free_address()), before);
    assert_eq!(phone.active_address(), Some(before));
    assert_eq!(laptop.active_address(), None);
    // The laptop remembers a backup once the backup has answered it, and
    // dials only the backups it remembers.
    std::thread::sleep(ANSWERED);

    // The laptop comes back on a port its host did not choose before. The
    // phone's host is told nothing: its node still dials the old port.
    block_on(laptop.stop()).unwrap();
    let mut restarted = first.active;
    restarted.p2p_listen = free_address();
    assert_ne!(restarted.p2p_listen, before);
    let laptop = block_on(EmbeddedNode::start(restarted)).unwrap();
    let after = laptop.p2p_addr();
    let written = finalize_a_write(&laptop, &signer);
    await_certified_receipt(&phone, written);
    assert_eq!(moved(&phone, before), after);
    assert_eq!(phone.active_address(), Some(after));

    // A backup restarted with the old address is found the same way. The
    // laptop dials a backup that stays away less and less often, so this
    // can take longer than the first time.
    block_on(phone.stop()).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    assert_eq!(moved(&phone, before), after);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}
