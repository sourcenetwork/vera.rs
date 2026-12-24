//! An active device that starts on another address makes itself known to
//! its backups, which dial the address their hosts configured.

#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::{
    fs,
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use commonware_codec::Encode as _;
use devices::pair;
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::EmbeddedNode;

const FRESHNESS: Duration = Duration::from_secs(30);
/// Longest a backup takes to hear of the active device's new address: the
/// active device dials a backup that does not answer at least once a minute.
const HEARD: Duration = Duration::from_secs(150);

fn free_address() -> SocketAddr {
    support::listen_address()
}

/// The address the active device announces to `backup`, once it is not `known`.
fn announced(backup: &EmbeddedNode, known: Option<SocketAddr>) -> SocketAddr {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime
        .block_on(async {
            tokio::time::timeout(HEARD, async {
                match known {
                    Some(address) => backup.active_moved(address).await,
                    None => backup.wait_for_active_address().await,
                }
            })
            .await
        })
        .expect("the backup did not hear where the active device moved")
}

fn wait_for_recorded_follower(directory: &Path, follower: &vera_node::DeviceKey) {
    #[derive(serde::Deserialize)]
    struct Record {
        followers: Followers,
    }

    #[derive(serde::Deserialize)]
    struct Followers {
        devices: Vec<B256>,
    }

    let follower = B256::from_slice(follower.public_key().encode().as_ref());
    let path = directory.join("term.json");
    let deadline = Instant::now() + HEARD;
    loop {
        match fs::read(&path) {
            Ok(bytes) => {
                let record: Record = serde_json::from_slice(&bytes).unwrap();
                if record.followers.devices.contains(&follower) {
                    return;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("read {}: {error}", path.display()),
        }
        assert!(
            Instant::now() < deadline,
            "the active device did not record its follower"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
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
    assert_eq!(announced(&phone, None), before);
    assert_eq!(phone.active_address(), Some(before));
    assert_eq!(announced(&phone, None), before);
    assert_eq!(laptop.active_address(), None);
    // The laptop remembers a backup once the backup has answered it, and
    // dials only the backups it remembers.
    wait_for_recorded_follower(&first.active.data_dir, &second.key);

    // The laptop comes back on a port its host did not choose before. The
    // phone's host is told nothing: its node still dials the old port.
    block_on(laptop.stop()).unwrap();
    let mut restarted = first.active;
    restarted.p2p_listen = free_address();
    assert_ne!(restarted.p2p_listen, before);
    let laptop = block_on(EmbeddedNode::start(restarted)).unwrap();
    let after = laptop.p2p_addr();
    let written = finalize_a_write(&laptop, &signer);
    assert_eq!(announced(&phone, Some(before)), after);
    assert_eq!(phone.active_address(), Some(after));
    await_certified_receipt(&phone, written);

    // A backup restarted with the old address is found the same way. The
    // laptop dials a backup that stays away less and less often, so this
    // can take longer than the first time.
    block_on(phone.stop()).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    assert_eq!(announced(&phone, Some(before)), after);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}
