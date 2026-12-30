//! A backup reopened for recovery while no other device runs.

#[allow(dead_code, reason = "this test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "this test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
#[allow(dead_code, reason = "this test uses part of the shared helpers")]
mod support;

use std::time::{Duration, Instant};

use devices::{block, certify, pair, takeover_change};
use short_epochs::{height, run_until};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::EmbeddedNode;

/// A reopening backup that asks the device it follows waits three seconds
/// for committees and thirty for an answer when nobody is there.
const ASKING: Duration = Duration::from_secs(33);

#[test]
fn a_backup_opened_offline_starts_without_asking_and_takes_over() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_642;
    let home = short_epochs::deployment(chain_id, 93);
    let [first, mut second] = pair(
        [directories[0].path(), directories[1].path()],
        &home,
        Duration::from_secs(30),
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    let signer = BlsSigner::new(76u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);
    let reached = height(&laptop);
    run_until(&phone, |height| height >= reached);
    block_on(laptop.stop()).unwrap();
    let held = height(&phone);
    block_on(phone.stop()).unwrap();

    second.backup.backup_mut().unwrap().offline = true;
    let opening = Instant::now();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let opened = opening.elapsed();
    assert!(
        opened < ASKING / 2,
        "an offline backup took {opened:?} to open"
    );
    // A stop finalizes the views in flight, and the backup may have stored
    // blocks it had not applied when its height was read.
    let reopened = height(&phone);
    assert!(reopened >= held, "an offline backup lost blocks");

    let change = takeover_change(&phone);
    assert_eq!(change.term, 1);
    assert_eq!(change.cut.height, reopened);
    block_on(phone.take_over(certify(change))).unwrap();
    assert_eq!(phone.term(), 1);
    let after = finalize_a_write(&phone, &signer);
    await_certified_receipt(&phone, before);
    await_certified_receipt(&phone, after);
    assert_eq!(block(&phone, change.cut.height + 1).term, 1);
    block_on(phone.stop()).unwrap();
}
