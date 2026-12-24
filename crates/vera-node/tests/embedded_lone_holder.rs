//! A device that holds the term of a home while no other device runs.

#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::{Duration, Instant};

use commonware_glue::dkg::types::{EpochInfo, Payload};
use devices::{block, certify, pair, takeover_change};
use short_epochs::{BLOCKS_PER_EPOCH, height};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_domain::{DkgVariant, PublicKey};
use vera_node::{EmbeddedConfig, EmbeddedNode, SoloPacing};

/// Wait until `node` has finalized block `target`. The holder is alone, so
/// nothing but its own proposals can take it there.
fn reaches(node: &EmbeddedNode, target: u64) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let reached = height(node);
        if reached >= target {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the holder stayed at block {reached} below block {target}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The record of the next epoch that the last block of an epoch carries.
fn next_epoch(node: &EmbeddedNode, last: u64) -> EpochInfo<DkgVariant, PublicKey> {
    match block(node, last).payload {
        Some(Payload::EpochInfo(info)) => info,
        _ => panic!("block {last} carries no epoch"),
    }
}

#[test]
fn a_holder_that_joined_an_epoch_past_its_midpoint_builds_the_last_block_of_the_epoch() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_541;
    let dealt = short_epochs::deployment(chain_id, 141);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        Duration::from_secs(30),
    );
    // The active device builds a block only for a request, so the backup
    // joins at a height the test chooses.
    let mut quiet = first.active;
    quiet.pacing = Some(SoloPacing {
        idle: EmbeddedConfig::HEARTBEAT,
        batch: SoloPacing::BATCH,
        settled: SoloPacing::SETTLED,
    });
    let laptop = block_on(EmbeddedNode::start(quiet)).unwrap();
    let signer = BlsSigner::new(91u64.into(), chain_id).unwrap();
    let mut before = finalize_a_write(&laptop, &signer);
    while height(&laptop) < BLOCKS_PER_EPOCH / 2 + 4 {
        before = finalize_a_write(&laptop, &signer);
    }

    // The backup catches up by snapshot in the second half of the epoch:
    // the blocks of the first half never reach its consensus storage.
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    await_certified_receipt(&phone, before);
    block_on(laptop.stop()).unwrap();

    let change = takeover_change(&phone);
    let joined = change.cut.height;
    assert!(
        joined > BLOCKS_PER_EPOCH / 2 && joined < BLOCKS_PER_EPOCH - 2,
        "the backup took over at block {joined}"
    );
    block_on(phone.take_over(certify(change))).unwrap();

    // The holder is the deployment's only validator: nobody else builds the
    // block that ends the epoch it joined.
    let last = BLOCKS_PER_EPOCH - 1;
    reaches(&phone, last + 2);
    assert_eq!(block(&phone, last).term, 1);
    let carried = next_epoch(&phone, last);
    assert_eq!(carried.epoch.get(), 1);
    let after = finalize_a_write(&phone, &signer);
    await_certified_receipt(&phone, after);

    // The next epoch is one the holder entered at its first block.
    // Its reshare actor takes part in that one, and ends it with the record
    // the holder derived for the epoch before.
    reaches(&phone, 2 * BLOCKS_PER_EPOCH + 2);
    let derived = next_epoch(&phone, last + BLOCKS_PER_EPOCH);
    assert_eq!(derived.epoch.get(), 2);
    assert_eq!(carried.outcome, derived.outcome);
    assert_eq!(carried.output, derived.output);
    assert_eq!(carried.players, derived.players);
    assert_eq!(carried.next_players, derived.next_players);
    block_on(phone.stop()).unwrap();
}
