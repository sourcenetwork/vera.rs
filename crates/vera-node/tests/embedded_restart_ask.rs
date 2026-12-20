//! An active device that lists others asks them where they stand before its
//! first proposal after every start, however recent its newest block.

#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::{Duration, Instant};

use devices::{certify, pair, takeover_change};
use short_epochs::{height, run_until};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::EmbeddedNode;
use vera_node::TermAuthorization;

/// Far longer than either test runs, so only the question asked at the
/// start can find the other device.
const FRESHNESS: Duration = Duration::from_secs(300);

fn proposed(node: &EmbeddedNode) -> u64 {
    let status: vera_jsonrpc::NodeStatus =
        block_on(node.rpc().call_empty("vera_nodeStatus")).unwrap();
    status.proposed_count
}

/// The certificate the device was demoted with, if it was demoted already.
fn demoted(node: &EmbeddedNode) -> Option<TermAuthorization> {
    let mut future = std::pin::pin!(node.demoted());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(certificate) => Some(certificate),
        std::task::Poll::Pending => None,
    }
}

#[test]
fn a_device_restarted_at_once_learns_of_a_takeover_before_it_proposes() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_531;
    let dealt = short_epochs::deployment(chain_id, 131);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        FRESHNESS,
    );
    let signer = BlsSigner::new(85u64.into(), chain_id).unwrap();

    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let kept = finalize_a_write(&laptop, &signer);
    await_certified_receipt(&phone, kept);
    block_on(laptop.stop()).unwrap();

    // The phone takes the deployment over while the laptop is down.
    let certificate = certify(takeover_change(&phone));
    block_on(phone.take_over(certificate.clone())).unwrap();
    let after = finalize_a_write(&phone, &signer);

    // The laptop starts again well inside its window, as the validator of
    // the term it held. It asks the phone before it proposes and is told.
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let restarted_at = height(&laptop);
    let deadline = Instant::now() + Duration::from_secs(60);
    let learned = loop {
        if let Some(learned) = demoted(&laptop) {
            break learned;
        }
        assert_eq!(
            proposed(&laptop),
            0,
            "the laptop proposed in the term it was replaced in"
        );
        assert!(Instant::now() < deadline, "the laptop was never told");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(learned, certificate.clone().into());
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(proposed(&laptop), 0);
    assert_eq!(height(&laptop), restarted_at);

    // It finalized nothing alone, so following discards nothing.
    let mut laptop = laptop;
    let discarded = block_on(laptop.follow(certificate)).unwrap();
    assert!(discarded.is_empty(), "{discarded:?}");
    for written in [kept, after] {
        await_certified_receipt(&laptop, written);
    }
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn a_device_that_reaches_nobody_at_its_start_proposes_after_the_answer_timeout() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let dealt = short_epochs::deployment(9_532, 132);
    let [mut first, _second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        FRESHNESS,
    );
    let answer_timeout = Duration::from_secs(6);
    first.active.switching.as_mut().unwrap().answer_timeout = answer_timeout;

    // The other device is never started.
    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    run_until(&laptop, |reached| reached >= 3);
    block_on(laptop.stop()).unwrap();

    let starting = Instant::now();
    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let restarted_at = height(&laptop);
    run_until(&laptop, |reached| reached > restarted_at);
    let waited = starting.elapsed();
    assert!(
        waited >= answer_timeout,
        "the laptop proposed after {waited:?}, without waiting for an answer"
    );
    let reached = height(&laptop);
    run_until(&laptop, |now| now > reached + 3);
    assert!(proposed(&laptop) > 0);
    assert_eq!(demoted(&laptop), None);
    block_on(laptop.stop()).unwrap();
}
