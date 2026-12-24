//! Two devices that both run a deployment as its validator, each in its
//! own term: a device taking the deployment over while cut off from the
//! one it replaces.

#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[expect(
    dead_code,
    reason = "the forwarder serves tests of announced addresses"
)]
#[path = "support/proxy.rs"]
mod proxy;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use devices::{Paired, certify, pair, reach_at, takeover_change};
use proxy::Relay;
use short_epochs::{height, run_until};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::{Contest, EmbeddedNode, TermRefusal};

/// Longer than any gap in the blocks of a device that proposes at the
/// daemon's cadence, so only a check made while proposing finds the other device.
const AWAKE: Duration = Duration::from_secs(10);

fn receipt(node: &EmbeddedNode, submission: B256) -> bool {
    let proof: Option<vera_domain::ReceiptResponse> = block_on(
        node.rpc()
            .request("vera_getReceiptProof", vec![serde_json::json!(submission)]),
    )
    .unwrap();
    proof.is_some()
}

/// The device's contest, if one is reported already.
fn contest(node: &EmbeddedNode) -> Option<Contest> {
    let mut future = std::pin::pin!(node.contested());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(contest) => Some(contest),
        std::task::Poll::Pending => None,
    }
}

/// Whether `node` finalizes nothing more for `quiet`.
fn stays_at(node: &EmbeddedNode, quiet: Duration) -> bool {
    let reached = height(node);
    std::thread::sleep(quiet);
    height(node) == reached
}

/// A loopback address no node listens on yet.
fn fresh_listen() -> std::net::SocketAddr {
    support::listen_address()
}

/// `backup` on an address of its own for a first run. The active device
/// learns the address a backup announces and dials it again; a backup that
/// later listens elsewhere is reached only through its relay.
fn on_first_address(backup: &vera_node::EmbeddedConfig) -> vera_node::EmbeddedConfig {
    let mut first = backup.clone();
    first.p2p_listen = fresh_listen();
    first
}

/// Relay each device's view of the other through a relay of its own.
fn relayed(devices: &mut [Paired; 2]) -> [Relay; 2] {
    let relays = [
        Relay::new(devices[0].active.p2p_listen),
        Relay::new(devices[1].active.p2p_listen),
    ];
    let keys = [devices[0].key.clone(), devices[1].key.clone()];
    reach_at(&mut devices[0], &keys[1], relays[1].address());
    reach_at(&mut devices[1], &keys[0], relays[0].address());
    relays
}

#[test]
fn an_active_device_cut_off_during_a_takeover_learns_of_the_term_when_it_reconnects() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_524;
    let dealt = short_epochs::deployment(chain_id, 124);
    let mut devices = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        AWAKE,
    );
    let relays = relayed(&mut devices);
    let [first, second] = &devices;
    let signer = BlsSigner::new(82u64.into(), chain_id).unwrap();

    let mut laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let phone = block_on(EmbeddedNode::start(on_first_address(&second.backup))).unwrap();
    let kept = finalize_a_write(&laptop, &signer);
    await_certified_receipt(&phone, kept);
    block_on(phone.stop()).unwrap();
    for relay in &relays {
        relay.close();
    }

    // The laptop stays awake and keeps validating; the phone, cut off from
    // it, takes the deployment over.
    let lost = finalize_a_write(&laptop, &signer);
    let mut phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    assert!(!receipt(&phone, lost));
    let certificate = certify(takeover_change(&phone));
    block_on(phone.take_over(certificate.clone())).unwrap();
    let other = BlsSigner::new(83u64.into(), chain_id).unwrap();
    let after = finalize_a_write(&phone, &other);
    let third = BlsSigner::new(84u64.into(), chain_id).unwrap();
    let also_lost = finalize_a_write(&laptop, &third);
    assert!(height(&laptop) > certificate.change.cut.height);

    for relay in &relays {
        relay.open();
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while laptop.term() < 1 {
        assert!(
            Instant::now() < deadline,
            "the laptop never learned of term 1"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(block_on(laptop.demoted()), certificate.clone().into());
    assert!(matches!(
        block_on(laptop.resume()),
        Err(vera_node::EmbedError::Term(TermRefusal::Superseded(_)))
    ));
    // The proposal fence is immediate. Finalizing work already in flight
    // can take longer than one quiet window under load.
    let drain_deadline = Instant::now() + Duration::from_secs(30);
    while !stays_at(&laptop, Duration::from_secs(3)) {
        assert!(
            Instant::now() < drain_deadline,
            "the demoted laptop kept finalizing"
        );
    }
    let discarded = block_on(laptop.follow(certificate)).unwrap();
    let mut voided: Vec<_> = discarded.iter().map(|entry| entry.submission).collect();
    voided.sort();
    let mut expected = vec![lost, also_lost];
    expected.sort();
    assert_eq!(voided, expected);
    for written in [kept, after] {
        await_certified_receipt(&laptop, written);
    }
    assert!(!receipt(&laptop, lost));
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn the_holder_of_a_later_term_tells_the_device_it_replaced_and_goes_on() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_525;
    let dealt = short_epochs::deployment(chain_id, 125);
    let mut devices = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        AWAKE,
    );
    let relays = relayed(&mut devices);
    let [first, second] = &devices;
    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let phone = block_on(EmbeddedNode::start(on_first_address(&second.backup))).unwrap();
    run_until(&phone, |reached| reached >= 3);
    block_on(phone.stop()).unwrap();
    relays[0].close();
    relays[1].close();
    let mut phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    let certificate = certify(takeover_change(&phone));
    block_on(phone.take_over(certificate)).unwrap();
    // Only the phone's way to the laptop opens. The laptop answers the
    // phone's question in the old term, which does not hold the phone
    // back, and learns of the term from the question.
    relays[0].open();
    let reached = height(&phone);
    run_until(&phone, |now| now > reached + 5);
    assert_eq!(contest(&phone), None);
    let deadline = Instant::now() + Duration::from_secs(60);
    while laptop.term() < 1 {
        assert!(
            Instant::now() < deadline,
            "the laptop never learned of term 1"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(matches!(
        block_on(laptop.resume()),
        Err(vera_node::EmbedError::Term(TermRefusal::Superseded(_)))
    ));
    // The replaced device now answers with the phone's own certificate,
    // which does not hold the phone back either.
    let reached = height(&phone);
    run_until(&phone, |now| {
        now > reached + 2 * short_epochs::BLOCKS_PER_EPOCH
    });
    assert_eq!(contest(&phone), None);
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}
