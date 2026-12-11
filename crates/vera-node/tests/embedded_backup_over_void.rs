//! Starting a replaced device directly as a backup over blocks a later term voided.

#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use devices::{block, certify, hand_over, pair, takeover_change};
use short_epochs::{height, run_until};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_node::{EmbedError, EmbeddedConfig, EmbeddedNode, TermRefusal};

static PANICKED: AtomicBool = AtomicBool::new(false);

fn receipt(node: &EmbeddedNode, submission: alloy_primitives::B256) -> bool {
    let proof: Option<vera_domain::ReceiptResponse> = block_on(
        node.rpc()
            .request("vera_getReceiptProof", vec![serde_json::json!(submission)]),
    )
    .unwrap();
    proof.is_some()
}

/// Start `config` and wait until it reaches `target`. A node that refuses
/// a block of the later term after its start returned has stored the term's
/// certificate, and the host starts it again, as it would after any stop.
fn follow_from_start(config: &EmbeddedConfig, target: u64) -> EmbeddedNode {
    let mut node = block_on(EmbeddedNode::start(config.clone())).unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut restarted = false;
    loop {
        // A node that stopped answers no request; its failure says why.
        let reached: Option<vera_jsonrpc::NodeStatus> =
            block_on(node.rpc().call_empty("vera_nodeStatus")).ok();
        let reached = reached.and_then(|status| status.finalized_height);
        if reached.is_some_and(|reached| reached >= target) {
            return node;
        }
        assert!(
            Instant::now() < deadline,
            "the backup stayed at {reached:?}"
        );
        let failure = {
            let mut failed = std::pin::pin!(node.failed());
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            match failed.as_mut().poll(&mut context) {
                std::task::Poll::Ready(error) => Some(error),
                std::task::Poll::Pending => None,
            }
        };
        if let Some(error) = failure {
            assert!(
                !restarted
                    && matches!(
                        error,
                        EmbedError::Term(TermRefusal::LaterTerm {
                            certificate: Some(_),
                            ..
                        })
                    ),
                "{error}"
            );
            restarted = true;
            node = block_on(EmbeddedNode::start(config.clone())).unwrap();
            continue;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_replaced_device_started_as_a_backup_rewinds_above_the_cut_and_follows() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICKED.store(true, Ordering::SeqCst);
        hook(info);
    }));
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_531;
    let dealt = short_epochs::deployment(chain_id, 131);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        Duration::from_secs(2),
    );
    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    let signer = BlsSigner::new(81u64.into(), chain_id).unwrap();
    let kept = finalize_a_write(&laptop, &signer);
    await_certified_receipt(&phone, kept);

    // The backup is away while the active device finalizes a request, and
    // the active device goes down before the backup is back.
    hand_over(&laptop, &second.key.public_key());
    block_on(phone.stop()).unwrap();
    block_on(laptop.resume()).unwrap();
    let lost = finalize_a_write(&laptop, &signer);
    let laptop_head = height(&laptop);
    block_on(laptop.stop()).unwrap();

    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let certificate = certify(takeover_change(&phone));
    let cut = certificate.change.cut.height;
    assert!(cut < laptop_head);
    block_on(phone.take_over(certificate.clone())).unwrap();
    let other = BlsSigner::new(82u64.into(), chain_id).unwrap();
    let after = finalize_a_write(&phone, &other);
    // The holder's blocks reach past every block the replaced device kept.
    let target = run_until(&phone, |reached| reached > laptop_head + 2);

    // The replaced device starts straight as a backup, without the
    // certificate. It learns the term from the holder, rewinds to the cut
    // and follows: what it finalized above the cut is void.
    let laptop = follow_from_start(&first.backup, target);
    assert_eq!(laptop.term_certificate(), Some(certificate));
    let discarded = laptop.discarded().unwrap();
    assert_eq!(discarded.len(), 1, "{discarded:?}");
    assert_eq!(discarded[0].submission, lost);
    for written in [kept, after] {
        await_certified_receipt(&laptop, written);
    }
    assert!(
        !receipt(&laptop, lost),
        "a voided request is no longer served"
    );
    assert_eq!(block(&laptop, cut + 1), block(&phone, cut + 1));
    assert_eq!(block(&laptop, cut + 1).term, 1);
    assert!(!PANICKED.load(Ordering::SeqCst), "a node thread panicked");
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}
