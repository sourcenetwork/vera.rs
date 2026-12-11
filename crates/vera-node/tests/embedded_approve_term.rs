//! What a device signs when it is asked to approve a term change.

#[expect(dead_code, reason = "these tests change no device")]
#[path = "support/device_terms.rs"]
mod device_terms;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/devices.rs"]
mod devices;
#[allow(dead_code, reason = "each test uses part of the shared fixture")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::Duration;

use alloy_primitives::B256;
use device_terms::{listed_key, stop_followed};
use devices::{block, hand_over, pair, takeover_change};
use short_epochs::height;
use support::{block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_domain::{TermCertificate, TermChange, TermCut, TermError};
use vera_modules::vera::administration::OperatorPolicy;
use vera_node::{DeviceKey, EmbedError, EmbeddedNode, TermRefusal};
use vera_permission::{TermDevices, TermPolicy, verify_term_certificate};

const WINDOW: Duration = Duration::from_secs(30);

fn head(node: &EmbeddedNode) -> TermCut {
    let height = height(node);
    TermCut {
        height,
        block: block(node, height).id().0,
    }
}

#[test]
fn a_node_without_switching_approves_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let dealt = short_epochs::deployment(9_721, 321);
    let node = block_on(EmbeddedNode::start(short_epochs::settings(
        directory.path(),
        &dealt,
    )))
    .unwrap();
    short_epochs::run_until(&node, |height| height >= 1);
    let change = TermChange {
        genesis_id: block(&node, 1).parent.0,
        term: 1,
        holder: B256::repeat_byte(1),
        cut: head(&node),
    };
    assert!(matches!(
        block_on(node.approve_term(&change)),
        Err(EmbedError::Term(TermRefusal::NotConfigured))
    ));
    block_on(node.stop()).unwrap();
}

#[test]
fn the_active_device_approves_only_the_handover_it_announced() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_722;
    let dealt = short_epochs::deployment(chain_id, 322);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    finalize_a_write(&laptop, &BlsSigner::new(122u64.into(), chain_id).unwrap());
    let successor = B256::from(listed_key(&second.key.public_key()));
    let genesis_id = block(&laptop, 1).parent.0;

    // The change a takeover of the successor would need, which this device did not announce.
    let unannounced = TermChange {
        genesis_id,
        term: 1,
        holder: successor,
        cut: head(&laptop),
    };
    assert!(matches!(
        block_on(laptop.approve_term(&unannounced)),
        Err(EmbedError::Term(TermRefusal::Active))
    ));

    let change = hand_over(&laptop, &second.key.public_key());
    let mut later = change;
    later.term += 1;
    assert!(matches!(
        block_on(laptop.approve_term(&later)),
        Err(EmbedError::Term(TermRefusal::Active))
    ));
    let approval = block_on(laptop.approve_term(&change)).unwrap();
    assert_eq!(approval.device.0, listed_key(&first.key.public_key()));
    // The approval is the device's signature of the change under the list in state.
    let certificate = TermCertificate::by_devices(
        change,
        vec![approval, block_on(phone.approve_term(&change)).unwrap()],
    );
    verify_term_certificate(
        &certificate,
        &genesis_id,
        &TermPolicy {
            operators: &OperatorPolicy {
                threshold: 1,
                keys: Vec::new(),
            },
            devices: TermDevices::Listed {
                devices: &laptop.devices().unwrap(),
                term: 0,
                hybrid_only: false,
            },
        },
    )
    .unwrap();

    // A device that resumed names the term after the one it approved a
    // change for.
    block_on(laptop.resume()).unwrap();
    let written = finalize_a_write(&laptop, &BlsSigner::new(222u64.into(), chain_id).unwrap());
    support::await_certified_receipt(&phone, written);
    let next = hand_over(&laptop, &second.key.public_key());
    assert_eq!(next.term, change.term + 1);
    assert_ne!(next.cut, change.cut);
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}

#[test]
fn a_backup_approves_a_listed_holder_at_a_cut_that_voids_none_of_its_blocks() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_723;
    let dealt = short_epochs::deployment(chain_id, 323);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    finalize_a_write(&laptop, &BlsSigner::new(123u64.into(), chain_id).unwrap());
    stop_followed(laptop, &[&phone]);
    let change = takeover_change(&phone);
    assert_eq!(change.cut, head(&phone));
    let refused = |change: TermChange| match block_on(phone.approve_term(&change)) {
        Err(EmbedError::Term(refusal)) => refusal,
        other => panic!("{other:?}"),
    };

    let mut foreign = change;
    foreign.genesis_id = B256::repeat_byte(7);
    assert!(matches!(
        refused(foreign),
        TermRefusal::Certificate(TermError::Deployment)
    ));

    let mut stale = change;
    stale.term = 0;
    assert!(matches!(
        refused(stale),
        TermRefusal::Stale {
            offered: 0,
            held: 0
        }
    ));

    // A device the account key never admitted holds no term.
    let stranger = DeviceKey::generate().unwrap().public_key();
    let mut unlisted = change;
    unlisted.holder = B256::from(listed_key(&stranger));
    assert!(matches!(
        refused(unlisted),
        TermRefusal::UnknownDevice(device) if *device == stranger
    ));

    // A cut below this device's newest block would void that block.
    let mut below = change;
    below.cut.height -= 1;
    below.cut.block = block(&phone, below.cut.height).id().0;
    assert!(matches!(
        refused(below),
        TermRefusal::NotAtCut { head, cut } if head == change.cut.height && cut == head - 1
    ));

    // Another block at the height of its newest is another history.
    let mut forked = change;
    forked.cut.block = B256::repeat_byte(9);
    assert!(matches!(
        refused(forked),
        TermRefusal::Diverged { height } if height == change.cut.height
    ));

    let approval = block_on(phone.approve_term(&change)).unwrap();
    assert_eq!(approval.device.0, listed_key(&second.key.public_key()));
    // A cut it has not reached yet voids nothing it holds.
    let mut ahead = change;
    ahead.term += 1;
    ahead.cut.height += 5;
    ahead.cut.block = B256::repeat_byte(9);
    block_on(phone.approve_term(&ahead)).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn a_device_approves_one_change_per_term() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_724;
    let dealt = short_epochs::deployment(chain_id, 324);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    finalize_a_write(&laptop, &BlsSigner::new(124u64.into(), chain_id).unwrap());
    stop_followed(laptop, &[&phone]);
    let change = takeover_change(&phone);
    let approval = block_on(phone.approve_term(&change)).unwrap();
    // Asked again, the device gives the approval it gave.
    assert_eq!(block_on(phone.approve_term(&change)).unwrap(), approval);
    assert_eq!(takeover_change(&phone), change);

    // Another holder, or another cut, in the same term would be a second
    // certificate of that term.
    let mut other = change;
    other.holder = B256::from(listed_key(&first.key.public_key()));
    let mut ahead = change;
    ahead.cut.height += 5;
    ahead.cut.block = B256::repeat_byte(9);
    for second in [other, ahead] {
        assert!(matches!(
            block_on(phone.approve_term(&second)),
            Err(EmbedError::Term(TermRefusal::Approved(approved))) if *approved == change
        ));
    }

    // A later term replaces the approval, and the earlier term is closed.
    let mut later = other;
    later.term += 1;
    block_on(phone.approve_term(&later)).unwrap();
    assert!(matches!(
        block_on(phone.approve_term(&change)),
        Err(EmbedError::Term(TermRefusal::Approved(approved))) if *approved == later
    ));
    // Neither does the device become the holder under the change it left.
    assert!(matches!(
        block_on(phone.take_over(devices::certify(change))),
        Err(EmbedError::Term(TermRefusal::Approved(approved))) if *approved == later
    ));
    // Its own takeover names the term after the one it approved a change for.
    let own = takeover_change(&phone);
    assert_eq!((own.term, own.cut), (later.term + 1, change.cut));
    block_on(phone.take_over(devices::certify(own))).unwrap();
    assert_eq!(phone.term(), own.term);
    block_on(phone.stop()).unwrap();
}

#[test]
fn a_reopened_device_retries_its_last_approval_without_wrapping_the_term() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_725;
    let dealt = short_epochs::deployment(chain_id, 325);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    finalize_a_write(&laptop, &BlsSigner::new(125u64.into(), chain_id).unwrap());
    stop_followed(laptop, &[&phone]);

    let own = takeover_change(&phone);
    let last = TermChange {
        holder: B256::from(listed_key(&first.key.public_key())),
        term: u64::MAX,
        ..own
    };
    let approval = block_on(phone.approve_term(&last)).unwrap();
    block_on(phone.stop()).unwrap();

    let reopened = block_on(EmbeddedNode::start(second.backup)).unwrap();
    assert_eq!(block_on(reopened.approve_term(&last)).unwrap(), approval);
    assert!(matches!(
        block_on(reopened.takeover_change()),
        Err(EmbedError::Term(TermRefusal::TermExhausted))
    ));
    let conflicting = TermChange {
        holder: own.holder,
        ..last
    };
    assert!(matches!(
        block_on(reopened.approve_term(&conflicting)),
        Err(EmbedError::Term(TermRefusal::Approved(recorded))) if *recorded == last
    ));
    block_on(reopened.stop()).unwrap();
}
