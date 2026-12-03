//! Switching the active device on the approval of two of the account's devices.

#[expect(dead_code, reason = "these tests change no device")]
#[path = "support/device_terms.rs"]
mod device_terms;
#[path = "support/devices.rs"]
mod devices;
#[expect(dead_code, reason = "these tests keep keys in memory")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::Duration;

use device_terms::{approve, stop_followed};
use devices::{block, certify, hand_over, pair, takeover_change};
use short_epochs::height;
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_domain::{TermCertificate, TermError};
use vera_node::{EmbedError, EmbeddedNode, TermRefusal};

const WINDOW: Duration = Duration::from_secs(30);

#[test]
fn the_outgoing_and_the_incoming_device_approve_a_handover_without_the_operators() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_701;
    let dealt = short_epochs::deployment(chain_id, 301);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let mut laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let signer = BlsSigner::new(101u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);

    let change = hand_over(&laptop, &second.key.public_key());
    let certificate = TermCertificate::by_devices(
        change,
        vec![approve(&laptop, &change), approve(&phone, &change)],
    );
    assert!(certificate.approvals.is_empty());

    block_on(phone.take_over(dealt.keys().clone(), certificate.clone())).unwrap();
    assert_eq!(phone.term(), 1);
    assert!(
        block_on(laptop.follow(certificate.clone()))
            .unwrap()
            .is_empty()
    );
    assert_eq!(laptop.term_certificate(), Some(certificate.clone()));
    assert_eq!(phone.term_certificate(), Some(certificate));

    let after = finalize_a_write(&phone, &signer);
    for written in [before, after] {
        await_certified_receipt(&laptop, written);
    }
    assert_eq!(block(&laptop, change.cut.height + 1).term, 1);
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn two_backups_take_the_deployment_over_while_the_active_device_is_stopped() {
    let directories = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_702;
    let dealt = short_epochs::deployment(chain_id, 302);
    let [first, second, third] = devices::devices(
        [
            directories[0].path(),
            directories[1].path(),
            directories[2].path(),
        ],
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut backups =
        [second.backup, third.backup].map(|backup| block_on(EmbeddedNode::start(backup)).unwrap());
    let signer = BlsSigner::new(102u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);
    let taker = stop_followed(laptop, &[&backups[0], &backups[1]]);
    let other = 1 - taker;

    let change = takeover_change(&backups[taker]);
    assert_eq!(change.cut.height, height(&backups[taker]));
    let certificate = TermCertificate::by_devices(
        change,
        vec![
            approve(&backups[taker], &change),
            approve(&backups[other], &change),
        ],
    );
    block_on(backups[taker].take_over(dealt.keys().clone(), certificate.clone())).unwrap();
    assert_eq!(backups[taker].term(), 1);
    // The other backup followed the stopped device and now follows the taker.
    block_on(backups[other].follow(certificate)).unwrap();

    let after = finalize_a_write(&backups[taker], &signer);
    for written in [before, after] {
        await_certified_receipt(&backups[other], written);
    }
    for backup in backups {
        block_on(backup.stop()).unwrap();
    }
}

#[test]
fn one_device_does_not_take_over_alone_and_does_with_the_account_key() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_703;
    let dealt = short_epochs::deployment(chain_id, 303);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let signer = BlsSigner::new(103u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);
    stop_followed(laptop, &[&phone]);

    let change = takeover_change(&phone);
    let alone = TermCertificate::by_devices(change, vec![approve(&phone, &change)]);
    assert!(matches!(
        block_on(phone.take_over(dealt.keys().clone(), alone.clone())),
        Err(EmbedError::Term(TermRefusal::Certificate(
            TermError::Devices { required: 2 }
        )))
    ));
    // A device approval beside the account key's is refused as well.
    let mut mixed = certify(change);
    mixed.devices = alone.devices;
    assert!(matches!(
        block_on(phone.take_over(dealt.keys().clone(), mixed)),
        Err(EmbedError::Term(TermRefusal::Certificate(TermError::Mixed)))
    ));
    assert_eq!(phone.term(), 0);

    block_on(phone.take_over(dealt.keys().clone(), certify(change))).unwrap();
    assert_eq!(phone.term(), 1);
    let after = finalize_a_write(&phone, &signer);
    for written in [before, after] {
        await_certified_receipt(&phone, written);
    }
    block_on(phone.stop()).unwrap();
}
