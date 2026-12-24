//! Switching the active device on the approval of a majority of the
//! account's devices.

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

use device_terms::{approve, stop_followed};
use devices::{block, certify, hand_over, pair, takeover_change};
use short_epochs::height;
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::BlsSigner;
use vera_domain::{TermCertificate, TermError};
use vera_node::{EmbedError, EmbeddedNode, TermRefusal};

const WINDOW: Duration = Duration::from_secs(30);

/// `home` with epochs long enough for its peer sets to hold four backups
/// beside the validator.
fn tracking_four_backups(home: &short_epochs::Home) -> short_epochs::Home {
    let mut genesis = home.genesis();
    genesis.blocks_per_epoch = 2 * short_epochs::BLOCKS_PER_EPOCH;
    home.with_genesis(&genesis)
}

#[test]
fn resumed_holder_cannot_repeat_a_recorded_vote() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_799;
    let dealt = short_epochs::deployment(chain_id, 301);
    let [first, second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let signer = BlsSigner::new(101u64.into(), chain_id).unwrap();
    let _ = finalize_a_write(&laptop, &signer);

    let change = hand_over(&laptop, &second.key.public_key());
    approve(&laptop, &change);
    block_on(laptop.resume()).unwrap();
    assert!(matches!(
        block_on(laptop.approve_term(&change)),
        Err(EmbedError::Term(TermRefusal::Active))
    ));
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn the_outgoing_and_the_incoming_device_approve_a_handover_without_the_operators() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_701;
    let dealt = short_epochs::deployment(chain_id, 301);
    let [first, mut second] = pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    second.backup.rpc_listen = Some("127.0.0.1:0".parse().unwrap());
    let mut laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let signer = BlsSigner::new(101u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);

    let predecessor = phone.accepted_home_terms().unwrap();
    let change = hand_over(&laptop, &second.key.public_key());
    for node in [&laptop, &phone] {
        assert_eq!(block_on(node.term_approvals_required(&change)).unwrap(), 2);
    }
    let certificate = TermCertificate::by_devices(
        change,
        vec![approve(&laptop, &change), approve(&phone, &change)],
    );
    assert!(certificate.approvals.is_empty());

    block_on(phone.take_over(certificate.clone())).unwrap();
    assert_eq!(phone.term(), 1);
    assert!(
        block_on(laptop.follow(certificate.clone()))
            .unwrap()
            .is_empty()
    );
    assert_eq!(laptop.term_certificate(), Some(certificate.clone()));
    assert_eq!(phone.term_certificate(), Some(certificate.clone()));

    let after = finalize_a_write(&phone, &signer);
    for written in [before, after] {
        await_certified_receipt(&laptop, written);
    }
    assert_eq!(block(&laptop, change.cut.height + 1).term, 1);
    // Require a committee certified after the switch, even on fast machines.
    let minimum = change.cut.height + 2 * short_epochs::BLOCKS_PER_EPOCH;
    short_epochs::run_until(&phone, |height| height >= minimum);
    let trust = support::HomeTrust::for_client(&phone, Some(predecessor.clone()));
    let client =
        vera_client::VeraClient::new_direct(format!("http://{}", phone.rpc_addr().unwrap()))
            .unwrap();
    let revision = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(client.verify_term_certificate_with_trust(
            &certificate,
            &change.genesis_id,
            minimum,
            &trust,
        ))
        .unwrap();
    assert!(revision >= minimum);
    assert_eq!(
        vera_domain::FinalityTrust::home_terms(&trust),
        Some(predecessor)
    );
    assert_eq!(client.held_term(), Some(change));
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn two_backups_take_the_deployment_over_while_the_active_device_is_stopped() {
    let directories = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_702;
    let dealt = short_epochs::deployment_listing(chain_id, 302, 3);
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
    // Two of three devices are a majority, the stopped one among the three.
    assert_eq!(
        block_on(backups[taker].term_approvals_required(&change)).unwrap(),
        2
    );
    let certificate = TermCertificate::by_devices(
        change,
        vec![
            approve(&backups[taker], &change),
            approve(&backups[other], &change),
        ],
    );
    block_on(backups[taker].take_over(certificate.clone())).unwrap();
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
        block_on(phone.take_over(alone.clone())),
        Err(EmbedError::Term(TermRefusal::Certificate(
            TermError::Devices { required: 2 }
        )))
    ));
    // A device approval beside the account key's is refused as well.
    let mut mixed = certify(change);
    mixed.devices = alone.devices;
    assert!(matches!(
        block_on(phone.take_over(mixed)),
        Err(EmbedError::Term(TermRefusal::Certificate(TermError::Mixed)))
    ));
    assert_eq!(phone.term(), 0);

    block_on(phone.take_over(certify(change))).unwrap();
    assert_eq!(phone.term(), 1);
    let after = finalize_a_write(&phone, &signer);
    for written in [before, after] {
        await_certified_receipt(&phone, written);
    }
    block_on(phone.stop()).unwrap();
}

#[test]
fn two_of_five_devices_do_not_take_the_deployment_over_and_three_do() {
    let directories = [(); 5].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_704;
    let dealt = tracking_four_backups(&short_epochs::deployment_listing(chain_id, 304, 5));
    let [first, rest @ ..] = devices::devices(
        directories.each_ref().map(|directory| directory.path()),
        &dealt,
        WINDOW,
    );
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut backups = rest.map(|device| block_on(EmbeddedNode::start(device.backup)).unwrap());
    let signer = BlsSigner::new(104u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);
    let taker = stop_followed(laptop, &backups.each_ref());
    let others: Vec<usize> = (0..backups.len()).filter(|other| *other != taker).collect();

    let change = takeover_change(&backups[taker]);
    assert_eq!(
        block_on(backups[taker].term_approvals_required(&change)).unwrap(),
        3
    );
    let pair = TermCertificate::by_devices(
        change,
        vec![
            approve(&backups[taker], &change),
            approve(&backups[others[0]], &change),
        ],
    );
    assert!(matches!(
        block_on(backups[taker].take_over(pair)),
        Err(EmbedError::Term(TermRefusal::Certificate(
            TermError::Devices { required: 3 }
        )))
    ));
    assert_eq!(backups[taker].term(), 0);

    let majority = TermCertificate::by_devices(
        change,
        vec![
            approve(&backups[taker], &change),
            approve(&backups[others[0]], &change),
            approve(&backups[others[1]], &change),
        ],
    );
    block_on(backups[taker].take_over(majority.clone())).unwrap();
    assert_eq!(backups[taker].term(), 1);
    block_on(backups[others[2]].follow(majority)).unwrap();

    let after = finalize_a_write(&backups[taker], &signer);
    for written in [before, after] {
        await_certified_receipt(&backups[others[2]], written);
    }
    for backup in backups {
        block_on(backup.stop()).unwrap();
    }
}

#[test]
fn the_outgoing_and_the_incoming_device_of_four_need_a_third() {
    let directories = [(); 4].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_705;
    let dealt = short_epochs::deployment_listing(chain_id, 305, 4);
    let [first, second, rest @ ..] = devices::devices(
        directories.each_ref().map(|directory| directory.path()),
        &dealt,
        WINDOW,
    );
    let mut laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let others = rest.map(|device| block_on(EmbeddedNode::start(device.backup)).unwrap());
    let signer = BlsSigner::new(105u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);

    let change = hand_over(&laptop, &second.key.public_key());
    assert_eq!(
        block_on(laptop.term_approvals_required(&change)).unwrap(),
        3
    );
    let two = TermCertificate::by_devices(
        change,
        vec![approve(&laptop, &change), approve(&phone, &change)],
    );
    assert!(matches!(
        block_on(phone.take_over(two.clone())),
        Err(EmbedError::Term(TermRefusal::Certificate(
            TermError::Devices { required: 3 }
        )))
    ));
    let mut three = two.devices;
    three.push(approve(&others[0], &change));
    let certificate = TermCertificate::by_devices(change, three);

    block_on(phone.take_over(certificate.clone())).unwrap();
    assert_eq!(phone.term(), 1);
    assert!(block_on(laptop.follow(certificate)).unwrap().is_empty());
    let after = finalize_a_write(&phone, &signer);
    for written in [before, after] {
        await_certified_receipt(&laptop, written);
    }
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
    for other in others {
        block_on(other.stop()).unwrap();
    }
}
