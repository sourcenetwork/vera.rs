//! Device changes by the account key, and term changes that race them.

#[path = "support/device_terms.rs"]
mod device_terms;
#[expect(dead_code, reason = "these tests take over without a handover")]
#[path = "support/devices.rs"]
mod devices;
#[expect(dead_code, reason = "these tests keep keys in memory")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
mod support;

use std::time::{Duration, Instant};

use device_terms::{administer, approve, listed_key, record, request, stop_followed, submit};
use devices::{certify, takeover_change};
use ed25519_dalek::Signer as _;
use short_epochs::{height, run_until};
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::{
    BlsSigner,
    administration::{AdministrativeCommand, OperatorApproval, SignedAdministrativeRequest},
};
use vera_domain::{RefusingModule, TermCertificate, TermError};
use vera_node::{Contest, DeviceKey, EmbedError, EmbeddedNode, TermRefusal};

const WINDOW: Duration = Duration::from_secs(30);
/// Short enough that a device started after a pause asks the others at once.
const AWAKE: Duration = Duration::from_secs(2);

fn three(
    directories: &[tempfile::TempDir; 3],
    dealt: &vera_node::SoloDeployment,
    freshness: Duration,
) -> [devices::Paired; 3] {
    devices::devices(
        [
            directories[0].path(),
            directories[1].path(),
            directories[2].path(),
        ],
        dealt,
        freshness,
    )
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

fn demoted(node: &EmbeddedNode) -> bool {
    let mut future = std::pin::pin!(node.demoted());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    future.as_mut().poll(&mut context).is_ready()
}

#[test]
fn a_device_key_approves_no_administrative_request() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_711;
    let dealt = short_epochs::deployment(chain_id, 311);
    let [first, _] = devices::pair(
        [directories[0].path(), directories[1].path()],
        &dealt,
        WINDOW,
    );
    let node = block_on(EmbeddedNode::start(first.active)).unwrap();
    let signer = BlsSigner::new(111u64.into(), chain_id).unwrap();
    let added = DeviceKey::generate().unwrap().public_key();
    let listed = node.devices().unwrap();
    assert!(record(&node, &first.key.public_key()).is_some());

    // A listed device signs the request as the operator the policy names.
    let request = request(
        &node,
        0,
        AdministrativeCommand::AddDevice(listed_key(&added)),
    );
    let seed: [u8; 32] = first.key.encode().as_slice().try_into().unwrap();
    let signature =
        ed25519_dalek::SigningKey::from_bytes(&seed).sign(&request.signing_digest().unwrap());
    let approvals = vec![OperatorApproval {
        signer: 0,
        signature: hex::encode(signature.to_bytes()),
        webauthn: None,
    }];
    let (receipt, _) = submit(
        &node,
        &signer,
        &SignedAdministrativeRequest { request, approvals },
    );
    assert!(!receipt.success);
    let refusal = receipt.refusal.expect("a refused request names why");
    assert_eq!(refusal.module, RefusingModule::Vera);
    assert!(
        refusal.message().contains("administrative"),
        "{}",
        refusal.message()
    );
    assert_eq!(node.devices().unwrap(), listed);

    administer(
        &node,
        &signer,
        0,
        AdministrativeCommand::AddDevice(listed_key(&added)),
    );
    let entry = record(&node, &added).unwrap();
    assert!(entry.admitted > 0 && entry.removed.is_none());
    block_on(node.stop()).unwrap();
}

#[test]
fn a_device_removed_at_or_below_the_cut_approves_no_term_change() {
    let directories = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_712;
    let dealt = short_epochs::deployment(chain_id, 312);
    let [first, second, third] = three(&directories, &dealt, WINDOW);
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let mut phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let tablet = block_on(EmbeddedNode::start(third.backup)).unwrap();
    let signer = BlsSigner::new(112u64.into(), chain_id).unwrap();

    let removal = administer(
        &laptop,
        &signer,
        0,
        AdministrativeCommand::RemoveDevice(listed_key(&third.key.public_key())),
    );
    await_certified_receipt(&phone, removal);
    let removed = record(&phone, &third.key.public_key())
        .unwrap()
        .removed
        .unwrap();
    // The removed device is cut off, so the phone alone holds the newest block.
    run_until(&laptop, |height| height >= removed + 2);
    let reached = height(&laptop);
    run_until(&phone, |height| height >= reached);
    block_on(laptop.stop()).unwrap();
    std::thread::sleep(Duration::from_secs(2));

    let change = takeover_change(&phone);
    assert!(change.cut.height > removed);
    let mut below = change;
    below.cut.height = height(&tablet);
    below.cut.block = devices::block(&tablet, below.cut.height).id().0;
    assert!(below.cut.height < change.cut.height);
    let certificate = TermCertificate::by_devices(
        change,
        vec![
            approve(&phone, &change),
            vera_domain::DeviceApproval::sign(
                &third.key.encode().as_slice().try_into().unwrap(),
                &change,
            ),
        ],
    );
    assert!(matches!(
        block_on(phone.take_over(dealt.keys().clone(), certificate)),
        Err(EmbedError::Term(TermRefusal::Certificate(TermError::Device(device))))
            if device.0 == listed_key(&third.key.public_key())
    ));
    // Nor does the phone approve the cut the removed device stopped at, in
    // a term it has approved no change for.
    below.term += 1;
    assert!(matches!(
        block_on(phone.approve_term(&below)),
        Err(EmbedError::Term(TermRefusal::NotAtCut { .. }))
    ));
    assert_eq!(phone.term(), 0);
    block_on(phone.take_over(dealt.keys().clone(), certify(change))).unwrap();
    assert_eq!(phone.term(), 1);
    block_on(tablet.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn a_removal_above_the_cut_contests_the_takeover_until_the_account_key_settles_it() {
    let directories = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let chain_id = 9_713;
    let dealt = short_epochs::deployment(chain_id, 313);
    let [first, second, third] = three(&directories, &dealt, AWAKE);
    let keys = [&second, &third].map(|device| device.key.public_key());
    let settings = [second.backup, third.backup];
    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let backups = settings
        .clone()
        .map(|backup| block_on(EmbeddedNode::start(backup)).unwrap());
    let signer = BlsSigner::new(113u64.into(), chain_id).unwrap();
    let before = finalize_a_write(&laptop, &signer);

    // The two backups agree on a takeover at the block they hold.
    let taker = stop_followed(laptop, &[&backups[0], &backups[1]]);
    let other = 1 - taker;
    let change = takeover_change(&backups[taker]);
    let certificate = TermCertificate::by_devices(
        change,
        vec![
            approve(&backups[taker], &change),
            approve(&backups[other], &change),
        ],
    );
    for backup in backups {
        block_on(backup.stop()).unwrap();
    }

    // Meanwhile the active device, which neither reaches, removes the
    // approver that does not take over.
    let laptop = block_on(EmbeddedNode::start(first.active.clone())).unwrap();
    let administrator = BlsSigner::new(114u64.into(), chain_id).unwrap();
    let removal = administer(
        &laptop,
        &administrator,
        0,
        AdministrativeCommand::RemoveDevice(listed_key(&keys[other])),
    );
    let removed = record(&laptop, &keys[other]).unwrap().removed.unwrap();
    assert!(removed > change.cut.height);
    block_on(laptop.stop()).unwrap();

    // The taker never saw the removal: at the cut both approvers are listed.
    let mut phone = block_on(EmbeddedNode::start(settings[taker].clone())).unwrap();
    block_on(phone.take_over(dealt.keys().clone(), certificate.clone())).unwrap();
    let after = finalize_a_write(&phone, &signer);

    // The device that finalized the removal does not accept the approval of
    // the device it removed. It holds back and stores nothing.
    let mut laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let contested = loop {
        if let Some(contested) = contest(&laptop) {
            break contested;
        }
        assert!(Instant::now() < deadline, "the devices never met");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(contested.certificate, Some(certificate.clone()));
    assert!(!demoted(&laptop));
    assert_eq!(laptop.term(), 0);
    assert!(laptop.term_certificate().is_none());
    assert!(matches!(
        block_on(laptop.follow(certificate)),
        Err(EmbedError::Term(TermRefusal::Certificate(TermError::Device(device))))
            if device.0 == listed_key(&keys[other])
    ));

    // The account key approves the same change, and the removal is void.
    let settled = certify(change);
    let discarded = block_on(laptop.follow(settled.clone())).unwrap();
    assert_eq!(
        discarded
            .iter()
            .map(|discarded| discarded.submission)
            .collect::<Vec<_>>(),
        vec![removal]
    );
    assert_eq!(laptop.term_certificate(), Some(settled));
    for written in [before, after] {
        await_certified_receipt(&laptop, written);
    }
    assert_eq!(laptop.devices().unwrap(), phone.devices().unwrap());
    assert!(record(&laptop, &keys[other]).unwrap().removed.is_none());
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}
