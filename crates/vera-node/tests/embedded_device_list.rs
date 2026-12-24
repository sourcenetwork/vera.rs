//! An embedded node follows the device list in its finalized state.

#[expect(dead_code, reason = "these tests stop no followed device")]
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

use device_terms::{administer, approve, listed_key, record};
use devices::{Paired, devices_keyed, hand_over};
use short_epochs::height;
use support::{await_certified_receipt, block_on, finalize_a_write};
use vera_client::{BlsSigner, administration::AdministrativeCommand};
use vera_domain::TermCertificate;
use vera_modules::vera::administration::OperatorPolicy;
use vera_node::{
    Device, DeviceKey, EmbedError, EmbeddedConfig, EmbeddedNode, SoloPacing, TermRefusal,
};

const WINDOW: Duration = Duration::from_secs(30);

/// A home whose genesis lists its creator alone.
fn creator_alone(chain_id: u64, seed: u64) -> short_epochs::Home {
    short_epochs::home(
        chain_id,
        seed,
        OperatorPolicy {
            threshold: 1,
            keys: vec!["0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into()],
        },
        1,
        &[],
    )
}

/// Two devices of `dealt`: its creator and a device its genesis does not list.
fn listed_first(directories: &[tempfile::TempDir; 2], dealt: &short_epochs::Home) -> [Paired; 2] {
    let keys = [dealt.creator().clone(), DeviceKey::generate().unwrap()];
    let addresses = [0, 1].map(|device| support::config(directories[device].path(), 0).p2p_listen);
    devices_keyed(
        [directories[0].path(), directories[1].path()],
        dealt,
        WINDOW,
        keys,
        addresses,
    )
}

/// The first device's settings with the host naming `backups` and no address.
fn naming(device: &Paired, backups: &[&DeviceKey]) -> EmbeddedConfig {
    let mut settings = device.active.clone();
    settings.switching.as_mut().unwrap().devices.clear();
    settings.backups = backups.iter().map(|key| key.public_key()).collect();
    settings
}

fn address(device: &Paired) -> Device {
    Device {
        key: device.key.public_key(),
        address: device.active.p2p_listen,
    }
}

/// The height of the block that finalized `submission`.
fn finalized_at(node: &EmbeddedNode, submission: alloy_primitives::B256) -> u64 {
    use vera_domain::FinalityTrust as _;
    let proof: vera_domain::ReceiptResponse = block_on(
        node.rpc()
            .request("vera_getReceiptProof", vec![serde_json::json!(submission)]),
    )
    .unwrap();
    support::HomeTrust::of(node)
        .finalized_block(&proof.revision)
        .unwrap()
        .height
}

/// Whether `node` finalizes nothing for `quiet` while its active device
/// keeps finalizing at the daemon's cadence.
fn cut_off(node: &EmbeddedNode, quiet: Duration) -> bool {
    // Blocks already on their way arrive first.
    std::thread::sleep(Duration::from_secs(2));
    let reached = height(node);
    std::thread::sleep(quiet);
    height(node) == reached
}

#[test]
fn a_listed_device_is_admitted_unnamed_and_a_removed_one_refused_though_named() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_731;
    let dealt = creator_alone(chain_id, 331);
    let [first, second] = listed_first(&directories, &dealt);
    let signer = BlsSigner::new(131u64.into(), chain_id).unwrap();
    let phone_key = second.key.public_key();

    // The host pre-admits the new device, which catches up before any block lists it.
    let mut laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));
    assert!(record(&laptop, &phone_key).is_none());
    // A pre-admitted device is no successor: only a listed one is.
    assert!(matches!(
        block_on(laptop.hand_over(&phone_key)),
        Err(EmbedError::Term(TermRefusal::UnknownDevice(device))) if *device == phone_key
    ));

    let added = administer(
        &laptop,
        &signer,
        0,
        AdministrativeCommand::AddDevice(listed_key(&phone_key)),
    );
    await_certified_receipt(&phone, added);
    assert_eq!(phone.devices().unwrap(), laptop.devices().unwrap());
    assert!(record(&laptop, &phone_key).unwrap().removed.is_none());

    // The host withdraws the pre-admission, and the device stays: state lists it.
    block_on(laptop.set_devices(Vec::new(), Vec::new())).unwrap();
    assert!(!cut_off(&phone, Duration::from_secs(3)));
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));

    // Removed in state, it is cut off although the host names it again.
    block_on(laptop.set_devices(vec![phone_key.clone()], vec![address(&second)])).unwrap();
    administer(
        &laptop,
        &signer,
        1,
        AdministrativeCommand::RemoveDevice(listed_key(&phone_key)),
    );
    assert!(record(&laptop, &phone_key).unwrap().removed.is_some());
    assert!(cut_off(&phone, Duration::from_secs(10)));
    let unseen = finalize_a_write(&laptop, &signer);
    assert!(height(&phone) < height(&laptop));
    assert!(matches!(
        block_on(laptop.hand_over(&phone_key)),
        Err(EmbedError::Term(TermRefusal::UnknownDevice(_)))
    ));

    // The account key admits it again, and it catches up without a restart.
    administer(
        &laptop,
        &signer,
        2,
        AdministrativeCommand::AddDevice(listed_key(&phone_key)),
    );
    await_certified_receipt(&phone, unseen);
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}

#[test]
fn a_backup_started_empty_learns_the_list_from_the_state_it_catches_up_to() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_732;
    let dealt = creator_alone(chain_id, 332);
    let [first, second] = listed_first(&directories, &dealt);
    let signer = BlsSigner::new(132u64.into(), chain_id).unwrap();
    let phone_key = second.key.public_key();

    // Drive the epoch with writes. At daemon cadence the handover can settle
    // across the boundary between reading the height and checking the cut.
    let mut active = naming(&first, &[]);
    active.pacing = Some(SoloPacing {
        idle: EmbeddedConfig::HEARTBEAT,
        batch: SoloPacing::BATCH,
        settled: SoloPacing::SETTLED,
    });
    let mut laptop = block_on(EmbeddedNode::start(active)).unwrap();
    let before = administer(
        &laptop,
        &signer,
        0,
        AdministrativeCommand::AddDevice(listed_key(&phone_key)),
    );
    let mut phone = block_on(EmbeddedNode::start(second.backup.clone())).unwrap();
    await_certified_receipt(&phone, before);
    assert_eq!(phone.devices().unwrap(), laptop.devices().unwrap());
    let learned = record(&phone, &phone_key).unwrap();
    assert!(learned.admitted > 0 && learned.removed.is_none());

    // An added device holds no voter key the committee lists, and is no
    // successor until the account key enrolls one and an epoch's committee
    // lists it: the refusal names the epoch.
    block_on(laptop.set_devices(Vec::new(), vec![address(&second)])).unwrap();
    assert_eq!(
        laptop.successor_voter(&phone_key, height(&laptop)).unwrap(),
        Some(false),
    );
    assert_eq!(laptop.successor_voter(&phone_key, u64::MAX).unwrap(), None,);
    let assert_unlisted = || match block_on(laptop.hand_over(&phone_key)) {
        Err(EmbedError::Term(TermRefusal::NotListed { epoch: 0 })) => {}
        other => panic!("expected an unlisted voter in epoch 0, got {other:?}"),
    };
    assert_unlisted();
    assert_eq!(laptop.device_voter(&listed_key(&phone_key)).unwrap(), None);
    assert_eq!(
        laptop.device_voter_status(&listed_key(&phone_key)).unwrap(),
        (1, false)
    );
    let enrollment = block_on(phone.voter_enrollment(1)).unwrap();
    let enrolled = administer(
        &laptop,
        &signer,
        1,
        AdministrativeCommand::EnrollDeviceVoterKey(enrollment.encode()),
    );
    await_certified_receipt(&phone, enrolled);
    assert!(finalized_at(&laptop, enrolled) < short_epochs::BLOCKS_PER_EPOCH);
    assert_eq!(
        laptop.device_voter(&listed_key(&phone_key)).unwrap(),
        Some(enrollment.key)
    );
    assert_eq!(
        laptop.device_voter_status(&listed_key(&phone_key)).unwrap(),
        (2, true)
    );
    // The key counts from the next epoch: a handover within this one is refused.
    assert_unlisted();
    for _ in height(&laptop)..short_epochs::BLOCKS_PER_EPOCH {
        finalize_a_write(&laptop, &signer);
    }
    // The two devices switch on their own approvals: each counts the added
    // device by the list in its own state.
    assert_eq!(
        laptop.successor_voter(&phone_key, height(&laptop)).unwrap(),
        Some(true),
    );
    let change = hand_over(&laptop, &phone_key);
    assert_eq!((change.cut.height + 1) / short_epochs::BLOCKS_PER_EPOCH, 1);
    assert!(change.cut.height >= learned.admitted);
    let certificate = TermCertificate::by_devices(
        change,
        vec![approve(&laptop, &change), approve(&phone, &change)],
    );
    block_on(phone.take_over(certificate.clone())).unwrap();
    block_on(laptop.follow(certificate)).unwrap();
    await_certified_receipt(&laptop, finalize_a_write(&phone, &signer));
    assert_eq!((laptop.term(), phone.term()), (1, 1));
    block_on(laptop.stop()).unwrap();
    block_on(phone.stop()).unwrap();
}

#[test]
fn a_restarted_device_admits_and_refuses_by_its_state_whatever_its_host_names() {
    let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let chain_id = 9_733;
    let dealt = creator_alone(chain_id, 333);
    let [first, second] = listed_first(&directories, &dealt);
    let signer = BlsSigner::new(133u64.into(), chain_id).unwrap();
    let phone_key = second.key.public_key();

    let laptop = block_on(EmbeddedNode::start(naming(&first, &[&second.key]))).unwrap();
    let phone = block_on(EmbeddedNode::start(second.backup)).unwrap();
    let added = administer(
        &laptop,
        &signer,
        0,
        AdministrativeCommand::AddDevice(listed_key(&phone_key)),
    );
    // Stopped right after the block that lists the device.
    block_on(laptop.stop()).unwrap();

    // The host names nobody at the next start, and the listed device is admitted.
    let laptop = block_on(EmbeddedNode::start(naming(&first, &[]))).unwrap();
    assert!(record(&laptop, &phone_key).unwrap().removed.is_none());
    await_certified_receipt(&phone, added);
    await_certified_receipt(&phone, finalize_a_write(&laptop, &signer));

    administer(
        &laptop,
        &signer,
        1,
        AdministrativeCommand::RemoveDevice(listed_key(&phone_key)),
    );
    // Stopped right after the block that removes it.
    block_on(laptop.stop()).unwrap();

    // The host names the removed device at the next start, and it stays out.
    let laptop = block_on(EmbeddedNode::start(first.active)).unwrap();
    assert!(record(&laptop, &phone_key).unwrap().removed.is_some());
    assert!(cut_off(&phone, Duration::from_secs(10)));
    finalize_a_write(&laptop, &signer);
    assert!(height(&phone) < height(&laptop));
    block_on(phone.stop()).unwrap();
    block_on(laptop.stop()).unwrap();
}
