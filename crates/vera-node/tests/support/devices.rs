//! Devices of one account that can each be the deployment's active device.

use std::{path::Path, time::Duration};

use vera_client::{
    Secp256k1SigningKey,
    term::{TermCertificate, TermChange, approve_term},
};
use vera_domain::{Block, FinalityTrust as _, LightBlock};
use vera_node::{
    Backup, Device, DeviceKey, DeviceRole, EmbedError, EmbeddedConfig, EmbeddedNode, Switching,
    TermRefusal,
};

use super::{
    short_epochs::{self, Home},
    support::{HomeTrust, block_on},
};

/// One device: its directory's settings as the active device and as a backup.
pub(crate) struct Paired {
    pub key: DeviceKey,
    pub active: EmbeddedConfig,
    pub backup: EmbeddedConfig,
}

/// Settings for the first two listed devices of `home`, which list each
/// other. Each asks the other for the term after `freshness` without a block
/// of its own.
pub(crate) fn pair(directories: [&Path; 2], home: &Home, freshness: Duration) -> [Paired; 2] {
    devices(directories, home, freshness)
}

/// Settings for the first `N` listed devices of `home`, each listing every
/// other and holding its own voter key in its directory. As a backup the
/// first follows the second, and every other device the first.
pub(crate) fn devices<const N: usize>(
    directories: [&Path; N],
    home: &Home,
    freshness: Duration,
) -> [Paired; N] {
    let addresses = directories.map(|directory| super::support::config(directory, 0).p2p_listen);
    devices_at(directories, home, freshness, addresses)
}

/// [`devices`], listening on `addresses`.
pub(crate) fn devices_at<const N: usize>(
    directories: [&Path; N],
    home: &Home,
    freshness: Duration,
    addresses: [std::net::SocketAddr; N],
) -> [Paired; N] {
    let keys = std::array::from_fn(|index| home.device(index).clone());
    devices_keyed(directories, home, freshness, keys, addresses)
}

/// [`devices_at`] under the transport `keys`. A device whose key is not the
/// home's listed device at its index holds no voter key in its directory:
/// it follows until the account key enrolls one.
pub(crate) fn devices_keyed<const N: usize>(
    directories: [&Path; N],
    home: &Home,
    freshness: Duration,
    keys: [DeviceKey; N],
    addresses: [std::net::SocketAddr; N],
) -> [Paired; N] {
    std::array::from_fn(|this| {
        let others = (0..N)
            .filter(|other| *other != this)
            .map(|other| Device {
                key: keys[other].public_key(),
                address: addresses[other],
            })
            .collect();
        let mut switching = Switching::new(keys[this].clone(), others);
        switching.freshness = freshness;
        let listed =
            this < home.listed() && home.device(this).public_key() == keys[this].public_key();
        let mut active = if listed {
            short_epochs::device_settings(directories[this], home, this)
        } else {
            let mut config = super::support::config(directories[this], 0);
            config.genesis = home.identity();
            config.pacing = None;
            config
        };
        active.p2p_listen = addresses[this];
        active.switching = Some(switching);
        let followed = usize::from(this == 0);
        let mut backup = active.clone();
        backup.role = DeviceRole::Backup(Box::new(Backup {
            record: home.record().to_vec(),
            active: addresses[followed],
            transport_key: Some(keys[this].clone()),
            offline: false,
        }));
        Paired {
            key: keys[this].clone(),
            active,
            backup,
        }
    })
}

/// Have `device` reach the device known by `other` at `address`, as through a relay.
#[allow(dead_code, reason = "not every test that switches devices relays them")]
pub(crate) fn reach_at(device: &mut Paired, other: &DeviceKey, address: std::net::SocketAddr) {
    for config in [&mut device.active, &mut device.backup] {
        for listed in &mut config.switching.as_mut().unwrap().devices {
            if listed.key == other.public_key() {
                listed.address = address;
            }
        }
    }
    let followed = device.active.switching.as_ref().unwrap().devices[0]
        .key
        .clone();
    if let DeviceRole::Backup(backup) = &mut device.backup.role
        && followed == other.public_key()
    {
        backup.active = address;
    }
}

/// Approve `change` as the deployment's only operator, whose secret key is 1.
pub(crate) fn certify(change: TermChange) -> TermCertificate {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    let key = Secp256k1SigningKey::from_bytes((&secret).into()).unwrap();
    TermCertificate::by_operators(change, vec![approve_term(&change, 0, &key).unwrap()])
}

/// The finalized block at `height`, verified under the home's committees.
pub(crate) fn block(node: &EmbeddedNode, height: u64) -> Block {
    HomeTrust::of(node)
        .finalized_block(&light_block(node, height))
        .unwrap()
}

/// The light block at `height` as `node` serves it, unverified.
pub(crate) fn light_block(node: &EmbeddedNode, height: u64) -> LightBlock {
    block_on(node.rpc().request(
        "vera_getLightBlock",
        vec![serde_json::json!(format!("0x{height:x}"))],
    ))
    .unwrap()
}

/// Hand over to `successor`. A loaded machine can take longer than the
/// handover waits for the last proposed block, which leaves the device active.
pub(crate) fn hand_over(
    node: &EmbeddedNode,
    successor: &vera_domain::PublicKey,
) -> vera_domain::TermChange {
    for _ in 0..10 {
        match block_on(node.hand_over(successor)) {
            Ok(change) => return change,
            Err(EmbedError::Term(
                TermRefusal::Unsettled | TermRefusal::SuccessorNotCurrent { .. },
            )) => std::thread::sleep(Duration::from_secs(1)),
            Err(error) => panic!("{error}"),
        }
    }
    panic!("the handover did not settle");
}

/// The change `backup` would take over with, once it has executed every
/// block it knows to be finalized. A loaded machine can leave it behind for
/// longer than one call waits.
pub(crate) fn takeover_change(backup: &EmbeddedNode) -> vera_domain::TermChange {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        match block_on(backup.takeover_change()) {
            Ok(change) => return change,
            Err(EmbedError::Term(TermRefusal::NotAtCut { head, cut })) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the backup stayed at block {cut} below finalized block {head}"
                );
            }
            Err(error) => panic!("{error}"),
        }
    }
}
