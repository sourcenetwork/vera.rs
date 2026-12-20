//! The account's devices as a node follows them: the list in its finalized
//! state, combined with what its host names.
//!
//! State decides for every key it holds a record of: a listed device is
//! admitted and a removed one is not, whatever the host names. The host
//! pre-admits a key state holds no record of, so a new device connects and
//! catches up before the block that lists it, and it supplies every address.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, PoisonError},
};

use commonware_codec::DecodeExt as _;
use vera_domain::{PublicKey, TermChange};
use vera_executor::SharedModuleState;
use vera_modules::vera::devices::{DeviceSet, DeviceVoterKey};

use crate::{Device, DeviceList, DeviceRefusal, term::device_id};

/// The devices a node admits, asks, hands over to and follows.
#[derive(Clone, Debug, Default)]
pub struct DeviceRoster(Arc<Mutex<Roster>>);

#[derive(Debug, Default)]
struct Voters {
    sequence: Option<u64>,
    keys: std::collections::BTreeMap<[u8; 32], DeviceVoterKey>,
}

#[derive(Debug, Default)]
struct Roster {
    /// This device's transport key, which it never admits.
    this: Option<PublicKey>,
    /// Keys the host pre-admits without an address.
    backups: Vec<PublicKey>,
    /// The host's address book; every key in it is pre-admitted.
    book: Vec<Device>,
    /// The list in finalized state. `None` until the node has read it.
    state: Option<DeviceSet>,
    /// Enrollment can change while the list of admitted devices stays the same.
    voters: Option<Voters>,
    /// Where an active device admits peers. A backup admits none.
    peers: Option<DeviceList>,
    /// Devices this node found holding another history than its own. It
    /// admits none of them, whatever state and the host say: its blocks
    /// would not extend theirs.
    turned_away: HashSet<PublicKey>,
    /// Where the devices state holds as removed are refused as home voters.
    removals: Option<crate::home_scheme::RemovedDevices>,
}

impl Roster {
    fn removed(&self, key: &PublicKey, above: Option<u64>) -> bool {
        self.state.as_ref().is_some_and(|state| {
            state
                .get(&device_id(key).0)
                .and_then(|entry| entry.removed)
                .is_some_and(|removed| above.is_none_or(|cut| removed <= cut))
        })
    }

    fn named(&self) -> impl Iterator<Item = &PublicKey> {
        self.backups
            .iter()
            .chain(self.book.iter().map(|device| &device.key))
    }

    /// The peers to admit: the devices state lists and the host's
    /// pre-admissions state does not hold as removed, without this device.
    fn admitted(&self) -> Vec<PublicKey> {
        let listed = self.state.iter().flat_map(|state| {
            state
                .listed()
                .filter_map(|key| PublicKey::decode(commonware_codec::Copying(&key[..])).ok())
        });
        let named = self.named().filter(|key| !self.removed(key, None)).cloned();
        let mut seen = HashSet::new();
        listed
            .chain(named)
            .filter(|key| {
                self.this.as_ref() != Some(key)
                    && !self.turned_away.contains(key)
                    && seen.insert(key.clone())
            })
            .collect()
    }

    /// Admit what the rule admits now. A set the network refuses leaves
    /// admitted only the devices that were and still are.
    fn apply(&self) -> Result<(), DeviceRefusal> {
        let (Some(peers), Some(_)) = (&self.peers, &self.state) else {
            return Ok(());
        };
        let admitted = self.admitted();
        let current = peers.devices();
        let same = |left: &[PublicKey], right: &[PublicKey]| {
            left.iter().collect::<HashSet<_>>() == right.iter().collect::<HashSet<_>>()
        };
        if same(&admitted, &current) {
            return Ok(());
        }
        let Err(refusal) = peers.check(&admitted) else {
            return peers.replace(admitted);
        };
        let kept: Vec<_> = current
            .iter()
            .filter(|key| admitted.contains(key))
            .cloned()
            .collect();
        if !same(&kept, &current) {
            peers.replace(kept)?;
        }
        Err(refusal)
    }

    fn observe(&mut self, state: DeviceSet) {
        if self.state.as_ref() == Some(&state) {
            return;
        }
        if let Some(removals) = &self.removals {
            for entry in state
                .entries()
                .iter()
                .filter(|entry| entry.removed.is_some())
            {
                if let Ok(device) =
                    PublicKey::decode(commonware_codec::Copying(entry.device.as_slice()))
                {
                    removals.remove(device);
                }
            }
        }
        self.state = Some(state);
        match self.apply() {
            Ok(()) => {}
            // A node that runs alone lists its own device and admits nobody.
            Err(refusal @ DeviceRefusal::NoPeerChannels) => {
                tracing::debug!(%refusal, "devices listed in state are not admitted");
            }
            Err(refusal) => {
                tracing::warn!(%refusal, "devices listed in state are not all admitted");
            }
        }
    }
}

impl DeviceRoster {
    /// A roster for the device with transport key `this` that starts with
    /// the host's `backups` and address `book`. `peers` is where an active
    /// device admits them.
    pub(crate) fn new(
        this: Option<PublicKey>,
        backups: Vec<PublicKey>,
        book: Vec<Device>,
        peers: Option<DeviceList>,
    ) -> Self {
        Self(Arc::new(Mutex::new(Roster {
            this,
            backups,
            book,
            state: None,
            voters: None,
            peers,
            turned_away: HashSet::new(),
            removals: None,
        })))
    }

    /// Refuse, as home voters, the devices state holds as removed, from the
    /// next read of state on.
    pub(crate) fn track_removals(&self, removals: crate::home_scheme::RemovedDevices) {
        self.lock().removals = Some(removals);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Roster> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keys the host pre-admits on a node that admits peers: what its
    /// network is sized for before it has read its state.
    pub(crate) fn sized(&self) -> Vec<PublicKey> {
        let roster = self.lock();
        match roster.peers {
            Some(_) => roster.named().cloned().collect(),
            None => Vec::new(),
        }
    }

    /// Replace the host's pre-admissions and address book. A set the
    /// network refuses changes nothing.
    pub(crate) fn name(
        &self,
        backups: Vec<PublicKey>,
        book: Vec<Device>,
    ) -> Result<(), DeviceRefusal> {
        let mut roster = self.lock();
        let previous = (
            std::mem::replace(&mut roster.backups, backups),
            std::mem::replace(&mut roster.book, book),
        );
        let checked = match (&roster.peers, &roster.state) {
            (Some(peers), Some(_)) => peers.check(&roster.admitted()),
            (Some(peers), None) => peers.check(&roster.named().cloned().collect::<Vec<_>>()),
            (None, _) => Ok(()),
        };
        if let Err(refusal) = checked {
            (roster.backups, roster.book) = previous;
            return Err(refusal);
        }
        roster.apply()
    }

    /// Stop admitting `device`, or admit it again by the rule, and
    /// disconnect or accept it at once.
    pub(crate) fn turn_away(&self, device: &PublicKey, away: bool) {
        let mut roster = self.lock();
        let changed = if away {
            roster.turned_away.insert(device.clone())
        } else {
            roster.turned_away.remove(device)
        };
        if changed && let Err(refusal) = roster.apply() {
            tracing::warn!(%refusal, %device, "admission of a device could not be changed");
        }
    }

    /// Read the device list from `modules` and admit by it.
    ///
    /// The read happens under the roster's lock, so of two readers the one
    /// that saw the newer state is also the one whose list stays.
    pub(crate) fn read(&self, modules: &SharedModuleState) {
        let mut roster = self.lock();
        roster.voters = None;
        let state = match modules.read() {
            Ok(modules) => modules.vera.devices().inspect(|devices| {
                let mut voters = std::collections::BTreeMap::new();
                for device in devices.listed() {
                    match modules.vera.device_voter(&device) {
                        Ok(Some(key)) => {
                            voters.insert(device, key);
                        }
                        Ok(None) => {}
                        Err(error) => {
                            tracing::error!(%error, "device voter could not be read from state");
                            return;
                        }
                    }
                }
                // The live module state can advance while this snapshot waits
                // for history persistence. Never pair its keys with a later sequence.
                let sequence = match modules.vera.administration() {
                    Ok(state) => state.map(|state| state.sequence),
                    Err(error) => {
                        tracing::error!(%error, "device administration could not be read");
                        return;
                    }
                };
                roster.voters = Some(Voters {
                    sequence,
                    keys: voters,
                });
            }),
            Err(_) => return,
        };
        match state {
            Ok(state) => roster.observe(state),
            Err(error) => tracing::error!(%error, "device list could not be read from state"),
        }
    }

    pub(crate) fn voter(&self, device: &[u8; 32]) -> Option<Option<DeviceVoterKey>> {
        self.lock()
            .voters
            .as_ref()
            .map(|voters| voters.keys.get(device).cloned())
    }

    pub(crate) fn voter_status(&self, device: &[u8; 32]) -> Option<(u64, bool)> {
        let roster = self.lock();
        let voters = roster.voters.as_ref()?;
        Some((voters.sequence?, voters.keys.contains_key(device)))
    }

    /// The device list last read from finalized state.
    pub(crate) fn state(&self) -> Option<DeviceSet> {
        self.lock().state.clone()
    }

    /// The devices this node asks and hands over to: the host's address
    /// book without the devices state holds as removed.
    pub(crate) fn devices(&self) -> Vec<Device> {
        let roster = self.lock();
        roster
            .book
            .iter()
            .filter(|device| !roster.removed(&device.key, None))
            .cloned()
            .collect()
    }

    /// The device of the address book with transport key `key`, unless
    /// state holds it as removed.
    pub(crate) fn device(&self, key: &PublicKey) -> Option<Device> {
        self.devices().into_iter().find(|device| device.key == *key)
    }

    /// The device to follow under `change`: its holder, when the address
    /// book names it and state does not hold it as removed at or below the
    /// cut. A removal above the cut is in a block the term voids.
    pub(crate) fn holder(&self, change: &TermChange) -> Option<Device> {
        let roster = self.lock();
        roster
            .book
            .iter()
            .find(|device| device_id(&device.key) == change.holder)
            .filter(|device| !roster.removed(&device.key, Some(change.cut.height)))
            .cloned()
    }
}

#[cfg(test)]
#[path = "device_roster_tests.rs"]
mod tests;
