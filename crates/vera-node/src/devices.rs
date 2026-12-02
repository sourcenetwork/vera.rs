//! Admission of an account's backup devices as peers of every epoch.
//!
//! Commonware accepts a connection only from a peer it tracks, and the peers
//! tracked for an epoch are that epoch's committee. A backup is in no
//! committee, so each tracked set also names the account's backups as
//! secondary peers: they are accepted when they dial and served like any
//! peer, and nothing dials them or counts them towards a quorum.
//!
//! The host may replace the devices while the node runs. Commonware keeps
//! the newest few sets, numbered upwards, and ignores a number at or below
//! one it has seen, so a running epoch's set cannot be registered again
//! under its own number. The manager therefore numbers the sets itself:
//! each new epoch's set takes the next number, and a new device list
//! registers the retained epochs' sets again under further numbers. As many
//! registrations as Commonware keeps evict every set that named a removed
//! device, and Commonware disconnects it.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
};

use commonware_actor::Feedback;
use commonware_p2p::{Manager, PeerSetSubscription, Provider, TrackedPeers};
use commonware_utils::ordered::Set;
use vera_domain::PublicKey;

use crate::DeviceRefusal;

type Register = Box<dyn FnMut(u64, TrackedPeers<PublicKey>) -> Feedback + Send>;

/// The devices a node admits beside its committee, shared by every clone of
/// its peer manager and by the host that replaces them.
#[derive(Clone, Default)]
pub struct DeviceList(Arc<Mutex<Admitted>>);

#[derive(Default)]
struct Admitted {
    devices: Vec<PublicKey>,
    /// The retained epochs, oldest first: each set as it was tracked, and
    /// the number Commonware holds its newest registration under.
    epochs: VecDeque<(u64, TrackedPeers<PublicKey>, u64)>,
    next: u64,
    network: Option<Network>,
}

/// What the list registers sets with once the node's network exists.
struct Network {
    local: PublicKey,
    capacity: usize,
    retained: usize,
    /// Whether the node's peer channels are sized for peers.
    peers: bool,
    register: Register,
}

/// The limits of the network a list registers sets with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// The peers one tracked set holds.
    pub capacity: usize,
    /// The sets Commonware keeps.
    pub retained: usize,
    /// Whether the node's peer channels are sized for peers.
    pub peers: bool,
}

impl std::fmt::Debug for DeviceList {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("DeviceList")
            .field(&self.lock().devices)
            .finish()
    }
}

impl DeviceList {
    /// A list admitting `devices`.
    #[must_use]
    pub fn new(devices: Vec<PublicKey>) -> Self {
        Self(Arc::new(Mutex::new(Admitted {
            devices,
            ..Admitted::default()
        })))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Admitted> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The devices admitted now.
    pub(crate) fn devices(&self) -> Vec<PublicKey> {
        self.lock().devices.clone()
    }

    /// Whether `devices` fit the node's network.
    pub(crate) fn check(&self, devices: &[PublicKey]) -> Result<(), DeviceRefusal> {
        self.lock().check(devices)
    }

    /// Admit `devices` in place of the current ones. A device no longer
    /// listed is disconnected and refused from here on.
    pub(crate) fn replace(&self, devices: Vec<PublicKey>) -> Result<(), DeviceRefusal> {
        let mut admitted = self.lock();
        admitted.check(&devices)?;
        admitted.devices = devices;
        admitted.register_again()
    }
}

impl Admitted {
    fn check(&self, devices: &[PublicKey]) -> Result<(), DeviceRefusal> {
        let Some(network) = &self.network else {
            return Ok(());
        };
        if !network.peers && devices.iter().any(|device| *device != network.local) {
            return Err(DeviceRefusal::NoPeerChannels);
        }
        let committee = || {
            self.epochs
                .iter()
                .map(|(_, peers, _)| peers.clone())
                .chain(self.epochs.is_empty().then(TrackedPeers::default))
        };
        for peers in committee() {
            let tracked: std::collections::HashSet<_> = peers
                .primary
                .iter()
                .chain(peers.secondary.iter())
                .chain(devices)
                .chain(std::iter::once(&network.local))
                .collect();
            if tracked.len() > network.capacity {
                return Err(DeviceRefusal::Capacity {
                    devices: devices.len(),
                    capacity: network.capacity,
                });
            }
        }
        Ok(())
    }

    /// Register `peers` with the devices under the next number.
    fn register(&mut self, peers: TrackedPeers<PublicKey>) -> Option<(u64, Feedback)> {
        let network = self.network.as_mut()?;
        let TrackedPeers { primary, secondary } = peers;
        let devices = self
            .devices
            .iter()
            .filter(|device| **device != network.local)
            .cloned();
        let secondary = Set::from_iter_dedup(secondary.into_iter().chain(devices));
        let number = self.next;
        self.next += 1;
        Some((
            number,
            (network.register)(number, TrackedPeers::new(primary, secondary)),
        ))
    }

    fn track(&mut self, epoch: u64, peers: TrackedPeers<PublicKey>) -> Feedback {
        // Commonware ignores a set at or below one it holds; so does the list.
        if self.epochs.back().is_some_and(|(last, ..)| epoch <= *last) {
            return Feedback::Ok;
        }
        let Some((number, feedback)) = self.register(peers.clone()) else {
            return Feedback::Closed;
        };
        self.epochs.push_back((epoch, peers, number));
        let retained = self.network.as_ref().map_or(1, |network| network.retained);
        while self.epochs.len() > retained {
            self.epochs.pop_front();
        }
        feedback
    }

    /// Register every retained epoch's set again, as many registrations as
    /// Commonware keeps, so that none of the sets it holds names a device
    /// the list no longer has.
    fn register_again(&mut self) -> Result<(), DeviceRefusal> {
        let Some(network) = &self.network else {
            return Ok(());
        };
        let Some(oldest) = self.epochs.front().map(|(_, peers, _)| peers.clone()) else {
            return Ok(());
        };
        let padding = network.retained.saturating_sub(self.epochs.len());
        for _ in 0..padding {
            self.accepted(oldest.clone())?;
        }
        for index in 0..self.epochs.len() {
            let peers = self.epochs[index].1.clone();
            self.epochs[index].2 = self.accepted(peers)?;
        }
        Ok(())
    }

    fn accepted(&mut self, peers: TrackedPeers<PublicKey>) -> Result<u64, DeviceRefusal> {
        match self.register(peers) {
            Some((number, feedback)) if feedback.accepted() => Ok(number),
            _ => Err(DeviceRefusal::Stopped),
        }
    }
}

/// A peer manager that adds the devices of a [`DeviceList`] to every
/// tracked peer set, and numbers the sets for Commonware.
#[derive(Clone, Debug)]
pub(crate) struct DeviceManager<M> {
    manager: M,
    devices: DeviceList,
}

impl<M> DeviceManager<M>
where
    M: Manager<PublicKey = PublicKey> + Clone + Send + 'static,
{
    /// `local` is this node's network identity, which the list never admits.
    pub(crate) fn new(manager: M, devices: DeviceList, local: PublicKey, limits: Limits) -> Self {
        let mut register = manager.clone();
        devices.lock().network = Some(Network {
            local,
            capacity: limits.capacity,
            retained: limits.retained,
            peers: limits.peers,
            register: Box::new(move |number, peers| register.track(number, peers)),
        });
        Self { manager, devices }
    }
}

impl<M: Provider<PublicKey = PublicKey>> Provider for DeviceManager<M> {
    type PublicKey = PublicKey;

    async fn peer_set(&mut self, epoch: u64) -> Option<TrackedPeers<PublicKey>> {
        let number = self
            .devices
            .lock()
            .epochs
            .iter()
            .find(|(retained, ..)| *retained == epoch)
            .map(|(.., number)| *number)?;
        self.manager.peer_set(number).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<PublicKey> {
        self.manager.subscribe().await
    }
}

impl<M: Manager<PublicKey = PublicKey>> Manager for DeviceManager<M> {
    fn track<R>(&mut self, epoch: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<PublicKey>> + Send,
    {
        self.devices.lock().track(epoch, peers.into())
    }
}

#[cfg(test)]
#[path = "devices_tests.rs"]
mod tests;
