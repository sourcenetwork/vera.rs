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
//!
//! A set registers a suite per peer. Once the suites change, the sets of
//! the epoch before the change stay for one epoch, so a peer that has not
//! moved on is still reached under its old suite, and are evicted with the
//! next epoch's set. Vera retires bootstrap links that discovery keeps open.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
};

use commonware_actor::Feedback;
use commonware_p2p::{Manager, PeerSetSubscription, Provider, TrackedPeers};
use commonware_utils::ordered::Set;
use vera_domain::PublicKey;

use crate::DeviceRefusal;

type Register = Box<
    dyn FnMut(
            u64,
            u64,
            TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
            &[PublicKey],
        ) -> Feedback
        + Send,
>;
type Fingerprint = Box<
    dyn Fn(u64, &TrackedPeers<commonware_utils::ordered::Set<PublicKey>>, &[PublicKey]) -> u64
        + Send,
>;

/// How a list registers an epoch's set under a number Commonware holds it by.
pub(crate) struct Registry {
    register: Register,
    transport: Option<crate::validator_transport::ValidatorUpgrader>,
    /// What the set of an epoch registers for its peers, to tell when it changes.
    fingerprint: Option<Fingerprint>,
}

impl Registry {
    /// Register each set as it is, with the suite the peer's name gives.
    #[cfg(test)]
    pub(crate) fn tracking<M>(mut manager: M) -> Self
    where
        M: Manager<Name = PublicKey, Suite = ()> + Send + 'static,
    {
        Self {
            register: Box::new(move |number, _, peers, _| manager.track(number, peers)),
            transport: None,
            fingerprint: None,
        }
    }

    /// Register each set with the suites `upgrader` gives its epoch's peers.
    pub(crate) fn suites<S>(
        mut oracle: S,
        upgrader: crate::validator_transport::ValidatorUpgrader,
    ) -> Self
    where
        S: crate::transport_suites::TrackSuites + Send + 'static,
    {
        let fingerprint = upgrader.clone();
        Self {
            transport: Some(upgrader.clone()),
            register: Box::new(move |number, epoch, peers, devices| {
                oracle.track_suites(number, upgrader.suites(epoch, &peers, devices))
            }),
            fingerprint: Some(Box::new(move |epoch, peers, devices| {
                use std::hash::{Hash as _, Hasher as _};
                let suites = fingerprint.suites(epoch, peers, devices);
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                for map in [&suites.primary, &suites.secondary] {
                    map.keys().iter().for_each(|peer| peer.hash(&mut hasher));
                    map.values()
                        .iter()
                        .for_each(|suite| suite.hash(&mut hasher));
                }
                hasher.finish()
            })),
        }
    }
}

/// The devices a node admits beside its committee, shared by every clone of
/// its peer manager and by the host that replaces them.
#[derive(Clone, Default)]
pub struct DeviceList(Arc<Mutex<Admitted>>);

#[derive(Default)]
struct Admitted {
    devices: Vec<PublicKey>,
    /// The retained epochs, oldest first: each set as it was tracked, and
    /// the number Commonware holds its newest registration under.
    epochs: VecDeque<(
        u64,
        TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
        u64,
    )>,
    next: u64,
    network: Option<Network>,
    /// A home's device holding the newest term this node knows: the
    /// deployment's validator, whatever device the registry names.
    holder: Option<PublicKey>,
}

/// What the list registers sets with once the node's network exists.
struct Network {
    local: PublicKey,
    capacity: usize,
    retained: usize,
    /// Whether the node's peer channels are sized for peers.
    peers: bool,
    registry: Registry,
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

    /// Track `holder` as the only primary peer of every epoch: the device
    /// that validates a home under the newest term this node knows. The
    /// epoch's own participants stay accepted as secondary peers, so a node
    /// dials no device that only follows.
    pub(crate) fn hold(&self, holder: PublicKey) {
        self.lock().holder = Some(holder);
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

    pub(crate) fn weak_refresh(&self) -> impl Fn() -> Result<(), DeviceRefusal> + 'static {
        // The registry owns clones of the upgrader that stores this callback.
        let devices = Arc::downgrade(&self.0);
        move || {
            devices
                .upgrade()
                .map_or(Ok(()), |list| Self(list).refresh())
        }
    }

    /// Register the retained sets again after the suites they register
    /// changed, evicting the sets they superseded.
    pub(crate) fn refresh(&self) -> Result<(), DeviceRefusal> {
        let mut admitted = self.lock();
        admitted.keep_predecessor();
        admitted.evict_superseded();
        admitted.register_again()
    }

    pub(crate) fn retained_suites(&self) -> crate::transport_cutoff::RetainedSuites {
        self.lock().retained_suites()
    }

    #[cfg(test)]
    pub(crate) fn retained(
        &self,
    ) -> Vec<(u64, TrackedPeers<commonware_utils::ordered::Set<PublicKey>>)> {
        let admitted = self.lock();
        admitted
            .epochs
            .iter()
            .map(|(epoch, peers, _)| (*epoch, admitted.with_devices(peers)))
            .collect()
    }
}

impl Admitted {
    fn transport(&self) -> Option<&crate::validator_transport::ValidatorUpgrader> {
        self.network.as_ref()?.registry.transport.as_ref()
    }

    fn retained_suites(&self) -> crate::transport_cutoff::RetainedSuites {
        let Some(transport) = self.transport() else {
            return Vec::new();
        };
        self.epochs
            .iter()
            .map(|(epoch, peers, _)| {
                let peers = self.with_devices(peers);
                let suites = transport.suites(*epoch, &peers, &self.devices);
                (*epoch, peers, suites)
            })
            .collect()
    }

    fn retain_sessions(&self) {
        if let Some(transport) = self.transport() {
            transport.retain_sessions(&self.retained_suites());
        }
    }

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

    /// Register `peers` of `epoch` with the devices under the next number.
    fn register(
        &mut self,
        epoch: u64,
        peers: TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
    ) -> Option<(u64, Feedback)> {
        let local = self.network.as_ref()?.local.clone();
        let tracked = self.tracked(&peers, Some(&local));
        let network = self.network.as_mut()?;
        let number = self.next;
        self.next += 1;
        Some((
            number,
            (network.registry.register)(number, epoch, tracked, &self.devices),
        ))
    }

    /// The set an epoch registers, with the devices, as [`Self::register`] would.
    fn with_devices(
        &self,
        peers: &TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
    ) -> TrackedPeers<commonware_utils::ordered::Set<PublicKey>> {
        self.tracked(peers, self.network.as_ref().map(|network| &network.local))
    }

    /// `peers` with the devices other than `local` as secondary peers and,
    /// once a holder is known, the holder as the only primary peer.
    fn tracked(
        &self,
        peers: &TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
        local: Option<&PublicKey>,
    ) -> TrackedPeers<commonware_utils::ordered::Set<PublicKey>> {
        let devices = self
            .devices
            .iter()
            .filter(|device| Some(*device) != local)
            .cloned();
        let Some(holder) = &self.holder else {
            return TrackedPeers::new(
                peers.primary.clone(),
                Set::from_iter_dedup(peers.secondary.iter().cloned().chain(devices)),
            );
        };
        let accepted = peers
            .secondary
            .iter()
            .chain(peers.primary.iter())
            .cloned()
            .chain(devices)
            .filter(|peer| peer != holder);
        TrackedPeers::new(
            Set::from_iter_dedup([holder.clone()]),
            Set::from_iter_dedup(accepted),
        )
    }

    /// Drop the retained sets of epochs before the newest set's predecessor
    /// epoch that register other suites than the newest. Whether any was
    /// dropped. Only the set of the epoch just before the newest keeps old
    /// suites, also after the node skipped epochs.
    fn evict_superseded(&mut self) -> bool {
        let Some(fingerprint) = self
            .network
            .as_ref()
            .and_then(|network| network.registry.fingerprint.as_ref())
        else {
            return false;
        };
        let Some((newest_epoch, newest_peers, _)) = self.epochs.back() else {
            return false;
        };
        let newest_epoch = *newest_epoch;
        let newest = fingerprint(
            newest_epoch,
            &self.with_devices(newest_peers),
            &self.devices,
        );
        let candidates = self
            .epochs
            .iter()
            .take_while(|(epoch, ..)| epoch.saturating_add(1) < newest_epoch)
            .count();
        let Some(last) = (0..candidates).rev().find(|&index| {
            let (epoch, peers, _) = &self.epochs[index];
            fingerprint(*epoch, &self.with_devices(peers), &self.devices) != newest
        }) else {
            return false;
        };
        self.epochs.drain(..=last);
        true
    }

    /// Retain the set of the epoch before the newest when the suites change
    /// at the newest epoch and no set of that epoch is retained, as a node
    /// that ran through the change holds it: one that started, or skipped
    /// epochs, before it learned of the change.
    fn keep_predecessor(&mut self) {
        let Some((epoch, peers, _)) = self.epochs.back().cloned() else {
            return;
        };
        let Some(previous) = epoch.checked_sub(1) else {
            return;
        };
        if self
            .epochs
            .iter()
            .any(|(retained, ..)| *retained == previous)
            || !self.suites_change_at(epoch, &peers)
        {
            return;
        }
        // Its number is assigned when the retained sets are registered again.
        self.epochs
            .insert(self.epochs.len() - 1, (previous, peers, 0));
        let retained = self.network.as_ref().map_or(1, |network| network.retained);
        while self.epochs.len() > retained {
            self.epochs.pop_front();
        }
    }

    /// Whether a set of `peers` registers other suites at `epoch` than at
    /// the epoch before.
    fn suites_change_at(
        &self,
        epoch: u64,
        peers: &TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
    ) -> bool {
        let Some(fingerprint) = self
            .network
            .as_ref()
            .and_then(|network| network.registry.fingerprint.as_ref())
        else {
            return false;
        };
        let Some(previous) = epoch.checked_sub(1) else {
            return false;
        };
        let peers = self.with_devices(peers);
        fingerprint(previous, &peers, &self.devices) != fingerprint(epoch, &peers, &self.devices)
    }

    fn track(
        &mut self,
        epoch: u64,
        peers: TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
    ) -> Feedback {
        // Commonware ignores a set at or below one it holds; so does the list.
        if self.epochs.back().is_some_and(|(last, ..)| epoch <= *last) {
            return Feedback::Ok;
        }
        if self
            .epochs
            .back()
            .is_none_or(|(last, ..)| last.saturating_add(1) < epoch)
            && self.suites_change_at(epoch, &peers)
        {
            // A node that starts in the epoch of a change, or skips to it,
            // keeps the suites of the epoch before it, as a node that ran
            // through the boundary does, so a peer that has not moved on is
            // reached until the next epoch evicts them.
            let Some((number, _)) = self.register(epoch - 1, peers.clone()) else {
                return Feedback::Closed;
            };
            self.epochs.push_back((epoch - 1, peers.clone(), number));
        }
        let Some((number, feedback)) = self.register(epoch, peers.clone()) else {
            return Feedback::Closed;
        };
        self.epochs.push_back((epoch, peers, number));
        let retained = self.network.as_ref().map_or(1, |network| network.retained);
        while self.epochs.len() > retained {
            self.epochs.pop_front();
        }
        if self.evict_superseded() {
            if self.register_again().is_err() {
                return Feedback::Closed;
            }
        } else {
            self.retain_sessions();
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
        let Some((oldest_epoch, oldest)) = self
            .epochs
            .front()
            .map(|(epoch, peers, _)| (*epoch, peers.clone()))
        else {
            return Ok(());
        };
        let padding = network.retained.saturating_sub(self.epochs.len());
        for _ in 0..padding {
            self.accepted(oldest_epoch, oldest.clone())?;
        }
        for index in 0..self.epochs.len() {
            let (epoch, peers) = (self.epochs[index].0, self.epochs[index].1.clone());
            self.epochs[index].2 = self.accepted(epoch, peers)?;
        }
        self.retain_sessions();
        Ok(())
    }

    fn accepted(
        &mut self,
        epoch: u64,
        peers: TrackedPeers<commonware_utils::ordered::Set<PublicKey>>,
    ) -> Result<u64, DeviceRefusal> {
        match self.register(epoch, peers) {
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
    M: Manager<Name = PublicKey, Suite = ()> + Clone + Send + 'static,
{
    /// `local` is this node's network identity, which the list never admits.
    #[cfg(test)]
    pub(crate) fn new(manager: M, devices: DeviceList, local: PublicKey, limits: Limits) -> Self {
        let registry = Registry::tracking(manager.clone());
        Self::with_registry(manager, devices, local, limits, registry)
    }
}

impl<M> DeviceManager<M> {
    /// [`Self::new`], registering the sets with `registry`.
    pub(crate) fn with_registry(
        manager: M,
        devices: DeviceList,
        local: PublicKey,
        limits: Limits,
        registry: Registry,
    ) -> Self {
        devices.lock().network = Some(Network {
            local,
            capacity: limits.capacity,
            retained: limits.retained,
            peers: limits.peers,
            registry,
        });
        Self { manager, devices }
    }
}

impl<M: Provider<Name = PublicKey>> Provider for DeviceManager<M> {
    type Name = PublicKey;

    async fn peer_set(
        &mut self,
        epoch: u64,
    ) -> Option<TrackedPeers<commonware_utils::ordered::Set<PublicKey>>> {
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

impl<M: Provider<Name = PublicKey>> Manager for DeviceManager<M> {
    type Suite = ();
    fn track<R>(&mut self, epoch: u64, peers: R) -> Feedback
    where
        R: Into<commonware_p2p::PeerSet<PublicKey, ()>> + Send,
    {
        let peers = peers.into().into_inner();
        self.devices.lock().track(
            epoch,
            TrackedPeers::new(peers.primary.into_keys(), peers.secondary.into_keys()),
        )
    }
}

#[cfg(test)]
#[path = "devices_tests.rs"]
mod tests;
