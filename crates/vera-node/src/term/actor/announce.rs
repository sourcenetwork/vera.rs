//! Making the active device known to backups that do not find it.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use commonware_cryptography::Signer as _;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Spawner as _, Supervisor as _};
use tokio::sync::oneshot;
use vera_domain::{PublicKey, TermCut};

use super::{Actor, device_id};
use crate::term::{
    announcement::{Announcement, heeded},
    wire::{Message, Status},
};

/// How often the active device announces itself to the devices connected to
/// it.
pub(super) const ANNOUNCE: Duration = Duration::from_secs(5);

/// How long after its last message a device still counts as connected: a
/// connected backup answers every announcement.
const CONNECTED: Duration = Duration::from_secs(12);

/// The shortest and the longest gap between two attempts to reach a device
/// that does not answer: one that is switched off is tried once a minute.
const FIRST_GAP: Duration = Duration::from_secs(10);
const LONGEST_GAP: Duration = Duration::from_secs(60);

/// How long a device whose blocks are not on this device's history stays
/// refused before it may connect and be judged again: a device that held
/// what a later term voids rewinds when it follows, and connects under its
/// own key, which only this device's admission lets in.
const AWAY_AGAIN: Duration = Duration::from_secs(10);

/// A device the active device has not heard from since it announced itself.
pub(super) struct Unreached {
    /// When it is tried next.
    next: tokio::time::Instant,
    /// The gap to the attempt after that one.
    gap: Duration,
    /// Whether an attempt is running.
    trying: Arc<AtomicBool>,
}

/// How another device's blocks relate to this device's history.
enum History {
    /// Its newest block is one of this device's.
    Extended,
    /// It stands on a block above this device's newest.
    Ahead(TermCut),
    /// It holds a block this device does not, or knows of a later term.
    Other,
}

/// A backup this device reached, and where that backup stands. The attempt
/// waits for `proceed` before it announces this device.
pub(super) struct Reached {
    pub(super) device: PublicKey,
    pub(super) status: Status,
    pub(super) proceed: oneshot::Sender<bool>,
}

impl<S, R> Actor<S, R>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    /// Tell every device of the address book where this active device is
    /// reached.
    ///
    /// A connected backup hears it on the node's own network and answers. A
    /// backup that does not answer may be dialing an address this device no
    /// longer has, and nothing on the node's network dials a backup, so the
    /// device connects to it apart from that network; see
    /// [`crate::term::Herald`]. Commonware does not say which peers are
    /// connected, so the answer is what tells. A device that may not propose
    /// announces nothing: a backup must not be pointed at a device that was
    /// replaced, handed the deployment over or is answered by another.
    pub(super) fn make_known(&mut self) {
        let (Some(switching), Some(herald), false) = (&self.switching, &self.herald, self.backup)
        else {
            return;
        };
        let signer = switching.device_key.signer();
        if self.displaced(&device_id(&signer.public_key())).is_some()
            || self.view.contested.borrow().is_some()
        {
            return;
        }
        let herald = herald.clone();
        let genesis_id = self.genesis_id;
        let announcement = self
            .announcement
            .get_or_insert_with(|| {
                let since = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |since| {
                        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
                    });
                Message::Active(Announcement::sign(
                    &signer,
                    genesis_id,
                    herald.dialable,
                    since,
                ))
            })
            .clone();
        let devices = self.devices.devices();
        let listed = |key: &PublicKey| devices.iter().any(|device| device.key == *key);
        self.unreached.retain(|key, _| listed(key));
        let now = tokio::time::Instant::now();
        self.connected
            .retain(|_, heard| now.duration_since(*heard) < CONNECTED);
        let question = Message::Query(self.standing());
        for device in devices {
            if !self.caught_up(&device.key) {
                continue;
            }
            let _ = self.sender.send(
                Recipients::One(device.key.clone()),
                announcement.encode(),
                true,
            );
            if self.connected.contains_key(&device.key) {
                self.unreached.remove(&device.key);
                continue;
            }
            // Only a backup that followed this device in its term is dialed.
            // One that has not may hold what the term voids, which `follow`
            // clears before the backup takes a block of the term.
            if !self
                .record
                .followed(self.view.guard.term(), &device_id(&device.key))
            {
                continue;
            }
            // The announcement just sent is given one interval to be answered.
            let unreached = self
                .unreached
                .entry(device.key.clone())
                .or_insert_with(|| Unreached {
                    next: now + ANNOUNCE,
                    gap: FIRST_GAP,
                    trying: Arc::new(AtomicBool::new(false)),
                });
            if unreached.next > now || unreached.trying.swap(true, Ordering::AcqRel) {
                continue;
            }
            unreached.next = now + unreached.gap;
            unreached.gap = (unreached.gap * 2).min(LONGEST_GAP);
            tracing::debug!(device = %device.key, address = %device.address, "a backup does not answer; dialing it");
            let (herald, question, announcement) =
                (herald.clone(), question.clone(), announcement.clone());
            let (trying, reached) = (unreached.trying.clone(), self.reached.clone());
            self.context
                .child("term_herald")
                .spawn(move |context| async move {
                    let announced = async {
                        let mut session = herald.reach(context, &device.key, device.address)?;
                        // The connection has already told the backup where
                        // the validator is reached. Before this device says
                        // that it is the validator to follow, it learns
                        // whether its blocks extend the backup's.
                        let status = session
                            .ask(&question, |message| match message {
                                Message::Status(status) => Some(status),
                                _ => None,
                            })
                            .await?;
                        let (proceed, decided) = oneshot::channel();
                        reached
                            .send(Reached {
                                device: device.key.clone(),
                                status,
                                proceed,
                            })
                            .ok()?;
                        if !decided.await.ok()? {
                            return Some(false);
                        }
                        session.forget();
                        let taken = |message| matches!(message, Message::Status(_)).then_some(true);
                        session.ask(&announcement, taken).await
                    }
                    .await;
                    tracing::debug!(device = %device.key, ?announced, "dialed a backup that did not answer");
                    trying.store(false, Ordering::Release);
                });
        }
    }

    /// Whether `device` may be announced to. A device that held blocks this
    /// one had not reached is admitted again once this device holds the
    /// block the other stood on.
    fn caught_up(&mut self, device: &PublicKey) -> bool {
        let Some(&(ahead, since)) = self.away.get(device) else {
            return true;
        };
        let Some(ahead) = ahead else {
            if since.elapsed() < AWAY_AGAIN {
                return false;
            }
            self.away.remove(device);
            self.devices.turn_away(device, false);
            return true;
        };
        if self.head().height < ahead.height {
            return false;
        }
        if matches!((self.blocks)(ahead.height), Ok(Some(block)) if block == ahead.block) {
            self.away.remove(device);
            self.devices.turn_away(device, false);
            return true;
        }
        self.away
            .insert(device.clone(), (None, tokio::time::Instant::now()));
        false
    }

    /// Decide whether a backup this device reached is one to announce
    /// itself to, and say so to the attempt that reached it.
    ///
    /// Reaching the backup has pointed it at this device's listener. A
    /// backup whose blocks this device's do not extend would stop on them,
    /// so this device stops admitting it before the attempt lets go of it:
    /// the backup then finds nothing here until the device it follows
    /// reaches it. That holds for a backup that knows of a later term, one
    /// whose newest block is another than this device's at that height, and
    /// one ahead of this device, until this device holds that block.
    pub(super) fn receive(&mut self, reached: Reached) {
        let Reached {
            device,
            status,
            proceed,
        } = reached;
        let mine = match self.history_of(&status) {
            History::Extended => true,
            History::Ahead(ahead) => {
                self.turn_away(&device, Some(ahead));
                false
            }
            History::Other => {
                self.turn_away(&device, None);
                false
            }
        };
        let _ = proceed.send(mine);
    }

    /// Judge a device that answered on the node's own network, where it
    /// connected without being asked first: a backup that dialed in, or one
    /// that was reached and did not answer in time. One whose blocks this
    /// device's do not extend is disconnected.
    ///
    /// A connected backup may hold a block a moment before this device's
    /// index does, so being ahead decides nothing here.
    pub(super) fn judge(&mut self, device: &PublicKey, status: &Status) {
        if self.herald.is_none() || self.backup || self.away.contains_key(device) {
            return;
        }
        match self.history_of(status) {
            // A backup whose blocks a later term voids learns the term
            // from this device's status before it is turned away.
            History::Other => {
                let _ = self.sender.send(
                    Recipients::One(device.clone()),
                    Message::Status(self.standing()).encode(),
                    true,
                );
                self.turn_away(device, None);
            }
            History::Extended => self.note_follower(device, status),
            History::Ahead(_) => {}
        }
    }

    /// Remember a connected backup as a follower of this device's term, so
    /// it is dialed when it no longer finds this device. In a term a
    /// certificate started, a follower holds that certificate or a block
    /// above its cut.
    fn note_follower(&mut self, device: &PublicKey, status: &Status) {
        let follows = self.record.certificate.as_ref().is_none_or(|mine| {
            status
                .certificate
                .as_ref()
                .zip(mine.classical())
                .is_some_and(|(received, held)| received == held)
                || status.height > mine.change().cut.height
        });
        if !follows || self.view.demoted.borrow().is_some() {
            return;
        }
        let Some(record) = self
            .record
            .following(self.view.guard.term(), device_id(device))
        else {
            return;
        };
        match record.store(&self.data_dir) {
            Ok(()) => self.record = record,
            Err(error) => tracing::warn!(%error, "a follower could not be stored"),
        }
    }

    fn turn_away(&mut self, device: &PublicKey, ahead: Option<TermCut>) {
        tracing::warn!(%device, ?ahead, "a backup holds another history; it is not admitted");
        self.away
            .insert(device.clone(), (ahead, tokio::time::Instant::now()));
        self.connected.remove(device);
        self.devices.turn_away(device, true);
    }

    /// How the blocks of a device that stands at `status` relate to this
    /// device's. A certificate of a later term that verifies also stops
    /// this device from proposing.
    fn history_of(&mut self, status: &Status) -> History {
        let this = self.this_device().ok();
        if let Some(certificate) = &status.certificate
            && certificate.change.term > self.seen()
            && Some(certificate.change.holder) != this
        {
            let _ = self.learn(certificate.clone());
            return History::Other;
        }
        if status.height > self.head().height {
            return History::Ahead(TermCut {
                height: status.height,
                block: status.block,
            });
        }
        // A block this device cannot read is below what its history keeps:
        // the backup takes the state again, as one that dialed in would.
        let differs = status.height > 0
            && matches!((self.blocks)(status.height), Ok(Some(block)) if block != status.block);
        if differs {
            History::Other
        } else {
            History::Extended
        }
    }

    /// Take the active device's announcement of where it is reached, and
    /// answer it: the answer tells the sender that this backup is connected,
    /// whether or not it takes the announcement.
    ///
    /// The network already authenticated `peer` as the deployment's
    /// validator, the only peer a backup has. The announcement names the
    /// device behind it: one that the device list in this backup's state
    /// lists and that holds the term this backup follows.
    pub(super) fn heed(&mut self, peer: PublicKey, announcement: &Announcement) {
        if !self.backup {
            return;
        }
        let holder = self.record.change().map(|change| change.holder);
        let listed = |device: &alloy_primitives::B256| self.lists(device).unwrap_or(false);
        let taken = heeded(announcement, &self.genesis_id, listed, holder);
        if let Err(reason) = &taken {
            tracing::debug!(%reason, address = %announcement.address, "announcement of the active device not taken");
        }
        if taken.is_ok() && announcement.since >= self.announced {
            self.announced = announcement.since;
            let address = Some(announcement.address);
            let moved = self.view.active.send_if_modified(|active| {
                let moved = *active != address;
                *active = address;
                moved
            });
            if moved {
                tracing::info!(address = %announcement.address, "the active device announced where it is reached");
            }
        }
        let _ = self.sender.send(
            Recipients::One(peer),
            Message::Status(self.standing()).encode(),
            true,
        );
    }
}
