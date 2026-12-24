//! Active transport sessions, including overlapping links during a suite change.

use std::{collections::BTreeMap, sync::Arc};

use tokio_util::sync::CancellationToken;
use vera_domain::PublicKey;

use crate::transport_suites::PeerSuite;

#[derive(Default)]
struct Open {
    next: u64,
    links: BTreeMap<u64, Link>,
    bootstrappers: BTreeMap<PublicKey, Vec<PeerSuite>>,
}

struct Link {
    peer: PublicKey,
    suite: PeerSuite,
    retired: CancellationToken,
}

#[derive(Clone, Default)]
pub(crate) struct OpenSessions(Arc<parking_lot::Mutex<Open>>);

impl OpenSessions {
    pub(super) fn bootstrapper(&self, peer: PublicKey, suite: PeerSuite) {
        self.0.lock().bootstrappers.insert(peer, vec![suite]);
    }

    // Discovery keeps a bootstrap link until a replacement connects, even when
    // its suite has expired. Vera's grace period ends with the retained sets.
    pub(super) fn retain(&self, mut allowed: impl FnMut(&PublicKey) -> Option<Vec<PeerSuite>>) {
        let mut open = self.0.lock();
        for (peer, suites) in &mut open.bootstrappers {
            if let Some(updated) = allowed(peer) {
                *suites = updated;
            } else {
                // An untracked bootstrapper keeps only its last registered suite.
                suites.truncate(1);
            }
        }
        for link in open.links.values() {
            if !open.admits(&link.peer, &link.suite) {
                link.retired.cancel();
            }
        }
    }

    /// Record a session with `peer` under `suite`, open until the returned
    /// record is dropped.
    pub(super) fn open(
        &self,
        peer: PublicKey,
        suite: PeerSuite,
        retired: CancellationToken,
    ) -> Option<SessionRecord> {
        let mut open = self.0.lock();
        if !open.admits(&peer, &suite) {
            return None;
        }
        let id = open.next;
        open.next += 1;
        open.links.insert(
            id,
            Link {
                peer,
                suite,
                retired,
            },
        );
        Some(SessionRecord {
            sessions: self.clone(),
            id,
        })
    }

    /// The suite of the open session with each connected peer.
    pub(crate) fn suites(&self) -> BTreeMap<PublicKey, PeerSuite> {
        self.0
            .lock()
            .links
            .values()
            .filter(|link| !link.retired.is_cancelled())
            .map(|link| (link.peer.clone(), link.suite.clone()))
            .collect()
    }
}

impl Open {
    fn admits(&self, peer: &PublicKey, suite: &PeerSuite) -> bool {
        self.bootstrappers
            .get(peer)
            .is_none_or(|suites| suites.contains(suite))
    }
}

pub(super) struct SessionRecord {
    sessions: OpenSessions,
    id: u64,
}

impl Drop for SessionRecord {
    fn drop(&mut self) {
        self.sessions.0.lock().links.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use commonware_cryptography::{Signer as _, ed25519};

    use super::*;

    #[test]
    fn a_replaced_session_leaves_the_newer_one_listed() {
        let sessions = OpenSessions::default();
        let peer = ed25519::PrivateKey::from_seed(1).public_key();
        let older = sessions
            .open(peer.clone(), PeerSuite::Classical, CancellationToken::new())
            .unwrap();
        assert_eq!(sessions.suites().get(&peer), Some(&PeerSuite::Classical));
        let newer = sessions
            .open(peer.clone(), PeerSuite::Classical, CancellationToken::new())
            .unwrap();
        drop(older);
        assert!(sessions.suites().contains_key(&peer));
        drop(newer);
        assert!(sessions.suites().is_empty());
    }
}
