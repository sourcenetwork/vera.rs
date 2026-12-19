//! The suite of each session a node holds open, by peer, for its status.

use std::{collections::BTreeMap, sync::Arc};

use vera_domain::PublicKey;

use crate::transport_suites::PeerSuite;

#[derive(Default)]
struct Open {
    next: u64,
    peers: BTreeMap<PublicKey, (u64, PeerSuite)>,
}

/// The sessions open now. A newer session with a peer replaces the older
/// one, so each peer has at most one entry.
#[derive(Clone, Default)]
pub(crate) struct OpenSessions(Arc<parking_lot::Mutex<Open>>);

impl OpenSessions {
    /// Record a session with `peer` under `suite`, open until the returned
    /// record is dropped.
    pub(super) fn open(&self, peer: PublicKey, suite: PeerSuite) -> SessionRecord {
        let mut open = self.0.lock();
        let id = open.next;
        open.next += 1;
        open.peers.insert(peer.clone(), (id, suite));
        SessionRecord {
            sessions: self.clone(),
            peer,
            id,
        }
    }

    /// The suite of the open session with each connected peer.
    pub(crate) fn suites(&self) -> BTreeMap<PublicKey, PeerSuite> {
        self.0
            .lock()
            .peers
            .iter()
            .map(|(peer, (_, suite))| (peer.clone(), suite.clone()))
            .collect()
    }
}

/// One open session; dropping it closes the session's entry unless a newer
/// session with the peer replaced it.
pub(super) struct SessionRecord {
    sessions: OpenSessions,
    peer: PublicKey,
    id: u64,
}

impl Drop for SessionRecord {
    fn drop(&mut self) {
        let mut open = self.sessions.0.lock();
        if open
            .peers
            .get(&self.peer)
            .is_some_and(|(id, _)| *id == self.id)
        {
            open.peers.remove(&self.peer);
        }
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
        let older = sessions.open(peer.clone(), PeerSuite::Classical);
        assert_eq!(sessions.suites().get(&peer), Some(&PeerSuite::Classical));
        let newer = sessions.open(peer.clone(), PeerSuite::Classical);
        drop(older);
        assert!(sessions.suites().contains_key(&peer));
        drop(newer);
        assert!(sessions.suites().is_empty());
    }
}
