//! Asking another device for the term over a connection of its own.
//!
//! Two devices that both run as the deployment's validator share one network
//! key and cannot connect to each other. A device that may have been replaced
//! therefore asks under its transport key, which the device that replaced it
//! admits as a backup's.
//!
//! The active device reaches a backup that does not find it the same way,
//! under the validator key: a backup accepts no other peer.

use std::{net::SocketAddr, num::NonZeroUsize, time::Duration};

use commonware_cryptography::ed25519::PrivateKey;
use commonware_p2p::{
    Ingress, Manager as _, Receiver as _, Recipients, Sender as _, authenticated::discovery,
};
use commonware_runtime::{Quota, Supervisor as _, tokio::Context};
use commonware_utils::ordered::Set;
use vera_config::DiscoveryConfig;
use vera_domain::PublicKey;

use super::wire::Message;

/// Every channel a validator sends on. A message on a channel the receiver
/// never registered ends the connection.
const CHANNELS: [u64; 14] = [
    crate::VOTE_CHANNEL,
    crate::CERTIFICATE_CHANNEL,
    crate::RESOLVER_CHANNEL,
    crate::BACKFILL_CHANNEL,
    crate::BROADCAST_CHANNEL,
    crate::DKG_CHANNEL,
    crate::DKG_PROBE_CHANNEL,
    crate::MEMPOOL_CHANNEL,
    crate::QMDB_CHANNELS[0],
    crate::QMDB_CHANNELS[1],
    crate::QMDB_CHANNELS[2],
    crate::QMDB_CHANNELS[3],
    crate::HISTORY_CHANNEL,
    crate::TERM_CHANNEL,
];

const RETRY: Duration = Duration::from_millis(200);

/// What a device asks with.
#[derive(Clone)]
pub(crate) struct Probe {
    /// This device's transport key.
    pub signer: PrivateKey,
    /// The deployment's validator, which the active device answers as.
    pub validator: PublicKey,
    pub max_peers: NonZeroUsize,
    pub rate: Quota,
    pub timeout: Duration,
}

/// What the active device makes itself known to a backup with.
///
/// A backup accepts a connection from the deployment's validator, and takes
/// the address that connection's greeting announces as the validator's.
/// The connection therefore runs under the validator key and announces the
/// address of the node's own listener, not of the listener it is made from.
#[derive(Clone)]
pub(crate) struct Herald {
    /// The validator key, which the node's own network runs under.
    pub signer: PrivateKey,
    /// Where the node's consensus listener is reached.
    pub dialable: SocketAddr,
    pub max_peers: NonZeroUsize,
    pub rate: Quota,
    pub timeout: Duration,
}

/// One connection to one device, apart from the node's network.
struct Link<'a> {
    signer: &'a PrivateKey,
    /// The address the connection's greeting announces for `signer`; the
    /// connection's own listener when `None`.
    dialable: Option<SocketAddr>,
    /// The key the device at `address` must answer under.
    peer: &'a PublicKey,
    address: SocketAddr,
    max_peers: NonZeroUsize,
    rate: Quota,
    timeout: Duration,
}

/// An open [`Link`]. Dropping it closes the connection.
pub(crate) struct Session {
    network: commonware_runtime::Handle<()>,
    sender: discovery::Sender<PublicKey, Context>,
    receiver: discovery::Receiver<PublicKey>,
    peer: PublicKey,
    deadline: tokio::time::Instant,
}

impl Probe {
    /// Send `question` to the device listening at `address`, if it answers
    /// as the deployment's validator, and return the first answer `expected`
    /// accepts within the timeout.
    pub(crate) async fn exchange<T>(
        &self,
        context: Context,
        address: SocketAddr,
        question: &Message,
        expected: impl Fn(Message) -> Option<T>,
    ) -> Option<T> {
        let link = Link {
            signer: &self.signer,
            dialable: None,
            peer: &self.validator,
            address,
            max_peers: self.max_peers,
            rate: self.rate,
            timeout: self.timeout,
        };
        link.open(context)?.ask(question, expected).await
    }
}

impl Herald {
    /// How long one connection to a backup lasts at most. It covers dialing
    /// a device that is starting, which answers only once it has recovered
    /// its state; a wake check's answer timeout would be too short for it.
    pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

    /// Connect to `device` at `address` as the deployment's validator. The
    /// session lasts for the timeout.
    pub(crate) fn reach(
        &self,
        context: Context,
        device: &PublicKey,
        address: SocketAddr,
    ) -> Option<Session> {
        let link = Link {
            signer: &self.signer,
            dialable: Some(self.dialable),
            peer: device,
            address,
            max_peers: self.max_peers,
            rate: self.rate,
            timeout: self.timeout,
        };
        link.open(context)
    }
}

impl Link<'_> {
    fn open(&self, context: Context) -> Option<Session> {
        let listen = SocketAddr::from(([127, 0, 0, 1], 0));
        let config = crate::peer_discovery::config(
            self.signer.clone(),
            listen,
            self.dialable.unwrap_or(listen),
            vec![(self.peer.clone(), Ingress::Socket(self.address))],
            self.max_peers,
            &DiscoveryConfig::local(),
        )
        .ok()?;
        let (mut network, mut oracle) =
            discovery::Network::new(context.child("term_probe"), config);
        let mut term = None;
        for channel in CHANNELS {
            let registered = network.register(channel, self.rate);
            if channel == crate::TERM_CHANNEL {
                term = Some(registered);
            }
        }
        let (sender, receiver) = term?;
        let _ = oracle.track(0, Set::from_iter_dedup([self.peer.clone()]));
        Some(Session {
            network: network.start(),
            sender,
            receiver,
            peer: self.peer.clone(),
            deadline: tokio::time::Instant::now() + self.timeout,
        })
    }
}

impl Session {
    /// Send `question` until the device answers with a message `expected`
    /// accepts, or the session's time runs out.
    pub(crate) async fn ask<T>(
        &mut self,
        question: &Message,
        expected: impl Fn(Message) -> Option<T>,
    ) -> Option<T> {
        let question = question.encode();
        loop {
            let _ = self
                .sender
                .send(Recipients::One(self.peer.clone()), question.clone(), true);
            let heard = tokio::time::timeout(RETRY, self.receiver.recv()).await;
            match heard {
                Ok(Ok((_, bytes))) => {
                    if let Some(answer) = Message::decode(bytes.as_ref()).and_then(&expected) {
                        return Some(answer);
                    }
                }
                Ok(Err(_)) => return None,
                Err(_) => {}
            }
            if tokio::time::Instant::now() >= self.deadline {
                return None;
            }
        }
    }
}

impl Session {
    /// Drop the answers already received: a question is sent until it is
    /// answered, so an earlier one may have been answered more than once.
    pub(crate) fn forget(&mut self) {
        use futures::FutureExt as _;
        while let Some(Ok(_)) = self.receiver.recv().now_or_never() {}
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.network.abort();
    }
}
