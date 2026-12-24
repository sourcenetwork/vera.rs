use super::{MAX_FETCH_OPS, MAX_MESSAGE_BYTES, Resolver, WireDatabase};
use crate::Ctx;
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_cryptography::ChaCha20Poly1305;
use commonware_cryptography::{
    Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_glue::stateful::db::{Publisher, p2p};
use commonware_p2p::{
    Address, AddressableManager as _, BlockedSubscription, Blocker as _, authenticated::lookup,
};
use commonware_resolver::p2p as resolver;
use commonware_storage::{
    merkle::mmr,
    qmdb::sync::{Request, Source as _},
};
use commonware_stream::Entry as _;
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{NZUsize, channel::oneshot};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, watch};

use commonware_runtime::{Handle, Quota, Supervisor as _};
use commonware_utils::{NZU32, ordered::Map};

// Only the state processor can publish to a glue subscriber. Serve the fixture's
// immutable revisions through the same resolver protocol as a live source.
#[derive(Clone)]
struct SourcePeer<const N: usize> {
    snapshots: watch::Receiver<[WireDatabase; N]>,
    partition: usize,
    unavailable: Arc<Notify>,
}

impl<const N: usize> resolver::Producer for SourcePeer<N> {
    type Key = Request<mmr::Family>;

    fn produce(&mut self, key: Self::Key) -> oneshot::Receiver<Bytes> {
        let (reply, response) = oneshot::channel();
        let snapshot = self.snapshots.borrow()[self.partition].clone();
        let unavailable = self.unavailable.clone();
        tokio::spawn(async move {
            match snapshot.serve(key).await {
                Ok((value, _)) => {
                    let _ = reply.send(value.encode());
                }
                Err(_) => unavailable.notify_one(),
            }
        });
        response
    }
}

/// Authenticated loopback peers sharing one published set of partition snapshots.
pub struct Peers<const N: usize> {
    /// Replica's per-partition resolvers.
    pub resolvers: [Resolver; N],
    snapshots: watch::Sender<[WireDatabase; N]>,
    unavailable: Arc<Notify>,
    identity: PublicKey,
    blocked: BlockedSubscription<PublicKey>,
    _mailboxes: Vec<resolver::Mailbox<Request<mmr::Family>, PublicKey>>,
    tasks: Vec<Handle<()>>,
}

impl<const N: usize> std::fmt::Debug for Peers<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peers")
            .field("identity", &self.identity)
            .field("partitions", &N)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> Peers<N> {
    /// Advance the serving peer to a new complete revision.
    pub fn publish(&self, snapshots: [WireDatabase; N]) {
        self.snapshots.send_replace(snapshots);
    }

    /// Wait for a request for unavailable history.
    pub async fn unavailable(&self) {
        self.unavailable.notified().await;
    }

    /// Wait for the replica to reject the source peer.
    pub async fn blocked(&mut self) {
        while !self
            .blocked
            .recv()
            .await
            .unwrap()
            .iter()
            .any(|peer| peer == &self.identity)
        {}
    }

    /// Start a source and a replica, with a channel for each partition.
    pub fn start(context: &Ctx, snapshots: [WireDatabase; N]) -> Self {
        let (snapshots, published) = watch::channel(snapshots);
        let unavailable = Arc::new(Notify::new());
        let mut mailboxes = Vec::new();
        let keys = [PrivateKey::from_seed(1), PrivateKey::from_seed(2)];
        let listeners = keys
            .each_ref()
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let addresses = listeners
            .each_ref()
            .map(|listener| listener.local_addr().unwrap());
        let peers = keys.each_ref().map(|key| key.public_key());
        let membership: Map<_, Address> = peers
            .iter()
            .cloned()
            .zip(addresses.map(Into::into))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut resolvers = Vec::new();
        let mut actors = Vec::new();
        let mut networks = Vec::new();
        let mut blocked = None;
        for (i, (key, listener)) in keys.into_iter().zip(listeners).enumerate() {
            use commonware_cryptography::Blake3;
            let wire = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
                sake::Identity::new(key.public_key()).with::<Blake3>(key, sake::X25519),
                Duration::from_secs(5),
                Duration::from_secs(10),
                commonware_parallel::Sequential,
            ));
            let keyed = wire.keyed::<PublicKey, _, Blake3>(
                sake::X25519,
                sake::KeyedVersion::V1,
                cups::Version::V1,
            );
            let mut cfg = lookup::Config::local(
                wire,
                b"vera-native-sync-test",
                addresses[i],
                NZUsize!(2),
                MAX_MESSAGE_BYTES,
                NZUsize!(1000),
            );
            cfg.dial_frequency = commonware_utils::NZDuration!(Duration::from_millis(10));
            cfg.peer_connection_cooldown = Duration::from_millis(10);
            let (mut network, mut oracle) =
                lookup::Network::new(context.child(["network_source", "network_replica"][i]), cfg);
            oracle.track(0, keyed.peers(membership.clone()));
            if i == 1 {
                blocked = Some(oracle.blocked());
            }
            for partition in 0..N {
                let net = network.register(partition as u64, Quota::per_second(NZU32!(100)));
                let ctx = context
                    .child(["resolver_source", "resolver_replica"][i])
                    .with_attribute("partition", partition);
                if i == 0 {
                    let (engine, mailbox) = resolver::Engine::new(
                        ctx,
                        resolver::Config {
                            peer_provider: oracle.clone(),
                            blocker: oracle.clone(),
                            consumer: resolver::mocks::Consumer::dummy(),
                            producer: SourcePeer {
                                snapshots: published.clone(),
                                partition,
                                unavailable: unavailable.clone(),
                            },
                            mailbox_size: NZUsize!(4),
                            me: Some(peers[i].clone()),
                            fetch_timeout: commonware_utils::NZDuration!(Duration::from_secs(2)),
                            fetch_retry_delay: Duration::from_millis(10),
                            priority_requests: false,
                            priority_responses: false,
                        },
                    );
                    mailboxes.push(mailbox);
                    actors.push(engine.start(net));
                    continue;
                }
                let (_, subscriber) = Publisher::<WireDatabase>::new(&ctx.child("snapshot"));
                let (actor, mailbox) = p2p::Actor::new(
                    ctx,
                    p2p::Config {
                        peer_provider: oracle.clone(),
                        blocker: oracle.clone(),
                        mailbox_size: NZUsize!(4),
                        me: Some(peers[i].clone()),
                        fetch_timeout: commonware_utils::NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_millis(10),
                        operation_codec_config: (),
                        max_serve_ops: MAX_FETCH_OPS,
                        priority_requests: false,
                        priority_responses: false,
                    },
                    subscriber,
                );
                actors.push(actor.start(net));
                resolvers.push(Resolver::new(mailbox));
            }
            drop(listener);
            networks.push(network.start());
        }
        actors.extend(networks);
        Self {
            resolvers: resolvers.try_into().unwrap(),
            snapshots,
            unavailable,
            _mailboxes: mailboxes,
            identity: peers[0].clone(),
            blocked: blocked.unwrap(),
            tasks: actors,
        }
    }
}

impl<const N: usize> Drop for Peers<N> {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
