use super::mailbox::{Mailbox, Message};
use crate::{
    dkg::{ReshareBlock, network::Manager, probe::Bootstrap, types::EpochInfo},
    sample::Sample,
};
use commonware_actor::mailbox::{self as actor_mailbox, Receiver as ActorReceiver};
use commonware_codec::Read;
use commonware_consensus::{
    Epochable as _,
    simplex::{marshal::core::Variant, scheme::Scheme, types::Finalization},
    types::{Epoch, FixedEpocher},
};
use commonware_cryptography::PublicKey;
use commonware_cryptography::certificate::{Provider, Scoped};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell};
use commonware_utils::NonZeroDuration;
use discovery::Discovery;
use rand_core::CryptoRng;
use std::{
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
};

mod discovery;
mod service;

/// Returns the certificate verifier for an epoch, or `None` if the epoch is unknown.
type EpochVerifier<S> = Arc<dyn Fn(Epoch) -> Option<Scoped<S>> + Send + Sync>;

/// Configuration for the DKG probe actor.
#[derive(derive_more::Debug)]
#[debug("Config {{ blocks_per_epoch: {blocks_per_epoch}, .. }}")]
pub struct Config<E, M, S, V, T, B, P = S>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    M: Manager<Name = S::Name, Directory = <V::ApplicationBlock as ReshareBlock>::Directory>,
    S: Scheme<V::Commitment, Name: PublicKey>,
    V: Variant,
    V::ApplicationBlock: ReshareBlock<PublicKey = S::Name>,
    T: Strategy,
    B: Blocker<Name = S::Name>,
{
    /// Runtime context.
    pub context: E,
    /// Peer manager that activates the bootstrap snapshot when discovery begins.
    pub manager: M,
    /// The weakly subjective checkpoint to bootstrap from.
    pub bootstrap: Bootstrap<S::Name, <V::ApplicationBlock as ReshareBlock>::Directory>,
    /// State-sync floor persisted by an interrupted sync, if any.
    ///
    /// Pass it on restart so discovery ignores earlier epochs and returns info
    /// for the later of this floor and the sampled floor. Otherwise
    /// [`state_sync::Plan::init`](crate::dkg::state_sync::Plan::init) may panic
    /// on a floor paired with info from an older epoch.
    pub floor: Option<Finalization<S, V::Commitment>>,
    /// Certificate verifier for discovered finalizations.
    ///
    /// [`Actor::new`] takes one verifier for every epoch, such as one built from the constant
    /// BLS identity. [`Actor::new_with_provider`] takes a [`Provider`] scoped by epoch.
    pub verifier: P,
    /// Public epoch information carried by genesis.
    pub genesis: EpochInfo<
        <V::ApplicationBlock as ReshareBlock>::Variant,
        S::Name,
        <V::ApplicationBlock as ReshareBlock>::Directory,
    >,
    /// Strategy for certificate verification and block decoding.
    pub strategy: T,
    /// Blocker used to block peers that send invalid bootstrap data.
    pub blocker: B,
    /// Number of blocks in each epoch.
    pub blocks_per_epoch: NonZeroU64,
    /// How long to wait before trying another boundary responder or re-broadcasting discovery.
    pub retry_timeout: NonZeroDuration,
    /// Mailbox capacity.
    pub mailbox_size: NonZeroUsize,
    /// Codec configuration for application blocks received in boundary responses.
    pub block_codec_config: <V::ApplicationBlock as Read>::Cfg,
}

/// Discovers and serves DKG bootstrap material (see the
/// [module docs](crate::dkg::probe)).
#[derive(derive_more::Debug)]
#[debug("Actor {{ blocks_per_epoch: {blocks_per_epoch}, .. }}")]
pub struct Actor<E, M, S, V, T, B>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    M: Manager<Name = S::Name, Directory = <V::ApplicationBlock as ReshareBlock>::Directory>,
    S: Scheme<V::Commitment, Name: PublicKey>,
    V: Variant,
    V::ApplicationBlock: ReshareBlock<PublicKey = S::Name>,
    T: Strategy,
    B: Blocker<Name = S::Name>,
{
    context: ContextCell<E>,
    mailbox: ActorReceiver<Message<S, V>>,
    manager: M,
    bootstrap: Bootstrap<S::Name, <V::ApplicationBlock as ReshareBlock>::Directory>,
    floor: Option<Finalization<S, V::Commitment>>,
    verifier: EpochVerifier<S>,
    genesis: EpochInfo<
        <V::ApplicationBlock as ReshareBlock>::Variant,
        S::Name,
        <V::ApplicationBlock as ReshareBlock>::Directory,
    >,
    strategy: T,
    blocker: B,
    blocks_per_epoch: NonZeroU64,
    retry_timeout: NonZeroDuration,
    block_codec_config: <V::ApplicationBlock as Read>::Cfg,
}

impl<E, M, S, V, T, B> Actor<E, M, S, V, T, B>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    M: Manager<Name = S::Name, Directory = <V::ApplicationBlock as ReshareBlock>::Directory>,
    S: Scheme<V::Commitment, Name: PublicKey>,
    V: Variant,
    V::ApplicationBlock: ReshareBlock<PublicKey = S::Name>,
    T: Strategy,
    B: Blocker<Name = S::Name>,
{
    /// Creates a probe actor and its mailbox.
    pub fn new(config: Config<E, M, S, V, T, B>) -> (Self, Mailbox<S, V>) {
        let verifier = Arc::new(config.verifier.clone());
        Self::with_lookup(config, move |_| Some(Scoped::full(verifier.clone())))
    }

    /// Creates a probe actor and its mailbox, verifying each finalization under the scheme that
    /// `config.verifier` provides for the finalization's epoch.
    ///
    /// A network that changes its signing scheme or committee between epochs cannot use
    /// one verifier. A response for an epoch the provider has no scheme for is ignored and the
    /// sending peer is not blocked.
    pub fn new_with_provider<P>(config: Config<E, M, S, V, T, B, P>) -> (Self, Mailbox<S, V>)
    where
        P: Provider<Scope = Epoch, Verifier = S>,
    {
        let provider = config.verifier.clone();
        Self::with_lookup(config, move |epoch| provider.scoped(epoch))
    }

    fn with_lookup<P>(
        config: Config<E, M, S, V, T, B, P>,
        verifier: impl Fn(Epoch) -> Option<Scoped<S>> + Send + Sync + 'static,
    ) -> (Self, Mailbox<S, V>) {
        let (sender, mailbox) =
            actor_mailbox::new(config.context.child("mailbox"), config.mailbox_size);
        let mailbox_handle = Mailbox::new(sender);
        (
            Self {
                context: ContextCell::new(config.context),
                mailbox,
                manager: config.manager,
                bootstrap: config.bootstrap,
                floor: config.floor,
                verifier: Arc::new(verifier),
                genesis: config.genesis,
                strategy: config.strategy,
                blocker: config.blocker,
                blocks_per_epoch: config.blocks_per_epoch,
                retry_timeout: config.retry_timeout,
                block_codec_config: config.block_codec_config,
            },
            mailbox_handle,
        )
    }

    /// Starts the probe actor.
    ///
    /// `boundaries` carries probe requests and responses in both directions:
    /// this node's discovery and its service to other joining peers.
    pub fn start<BSE, BRE>(mut self, boundaries: (BSE, BRE)) -> Handle<()>
    where
        BSE: Sender<Name = S::Name>,
        BRE: Receiver<Name = S::Name>,
    {
        spawn_cell!(self.context, self.run(boundaries,))
    }

    async fn run<BSE, BRE>(self, (boundary_sender, boundary_receiver): (BSE, BRE))
    where
        BSE: Sender<Name = S::Name>,
        BRE: Receiver<Name = S::Name>,
    {
        // Ignore replies below the bootstrap epoch or the persisted floor's epoch.
        let minimum = self
            .floor
            .map_or(self.bootstrap.epoch, |floor| floor.epoch())
            .max(self.bootstrap.epoch);
        Discovery {
            context: self.context,
            mailbox: self.mailbox,
            manager: self.manager,
            sample: Sample::new(minimum),
            bootstrap: self.bootstrap,
            verifier: self.verifier,
            genesis: self.genesis,
            strategy: self.strategy,
            blocker: self.blocker,
            epocher: FixedEpocher::new(self.blocks_per_epoch),
            block_codec_config: self.block_codec_config,
            retry_timeout: self.retry_timeout,
            artifact: None,
            subscribers: Vec::new(),
            pending: None,
            fallback: None,
        }
        .run(boundary_sender, boundary_receiver)
        .await;
    }
}
