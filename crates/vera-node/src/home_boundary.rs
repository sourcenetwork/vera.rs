//! The last block of an epoch a home's holder joined past its midpoint.
//!
//! Commonware's reshare actor follows an epoch it entered by state sync in
//! the epoch's second half: the blocks it skipped may carry dealer logs, so
//! it cannot derive what the epoch's last block carries, and the reshare
//! application proposes no block at that height. Among several validators
//! another leader builds it. A home has one validator, so a device that
//! caught up by snapshot and then took the term over would stop one block
//! short of the epoch's end for good.
//!
//! No device holds a share of a home's sharing, so no dealer log exists and
//! every ceremony fails: the last block carries the epoch's own output
//! forward with the next epoch's players. The holder derives that from the
//! block that opened the epoch and builds the block itself when the actor
//! cannot.

use std::{num::NonZeroU64, sync::Arc};

use commonware_consensus::{
    Application, Handoff, Heightable as _,
    simplex::marshal::ancestry::Ancestry,
    types::{Epoch, Epocher as _, FixedEpocher, Height},
};
use commonware_cryptography::{Digested, ed25519::PrivateKey};
use commonware_glue::dkg::{
    ParticipantsProvider as _,
    reshare::{self, EpochInfoResponse},
    types::{EpochInfo, EpochOutcome, Payload},
};
use commonware_runtime::tokio::Context;
use commonware_utils::ordered::Set;
use vera_app::ReshareInput;
use vera_domain::{Block, DkgVariant};

use crate::{FinalizedHistory, RegistryParticipants, bootstrap::GenesisEpochInfo};

/// What a home's holder derives the next epoch from.
#[derive(Clone)]
pub(crate) struct Carried {
    pub reshare: reshare::Mailbox<Block, DkgVariant, PrivateKey>,
    pub genesis: GenesisEpochInfo,
    pub history: Arc<FinalizedHistory>,
    pub participants: RegistryParticipants,
    pub blocks_per_epoch: NonZeroU64,
}

impl Carried {
    /// The epoch `height` ends, when it is the last block of one.
    fn ended_by(&self, height: Height) -> Option<Epoch> {
        FixedEpocher::new(self.blocks_per_epoch)
            .containing(height)
            .filter(|bounds| bounds.last() == height)
            .map(|bounds| bounds.epoch())
    }

    /// The record `epoch` started from: the genesis record, or the one the
    /// last block of the epoch before carries.
    async fn opened(&self, epoch: Epoch) -> Option<GenesisEpochInfo> {
        let Some(boundary) = epoch
            .get()
            .checked_mul(self.blocks_per_epoch.get())?
            .checked_sub(1)
        else {
            return Some(self.genesis.clone());
        };
        let history = self.history.clone();
        let block = tokio::task::spawn_blocking(move || history.boundary_block(boundary))
            .await
            .ok()?;
        match block {
            Ok(Some(Block {
                payload: Some(Payload::EpochInfo(info)),
                ..
            })) if info.epoch == epoch => Some(info),
            Ok(_) => None,
            Err(error) => {
                tracing::warn!(boundary, %error, "the block that opened the epoch cannot be read");
                None
            }
        }
    }

    /// What the last block of `epoch` carries after a failed ceremony, as
    /// the reshare actor derives it.
    async fn next_epoch(&mut self, epoch: Epoch) -> Option<GenesisEpochInfo> {
        let current = self.opened(epoch).await?;
        let next = epoch.next();
        let next_players = self.participants.participants(next.next()).await;
        if next_players.is_empty() {
            return None;
        }
        let peers = Set::from_iter_dedup(
            current
                .output
                .players()
                .iter()
                .chain(current.next_players.iter())
                .chain(next_players.iter())
                .cloned(),
        );
        let directory = self.participants.directory(next, peers).await;
        Some(EpochInfo {
            outcome: EpochOutcome::Failure,
            epoch: next,
            output: current.output,
            players: current.next_players,
            next_players,
            directory,
        })
    }
}

/// Builds the last block of an epoch through `stateful` when the reshare
/// application `inner` cannot, on a home's validator.
#[derive(Clone)]
pub(crate) struct HomeBoundary<A, S> {
    inner: A,
    stateful: S,
    carried: Option<Carried>,
}

impl<A, S> HomeBoundary<A, S> {
    /// Without `carried` every request goes to `inner` unchanged.
    pub(crate) const fn new(inner: A, stateful: S, carried: Option<Carried>) -> Self {
        Self {
            inner,
            stateful,
            carried,
        }
    }
}

impl<A, S> Application<Context> for HomeBoundary<A, S>
where
    A: Application<Context, Block = Block, Input = ()>,
    A::Context: Send,
    S: Application<
            Context,
            Block = Block,
            Context = A::Context,
            SigningScheme = A::SigningScheme,
            Input = ReshareInput,
        >,
{
    type SigningScheme = A::SigningScheme;
    type Context = A::Context;
    type Block = Block;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        self.inner.prepare(context, ancestry, input).await
    }

    async fn propose(
        &mut self,
        context: (Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let ending = self.carried.as_ref().and_then(|carried| {
            let parent = ancestry.peek()?;
            carried.ended_by(parent.height().next())
        });
        let (Some(epoch), Some(carried)) = (ending, self.carried.as_mut()) else {
            return self.inner.propose(context, ancestry, input).await;
        };
        if let EpochInfoResponse::Available(_) = carried.reshare.epoch_info(ancestry.clone()).await
        {
            return self.inner.propose(context, ancestry, input).await;
        }
        let Some(next) = carried.next_epoch(epoch).await else {
            tracing::warn!(
                epoch = epoch.get(),
                "the record the epoch started from is not held; its last block is not proposed"
            );
            return None;
        };
        tracing::info!(
            epoch = epoch.get(),
            "proposing the last block of an epoch joined past its midpoint"
        );
        let input = reshare::Input {
            upstream: input,
            payload: Some(Payload::EpochInfo(next)),
        };
        self.stateful.propose(context, ancestry, input).await
    }

    async fn verify(
        &mut self,
        context: (Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        self.inner.verify(context, ancestry).await
    }
}
