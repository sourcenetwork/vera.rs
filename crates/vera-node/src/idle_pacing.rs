//! Proposal pacing for embedded heartbeats and on-demand committees.

use std::{
    collections::BTreeSet,
    sync::{Arc, OnceLock},
    time::Duration,
};

use commonware_consensus::{Application, Handoff, simplex::marshal::ancestry::Ancestry};
use commonware_cryptography::Digested;
use commonware_runtime::tokio::Context;
use futures::StreamExt as _;
use vera_consensus::{TxId, components::InMemoryMempool};
use vera_domain::{Block, ConsensusContext};

/// Unfinalized ancestors whose requests a new block must not repeat, as the
/// application bounds them.
const MAX_PENDING_ANCESTORS: usize = 64;

// Simplex retains the voting journal relative to the last finalized view.
// After 512 default-length terms, let a regular proposal advance that floor.
const MAINTENANCE_VIEW_GAP: u64 = 8192;

type FinalizedHeight = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Waits for a request or a required epoch transition before building.
///
/// The stateful actor processes finalized blocks only between builds, so a
/// wait inside the build would hold back the previous block's finality
/// evidence until the wait ended. Waiting here leaves the actor free.
///
/// Heartbeat mode skips the first wait to publish a recent header. In
/// demand mode a restart can serve fresh challenges at its recovered tip.
#[derive(Clone)]
pub(crate) struct IdlePacing<A> {
    inner: A,
    pacing: Pacing,
}

#[derive(Clone)]
struct Pacing {
    mempool: InMemoryMempool,
    idle: Duration,
    finalized: FinalizedHeight,
    first_parent: Arc<OnceLock<u64>>,
    demand_from: Option<u64>,
    transition: Arc<dyn Fn(u64) -> bool + Send + Sync>,
}

impl<A> IdlePacing<A> {
    pub(crate) fn on_demand_from(
        mut self,
        height: Option<u64>,
        transition: Arc<dyn Fn(u64) -> bool + Send + Sync>,
    ) -> Self {
        self.pacing.transition = transition;
        self.pacing.demand_from = height;
        self
    }

    /// A zero `idle` disables pacing outside demand mode.
    pub(crate) fn new(
        inner: A,
        mempool: InMemoryMempool,
        idle: Duration,
        finalized: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner,
            pacing: Pacing {
                mempool,
                idle,
                finalized: Arc::new(finalized),
                first_parent: Arc::default(),
                demand_from: None,
                transition: Arc::new(|_| false),
            },
        }
    }
}

impl Pacing {
    async fn wait_for_request(
        &self,
        proposal: &ConsensusContext,
        mut ancestors: impl Ancestry<Block>,
    ) {
        if self.idle.is_zero() && self.demand_from.is_none() {
            return;
        }
        let Some(parent) = ancestors.next().await else {
            return;
        };
        let height = parent.inner().height;
        let demand = self.demand_from.is_some_and(|from| height >= from);
        if !demand && (self.idle.is_zero() || height <= *self.first_parent.get_or_init(|| height)) {
            return;
        }
        // Requests in unfinalized ancestors stay in the pool until their
        // block's finalization is processed, and do not end the wait.
        let finalized = (self.finalized)();
        let mut excluded = BTreeSet::<TxId>::new();
        let mut pending = 0;
        let mut next = Some(parent);
        while let Some(block) = next.take() {
            let block = block.inner();
            excluded.extend(block.txs.iter().map(vera_domain::Tx::id));
            pending += 1;
            if block.height <= finalized || pending == MAX_PENDING_ANCESTORS {
                break;
            }
            next = ancestors.next().await;
        }
        if demand {
            let gap = proposal
                .round
                .view()
                .get()
                .saturating_sub(proposal.parent.0.get());
            // After a missed view the parent may be notarized without
            // finality. Waiting for execution would prevent the child
            // proposal that lets consensus finalize that parent.
            if gap > 1 && (self.finalized)() < height {
                return;
            }
            // A proposal may have been staged before its parent executed.
            // Recheck only until that parent is reflected in finalized state.
            while (self.finalized)() < height {
                if self
                    .mempool
                    .await_request(&excluded, Duration::from_millis(100))
                    .await
                {
                    return;
                }
            }
            if gap < MAINTENANCE_VIEW_GAP && !(self.transition)(height) {
                self.mempool.wait_for_work(&excluded).await;
            }
        } else {
            self.mempool.await_request(&excluded, self.idle).await;
        }
    }
}

impl<A> Application<Context> for IdlePacing<A>
where
    A: Application<Context, Block = Block, Context = ConsensusContext>,
{
    type SigningScheme = A::SigningScheme;
    type Context = A::Context;
    type Block = Block;
    type Input = A::Input;

    async fn prepare(
        &mut self,
        context: (Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        self.pacing
            .wait_for_request(&context.1, ancestry.clone())
            .await;
        self.inner.prepare(context, ancestry, input).await
    }

    async fn propose(
        &mut self,
        context: (Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        self.pacing
            .wait_for_request(&context.1, ancestry.clone())
            .await;
        self.inner.propose(context, ancestry, input).await
    }

    async fn verify(
        &mut self,
        context: (Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        self.inner.verify(context, ancestry).await
    }
}

#[cfg(test)]
#[path = "idle_pacing_tests.rs"]
mod tests;
