use super::*;

use alloy_primitives::B256;
use alloy_sol_types::SolCall;
use commonware_consensus::types::{Epoch, Height, Round, View};
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_utils::{NZU16, NZU64, NZUsize};
use std::{sync::Arc, time::Duration};
use vera_client::{ACP_ADDRESS, BlsSigner};
use vera_modules::acp::abi::IAcp;

mod actor_spellings;
mod application;
mod checkpoint;
mod empty_block_proofs;
mod empty_blocks;
mod peer_sync;
mod permission;
mod record;
mod recovery;
mod sync;

const DEPLOYMENT: u64 = 9001;

fn config(
    _context: &Ctx,
    prefix: &str,
    executor: VeraExecutor,
) -> <OrderedState as DatabaseSet<Ctx>>::Config {
    let cache = CacheRef::new(NZU16!(4084), NZUsize!(128));
    ordered_config(native::state_config(prefix, cache), executor)
}

type Snapshot = <Single<NativeDb> as DatabaseSet<Ctx>>::Snapshots;
type Sources = (Snapshot, Snapshot, Snapshot, Snapshot, ());

async fn sources(mut state: OrderedState) -> (OrderedState, Sources) {
    let (databases, snapshots) = state.databases.snapshot().await;
    state.databases = databases;
    (
        state,
        (snapshots.0, snapshots.1, snapshots.2, snapshots.3, ()),
    )
}

async fn durable<D: DatabaseSet<Ctx>>(db: D) -> D {
    let (db, _, barrier) = db.finalize().await;
    assert!(barrier.durable().await);
    db
}

fn block(height: u64) -> BlockContext {
    BlockContext::new(height, 1000 + height, 30_000_000)
}

fn anchor(height: u64) -> Anchor<Digest> {
    Anchor {
        height: Height::new(height),
        round: Round::new(Epoch::new(0), View::new(height)),
        digest: Digest::from([1; 32]),
    }
}

fn policy(signer: &BlsSigner, name: &str) -> Tx {
    Tx::new(
        signer
            .sign_native_tx(
                ACP_ADDRESS,
                IAcp::createPolicyCall {
                    policy: format!("name: {name}\nresources:\n  - name: file\n")
                        .into_bytes()
                        .into(),
                    marshalType: 1,
                    nonce: Default::default(),
                }
                .abi_encode()
                .into(),
            )
            .unwrap()
            .into(),
    )
}
