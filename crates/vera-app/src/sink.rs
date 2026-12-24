//! Delivery of block events to the rest of the node.

use std::future::Future;

use vera_domain::{Block, ModuleId};
use vera_executor::ExecutionReceipt;
use vera_permission::RecordProof;

/// Receives proposals and finalized blocks with their receipts.
pub trait FinalizedSink: Clone + Send + Sync + 'static {
    /// Highest published finalized revision, including recovered state.
    /// Zero preserves full ancestry scanning for sinks without a durable index.
    fn finalized_height(&self) -> u64 {
        0
    }

    /// Called after this node built a proposal.
    fn proposed(&self, _block: &Block) {}

    /// Request proofs at the exact applied revision before its state can advance.
    fn records_to_capture(&self, _block: &Block) -> Vec<(ModuleId, Vec<u8>)> {
        Vec::new()
    }

    /// Called once a finalized block's batches are applied and readable.
    fn finalized(
        &self,
        block: &Block,
        receipts: Vec<ExecutionReceipt>,
        records: Vec<RecordProof>,
    ) -> impl Future<Output = ()> + Send;
}

/// Sink that drops every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSink;

impl FinalizedSink for NoopSink {
    async fn finalized(
        &self,
        _block: &Block,
        _receipts: Vec<ExecutionReceipt>,
        _records: Vec<RecordProof>,
    ) {
    }
}
