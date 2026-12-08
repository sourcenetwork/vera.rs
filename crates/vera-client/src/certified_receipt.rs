//! A receipt whose revision's certificate verified under the caller's trust.

use alloy_primitives::B256;
use vera_domain::{ExecutionReceipt, ReceiptResponse, Refusal};

use crate::ClientError;

/// The receipt of a native request, verified against its revision's
/// finalization certificate and receipt commitment under the caller's trust.
#[derive(Clone, Debug)]
pub struct CertifiedReceipt {
    /// The request's identifier.
    pub tx_hash: B256,
    /// Height of the revision that finalized the request.
    pub height: u64,
    /// Identifier of that revision's block.
    pub block_hash: B256,
    /// Certified timestamp of that revision.
    pub timestamp: u64,
    /// The request's committed execution result. A refusal's module and kind
    /// are committed; its message is the serving node's text.
    pub receipt: ExecutionReceipt,
    /// The verified evidence, for relaying to another verifier.
    pub response: ReceiptResponse,
}

impl CertifiedReceipt {
    /// Take the request's receipt from evidence already verified for `tx_hash`.
    pub(crate) fn new(tx_hash: B256, response: ReceiptResponse) -> Result<Self, ClientError> {
        let receipt = response
            .receipts
            .iter()
            .find(|receipt| receipt.tx_hash == tx_hash)
            .ok_or(ClientError::InvalidResponse(
                "certified receipt names no request",
            ))?
            .clone();
        let block_hash = response
            .revision
            .block_hash
            .parse()
            .map_err(|_| ClientError::InvalidResponse("invalid certified block hash"))?;
        Ok(Self {
            tx_hash,
            height: response.revision.height,
            block_hash,
            timestamp: response.revision.timestamp,
            receipt,
            response,
        })
    }

    /// Why a module refused the request, if it did.
    #[must_use]
    pub const fn refusal(&self) -> Option<&Refusal> {
        self.receipt.refusal.as_ref()
    }

    /// This receipt, or [`ClientError::RefusedCertified`] when the request was refused.
    pub(crate) fn accepted(self) -> Result<Self, ClientError> {
        if self.receipt.success() {
            return Ok(self);
        }
        let refusal = self.refusal().cloned().ok_or(ClientError::InvalidResponse(
            "failed receipt names no refusal",
        ))?;
        Err(ClientError::RefusedCertified {
            refusal,
            receipt: Box::new(self),
        })
    }
}
