//! Waiting for receipts and revisions certified under the caller's trust.

use std::future::Future;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes};
use vera_domain::{FinalityTrust, LightBlock};

use super::VeraClient;
use super::submission::is_outage;
use crate::{
    bls_signer::BlsSigner, certified_receipt::CertifiedReceipt, error::ClientError,
    types::TransactionReceipt,
};

const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// What one poll found.
enum Poll<T> {
    Ready(T),
    NotYet,
}

impl VeraClient {
    /// Wait until the receipt of `tx_hash` is certified under `trusted`, for a
    /// request that was not finalized at or below revision `after` (such as
    /// [`Self::block_number`] read before it was submitted), within `budget`.
    ///
    /// The receipt is verified against its revision's certificate and receipt
    /// commitment before it is returned. A revision whose certificate is
    /// pending, a node that holds no receipt yet, throttling, connection
    /// failures, timeouts and HTTP 5xx replies are waited out. Every failure
    /// names the submission, which may still execute:
    /// [`ClientError::ReceiptTimeout`] once `budget` is spent,
    /// [`ClientError::ReceiptPruned`] once the node pruned revisions that may
    /// have held it, [`ClientError::ReceiptUnavailable`] for evidence that
    /// does not verify or any other failure. A refused request ends with
    /// [`ClientError::RefusedCertified`].
    pub async fn wait_for_certified_receipt(
        &self,
        tx_hash: B256,
        after: u64,
        trusted: &(impl FinalityTrust + Sync),
        budget: Duration,
    ) -> Result<CertifiedReceipt, ClientError> {
        let certified = self
            .poll_within(budget, tx_hash, || async {
                match self.read_receipt_after(tx_hash, after, trusted).await {
                    Ok(Some(response)) => {
                        Ok(Poll::Ready(CertifiedReceipt::new(tx_hash, response)?))
                    }
                    Ok(None) => Ok(Poll::NotYet),
                    Err(ClientError::FinalityPending(_)) => Ok(Poll::NotYet),
                    Err(error) => Err(error),
                }
            })
            .await?;
        certified.accepted()
    }

    /// Wait as [`Self::wait_for_certified_receipt`] does for the request an
    /// executed `receipt` reports, as the sign-and-submit helpers return it.
    ///
    /// The helpers' receipt is the node's unproven answer; this returns the
    /// receipt its revision's certificate establishes.
    pub async fn certify(
        &self,
        receipt: &TransactionReceipt,
        trusted: &(impl FinalityTrust + Sync),
        budget: Duration,
    ) -> Result<CertifiedReceipt, ClientError> {
        self.wait_for_certified_receipt(
            receipt.transaction_hash,
            receipt.block_number.saturating_sub(1),
            trusted,
            budget,
        )
        .await
    }

    /// Sign and submit as the helpers do, then wait for the certified receipt
    /// within `budget`, which also bounds the submission.
    pub(crate) async fn send_native_certified(
        &self,
        signer: &BlsSigner,
        target: Address,
        calldata: Bytes,
        trusted: &(impl FinalityTrust + Sync),
        budget: Duration,
    ) -> Result<CertifiedReceipt, ClientError> {
        let started = tokio::time::Instant::now();
        let after = self.block_number().await?;
        let tx_hash = self.submit_native(signer, target, calldata).await?;
        self.wait_for_certified_receipt(
            tx_hash,
            after,
            trusted,
            budget.saturating_sub(started.elapsed()),
        )
        .await
    }

    /// Wait until the node reports a finalized height of at least `minimum`,
    /// within `budget`, and return that height.
    ///
    /// The height is the node's unproven word: use
    /// [`Self::wait_for_finalized_revision`] where the revision must be
    /// certified. A node that has not published a finalized revision yet
    /// (`finalized_height` is `None`), throttling and connection failures are
    /// waited out; [`ClientError::FinalizedHeightTimeout`] reports the last
    /// height seen once `budget` is spent.
    pub async fn wait_for_finalized_height(
        &self,
        minimum: u64,
        budget: Duration,
    ) -> Result<u64, ClientError> {
        let mut observed = None;
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, self.node_status()).await {
                Ok(Ok(status)) => {
                    observed = status.finalized_height.or(observed);
                    if let Some(height) = status.finalized_height
                        && height >= minimum
                    {
                        return Ok(height);
                    }
                }
                Ok(Err(error)) if error.is_throttled() || is_outage(&error) => {}
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
            if tokio::time::Instant::now() + POLL_INTERVAL >= deadline {
                return Err(ClientError::FinalizedHeightTimeout { minimum, observed });
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// Wait for a finalized revision at or above `minimum` (at least 1) and
    /// return it once its certificate verifies under `trusted`, within
    /// `budget`.
    ///
    /// Waits as [`Self::wait_for_finalized_height`] does, then while the
    /// revision's certificate is pending.
    pub async fn wait_for_finalized_revision(
        &self,
        minimum: u64,
        trusted: &(impl FinalityTrust + Sync),
        budget: Duration,
    ) -> Result<LightBlock, ClientError> {
        let started = tokio::time::Instant::now();
        let height = self
            .wait_for_finalized_height(minimum.max(1), budget)
            .await?;
        let deadline = started + budget;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(
                remaining,
                self.read_finalized_revision_with_trust(height, trusted),
            )
            .await
            {
                Ok(Err(ClientError::FinalityPending(_))) => {}
                Ok(Err(error)) if error.is_throttled() || is_outage(&error) => {}
                Ok(result) => return result,
                Err(_) => {}
            }
            if tokio::time::Instant::now() + POLL_INTERVAL >= deadline {
                return Err(ClientError::FinalizedHeightTimeout {
                    minimum,
                    observed: Some(height),
                });
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// Run `poll` until it is ready or `budget` is spent, waiting out
    /// throttling and outages and naming `tx_hash` in every failure.
    async fn poll_within<T, F, Fut>(
        &self,
        budget: Duration,
        tx_hash: B256,
        mut poll: F,
    ) -> Result<T, ClientError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<Poll<T>, ClientError>>,
    {
        let deadline = tokio::time::Instant::now() + budget;
        let mut attempts = 0;
        loop {
            attempts += 1;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, poll()).await {
                Ok(Ok(Poll::Ready(value))) => return Ok(value),
                Ok(Ok(Poll::NotYet)) | Err(_) => {}
                Ok(Err(error)) if error.is_throttled() || is_outage(&error) => {}
                Ok(Err(ClientError::HistoryPruned { floor, .. })) => {
                    return Err(ClientError::ReceiptPruned { tx_hash, floor });
                }
                Ok(Err(error)) => {
                    return Err(ClientError::ReceiptUnavailable {
                        tx_hash,
                        source: Box::new(error),
                    });
                }
            }
            if tokio::time::Instant::now() + POLL_INTERVAL >= deadline {
                return Err(ClientError::ReceiptTimeout { tx_hash, attempts });
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

#[cfg(test)]
#[path = "certified_tests.rs"]
mod tests;
