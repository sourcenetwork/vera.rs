//! Importing a backup's finalized history below its floor while it serves.

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use commonware_p2p::Provider;
use vera_domain::PublicKey;
use vera_jsonrpc::NodeState;

use crate::{FinalizedHistory, HistoryLimits, HistoryPeer, history::HistoryPruned};

/// First wait after a round in which no peer served the next record.
const RETRY: Duration = Duration::from_millis(500);
/// Longest wait between such rounds.
const RETRY_MAX: Duration = Duration::from_secs(30);

/// What the backfill reads, fetches with and reports to.
pub(crate) struct Backfill<P> {
    pub history: Arc<FinalizedHistory>,
    pub client: Arc<tokio::sync::Mutex<HistoryPeer>>,
    pub peers: P,
    pub local: PublicKey,
    pub limits: HistoryLimits,
    pub deadline: Duration,
    pub epoch_length: NonZeroU64,
    /// Revisions retention keeps below the head; `None` keeps all.
    pub retained: Option<u64>,
    pub status: NodeState,
    #[cfg(feature = "fault-injection")]
    pub crash_directory: std::path::PathBuf,
}

impl<P: Provider<PublicKey = PublicKey>> Backfill<P> {
    /// Stage records below the floor from the connected peers until the
    /// backfill ends. A failed fetch or store write is retried, also from
    /// other peers; only a refusal from every peer ends the backfill early.
    pub(crate) async fn run(mut self) {
        let mut updates = self.peers.subscribe().await;
        let mut peers = Vec::new();
        let mut preferred = 0;
        let mut wait = RETRY;
        loop {
            // A backup asks the active device; a device that took the
            // deployment over asks its backups, which are secondary peers.
            while let Ok(update) = updates.try_recv() {
                let tracked = update.all;
                peers = tracked
                    .primary
                    .into_iter()
                    .chain(tracked.secondary)
                    .filter(|peer| *peer != self.local)
                    .collect();
            }
            let lowest = self.lowest();
            let history = self.history.clone();
            let length = self.epoch_length;
            let next = blocking(move || history.backfill_next(lowest, length)).await;
            let height = match next {
                Ok(Some((height, _))) => height,
                Ok(None) => break,
                Err(error) => {
                    tracing::warn!(%error, "history backfill cannot read its cursor");
                    wait = self.pause(wait).await;
                    continue;
                }
            };
            self.status.set_backfilling(true);
            let mut refused = 0;
            let mut staged = false;
            for offset in 0..peers.len() {
                let index = (preferred + offset) % peers.len();
                let peer = &peers[index];
                let fetched = self
                    .client
                    .lock()
                    .await
                    .record_from(peer, height, self.limits, self.deadline)
                    .await;
                let (record, proof) = match fetched {
                    Ok(fetched) => fetched,
                    Err(error) => {
                        if error.downcast_ref::<HistoryPruned>().is_some() {
                            refused += 1;
                        } else {
                            tracing::debug!(%peer, height, %error, "history backfill fetch failed");
                        }
                        continue;
                    }
                };
                let (history, limits) = (self.history.clone(), self.limits);
                let stored =
                    blocking(move || history.backfill_record(&record, limits, &proof, length))
                        .await;
                match stored {
                    Ok(Some(floor)) => {
                        #[cfg(feature = "fault-injection")]
                        if self
                            .status
                            .status()
                            .history_floor
                            .is_some_and(|before| floor < before)
                        {
                            crate::crash::point(&self.crash_directory, "backfill-lowered");
                        }
                        self.status.set_history_floor(floor);
                        preferred = index;
                        staged = true;
                        break;
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::warn!(%peer, height, %error, "history backfill record refused");
                    }
                }
            }
            if staged {
                wait = RETRY;
            } else if refused > 0 && refused == peers.len() {
                let history = self.history.clone();
                if let Err(error) = blocking(move || history.finish_backfill()).await {
                    tracing::warn!(%error, "history backfill cannot end");
                    wait = self.pause(wait).await;
                    continue;
                }
                tracing::info!(height, "history backfill ends where its peers prune");
                break;
            } else {
                wait = self.pause(wait).await;
            }
        }
        if let Ok(floor) = self.history.floor_height() {
            self.status.set_history_floor(floor);
        }
        self.status.set_backfilling(false);
        tracing::info!("history backfill finished");
    }

    /// The lowest floor retention keeps at the current head.
    fn lowest(&self) -> u64 {
        let length = self.epoch_length.get();
        self.retained
            .and_then(|retained| self.history.head_height().checked_sub(retained))
            .map_or(0, |target| target - target % length)
    }

    async fn pause(&self, wait: Duration) -> Duration {
        tokio::time::sleep(wait).await;
        (wait * 2).min(RETRY_MAX)
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| anyhow::anyhow!("history backfill task: {error}"))?
}
