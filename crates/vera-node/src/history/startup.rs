use std::{sync::Arc, time::Duration};

use super::*;
use vera_domain::{ConsensusPublicKey, PublicKey};

pub(crate) struct SnapshotHistory {
    pub history: Arc<FinalizedHistory>,
    pub genesis: Block,
    pub index: Arc<BlockIndex>,
    pub epochs: Arc<LightBlockIndex>,
    pub trusted: ConsensusPublicKey,
    pub lookup: FinalizationLookup,
    pub limits: HistoryLimits,
    pub deadline: Duration,
    /// Whether an empty store imports only the selected revision's epoch
    /// before it publishes, and backfills the older history afterwards.
    pub defer: bool,
    /// Allow background history import when a certified rejoin has a pruned gap.
    pub defer_pruned_rejoin: bool,
    /// Supplies the ML-DSA committees of epochs the verified schedule has not reached.
    pub committees: Option<crate::checkpoint_capture::CommitteeSource>,
    #[cfg(feature = "fault-injection")]
    pub crash_marker: std::path::PathBuf,
}

impl SnapshotHistory {
    async fn cannot_extend_prefix(
        &self,
        client: &mut HistoryPeer,
        peers: &[PublicKey],
        next: u64,
    ) -> bool {
        if peers.is_empty() {
            return false;
        }
        for peer in peers {
            match client
                .record_from(peer, next, self.limits, self.deadline)
                .await
            {
                Err(error) if error.downcast_ref::<HistoryPruned>().is_some() => {}
                _ => return false,
            }
        }
        true
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) async fn home_snapshot_signer(
        &self,
        client: &mut HistoryPeer,
        peers: &[PublicKey],
        selected: &Block,
        capture: &crate::checkpoint_capture::CheckpointCapture,
    ) -> Result<vera_domain::HomeSigner> {
        let mut result = Err(anyhow::anyhow!("no history peers available"));
        for peer in peers {
            result = async {
                let proof = client
                    .proof_from(peer, selected.height, self.deadline)
                    .await?;
                if let Some(committees) = &self.committees {
                    let certified_height = selected
                        .height
                        .saturating_add(proof.descendants.len() as u64);
                    committees
                        .cover(certified_height / self.epochs.epoch_length().get())
                        .await?;
                }
                let (block, signer) = capture.home_finality(&proof)?;
                ensure!(block == *selected, "snapshot history selection mismatch");
                Ok(signer)
            }
            .await;
            if result.is_ok() {
                break;
            }
        }
        result
    }

    pub(crate) async fn recover(
        &self,
        client: &mut HistoryPeer,
        peers: &[PublicKey],
        selected: &Block,
    ) -> Result<()> {
        if self.history.import_anchor()?.is_some() || self.history.head.lock().0 < selected.height {
            // The snapshot may be certified in an epoch past the committees this node
            // verified. A snapshot of an epoch's last block is not executed here, so the
            // next epoch's committee does not come from its own boundary either.
            if let Some(committees) = &self.committees {
                let next = (selected.height + 1) / self.epochs.epoch_length().get();
                committees
                    .cover(next.max(selected.context.round.epoch().get()))
                    .await?;
            }
            let length = self.epochs.epoch_length();
            let head = self.history.head_height();
            let epoch_start = selected.height - selected.height % length.get();
            let can_defer = epoch_start > 1 && head < epoch_start - 1;
            // A disconnected prefix cannot be completed. Publish the anchor
            // with its epoch and fill in earlier available history in the background.
            let deferred_floor = if can_defer
                && ((self.defer && head == 0)
                    || (self.defer_pruned_rejoin
                        && self.cannot_extend_prefix(client, peers, head + 1).await))
            {
                Some(epoch_start)
            } else {
                None
            };
            let trust_id = self.history.history_trust_id(&self.trusted);
            let mut selection = Err(anyhow::anyhow!("no history peers available"));
            let mut preferred = 0;
            for (index, peer) in peers.iter().enumerate() {
                selection = async {
                    let proof = client
                        .proof_from(peer, selected.height, self.deadline)
                        .await?;
                    ensure!(
                        self.history.verify_history_finality(&proof, &trust_id)? == *selected,
                        "snapshot history selection mismatch"
                    );
                    self.history.begin_import(&proof, &self.trusted)
                }
                .await;
                if selection.is_ok() {
                    preferred = index;
                    break;
                }
                tracing::warn!(%peer, error = %selection.as_ref().unwrap_err(), "history selection failed");
            }
            selection?;
            while let Some((height, _)) = self.history.import_next()? {
                if deferred_floor.is_some_and(|floor| height + 1 < floor) {
                    let floor = self.history.defer_import_at_floor(length)?;
                    tracing::info!(
                        floor,
                        "history below the floor is imported in the background"
                    );
                    break;
                }
                let mut imported = Err(anyhow::anyhow!("no history peers available"));
                let mut pruned = None;
                for offset in 0..peers.len() {
                    let index = (preferred + offset) % peers.len();
                    let peer = &peers[index];
                    imported = client
                        .import_next_from(peer.clone(), &self.history, self.limits, self.deadline)
                        .await;
                    if imported.is_ok() {
                        preferred = index;
                        break;
                    }
                    let error = imported.as_ref().unwrap_err();
                    pruned = pruned.or(error.downcast_ref::<HistoryPruned>().copied());
                    tracing::warn!(%peer, height, %error, "history transfer failed");
                }
                // No peer retains the next record: the import ends at a floor
                // of this store's own, or fails when that floor would be too high.
                if let (Err(_), Some(pruned)) = (&imported, pruned) {
                    let floor = self
                        .history
                        .finish_import_at_floor(length)
                        .with_context(|| {
                            format!("history peers retain history only from {}", pruned.floor)
                        })
                        .with_context(|| format!("import history at {height}"))?;
                    tracing::info!(floor, height, "history import finished at a floor");
                    break;
                }
                ensure!(
                    imported.with_context(|| format!("import history at {height}"))?
                        == Some(height),
                    "history import cursor changed"
                );
                tracing::debug!(height, "staged snapshot history");
                #[cfg(feature = "fault-injection")]
                if self.crash_marker.is_file() {
                    std::fs::remove_file(&self.crash_marker)?;
                    std::fs::File::open(
                        self.crash_marker
                            .parent()
                            .context("snapshot crash directory missing")?,
                    )?
                    .sync_all()?;
                    std::process::abort();
                }
            }
        }
        self.history
            .recover(
                &self.genesis,
                selected,
                &self.index,
                &self.epochs,
                &self.lookup,
            )
            .await?;
        tracing::info!(height = selected.height, "snapshot history recovered");
        Ok(())
    }
}
