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
    #[cfg(feature = "fault-injection")]
    pub crash_marker: std::path::PathBuf,
}

impl SnapshotHistory {
    pub(crate) async fn recover(
        &self,
        client: &mut HistoryPeer,
        peers: &[PublicKey],
        selected: &Block,
    ) -> Result<()> {
        if self.history.import_anchor()?.is_some() || self.history.head.lock().0 < selected.height {
            let length = self.epochs.epoch_length();
            // The anchor's epoch and the block before it carry what recovery
            // at the anchor reads; an empty store takes them and no more.
            let deferred_floor = (self.defer && self.history.head_height() == 0)
                .then(|| selected.height - selected.height % length.get())
                .filter(|floor| *floor > 1);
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
