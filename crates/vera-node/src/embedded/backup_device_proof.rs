//! Recover a stopped backup's local device proof at a planned takeover cut.

use anyhow::{Context as _, ensure};
use vera_domain::{BlockId, FinalityTrust as _, TermChange};
use vera_permission::{HYBRID_TERM_EVIDENCE_RESPONSE_BYTES, HybridTermEvidence, RecordResponse};

use super::{DeviceRole, EmbeddedConfig, directory};
use crate::{
    FinalizedHistory,
    checkpoint_capture::CheckpointCapture,
    term::{TermRecord, device_id},
    validator_transport::read_cached_device_transport,
};

impl EmbeddedConfig {
    /// Install the local backup's public transport proof at its durable planned cut.
    ///
    /// Supply holder-only `HybridTermEvidence` captured at the cut while it
    /// was current. The configured device credentials, local history, pin and
    /// committee archive independently authenticate the proof. The ordinary
    /// startup and takeover paths remain responsible for the term and role.
    pub fn install_stopped_backup_device_transport_proof(
        &self,
        change: &TermChange,
        evidence: &[u8],
    ) -> anyhow::Result<()> {
        let DeviceRole::Backup(backup) = &self.role else {
            anyhow::bail!("a stopped device proof requires a backup configuration");
        };
        ensure!(
            self.deployment.is_none(),
            "a stopped backup proof requires a public deployment configuration"
        );
        ensure!(
            evidence.len() <= HYBRID_TERM_EVIDENCE_RESPONSE_BYTES,
            "holder evidence exceeds its byte limit"
        );

        let home = &self.data_dir;
        let storage = home.join("commonware");
        ensure!(storage.is_dir(), "backup consensus storage is missing");
        let _claim = directory::claim(home)?;
        let _storage = directory::claim_storage(&storage)?;
        let installed = crate::read_solo_public_genesis(home)?;
        let anchor = self
            .transport
            .device_anchor
            .context("missing protected backup admission")?;
        let switching = self
            .switching
            .as_ref()
            .context("missing backup switching identity")?;
        let local = switching.device_key.public_key();
        let seed = self
            .transport
            .device
            .as_ref()
            .context("missing protected backup transport key")?;
        ensure!(
            installed.record == backup.record
                && installed.genesis_id == anchor.genesis_id
                && change.genesis_id.0 == anchor.genesis_id
                && change.holder.0 == anchor.device
                && change.holder == device_id(&local)
                && backup
                    .transport_key
                    .as_ref()
                    .is_none_or(|key| key.public_key() == local)
                && change.cut.height >= anchor.minimum_height,
            "the cut or holder differs from the installed backup admission"
        );
        let (_, identity) =
            crate::solo::verify_solo_backup(home, &self.genesis, &installed.record)?;
        let (height, block) =
            FinalizedHistory::stored_head(&home.join("history"), &change.genesis_id)?;
        ensure!(
            (height, block.0) == (change.cut.height, change.cut.block),
            "the proposed cut differs from the backup's exact durable head"
        );

        let journal = TermRecord::load(home)?;
        ensure!(
            journal.followed
                && !journal.resync
                && journal.common.is_none()
                && journal.taking_over.is_none()
                && journal
                    .change()
                    .is_none_or(|prior| prior.holder.0 != anchor.device),
            "the journal does not name a settled backup"
        );
        if let Some(refusal) = journal.contradicts(change) {
            return Err(refusal.into());
        }

        ensure!(
            home.join("committee-evidence").is_dir(),
            "backup committee archive is missing"
        );
        let capture = CheckpointCapture::load(
            home,
            BlockId(change.genesis_id),
            installed.blocks_per_epoch,
            installed.consensus_key,
            self.finality_pin.clone(),
        )?
        .context("a stopped backup proof requires an installed ML-DSA activation pin")?;
        let (trust, _) = capture.planned_transition(change.cut, &identity)?;
        let evidence: HybridTermEvidence = serde_json::from_slice(evidence)?;
        let credential = evidence
            .verify_credentials(change, &change.genesis_id, &[change.holder], &trust)?
            .pop()
            .context("holder proof is missing its certified credential")?;
        let predecessor = trust.finalized_block(&evidence.revision)?;
        ensure!(
            predecessor.term.checked_add(1) == Some(change.term)
                && journal
                    .change()
                    .is_none_or(|prior| prior.term <= predecessor.term)
                && credential.admission == anchor.admission
                && credential.public_key == seed.public_key(),
            "the proof differs from the certified predecessor or protected device binding"
        );

        let path = home.join("device-transport-proof.json");
        if let Some(cached) = read_cached_device_transport(home)? {
            ensure!(
                cached.height() <= height,
                "the device proof cache is ahead of the cut"
            );
            if cached.height() == height {
                let binding = cached.verify(&anchor.genesis_id, &anchor.device, height, &trust)?;
                ensure!(
                    binding.as_ref() == Some(&credential)
                        && trust.finalized_block(cached.revision())?.id() == block,
                    "the device proof cache conflicts with the certified cut"
                );
                vera_cli::sync_parent(&path)?;
                return Ok(());
            }
        }
        let proof = RecordResponse {
            revision: evidence.revision,
            record: evidence
                .credentials
                .into_iter()
                .next()
                .expect("one verified holder proof"),
        };
        vera_cli::write_durable(&path, &serde_json::to_vec(&proof)?)?;
        Ok(())
    }
}
