//! Select a cold active role from an authenticated, accepted planned takeover.

use commonware_consensus::types::Epoch;
use vera_domain::{BlockId, FinalityTrust, TermChange};
use vera_indexer::LightBlockIndex;

use super::{DeviceRole, EmbedError, EmbeddedConfig, directory};
use crate::{
    FinalizedHistory, SoloKeys, TermRefusal,
    checkpoint_capture::CheckpointCapture,
    term::{Authorization, TermRecord, device_id},
    validator_transport::{verify_planned_promotion, verify_recovered_promotion_transport},
};

impl EmbeddedConfig {
    /// Whether the term journal names this recorded backup as its holder.
    ///
    /// This unauthenticated hint selects whether to open protected credentials.
    /// It does not authorize an active role. Call [`Self::recover_promoted_active`]
    /// to authenticate a prospective takeover.
    pub fn has_promoted_active_intent(&self) -> Result<bool, EmbedError> {
        if !matches!(self.role, DeviceRole::Backup(_)) {
            return Err(EmbedError::Config(
                "promotion recovery requires a backup configuration",
            ));
        }
        let Some(anchor) = self.transport.device_anchor else {
            return Ok(false);
        };
        Ok(TermRecord::load(&self.data_dir)?
            .deciding()
            .is_some_and(|decision| decision.change().holder.0 == anchor.device))
    }

    /// Reopen an admitted backup in the active role it already durably accepted.
    ///
    /// Returns `None` when its journal does not name this device as holder.
    /// A local-holder authorization must be a verified hybrid takeover at a
    /// certified planned boundary. The installed history and the applicable
    /// voter and transport keys must support the active role. The backup's
    /// former RPC endpoint is not used.
    pub fn recover_promoted_active(
        &self,
        keys: Option<SoloKeys>,
    ) -> Result<Option<Self>, EmbedError> {
        if !self.has_promoted_active_intent()? {
            return Ok(None);
        }
        let DeviceRole::Backup(backup) = &self.role else {
            return Err(EmbedError::Config(
                "promotion recovery requires a backup configuration",
            ));
        };
        let home = &self.data_dir;
        let _claim = directory::claim(home)?;
        let storage = home.join("commonware");
        if storage.is_dir() {
            directory::refuse_held(&storage)?;
        }

        let anchor = self
            .transport
            .device_anchor
            .ok_or_else(|| refused("missing protected backup admission"))?;
        let record = TermRecord::load(home)?;
        let authorization = record
            .deciding()
            .filter(|decision| decision.change().holder.0 == anchor.device)
            .ok_or_else(|| refused("the local-holder journal changed before recovery"))?;
        let Authorization::Hybrid(authorization) = authorization else {
            return Err(refused("the local holder has no hybrid takeover").into());
        };
        let change = authorization.certificate.change;
        let pending = record.taking_over.is_some();
        if record.resync
            || record.common.is_some()
            || (!pending && record.followed)
            || (pending
                && record
                    .change()
                    .is_some_and(|prior| prior.term >= change.term))
        {
            return Err(refused("the journal does not support an accepted active role").into());
        }

        let switching = self.switching.as_ref().ok_or(TermRefusal::NotConfigured)?;
        let device = device_id(&switching.device_key.public_key());
        let device_seed = self
            .transport
            .device
            .as_ref()
            .ok_or_else(|| refused("missing protected backup transport key"))?;
        let installed = crate::read_solo_public_genesis(home)?;
        if backup.record != installed.record
            || anchor.genesis_id != installed.genesis_id
            || device.0 != anchor.device
            || change.genesis_id.0 != installed.genesis_id
            || anchor.minimum_height > change.cut.height
        {
            return Err(refused(
                "the accepted takeover differs from the installed genesis or device",
            )
            .into());
        }
        let (genesis, identity) =
            crate::solo::verify_solo_backup(home, &self.genesis, &installed.record)?;
        let keys = keys.ok_or_else(|| refused("protected validator credentials are missing"))?;
        crate::solo::verify_solo_custody(&installed.record, &keys)?;

        let epoch_length = installed.blocks_per_epoch;
        let capture = CheckpointCapture::load(
            home,
            BlockId(change.genesis_id),
            epoch_length,
            installed.consensus_key,
            self.finality_pin.clone(),
        )
        .map_err(refused)?
        .ok_or_else(|| refused("the installed deployment has no ML-DSA activation pin"))?;
        let (cut_trust, successor_epoch) = capture
            .planned_transition(change.cut, &identity)
            .map_err(refused)?;
        let credential = authorization
            .evidence
            .verify_holder(&authorization.certificate, &change.genesis_id, &cut_trust)
            .map_err(refused)?;
        authorization.verified_recovery_rpc(&change.genesis_id, &cut_trust)?;
        if credential.admission != anchor.admission
            || credential.public_key != device_seed.public_key()
        {
            return Err(
                refused("the accepted holder differs from the protected device binding").into(),
            );
        }

        let history = FinalizedHistory::open_stored(
            &home.join("history"),
            &change.genesis_id,
            Some(self.history_memory),
        )
        .map_err(refused)?;
        let height = history.head_height();
        let head = history
            .stored_block(height)
            .map_err(refused)?
            .ok_or_else(|| refused("missing local finalized head"))?;
        let validator_transport = genesis
            .validator_transport_keys()
            .map_err(refused)?
            .and_then(|mut directory| directory.remove(&identity));
        let transport_seed = self.transport.validator.as_ref();
        let transport_anchor = (BlockId(change.genesis_id), epoch_length);
        if pending || height == change.cut.height {
            if height != change.cut.height || head.id().0 != change.cut.block {
                return Err(refused(
                    "the pending takeover must restart at its exact certified cut",
                )
                .into());
            }
            CheckpointCapture::verify_voter_ready(home, &cut_trust, successor_epoch, &identity)
                .map_err(refused)?;
            verify_planned_promotion(
                home,
                transport_anchor,
                change.cut,
                &identity,
                validator_transport.as_ref(),
                transport_seed,
                &cut_trust,
            )
            .map_err(refused)?;
        } else {
            let next_height = height
                .checked_add(1)
                .ok_or_else(|| refused("history height overflow"))?;
            let current = Epoch::new(next_height / epoch_length.get());
            let trust = capture
                .stored_follow_schedule(next_height)
                .map_err(refused)?;
            verify_settled_head(&history, &head, &change, epoch_length, &trust)?;
            CheckpointCapture::verify_voter_ready(home, &trust, current, &identity)
                .map_err(refused)?;
            verify_recovered_promotion_transport(
                home,
                transport_anchor,
                current.get(),
                &identity,
                validator_transport.as_ref(),
                transport_seed,
                &trust,
            )
            .map_err(refused)?;
        }
        let mut active = self.activated(keys)?;
        super::refuse_role(&active)?;
        if let Some(pin) = &mut active.finality_pin {
            pin.archive = None;
        }
        active.transport.proof_rpc = None;
        Ok(Some(active))
    }
}

fn verify_settled_head(
    history: &FinalizedHistory,
    head: &vera_domain::Block,
    change: &TermChange,
    epoch_length: std::num::NonZeroU64,
    trust: &vera_domain::Mldsa65TransitionTrust,
) -> Result<(), EmbedError> {
    if head.height <= change.cut.height || head.term != change.term {
        return Err(refused("the local head does not belong to the accepted active term").into());
    }
    let epochs =
        LightBlockIndex::new(epoch_length).with_mldsa65_activation(Some(trust.activation_epoch()));
    let evidence = history.light_block(head.height, &epochs).map_err(refused)?;
    let certified = trust.finalized_block(&evidence).map_err(refused)?;
    let ancestry = history
        .ancestry_proof(change.cut.height, head.height)
        .map_err(refused)?;
    if certified != *head
        || !certified.has_ancestor(change.cut.height, &BlockId(change.cut.block), &ancestry)
    {
        return Err(
            refused("the certified local head does not descend from the accepted cut").into(),
        );
    }
    Ok(())
}

fn refused(error: impl std::fmt::Display) -> TermRefusal {
    TermRefusal::Policy(format!("promoted active recovery failed: {error:#}"))
}
