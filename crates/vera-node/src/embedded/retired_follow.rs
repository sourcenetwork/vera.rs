//! Authenticate a replacement before reopening an outgoing voter as a backup.

use std::{num::NonZeroU64, path::Path, sync::Arc, time::SystemTime};

use vera_client::{
    HybridRpcEndpoint, VeraClient,
    administration::{Mldsa65EvidenceStore, Mldsa65LiveFinality},
    hybrid_rpc_url,
};

use super::{EmbedError, EmbeddedConfig, EmbeddedNode, directory};
use crate::{
    DeviceTransportAnchor, DiscardedSubmission, HybridTermAuthorization, TermRefusal,
    checkpoint_capture::CheckpointCapture,
    term::{Authorization, TermRecord, device_id},
    voter_retirement::VoterRetirement,
};

impl EmbeddedNode {
    /// Follow the nominated replacement from a completed planned retirement.
    ///
    /// The existing configuration must retain this device's own hybrid transport
    /// seed and name the replacement's consensus listener. The holder must already
    /// serve finalized state under the successor committee. The fresh signed RPC
    /// route, term certificate, exact cut and current device admissions are verified
    /// before this method changes the durable role. Once the journal is written,
    /// [`Self::accepted_term_change`] reports it even if backup startup fails.
    pub async fn follow_retired_hybrid_routed(
        &mut self,
        authorization: HybridTermAuthorization,
        endpoint: HybridRpcEndpoint,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        if self.interrupted {
            return Err(EmbedError::Interrupted);
        }
        let retirement = self.retirement_watch().current().ok_or_else(|| {
            TermRefusal::Policy("the incumbent has not completed a planned retirement".into())
        })?;
        let change = authorization.certificate.change;
        if change.genesis_id != self.genesis_id || change.cut != retirement.cut {
            return Err(TermRefusal::Policy(
                "retired follow does not name the exact deployment and cut".into(),
            )
            .into());
        }
        let term_floor = self.term().max(retirement.term);
        if change.term <= term_floor {
            return Err(TermRefusal::Stale {
                offered: change.term,
                held: term_floor,
            }
            .into());
        }
        let route = authorization.rpc.as_ref().ok_or_else(|| {
            TermRefusal::Policy("retired follow requires a signed RPC route".into())
        })?;
        let holder = self.followed(&change)?;
        let mut config = self.node.config.following(&holder.key)?;
        let seed = config.transport.device.as_ref().ok_or_else(|| {
            TermRefusal::Policy(
                "retired follow requires the incumbent's device transport seed".into(),
            )
        })?;
        let expected_key = seed.public_key();
        let own_device = config
            .switching
            .as_ref()
            .map(|switching| device_id(&switching.device_key.public_key()))
            .ok_or(TermRefusal::NotConfigured)?;

        // Reap the completed thread so this call owns the same directory claim
        // that protects normal starts and their rewinds.
        match self.node.thread.halt().await {
            Ok(()) => {}
            Err(EmbedError::Term(refusal))
                if matches!(refusal,
                TermRefusal::PlannedVoterRetirement { term, cut, epoch }
                    if term == retirement.term && cut == retirement.cut && epoch == retirement.successor_epoch) =>
                {}
            Err(error) => return Err(error),
        }
        let home = &self.node.data_dir;
        let claim = directory::claim(home)?;
        let storage = home.join("commonware");
        if storage.is_dir() {
            directory::refuse_held(&storage)?;
        }
        let epoch_length = NonZeroU64::new(self.node.genesis.blocks_per_epoch)
            .ok_or(EmbedError::Config("epoch length must be nonzero"))?;
        let (intent, schedule) = CheckpointCapture::load(
            home,
            vera_domain::BlockId(self.genesis_id),
            epoch_length,
            self.node.consensus_key,
            config.finality_pin.clone(),
        )
        .map_err(refused)?
        .ok_or_else(|| {
            TermRefusal::Policy("retired follow requires a pinned ML-DSA schedule".into())
        })?
        .retired_follow_trust(retirement, &self.node.identity, config.history_memory)
        .map_err(refused)?;
        if intent.from.0 != own_device || intent.to.0 != change.holder {
            return Err(TermRefusal::Policy(
                "retired follow names a different incumbent or nominated destination".into(),
            )
            .into());
        }
        let holder_key = authorization
            .evidence
            .verify_holder(&authorization.certificate, &self.genesis_id, &schedule)
            .map_err(refused)?;
        if holder_key.admission != intent.to.1 {
            return Err(TermRefusal::Policy(
                "the holder has a different certified admission".into(),
            )
            .into());
        }
        let address = authorization
            .verified_recovery_rpc(&self.genesis_id, &schedule)?
            .ok_or_else(|| {
                TermRefusal::Policy("retired follow requires a certified RPC address".into())
            })?;
        let url = hybrid_rpc_url(endpoint.url(), address).map_err(refused)?;
        let client = Arc::new(VeraClient::new_direct(url.as_str()).map_err(refused)?);
        let live = Mldsa65LiveFinality::new(
            schedule,
            client.clone(),
            Mldsa65EvidenceStore::new(home.join("committee-evidence")),
        );
        let mut record = follow_record(home, &change)?;
        endpoint
            .claim_for(&change, &route.challenge)
            .map_err(refused)?;

        let minimum = retirement
            .cut
            .height
            .checked_add(1)
            .ok_or_else(|| TermRefusal::Policy("retirement height overflow".into()))?;
        let transport_proof = tokio::time::timeout(config.catch_up_timeout, async {
            // The advertised epoch is only a bounded fetch hint. The committee
            // chain and all returned state still have to verify locally.
            let advertised_epoch = client
                .node_status()
                .await?
                .finalized_epoch
                .ok_or_else(|| anyhow::anyhow!("replacement RPC has not finalized"))?;
            anyhow::ensure!(
                live.refresh_through(advertised_epoch).await?,
                "replacement finality is beyond the verified schedule",
            );
            let (proof, binding) = client
                .read_device_transport_evidence(&self.genesis_id.0, &own_device.0, minimum, &live)
                .await?;
            let binding = binding
                .ok_or_else(|| anyhow::anyhow!("incumbent has no current certified device key"))?;
            anyhow::ensure!(
                binding.admission == intent.from.1 && binding.public_key == expected_key,
                "incumbent device key does not match the current certified binding",
            );
            let current = client
                .read_devices_with_trust(proof.height(), &live)
                .await?;
            anyhow::ensure!(
                current.term == change.term,
                "replacement is serving a different finalized term"
            );
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            anyhow::ensure!(
                now.saturating_sub(current.timestamp) <= crate::Switching::FRESHNESS.as_secs(),
                "replacement finalized device state is stale",
            );
            for (device, admission) in [intent.from, intent.to] {
                anyhow::ensure!(
                    current.devices.get(&device.0).is_some_and(
                        |entry| entry.removed.is_none() && entry.admission == admission
                    ),
                    "retired follow device admission is no longer current"
                );
            }
            Ok::<_, anyhow::Error>(proof)
        })
        .await
        .map_err(refused)?
        .map_err(refused)?;

        config.transport.proof_rpc = Some(url.to_string());
        config.transport.device_anchor = Some(DeviceTransportAnchor {
            genesis_id: self.genesis_id.0,
            device: own_device.0,
            admission: intent.from.1,
            minimum_height: transport_proof.height(),
        });

        let accepted = Authorization::Hybrid(Box::new(authorization));
        record.approved = record.approved_above(change.term);
        record.certificate = Some(accepted);
        record.handed_over = None;
        record.taking_over = None;
        record.common = None;
        vera_cli::write_durable(
            home.join("device-transport-proof.json"),
            &serde_json::to_vec(&transport_proof).map_err(refused)?,
        )
        .map_err(refused)?;
        if let Err(error) = record.store(home) {
            // A directory sync failure can arrive after the rename. If the
            // new record is visible, keep the host headed toward backup.
            if TermRecord::load(home).is_ok_and(|found| found == record) {
                self.committed_retired_follow = Some(change);
                self.interrupted = true;
            }
            return Err(error.into());
        }
        // No suspension point after the durable write and before publishing
        // the accepted change to the host's switch settlement.
        self.committed_retired_follow = Some(change);
        drop(claim);
        self.restart_routed(config, Some(endpoint)).await?;
        self.committed_retired_follow = None;
        self.discarded()
    }
}

/// Refresh the configured admission from the durable planned Follow before
/// launch may mark the role or rewind its stores.
pub(super) fn verify_retired_backup(
    config: &mut EmbeddedConfig,
    genesis: &vera_genesis::VeraGenesis,
    historical_key: vera_domain::ConsensusPublicKey,
    source: &vera_domain::PublicKey,
) -> Result<(), EmbedError> {
    let Some(intent) = VoterRetirement::load(&config.data_dir).map_err(refused)? else {
        return Ok(());
    };
    let Some(block) = intent.boundary else {
        return Ok(());
    };
    let genesis_id =
        crate::native_genesis::stored_id(&config.data_dir, genesis).map_err(refused)?;
    if intent.genesis != genesis_id || intent.from.0 != device_id(source) {
        return Err(TermRefusal::Policy(
            "retired backup does not match the recorded deployment and device".into(),
        )
        .into());
    }
    let epoch_length = NonZeroU64::new(genesis.blocks_per_epoch)
        .ok_or(EmbedError::Config("epoch length must be nonzero"))?;
    let height = intent
        .epoch
        .checked_mul(epoch_length.get())
        .and_then(|height| height.checked_sub(1))
        .ok_or_else(|| TermRefusal::Policy("invalid retired follow boundary height".into()))?;
    let record = TermRecord::load(&config.data_dir)?;
    if record.common.is_some_and(|common| {
        common.height < height || (common.height == height && common.block != block)
    }) {
        return Err(TermRefusal::Policy(
            "retired follow cannot rewind the certified boundary".into(),
        )
        .into());
    }
    let Some(Authorization::Hybrid(authorization)) = &record.certificate else {
        return Err(TermRefusal::Policy(
            "retired backup requires its durable hybrid Follow".into(),
        )
        .into());
    };
    let change = authorization.certificate.change;
    let cut = vera_domain::TermCut { height, block };
    let first_follow = change.cut == cut;
    if change.genesis_id != genesis_id
        || change.term <= intent.term
        || (!first_follow && change.cut.height <= height)
        || (first_follow && change.holder != intent.to.0)
    {
        return Err(TermRefusal::Policy(
            "stored Follow does not match the retired deployment or certified cut".into(),
        )
        .into());
    }
    let capture = CheckpointCapture::load(
        &config.data_dir,
        vera_domain::BlockId(genesis_id),
        epoch_length,
        historical_key,
        config.finality_pin.clone(),
    )
    .map_err(refused)?
    .ok_or_else(|| TermRefusal::Policy("retired backup requires pinned ML-DSA finality".into()))?;
    let mut schedule = capture
        .retired_follow_schedule(&intent, cut)
        .map_err(refused)?;
    if !first_follow {
        // Authenticate later role journals before their cut can affect local history.
        schedule = capture
            .stored_follow_schedule(change.cut.height)
            .map_err(refused)?;
    }
    let holder = authorization
        .evidence
        .verify_holder(&authorization.certificate, &genesis_id, &schedule)
        .map_err(refused)?;
    if (first_follow && holder.admission != intent.to.1)
        || authorization
            .verified_recovery_rpc(&genesis_id, &schedule)?
            .is_none()
    {
        return Err(TermRefusal::Policy(
            "stored Follow lacks the designated holder's certified route".into(),
        )
        .into());
    }
    if config.transport.device.is_none() {
        return Err(TermRefusal::Policy(
            "retired backup requires its protected device transport seed".into(),
        )
        .into());
    }
    let minimum_height = height
        .checked_add(1)
        .ok_or_else(|| TermRefusal::Policy("invalid retired follow admission floor".into()))?;
    let mut anchor = config
        .transport
        .device_anchor
        .unwrap_or(DeviceTransportAnchor {
            genesis_id: genesis_id.0,
            device: intent.from.0.0,
            admission: intent.from.1,
            minimum_height,
        });
    if (anchor.genesis_id, anchor.device, anchor.admission)
        != (genesis_id.0, intent.from.0.0, intent.from.1)
    {
        return Err(TermRefusal::Policy(
            "retired backup configuration changes its admitted identity".into(),
        )
        .into());
    }
    anchor.minimum_height = anchor.minimum_height.max(minimum_height);
    config.transport.device_anchor = Some(anchor);
    Ok(())
}

fn follow_record(home: &Path, change: &vera_domain::TermChange) -> Result<TermRecord, TermRefusal> {
    let record = TermRecord::load(home)?;
    if let Some(refusal) = record.contradicts(change) {
        return Err(refusal);
    }
    if let Some(prior) = record.deciding().map(Authorization::change)
        && (prior.term > change.term || (prior.term == change.term && prior != change))
    {
        return Err(TermRefusal::Stale {
            offered: change.term,
            held: prior.term,
        });
    }
    if record.resync {
        return Err(TermRefusal::Policy(
            "retired history is marked for replacement".into(),
        ));
    }
    Ok(record)
}

fn refused(error: impl std::fmt::Display) -> TermRefusal {
    TermRefusal::Policy(format!("retired follow verification failed: {error:#}"))
}
