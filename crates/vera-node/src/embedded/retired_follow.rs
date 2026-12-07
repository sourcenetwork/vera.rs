//! Authenticate a replacement before reopening an outgoing voter as a backup.

use std::{
    net::SocketAddr,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use vera_domain::{HybridDeviceApproval, TermChange, TermCut};
use vera_permission::HybridTermEvidence;
use zeroize::Zeroizing;

use vera_client::{
    HybridRpcEndpoint, VeraClient,
    administration::{Mldsa65EvidenceStore, Mldsa65LiveFinality},
    hybrid_rpc_url,
};

use super::{
    Backup, DeviceRole, EmbedError, EmbeddedConfig, EmbeddedNode, PlannedVoterRetirement, directory,
};
use crate::{
    DeviceKey, DeviceTransportAnchor, DiscardedSubmission, HistoryMemory, HybridTermAuthorization,
    Mldsa65ActivationPin, SoloGenesis, TermRefusal, TransportSeed,
    checkpoint_capture::CheckpointCapture,
    term::{Authorization, TermRecord, device_id},
    voter_retirement::VoterRetirement,
};

impl EmbeddedConfig {
    /// Recover an explicitly enrolled incumbent as the backup selected by its durable Follow.
    ///
    /// Supply the incumbent's protected switching identity and device transport seed, and the
    /// account's configured consensus peers. The installed genesis, retirement boundary, both
    /// signatures on the holder's route, and the local transport admission are verified before
    /// returning a backup with no validator material. Its transport contains the authenticated
    /// replacement RPC URL, using the scheme and path supplied by the existing proof endpoint.
    ///
    /// Returns `None` when the incumbent has no completed retirement. A completed retirement
    /// without a valid Follow is an error. Starting the returned configuration verifies the
    /// durable evidence again before changing the role or rewinding.
    pub fn recover_retired_backup(&self) -> Result<Option<Self>, EmbedError> {
        if !matches!(self.role, DeviceRole::Active) {
            return Err(EmbedError::Config(
                "retired backup recovery requires the incumbent's active configuration",
            ));
        }
        if completed_retirement(&self.data_dir)?.is_none() {
            return Ok(None);
        }
        let _claim = claim_retired_directory(&self.data_dir)?;
        let intent = completed_retirement(&self.data_dir)?
            .ok_or_else(|| refused("completed retirement disappeared before recovery"))?;
        let switching = self.switching.as_ref().ok_or(TermRefusal::NotConfigured)?;
        let installed = crate::read_solo_public_genesis(&self.data_dir)?;
        crate::solo::verify_solo_backup(&self.data_dir, &self.genesis, &installed.record)?;
        let mut config = self.clone();
        let authority = authenticate_retired_backup(
            &mut config,
            &intent,
            installed.genesis_id.into(),
            installed.blocks_per_epoch,
            installed.consensus_key,
            &switching.device_key.public_key(),
        )?;
        let active = switching
            .devices
            .iter()
            .find(|device| device_id(&device.key) == authority.holder)
            .ok_or_else(|| refused("the certified holder has no configured consensus address"))?
            .address;
        let base = self
            .transport
            .proof_rpc
            .as_deref()
            .unwrap_or("http://127.0.0.1");
        let url = hybrid_rpc_url(base.parse().map_err(refused)?, authority.rpc).map_err(refused)?;
        config.transport.proof_rpc = Some(url.to_string());
        config.transport.validator = None;
        config.deployment = None;
        config.role = DeviceRole::Backup(Box::new(Backup {
            record: installed.record,
            active,
            transport_key: Some(switching.device_key.clone()),
        }));
        Ok(Some(config))
    }

    /// Approve the nominated successor after the incumbent process has exited.
    ///
    /// Use the stopped incumbent's public genesis configuration, pinned finality and protected
    /// device credentials. Omit validator material. This method acquires the node directory
    /// claim, verifies the durably certified retirement, and records the approval before signing.
    /// It opens no validator, network listener or worker.
    pub fn approve_stopped_retired_hybrid_term(
        &self,
        change: &TermChange,
        evidence: HybridTermEvidence,
    ) -> Result<HybridDeviceApproval, EmbedError> {
        if !matches!(self.role, DeviceRole::Active)
            || self.deployment.is_some()
            || self.transport.validator.is_some()
        {
            return Err(EmbedError::Config(
                "stopped retirement approval takes the incumbent's public configuration without validator material",
            ));
        }
        RetiredApproval::from_config(self)?.sign(None, change, &evidence)
    }
}

impl EmbeddedNode {
    /// Approve only the immediate successor named in this device's completed planned retirement.
    ///
    /// The device keys and both admissions must match credentials proved at the exact
    /// retirement cut. The term approval is made durable before either signature is
    /// returned. Repeating the same approval does not change which term this device signed.
    pub async fn approve_retired_hybrid_term(
        &mut self,
        change: &TermChange,
        evidence: HybridTermEvidence,
    ) -> Result<HybridDeviceApproval, EmbedError> {
        if self.interrupted {
            return Err(EmbedError::Interrupted);
        }
        let retirement = self.retirement_watch().current().ok_or_else(|| {
            approval_refused("the incumbent has not completed a planned retirement")
        })?;
        check_approval_change(retirement, self.genesis_id, change)?;
        self.reap_retirement(retirement).await?;

        let approval = RetiredApproval::from_config(&self.node.config)?;
        let change = *change;
        tokio::task::spawn_blocking(move || approval.sign(Some(retirement), &change, &evidence))
            .await
            .map_err(approval_refused)?
    }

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

        self.reap_retirement(retirement).await?;
        let home = &self.node.data_dir;
        let claim = claim_retired_directory(home)?;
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

    async fn reap_retirement(
        &mut self,
        retirement: PlannedVoterRetirement,
    ) -> Result<(), EmbedError> {
        match self.node.thread.halt().await {
            Ok(()) => Ok(()),
            Err(EmbedError::Term(TermRefusal::PlannedVoterRetirement { term, cut, epoch }))
                if term == retirement.term
                    && cut == retirement.cut
                    && epoch == retirement.successor_epoch =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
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
    let Some(intent) = completed_retirement(&config.data_dir)? else {
        return Ok(());
    };
    let genesis_id =
        crate::native_genesis::stored_id(&config.data_dir, genesis).map_err(refused)?;
    let epoch_length = NonZeroU64::new(genesis.blocks_per_epoch)
        .ok_or(EmbedError::Config("epoch length must be nonzero"))?;
    authenticate_retired_backup(
        config,
        &intent,
        genesis_id,
        epoch_length,
        historical_key,
        source,
    )?;
    Ok(())
}

fn completed_retirement(home: &Path) -> Result<Option<VoterRetirement>, EmbedError> {
    Ok(VoterRetirement::load(home)
        .map_err(refused)?
        .filter(|intent| intent.boundary.is_some()))
}

struct RetiredBackupAuthority {
    holder: alloy_primitives::B256,
    rpc: SocketAddr,
}

fn authenticate_retired_backup(
    config: &mut EmbeddedConfig,
    intent: &VoterRetirement,
    genesis_id: alloy_primitives::B256,
    epoch_length: NonZeroU64,
    historical_key: vera_domain::ConsensusPublicKey,
    source: &vera_domain::PublicKey,
) -> Result<RetiredBackupAuthority, EmbedError> {
    let block = intent
        .boundary
        .ok_or_else(|| refused("retirement is incomplete"))?;
    if intent.genesis != genesis_id || intent.from.0 != device_id(source) {
        return Err(TermRefusal::Policy(
            "retired backup does not match the recorded deployment and device".into(),
        )
        .into());
    }
    let height = intent
        .epoch
        .checked_mul(epoch_length.get())
        .and_then(|height| height.checked_sub(1))
        .ok_or_else(|| TermRefusal::Policy("invalid retired follow boundary height".into()))?;
    let record = TermRecord::load(&config.data_dir)?;
    if record.taking_over.is_some() {
        return Err(refused("the journal contains a pending active role").into());
    }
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
        .retired_follow_schedule(intent, cut)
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
    let rpc = authorization
        .verified_recovery_rpc(&genesis_id, &schedule)?
        .filter(|_| !first_follow || holder.admission == intent.to.1)
        .ok_or_else(|| refused("stored Follow lacks the designated holder's certified route"))?;
    let seed =
        config.transport.device.as_ref().ok_or_else(|| {
            refused("retired backup requires its protected device transport seed")
        })?;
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
    let proof = crate::validator_transport::read_cached_device_transport(&config.data_dir)
        .map_err(refused)?
        .ok_or_else(|| refused("retired backup has no durable device transport proof"))?;
    let proof_schedule = capture
        .stored_follow_schedule(proof.height())
        .map_err(refused)?;
    proof
        .verify(
            &genesis_id.0,
            &anchor.device,
            minimum_height,
            &proof_schedule,
        )
        .map_err(refused)?
        .filter(|binding| {
            binding.admission == anchor.admission && binding.public_key == seed.public_key()
        })
        .ok_or_else(|| refused("the protected device key differs from its certified admission"))?;
    config.transport.device_anchor = Some(anchor);
    Ok(RetiredBackupAuthority {
        holder: change.holder,
        rpc,
    })
}

struct RetiredApproval {
    home: PathBuf,
    genesis: SoloGenesis,
    device: DeviceKey,
    seed: TransportSeed,
    pin: Option<Mldsa65ActivationPin>,
    memory: HistoryMemory,
}

impl RetiredApproval {
    fn from_config(config: &EmbeddedConfig) -> Result<Self, TermRefusal> {
        let local = config
            .switching
            .as_ref()
            .ok_or(TermRefusal::NotConfigured)?;
        let seed = config
            .transport
            .device
            .clone()
            .ok_or_else(|| approval_refused("the incumbent has no device transport seed"))?;
        Ok(Self {
            home: config.data_dir.clone(),
            genesis: config.genesis.clone(),
            device: local.device_key.clone(),
            seed,
            pin: config.finality_pin.clone(),
            memory: config.history_memory,
        })
    }

    fn sign(
        self,
        observed: Option<PlannedVoterRetirement>,
        change: &TermChange,
        evidence: &HybridTermEvidence,
    ) -> Result<HybridDeviceApproval, EmbedError> {
        let home = &self.home;
        let _claim = claim_retired_directory(home)?;
        let installed = crate::read_solo_public_genesis(home)?;
        let (_, identity) =
            crate::solo::verify_solo_backup(home, &self.genesis, &installed.record)?;
        let intent = VoterRetirement::load(home).map_err(approval_refused)?;
        let (intent, block) = intent
            .and_then(|intent| intent.boundary.map(|block| (intent, block)))
            .ok_or_else(|| approval_refused("the incumbent has no durable completed retirement"))?;
        let genesis = installed.genesis_id.into();
        let epoch_length = installed.blocks_per_epoch;
        let height = intent
            .epoch
            .checked_mul(epoch_length.get())
            .and_then(|height| height.checked_sub(1))
            .ok_or_else(|| approval_refused("invalid retired approval boundary height"))?;
        let retirement = PlannedVoterRetirement {
            term: intent.term,
            cut: TermCut { height, block },
            successor_epoch: intent.epoch,
        };
        if observed.is_some_and(|observed| observed != retirement) {
            return Err(approval_refused("retirement differs from the completed thread").into());
        }
        check_approval_change(retirement, genesis, change)?;
        let (intent, schedule) = CheckpointCapture::load(
            home,
            vera_domain::BlockId(genesis),
            epoch_length,
            installed.consensus_key,
            self.pin,
        )
        .map_err(approval_refused)?
        .ok_or_else(|| approval_refused("retired approval requires a pinned ML-DSA schedule"))?
        .retired_follow_trust(retirement, &identity, self.memory)
        .map_err(approval_refused)?;
        let incumbent = device_id(&self.device.public_key());
        if intent.from.0 != incumbent || intent.to.0 != change.holder {
            return Err(approval_refused(
                "the change names a different incumbent or nominated destination",
            )
            .into());
        }

        let mut admissions = [intent.from, intent.to];
        admissions.sort_unstable_by_key(|(device, _)| *device);
        let devices = admissions.map(|(device, _)| device);
        let credentials = evidence
            .verify_credentials(change, &genesis, &devices, &schedule)
            .map_err(approval_refused)?;
        if credentials
            .iter()
            .zip(admissions)
            .any(|(credential, (_, admission))| credential.admission != admission)
        {
            return Err(approval_refused("the certified device admissions changed").into());
        }
        let own = &credentials[usize::from(devices[0] != incumbent)];
        let key = vera_crypto::mldsa65::SigningKey::from_seed(self.seed.bytes());
        if key.public_key() != own.public_key {
            return Err(approval_refused("the local seed differs from the certified key").into());
        }
        let ed25519_seed = Zeroizing::new(
            self.device
                .encode()
                .as_slice()
                .try_into()
                .map_err(|_| approval_refused("the device key is not a 32-byte seed"))?,
        );

        let mut record = follow_record(home, change)?;
        if let Some(prior) = record
            .deciding()
            .map(Authorization::change)
            .filter(|prior| prior.term >= change.term)
        {
            return Err(TermRefusal::Stale {
                offered: change.term,
                held: prior.term,
            }
            .into());
        }
        if let Some(handover) = record
            .handed_over
            .filter(|prior| prior.term >= change.term && prior != change)
        {
            return Err(TermRefusal::Approved(Box::new(handover)).into());
        }
        record.approved = Some(*change);
        record.store(home)?;
        HybridDeviceApproval::sign(
            &ed25519_seed,
            change,
            own.admission,
            &key,
            &mut commonware_utils::sys_rng(),
        )
        .map_err(|error| approval_refused(error).into())
    }
}

fn check_approval_change(
    retirement: PlannedVoterRetirement,
    genesis: alloy_primitives::B256,
    change: &TermChange,
) -> Result<(), TermRefusal> {
    if change.genesis_id != genesis
        || change.cut != retirement.cut
        || retirement.term.checked_add(1) != Some(change.term)
    {
        return Err(approval_refused(
            "the change is not the immediate successor at the exact retirement cut",
        ));
    }
    Ok(())
}

fn claim_retired_directory(home: &Path) -> Result<directory::Claim, EmbedError> {
    let claim = directory::claim(home)?;
    let storage = home.join("commonware");
    if storage.is_dir() {
        directory::refuse_held(&storage)?;
    }
    Ok(claim)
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

fn approval_refused(error: impl std::fmt::Display) -> TermRefusal {
    TermRefusal::Policy(format!("retired approval verification failed: {error:#}"))
}
