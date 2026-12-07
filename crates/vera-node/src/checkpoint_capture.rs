use std::{
    fs::{self, File},
    io::{self, Read as _},
    num::NonZeroU64,
    path::Path,
    sync::Arc,
};

use alloy_primitives::B256;
use commonware_consensus::types::Epoch;
use vera_client::administration::{
    Mldsa65EvidenceError, Mldsa65EvidenceStore, Mldsa65ScheduleAnchor, decode_mldsa65_checkpoint,
};
use vera_domain::{
    Block, BlockId, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError,
    Mldsa65TransitionTrust, ModuleId,
};
use vera_indexer::StoredEpochMaterial;
use vera_modules::vera::{
    devices::{DeviceTransportKey, device_transport_key},
    mldsa65::{CHECKPOINT_KEY, successor_checkpoint_key},
};
use vera_permission::{RECORD_PROOF_BYTES, RecordProof, RecordResponse};

use crate::{
    DeviceTransportAnchor, HostTransport, validator_transport::read_cached_device_transport,
};

/// Trust pin for the first ML-DSA finality committee of a deployment.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mldsa65ActivationPin {
    /// Epoch whose first block requires ML-DSA finality.
    pub epoch: NonZeroU64,
    /// Signature scheme of the activation committee, which its commitment
    /// also binds.
    pub scheme: vera_domain::CommitteeScheme,
    /// Independently provisioned commitment to the activation checkpoint.
    pub commitment: B256,
    /// Optional network source of checkpoint evidence for a joining node.
    pub archive: Option<Mldsa65EvidenceArchive>,
}

/// Source and minimum coverage of checkpoint evidence needed at startup.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mldsa65EvidenceArchive {
    /// Vera JSON-RPC endpoint serving checkpoint evidence.
    pub url: String,
    /// Last epoch whose committee must be verified before startup completes.
    pub through_epoch: NonZeroU64,
}

fn resolve_pin(
    home: &Path,
    configured: Option<Mldsa65ActivationPin>,
) -> Result<Option<Mldsa65ActivationPin>, CaptureError> {
    resolve_pin_matching(home, configured, PartialEq::eq)
}

#[cfg(feature = "post-quantum")]
pub(crate) fn resolve_offline_pin(
    home: &Path,
    configured: Option<Mldsa65ActivationPin>,
) -> Result<Option<Mldsa65ActivationPin>, CaptureError> {
    resolve_pin_matching(home, configured, |left, right| {
        left.epoch == right.epoch && left.commitment == right.commitment
    })
}

fn resolve_pin_matching(
    home: &Path,
    configured: Option<Mldsa65ActivationPin>,
    matches: impl FnOnce(&Mldsa65ActivationPin, &Mldsa65ActivationPin) -> bool,
) -> Result<Option<Mldsa65ActivationPin>, CaptureError> {
    let disk = match File::open(home.join("mldsa65-activation.json")) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(4097).read_to_end(&mut bytes)?;
            if bytes.len() > 4096 {
                return Err(CaptureError::PinSize);
            }
            Some(serde_json::from_slice(&bytes)?)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if let (Some(configured), Some(disk)) = (&configured, &disk)
        && !matches(configured, disk)
    {
        return Err(CaptureError::ConflictingPin);
    }
    let pin = configured.or(disk);
    if pin.is_none()
        && home
            .join("committee-evidence/activation.json")
            .try_exists()?
    {
        return Err(CaptureError::MissingPin);
    }
    Ok(pin)
}

/// Read the activation pin installed by the validator operator.
pub fn read_mldsa65_activation_pin(home: &Path) -> anyhow::Result<Option<Mldsa65ActivationPin>> {
    Ok(resolve_pin(home, None)?)
}

#[derive(Clone, Debug)]
struct BackupDeviceCapture {
    anchor: DeviceTransportAnchor,
    binding: DeviceTransportKey,
}

#[derive(Clone, Debug)]
pub(crate) struct CheckpointCapture {
    activation_epoch: NonZeroU64,
    scheme: vera_domain::CommitteeScheme,
    anchor: Mldsa65ScheduleAnchor,
    store: Mldsa65EvidenceStore,
    home: std::path::PathBuf,
    retirement_arming: Option<Arc<parking_lot::Mutex<()>>>,
    archive: Option<Mldsa65EvidenceArchive>,
    direct_archive: bool,
    runtime: Option<crate::runtime_scheme::RuntimeSchedule>,
    backup_device: Option<Arc<BackupDeviceCapture>>,
    verified: Arc<parking_lot::RwLock<Option<Arc<Mldsa65TransitionTrust>>>>,
}

impl CheckpointCapture {
    pub(crate) fn load(
        home: &Path,
        genesis: BlockId,
        epoch_length: NonZeroU64,
        historical_key: ConsensusPublicKey,
        configured: Option<Mldsa65ActivationPin>,
    ) -> Result<Option<Self>, CaptureError> {
        let Some(pin) = resolve_pin(home, configured)? else {
            return Ok(None);
        };
        let directory = home.join("committee-evidence");
        fs::create_dir_all(&directory)?;
        File::open(home)?.sync_all()?;
        Ok(Some(Self {
            activation_epoch: pin.epoch,
            scheme: pin.scheme,
            anchor: Mldsa65ScheduleAnchor {
                genesis,
                epoch_length,
                historical_key,
                activation_commitment: pin.commitment,
            },
            store: Mldsa65EvidenceStore::new(directory),
            home: home.to_owned(),
            retirement_arming: None,
            archive: pin.archive,
            direct_archive: false,
            runtime: None,
            backup_device: None,
            verified: Arc::default(),
        }))
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn verify_planned_voter(
        home: &Path,
        anchor: (BlockId, NonZeroU64, ConsensusPublicKey),
        configured: Option<Mldsa65ActivationPin>,
        cut: vera_domain::TermCut,
        identity: &vera_domain::PublicKey,
    ) -> anyhow::Result<Mldsa65TransitionTrust> {
        let (genesis, epoch_length, historical_key) = anchor;
        let capture = Self::load(home, genesis, epoch_length, historical_key, configured)?
            .ok_or_else(|| anyhow::anyhow!("planned takeover requires a pinned ML-DSA schedule"))?;
        let (trust, epoch) = capture.planned_transition(cut, identity)?;
        Self::verify_voter_ready(home, &trust, epoch, identity)?;
        Ok(trust)
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn planned_transition(
        &self,
        cut: vera_domain::TermCut,
        identity: &vera_domain::PublicKey,
    ) -> anyhow::Result<(Mldsa65TransitionTrust, Epoch)> {
        let (trust, successor) = self.planned_schedule(cut)?;
        let activation = crate::activation::Activation::from_verified_schedule(&trust)?;
        let key_id = activation
            .voter_key_id(successor, identity)
            .ok_or(crate::activation::ActivationError::UnknownValidator)?;
        let previous_key_id = activation
            .voter_key_id(Epoch::new(successor.get() - 1), identity)
            .ok_or(crate::activation::ActivationError::UnknownValidator)?;
        anyhow::ensure!(
            key_id != previous_key_id,
            "the successor directory retains the incumbent ML-DSA voter key",
        );
        Ok((trust, successor))
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn planned_schedule(
        &self,
        cut: vera_domain::TermCut,
    ) -> anyhow::Result<(Mldsa65TransitionTrust, Epoch)> {
        let epoch_length = self.anchor.epoch_length.get();
        let next_height = cut.height.checked_add(1).ok_or(CaptureError::Height)?;
        anyhow::ensure!(
            next_height % epoch_length == 0,
            "planned takeover requires the final block of an epoch",
        );
        let epoch = next_height / epoch_length;
        anyhow::ensure!(
            epoch > self.activation_epoch.get(),
            "planned takeover requires a successor ML-DSA epoch",
        );
        let trust = self.store.restore(&self.anchor, epoch - 1)?;
        anyhow::ensure!(
            trust.activation_epoch() == self.activation_epoch.get(),
            "the archived ML-DSA activation differs from its pin",
        );
        let evidence = self
            .store
            .archived_evidence(self.activation_epoch.get(), epoch)?
            .ok_or(CaptureError::Boundary)?;
        let boundary = trust.finalized_for_successor(&evidence.revision, epoch)?;
        anyhow::ensure!(
            boundary.height == cut.height && boundary.id().0 == cut.block,
            "the certified successor boundary differs from the takeover cut",
        );

        let successor = vera_client::administration::verify_mldsa65_successor(
            &serde_json::to_vec(&evidence)?,
            &trust,
            epoch,
        )?;
        Ok((trust.with_successor(successor)?, Epoch::new(epoch)))
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn verify_voter_ready(
        home: &Path,
        trust: &Mldsa65TransitionTrust,
        epoch: Epoch,
        identity: &vera_domain::PublicKey,
    ) -> anyhow::Result<()> {
        let activation = crate::activation::Activation::from_verified_schedule(trust)?;
        let key_id = activation
            .voter_key_id(epoch, identity)
            .ok_or(crate::activation::ActivationError::UnknownValidator)?;
        activation.load_voter(
            epoch,
            identity,
            &home.join("mldsa65-voters").join(format!("{key_id}.seed")),
        )?;
        Ok(())
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn arm_retirement(
        &self,
        participant: vera_domain::PublicKey,
        devices: (&vera_modules::vera::devices::DeviceSet, B256, B256),
        term: u64,
        epoch: u64,
        evidence: &[u8],
        transport_evidence: Option<&[u8]>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            epoch > self.activation_epoch.get(),
            "retirement requires an ML-DSA successor"
        );
        anyhow::ensure!(
            self.archived_evidence(epoch)?.is_none(),
            "the successor boundary is already certified locally",
        );
        let trust = self.store.restore(&self.anchor, epoch - 1)?;
        anyhow::ensure!(
            trust.activation_epoch() == self.activation_epoch.get(),
            "retirement activation epoch differs from its pin"
        );
        let successor =
            vera_client::administration::verify_mldsa65_successor(evidence, &trust, epoch)?;
        let predecessor = trust
            .checkpoint_at(epoch - 1)
            .ok_or(CaptureError::Boundary)?;
        let key = |checkpoint: &vera_domain::Mldsa65Checkpoint| {
            checkpoint
                .validators
                .iter()
                .find(|(identity, _)| identity == &participant)
                .map(|(_, key)| *key)
        };
        anyhow::ensure!(
            key(predecessor).is_some()
                && key(successor.checkpoint()).is_some()
                && key(predecessor) != key(successor.checkpoint()),
            "retirement requires the certified successor to rotate this validator's voter key",
        );
        let response: RecordResponse = serde_json::from_slice(evidence)?;
        let publication = trust.finalized_for_successor(&response.revision, epoch)?;
        let boundary = epoch
            .checked_mul(self.anchor.epoch_length.get())
            .and_then(|height| height.checked_sub(1))
            .ok_or(CaptureError::Height)?;
        anyhow::ensure!(
            publication.height < boundary && publication.term == term,
            "retirement must be armed in its owning term before the boundary"
        );
        crate::validator_transport::verify_retirement_successor(
            &self.home,
            self.anchor.epoch_length,
            &participant,
            term,
            epoch,
            transport_evidence,
            &trust,
        )?;
        crate::voter_retirement::VoterRetirement::new(
            self.anchor.genesis,
            participant,
            devices,
            term,
            epoch,
            (
                predecessor.commitment(),
                successor.checkpoint().commitment(),
            ),
        )?
        .arm(&self.home)
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn retired_follow_trust(
        &self,
        retirement: crate::PlannedVoterRetirement,
        incumbent: &vera_domain::PublicKey,
        memory: crate::HistoryMemory,
    ) -> anyhow::Result<(
        crate::voter_retirement::VoterRetirement,
        Mldsa65TransitionTrust,
    )> {
        let intent = crate::voter_retirement::VoterRetirement::load(&self.home)?
            .ok_or(CaptureError::Boundary)?;
        anyhow::ensure!(
            intent.genesis == self.anchor.genesis.0
                && intent.participant == crate::term::device_id(incumbent)
                && intent.term == retirement.term
                && intent.epoch == retirement.successor_epoch
                && intent.boundary == Some(retirement.cut.block),
            "retired follow differs from the durable retirement",
        );
        let exact_height = intent
            .epoch
            .checked_mul(self.anchor.epoch_length.get())
            .and_then(|height| height.checked_sub(1))
            .ok_or(CaptureError::Height)?;
        anyhow::ensure!(
            retirement.cut.height == exact_height,
            "retirement cut is not the successor boundary"
        );
        let schedule = self.retired_follow_schedule(&intent, retirement.cut)?;
        let history = crate::FinalizedHistory::open_stored(
            &self.home.join("history"),
            &intent.genesis,
            Some(memory),
        )?;
        anyhow::ensure!(
            history.head_height() == exact_height
                && history
                    .stored_block(exact_height)?
                    .is_some_and(|block| block.id().0 == retirement.cut.block),
            "retired history does not end at the certified cut",
        );
        Ok((intent, schedule))
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn retired_follow_schedule(
        &self,
        intent: &crate::voter_retirement::VoterRetirement,
        cut: vera_domain::TermCut,
    ) -> anyhow::Result<Mldsa65TransitionTrust> {
        let schedule = self.store.restore(&self.anchor, intent.epoch)?;
        anyhow::ensure!(
            schedule.activation_epoch() == self.activation_epoch.get(),
            "the archived ML-DSA activation differs from its pin"
        );
        let evidence = self
            .archived_evidence(intent.epoch)?
            .ok_or(CaptureError::Boundary)?;
        let certified = schedule.finalized_for_successor(&evidence.revision, intent.epoch)?;
        anyhow::ensure!(
            intent.check(&schedule, &certified, None)? == cut,
            "retirement cut differs from its certificate"
        );
        Ok(schedule)
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn stored_follow_schedule(
        &self,
        cut_height: u64,
    ) -> anyhow::Result<Mldsa65TransitionTrust> {
        self.store
            .restore_for_startup(
                &self.anchor,
                self.activation_epoch.get(),
                cut_height / self.anchor.epoch_length.get(),
            )?
            .ok_or_else(|| CaptureError::Boundary.into())
    }

    pub(crate) fn recover_retirement(
        &self,
        local: &vera_domain::PublicKey,
        history: &crate::FinalizedHistory,
        runtime: &crate::runtime_scheme::RuntimeSchedule,
    ) -> anyhow::Result<()> {
        let Some(intent) = crate::voter_retirement::VoterRetirement::load(&self.home)? else {
            return Ok(());
        };
        anyhow::ensure!(
            intent.genesis == self.anchor.genesis.0
                && intent.participant == crate::term::device_id(local),
            "retirement belongs to another deployment or participant"
        );
        let height = intent
            .epoch
            .checked_mul(self.anchor.epoch_length.get())
            .and_then(|height| height.checked_sub(1))
            .ok_or(CaptureError::Height)?;
        let Some(evidence) = self.archived_evidence(intent.epoch)? else {
            anyhow::ensure!(
                history.head_height() < height && intent.boundary.is_none(),
                "planned voter retirement is missing its certified boundary",
            );
            return Ok(());
        };
        let schedule = self.store.restore(&self.anchor, intent.epoch)?;
        let certified = schedule.finalized_for_successor(&evidence.revision, intent.epoch)?;
        anyhow::ensure!(
            certified.height == height,
            "retained proof is not the planned epoch boundary"
        );
        let cut = intent.check(&schedule, &certified, None)?;
        if history.head_height() < height {
            // The proof can be one block ahead of durable execution after a crash.
            // Bar the successor engine while replay rechecks the boundary admissions.
            runtime.fence_retirement(Epoch::new(intent.epoch), cut, intent.term);
            return Ok(());
        }
        let durable = history
            .stored_block(height)?
            .ok_or(CaptureError::Boundary)?;
        anyhow::ensure!(
            certified == durable,
            "retirement requires its certified boundary in local history"
        );
        anyhow::ensure!(
            intent.boundary.is_some(),
            "planned retirement was interrupted before its admission checks completed"
        );
        Err(crate::TermRefusal::PlannedVoterRetirement {
            term: intent.term,
            cut,
            epoch: intent.epoch,
        }
        .into())
    }

    pub(crate) fn finish_retirement(&self, block: &Block) -> anyhow::Result<()> {
        let Some(runtime) = &self.runtime else {
            return Ok(());
        };
        let Some((_, cut)) = runtime.retirement_cut() else {
            return Ok(());
        };
        if cut.height != block.height {
            return Ok(());
        }
        anyhow::ensure!(
            cut.block == block.id().0,
            "finalized retirement cut changed"
        );
        runtime.retire_at(block);
        Ok(())
    }

    pub(crate) const fn activation_epoch(&self) -> Epoch {
        Epoch::new(self.activation_epoch.get())
    }

    pub(crate) fn with_runtime(
        mut self,
        runtime: crate::runtime_scheme::RuntimeSchedule,
        retirement_arming: Option<Arc<parking_lot::Mutex<()>>>,
    ) -> Self {
        self.runtime = Some(runtime);
        self.retirement_arming = retirement_arming;
        self
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn local_only(&self) -> Self {
        let mut capture = self.clone();
        capture.archive = None;
        capture
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn set_archive_url(&mut self, url: String) {
        let through_epoch = self
            .archive
            .as_ref()
            .map_or(self.activation_epoch, |archive| archive.through_epoch);
        self.archive = Some(Mldsa65EvidenceArchive { url, through_epoch });
        self.direct_archive = true;
    }

    pub(crate) fn startup_epoch(&self, executed_height: u64) -> Result<u64, CaptureError> {
        let next_height = executed_height.checked_add(1).ok_or(CaptureError::Height)?;
        Ok(next_height / self.anchor.epoch_length.get())
    }

    pub(crate) async fn restore_for_startup(
        &self,
        required_epoch: u64,
    ) -> Result<Option<Arc<Mldsa65TransitionTrust>>, CaptureError> {
        let schedule = if let Some(archive) = &self.archive {
            let client = self.archive_client(&archive.url)?;
            Some(
                client
                    .restore_mldsa65_from_archive(
                        &self.store,
                        &self.anchor,
                        self.activation_epoch.get(),
                        required_epoch.max(archive.through_epoch.get()),
                    )
                    .await?,
            )
        } else {
            let store = self.store.clone();
            let anchor = self.anchor;
            let first = self.activation_epoch.get();
            tokio::task::spawn_blocking(move || {
                store.restore_for_startup(&anchor, first, required_epoch)
            })
            .await??
        }
        .map(Arc::new);
        if let Some(schedule) = &schedule {
            self.check_scheme(schedule)?;
        }
        self.verified.write().clone_from(&schedule);
        Ok(schedule)
    }

    /// Returns the verified committee schedule through `epoch`, fetching missing committees
    /// from the capture's archive or, without one, from `fallback`. A validator that slept through a transport rotation cannot
    /// learn the committees from blocks it cannot fetch over the rotated transport, so the
    /// transport archive's RPC source also supplies the committee evidence. The evidence is
    /// verified against the activation pin whatever its source.
    pub(crate) async fn trust_through(
        &self,
        epoch: u64,
        fallback: Option<&vera_client::VeraClient>,
    ) -> Result<Option<Arc<Mldsa65TransitionTrust>>, CaptureError> {
        if epoch < self.activation_epoch.get() {
            return Ok(None);
        }
        if let Some(policy) = self.verified.read().as_ref()
            && policy.checkpoint_at(epoch).is_some()
        {
            return Ok(Some(policy.clone()));
        }
        let owned;
        let client = match (&self.archive, fallback) {
            (Some(archive), _) => {
                owned = self.archive_client(&archive.url)?;
                &owned
            }
            (None, Some(client)) => client,
            (None, None) => return Err(CaptureError::Boundary),
        };
        let policy = client
            .restore_mldsa65_from_archive(
                &self.store,
                &self.anchor,
                self.activation_epoch.get(),
                epoch,
            )
            .await?;
        Ok(Some(self.install_verified(policy)?))
    }

    /// Runs `attempt` and, while it fails for want of a committee the verified schedule does
    /// not reach yet, fetches that committee and runs it again.
    ///
    /// A node that starts behind a deployment reads evidence certified in an epoch after the
    /// one its schedule covers. The missing committees come from the capture's archive or,
    /// without one, from `fallback`, and are verified against the activation pin. An attempt
    /// that fails for another reason fails at once; one whose committee cannot be obtained or
    /// does not verify fails with [`CaptureError::MissingCommittee`] naming the epoch.
    pub(crate) async fn following<T, F, Fut>(
        &self,
        fallback: Option<&vera_client::VeraClient>,
        mut attempt: F,
    ) -> anyhow::Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = anyhow::Result<T>>,
    {
        let mut fetched = None;
        for _ in 0..MAX_FOLLOWED_EPOCHS {
            let error = match attempt().await {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };
            let Some(epoch) = untrusted_epoch(&error) else {
                return Err(error);
            };
            if fetched.is_some_and(|fetched| epoch <= fetched) {
                return Err(CaptureError::MissingCommittee {
                    epoch,
                    source: error,
                }
                .into());
            }
            self.trust_through(epoch, fallback)
                .await
                .map_err(|source| CaptureError::MissingCommittee {
                    epoch,
                    source: source.into(),
                })?;
            tracing::info!(epoch, "fetched the ML-DSA committee of a later epoch");
            fetched = Some(epoch);
        }
        attempt().await
    }

    /// The activation committee must sign with the scheme the pin names.
    fn check_scheme(&self, schedule: &Mldsa65TransitionTrust) -> Result<(), CaptureError> {
        let certified = schedule
            .checkpoint_at(schedule.activation_epoch())
            .map(|checkpoint| checkpoint.scheme);
        match certified {
            Some(certified) if certified != self.scheme => Err(CaptureError::Scheme {
                pinned: self.scheme,
                certified,
            }),
            _ => Ok(()),
        }
    }

    fn archive_client(&self, url: &str) -> Result<vera_client::VeraClient, CaptureError> {
        if self.direct_archive {
            Ok(vera_client::VeraClient::new_direct(url)
                .map_err(vera_client::administration::Mldsa65EvidenceError::from)?)
        } else {
            Ok(vera_client::VeraClient::new(url))
        }
    }

    fn install_verified(
        &self,
        schedule: Mldsa65TransitionTrust,
    ) -> Result<Arc<Mldsa65TransitionTrust>, CaptureError> {
        self.check_scheme(&schedule)?;
        let mut verified = self.verified.write();
        if let Some(current) = verified.as_ref()
            && current.latest_epoch() >= schedule.latest_epoch()
        {
            if schedule
                .checkpoints()
                .zip(current.checkpoints())
                .any(|(a, b)| a.commitment() != b.commitment())
            {
                return Err(crate::activation::ActivationError::ScheduleConflict.into());
            }
            return Ok(current.clone());
        }
        if let Some(runtime) = &self.runtime {
            runtime.install(&schedule)?;
        }
        let schedule = Arc::new(schedule);
        *verified = Some(schedule.clone());
        Ok(schedule)
    }

    pub(crate) fn archived_evidence(
        &self,
        epoch: u64,
    ) -> Result<Option<RecordResponse>, Mldsa65EvidenceError> {
        self.store
            .archived_evidence(self.activation_epoch.get(), epoch)
    }

    fn successor_epoch(&self, block: &Block) -> Option<u64> {
        let next = block.height.checked_add(1)?;
        let length = self.anchor.epoch_length.get();
        let epoch = next / length;
        (next % length == 0 && epoch >= self.activation_epoch.get()).then_some(epoch)
    }

    pub(crate) fn record_key(&self, block: &Block) -> Option<Vec<u8>> {
        let epoch = self.successor_epoch(block)?;
        Some(if epoch == self.activation_epoch.get() {
            CHECKPOINT_KEY.to_vec()
        } else {
            successor_checkpoint_key(epoch)
        })
    }

    pub(crate) fn with_backup_device(mut self, transport: &HostTransport) -> Self {
        self.backup_device =
            transport
                .device_anchor
                .zip(transport.device.as_ref())
                .map(|(anchor, seed)| {
                    Arc::new(BackupDeviceCapture {
                        anchor,
                        binding: DeviceTransportKey {
                            genesis_id: anchor.genesis_id,
                            admission: anchor.admission,
                            public_key: seed.public_key(),
                        },
                    })
                });
        self
    }

    pub(crate) fn backup_device_record_key(&self, block: &Block) -> Option<Vec<u8>> {
        let device = self.backup_device.as_ref()?;
        (self.successor_epoch(block)? > self.activation_epoch.get()
            && block.height >= device.anchor.minimum_height)
            .then(|| device_transport_key(&device.anchor.device))
    }

    fn persist_backup_device(
        &self,
        proof: RecordResponse,
        block: BlockId,
        trust: &Mldsa65TransitionTrust,
    ) -> anyhow::Result<()> {
        let device = self
            .backup_device
            .as_ref()
            .expect("only a paired backup captures its device proof");
        let anchor = &device.anchor;
        proof.verify(
            ModuleId::Vera,
            &device_transport_key(&anchor.device),
            anchor.minimum_height,
            trust,
            RECORD_PROOF_BYTES,
        )?;
        let Some(value) = proof.record.value.as_ref() else {
            return Ok(());
        };
        if DeviceTransportKey::decode(value)? != device.binding {
            return Ok(());
        }
        let path = self.home.join("device-transport-proof.json");
        let height = proof.revision.height;
        if let Some(cached) = read_cached_device_transport(&self.home)? {
            if cached.height() > height {
                // Startup can obtain a current proof before replaying this boundary.
                return Ok(());
            }
            if cached.height() == height {
                let binding = cached.verify(&anchor.genesis_id, &anchor.device, height, trust)?;
                anyhow::ensure!(
                    binding.as_ref() == Some(&device.binding)
                        && trust.finalized_block(cached.revision())?.id() == block,
                    "the device proof cache conflicts with the certified successor cut"
                );
                vera_cli::sync_parent(&path)?;
                return Ok(());
            }
        }
        vera_cli::write_durable(&path, &serde_json::to_vec(&proof)?)?;
        Ok(())
    }

    pub(crate) async fn persist(
        &self,
        block: &Block,
        finalization: &[u8],
        epoch_material: Option<&StoredEpochMaterial>,
        record: RecordProof,
        backup_device: Option<RecordProof>,
        modules: std::sync::Arc<std::sync::RwLock<vera_modules::ModuleState>>,
    ) -> Result<(), CaptureError> {
        let epoch = self.successor_epoch(block).ok_or(CaptureError::Boundary)?;
        let activation = epoch == self.activation_epoch.get();
        let epoch_material: &[u8] = if activation {
            &epoch_material.ok_or(CaptureError::BlsMaterial)?.bytes
        } else {
            &[]
        };
        let revision = LightBlock::from_parts(block, finalization, epoch_material);
        let store = self.store.clone();
        let anchor = self.anchor;
        let capture = self.clone();
        let first = self.activation_epoch.get();
        let block = block.clone();
        tokio::task::spawn_blocking(move || {
            let _arming = capture.retirement_arming.as_ref().map(|lock| lock.lock());
            if activation {
                let value = record.value.as_deref().ok_or(CaptureError::Boundary)?;
                if decode_mldsa65_checkpoint(value)?.epoch != epoch {
                    return Err(CaptureError::Boundary);
                }
            }
            let backup_device = backup_device.map(|record| RecordResponse {
                revision: revision.clone(),
                record,
            });
            let proof = serde_json::to_vec(&RecordResponse { revision, record })?;
            if activation {
                store.store_activation(&anchor, &proof)?;
            } else {
                store.store_successor(&anchor, epoch, &proof)?;
            }
            if let Some(runtime) = &capture.runtime {
                let schedule = store
                    .restore_for_startup(&anchor, first, epoch)?
                    .ok_or(CaptureError::Boundary)?;
                if let Some(local) = runtime.voter_identity()
                    && let Some(mut intent) =
                        crate::voter_retirement::VoterRetirement::load(&capture.home)
                            .map_err(CaptureError::Retirement)?
                    && intent.epoch <= epoch
                {
                    let check = || -> anyhow::Result<_> {
                        anyhow::ensure!(
                            intent.epoch == epoch
                                && intent.participant == crate::term::device_id(local),
                            "armed voter retirement missed its exact boundary"
                        );
                        let devices = modules
                            .read()
                            .map_err(|_| anyhow::anyhow!("module state lock poisoned"))?
                            .vera
                            .devices()?;
                        intent.check(&schedule, &block, Some(&devices))
                    };
                    let cut = check().map_err(CaptureError::Retirement)?;
                    // Record the verified cut and admissions before publishing history.
                    // Recovery only exposes the retirement once that same cut is durable.
                    intent.boundary = Some(cut.block);
                    intent
                        .store(&capture.home)
                        .map_err(CaptureError::Retirement)?;
                    runtime.fence_retirement(Epoch::new(epoch), cut, intent.term);
                }
                if let Some(proof) = backup_device {
                    capture
                        .persist_backup_device(proof, block.id(), &schedule)
                        .map_err(CaptureError::BackupDevice)?;
                }
                capture.install_verified(schedule)?;
            }
            Ok(())
        })
        .await?
    }
}

impl FinalityTrust for CheckpointCapture {
    fn finalized_block(&self, revision: &LightBlock) -> Result<Block, LightBlockError> {
        if let Some(trust) = self.verified.read().clone() {
            return trust.finalized_block(revision);
        }
        vera_domain::verify_before_mldsa65_activation(
            revision,
            &self.anchor.historical_key,
            self.anchor.epoch_length,
            self.activation_epoch.get(),
        )
    }
}

/// A capture together with the source of committees it has not verified yet.
#[derive(Clone)]
pub(crate) struct CommitteeSource {
    pub(crate) capture: CheckpointCapture,
    pub(crate) fallback: Option<Arc<vera_client::VeraClient>>,
}

impl CommitteeSource {
    /// Verify the committees through `epoch`, fetching those the capture lacks.
    ///
    /// A source that has not archived the epoch yet, or cannot be reached, is asked again
    /// for up to [`COMMITTEE_WAIT`]; evidence that does not verify fails at once.
    pub(crate) async fn cover(&self, epoch: u64) -> Result<(), CaptureError> {
        let deadline = tokio::time::Instant::now() + COMMITTEE_WAIT;
        loop {
            match self
                .capture
                .trust_through(epoch, self.fallback.as_deref())
                .await
            {
                Ok(_) => return Ok(()),
                Err(error) if error.is_unavailable() && tokio::time::Instant::now() < deadline => {
                    tracing::debug!(epoch, %error, "waiting for the ML-DSA committee");
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                Err(source) => {
                    return Err(CaptureError::MissingCommittee {
                        epoch,
                        source: source.into(),
                    });
                }
            }
        }
    }
}

/// How long [`CommitteeSource::cover`] waits for a source to serve a committee.
const COMMITTEE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Committees one [`CheckpointCapture::following`] call fetches before it gives up; each
/// retry must reach a later epoch than the last.
const MAX_FOLLOWED_EPOCHS: usize = 4;

/// The epoch whose committee `error` lacked, wherever in its chain the refusal sits.
fn untrusted_epoch(error: &anyhow::Error) -> Option<u64> {
    use vera_permission::PermissionError;

    let from_light = |error: &LightBlockError| match error {
        LightBlockError::UntrustedFinalityEpoch(epoch) => Some(*epoch),
        _ => None,
    };
    let from_permission = |error: &PermissionError| match error {
        PermissionError::Finalization(error) => from_light(error),
        _ => None,
    };
    error.chain().find_map(|cause| {
        if let Some(error) = cause.downcast_ref::<LightBlockError>() {
            return from_light(error);
        }
        if let Some(error) = cause.downcast_ref::<PermissionError>() {
            return from_permission(error);
        }
        match cause.downcast_ref::<vera_client::ClientError>()? {
            vera_client::ClientError::Finalization(error) => from_light(error),
            vera_client::ClientError::Permission(error) => from_permission(error),
            vera_client::ClientError::Receipt(vera_domain::ReceiptResponseError::Finality(
                error,
            )) => from_light(error),
            _ => None,
        }
    })
}

impl CaptureError {
    /// Whether the source lacked the evidence or could not be reached, rather than
    /// serving evidence that does not verify.
    const fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Evidence(
                Mldsa65EvidenceError::MissingArchivedEpoch(_)
                    | Mldsa65EvidenceError::Evidence(vera_client::ClientError::Transport(_))
            )
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CaptureError {
    #[error(
        "the pin names the {pinned:?} scheme but the activation committee signs with {certified:?}"
    )]
    Scheme {
        pinned: vera_domain::CommitteeScheme,
        certified: vera_domain::CommitteeScheme,
    },
    #[error("cannot obtain the ML-DSA committee of epoch {epoch}: {source:#}")]
    MissingCommittee {
        epoch: u64,
        #[source]
        source: anyhow::Error,
    },
    #[error("paired backup device proof: {0:#}")]
    BackupDevice(#[source] anyhow::Error),
    #[error("planned voter retirement: {0:#}")]
    Retirement(#[source] anyhow::Error),
    #[error("the ML-DSA activation pin is missing while its evidence exists")]
    MissingPin,
    #[error("the embedded ML-DSA activation pin conflicts with the deployment file")]
    ConflictingPin,
    #[error("cannot advance beyond the maximum finalized height")]
    Height,
    #[error("the ML-DSA activation pin exceeds 4096 bytes")]
    PinSize,
    #[error("the ML-DSA checkpoint differs from the required boundary")]
    Boundary,
    #[error("the historical BLS verifier material is missing at activation")]
    BlsMaterial,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] Mldsa65EvidenceError),
    #[error(transparent)]
    Record(#[from] vera_client::ClientError),
    #[error(transparent)]
    Schedule(#[from] crate::activation::ActivationError),
    #[error(transparent)]
    Worker(#[from] tokio::task::JoinError),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A validator that slept through a transport rotation has neither the committee nor an
    /// activation archive. Committee recovery then goes to the transport archive's source
    /// instead of failing before any request.
    #[tokio::test]
    async fn missing_committees_come_from_the_transport_archive_source() -> anyhow::Result<()> {
        let home = tempfile::tempdir()?;
        let deployment = vera_domain::testing::TestDeployment::new(48);
        let capture = CheckpointCapture::load(
            home.path(),
            BlockId(B256::repeat_byte(0x23)),
            NonZeroU64::new(16).unwrap(),
            deployment.key(),
            Some(Mldsa65ActivationPin {
                epoch: NonZeroU64::MIN,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                commitment: B256::repeat_byte(0x29),
                archive: None,
            }),
        )?
        .unwrap();

        assert!(capture.trust_through(0, None).await?.is_none());
        assert!(matches!(
            capture.trust_through(2, None).await,
            Err(CaptureError::Boundary)
        ));
        let source = vera_client::VeraClient::new("http://127.0.0.1:1");
        let fetched = capture.trust_through(2, Some(&source)).await;
        assert!(
            matches!(fetched, Err(CaptureError::Evidence(_))),
            "the fallback source must be asked: {fetched:?}"
        );
        Ok(())
    }

    /// A pin names its committee's scheme; one this build does not know, or
    /// none at all, is refused.
    #[test]
    fn an_activation_pin_names_a_known_scheme() -> anyhow::Result<()> {
        let home = tempfile::tempdir()?;
        let write = |pin: serde_json::Value| {
            fs::write(
                home.path().join("mldsa65-activation.json"),
                serde_json::to_vec(&pin).unwrap(),
            )
        };
        write(serde_json::json!({
            "epoch": 2, "scheme": "ml-dsa-65", "commitment": B256::repeat_byte(3),
        }))?;
        assert_eq!(
            resolve_pin(home.path(), None)?.map(|pin| pin.scheme),
            Some(vera_domain::CommitteeScheme::MlDsa65)
        );
        for scheme in [serde_json::json!("falcon-512"), serde_json::json!(1)] {
            write(serde_json::json!({
                "epoch": 2, "scheme": scheme, "commitment": B256::repeat_byte(3),
            }))?;
            assert!(matches!(
                resolve_pin(home.path(), None),
                Err(CaptureError::Json(_))
            ));
        }
        write(serde_json::json!({"epoch": 2, "commitment": B256::repeat_byte(3)}))?;
        assert!(matches!(
            resolve_pin(home.path(), None),
            Err(CaptureError::Json(_))
        ));
        Ok(())
    }

    /// An attempt refused for a later epoch's committee is retried once that committee is
    /// fetched; a committee that cannot be obtained stops it with an error naming the epoch.
    #[tokio::test]
    async fn following_fetches_a_missing_committee_or_names_its_epoch() -> anyhow::Result<()> {
        let home = tempfile::tempdir()?;
        let deployment = vera_domain::testing::TestDeployment::new(48);
        let capture = CheckpointCapture::load(
            home.path(),
            BlockId(B256::repeat_byte(0x23)),
            NonZeroU64::new(16).unwrap(),
            deployment.key(),
            Some(Mldsa65ActivationPin {
                epoch: NonZeroU64::MIN,
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                commitment: B256::repeat_byte(0x29),
                archive: None,
            }),
        )?
        .unwrap();

        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let refused = capture
            .following(None, || async {
                attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err::<(), _>(
                    vera_client::ClientError::from(LightBlockError::UntrustedFinalityEpoch(4))
                        .into(),
                )
            })
            .await
            .unwrap_err();
        assert_eq!(attempts.into_inner(), 1);
        assert!(
            matches!(
                refused.downcast_ref::<CaptureError>(),
                Some(CaptureError::MissingCommittee { epoch: 4, .. })
            ),
            "{refused:#}"
        );

        let source = vera_client::VeraClient::new("http://127.0.0.1:1");
        let refused = capture
            .following(Some(&source), || async {
                Err::<(), _>(anyhow::Error::from(
                    LightBlockError::UntrustedFinalityEpoch(3),
                ))
            })
            .await
            .unwrap_err();
        assert!(
            matches!(
                refused.downcast_ref::<CaptureError>(),
                Some(CaptureError::MissingCommittee { epoch: 3, source })
                    if source.downcast_ref::<CaptureError>().is_some_and(|source| matches!(source, CaptureError::Evidence(_)))
            ),
            "the source must be asked: {refused:#}"
        );

        let other = capture
            .following(None, || async {
                Err::<(), _>(anyhow::anyhow!("unrelated"))
            })
            .await
            .unwrap_err();
        assert_eq!(other.to_string(), "unrelated");
        assert_eq!(capture.following(None, || async { Ok(7) }).await?, 7);
        Ok(())
    }

    #[test]
    fn pending_activation_rejects_a_classical_certificate_at_the_boundary() -> anyhow::Result<()> {
        use commonware_codec::Encode as _;
        use commonware_consensus::types::Round;
        use vera_domain::testing::TestDeployment;

        let home = tempfile::tempdir()?;
        let deployment = TestDeployment::new(48);
        let pin = Mldsa65ActivationPin {
            epoch: NonZeroU64::MIN,
            scheme: vera_domain::CommitteeScheme::MlDsa65,
            commitment: B256::repeat_byte(0x29),
            archive: None,
        };
        let capture = CheckpointCapture::load(
            home.path(),
            BlockId(B256::repeat_byte(0x23)),
            NonZeroU64::new(16).unwrap(),
            deployment.key(),
            Some(pin),
        )?
        .unwrap();

        let cut = deployment.block(15, B256::ZERO, 0, B256::ZERO);
        let direct = deployment.light_block(&cut);
        assert_eq!(capture.finalized_block(&direct)?, cut);

        let mut descendant = deployment.child(&cut, 0, B256::ZERO);
        descendant.context.round = Round::new(Epoch::new(1), descendant.context.round.view());
        let mut indirect = direct;
        indirect.descendants = vec![format!("0x{}", hex::encode(descendant.encode()))];
        indirect.finalization = deployment.light_block(&descendant).finalization;
        assert_eq!(
            capture.finalized_block(&indirect),
            Err(LightBlockError::UntrustedFinalityEpoch(1)),
        );

        descendant.context.round = Round::new(Epoch::zero(), descendant.context.round.view());
        assert_eq!(
            capture.finalized_block(&deployment.light_block(&descendant)),
            Err(LightBlockError::EpochAtHeight {
                height: 16,
                expected: 1,
                actual: 0,
            }),
        );
        Ok(())
    }

    #[test]
    fn embedded_activation_pin_agrees_with_disk_and_survives_missing_file() -> anyhow::Result<()> {
        let home = tempfile::tempdir()?;
        let pin = Mldsa65ActivationPin {
            epoch: NonZeroU64::new(3).unwrap(),
            scheme: vera_domain::CommitteeScheme::MlDsa65,
            commitment: B256::repeat_byte(0x87),
            archive: None,
        };
        let directory = home.path().join("committee-evidence");
        fs::create_dir(&directory)?;
        fs::write(directory.join("activation.json"), b"cached checkpoint")?;
        assert!(matches!(
            resolve_pin(home.path(), None),
            Err(CaptureError::MissingPin)
        ));
        assert_eq!(
            resolve_pin(home.path(), Some(pin.clone()))?,
            Some(pin.clone())
        );

        fs::write(
            home.path().join("mldsa65-activation.json"),
            serde_json::to_vec(&serde_json::json!({
                "epoch": pin.epoch,
                "scheme": pin.scheme,
                "commitment": pin.commitment,
            }))?,
        )?;
        assert_eq!(resolve_pin(home.path(), None)?, Some(pin.clone()));
        assert_eq!(
            resolve_pin(home.path(), Some(pin.clone()))?,
            Some(pin.clone())
        );
        #[cfg(feature = "post-quantum")]
        {
            let external = Mldsa65ActivationPin {
                archive: Some(Mldsa65EvidenceArchive {
                    url: "http://offline.invalid".into(),
                    through_epoch: pin.epoch,
                }),
                ..pin
            };
            assert_eq!(
                resolve_offline_pin(home.path(), Some(external.clone()))?,
                Some(external)
            );
            let different = Mldsa65ActivationPin {
                epoch: NonZeroU64::new(4).unwrap(),
                scheme: vera_domain::CommitteeScheme::MlDsa65,
                ..pin.clone()
            };
            assert!(matches!(
                resolve_offline_pin(home.path(), Some(different)),
                Err(CaptureError::ConflictingPin)
            ));
        }
        let different = Mldsa65ActivationPin {
            commitment: B256::repeat_byte(0x42),
            ..pin
        };
        assert!(matches!(
            resolve_pin(home.path(), Some(different)),
            Err(CaptureError::ConflictingPin)
        ));
        Ok(())
    }
}
