use std::{
    fs::{self, File},
    io::{self, Read},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::checkpoint_capture::CheckpointCapture;
use alloy_primitives::B256;
use vera_client::{
    VeraClient,
    devices::DeviceTransportEvidence,
    validator_transport::{TransportAnchor, TransportDirectory, TransportEvidenceStore},
};
use vera_domain::{Block, BlockId, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError};
use vera_modules::vera::mldsa65::{TRANSPORT_CHECKPOINT_KEY, successor_transport_checkpoint_key};
use vera_permission::{RecordProof, RecordResponse};

mod open_sessions;
#[cfg(test)]
mod restart_tests;
#[cfg(test)]
mod staged_tests;
mod suite_manager;
mod upgrader;

pub(crate) use suite_manager::SuiteManager;
pub(crate) use upgrader::{TransportScope, ValidatorUpgrader};

#[derive(PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ActivationPin {
    activation_epoch: NonZeroU64,
    through_epoch: Option<NonZeroU64>,
    commitment: B256,
    archive_url: Option<String>,
    #[serde(default)]
    capture_only: bool,
}

#[derive(Default)]
struct ArchiveHead {
    predecessor: Option<TransportDirectory>,
    directory: Option<TransportDirectory>,
    minimum_epoch: u64,
    needs_install: bool,
}

#[derive(Clone)]
pub(crate) struct TransportArchive {
    anchor: TransportAnchor,
    store: TransportEvidenceStore,
    trust: Arc<TransportFinality>,
    head: Arc<parking_lot::Mutex<ArchiveHead>>,
    live: Option<(PathBuf, ValidatorUpgrader)>,
    archive_url: Option<String>,
}

pub(crate) struct TransportFinality {
    pub(crate) committee: Option<CheckpointCapture>,
    pub(crate) historical: ConsensusPublicKey,
}

impl FinalityTrust for TransportFinality {
    fn finalized_block(&self, revision: &LightBlock) -> Result<Block, LightBlockError> {
        self.committee.as_ref().map_or_else(
            || self.historical.finalized_block(revision),
            |committee| committee.finalized_block(revision),
        )
    }

    fn finalized_block_signed(
        &self,
        revision: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        self.committee.as_ref().map_or_else(
            || self.historical.finalized_block_signed(revision),
            |committee| committee.finalized_block_signed(revision),
        )
    }

    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        self.committee.as_ref().and_then(FinalityTrust::home_terms)
    }
}

impl TransportArchive {
    fn successor_epoch(&self, height: u64) -> Option<u64> {
        let next = height.checked_add(1)?;
        let length = self.anchor.epoch_length.get();
        let epoch = next / length;
        (next % length == 0 && epoch >= self.anchor.activation_epoch).then_some(epoch)
    }

    pub(crate) fn record_key(&self, block: &Block) -> Option<Vec<u8>> {
        let epoch = self.successor_epoch(block.height)?;
        Some(if epoch == self.anchor.activation_epoch {
            TRANSPORT_CHECKPOINT_KEY.to_vec()
        } else {
            successor_transport_checkpoint_key(epoch)
        })
    }

    pub(crate) fn reject_uncertified_boundary(&self, height: u64) {
        if let Some(epoch) = self.successor_epoch(height) {
            self.require_directory(epoch);
        }
    }

    /// A boundary passed without its directory: the directory installed
    /// later must reach at least its epoch. Until then the node keeps the
    /// suites it has, and its peers stop accepting the ones they replaced
    /// once they evict the sets that registered them.
    fn require_directory(&self, epoch: u64) {
        let mut head = self.head.lock();
        if head
            .directory
            .as_ref()
            .is_none_or(|directory| directory.epoch() < epoch)
            && self.live.is_some()
        {
            head.minimum_epoch = head.minimum_epoch.max(epoch);
        }
    }

    fn install_pending(&self, head: &mut ArchiveHead) -> anyhow::Result<bool> {
        let (Some((home, upgrader)), Some(directory)) = (&self.live, &head.directory) else {
            return Ok(false);
        };
        if !head.needs_install || directory.epoch() < head.minimum_epoch {
            return Ok(false);
        }
        upgrader.install_with_predecessor(
            home,
            self.anchor.genesis,
            head.predecessor.as_ref(),
            directory,
        )?;
        head.needs_install = false;
        Ok(true)
    }

    async fn retry_install(&self) -> anyhow::Result<()> {
        if !self.head.lock().needs_install {
            return Ok(());
        }
        let archive = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut head = archive.head.lock();
            if archive.install_pending(&mut head)? {
                let epoch = head
                    .directory
                    .as_ref()
                    .expect("installed directory")
                    .epoch();
                tracing::info!(
                    epoch,
                    "recovered validator transport credentials from archive"
                );
            }
            Ok(())
        })
        .await?
    }

    async fn install_evidence(
        &self,
        epoch: u64,
        response: RecordResponse,
        trust: Arc<impl FinalityTrust + Send + Sync + 'static>,
    ) -> anyhow::Result<bool> {
        let archive = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut head = archive.head.lock();
            if head
                .directory
                .as_ref()
                .is_some_and(|directory| directory.epoch() >= epoch)
            {
                return Ok(false);
            }
            let expected = head
                .directory
                .as_ref()
                .map_or(Some(archive.anchor.activation_epoch), |directory| {
                    directory.epoch().checked_add(1)
                });
            anyhow::ensure!(
                expected == Some(epoch),
                "missing predecessor transport evidence"
            );
            let proof = serde_json::to_vec(&response)?;
            let directory = match head.directory.as_ref() {
                Some(previous) => {
                    archive
                        .store
                        .store_successor(previous, &proof, trust.as_ref())?
                }
                None => archive
                    .store
                    .store_activation(&archive.anchor, &proof, trust.as_ref())?,
            };
            head.predecessor = head.directory.replace(directory);
            head.needs_install = archive.live.is_some();
            archive.install_pending(&mut head)
        })
        .await?
    }

    pub(crate) async fn persist(
        &self,
        revision: LightBlock,
        record: RecordProof,
    ) -> anyhow::Result<()> {
        let epoch = self
            .successor_epoch(revision.height)
            .ok_or_else(|| anyhow::anyhow!("transport capture outside an epoch boundary"))?;
        if record.value.is_none() {
            self.require_directory(epoch);
            return Ok(());
        }
        let result = self
            .install_evidence(
                epoch,
                RecordResponse { revision, record },
                self.trust.clone(),
            )
            .await;
        if result.is_err() {
            self.require_directory(epoch);
        }
        result.map(|_| ())
    }

    pub(crate) fn refresh_source(&self) -> Option<&str> {
        self.live.as_ref()?;
        self.archive_url.as_deref()
    }

    pub(crate) async fn refresh(&self, client: &VeraClient) -> anyhow::Result<()> {
        let result = self.refresh_from_archive(client).await;
        let epoch = self
            .head
            .lock()
            .directory
            .as_ref()
            .map(TransportDirectory::epoch);
        if let (Some(committee), Some(epoch)) = (&self.trust.committee, epoch) {
            committee.trust_through(epoch, Some(client)).await?;
        }
        if !matches!(result, Ok(true)) {
            self.retry_install().await?;
        }
        result.map(|_| ())
    }

    async fn refresh_from_archive(&self, client: &VeraClient) -> anyhow::Result<bool> {
        let epoch = self
            .head
            .lock()
            .directory
            .as_ref()
            .map_or(Some(self.anchor.activation_epoch), |directory| {
                directory.epoch().checked_add(1)
            });
        let Some(epoch) = epoch else { return Ok(false) };
        let Some(response) = client.fetch_archived_transport_evidence(epoch).await? else {
            return Ok(false);
        };
        let installed = match &self.trust.committee {
            Some(committee) => match committee.trust_through(epoch - 1, Some(client)).await? {
                Some(policy) => self.install_evidence(epoch, response, policy).await?,
                None => {
                    self.install_evidence(epoch, response, self.trust.clone())
                        .await?
                }
            },
            None => {
                self.install_evidence(epoch, response, self.trust.clone())
                    .await?
            }
        };
        if installed {
            tracing::info!(
                epoch,
                "recovered validator transport credentials from archive"
            );
        }
        Ok(installed)
    }

    pub(crate) fn evidence(
        &self,
        epoch: u64,
    ) -> Result<
        Option<vera_permission::RecordResponse>,
        vera_client::administration::Mldsa65EvidenceError,
    > {
        self.store.archived_evidence(&self.anchor, epoch)
    }
}

fn activation_pin(home: &Path, evidence: &Path) -> anyhow::Result<Option<ActivationPin>> {
    match File::open(home.join("transport-activation.json")) {
        Ok(file) => Ok(Some(serde_json::from_slice(&read(file, 4096)?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !evidence.try_exists()? => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn load(
    home: &Path,
    upgrader: ValidatorUpgrader,
    genesis: BlockId,
    epoch_length: NonZeroU64,
    executed_height: u64,
    trust: Arc<TransportFinality>,
) -> anyhow::Result<Option<TransportArchive>> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        return Ok(None);
    };
    let required = executed_height
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("transport height overflow"))?
        / epoch_length;
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(&evidence);
    fs::create_dir_all(&evidence)?;
    File::open(home)?.sync_all()?;
    let mut archive = TransportArchive {
        anchor,
        store: store.clone(),
        trust: trust.clone(),
        head: Arc::default(),
        live: (!pin.capture_only).then(|| (home.to_owned(), upgrader.clone())),
        archive_url: pin.archive_url.clone(),
    };
    if pin.capture_only {
        anyhow::ensure!(
            required < anchor.activation_epoch,
            "cannot start classical discovery at or after transport activation"
        );
        return Ok(Some(archive));
    }
    if pin.through_epoch.is_none()
        && required < anchor.activation_epoch
        && !evidence.join("activation.json").try_exists()?
    {
        return Ok(Some(archive));
    }
    let epoch = required.max(
        pin.through_epoch
            .map_or(anchor.activation_epoch, NonZeroU64::get),
    );
    let pair = if let Some(url) = pin.archive_url {
        VeraClient::new(url)
            .restore_transport_pair_from_archive(&store, &anchor, epoch, trust.clone())
            .await?
    } else {
        let local = store.clone();
        let trust = trust.clone();
        tokio::task::spawn_blocking(move || local.restore_pair(&anchor, epoch, trust.as_ref()))
            .await??
    };
    // Only the tail beyond the required horizon is optional. A term-voided
    // proof inside the horizon must have been replaced or failed restore above.
    let (predecessor, directory) = tokio::task::spawn_blocking(move || {
        store.restore_local_successor_pair(pair, trust.as_ref())
    })
    .await??;
    upgrader.install_with_predecessor(home, genesis, predecessor.as_ref(), &directory)?;
    archive.head = Arc::new(parking_lot::Mutex::new(ArchiveHead {
        predecessor,
        directory: Some(directory),
        ..ArchiveHead::default()
    }));
    Ok(Some(archive))
}

/// Refresh an embedded backup's public binding from its own durable state.
/// The four recovered roots must match its independently certified history
/// head before a record from those partitions can become a credential.
#[cfg(feature = "post-quantum")]
pub(crate) async fn refresh_local_device_transport(
    context: commonware_runtime::tokio::Context,
    history: &crate::FinalizedHistory,
    home: &Path,
    device: &[u8; 32],
    index: &vera_indexer::LightBlockIndex,
    trust: &TransportFinality,
    config: vera_backend::native::NativeConfig,
) -> anyhow::Result<()> {
    use commonware_runtime::Supervisor as _;
    use vera_backend::native::{NativeDb, record_proof_at};
    use vera_domain::ModuleId;
    use vera_modules::vera::devices::device_transport_key;

    let height = history.head_height();
    if !read_cached_device_transport(home)?.is_some_and(|cached| cached.height() < height) {
        return Ok(());
    }
    let revision = history.light_block(height, index)?;
    let block = trust.finalized_block(&revision)?;
    let (acp, bulletin, vera, nonces) = config;
    let open = |context, config| async move {
        NativeDb::init(context, config, None)
            .await
            .map_err(|error| anyhow::anyhow!("opening native proof partition: {error:?}"))
    };
    let (acp, bulletin, vera, nonces) = tokio::try_join!(
        open(context.child("acp"), acp),
        open(context.child("bulletin"), bulletin),
        open(context.child("vera"), vera),
        open(context.child("nonces"), nonces),
    )?;
    let record = record_proof_at(
        [&acp, &bulletin, &vera, &nonces],
        block.module_state_root,
        ModuleId::Vera,
        &device_transport_key(device),
    )
    .await?;
    anyhow::ensure!(
        record.value.is_some(),
        "local device transport is no longer enrolled"
    );
    let response = RecordResponse { revision, record };
    let path = home.join("device-transport-proof.json");
    vera_cli::write_durable(&path, &serde_json::to_vec(&response)?)?;
    Ok(())
}

pub(crate) fn read_cached_device_transport(
    home: &Path,
) -> anyhow::Result<Option<DeviceTransportEvidence>> {
    let maximum =
        vera_domain::LIGHT_BLOCK_RESPONSE_BYTES + vera_permission::RECORD_PROOF_BYTES + 1024;
    match File::open(home.join("device-transport-proof.json")) {
        Ok(file) => Ok(Some(serde_json::from_slice(&read(file, maximum)?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read(file: File, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= max,
        "transport configuration or proof exceeds byte limit"
    );
    Ok(bytes)
}
