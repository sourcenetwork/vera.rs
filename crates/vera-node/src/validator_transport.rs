use std::{
    fs::{self, File},
    io::{self, Read},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::checkpoint_capture::CheckpointCapture;
use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use vera_client::{
    VeraClient,
    devices::DeviceTransportEvidence,
    validator_transport::{TransportAnchor, TransportDirectory, TransportEvidenceStore},
};
use vera_domain::{
    Block, BlockId, ConsensusPublicKey, FinalityTrust, LightBlock, LightBlockError, PublicKey,
};
use vera_modules::vera::mldsa65::{TRANSPORT_CHECKPOINT_KEY, successor_transport_checkpoint_key};
use vera_permission::{RecordProof, RecordResponse};

use crate::transport_suites::TransportPublicKey;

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

impl ActivationPin {
    #[cfg(any(test, feature = "post-quantum"))]
    const fn local(
        activation_epoch: NonZeroU64,
        commitment: B256,
        through_epoch: Option<NonZeroU64>,
    ) -> Self {
        Self {
            activation_epoch,
            through_epoch,
            commitment,
            archive_url: None,
            capture_only: false,
        }
    }
}

#[derive(Default)]
struct ArchiveHead {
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
        upgrader.install(home, self.anchor.genesis, directory)?;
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
            head.directory = Some(directory);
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

#[cfg(feature = "post-quantum")]
pub(crate) fn install_takeover_boundary_proof(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    epoch: u64,
    cut: vera_domain::TermCut,
    proof: &[u8],
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        proof.len() <= vera_permission::RECORD_RESPONSE_BYTES,
        "transport proof exceeds its size limit"
    );
    let response: RecordResponse = serde_json::from_slice(proof)?;
    let boundary = trust.finalized_block(&response.revision)?;
    anyhow::ensure!(
        boundary.height == cut.height && boundary.id().0 == cut.block,
        "the certified transport proof differs from the takeover cut"
    );
    let directory = home.join("transport-evidence");
    let pin = activation_pin(home, &directory)?
        .ok_or_else(|| anyhow::anyhow!("the backup has no validator transport evidence pin"))?;
    anyhow::ensure!(
        !pin.capture_only && epoch > pin.activation_epoch.get(),
        "transport proof import requires a live successor directory"
    );
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(directory);
    let predecessor = store.restore(&anchor, epoch - 1, trust)?;
    store.store_successor(&predecessor, proof, trust)?;
    let archived = store
        .archived_evidence(&anchor, epoch)?
        .ok_or_else(|| anyhow::anyhow!("the transport successor is absent after import"))?;
    let archived = trust.finalized_block(&archived.revision)?;
    anyhow::ensure!(
        archived.height == cut.height && archived.id().0 == cut.block,
        "the installed transport proof differs from the takeover cut"
    );
    Ok(())
}

#[cfg(feature = "post-quantum")]
pub(crate) fn retired_boundary_proof(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    epoch: u64,
    cut: vera_domain::TermCut,
    trust: &impl FinalityTrust,
) -> anyhow::Result<RecordResponse> {
    let evidence = home.join("transport-evidence");
    let pin = activation_pin(home, &evidence)?
        .ok_or_else(|| anyhow::anyhow!("the incumbent has no validator transport evidence pin"))?;
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(evidence);
    let proof = store.archived_evidence(&anchor, epoch)?.ok_or_else(|| {
        anyhow::anyhow!("missing validator transport proof at the retired boundary")
    })?;
    let bytes = serde_json::to_vec(&proof)?;
    if epoch == anchor.activation_epoch {
        TransportDirectory::verify_activation(&bytes, &anchor, trust)?;
    } else {
        store
            .restore(&anchor, epoch - 1, trust)?
            .verify_successor(&bytes, trust)?;
    }
    let boundary = trust.finalized_block(&proof.revision)?;
    anyhow::ensure!(
        boundary.height == cut.height && boundary.id().0 == cut.block,
        "validator transport proof differs from the certified retirement cut",
    );
    Ok(proof)
}

/// The activation epoch and commitment of the transport pin `home` holds.
#[cfg(feature = "post-quantum")]
pub(crate) fn installed_pin(home: &Path) -> anyhow::Result<Option<(NonZeroU64, B256)>> {
    Ok(activation_pin(home, &home.join("transport-evidence"))?
        .map(|pin| (pin.activation_epoch, pin.commitment)))
}

#[cfg(feature = "post-quantum")]
pub(crate) fn prepare_pin(
    home: &Path,
    activation_epoch: NonZeroU64,
    commitment: B256,
) -> anyhow::Result<()> {
    let expected = ActivationPin::local(activation_epoch, commitment, None);
    let evidence = home.join("transport-evidence");
    if let Some(installed) = activation_pin(home, &evidence)? {
        anyhow::ensure!(
            installed == expected,
            "the existing transport pin differs from the prepared pin"
        );
        return Ok(());
    }
    vera_cli::write_durable(
        home.join("transport-activation.json"),
        &serde_json::to_vec(&expected)?,
    )?;
    Ok(())
}

#[cfg(any(test, feature = "post-quantum"))]
pub(crate) fn install_pin_bundle(
    home: &Path,
    anchor: &TransportAnchor,
    through_epoch: NonZeroU64,
    proofs: &[Vec<u8>],
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let activation_epoch = NonZeroU64::new(anchor.activation_epoch)
        .ok_or_else(|| anyhow::anyhow!("transport activation epoch must be nonzero"))?;
    let first_epoch = proofs
        .len()
        .checked_sub(1)
        .and_then(|offset| u64::try_from(offset).ok())
        .and_then(|offset| through_epoch.get().checked_sub(offset))
        .filter(|first| *first >= activation_epoch.get())
        .ok_or_else(|| {
            anyhow::anyhow!("transport proof bundle does not cover the specified epochs")
        })?;
    let expected = ActivationPin::local(activation_epoch, anchor.commitment, Some(through_epoch));
    let evidence = home.join("transport-evidence");
    let installed = activation_pin(home, &evidence)?;
    anyhow::ensure!(
        installed.as_ref().is_none_or(|installed| {
            installed.activation_epoch == expected.activation_epoch
                && installed.commitment == expected.commitment
                && installed.archive_url.is_none()
                && !installed.capture_only
        }),
        "the existing transport pin differs from the supplied pin",
    );
    anyhow::ensure!(
        installed
            .as_ref()
            .and_then(|pin| pin.through_epoch)
            .is_none_or(|prior| prior <= through_epoch),
        "cannot lower the existing transport evidence horizon",
    );
    let store = TransportEvidenceStore::new(&evidence);
    let prefix = if first_epoch == activation_epoch.get() {
        None
    } else {
        anyhow::ensure!(
            installed.is_some(),
            "transport proof suffix requires an installed pin and predecessor evidence",
        );
        Some(store.restore(anchor, first_epoch - 1, trust)?)
    };
    let mut verified = None;
    for proof in proofs {
        verified = Some(match verified.as_ref().or(prefix.as_ref()) {
            Some(previous) => previous.verify_successor(proof, trust)?,
            None => TransportDirectory::verify_activation(proof, anchor, trust)?,
        });
    }

    // A valid pin requires the entire horizon at startup. If evidence
    // persistence is interrupted, startup refuses and this install can retry.
    let pin_path = home.join("transport-activation.json");
    let pin_bytes = serde_json::to_vec(&expected)?;
    if installed.is_none() {
        vera_cli::write_durable(&pin_path, &pin_bytes)?;
    }
    fs::create_dir_all(&evidence)?;
    File::open(home)?.sync_all()?;
    let mut directory = prefix;
    for proof in proofs {
        directory = Some(match directory {
            Some(previous) => store.store_successor(&previous, proof, trust)?,
            None => store.store_activation(anchor, proof, trust)?,
        });
    }
    if installed.is_some_and(|installed| installed != expected) {
        vera_cli::write_durable(&pin_path, &pin_bytes)?;
    }
    Ok(())
}

#[cfg(feature = "post-quantum")]
pub(crate) fn verify_retirement_successor(
    home: &Path,
    epoch_length: NonZeroU64,
    identity: &PublicKey,
    term: u64,
    epoch: u64,
    evidence: Option<&[u8]>,
    trust: &vera_domain::Mldsa65TransitionTrust,
) -> anyhow::Result<()> {
    let archive = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &archive)? else {
        anyhow::ensure!(
            evidence.is_none(),
            "planned transport retirement requires an installed transport pin"
        );
        return Ok(());
    };
    let activation = pin.activation_epoch.get();
    anyhow::ensure!(
        !pin.capture_only && epoch > activation,
        "transport must be active before arming retirement"
    );
    let evidence = evidence.ok_or_else(|| {
        anyhow::anyhow!("planned retirement requires the transport successor publication")
    })?;
    let anchor = TransportAnchor {
        genesis: trust.genesis(),
        epoch_length,
        activation_epoch: activation,
        commitment: pin.commitment,
    };
    let predecessor = TransportEvidenceStore::new(archive).restore(&anchor, epoch - 1, trust)?;
    let (successor, publication) = predecessor.verify_successor_publication(evidence, trust)?;
    anyhow::ensure!(
        publication.term == term,
        "transport successor publication belongs to another term"
    );
    let key = |directory: &TransportDirectory| {
        directory
            .identities()
            .iter()
            .find(|(name, _)| name == identity)
            .map(|(_, key)| *key)
    };
    anyhow::ensure!(
        key(&predecessor).is_some()
            && key(&successor).is_some()
            && key(&predecessor) != key(&successor),
        "retirement requires a certified replacement transport key"
    );
    Ok(())
}

#[cfg(feature = "post-quantum")]
pub(crate) fn verify_active_custody(
    home: &Path,
    anchor: (BlockId, NonZeroU64),
    next_epoch: u64,
    genesis: &vera_genesis::VeraGenesis,
    identity: &PublicKey,
    seed: &crate::TransportSeed,
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        return verify_genesis_transport_custody(home, genesis, identity, seed);
    };
    let activation = pin.activation_epoch.get();
    if pin.capture_only {
        anyhow::ensure!(
            next_epoch < activation,
            "transport capture mode cannot reopen at or after activation"
        );
        return verify_genesis_transport_custody(home, genesis, identity, seed);
    }
    if pin.through_epoch.is_none()
        && next_epoch < activation
        && !evidence.join("activation.json").try_exists()?
    {
        return verify_genesis_transport_custody(home, genesis, identity, seed);
    }
    let anchor = TransportAnchor {
        genesis: anchor.0,
        epoch_length: anchor.1,
        activation_epoch: activation,
        commitment: pin.commitment,
    };
    let epoch = next_epoch.max(pin.through_epoch.map_or(activation, NonZeroU64::get));
    let store = TransportEvidenceStore::new(evidence);
    let directory = store.restore(&anchor, epoch, trust)?;
    let directory = store.restore_local_successors(directory, trust)?;
    verify_directory_transport_custody(home, &directory, identity, seed)
}

#[cfg(feature = "post-quantum")]
fn verify_genesis_transport_custody(
    home: &Path,
    genesis: &vera_genesis::VeraGenesis,
    identity: &PublicKey,
    seed: &crate::TransportSeed,
) -> anyhow::Result<()> {
    let key = genesis
        .validator_transport_keys()?
        .and_then(|mut keys| keys.remove(identity))
        .ok_or_else(|| anyhow::anyhow!("no genesis transport key for this validator"))?;
    ValidatorUpgrader::load_transport_seed(home, &key, Some(seed))?;
    Ok(())
}

#[cfg(any(test, feature = "post-quantum"))]
pub(crate) fn verify_planned_promotion(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    cut: vera_domain::TermCut,
    identity: &PublicKey,
    genesis_key: Option<&TransportPublicKey>,
    seed: Option<&crate::TransportSeed>,
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        if let Some(key) = genesis_key {
            ValidatorUpgrader::load_transport_seed(home, key, seed)?;
        } else {
            anyhow::ensure!(
                seed.is_none(),
                "a staged validator transport seed requires a certified transport directory"
            );
        }
        return Ok(());
    };
    let next_height = cut
        .height
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("transport height overflow"))?;
    let epoch = next_height / epoch_length.get();
    anyhow::ensure!(
        next_height % epoch_length.get() == 0
            && epoch >= pin.activation_epoch.get()
            && pin
                .through_epoch
                .is_none_or(|through| through.get() <= epoch)
            && !pin.capture_only,
        "planned takeover requires live pinned transport coverage at its exact epoch",
    );
    let seed =
        seed.ok_or_else(|| anyhow::anyhow!("planned takeover requires a host transport seed"))?;
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(evidence);
    let evidence = store.archived_evidence(&anchor, epoch)?.ok_or_else(|| {
        anyhow::anyhow!("planned takeover requires local certified transport boundary evidence")
    })?;
    let boundary = trust.finalized_block(&evidence.revision)?;
    anyhow::ensure!(
        boundary.height == cut.height && boundary.id().0 == cut.block,
        "the certified transport boundary differs from the takeover cut",
    );
    let evidence = serde_json::to_vec(&evidence)?;
    let directory = if epoch == anchor.activation_epoch {
        TransportDirectory::verify_activation(&evidence, &anchor, trust)?
    } else {
        store
            .restore(&anchor, epoch - 1, trust)?
            .verify_successor(&evidence, trust)?
    };
    let directory = store.restore_local_successors(directory, trust)?;
    anyhow::ensure!(
        directory.epoch() == epoch,
        "the local transport archive has advanced beyond the planned takeover cut",
    );
    verify_directory_transport_custody(home, &directory, identity, seed)
}

#[cfg(feature = "post-quantum")]
pub(crate) fn verify_recovered_promotion_transport(
    home: &Path,
    (genesis, epoch_length): (BlockId, NonZeroU64),
    epoch: u64,
    identity: &PublicKey,
    genesis_key: Option<&TransportPublicKey>,
    seed: Option<&crate::TransportSeed>,
    trust: &impl FinalityTrust,
) -> anyhow::Result<()> {
    let evidence = home.join("transport-evidence");
    let Some(pin) = activation_pin(home, &evidence)? else {
        if let Some(key) = genesis_key {
            ValidatorUpgrader::load_transport_seed(home, key, seed)?;
        } else {
            anyhow::ensure!(
                seed.is_none(),
                "a staged validator transport seed requires a certified transport directory"
            );
        }
        return Ok(());
    };
    anyhow::ensure!(
        !pin.capture_only
            && epoch >= pin.activation_epoch.get()
            && pin
                .through_epoch
                .is_none_or(|through| through.get() <= epoch),
        "recovered promotion requires live transport coverage at the current epoch",
    );
    let anchor = TransportAnchor {
        genesis,
        epoch_length,
        activation_epoch: pin.activation_epoch.get(),
        commitment: pin.commitment,
    };
    let store = TransportEvidenceStore::new(evidence);
    let directory = store.restore(&anchor, epoch, trust)?;
    let directory = store.restore_local_successors(directory, trust)?;
    anyhow::ensure!(
        directory.epoch() == epoch,
        "the local transport archive has advanced beyond the recovered head",
    );
    let seed = seed.ok_or_else(|| {
        anyhow::anyhow!("recovered promotion requires a protected validator transport seed")
    })?;
    verify_directory_transport_custody(home, &directory, identity, seed)
}

#[cfg(any(test, feature = "post-quantum"))]
fn verify_directory_transport_custody(
    home: &Path,
    directory: &TransportDirectory,
    identity: &PublicKey,
    seed: &crate::TransportSeed,
) -> anyhow::Result<()> {
    let (_, key) = directory
        .identities()
        .iter()
        .find(|(participant, _)| participant == identity)
        .ok_or_else(|| anyhow::anyhow!("no certified transport key for this validator"))?;
    let key = TransportPublicKey::decode(Copying(key))
        .map_err(|_| anyhow::anyhow!("invalid certified validator transport key"))?;
    ValidatorUpgrader::load_transport_seed(home, &key, Some(seed))?;
    Ok(())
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
        / epoch_length.get();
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
    let directory = if let Some(url) = pin.archive_url {
        VeraClient::new(url)
            .restore_transport_from_archive(&store, &anchor, epoch, trust.clone())
            .await?
    } else {
        let local = store.clone();
        let trust = trust.clone();
        tokio::task::spawn_blocking(move || local.restore(&anchor, epoch, trust.as_ref())).await??
    };
    let directory = tokio::task::spawn_blocking(move || {
        store.restore_local_successors(directory, trust.as_ref())
    })
    .await??;
    upgrader.install(home, genesis, &directory)?;
    archive.head = Arc::new(parking_lot::Mutex::new(ArchiveHead {
        directory: Some(directory),
        ..ArchiveHead::default()
    }));
    Ok(Some(archive))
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
