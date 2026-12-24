//! Durable activation and successor evidence for restoring a certificate schedule.

use std::{
    fs::{self, File},
    io::{self, Read as _, Write as _},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};

use alloy_primitives::B256;
use parking_lot::RwLock;
use vera_domain::{
    Block, BlockId, FinalityTrust, HomeTerms, LightBlock, LightBlockError, Mldsa65EpochTrust,
    Mldsa65TransitionTrust,
};
use vera_permission::{RECORD_RESPONSE_BYTES, RecordResponse};

use crate::{
    ClientError, VeraClient,
    administration::{Mldsa65ScheduleAnchor, verify_mldsa65_activation, verify_mldsa65_successor},
};

/// One deployment's immutable activation and successor proofs.
///
/// For a home the store also holds what its owner knows of the home's terms:
/// a successor committee that differs from its predecessor is accepted only
/// when the device that holds the certifying block's term signed it.
#[derive(Clone, Debug)]
pub struct Mldsa65EvidenceStore {
    directory: PathBuf,
    home: Arc<RwLock<HomeTerms>>,
}

impl Mldsa65EvidenceStore {
    /// Use a directory whose parent is controlled by the deployment operator.
    /// The first verified proof creates the directory if it is missing.
    ///
    /// The store knows no term of a home until [`Self::with_home_terms`] or
    /// [`Self::hold_term`] gives it one, so a home's schedule extends only
    /// by unchanged committees.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            home: Arc::default(),
        }
    }

    /// Judge the certifier of a home's next committee against `terms`: the
    /// home's creator, from its genesis record, and the changes of the term
    /// certificates the caller verified.
    #[must_use]
    pub fn with_home_terms(self, terms: HomeTerms) -> Self {
        *self.home.write() = terms;
        self
    }

    /// An independently scoped store for evidence already held on local disk.
    #[must_use]
    pub fn for_local_restore(&self) -> Self {
        Self::new(self.directory.clone()).with_home_terms(self.home_terms().from_followed_device())
    }

    /// Hold `change`, the change of a term certificate the caller verified.
    /// Every clone of the store judges later evidence against it.
    pub fn hold_term(&self, change: vera_domain::TermChange) {
        self.home.write().hold(change);
    }

    /// The terms of the home this store judges a successor's certifier against.
    #[must_use]
    pub fn home_terms(&self) -> HomeTerms {
        self.home.read().clone()
    }

    /// Delete the successor evidence of `epoch` and of every later epoch.
    ///
    /// For an owner that established that this evidence certifies blocks its
    /// own finalized history does not hold: a later term voided them. Returns
    /// how many records were deleted.
    pub fn remove_successors_from(&self, epoch: u64) -> Result<usize, Mldsa65EvidenceError> {
        self.prune_successors(epoch, File::sync_all)
    }

    fn prune_successors(
        &self,
        epoch: u64,
        mut sync: impl FnMut(&File) -> io::Result<()>,
    ) -> Result<usize, Mldsa65EvidenceError> {
        let write_error = |source| Mldsa65EvidenceError::Write {
            path: self.directory.clone(),
            source,
        };
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(write_error(error)),
        };
        let mut successors = Vec::new();
        for entry in entries {
            let entry = entry.map_err(write_error)?;
            let name = entry.file_name();
            let Some(number) = name
                .to_str()
                .and_then(|name| name.strip_prefix("epoch-"))
                .and_then(|name| name.strip_suffix(".json"))
            else {
                continue;
            };
            if number.len() == 20
                && let Ok(next) = number.parse::<u64>()
                && next >= epoch
            {
                successors.push(next);
            }
        }
        successors.sort_unstable_by(|a, b| b.cmp(a));
        let directory = File::open(&self.directory).map_err(write_error)?;
        // A previous attempt may have unlinked the tail but failed to sync it.
        sync(&directory).map_err(write_error)?;
        let mut removed = 0;
        for next in successors {
            match fs::remove_file(self.successor_path(next)) {
                Ok(()) => removed += 1,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(write_error(error)),
            }
            // A crash must not leave a successor without its predecessor.
            sync(&directory).map_err(write_error)?;
        }
        Ok(removed)
    }

    fn policy(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        activation: Mldsa65EpochTrust,
    ) -> Mldsa65TransitionTrust {
        Mldsa65TransitionTrust::new(anchor.historical_key, activation, anchor.epoch_length)
            .with_home_terms(self.home_terms())
    }

    /// Authenticate and durably install the initial activation evidence.
    pub fn store_activation(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        evidence: &[u8],
    ) -> Result<(), Mldsa65EvidenceError> {
        self.install_activation(anchor, evidence, None).map(|_| ())
    }

    /// Authenticate and durably install a home's committee of epoch 0, which
    /// its genesis record lists, as the schedule's activation.
    ///
    /// `record` is the borsh-encoded committee; the anchor's commitment is
    /// the one derived from the genesis record.
    pub fn store_genesis_activation(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        record: &[u8],
    ) -> Result<(), Mldsa65EvidenceError> {
        let verify = |bytes: &[u8]| {
            vera_permission::mldsa65::verify_mldsa65_genesis_activation(
                bytes,
                anchor.genesis,
                anchor.activation_commitment,
            )
            .map_err(ClientError::from)
        };
        let committee = verify(record)?;
        self.persist(
            &self.genesis_activation_path(),
            record,
            committee.checkpoint().commitment(),
            verify,
        )
    }

    fn install_activation(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        evidence: &[u8],
        expected_epoch: Option<u64>,
    ) -> Result<Mldsa65EpochTrust, Mldsa65EvidenceError> {
        let verify = |bytes: &[u8]| {
            verify_mldsa65_activation(
                bytes,
                anchor.genesis,
                anchor.epoch_length,
                &anchor.historical_key,
                anchor.activation_commitment,
            )
        };
        let committee = verify(evidence)?;
        let certified = committee.checkpoint().epoch;
        if let Some(configured) = expected_epoch
            && configured != certified
        {
            return Err(Mldsa65EvidenceError::ActivationEpoch {
                configured,
                certified,
            });
        }
        self.persist(
            &self.activation_path(),
            evidence,
            committee.checkpoint().commitment(),
            verify,
        )?;
        Ok(committee)
    }

    /// Authenticate and durably install a successor under its stored predecessor.
    pub fn store_successor(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        epoch: u64,
        evidence: &[u8],
    ) -> Result<(), Mldsa65EvidenceError> {
        let predecessor = epoch
            .checked_sub(1)
            .ok_or(vera_domain::LightBlockError::UntrustedFinalityEpoch(epoch))
            .map_err(ClientError::from)?;
        let policy = self.restore(anchor, predecessor)?;
        self.store_successor_under(&policy, epoch, evidence)
            .map(|_| ())
    }

    /// Authenticate a successor under `policy`, which already holds its
    /// predecessor, and durably install it. The caller extends `policy` with
    /// the committee returned, so one verification admits the evidence.
    pub fn store_successor_under(
        &self,
        policy: &Mldsa65TransitionTrust,
        epoch: u64,
        evidence: &[u8],
    ) -> Result<Mldsa65EpochTrust, Mldsa65EvidenceError> {
        let verify = |bytes: &[u8]| verify_mldsa65_successor(bytes, policy, epoch);
        let committee = verify(evidence)?;
        self.persist(
            &self.successor_path(epoch),
            evidence,
            committee.checkpoint().commitment(),
            verify,
        )?;
        Ok(committee)
    }

    /// Restore every authenticated committee through `required_through`.
    ///
    /// The caller obtains the required epoch from its recovery target. Reads stop at
    /// that epoch so future evidence cannot change the restored policy commitment.
    pub fn restore(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        required_through: u64,
    ) -> Result<Mldsa65TransitionTrust, Mldsa65EvidenceError> {
        let activation = self.read_activation(anchor)?;
        let starting_epoch = activation.checkpoint().epoch;
        let mut policy = self.policy(anchor, activation);
        for epoch in (starting_epoch..required_through).map(|previous| previous + 1) {
            let evidence = self.read_successor(epoch)?;
            let successor = verify_mldsa65_successor(&evidence, &policy, epoch)?;
            policy = policy.with_successor(successor)?;
        }
        Ok(policy)
    }

    /// Recover the contiguous schedule before opening consensus archives.
    ///
    /// A node that has yet to reach activation can start without an activation
    /// proof. Once the proof exists, authenticate it and every contiguous
    /// successor, including evidence durably saved ahead of the execution
    /// cursor. A gap at or below the required epoch stops recovery.
    pub fn restore_for_startup(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        activation_epoch: u64,
        required_through: u64,
    ) -> Result<Option<Mldsa65TransitionTrust>, Mldsa65EvidenceError> {
        let activation = match self.read_activation(anchor) {
            Ok(activation) => activation,
            Err(error) if required_through < activation_epoch && error.is_missing() => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let certified = activation.checkpoint().epoch;
        if certified != activation_epoch {
            return Err(Mldsa65EvidenceError::ActivationEpoch {
                configured: activation_epoch,
                certified,
            });
        }
        let mut policy = self.policy(anchor, activation);
        let mut next = activation_epoch.checked_add(1);
        while let Some(epoch) = next {
            let bytes = match self.read_successor(epoch) {
                Ok(bytes) => bytes,
                Err(error) if epoch > required_through && error.is_missing() => break,
                Err(error) => return Err(error),
            };
            let successor = verify_mldsa65_successor(&bytes, &policy, epoch)?;
            policy = policy.with_successor(successor)?;
            next = epoch.checked_add(1);
        }
        Ok(Some(policy))
    }

    fn read_activation(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
    ) -> Result<Mldsa65EpochTrust, Mldsa65EvidenceError> {
        match read_evidence(&self.genesis_activation_path()) {
            Ok(record) => {
                return Ok(vera_permission::mldsa65::verify_mldsa65_genesis_activation(
                    &record,
                    anchor.genesis,
                    anchor.activation_commitment,
                )
                .map_err(ClientError::from)?);
            }
            Err(error) if error.is_missing() => {}
            Err(error) => return Err(error),
        }
        let initial = read_evidence(&self.activation_path())?;
        Ok(verify_mldsa65_activation(
            &initial,
            anchor.genesis,
            anchor.epoch_length,
            &anchor.historical_key,
            anchor.activation_commitment,
        )?)
    }

    /// Read an archived proof for transport to another verifier.
    ///
    /// The recipient must authenticate it under its own deployment trust.
    pub fn archived_evidence(
        &self,
        activation_epoch: u64,
        epoch: u64,
    ) -> Result<Option<RecordResponse>, Mldsa65EvidenceError> {
        let path = match epoch.cmp(&activation_epoch) {
            std::cmp::Ordering::Less => return Ok(None),
            std::cmp::Ordering::Equal => self.activation_path(),
            std::cmp::Ordering::Greater => self.successor_path(epoch),
        };
        match read_evidence(&path) {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(ClientError::from)?,
            )),
            Err(error) if error.is_missing() => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn genesis_activation_path(&self) -> PathBuf {
        self.directory.join("genesis-committee.bin")
    }

    fn activation_path(&self) -> PathBuf {
        self.directory.join("activation.json")
    }

    pub(crate) fn read_successor(&self, epoch: u64) -> Result<Vec<u8>, Mldsa65EvidenceError> {
        read_evidence(&self.successor_path(epoch))
    }

    fn successor_path(&self, epoch: u64) -> PathBuf {
        self.directory.join(format!("epoch-{epoch:020}.json"))
    }

    fn persist(
        &self,
        path: &Path,
        evidence: &[u8],
        commitment: B256,
        verify: impl FnOnce(&[u8]) -> Result<Mldsa65EpochTrust, ClientError>,
    ) -> Result<(), Mldsa65EvidenceError> {
        let write_error = |source| Mldsa65EvidenceError::Write {
            path: self.directory.clone(),
            source,
        };
        match fs::create_dir(&self.directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(write_error(error)),
        }
        persist_evidence(&self.directory, path, evidence, |existing| {
            if verify(existing)?.checkpoint().commitment() != commitment {
                return Err(Mldsa65EvidenceError::Conflict(path.to_owned()));
            }
            Ok(())
        })?;
        if let Some(parent) = self.directory.parent() {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(write_error)?;
        }
        Ok(())
    }
}

pub(crate) const MAX_LIVE_ARCHIVE_STEPS: usize = 64;

/// A verification policy that can install archived successor committees online.
///
/// Every update extends the same verified deployment schedule. A claimed height
/// can trigger bounded proof recovery and supplies no authority for the update.
pub struct Mldsa65LiveFinality {
    policy: Arc<RwLock<LiveSchedule>>,
    hybrid_term: RwLock<Option<u64>>,
    archive: Option<Arc<VeraClient>>,
    store: Mldsa65EvidenceStore,
    refresh: Arc<tokio::sync::Mutex<()>>,
    archive_guard: Option<Arc<dyn Send + Sync>>,
}

enum LiveSchedule {
    Pending {
        anchor: Box<Mldsa65ScheduleAnchor>,
        activation_epoch: u64,
    },
    Certified(Box<Mldsa65TransitionTrust>),
}

impl LiveSchedule {
    const fn genesis(&self) -> BlockId {
        match self {
            Self::Pending { anchor, .. } => anchor.genesis,
            Self::Certified(policy) => policy.genesis(),
        }
    }

    fn latest_epoch(&self) -> Option<u64> {
        match self {
            Self::Pending { .. } => None,
            Self::Certified(policy) => Some(policy.latest_epoch()),
        }
    }
}

impl std::fmt::Debug for Mldsa65LiveFinality {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let policy = self.policy.read();
        formatter
            .debug_struct("Mldsa65LiveFinality")
            .field("genesis", &policy.genesis())
            .field("latest_epoch", &policy.latest_epoch())
            .finish_non_exhaustive()
    }
}

impl Mldsa65LiveFinality {
    /// Keep a restored schedule live using the same deployment's proof archive.
    #[must_use]
    pub fn new(
        policy: Mldsa65TransitionTrust,
        archive: Arc<VeraClient>,
        store: Mldsa65EvidenceStore,
    ) -> Self {
        Self {
            policy: Arc::new(RwLock::new(LiveSchedule::Certified(Box::new(policy)))),
            archive: Some(archive),
            store,
            hybrid_term: RwLock::default(),
            refresh: Arc::new(tokio::sync::Mutex::new(())),
            archive_guard: None,
        }
    }

    /// Start with a trusted transition pin before its checkpoint has finalized.
    /// Only historical BLS certificates can verify until the pinned checkpoint is installed.
    #[must_use]
    pub fn from_local_pin(
        anchor: Mldsa65ScheduleAnchor,
        activation_epoch: std::num::NonZeroU64,
        store: Mldsa65EvidenceStore,
    ) -> Self {
        Self {
            policy: Arc::new(RwLock::new(LiveSchedule::Pending {
                anchor: Box::new(anchor),
                activation_epoch: activation_epoch.get(),
            })),
            archive: None,
            store,
            hybrid_term: RwLock::default(),
            refresh: Arc::new(tokio::sync::Mutex::new(())),
            archive_guard: None,
        }
    }

    /// Hold the caller's archive claim through background verification and durable writes.
    /// A write in progress retains the claim even if the refresh future is cancelled.
    #[must_use]
    pub fn with_archive_guard(mut self, guard: Arc<dyn Send + Sync>) -> Self {
        self.archive_guard = Some(guard);
        self
    }

    /// Identity of the independently pinned deployment.
    #[must_use]
    pub fn genesis(&self) -> BlockId {
        self.policy.read().genesis()
    }

    /// Check against the first hybrid handoff observed by any client of this schedule.
    pub fn check_classical(
        &self,
        certificate: &vera_domain::TermCertificate,
    ) -> Result<(), vera_domain::TermError> {
        if let Some(term) = *self.hybrid_term.read() {
            certificate.check_after_hybrid(term)?;
        }
        Ok(())
    }

    /// Serialize installation with the downgrade check across clients.
    pub fn hold_classical(
        &self,
        certificate: &vera_domain::TermCertificate,
    ) -> Result<(), Mldsa65EvidenceError> {
        let hybrid = self.hybrid_term.read();
        if let Some(term) = *hybrid {
            certificate
                .check_after_hybrid(term)
                .map_err(ClientError::from)?;
        }
        self.hold_term(certificate.change)
    }

    /// Record a verified hybrid term even across later operator recoveries.
    pub fn hold_hybrid_term(
        &self,
        change: vera_domain::TermChange,
    ) -> Result<(), Mldsa65EvidenceError> {
        let mut hybrid = self.hybrid_term.write();
        self.hold_term(change)?;
        hybrid.get_or_insert(change.term);
        Ok(())
    }

    /// Hold `change`, the change of a term certificate the caller verified:
    /// a home's later committees are judged against it.
    pub fn hold_term(&self, change: vera_domain::TermChange) -> Result<(), Mldsa65EvidenceError> {
        let mut schedule = self.policy.write();
        if let LiveSchedule::Certified(policy) = &mut *schedule {
            let mut candidate = policy.clone();
            // A partial restore can leave the next committee only on disk.
            // Authenticate it under the predecessor before comparing cut hashes.
            if let Some(epoch) = candidate.missing_boundary_successor(change.cut)
                && (candidate.home_terms().newest() == Some(&change)
                    || !candidate
                        .home_terms()
                        .changes()
                        .any(|known| known.term == change.term))
            {
                match self.store.read_successor(epoch) {
                    Ok(bytes) => {
                        // Only an authenticated successor can survive the cut.
                        // Invalid cached evidence cannot veto a verified handoff.
                        if let Ok(successor) = verify_mldsa65_successor(&bytes, &candidate, epoch)
                            && successor.certified_at(change.cut)
                        {
                            candidate.insert_successor(successor)?;
                        }
                    }
                    Err(error) if error.is_missing() => {}
                    Err(error) => return Err(error),
                }
            }
            let replay = candidate.home_terms().newest() == Some(&change);
            if let Some(first) = candidate.hold_term_and_prune(change) {
                if replay {
                    self.restore_replayed_tail(&mut candidate, first)?;
                } else {
                    self.store.remove_successors_from(first)?;
                }
            }
            **policy = *candidate;
        }
        self.store.hold_term(change);
        Ok(())
    }

    // A partial restore leaves unexamined successors on disk. Only discard a
    // tail at a known invalid link, never at the work limit.
    fn restore_replayed_tail(
        &self,
        policy: &mut Mldsa65TransitionTrust,
        first: u64,
    ) -> Result<(), Mldsa65EvidenceError> {
        for _ in 0..MAX_LIVE_ARCHIVE_STEPS {
            let Some(epoch) = policy.latest_epoch().checked_add(1) else {
                break;
            };
            let bytes = match self.store.read_successor(epoch) {
                Ok(bytes) => bytes,
                Err(error) if error.is_missing() => break,
                Err(error) => return Err(error),
            };
            let Ok(successor) = verify_mldsa65_successor(&bytes, policy, epoch) else {
                if epoch >= first {
                    self.store.remove_successors_from(epoch)?;
                }
                break;
            };
            policy.insert_successor(successor)?;
        }
        Ok(())
    }

    /// Fetch and verify a bounded sequence of committees through the target epoch.
    ///
    /// Returns whether the target is covered. Each admitted proof is durable,
    /// so a caller can resume its verified prefix after a timeout or a missing proof.
    pub async fn refresh_through(&self, epoch: u64) -> Result<bool, Mldsa65EvidenceError> {
        for _ in 0..MAX_LIVE_ARCHIVE_STEPS {
            if !self.refresh_one(epoch).await? {
                return Ok(true);
            }
        }
        Ok(self
            .policy
            .read()
            .latest_epoch()
            .is_some_and(|latest| latest >= epoch))
    }

    /// Fetch the next contiguous committee if it is needed through `epoch`.
    ///
    /// Returns true when this call installed a new committee. Concurrent
    /// refreshes are serialized, including during the durable write.
    pub async fn refresh_one(&self, epoch: u64) -> Result<bool, Mldsa65EvidenceError> {
        let update = Arc::clone(&self.refresh).lock_owned().await;
        let (next, activation) = match &*self.policy.read() {
            LiveSchedule::Pending {
                anchor,
                activation_epoch,
            } if epoch >= *activation_epoch => (*activation_epoch, Some(**anchor)),
            LiveSchedule::Certified(policy) if epoch > policy.latest_epoch() => {
                (policy.latest_epoch() + 1, None)
            }
            _ => return Ok(false),
        };
        let archived = match &self.archive {
            Some(archive) => Some(archive.archived_mldsa65_proof(next).await?),
            None => None,
        };
        let policy = Arc::clone(&self.policy);
        let store = self.store.clone();
        let archive_guard = self.archive_guard.clone();
        tokio::task::spawn_blocking(move || {
            let _update = update;
            let _archive_guard = archive_guard;
            let proof = match archived {
                Some(bytes) => bytes,
                None if activation.is_some() => read_evidence(&store.activation_path())?,
                None => read_evidence(&store.successor_path(next))?,
            };
            if let Some(anchor) = activation {
                let committee = store.install_activation(&anchor, &proof, Some(next))?;
                let mut policy = policy.write();
                *policy = LiveSchedule::Certified(Box::new(store.policy(&anchor, committee)));
            } else {
                // Read the terms under the policy lock. A handoff must not
                // prune this boundary between verification and insertion.
                let mut policy = policy.write();
                let LiveSchedule::Certified(schedule) = &mut *policy else {
                    unreachable!("the refresh guard prevents an activation change");
                };
                let terms = store.home_terms();
                if terms != HomeTerms::unknown() {
                    schedule.set_home_terms(terms);
                }
                let committee = store.store_successor_under(schedule, next, &proof)?;
                schedule.insert_successor(committee)?;
            }
            Ok(true)
        })
        .await?
    }
}

impl FinalityTrust for Mldsa65LiveFinality {
    fn home_terms(&self) -> Option<HomeTerms> {
        match &*self.policy.read() {
            LiveSchedule::Certified(policy) => FinalityTrust::home_terms(&**policy),
            LiveSchedule::Pending { .. } => None,
        }
    }

    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        match &*self.policy.read() {
            LiveSchedule::Pending {
                anchor,
                activation_epoch,
            } => vera_domain::verify_before_mldsa65_activation(
                light,
                &anchor.historical_key,
                anchor.epoch_length,
                *activation_epoch,
            ),
            LiveSchedule::Certified(policy) => policy.finalized_block(light),
        }
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        match &*self.policy.read() {
            LiveSchedule::Certified(policy) => policy.finalized_block_signed(light),
            LiveSchedule::Pending {
                anchor,
                activation_epoch,
            } => vera_domain::verify_before_mldsa65_activation(
                light,
                &anchor.historical_key,
                anchor.epoch_length,
                *activation_epoch,
            )
            .map(|block| (block, None)),
        }
    }
}

impl VeraClient {
    /// Install and restore the authenticated committee schedule from a proof archive.
    ///
    /// The anchor and activation epoch come from trusted deployment configuration.
    /// The archive supplies evidence only. Each accepted prefix is durable before
    /// the next request, so a retry can resume after a missing proof or connection
    /// failure. Existing corrupt evidence stops recovery. A node without ML-DSA
    /// finality serves no committee evidence, so a proof missing locally ends
    /// recovery from it with `MissingArchivedEpoch`.
    pub async fn restore_mldsa65_from_archive(
        &self,
        store: &Mldsa65EvidenceStore,
        anchor: &Mldsa65ScheduleAnchor,
        activation_epoch: u64,
        required_through: u64,
    ) -> Result<Mldsa65TransitionTrust, Mldsa65EvidenceError> {
        validate_epoch_height(anchor.epoch_length, required_through.max(activation_epoch))?;
        let (store, anchor) = (store.clone(), *anchor);
        let local = store.clone();
        let existing = tokio::task::spawn_blocking(move || {
            if activation_epoch == 0 {
                // A home's genesis committee comes from its genesis record,
                // never from an archive.
                return local.restore(&anchor, 0).map(Some);
            }
            local.restore_for_startup(&anchor, activation_epoch, 0)
        })
        .await??;
        let mut policy = match existing {
            Some(policy) => policy,
            None => {
                let bytes = self.archived_mldsa65_proof(activation_epoch).await?;
                let local = store.clone();
                let activation = tokio::task::spawn_blocking(move || {
                    local.install_activation(&anchor, &bytes, Some(activation_epoch))
                })
                .await??;
                store.policy(&anchor, activation)
            }
        };
        let restored = policy.latest_epoch();
        for predecessor in restored..required_through {
            let epoch = predecessor + 1;
            let bytes = self.archived_mldsa65_proof(epoch).await?;
            let local = store.clone();
            policy = tokio::task::spawn_blocking(move || {
                let successor = local.store_successor_under(&policy, epoch, &bytes)?;
                Ok::<_, Mldsa65EvidenceError>(policy.with_successor(successor)?)
            })
            .await??;
        }
        Ok(policy)
    }

    /// Establish ML-DSA-65 finality from a deployment's genesis record and
    /// its activation pin, fetching committee evidence from this node.
    ///
    /// The node supplies evidence only: the activation committee must match
    /// the pin's commitment and be certified under the genesis key, and each
    /// later committee through `through_epoch` under the committee before it.
    /// The result verifies revisions up to the end of `through_epoch`; a
    /// verifier that follows the deployment past it uses
    /// [`Mldsa65LiveFinality`]. Nothing is written to disk.
    ///
    /// A node that has not finalized the activation record yet answers
    /// [`Mldsa65EvidenceError::MissingArchivedEpoch`] for the pin's epoch.
    pub async fn mldsa65_finality(
        &self,
        genesis: &vera_domain::GenesisTrust,
        pin: &vera_domain::Mldsa65ActivationPin,
        through_epoch: u64,
    ) -> Result<Mldsa65TransitionTrust, Mldsa65EvidenceError> {
        validate_epoch_height(genesis.epoch_length, through_epoch.max(pin.epoch))?;
        let evidence = self.archived_mldsa65_proof(pin.epoch).await?;
        let mut policy = vera_permission::mldsa65::verify_mldsa65_activation_from_genesis(
            &evidence, genesis, pin,
        )
        .map_err(ClientError::from)?;
        for epoch in pin.epoch + 1..=through_epoch {
            let evidence = self.archived_mldsa65_proof(epoch).await?;
            let successor =
                vera_permission::mldsa65::verify_mldsa65_successor(&evidence, &policy, epoch)
                    .map_err(ClientError::from)?;
            policy.insert_successor(successor)?;
        }
        Ok(policy)
    }

    /// Fetch one bounded committee proof. The returned evidence is unverified.
    /// Verify it against the pinned activation or the preceding committee before use.
    pub async fn archived_mldsa65_proof(
        &self,
        epoch: u64,
    ) -> Result<Vec<u8>, Mldsa65EvidenceError> {
        let response: Option<RecordResponse> = self
            .rpc_call_bounded(
                "vera_getMldsa65CommitteeEvidence",
                serde_json::json!([format!("{epoch:#x}")]),
                RECORD_RESPONSE_BYTES + 1024,
            )
            .await?;
        let response = response.ok_or(Mldsa65EvidenceError::MissingArchivedEpoch(epoch))?;
        Ok(serde_json::to_vec(&response).map_err(ClientError::from)?)
    }
}

pub(crate) const fn validate_epoch_height(
    epoch_length: NonZeroU64,
    epoch: u64,
) -> Result<(), ClientError> {
    if epoch.checked_mul(epoch_length.get()).is_none() {
        return Err(ClientError::InvalidResponse(
            "required epoch exceeds the block height range",
        ));
    }
    Ok(())
}

pub(crate) fn persist_evidence(
    directory: &Path,
    path: &Path,
    evidence: &[u8],
    verify_existing: impl FnOnce(&[u8]) -> Result<(), Mldsa65EvidenceError>,
) -> Result<(), Mldsa65EvidenceError> {
    let write_error = |source| Mldsa65EvidenceError::Write {
        path: path.to_owned(),
        source,
    };
    let mut staged = tempfile::NamedTempFile::new_in(directory).map_err(write_error)?;
    staged.write_all(evidence).map_err(write_error)?;
    staged.as_file().sync_all().map_err(write_error)?;
    match staged.persist_noclobber(path) {
        Ok(_) => {}
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            verify_existing(&read_evidence(path)?)?;
        }
        Err(error) => return Err(write_error(error.error)),
    }
    File::open(directory)
        .and_then(|dir| dir.sync_all())
        .map_err(write_error)?;
    Ok(())
}

pub(crate) fn read_evidence(path: &Path) -> Result<Vec<u8>, Mldsa65EvidenceError> {
    let read_error = |source| Mldsa65EvidenceError::Read {
        path: path.to_owned(),
        source,
    };
    let metadata = fs::symlink_metadata(path).map_err(read_error)?;
    if !metadata.is_file() {
        return Err(read_error(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular evidence file",
        )));
    }
    let file = File::open(path).map_err(read_error)?;
    if file.metadata().map_err(read_error)?.len() > RECORD_RESPONSE_BYTES as u64 {
        return Err(Mldsa65EvidenceError::TooLarge(path.to_owned()));
    }
    let mut evidence = Vec::new();
    file.take(RECORD_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut evidence)
        .map_err(read_error)?;
    if evidence.len() > RECORD_RESPONSE_BYTES {
        return Err(Mldsa65EvidenceError::TooLarge(path.to_owned()));
    }
    Ok(evidence)
}

/// Failure to authenticate, read, or durably write a schedule proof.
#[derive(Debug, thiserror::Error)]
pub enum Mldsa65EvidenceError {
    /// The file is absent, unreadable, or not a regular file.
    #[error("cannot read ML-DSA evidence at {path}: {source}")]
    Read {
        /// Record path.
        path: PathBuf,
        /// File-system error.
        source: io::Error,
    },
    /// Writing or syncing the evidence failed.
    #[error("cannot persist ML-DSA evidence at {path}: {source}")]
    Write {
        /// Destination path.
        path: PathBuf,
        /// File-system error.
        source: io::Error,
    },
    /// The archive holds no proof for a required epoch.
    #[error("ML-DSA archive has no proof for epoch {0}")]
    MissingArchivedEpoch(u64),
    /// A local file exceeds the native record proof budget.
    #[error("ML-DSA evidence exceeds the limit at {0}")]
    TooLarge(PathBuf),
    /// The certified activation epoch differs from the provisioned epoch.
    #[error(
        "configured ML-DSA activation epoch {configured} differs from certified epoch {certified}"
    )]
    ActivationEpoch {
        /// Epoch from trusted deployment configuration.
        configured: u64,
        /// Epoch authenticated by the pinned proof.
        certified: u64,
    },
    /// An existing proof authorizes a different committee.
    #[error("conflicting authenticated ML-DSA evidence at {0}")]
    Conflict(PathBuf),
    /// The worker that would authenticate and persist the evidence did not finish.
    #[error("ML-DSA evidence worker failed: {0}")]
    Worker(#[from] tokio::task::JoinError),
    /// The native proof does not authenticate the requested committee.
    #[error(transparent)]
    Evidence(#[from] ClientError),
    /// The committee cannot extend the verified schedule.
    #[error(transparent)]
    Schedule(#[from] vera_domain::Mldsa65CheckpointError),
}

impl Mldsa65EvidenceError {
    pub(crate) fn is_missing(&self) -> bool {
        matches!(self, Self::Read { source, .. } if source.kind() == io::ErrorKind::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519};
    use vera_domain::{CommitteeScheme, Mldsa65Checkpoint, TermChange, TermCut};

    #[test]
    fn failed_tail_sync_preserves_the_predecessor_until_retry() {
        let temporary = tempfile::tempdir().unwrap();
        let store = Mldsa65EvidenceStore::new(temporary.path());
        for epoch in 1..=3 {
            fs::write(store.successor_path(epoch), b"evidence").unwrap();
        }
        let result = store.prune_successors(2, |_| {
            if store.successor_path(3).exists() {
                Ok(())
            } else {
                Err(io::Error::other("directory sync failed"))
            }
        });
        assert!(matches!(result, Err(Mldsa65EvidenceError::Write { .. })));
        assert!(!store.successor_path(3).exists());
        assert!(store.successor_path(2).exists());
        assert_eq!(store.remove_successors_from(2).unwrap(), 1);
        assert!(store.successor_path(1).exists());
        assert!(
            store
                .prune_successors(2, |_| Err(io::Error::other("sync")))
                .is_err()
        );
    }

    #[test]
    fn live_handoff_removes_every_superseded_successor_file() {
        check_handoff_cleanup(3, 2, false);
    }

    #[test]
    fn handoff_after_a_partial_restore_prunes_unloaded_successors() {
        check_handoff_cleanup(1, 2, false);
    }

    #[test]
    fn invalid_disk_evidence_cannot_veto_a_boundary_handoff() {
        check_handoff_cleanup(1, 3, false);
    }

    #[test]
    fn a_restored_term_still_cleans_up_stale_disk_evidence() {
        check_handoff_cleanup(1, 3, true);
    }

    fn check_handoff_cleanup(restored_through: u64, height: u64, restored_term: bool) {
        let temporary = tempfile::tempdir().unwrap();
        let device = ed25519::PrivateKey::from_seed(17).public_key();
        let genesis = BlockId(B256::repeat_byte(7));
        let voter = vera_crypto::mldsa65::SigningKey::from_seed(&[1; 32]).public_key();
        let committee = |epoch| {
            let checkpoint = Mldsa65Checkpoint {
                genesis,
                epoch,
                scheme: CommitteeScheme::HomeMlDsa65,
                validators: vec![(device.clone(), voter)],
            };
            Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap()
        };
        let store = Mldsa65EvidenceStore::new(temporary.path())
            .with_home_terms(HomeTerms::new(device.clone()));
        let mut schedule =
            Mldsa65TransitionTrust::post_quantum_only(committee(0), NonZeroU64::new(2).unwrap())
                .with_home_terms(store.home_terms());
        for epoch in 1..=3 {
            if epoch <= restored_through {
                schedule.insert_successor(committee(epoch)).unwrap();
            }
            fs::write(store.successor_path(epoch), b"superseded evidence").unwrap();
        }
        fs::write(store.successor_path(5), b"superseded evidence after a gap").unwrap();
        let first = TermChange {
            genesis_id: genesis.0,
            term: 1,
            holder: B256::from_slice(device.as_ref()),
            cut: TermCut {
                height,
                block: B256::repeat_byte(3),
            },
        };
        assert_eq!(
            schedule.missing_boundary_successor(TermCut {
                height: 9,
                ..first.cut
            }),
            None
        );
        if restored_term {
            schedule = schedule.with_home_terms(store.home_terms().holding(first));
        }
        let live = Mldsa65LiveFinality::new(
            schedule,
            Arc::new(VeraClient::new("http://127.0.0.1:1")),
            store.clone(),
        );
        live.hold_hybrid_term(first).unwrap();
        assert!(store.successor_path(1).exists());
        for epoch in [2, 3, 5] {
            assert!(!store.successor_path(epoch).exists());
        }
        assert_eq!(live.policy.read().latest_epoch(), Some(1));
        if restored_term {
            let mut restored = Mldsa65TransitionTrust::post_quantum_only(
                committee(0),
                NonZeroU64::new(2).unwrap(),
            )
            .with_home_terms(store.home_terms());
            for epoch in 1..=3 {
                restored.insert_successor(committee(epoch)).unwrap();
            }
            assert_eq!(restored.hold_term_and_prune(first), Some(4));
            assert_eq!(restored.latest_epoch(), 3);
            let conflicting = TermChange {
                holder: B256::ZERO,
                ..first
            };
            assert_eq!(restored.hold_term_and_prune(conflicting), None);
        }
        let operator =
            vera_domain::TermCertificate::by_operators(TermChange { term: 2, ..first }, vec![]);
        live.hold_classical(&operator).unwrap();
        let downgrade = vera_domain::TermCertificate::by_devices(
            TermChange { term: 3, ..first },
            vec![vera_domain::DeviceApproval {
                device: first.holder,
                signature: alloy_primitives::FixedBytes::ZERO,
            }],
        );
        assert!(matches!(
            live.check_classical(&downgrade),
            Err(vera_domain::TermError::AfterHybridTerm { term: 1 })
        ));
        assert!(live.hold_classical(&downgrade).is_err());
    }
}
