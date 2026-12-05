//! Durable activation and successor evidence for restoring a certificate schedule.

use std::{
    fs::{self, File},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};

use alloy_primitives::B256;
use vera_domain::{Mldsa65EpochTrust, Mldsa65TransitionTrust};
use vera_permission::RECORD_RESPONSE_BYTES;

use crate::{
    ClientError,
    administration::{Mldsa65ScheduleAnchor, verify_mldsa65_activation, verify_mldsa65_successor},
};

/// One deployment's immutable activation and successor proofs.
#[derive(Clone, Debug)]
pub struct Mldsa65EvidenceStore {
    directory: PathBuf,
}

impl Mldsa65EvidenceStore {
    /// Use an existing directory controlled by the deployment operator.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    /// Authenticate and durably install the initial activation evidence.
    pub fn store_activation(
        &self,
        anchor: &Mldsa65ScheduleAnchor,
        evidence: &[u8],
    ) -> Result<(), Mldsa65EvidenceError> {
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
        self.persist(
            &self.activation_path(),
            evidence,
            committee.checkpoint().commitment(),
            verify,
        )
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
        let verify = |bytes: &[u8]| verify_mldsa65_successor(bytes, &policy, epoch);
        let committee = verify(evidence)?;
        self.persist(
            &self.successor_path(epoch),
            evidence,
            committee.checkpoint().commitment(),
            verify,
        )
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
        let initial = read_evidence(&self.activation_path())?;
        let activation = verify_mldsa65_activation(
            &initial,
            anchor.genesis,
            anchor.epoch_length,
            &anchor.historical_key,
            anchor.activation_commitment,
        )?;
        let starting_epoch = activation.checkpoint().epoch;
        let mut policy =
            Mldsa65TransitionTrust::new(anchor.historical_key, activation, anchor.epoch_length);
        for epoch in (starting_epoch..required_through).map(|previous| previous + 1) {
            let evidence = read_evidence(&self.successor_path(epoch))?;
            let successor = verify_mldsa65_successor(&evidence, &policy, epoch)?;
            policy = policy.with_successor(successor)?;
        }
        Ok(policy)
    }

    fn activation_path(&self) -> PathBuf {
        self.directory.join("activation.json")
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
            path: path.to_owned(),
            source,
        };
        let mut staged = tempfile::NamedTempFile::new_in(&self.directory).map_err(write_error)?;
        staged.write_all(evidence).map_err(write_error)?;
        staged.as_file().sync_all().map_err(write_error)?;
        match staged.persist_noclobber(path) {
            Ok(_) => {}
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                let existing = read_evidence(path)?;
                if verify(&existing)?.checkpoint().commitment() != commitment {
                    return Err(Mldsa65EvidenceError::Conflict(path.to_owned()));
                }
            }
            Err(error) => return Err(write_error(error.error)),
        }
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(write_error)?;
        Ok(())
    }
}

fn read_evidence(path: &Path) -> Result<Vec<u8>, Mldsa65EvidenceError> {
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
    /// A local file exceeds the native record proof budget.
    #[error("ML-DSA evidence exceeds the limit at {0}")]
    TooLarge(PathBuf),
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
