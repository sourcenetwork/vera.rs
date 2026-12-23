//! Certified ML-DSA validator identities for the hybrid handshake.

use std::{
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};

use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use vera_crypto::mldsa65::PUBLIC_KEY_BYTES;
use vera_domain::{BlockId, FinalityTrust, ModuleId, PublicKey};
use vera_modules::vera::mldsa65::{
    PublishedCheckpoint, TRANSPORT_CHECKPOINT_KEY, successor_transport_checkpoint_key,
};
use vera_permission::{RECORD_PROOF_BYTES, RECORD_RESPONSE_BYTES, RecordResponse};

use crate::{
    ClientError, VeraClient,
    administration_evidence::{
        Mldsa65EvidenceError, Mldsa65EvidenceStore, persist_evidence, read_evidence,
        validate_epoch_height,
    },
};

/// Deployment configuration used to verify the initial hybrid transport directory.
#[derive(Clone, Copy, Debug)]
pub struct TransportAnchor {
    /// Exact genesis identifier.
    pub genesis: BlockId,
    /// Blocks per epoch from the authenticated deployment configuration.
    pub epoch_length: NonZeroU64,
    /// First epoch required to use hybrid transport.
    pub activation_epoch: u64,
    /// Independently provisioned transport-domain publication digest.
    pub commitment: B256,
}

/// The authenticated public keys for one transport epoch.
#[derive(Debug)]
pub struct TransportDirectory {
    record: PublishedCheckpoint,
    epoch_length: NonZeroU64,
    identities: Vec<(PublicKey, [u8; PUBLIC_KEY_BYTES])>,
}

impl TransportDirectory {
    /// Install the first hybrid transport directory from bounded native record evidence.
    ///
    /// The finality policy and anchor must come from the same deployment.
    pub fn verify_activation(
        evidence: &[u8],
        anchor: &TransportAnchor,
        trust: &impl FinalityTrust,
    ) -> Result<Self, ClientError> {
        let bytes = verified_record(
            evidence,
            TRANSPORT_CHECKPOINT_KEY,
            anchor.epoch_length,
            anchor.activation_epoch,
            trust,
        )?;
        let record = decode_directory(&bytes)?;
        if record.genesis_id != anchor.genesis.0.0
            || record.epoch != anchor.activation_epoch
            || publication_digest(&record)? != anchor.commitment
        {
            return Err(ClientError::InvalidResponse(
                "transport activation differs from the configured commitment",
            ));
        }
        Self::new(record, anchor.epoch_length)
    }

    /// Verify the directory for the next epoch. A continuity record is valid only for
    /// this authenticated predecessor's unchanged bindings.
    pub fn verify_successor(
        &self,
        evidence: &[u8],
        trust: &impl FinalityTrust,
    ) -> Result<Self, ClientError> {
        let epoch = self
            .epoch()
            .checked_add(1)
            .ok_or(ClientError::InvalidResponse("transport epoch overflow"))?;
        let bytes = verified_record(
            evidence,
            &successor_transport_checkpoint_key(epoch),
            self.epoch_length,
            epoch,
            trust,
        )?;
        let record = if bytes.len() == 32 {
            let mut expected = self.record.clone();
            expected.epoch = epoch;
            if publication_digest(&expected)?.as_slice() != bytes.as_ref() {
                return Err(ClientError::InvalidResponse(
                    "transport continuity differs from the approved predecessor",
                ));
            }
            expected
        } else {
            decode_directory(&bytes)?
        };
        if record.epoch != epoch || record.genesis_id != self.record.genesis_id {
            return Err(ClientError::InvalidResponse(
                "transport successor deployment or epoch differs",
            ));
        }
        Self::new(record, self.epoch_length)
    }

    /// Authenticate an explicit successor publication before its predecessor boundary.
    /// Boundary consumers still use [Self::verify_successor] to verify the exact cut.
    /// In a home the publication must be certified by the device that holds the
    /// certifying block's term, as `trust`'s [`vera_domain::HomeTerms`] know it.
    pub fn verify_successor_publication(
        &self,
        evidence: &[u8],
        trust: &vera_domain::Mldsa65TransitionTrust,
    ) -> Result<(Self, vera_domain::Block), ClientError> {
        let epoch = self
            .epoch()
            .checked_add(1)
            .ok_or(ClientError::InvalidResponse("transport epoch overflow"))?;
        let boundary = epoch
            .checked_mul(self.epoch_length.get())
            .and_then(|height| height.checked_sub(1))
            .ok_or(ClientError::InvalidResponse(
                "transport epoch boundary overflow",
            ))?;
        if evidence.len() > RECORD_RESPONSE_BYTES {
            return Err(vera_permission::PermissionError::Limit.into());
        }
        let response: RecordResponse = serde_json::from_slice(evidence)?;
        vera_permission::encoded_size(&response.revision, vera_domain::LIGHT_BLOCK_RESPONSE_BYTES)?;
        let (block, signer) = trust.finalized_for_successor(&response.revision, epoch)?;
        // A home's listed device that does not hold the term publishes no directory.
        if let Some(signer) = &signer {
            trust.home_terms().certifies(signer, true)?;
        }
        if block.height >= boundary
            || block.context.round.epoch().get().checked_add(1) != Some(epoch)
        {
            return Err(ClientError::InvalidResponse(
                "transport successor requires a publication in the predecessor epoch before its boundary",
            ));
        }
        response.record.verify(
            block.module_state_root,
            ModuleId::Vera,
            &successor_transport_checkpoint_key(epoch),
            RECORD_PROOF_BYTES,
        )?;
        let bytes = response.record.value.ok_or(ClientError::InvalidResponse(
            "missing transport successor publication",
        ))?;
        let record = decode_directory(&bytes)?;
        if record.epoch != epoch
            || record.genesis_id != self.record.genesis_id
            || trust.genesis().0.0 != record.genesis_id
        {
            return Err(ClientError::InvalidResponse(
                "transport successor deployment or epoch differs",
            ));
        }
        Ok((Self::new(record, self.epoch_length)?, block))
    }

    /// Epoch whose peers these credentials authenticate.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.record.epoch
    }

    /// Registered handshake keys in ascending stable peer identity order.
    #[must_use]
    pub fn identities(&self) -> &[(PublicKey, [u8; PUBLIC_KEY_BYTES])] {
        &self.identities
    }

    fn new(record: PublishedCheckpoint, epoch_length: NonZeroU64) -> Result<Self, ClientError> {
        let identities = record
            .validators
            .iter()
            .map(|member| {
                let identity = PublicKey::decode(Copying(&member.identity)).map_err(|_| {
                    ClientError::InvalidResponse("invalid validator transport identity")
                })?;
                Ok((identity, member.public_key))
            })
            .collect::<Result<_, ClientError>>()?;
        Ok(Self {
            record,
            epoch_length,
            identities,
        })
    }
}

fn verified_record(
    evidence: &[u8],
    key: &[u8],
    epoch_length: NonZeroU64,
    epoch: u64,
    trust: &impl FinalityTrust,
) -> Result<alloy_primitives::Bytes, ClientError> {
    if evidence.len() > RECORD_RESPONSE_BYTES {
        return Err(vera_permission::PermissionError::Limit.into());
    }
    let proof: RecordResponse = serde_json::from_slice(evidence)?;
    let boundary = epoch
        .checked_mul(epoch_length.get())
        .and_then(|height| height.checked_sub(1))
        .ok_or(ClientError::InvalidResponse(
            "transport epoch boundary overflow",
        ))?;
    if proof.revision.height != boundary || !proof.revision.descendants.is_empty() {
        return Err(ClientError::InvalidResponse(
            "transport directory requires direct finality at the predecessor boundary",
        ));
    }
    vera_permission::encoded_size(&proof.revision, vera_domain::LIGHT_BLOCK_RESPONSE_BYTES)?;
    let block = trust.finalized_block(&proof.revision)?;
    if block.height != boundary || block.context.round.epoch().get().checked_add(1) != Some(epoch) {
        return Err(ClientError::InvalidResponse(
            "transport proof finalized in the wrong epoch",
        ));
    }
    proof.record.verify(
        block.module_state_root,
        ModuleId::Vera,
        key,
        RECORD_PROOF_BYTES,
    )?;
    proof.record.value.ok_or(ClientError::InvalidResponse(
        "missing validator transport record",
    ))
}

fn decode_directory(bytes: &[u8]) -> Result<PublishedCheckpoint, ClientError> {
    PublishedCheckpoint::decode(bytes)
        .map_err(|_| ClientError::InvalidResponse("invalid validator transport record"))
}

fn publication_digest(record: &PublishedCheckpoint) -> Result<B256, ClientError> {
    record
        .transport_publication_digest()
        .map(B256::from)
        .map_err(|_| ClientError::InvalidResponse("invalid validator transport binding"))
}

/// Durable native proof archive for one deployment's transport directory.
#[derive(Clone, Debug)]
pub struct TransportEvidenceStore {
    directory: PathBuf,
}

impl TransportEvidenceStore {
    /// Use an existing directory controlled by the deployment operator.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    /// Authenticate the exact epoch range requested by local configuration.
    pub fn restore(
        &self,
        anchor: &TransportAnchor,
        through_epoch: u64,
        trust: &impl FinalityTrust,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        self.restore_pair(anchor, through_epoch, trust)
            .map(|(_, directory)| directory)
    }

    /// Authenticate the requested epoch and retain its predecessor for peer suite continuity.
    pub fn restore_pair(
        &self,
        anchor: &TransportAnchor,
        through_epoch: u64,
        trust: &impl FinalityTrust,
    ) -> Result<(Option<TransportDirectory>, TransportDirectory), Mldsa65EvidenceError> {
        validate_horizon(anchor, through_epoch)?;
        let mut predecessor = None;
        let mut directory = TransportDirectory::verify_activation(
            &read_evidence(&self.path(anchor, anchor.activation_epoch))?,
            anchor,
            trust,
        )?;
        // After a handover the last pair may need committees already pruned.
        // Find the first void boundary under its still-trusted predecessor.
        if !trust
            .home_terms()
            .is_some_and(|terms| terms.newest().is_some())
            && let Some((previous, current)) =
                self.restore_cached_pair(anchor, through_epoch, trust)?
        {
            return Ok((Some(previous), current));
        }
        for epoch in anchor.activation_epoch..through_epoch {
            let next = self.restore_successor(&directory, epoch + 1, trust)?;
            predecessor = Some(directory);
            directory = next;
        }
        Ok((predecessor, directory))
    }

    /// Restore the most recent directory pair from authenticated boundary proofs.
    /// The normalized directory files are only hints for compact continuity
    /// records. Each hint is checked against the independently verified proof.
    fn restore_cached_pair(
        &self,
        anchor: &TransportAnchor,
        epoch: u64,
        trust: &impl FinalityTrust,
    ) -> Result<Option<(TransportDirectory, TransportDirectory)>, Mldsa65EvidenceError> {
        if epoch <= anchor.activation_epoch {
            return Ok(None);
        }
        let recover = |epoch| -> Result<Option<TransportDirectory>, Mldsa65EvidenceError> {
            let evidence = read_evidence(&self.path(anchor, epoch))?;
            let value = verified_record(
                &evidence,
                &successor_transport_checkpoint_key(epoch),
                anchor.epoch_length,
                epoch,
                trust,
            )?;
            let record = if value.len() == 32 {
                let hint = match read_evidence(&self.directory_path(epoch)) {
                    Ok(bytes) => match decode_directory(&bytes) {
                        Ok(record) => record,
                        Err(_) => return Ok(None),
                    },
                    Err(_) => return Ok(None),
                };
                if publication_digest(&hint)?.as_slice() != value.as_ref() {
                    return Ok(None);
                }
                hint
            } else {
                decode_directory(&value)?
            };
            if record.epoch != epoch || record.genesis_id != anchor.genesis.0.0 {
                return Err(ClientError::InvalidResponse(
                    "transport successor deployment or epoch differs",
                )
                .into());
            }
            Ok(Some(TransportDirectory::new(record, anchor.epoch_length)?))
        };
        if epoch - 1 == anchor.activation_epoch {
            return Ok(None);
        }
        let Some(previous) = recover(epoch - 1)? else {
            return Ok(None);
        };
        let current =
            previous.verify_successor(&read_evidence(&self.path(anchor, epoch))?, trust)?;
        self.remember_directory(&previous);
        self.remember_directory(&current);
        Ok(Some((previous, current)))
    }

    fn directory_path(&self, epoch: u64) -> PathBuf {
        self.directory.join(format!("directory-{epoch:020}.bin"))
    }

    fn remember_directory(&self, directory: &TransportDirectory) {
        use std::io::Write as _;

        let path = self.directory_path(directory.epoch());
        let write = || -> std::io::Result<()> {
            let bytes = borsh::to_vec(&directory.record)?;
            if read_evidence(&path).is_ok_and(|existing| existing == bytes) {
                return Ok(());
            }
            let mut staged = tempfile::NamedTempFile::new_in(&self.directory)?;
            staged.write_all(&bytes)?;
            staged.as_file().sync_all()?;
            staged.persist(&path)?;
            std::fs::File::open(&self.directory)?.sync_all()
        };
        if let Err(error) = write() {
            tracing::warn!(%error, epoch = directory.epoch(), "cannot cache normalized transport directory");
        }
    }

    fn restore_successor(
        &self,
        previous: &TransportDirectory,
        epoch: u64,
        trust: &impl FinalityTrust,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        use vera_domain::LightBlockError::{ConflictingTermCut, VoidedTerm};

        let path = self.successor_path(epoch);
        let evidence = read_evidence(&path)?;
        match previous.verify_successor(&evidence, trust) {
            Err(ClientError::Finalization(
                error @ (VoidedTerm { .. } | ConflictingTermCut { .. }),
            )) => {
                // Both stores use the same epoch filenames and newest-first deletion.
                // Directory hints cannot authenticate a record without its proof.
                let removed =
                    Mldsa65EvidenceStore::new(&self.directory).remove_successors_from(epoch)?;
                tracing::warn!(epoch, removed, %error, "removed transport evidence a term voided");
                Err(Mldsa65EvidenceError::Read {
                    path,
                    source: std::io::Error::new(std::io::ErrorKind::NotFound, error),
                })
            }
            result => {
                let next = result?;
                self.remember_directory(&next);
                Ok(next)
            }
        }
    }

    /// Extend an authenticated directory through consecutive local proofs.
    ///
    /// A missing or term-voided successor ends the durable prefix. Any other invalid
    /// successor prevents startup instead of silently restoring retired keys.
    pub fn restore_local_successors(
        &self,
        directory: TransportDirectory,
        trust: &impl FinalityTrust,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        self.restore_local_successor_pair((None, directory), trust)
            .map(|(_, directory)| directory)
    }

    /// Extend the authenticated pair through consecutive local proofs.
    pub fn restore_local_successor_pair(
        &self,
        (mut predecessor, mut directory): (Option<TransportDirectory>, TransportDirectory),
        trust: &impl FinalityTrust,
    ) -> Result<(Option<TransportDirectory>, TransportDirectory), Mldsa65EvidenceError> {
        while let Some(epoch) = directory.epoch().checked_add(1) {
            match self.restore_successor(&directory, epoch, trust) {
                Ok(next) => {
                    predecessor = Some(directory);
                    directory = next;
                }
                Err(error) if error.is_missing() => break,
                Err(error) => return Err(error),
            }
        }
        Ok((predecessor, directory))
    }

    /// Verify and durably retain the activation record obtained at finalization.
    pub fn store_activation(
        &self,
        anchor: &TransportAnchor,
        evidence: &[u8],
        trust: &impl FinalityTrust,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        self.install(
            &self.path(anchor, anchor.activation_epoch),
            evidence,
            |bytes| TransportDirectory::verify_activation(bytes, anchor, trust),
        )
    }

    /// Verify and durably retain the next record under its established predecessor.
    pub fn store_successor(
        &self,
        predecessor: &TransportDirectory,
        evidence: &[u8],
        trust: &impl FinalityTrust,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        let epoch = predecessor
            .epoch()
            .checked_add(1)
            .ok_or(ClientError::InvalidResponse("transport epoch overflow"))?;
        let directory = self.install(&self.successor_path(epoch), evidence, |bytes| {
            predecessor.verify_successor(bytes, trust)
        })?;
        self.remember_directory(&directory);
        Ok(directory)
    }

    fn install(
        &self,
        path: &Path,
        evidence: &[u8],
        verify: impl Fn(&[u8]) -> Result<TransportDirectory, ClientError>,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        let verified = verify(evidence)?;
        persist_evidence(&self.directory, path, evidence, |existing| {
            if verify(existing)?.record != verified.record {
                return Err(Mldsa65EvidenceError::Conflict(path.to_owned()));
            }
            Ok(())
        })?;
        Ok(verified)
    }

    /// Return a stored proof for the exact epoch. Archive consumers must verify it.
    pub fn archived_evidence(
        &self,
        anchor: &TransportAnchor,
        epoch: u64,
    ) -> Result<Option<RecordResponse>, Mldsa65EvidenceError> {
        if epoch < anchor.activation_epoch {
            return Ok(None);
        }
        match read_evidence(&self.path(anchor, epoch)) {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(ClientError::from)?,
            )),
            Err(error) if error.is_missing() => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn path(&self, anchor: &TransportAnchor, epoch: u64) -> PathBuf {
        if epoch == anchor.activation_epoch {
            self.directory.join("activation.json")
        } else {
            self.successor_path(epoch)
        }
    }

    fn successor_path(&self, epoch: u64) -> PathBuf {
        self.directory.join(format!("epoch-{epoch:020}.json"))
    }
}

impl VeraClient {
    /// Retrieve missing transport proofs and verify each under deployment finality.
    ///
    /// The configured horizon and pin are independent of the archive. Every
    /// verified proof is synced before proceeding. An invalid local proof
    /// stops recovery instead of being replaced with material from the network.
    /// A node that retains no transport archive serves no transport evidence,
    /// so a proof missing locally ends recovery from it with `MissingArchivedEpoch`.
    pub async fn restore_transport_from_archive(
        &self,
        store: &TransportEvidenceStore,
        anchor: &TransportAnchor,
        through_epoch: u64,
        trust: Arc<impl FinalityTrust + Send + Sync + 'static>,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        self.restore_transport_pair_from_archive(store, anchor, through_epoch, trust)
            .await
            .map(|(_, directory)| directory)
    }

    /// Restore the requested epoch and its predecessor from local or archived evidence.
    pub async fn restore_transport_pair_from_archive(
        &self,
        store: &TransportEvidenceStore,
        anchor: &TransportAnchor,
        through_epoch: u64,
        trust: Arc<impl FinalityTrust + Send + Sync + 'static>,
    ) -> Result<(Option<TransportDirectory>, TransportDirectory), Mldsa65EvidenceError> {
        validate_horizon(anchor, through_epoch)?;
        let local = store.clone();
        let local_anchor = *anchor;
        let local_trust = trust.clone();
        match tokio::task::spawn_blocking(move || {
            local.restore_pair(&local_anchor, through_epoch, local_trust.as_ref())
        })
        .await?
        {
            Ok(pair) => return Ok(pair),
            Err(error) if error.is_missing() => {}
            Err(error) => return Err(error),
        }
        let mut predecessor = None;
        let mut directory: Option<TransportDirectory> = None;
        for epoch in anchor.activation_epoch..=through_epoch {
            let anchor = *anchor;
            let local = store.clone();
            let policy = trust.clone();
            let (previous, restored) = tokio::task::spawn_blocking(move || {
                let result = directory.as_ref().map_or_else(
                    || local.restore(&anchor, epoch, policy.as_ref()),
                    |previous| local.restore_successor(previous, epoch, policy.as_ref()),
                );
                (directory, result)
            })
            .await?;
            let (previous, next) = match restored {
                Ok(next) => (previous, next),
                Err(error) if error.is_missing() => {
                    let evidence = self.archived_transport_proof(epoch).await?;
                    let local = store.clone();
                    let policy = trust.clone();
                    tokio::task::spawn_blocking(move || {
                        let next = match &previous {
                            Some(previous) => {
                                local.store_successor(previous, &evidence, policy.as_ref())?
                            }
                            None => local.store_activation(&anchor, &evidence, policy.as_ref())?,
                        };
                        Ok::<_, Mldsa65EvidenceError>((previous, next))
                    })
                    .await??
                }
                Err(error) => return Err(error),
            };
            predecessor = previous;
            directory = Some(next);
        }
        Ok((
            predecessor,
            directory.expect("the validated horizon includes activation"),
        ))
    }

    async fn archived_transport_proof(&self, epoch: u64) -> Result<Vec<u8>, Mldsa65EvidenceError> {
        let proof = self
            .fetch_archived_transport_evidence(epoch)
            .await?
            .ok_or(Mldsa65EvidenceError::MissingArchivedEpoch(epoch))?;
        Ok(serde_json::to_vec(&proof).map_err(ClientError::from)?)
    }

    /// Fetch the bounded transport publication for one epoch.
    ///
    /// Verify the returned evidence against a pinned activation or verified
    /// predecessor before accepting the directory.
    pub async fn fetch_archived_transport_evidence(
        &self,
        epoch: u64,
    ) -> Result<Option<RecordResponse>, ClientError> {
        self.rpc_call_bounded(
            "vera_getMldsa65TransportEvidence",
            serde_json::json!([format!("{epoch:#x}")]),
            RECORD_RESPONSE_BYTES + 1024,
        )
        .await
    }
}

const fn validate_horizon(anchor: &TransportAnchor, through_epoch: u64) -> Result<(), ClientError> {
    if anchor.activation_epoch == 0 || through_epoch < anchor.activation_epoch {
        return Err(ClientError::InvalidResponse(
            "invalid transport proof horizon",
        ));
    }
    validate_epoch_height(anchor.epoch_length, through_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::fixture::{Certified, key};
    use vera_domain::{
        CommitteeScheme, HomeTerms, Mldsa65EpochTrust, Mldsa65TransitionTrust, TermChange, TermCut,
        testing::MldsaTestDeployment,
    };
    use vera_modules::vera::mldsa65::ValidatorKey;

    #[test]
    fn a_home_cut_voids_only_the_superseded_transport_tail() {
        let genesis = B256::repeat_byte(7);
        let home = MldsaTestDeployment::new(
            genesis,
            CommitteeScheme::HomeMlDsa65,
            4,
            &[(key(1).0, [11; 32]), (key(2).0, [12; 32])],
        );
        let creator = home.index_of(&key(1).0);
        let backup = home.index_of(&key(2).0);
        let committee = |epoch| {
            let checkpoint = home.checkpoint(epoch);
            Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap()
        };
        let terms = HomeTerms::new(home.checkpoint(0).validators[creator].0.clone());
        let length = NonZeroU64::new(4).unwrap();
        let trust = Mldsa65TransitionTrust::post_quantum_only(committee(0), length)
            .with_home_terms(terms.clone())
            .with_successor(committee(1))
            .unwrap();
        let directory = |epoch| PublishedCheckpoint {
            genesis_id: genesis.0,
            epoch,
            scheme: CommitteeScheme::MlDsa65,
            validators: vec![ValidatorKey {
                identity: key(1).0,
                public_key: [9; PUBLIC_KEY_BYTES],
            }],
        };
        let anchor = TransportAnchor {
            genesis: home.genesis(),
            epoch_length: length,
            activation_epoch: 1,
            commitment: publication_digest(&directory(1)).unwrap(),
        };
        let proof = |epoch, term, signer| {
            let target = if epoch == 1 {
                TRANSPORT_CHECKPOINT_KEY.to_vec()
            } else {
                successor_transport_checkpoint_key(epoch)
            };
            let state = Certified::with_record_proofs(
                vec![(target.clone(), borsh::to_vec(&directory(epoch)).unwrap())],
                vec![target],
            );
            let height = epoch * 4 - 1;
            serde_json::to_vec(&RecordResponse {
                revision: state
                    .home_term_evidence(&home, height, term, signer)
                    .revision,
                record: state
                    .hybrid_term_evidence(height, term)
                    .credentials
                    .remove(0),
            })
            .unwrap()
        };
        let disk = tempfile::tempdir().unwrap();
        let store = TransportEvidenceStore::new(disk.path());
        let activation = store
            .store_activation(&anchor, &proof(1, 0, creator), &trust)
            .unwrap();
        let old = proof(2, 0, creator);
        store.store_successor(&activation, &old, &trust).unwrap();
        assert_eq!(store.restore(&anchor, 2, &trust).unwrap().epoch(), 2);
        for height in [6, 7] {
            let held = trust
                .clone()
                .with_home_terms(terms.clone().holding(TermChange {
                    genesis_id: genesis,
                    term: 1,
                    holder: key(2),
                    cut: TermCut {
                        height,
                        block: B256::repeat_byte(3),
                    },
                }));
            std::fs::write(store.successor_path(2), &old).unwrap();
            std::fs::write(store.successor_path(4), b"tail after gap").unwrap();
            let pair = store.restore_pair(&anchor, 1, &held).unwrap();
            assert_eq!(
                store
                    .restore_local_successor_pair(pair, &held)
                    .unwrap()
                    .1
                    .epoch(),
                1
            );
            assert!(!store.successor_path(4).exists());
            assert!(store.restore(&anchor, 2, &held).unwrap_err().is_missing());
        }
        let held = trust.with_home_terms(terms.holding(TermChange {
            genesis_id: genesis,
            term: 1,
            holder: key(2),
            cut: TermCut {
                height: 6,
                block: B256::repeat_byte(3),
            },
        }));
        std::fs::write(store.successor_path(2), b"corrupt").unwrap();
        assert!(!store.restore(&anchor, 2, &held).unwrap_err().is_missing());
        assert!(store.successor_path(2).exists());
        std::fs::write(store.successor_path(2), old).unwrap();
        assert!(store.restore(&anchor, 2, &held).unwrap_err().is_missing());
        store
            .store_successor(&activation, &proof(2, 1, backup), &held)
            .unwrap();
        assert_eq!(store.restore(&anchor, 2, &held).unwrap().epoch(), 2);
    }
}
