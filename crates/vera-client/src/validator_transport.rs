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
        Mldsa65EvidenceError, persist_evidence, read_evidence, validate_epoch_height,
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
        validate_horizon(anchor, through_epoch)?;
        let mut directory = TransportDirectory::verify_activation(
            &read_evidence(&self.path(anchor, anchor.activation_epoch))?,
            anchor,
            trust,
        )?;
        for epoch in anchor.activation_epoch..through_epoch {
            directory = directory
                .verify_successor(&read_evidence(&self.path(anchor, epoch + 1))?, trust)?;
        }
        Ok(directory)
    }

    /// Extend an authenticated directory through consecutive local proofs.
    ///
    /// A missing successor ends the durable prefix. An unreadable or invalid
    /// successor prevents startup instead of silently restoring retired keys.
    pub fn restore_local_successors(
        &self,
        mut directory: TransportDirectory,
        trust: &impl FinalityTrust,
    ) -> Result<TransportDirectory, Mldsa65EvidenceError> {
        while let Some(epoch) = directory.epoch().checked_add(1) {
            match read_evidence(&self.successor_path(epoch)) {
                Ok(evidence) => directory = directory.verify_successor(&evidence, trust)?,
                Err(error) if error.is_missing() => break,
                Err(error) => return Err(error),
            }
        }
        Ok(directory)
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
        self.install(&self.successor_path(epoch), evidence, |bytes| {
            predecessor.verify_successor(bytes, trust)
        })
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
        validate_horizon(anchor, through_epoch)?;
        let mut directory: Option<TransportDirectory> = None;
        for epoch in anchor.activation_epoch..=through_epoch {
            let path = store.path(anchor, epoch);
            let local = path.clone();
            let (evidence, missing) =
                match tokio::task::spawn_blocking(move || read_evidence(&local)).await? {
                    Ok(evidence) => (evidence, false),
                    Err(error) if error.is_missing() => {
                        (self.archived_transport_proof(epoch).await?, true)
                    }
                    Err(error) => return Err(error),
                };
            let trust = trust.clone();
            let anchor = *anchor;
            let store = store.clone();
            let previous = directory;
            directory = Some(
                tokio::task::spawn_blocking(move || {
                    let verify = |bytes: &[u8]| {
                        previous.as_ref().map_or_else(
                            || {
                                TransportDirectory::verify_activation(
                                    bytes,
                                    &anchor,
                                    trust.as_ref(),
                                )
                            },
                            |directory| directory.verify_successor(bytes, trust.as_ref()),
                        )
                    };
                    if missing {
                        store.install(&path, &evidence, verify)
                    } else {
                        Ok(verify(&evidence)?)
                    }
                })
                .await??,
            );
        }
        Ok(directory.expect("the validated horizon includes activation"))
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
