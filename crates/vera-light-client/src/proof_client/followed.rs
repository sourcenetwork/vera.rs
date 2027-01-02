//! An ML-DSA-65 schedule that follows committee rotations through the node it
//! reads from, keeping what it verified in memory.

mod history;

use std::sync::Arc;

use parking_lot::{RwLock, RwLockUpgradableReadGuard};
use vera_domain::{
    Block, BlockId, FinalityTrust, LightBlock, LightBlockError, Mldsa65TransitionTrust,
};
use vera_permission::{
    CertifiedHybridTerm, HYBRID_TERM_CERTIFICATE_RESPONSE_BYTES, RECORD_RESPONSE_BYTES,
    RecordResponse,
    mldsa65::{EvidenceError, verify_mldsa65_successor},
};

use crate::transport::{AcpTransport, TransportError};

/// Most committees one refresh installs.
const MAX_STEPS: usize = 64;

/// Why a followed schedule could not reach an epoch.
#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    /// The node has no committee evidence for the epoch.
    #[error("the node has no ML-DSA-65 committee evidence for epoch {0}")]
    MissingEpoch(u64),
    /// The evidence could not be fetched.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The evidence did not decode as a record response.
    #[error("committee evidence for epoch {epoch} is malformed: {source}")]
    Malformed {
        /// The epoch asked for.
        epoch: u64,
        /// The decoding failure.
        source: serde_json::Error,
    },
    /// The evidence did not verify under the committee before it.
    #[error("committee evidence for epoch {epoch} does not verify: {source}")]
    Unverified {
        /// The epoch asked for.
        epoch: u64,
        /// The verification failure.
        source: vera_permission::mldsa65::EvidenceError,
    },
    /// Historical term authorization did not extend the held deployment.
    #[error("invalid term history: {0}")]
    History(&'static str),
    /// The device approvals or their proofs at the handoff cut failed verification.
    #[error("hybrid handoff does not verify: {0}")]
    Handoff(#[from] vera_permission::HybridTermProofError),
    /// The current certified device list could not authorize the handoff.
    #[error("current devices do not authorize the handoff: {0}")]
    Devices(#[from] vera_domain::TermError),
    /// The current device-list proof did not verify.
    #[error("current device-list proof does not verify: {0}")]
    DeviceEvidence(#[from] vera_permission::PermissionError),
    /// The verified committee does not extend the schedule.
    #[error("committee for epoch {epoch} does not extend the schedule: {source}")]
    Rejected {
        /// The epoch asked for.
        epoch: u64,
        /// The schedule's refusal.
        source: vera_domain::Mldsa65CheckpointError,
    },
}

/// A verified ML-DSA-65 schedule that extends itself one committee at a time.
///
/// It starts from a schedule whose activation the caller authenticated (for
/// instance with [`vera_permission::mldsa65::verify_mldsa65_activation`] and
/// its configured pin). When a revision is certified in an epoch it does not
/// trust yet, it asks the node for `vera_getMldsa65CommitteeEvidence` of each
/// missing epoch in order and admits a committee only when the committee
/// before it certified it. The node supplies evidence, not trust.
///
/// Nothing is persisted: a client built again starts from the schedule it is
/// given. Unlike `Mldsa65LiveFinality`, which keeps its evidence in files, it
/// builds for WebAssembly.
pub struct FollowedSchedule {
    schedule: RwLock<Mldsa65TransitionTrust>,
    transport: Arc<dyn AcpTransport>,
    refresh: futures::lock::Mutex<()>,
    pub(super) devices: Arc<RwLock<Option<super::term::Listed>>>,
    hybrid_term: RwLock<Option<u64>>,
    recovered: RwLock<Vec<crate::term::CertifiedTerm>>,
}

impl std::fmt::Debug for FollowedSchedule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let schedule = self.schedule.read();
        formatter
            .debug_struct("FollowedSchedule")
            .field("genesis", &schedule.genesis())
            .field("latest_epoch", &schedule.latest_epoch())
            .finish_non_exhaustive()
    }
}

impl FollowedSchedule {
    /// Follow from `schedule`, fetching later committees through `transport`.
    pub fn new(schedule: Mldsa65TransitionTrust, transport: Arc<dyn AcpTransport>) -> Self {
        Self {
            schedule: RwLock::new(schedule),
            transport,
            refresh: futures::lock::Mutex::new(()),
            devices: Arc::default(),
            hybrid_term: RwLock::default(),
            recovered: RwLock::default(),
        }
    }

    pub(super) fn observe_devices(&self, listed: &super::term::Listed) {
        let mut devices = self.devices.write();
        if devices
            .as_ref()
            .is_none_or(|held| (listed.term, listed.height) >= (held.term, held.height))
        {
            *devices = Some(listed.clone());
        }
    }

    pub(super) fn check_classical(
        &self,
        certificate: &vera_domain::TermCertificate,
    ) -> Result<(), vera_domain::TermError> {
        if let Some(term) = *self.hybrid_term.read() {
            certificate.check_after_hybrid(term)?;
        }
        Ok(())
    }

    pub(super) fn hold_classical(
        &self,
        certificate: &vera_domain::TermCertificate,
    ) -> Result<(), vera_domain::TermError> {
        let hybrid = self.hybrid_term.read();
        if let Some(term) = *hybrid {
            certificate.check_after_hybrid(term)?;
        }
        self.hold_term(certificate.change);
        Ok(())
    }

    /// Hold an independently verified hybrid change and retain its downgrade ratchet.
    pub fn hold_hybrid_term(&self, change: vera_domain::TermChange) {
        let mut hybrid = self.hybrid_term.write();
        self.hold_term(change);
        hybrid.get_or_insert(change.term);
    }

    /// Hold `change`, the change of a term certificate the caller verified:
    /// a home's later committees are judged against it.
    pub fn hold_term(&self, change: vera_domain::TermChange) {
        self.schedule.write().hold_term(change);
    }

    /// Identity of the deployment the schedule's pin names.
    pub fn genesis(&self) -> BlockId {
        self.schedule.read().genesis()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn local_authority(
        &self,
    ) -> Option<(vera_domain::Mldsa65EpochTrust, vera_domain::PublicKey)> {
        let schedule = self.schedule.read();
        let checkpoint = schedule.checkpoint_at(schedule.latest_epoch())?;
        if checkpoint.scheme != vera_domain::CommitteeScheme::HomeMlDsa65 {
            return None;
        }
        let holder = schedule.home_terms().current()?;
        let epoch =
            vera_domain::Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint.clone())
                .ok()?
                .with_home_terms(schedule.home_terms().clone());
        Some((epoch, holder))
    }

    /// Newest epoch whose committee the schedule holds.
    pub fn latest_epoch(&self) -> u64 {
        self.schedule.read().latest_epoch()
    }

    /// Fetch and verify the committees through `epoch`, ordinarily at most 64 per call.
    /// A handoff verifies its entire tentative schedule through the current device-list proof
    /// before publishing the candidate.
    /// Returns whether `epoch` is covered. Committees admitted before a failure
    /// stay admitted. Concurrent refreshes run one after another.
    pub async fn refresh_through(&self, epoch: u64) -> Result<bool, FollowError> {
        self.refresh_through_at(epoch, 0).await
    }

    pub(super) async fn refresh_through_at(
        &self,
        epoch: u64,
        minimum_height: u64,
    ) -> Result<bool, FollowError> {
        let _refresh = self.refresh.lock().await;
        for _ in 0..MAX_STEPS {
            let next = self.latest_epoch() + 1;
            if next > epoch {
                return Ok(true);
            }
            self.install(next, minimum_height).await?;
        }
        Ok(self.latest_epoch() >= epoch)
    }

    async fn evidence(&self, epoch: u64) -> Result<Vec<u8>, FollowError> {
        let response = self
            .transport
            .call(
                "vera_getMldsa65CommitteeEvidence",
                serde_json::json!([format!("{epoch:#x}")]),
                RECORD_RESPONSE_BYTES + 1024,
            )
            .await?;
        let response: Option<RecordResponse> = serde_json::from_value(response)
            .map_err(|source| FollowError::Malformed { epoch, source })?;
        let response = response.ok_or(FollowError::MissingEpoch(epoch))?;
        serde_json::to_vec(&response).map_err(|source| FollowError::Malformed { epoch, source })
    }

    async fn install(&self, epoch: u64, minimum_height: u64) -> Result<(), FollowError> {
        let evidence = self.evidence(epoch).await?;
        let Err(error) = self.install_verified(epoch, &evidence) else {
            return Ok(());
        };
        let FollowError::Unverified {
            source:
                EvidenceError::Finalization(LightBlockError::TermNotCertified { term, certified }),
            ..
        } = &error
        else {
            return Err(error);
        };
        if term <= certified {
            return Err(error);
        }
        if self
            .recover_history(*term, Some(epoch), minimum_height)
            .await?
        {
            return Ok(());
        }
        // Older nodes serve only their latest hybrid authorization.
        let response = match self
            .transport
            .call(
                "vera_getHybridTermCertificate",
                serde_json::json!([]),
                HYBRID_TERM_CERTIFICATE_RESPONSE_BYTES,
            )
            .await
        {
            Err(TransportError::Rpc { code: -32601, .. }) => return Err(error),
            response => response?,
        };
        let Some(proof): Option<CertifiedHybridTerm> = serde_json::from_value(response)
            .map_err(|source| FollowError::Malformed { epoch, source })?
        else {
            return Err(error);
        };
        if proof.certificate.change.term != *term {
            return Err(error);
        }
        self.install_after_handoff(epoch, &evidence, &proof, error, minimum_height)
            .await
    }

    fn install_verified(&self, epoch: u64, evidence: &[u8]) -> Result<(), FollowError> {
        let schedule = self.schedule.upgradable_read();
        let committee = verify_mldsa65_successor(evidence, &schedule, epoch)
            .map_err(|source| FollowError::Unverified { epoch, source })?;
        RwLockUpgradableReadGuard::upgrade(schedule)
            .insert_successor(committee)
            .map_err(|source| FollowError::Rejected { epoch, source })
    }

    async fn install_after_handoff(
        &self,
        epoch: u64,
        evidence: &[u8],
        proof: &CertifiedHybridTerm,
        error: FollowError,
        minimum_height: u64,
    ) -> Result<(), FollowError> {
        let change = proof.certificate.change;
        if let Some(held) = self
            .devices
            .read()
            .as_ref()
            .filter(|held| held.height >= change.cut.height)
        {
            vera_permission::judge_hybrid_term_devices(
                &proof.certificate,
                &held.records.devices,
                held.term,
            )?;
        }
        let predecessor = {
            let schedule = self.schedule.read();
            let previous = schedule.home_terms().newest().map_or(0, |held| held.term);
            // A refused vote can consume a term number. The certified cut
            // below must still belong to a known predecessor.
            if change.term <= previous {
                return Err(error);
            }
            let Ok((block, Some(signer))) =
                schedule.finalized_block_signed(&proof.evidence.revision)
            else {
                return Err(error);
            };
            if !schedule.home_terms().permits_cut(&change, block.term)
                || signer.term != block.term
                || schedule.home_terms().judge(&signer) != Ok(vera_domain::HomeStanding::Holder)
            {
                return Err(error);
            }
            proof
                .evidence
                .verify(&proof.certificate, &schedule.genesis().0, &*schedule)?;
            schedule.clone()
        };
        let original = (predecessor.commitment(), predecessor.home_terms().clone());
        let mut candidate = predecessor.clone();
        // The new cut may prune the predecessor. Publish neither change
        // until the boundary and current device list verify under the resulting schedule.
        candidate.hold_term(change);
        let committee = verify_mldsa65_successor(evidence, &candidate, epoch)
            .map_err(|source| FollowError::Unverified { epoch, source })?;
        candidate
            .insert_successor(committee)
            .map_err(|source| FollowError::Rejected { epoch, source })?;
        let minimum_height = minimum_height.max(change.cut.height);
        let prefix = vera_modules::vera::devices::DEVICE_RECORDS_PREFIX;
        let response = self
            .transport
            .call(
                "vera_getCurrentPrefixProof",
                serde_json::json!([
                    vera_domain::ModuleId::Vera,
                    alloy_primitives::Bytes::copy_from_slice(prefix),
                    minimum_height
                ]),
                vera_domain::LIGHT_BLOCK_RESPONSE_BYTES
                    + vera_permission::RECORD_PROOF_BYTES
                    + 1024,
            )
            .await?;
        let response: vera_permission::PrefixResponse = serde_json::from_value(response)
            .map_err(|source| FollowError::Malformed { epoch, source })?;
        // The current list can still be signed by the predecessor above the
        // cut. Use that independently held schedule when it authenticates it.
        // Otherwise the candidate must extend far enough to authenticate the
        // list, without publishing any of its committees or the change.
        let before = verified_home_revision(&predecessor, &response.revision);
        let predecessor_read = before.is_ok();
        let (block, device_trust) = if let Ok(block) = before {
            (block, &predecessor)
        } else {
            // Allow a second refresh window for the fresh roster beyond the cut.
            let mut remaining = 2 * MAX_STEPS;
            loop {
                match verified_home_revision(&candidate, &response.revision) {
                    Ok(block) => break (block, &candidate),
                    Err(LightBlockError::UntrustedFinalityEpoch(target))
                        if target > candidate.latest_epoch() =>
                    {
                        if remaining == 0 {
                            return Err(error);
                        }
                        remaining -= 1;
                        let next = candidate.latest_epoch() + 1;
                        let evidence = self.evidence(next).await?;
                        let successor = verify_mldsa65_successor(&evidence, &candidate, next)
                            .map_err(|source| FollowError::Unverified {
                                epoch: next,
                                source,
                            })?;
                        candidate.insert_successor(successor).map_err(|source| {
                            FollowError::Rejected {
                                epoch: next,
                                source,
                            }
                        })?;
                    }
                    Err(error) => return Err(vera_permission::PermissionError::from(error).into()),
                }
            }
        };
        let listed = response.verify(
            vera_domain::ModuleId::Vera,
            prefix,
            minimum_height,
            device_trust,
            vera_permission::RECORD_PROOF_BYTES,
        )?;
        let records = vera_modules::vera::devices::DeviceRecords::decode_records(
            listed
                .entries
                .iter()
                .map(|entry| (entry.key.as_slice(), entry.value.as_ref())),
        )
        .map_err(|_| vera_permission::PermissionError::Invalid("invalid device records"))?;
        if predecessor_read {
            self.observe_devices(&super::term::Listed {
                records: records.clone(),
                term: block.term,
                height: block.height,
            });
        }
        vera_permission::judge_hybrid_term_devices(
            &proof.certificate,
            &records.devices,
            block.term,
        )?;
        let mut devices = self.devices.write();
        let mut hybrid = self.hybrid_term.write();
        let mut schedule = self.schedule.write();
        if (schedule.commitment(), schedule.home_terms().clone()) != original {
            return Err(error);
        }
        if let Some(held) = devices
            .as_ref()
            .filter(|held| held.height >= change.cut.height)
        {
            vera_permission::judge_hybrid_term_devices(
                &proof.certificate,
                &held.records.devices,
                held.term,
            )?;
        }
        *schedule = candidate;
        hybrid.get_or_insert(change.term);
        if devices
            .as_ref()
            .is_none_or(|held| (block.term, block.height) >= (held.term, held.height))
        {
            *devices = Some(super::term::Listed {
                records,
                term: block.term,
                height: block.height,
            });
        }
        Ok(())
    }
}

impl FinalityTrust for FollowedSchedule {
    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        FinalityTrust::home_terms(&*self.schedule.read())
    }

    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.schedule.read().finalized_block(light)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        self.schedule.read().finalized_block_signed(light)
    }
}

fn verified_home_revision(
    schedule: &Mldsa65TransitionTrust,
    light: &LightBlock,
) -> Result<Block, LightBlockError> {
    let (block, signer) = schedule.finalized_block_signed(light)?;
    if let Some(signer) = &signer {
        schedule
            .home_terms()
            .verify_revision(&block, signer, light)?;
    }
    Ok(block)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{ProofClient, transport::DefaultTransport};
    use alloy_primitives::B256;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_utils::NZU64;
    use vera_domain::{
        CommitteeScheme, ExecutionReceipt, Mldsa65EpochTrust, ReceiptResponse,
        ReceiptResponseError, receipt_commitment,
        testing::{MldsaTestDeployment, TestDeployment},
    };

    #[tokio::test]
    async fn receipt_survives_a_committee_installed_after_its_first_verification() {
        let identity = ed25519::PrivateKey::from_seed(1).public_key();
        let deployment = MldsaTestDeployment::new(
            B256::repeat_byte(1),
            CommitteeScheme::MlDsa65,
            2,
            &[(identity.as_ref().try_into().unwrap(), [2; 32])],
        );
        let committee = |epoch| {
            let checkpoint = deployment.checkpoint(epoch);
            Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap()
        };
        let trust =
            Mldsa65TransitionTrust::new(TestDeployment::new(1).key(), committee(0), NZU64!(2));
        let transport = Arc::new(DefaultTransport::calls_only("http://127.0.0.1:1").unwrap());
        let schedule = Arc::new(FollowedSchedule::new(trust, transport.clone()));
        let client = ProofClient::with_followed_schedule(transport, schedule.clone());

        let submission = B256::repeat_byte(3);
        let receipts = vec![ExecutionReceipt::new(submission, true, 0, 0, vec![])];
        let mut block = deployment.block(2, B256::ZERO, 0, B256::ZERO);
        block.receipt_commitment = receipt_commitment(100, &receipts);
        let response = ReceiptResponse {
            revision: deployment.light_block(&block, 0),
            gas_limit: 100,
            receipts,
        };
        let receipt = client
            .following(&response.revision, |finality| {
                let result = response.verify_with_finality(submission, finality);
                if matches!(
                    result,
                    Err(ReceiptResponseError::Finality(
                        LightBlockError::UntrustedFinalityEpoch(1)
                    ))
                ) {
                    // A header publishes the authenticated committee between the two reads.
                    schedule
                        .schedule
                        .write()
                        .insert_successor(committee(1))
                        .unwrap();
                }
                result
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.tx_hash, submission);
        assert!(
            client
                .verify_receipt_response(B256::ZERO, &response)
                .await
                .is_err()
        );
    }
}
