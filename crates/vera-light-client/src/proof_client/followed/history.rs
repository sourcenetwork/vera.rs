//! Recover consecutive certified home authorizations without publishing tentative holders.

use alloy_primitives::{B256, Bytes};
use vera_domain::{FinalityTrust, LightBlock, LightBlockError, Mldsa65TransitionTrust};
use vera_modules::vera::{administration, devices};
use vera_permission::{
    ModuleId, PrefixResponse, RECORD_PROOF_BYTES, RECORD_RESPONSE_BYTES, RecordResponse,
    TermDevices, TermHistoryEntry, TermPolicy,
};

use super::{FollowError, FollowedSchedule, MAX_STEPS, verified_home_revision};
use crate::proof_client::term::Listed;
use crate::term::CertifiedTerm;
use crate::transport::TransportError;

const MAX_HANDOFFS: usize = 8;

impl FollowedSchedule {
    pub(in crate::proof_client) fn recovered_certificate(
        &self,
        term: u64,
        minimum: u64,
    ) -> Option<CertifiedTerm> {
        let devices = self.devices.read();
        if devices
            .as_ref()
            .is_none_or(|listed| listed.height < minimum)
        {
            return None;
        }
        self.recovered
            .read()
            .iter()
            .find(|cert| cert.change().term == term)
            .cloned()
    }

    pub(in crate::proof_client) async fn recover_terms(
        &self,
        term: u64,
        minimum: u64,
    ) -> Result<Option<CertifiedTerm>, FollowError> {
        let _refresh = self.refresh.lock().await;
        if let Some(certificate) = self.recovered_certificate(term, minimum) {
            return Ok(Some(certificate));
        }
        self.recover_history(term, None, minimum).await?;
        Ok(self.recovered_certificate(term, minimum))
    }

    async fn history_entry(
        &self,
        before_term: u64,
    ) -> Result<Option<TermHistoryEntry>, FollowError> {
        let response = self
            .transport
            .call(
                "vera_getTermHistory",
                serde_json::json!([before_term]),
                vera_permission::TERM_HISTORY_RESPONSE_BYTES,
            )
            .await?;
        serde_json::from_value(response).map_err(|source| FollowError::Malformed {
            epoch: self.latest_epoch(),
            source,
        })
    }

    pub(super) async fn recover_history(
        &self,
        target: u64,
        epoch: Option<u64>,
        minimum: u64,
    ) -> Result<bool, FollowError> {
        let predecessor = self.schedule.read().clone();
        let original = (predecessor.commitment(), predecessor.home_terms().clone());
        let known = predecessor
            .home_terms()
            .newest()
            .map_or(0, |change| change.term);
        // A schedule refresh can precede header certification. Keep just the
        // requested predecessor when replacing the batch with its successors.
        if epoch.is_none() && target < known {
            return Ok(false);
        }
        let requested = if epoch.is_none() && target == known {
            let Some(certificate) = self.recovered_certificate(target, 0) else {
                return Ok(false);
            };
            Some(certificate)
        } else {
            None
        };
        let mut entry = match self.history_entry(u64::MAX).await {
            Err(FollowError::Transport(TransportError::Rpc { code: -32601, .. })) => {
                return Ok(false);
            }
            result => result?,
        };
        let mut entries = Vec::new();
        let mut before = u64::MAX;
        while let Some(proof) = entry {
            let change = proof.change();
            if change.term >= before || change.genesis_id != predecessor.genesis().0 {
                return Err(FollowError::History("unordered or foreign authorization"));
            }
            if change.term <= known {
                if change.term == known && predecessor.home_terms().newest() != Some(&change) {
                    return Err(FollowError::History("conflicting held authorization"));
                }
                break;
            }
            if entries.len() == MAX_HANDOFFS {
                return Err(FollowError::History("too many missed authorizations"));
            }
            before = change.term;
            entries.push(proof);
            entry = self.history_entry(before).await?;
        }
        let Some(latest) = entries.first() else {
            return Ok(false);
        };
        if latest.change().term < target {
            return Err(FollowError::History("missing requested authorization"));
        }

        let mut candidate = predecessor.clone();
        let mut remaining = 2 * MAX_STEPS;
        let mut hybrid = *self.hybrid_term.read();
        let original_hybrid = hybrid;
        let mut certified = Vec::with_capacity(entries.len() + usize::from(requested.is_some()));
        for proof in entries.into_iter().rev() {
            let change = proof.change();
            self.extend_to_revision(&mut candidate, proof.revision(), &mut remaining)
                .await?;
            let (block, signer) = candidate
                .finalized_block_signed(proof.revision())
                .map_err(vera_permission::PermissionError::from)?;
            if block.height != change.cut.height
                || block.id().0 != change.cut.block
                || !candidate.home_terms().permits_cut(&change, block.term)
                || !signer.is_some_and(|signer| {
                    signer.term == block.term
                        && candidate.home_terms().judge(&signer)
                            == Ok(vera_domain::HomeStanding::Holder)
                })
            {
                return Err(FollowError::History(
                    "cut not signed by the held predecessor",
                ));
            }
            let certificate = match proof {
                TermHistoryEntry::Hybrid(proof) => {
                    proof.evidence.verify(
                        &proof.certificate,
                        &candidate.genesis().0,
                        &candidate,
                    )?;
                    hybrid.get_or_insert(change.term);
                    CertifiedTerm::Hybrid(std::sync::Arc::new(proof.certificate))
                }
                TermHistoryEntry::Classical {
                    certificate,
                    evidence,
                } => {
                    if let Some(term) = hybrid {
                        certificate.check_after_hybrid(term)?;
                    }
                    let (record, prefix) = evidence.into_responses();
                    let policy = verified_policy(&record, change.cut.height, &candidate)?;
                    let listed = verified_list(&prefix, change.cut.height, &candidate)?;
                    verify_classical(&certificate, &candidate.genesis().0, &policy, &listed)?;
                    CertifiedTerm::from(*certificate)
                }
            };
            if let Some(listed) = self.devices.read().as_ref() {
                check_list(&certificate, listed)?;
            }
            candidate.hold_term(change);
            certified.push(certificate);
        }
        let latest = certified.last().expect("at least one missed authorization");
        let minimum = minimum.max(latest.change().cut.height);
        if let Some(epoch) = epoch {
            self.extend_through(&mut candidate, epoch, &mut remaining)
                .await?;
        }
        // A latest operator certificate must still be authorized at a fresh revision.
        let mut minimum = minimum;
        let policy = if let CertifiedTerm::Classical(cert) = latest
            && cert.devices.is_empty()
        {
            let value: RecordResponse = self
                .current_record(administration::STATE_KEY, minimum)
                .await?;
            let policy = if verified_home_revision(&predecessor, &value.revision).is_ok() {
                verified_policy(&value, minimum, &predecessor)?
            } else {
                self.extend_to_revision(&mut candidate, &value.revision, &mut remaining)
                    .await?;
                verified_policy(&value, minimum, &candidate)?
            };
            minimum = value.revision.height;
            Some(policy)
        } else {
            None
        };
        let prefix = self.current_prefix(minimum).await?;
        let listed = if verified_home_revision(&predecessor, &prefix.revision).is_ok() {
            let listed = verified_list(&prefix, minimum, &predecessor)?;
            // This observation is independently established, even if recovery fails.
            self.observe_devices(&listed);
            listed
        } else {
            self.extend_to_revision(&mut candidate, &prefix.revision, &mut remaining)
                .await?;
            verified_list(&prefix, minimum, &candidate)?
        };
        check_list(latest, &listed)?;
        if let (CertifiedTerm::Classical(cert), Some(policy)) = (latest, policy) {
            verify_classical(cert, &candidate.genesis().0, &policy, &listed)?;
        }
        if let Some(certificate) = requested {
            check_list(&certificate, &listed)?;
            certified.insert(0, certificate);
        }
        let mut devices = self.devices.write();
        let mut held_hybrid = self.hybrid_term.write();
        let mut schedule = self.schedule.write();
        if (schedule.commitment(), schedule.home_terms().clone()) != original
            || *held_hybrid != original_hybrid
        {
            return Err(FollowError::History(
                "held schedule changed during recovery",
            ));
        }
        if let Some(listed) = devices.as_ref() {
            for certificate in &certified {
                check_list(certificate, listed)?;
            }
        }
        *schedule = candidate;
        *held_hybrid = hybrid;
        if devices
            .as_ref()
            .is_none_or(|held| (listed.term, listed.height) >= (held.term, held.height))
        {
            *devices = Some(listed);
        }
        *self.recovered.write() = certified;
        Ok(true)
    }

    async fn extend_to_revision(
        &self,
        candidate: &mut Mldsa65TransitionTrust,
        light: &LightBlock,
        remaining: &mut usize,
    ) -> Result<(), FollowError> {
        loop {
            match verified_home_revision(candidate, light) {
                Ok(_) => return Ok(()),
                Err(LightBlockError::UntrustedFinalityEpoch(epoch))
                    if epoch > candidate.latest_epoch() =>
                {
                    self.extend_through(candidate, epoch, remaining).await?;
                }
                Err(error) => return Err(vera_permission::PermissionError::from(error).into()),
            }
        }
    }

    async fn extend_through(
        &self,
        candidate: &mut Mldsa65TransitionTrust,
        epoch: u64,
        remaining: &mut usize,
    ) -> Result<(), FollowError> {
        while candidate.latest_epoch() < epoch {
            if *remaining == 0 {
                return Err(FollowError::History("too many committee boundaries"));
            }
            *remaining -= 1;
            let epoch = candidate.latest_epoch() + 1;
            let evidence = self.evidence(epoch).await?;
            let committee =
                vera_permission::mldsa65::verify_mldsa65_successor(&evidence, candidate, epoch)
                    .map_err(|source| FollowError::Unverified { epoch, source })?;
            candidate
                .insert_successor(committee)
                .map_err(|source| FollowError::Rejected { epoch, source })?;
        }
        Ok(())
    }

    async fn current_record(
        &self,
        key: &[u8],
        minimum: u64,
    ) -> Result<RecordResponse, FollowError> {
        let response = self
            .transport
            .call(
                "vera_getCurrentRecordProof",
                serde_json::json!([ModuleId::Vera, Bytes::copy_from_slice(key), minimum]),
                RECORD_RESPONSE_BYTES,
            )
            .await?;
        serde_json::from_value(response).map_err(|source| FollowError::Malformed {
            epoch: self.latest_epoch(),
            source,
        })
    }

    async fn current_prefix(&self, minimum: u64) -> Result<PrefixResponse, FollowError> {
        let response = self
            .transport
            .call(
                "vera_getCurrentPrefixProof",
                serde_json::json!([
                    ModuleId::Vera,
                    Bytes::copy_from_slice(devices::DEVICE_RECORDS_PREFIX),
                    minimum
                ]),
                RECORD_RESPONSE_BYTES,
            )
            .await?;
        serde_json::from_value(response).map_err(|source| FollowError::Malformed {
            epoch: self.latest_epoch(),
            source,
        })
    }
}

fn verified_policy(
    record: &RecordResponse,
    minimum: u64,
    candidate: &impl FinalityTrust,
) -> Result<administration::OperatorPolicy, FollowError> {
    record.verify(
        ModuleId::Vera,
        administration::STATE_KEY,
        minimum,
        candidate,
        RECORD_PROOF_BYTES,
    )?;
    let state = record
        .record
        .value
        .as_ref()
        .and_then(|value| administration::AdministrationState::decode(value).ok())
        .ok_or(FollowError::History("missing operator policy"))?;
    Ok(state.policy)
}

fn verified_list(
    response: &PrefixResponse,
    minimum: u64,
    candidate: &impl FinalityTrust,
) -> Result<Listed, FollowError> {
    let evidence = response.verify(
        ModuleId::Vera,
        devices::DEVICE_RECORDS_PREFIX,
        minimum,
        candidate,
        RECORD_PROOF_BYTES,
    )?;
    let records = devices::DeviceRecords::decode_records(
        evidence
            .entries
            .iter()
            .map(|entry| (entry.key.as_slice(), entry.value.as_ref())),
    )
    .map_err(|_| FollowError::History("invalid device records"))?;
    let block = candidate
        .finalized_block(&response.revision)
        .map_err(vera_permission::PermissionError::from)?;
    Ok(Listed {
        records,
        term: block.term,
        height: block.height,
    })
}

fn verify_classical(
    certificate: &vera_domain::TermCertificate,
    genesis: &B256,
    policy: &administration::OperatorPolicy,
    listed: &Listed,
) -> Result<(), FollowError> {
    vera_permission::verify_term_certificate(
        certificate,
        genesis,
        &TermPolicy {
            operators: policy,
            devices: TermDevices::Listed {
                devices: &listed.records.devices,
                term: listed.term,
                hybrid_only: listed.records.hybrid_only(),
            },
        },
    )?;
    Ok(())
}

fn check_list(certificate: &CertifiedTerm, listed: &Listed) -> Result<(), FollowError> {
    if listed.height >= certificate.change().cut.height {
        match certificate {
            CertifiedTerm::Classical(cert) => listed.check_classical(cert)?,
            CertifiedTerm::Hybrid(cert) => vera_permission::judge_hybrid_term_devices(
                cert,
                &listed.records.devices,
                listed.term,
            )?,
        }
    }
    Ok(())
}
