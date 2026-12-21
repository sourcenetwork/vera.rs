//! Term certificates verified against the operator policy and the device
//! list in certified state.

use eyre::ensure;
use vera_domain::{Block, FinalityTrust, LightBlock, LightBlockError, TermCertificate};
use vera_modules::vera::{administration, devices};
use vera_permission::{RECORD_PROOF_BYTES, TermDevices, TermPolicy};

use super::{ProofClient, revision_state};
use crate::rpc;
use crate::term::CertifiedTerm;
use crate::types::ModuleId;

/// The device records at a certified revision, with the term of its block.
#[derive(Clone)]
pub(super) struct Listed {
    pub(super) records: devices::DeviceRecords,
    pub(super) term: u64,
    #[cfg(feature = "post-quantum")]
    pub(super) height: u64,
}

#[cfg(feature = "post-quantum")]
impl Listed {
    pub(super) fn check_classical(
        &self,
        certificate: &TermCertificate,
    ) -> Result<(), vera_domain::TermError> {
        if certificate.devices.is_empty() || self.height < certificate.change.cut.height {
            return Ok(());
        }
        let devices = &self.records.devices;
        if self.records.hybrid_only() {
            return Err(vera_domain::TermError::HybridDevices {
                listed: devices.listed().count(),
            });
        }
        let change = &certificate.change;
        let counts = |key: &alloy_primitives::B256| {
            devices.counts(&key.0, change.cut.height, change.term, self.term)
        };
        if !counts(&change.holder) {
            return Err(vera_domain::TermError::Holder(change.holder));
        }
        for approval in &certificate.devices {
            if !counts(&approval.device) {
                return Err(vera_domain::TermError::Device(approval.device));
            }
        }
        let required = vera_domain::term_device_quorum(devices.counting(
            change.cut.height,
            change.term,
            self.term,
        ));
        if certificate.devices.len() < required {
            return Err(vera_domain::TermError::Devices { required });
        }
        Ok(())
    }
}

impl ProofClient {
    /// Fetch the node's term certificate and verify that it starts `term`
    /// under certified state at `minimum_height` or later: approved by the
    /// operator policy, or by a majority of the devices the device list holds
    /// at its cut, for a holder the list holds. Once every listed device
    /// holds a transport key, devices approve only hybrid certificates.
    ///
    /// The certificate names the device that proposes from `term` on and the
    /// last block of the term before. The device list is read at the
    /// policy's revision or later; a certificate is judged under one of the
    /// two, and devices against its cut with the term of the block the list
    /// was read at. Both are read from the state of the node that serves the
    /// certificate, so this does not protect against a device that holds the
    /// deployment's consensus key and forges that state; nothing a client
    /// verifies does.
    pub async fn verified_term(
        &self,
        term: u64,
        minimum_height: u64,
    ) -> eyre::Result<TermCertificate> {
        self.term_genesis(term)?;
        let certificate = rpc::term_certificate(self.transport.as_ref())
            .await?
            .ok_or_else(|| eyre::eyre!("node holds no certificate of term {term}"))?;
        self.verify_classical_term(certificate, term, minimum_height)
            .await
    }

    pub(crate) async fn verify_term(
        &self,
        term: u64,
        minimum_height: u64,
    ) -> eyre::Result<CertifiedTerm> {
        self.term_genesis(term)?;
        #[cfg(feature = "post-quantum")]
        if let Some(certificate) = self
            .certified
            .read()
            .certificate
            .as_ref()
            .filter(|certificate| certificate.change().term == term)
        {
            return Ok(certificate.clone());
        }
        match rpc::term_certificate(self.transport.as_ref()).await {
            Ok(Some(certificate)) => {
                let minimum_height = if self.finality.home_terms().is_some() {
                    minimum_height.max(certificate.change.cut.height)
                } else {
                    minimum_height
                };
                let certificate = self
                    .verify_classical_term(certificate, term, minimum_height)
                    .await?;
                return Ok(CertifiedTerm::from(certificate));
            }
            Ok(None) => {}
            #[cfg(feature = "post-quantum")]
            Err(error) if rpc::is_method_not_found(&error) => {}
            Err(error) => return Err(error),
        }
        #[cfg(feature = "post-quantum")]
        if let Some(certificate) = self.verify_hybrid_term(term, minimum_height).await? {
            return Ok(CertifiedTerm::Hybrid(std::sync::Arc::new(certificate)));
        }
        Err(eyre::eyre!("node holds no certificate of term {term}"))
    }

    #[cfg(feature = "post-quantum")]
    async fn verify_hybrid_term(
        &self,
        term: u64,
        minimum_height: u64,
    ) -> eyre::Result<Option<vera_domain::HybridTermCertificate>> {
        let genesis = self.term_genesis(term)?;
        let certified = match rpc::hybrid_term_certificate(self.transport.as_ref()).await {
            Ok(Some(certified)) => certified,
            Ok(None) => return Ok(None),
            Err(error) if rpc::is_method_not_found(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let change = certified.certificate.change;
        ensure!(
            change.term == term,
            "node holds the hybrid certificate of term {}, not of term {term}",
            change.term
        );
        self.following_schedule(&certified.evidence.revision, |finality| {
            certified
                .evidence
                .verify(&certified.certificate, &genesis, finality)
        })
        .await??;
        if let Some(held) = self
            .devices
            .read()
            .as_ref()
            .filter(|held| held.height >= change.cut.height)
        {
            vera_permission::judge_hybrid_term_devices(
                &certified.certificate,
                &held.records.devices,
                held.term,
            )?;
        }
        let listed = self
            .listed_devices(minimum_height.max(change.cut.height), Some(change))
            .await?;
        vera_permission::judge_hybrid_term_devices(
            &certified.certificate,
            &listed.records.devices,
            listed.term,
        )?;
        // The proof may have been signed by the prospective holder. Keep the
        // prior observation until the change has been accepted independently.
        if self
            .finality
            .home_terms()
            .and_then(|terms| terms.newest().copied())
            .is_some_and(|held| held == change)
        {
            self.observe_devices(&listed);
        }
        Ok(Some(certified.certificate))
    }

    async fn verify_classical_term(
        &self,
        certificate: TermCertificate,
        term: u64,
        minimum_height: u64,
    ) -> eyre::Result<TermCertificate> {
        let genesis = self.term_genesis(term)?;
        ensure!(
            certificate.change.term == term,
            "node holds the certificate of term {}, not of term {term}",
            certificate.change.term
        );
        #[cfg(feature = "post-quantum")]
        if let Some(terms) = self.finality.home_terms() {
            let change = certificate.change;
            ensure!(
                terms.newest().is_none_or(|held| change.term >= held.term
                    && change.cut.is_at_or_after(&held.cut)
                    && (change.term != held.term || change == *held)),
                "term cut regresses the held term"
            );
            if terms.newest().is_none_or(|held| held.term < change.term) {
                let cut = self.get_light_block(change.cut.height).await?;
                let (block, signer) = self
                    .following_schedule(&cut, |finality| finality.finalized_block_signed(&cut))
                    .await??;
                ensure!(
                    block.id().0 == change.cut.block
                        && block.height == change.cut.height
                        && terms.permits_cut(&change, block.term)
                        && signer.is_some_and(|signer| signer.term == block.term),
                    "term cut was not finalized by the held home term"
                );
            }
        }
        #[cfg(feature = "post-quantum")]
        self.certified
            .read()
            .check_change(&CertifiedTerm::from(certificate.clone()))?;
        #[cfg(feature = "post-quantum")]
        if let super::ConfiguredFinality::Followed(schedule) = &self.finality {
            schedule.check_classical(&certificate)?;
        }
        #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
        if let super::ConfiguredFinality::Live(schedule) = &self.finality {
            schedule.check_classical(&certificate)?;
        }
        // A successor cannot establish its own authority. Authenticate the
        // policy and membership at the predecessor cut first, then require
        // a fresh device proof under the independently verified change.
        let home = self.finality.home_terms().is_some();
        let policy_height = if home {
            certificate.change.cut.height
        } else {
            minimum_height
        };
        let response = rpc::record_proof(
            self.transport.as_ref(),
            ModuleId::Vera,
            administration::STATE_KEY,
            policy_height,
        )
        .await?;
        if home {
            ensure!(
                response.revision.height == policy_height
                    && response
                        .revision
                        .block_hash
                        .parse::<alloy_primitives::B256>()?
                        == certificate.change.cut.block,
                "administration proof does not match the certified cut"
            );
        }
        self.following_schedule(&response.revision, |finality| {
            response.verify(
                ModuleId::Vera,
                administration::STATE_KEY,
                policy_height,
                finality,
                RECORD_PROOF_BYTES,
            )
        })
        .await??;
        let record = response
            .record
            .value
            .as_ref()
            .ok_or_else(|| eyre::eyre!("operator authority is not configured"))?;
        let state = administration::AdministrationState::decode(record.as_ref())
            .map_err(|error| eyre::eyre!("invalid administration record: {error}"))?;
        let listed = self.listed_devices(response.revision.height, None).await?;
        vera_permission::verify_term_certificate(
            &certificate,
            &genesis,
            &TermPolicy {
                operators: &state.policy,
                devices: TermDevices::Listed {
                    devices: &listed.records.devices,
                    term: listed.term,
                    hybrid_only: listed.records.hybrid_only(),
                },
            },
        )?;
        #[cfg(feature = "post-quantum")]
        if home && minimum_height > listed.height {
            let fresh = self
                .listed_devices(minimum_height, Some(certificate.change))
                .await?;
            fresh.check_classical(&certificate)?;
        }
        #[cfg(feature = "post-quantum")]
        if let Some(observed) = self.devices.read().as_ref() {
            observed.check_classical(&certificate)?;
        }
        Ok(certificate)
    }

    fn term_genesis(&self, term: u64) -> eyre::Result<alloy_primitives::B256> {
        self.genesis().ok_or_else(|| {
            eyre::eyre!("term {term} cannot be checked: no deployment identifier is configured")
        })
    }

    /// Read every device record and the devices' transport keys at a
    /// certified revision of at least `minimum_height`.
    async fn listed_devices(
        &self,
        minimum_height: u64,
        candidate: Option<vera_domain::TermChange>,
    ) -> eyre::Result<Listed> {
        let response = rpc::prefix_proof(
            self.transport.as_ref(),
            ModuleId::Vera,
            devices::DEVICE_RECORDS_PREFIX,
            minimum_height,
        )
        .await?;
        let evidence = self
            .following_schedule(&response.revision, |finality| {
                let finality = ListedTrust {
                    finality,
                    candidate,
                };
                response.verify(
                    ModuleId::Vera,
                    devices::DEVICE_RECORDS_PREFIX,
                    minimum_height,
                    &finality,
                    RECORD_PROOF_BYTES,
                )
            })
            .await??;
        let records = devices::DeviceRecords::decode_records(
            evidence
                .entries
                .iter()
                .map(|entry| (entry.key.as_slice(), entry.value.as_ref())),
        )
        .map_err(|error| eyre::eyre!("invalid device record: {error}"))?;
        let state = revision_state(&response.revision)?;
        let listed = Listed {
            records,
            term: state.term,
            #[cfg(feature = "post-quantum")]
            height: state.height,
        };
        #[cfg(feature = "post-quantum")]
        if candidate.is_none_or(|change| listed.term < change.term) {
            self.observe_devices(&listed);
        }
        Ok(listed)
    }
}

/// A certificate independently established at its cut may authorize the later
/// device-list proof used to judge its approvals against the current state.
struct ListedTrust<'a> {
    finality: &'a super::ConfiguredFinality,
    candidate: Option<vera_domain::TermChange>,
}
impl FinalityTrust for ListedTrust<'_> {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.finalized_block_signed(light).map(|(block, _)| block)
    }
    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<vera_domain::HomeSigner>), LightBlockError> {
        let (block, signer) = self.finality.raw_signed(light)?;
        if let Some(signer) = &signer {
            let mut terms = self.finality.home_terms().unwrap_or_default();
            if let Some(change) = self.candidate
                && signer.term >= change.term
            {
                terms.hold(change);
            }
            terms.verify_revision(&block, signer, light)?;
        }
        Ok((block, signer))
    }
}
