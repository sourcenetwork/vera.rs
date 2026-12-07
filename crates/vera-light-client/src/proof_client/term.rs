//! Term certificates verified against the operator policy and the device
//! list in certified state.

use eyre::ensure;
use vera_domain::TermCertificate;
use vera_modules::vera::{administration, devices};
use vera_permission::{RECORD_PROOF_BYTES, TermDevices, TermPolicy};

use super::{ProofClient, revision_state};
use crate::rpc;
use crate::term::CertifiedTerm;
use crate::types::ModuleId;

/// The device list at a certified revision, with the term of its block.
struct Listed {
    devices: devices::DeviceSet,
    term: u64,
}

impl ProofClient {
    /// Fetch the node's term certificate and verify that it starts `term`
    /// under certified state at `minimum_height` or later: approved by the
    /// operator policy, or by a majority of the devices the device list holds
    /// at its cut, for a holder the list holds.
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
        match rpc::term_certificate(self.transport.as_ref()).await {
            Ok(Some(certificate)) => {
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
        if let Some(change) = self.verify_hybrid_term(term).await? {
            return Ok(CertifiedTerm::Hybrid(change));
        }
        Err(eyre::eyre!("node holds no certificate of term {term}"))
    }

    #[cfg(feature = "post-quantum")]
    async fn verify_hybrid_term(&self, term: u64) -> eyre::Result<Option<vera_domain::TermChange>> {
        use vera_domain::LightBlockError;
        use vera_permission::{HybridTermProofError, PermissionError};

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
        let verify = || {
            certified
                .evidence
                .verify(&certified.certificate, &genesis, &self.finality)
        };
        let result = verify();
        if let Err(HybridTermProofError::Evidence(PermissionError::Finalization(
            LightBlockError::UntrustedFinalityEpoch(epoch),
        ))) = &result
            && self.finality.refresh_committee(*epoch).await?
        {
            verify()?;
        } else {
            result?;
        }
        Ok(Some(change))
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
        let response = self
            .fetch_and_verify_record(ModuleId::Vera, administration::STATE_KEY, minimum_height)
            .await?;
        let record = response
            .record
            .value
            .as_ref()
            .ok_or_else(|| eyre::eyre!("operator authority is not configured"))?;
        let state = administration::AdministrationState::decode(record.as_ref())
            .map_err(|error| eyre::eyre!("invalid administration record: {error}"))?;
        let listed = self.listed_devices(response.revision.height).await?;
        vera_permission::verify_term_certificate(
            &certificate,
            &genesis,
            &TermPolicy {
                operators: &state.policy,
                devices: TermDevices::Listed {
                    devices: &listed.devices,
                    term: listed.term,
                },
            },
        )?;
        Ok(certificate)
    }

    fn term_genesis(&self, term: u64) -> eyre::Result<alloy_primitives::B256> {
        self.genesis().ok_or_else(|| {
            eyre::eyre!("term {term} cannot be checked: no deployment identifier is configured")
        })
    }

    /// Read every device record at a certified revision of at least `minimum_height`.
    async fn listed_devices(&self, minimum_height: u64) -> eyre::Result<Listed> {
        let response = rpc::prefix_proof(
            self.transport.as_ref(),
            ModuleId::Vera,
            devices::DEVICE_PREFIX,
            minimum_height,
        )
        .await?;
        let evidence = response.verify(
            ModuleId::Vera,
            devices::DEVICE_PREFIX,
            minimum_height,
            &self.finality,
            RECORD_PROOF_BYTES,
        )?;
        let devices = devices::DeviceSet::decode_records(
            evidence
                .entries
                .iter()
                .map(|entry| (entry.key.as_slice(), entry.value.as_ref())),
        )
        .map_err(|error| eyre::eyre!("invalid device record: {error}"))?;
        Ok(Listed {
            devices,
            term: revision_state(&response.revision)?.term,
        })
    }
}
