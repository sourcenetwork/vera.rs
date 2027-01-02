//! Fetch state proofs against independently configured finality.

mod assignments;
pub use assignments::AssignmentReadError;
#[cfg(feature = "post-quantum")]
mod followed;
#[cfg(feature = "post-quantum")]
pub use followed::{FollowError, FollowedSchedule};
mod term;

use std::sync::Arc;

use alloy_primitives::B256;
use eyre::{WrapErr, ensure};
use vera_domain::{Block, ExecutionReceipt, FinalityTrust, LightBlockError, ReceiptResponse};
use vera_permission::ObjectRegistration;

use crate::header_sync::SyncState;
use crate::rpc;
use crate::transport::{AcpTransport, DefaultTransport};
use crate::types::{ConsensusPublicKey, LightBlock, ModuleId, VerifiedReceipt, VerifiedRecord};
use crate::verify;

/// How long a read waits for its finality schedule to reach a later epoch.
#[cfg(feature = "post-quantum")]
const SCHEDULE_REFRESH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

/// JSON-RPC client with an independently configured consensus trust anchor.
#[derive(Clone)]
pub struct ProofClient {
    transport: Arc<dyn AcpTransport>,
    finality: ConfiguredFinality,
    genesis: Option<B256>,
    #[cfg(feature = "post-quantum")]
    certified: Arc<parking_lot::RwLock<crate::term::Tracked>>,
    #[cfg(feature = "post-quantum")]
    devices: Arc<parking_lot::RwLock<Option<term::Listed>>>,
}

impl std::fmt::Debug for ProofClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofClient")
            .field("genesis", &self.genesis())
            .finish_non_exhaustive()
    }
}

impl ProofClient {
    /// Verify under `trusted`, the deployment's consensus key or the
    /// [`GenesisTrust`](vera_domain::GenesisTrust) it is read from. It must come
    /// from operator configuration, not the RPC endpoint.
    pub fn new(rpc_url: &str, trusted: impl Into<ConsensusPublicKey>) -> eyre::Result<Self> {
        Ok(Self::with_transport(
            Arc::new(DefaultTransport::calls_only(rpc_url)?),
            trusted,
        ))
    }

    /// Verify under a consensus key written in hexadecimal, as configuration
    /// files carry it.
    pub fn from_hex(rpc_url: &str, trusted_key_hex: &str) -> eyre::Result<Self> {
        Self::new(rpc_url, decode_trusted_key(trusted_key_hex)?)
    }

    /// Fetch through `transport`. The trust anchor is still configured here, not by the node.
    pub fn with_transport(
        transport: Arc<dyn AcpTransport>,
        trusted: impl Into<ConsensusPublicKey>,
    ) -> Self {
        Self {
            transport,
            finality: ConfiguredFinality::Legacy(Arc::new(trusted.into())),
            genesis: None,
            #[cfg(feature = "post-quantum")]
            certified: Arc::default(),
            #[cfg(feature = "post-quantum")]
            devices: Arc::default(),
        }
    }

    /// Connect using a historical key and an independently pinned ML-DSA-65 transition.
    ///
    /// The transition also supplies the deployment identifier for term proofs.
    #[cfg(feature = "post-quantum")]
    pub fn with_transition(
        transport: Arc<dyn AcpTransport>,
        trust: vera_domain::Mldsa65TransitionTrust,
    ) -> Self {
        Self {
            transport,
            genesis: Some(trust.genesis().0),
            finality: ConfiguredFinality::Transition(Arc::new(parking_lot::RwLock::new(trust))),
            certified: Arc::default(),
            #[cfg(feature = "post-quantum")]
            devices: Arc::default(),
        }
    }

    /// Verify through a shared schedule that can follow certified successor epochs.
    ///
    /// Not available in WebAssembly: the schedule keeps its evidence in files.
    #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
    pub fn with_live_finality(
        transport: Arc<dyn AcpTransport>,
        trust: Arc<vera_client::administration::Mldsa65LiveFinality>,
    ) -> Self {
        Self {
            transport,
            genesis: Some(trust.genesis().0),
            finality: ConfiguredFinality::Live(trust),
            certified: Arc::default(),
            #[cfg(feature = "post-quantum")]
            devices: Arc::default(),
        }
    }

    /// Verify through a schedule that follows committee rotations through the
    /// node and keeps them in memory; it builds for WebAssembly.
    #[cfg(feature = "post-quantum")]
    pub fn with_followed_schedule(
        transport: Arc<dyn AcpTransport>,
        schedule: Arc<FollowedSchedule>,
    ) -> Self {
        Self {
            transport,
            genesis: Some(schedule.genesis().0),
            devices: schedule.devices.clone(),
            finality: ConfiguredFinality::Followed(schedule),
            certified: Arc::default(),
        }
    }

    #[cfg(feature = "post-quantum")]
    fn observe_devices(&self, listed: &term::Listed) {
        let mut devices = self.devices.write();
        if devices
            .as_ref()
            .is_none_or(|held| (listed.term, listed.height) >= (held.term, held.height))
        {
            *devices = Some(listed.clone());
        }
    }

    pub(crate) fn hold_certified(
        &self,
        certificate: crate::term::CertifiedTerm,
        listed: Option<term::Listed>,
    ) -> eyre::Result<()> {
        #[cfg(feature = "post-quantum")]
        {
            use crate::term::CertifiedTerm;
            let mut tracked = self.certified.write();
            tracked.check_change(&certificate)?;
            // Keep the observation stable through installation. The followed
            // schedule takes the same lock before updating its term.
            let mut devices = self.devices.write();
            if let Some(held) = devices
                .as_ref()
                .filter(|held| held.height >= certificate.change().cut.height)
            {
                match &certificate {
                    crate::term::CertifiedTerm::Classical(cert) => held.check_classical(cert)?,
                    crate::term::CertifiedTerm::Hybrid(cert) => {
                        vera_permission::judge_hybrid_term_devices(
                            cert,
                            &held.records.devices,
                            held.term,
                        )?
                    }
                }
            }
            match (&self.finality, &certificate) {
                (ConfiguredFinality::Followed(schedule), CertifiedTerm::Classical(cert)) => {
                    schedule.hold_classical(cert)?
                }
                (ConfiguredFinality::Followed(schedule), CertifiedTerm::Hybrid(proof)) => {
                    schedule.hold_hybrid_term(proof.change)
                }
                #[cfg(not(target_arch = "wasm32"))]
                (ConfiguredFinality::Live(schedule), CertifiedTerm::Classical(cert)) => {
                    schedule.hold_classical(cert)?
                }
                #[cfg(not(target_arch = "wasm32"))]
                (ConfiguredFinality::Live(schedule), CertifiedTerm::Hybrid(proof)) => {
                    schedule.hold_hybrid_term(proof.change)?
                }
                _ => self.hold_term(certificate.change())?,
            }
            tracked.record(certificate);
            if let Some(listed) = listed
                && devices
                    .as_ref()
                    .is_none_or(|held| (listed.term, listed.height) >= (held.term, held.height))
            {
                *devices = Some(listed);
            }
        }
        #[cfg(not(feature = "post-quantum"))]
        let _ = (certificate, listed);
        Ok(())
    }

    /// Give the followed schedule the change of a certificate this client
    /// verified, so a home's committees certified in its term are admitted.
    #[cfg(feature = "post-quantum")]
    pub(crate) fn hold_term(&self, change: vera_domain::TermChange) -> eyre::Result<()> {
        match &self.finality {
            #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
            ConfiguredFinality::Live(trust) => trust.hold_term(change)?,
            ConfiguredFinality::Transition(trust) => trust.write().hold_term(change),
            #[cfg(feature = "post-quantum")]
            ConfiguredFinality::Followed(schedule) => schedule.hold_term(change),
            _ => {
                let _ = change;
            }
        }
        Ok(())
    }

    /// Name the deployment whose term certificates a legacy client accepts.
    ///
    /// `genesis_id` is the identifier of the deployment's genesis block and,
    /// like the consensus key, must not come from the node. Without it a
    /// revision of any term above 0 is refused.
    #[must_use]
    pub const fn for_deployment(mut self, genesis_id: B256) -> Self {
        if matches!(&self.finality, ConfiguredFinality::Legacy(_)) {
            self.genesis = Some(genesis_id);
        }
        self
    }

    const fn genesis(&self) -> Option<B256> {
        self.genesis
    }

    #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
    pub(crate) fn local_witness(&self) -> Option<(&FollowedSchedule, &Arc<dyn AcpTransport>)> {
        match &self.finality {
            ConfiguredFinality::Followed(schedule) => Some((schedule, &self.transport)),
            _ => None,
        }
    }

    /// Recheck a previously verified revision against any terms learned since.
    pub(crate) fn admit_revision(&self, revision: &SyncState) -> Result<(), LightBlockError> {
        if let Some(terms) = self.finality.home_terms() {
            terms.place(revision.term, revision.height)?;
            terms.check_cut_block(revision.term, revision.height, revision.block_hash)?;
        }
        Ok(())
    }

    /// Fetch a light block without verifying it.
    pub async fn get_light_block(&self, height: u64) -> eyre::Result<LightBlock> {
        rpc::light_block(self.transport.as_ref(), height).await
    }

    /// Verify a supplied revision, extending live trust if its committee is missing.
    pub async fn verify_finalized_block(&self, light: &LightBlock) -> eyre::Result<Block> {
        Ok(self
            .following(light, |finality| finality.finalized_block(light))
            .await??)
    }

    /// Verify a supplied receipt under the configured finality and receipt commitment.
    ///
    /// A live verifier can authenticate the receipt's committee before the
    /// header stream has observed that epoch.
    pub async fn verify_receipt_response<'a>(
        &self,
        submission: B256,
        response: &'a ReceiptResponse,
    ) -> eyre::Result<&'a ExecutionReceipt> {
        Ok(self
            .following(&response.revision, |finality| {
                response.verify_with_finality(submission, finality)
            })
            .await??)
    }

    /// Authenticate the requested revision using the configured consensus key.
    pub async fn verified_state(&self, height: u64) -> eyre::Result<SyncState> {
        self.verified_state_signed(height)
            .await
            .map(|(state, _)| state)
    }

    /// As [`Self::verified_state`], naming the home device that signed the
    /// revision when its epoch is a home's.
    pub(crate) async fn verified_state_signed(
        &self,
        height: u64,
    ) -> eyre::Result<(SyncState, Option<HomeSigner>)> {
        let light = self
            .get_light_block(height)
            .await
            .wrap_err("fetching light block")?;
        ensure!(
            light.height == height,
            "light block height differs from request"
        );
        self.verify_state_signed(&light).await
    }

    pub(crate) async fn verify_state_signed(
        &self,
        light: &LightBlock,
    ) -> eyre::Result<(SyncState, Option<HomeSigner>)> {
        let height = light.height;
        #[cfg(feature = "post-quantum")]
        let (block, signer) = self
            .following(light, |finality| finality.finalized_block_signed(light))
            .await??;
        #[cfg(not(feature = "post-quantum"))]
        let (block, signer) = (self.verify_finalized_block(light).await?, None);
        let state = SyncState {
            height,
            timestamp: block.timestamp,
            term: block.term,
            module_state_root: block.module_state_root,
            block_hash: light.block_hash.parse()?,
        };
        Ok((state, signer))
    }

    /// Verify `light` with `verify`, again after following a live schedule into
    /// an epoch it does not trust yet.
    ///
    /// The outer error is a failed schedule refresh, the inner one the verification's.
    async fn following<T, E>(
        &self,
        light: &LightBlock,
        verify: impl Fn(&ConfiguredFinality) -> Result<T, E>,
    ) -> eyre::Result<Result<T, E>> {
        let result = self.following_schedule(light, &verify).await?;
        #[cfg(feature = "post-quantum")]
        if let Some(terms) = self.finality.home_terms() {
            let known = self.certified.read().certified_term();
            let scheduled = terms.newest().map_or(0, |change| change.term);
            if result.is_err()
                && let Ok((block, Some(signer))) = self.finality.raw_signed(light)
                && signer.term > known
                && signer.term >= scheduled
            {
                let (certificate, listed) = self.verify_term(signer.term, signer.height).await?;
                let change = certificate.change();
                self.finality
                    .home_terms()
                    .unwrap_or(terms)
                    .holding(change)
                    .verify_revision(&block, &signer, light)?;
                self.hold_certified(certificate, listed)?;
                return Ok(verify(&self.finality));
            }
        }
        Ok(result)
    }

    async fn following_schedule<T, E>(
        &self,
        light: &LightBlock,
        verify: impl Fn(&ConfiguredFinality) -> Result<T, E>,
    ) -> eyre::Result<Result<T, E>> {
        let result = verify(&self.finality);
        if result.is_ok() || !self.follow_schedule(light).await? {
            return Ok(result);
        }
        Ok(verify(&self.finality))
    }

    /// Fetch the committees a live schedule lacks for `light`'s epoch, with
    /// a deadline for each bounded refresh. Reverify the original proof even
    /// when another reader installed the committee between the two reads.
    #[cfg_attr(not(feature = "post-quantum"), allow(clippy::unused_async))]
    async fn follow_schedule(&self, light: &LightBlock) -> eyre::Result<bool> {
        #[cfg(feature = "post-quantum")]
        if let ConfiguredFinality::Followed(schedule) = &self.finality {
            let epoch = match schedule.finalized_block(light) {
                Ok(_) => return Ok(true),
                Err(LightBlockError::UntrustedFinalityEpoch(epoch)) => epoch,
                Err(_) => return Ok(false),
            };
            while !crate::clock::before(
                crate::platform::sleep(SCHEDULE_REFRESH_DEADLINE),
                schedule.refresh_through_at(epoch, light.height),
            )
            .await
            .ok_or_else(|| eyre::eyre!("recovering the finality schedule timed out"))??
            {
            }
            return Ok(true);
        }
        #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
        if let ConfiguredFinality::Live(trust) = &self.finality {
            let epoch = match trust.finalized_block(light) {
                Ok(_) => return Ok(true),
                Err(LightBlockError::UntrustedFinalityEpoch(epoch)) => epoch,
                Err(_) => return Ok(false),
            };
            while !tokio::time::timeout(SCHEDULE_REFRESH_DEADLINE, trust.refresh_through(epoch))
                .await
                .wrap_err("recovering the finality schedule timed out")??
            {}
            return Ok(true);
        }
        #[cfg(not(feature = "post-quantum"))]
        let _ = light;
        Ok(false)
    }

    /// Verify a current permission response against independently configured trust.
    pub async fn verify_current_permission(
        &self,
        policy: &str,
        request: &vera_permission::AccessRequest,
        minimum_height: u64,
    ) -> eyre::Result<(SyncState, bool)> {
        vera_permission::validate_request(policy, request, vera_permission::PERMISSION_LIMITS)?;
        let response =
            rpc::permission_proof(self.transport.as_ref(), policy, request, minimum_height).await?;
        let allowed = self
            .following(&response.revision, |finality| {
                response.verify(
                    policy,
                    request,
                    minimum_height,
                    finality,
                    vera_permission::PERMISSION_LIMITS,
                )
            })
            .await??;
        Ok((revision_state(&response.revision)?, allowed))
    }

    /// Verify complete ownership evidence and policy liveness at one certified revision.
    pub async fn read_current_object_owner(
        &self,
        policy: &str,
        object: &vera_permission::Object,
        minimum_height: u64,
    ) -> eyre::Result<(SyncState, Option<vera_permission::Actor>)> {
        let (revision, registration) = self
            .read_current_object_registration(policy, object, minimum_height)
            .await?;
        let owner = match registration {
            ObjectRegistration::Live(owner) => Some(owner),
            ObjectRegistration::Archived | ObjectRegistration::Absent => None,
        };
        Ok((revision, owner))
    }

    /// Classify an object as live, archived or absent from complete owner evidence
    /// and policy liveness at one certified revision.
    ///
    /// An absent policy reads as `Absent`. An archived object has no owner and
    /// authorizes nothing; it differs from an absent one in that it cannot be
    /// registered again unless its previous owner unarchives it.
    pub async fn read_current_object_registration(
        &self,
        policy: &str,
        object: &vera_permission::Object,
        minimum_height: u64,
    ) -> eyre::Result<(SyncState, ObjectRegistration)> {
        let prefix = vera_permission::object_owner_prefix(policy, object)?;
        let response =
            rpc::policy_prefix_proof(self.transport.as_ref(), policy, &prefix, minimum_height)
                .await?;
        let registration = self
            .following(&response.revision, |finality| {
                response.verify_object_registration(policy, object, minimum_height, finality)
            })
            .await??;
        Ok((revision_state(&response.revision)?, registration))
    }

    /// Read an exact v5 relationship key only while its policy, relation generations
    /// and target object incarnation are current at the same certified revision.
    pub async fn read_current_relationship(
        &self,
        policy: &str,
        key: &[u8],
        minimum_height: u64,
    ) -> eyre::Result<(SyncState, VerifiedRecord)> {
        let response =
            rpc::policy_prefix_proof(self.transport.as_ref(), policy, key, minimum_height).await?;
        let evidence = self
            .following(&response.revision, |finality| {
                response.verify(
                    policy,
                    key,
                    minimum_height,
                    finality,
                    vera_permission::RECORD_PROOF_BYTES,
                )
            })
            .await??;
        let value = match evidence {
            None => None,
            Some(evidence) => {
                ensure!(
                    evidence.entries.len() <= 1,
                    "relationship selection is not an exact key"
                );
                evidence
                    .entries
                    .first()
                    .map(|entry| {
                        ensure!(entry.key == key, "relationship differs from requested key");
                        Ok::<_, eyre::Report>(Arc::<[u8]>::from(entry.value.as_ref()))
                    })
                    .transpose()?
            }
        };
        let revision = revision_state(&response.revision)?;
        let record = VerifiedRecord {
            value,
            module_state_root: revision.module_state_root,
            verified_at_height: revision.height,
            // A raw point proof does not authenticate policy, generation or incarnation liveness.
            proof: None,
        };
        Ok((revision, record))
    }

    /// Fetch the committed receipt of an exact submission and verify it against
    /// the revision's receipt commitment and configured trust.
    ///
    /// `None` means the node returned no evidence; it does not show that the
    /// submission was refused or never accepted. A refusal's module and kind are
    /// committed; its message is the serving node's text.
    pub async fn fetch_and_verify_receipt(
        &self,
        submission: B256,
    ) -> eyre::Result<Option<VerifiedReceipt>> {
        let Some(response) = rpc::receipt_proof(self.transport.as_ref(), submission).await? else {
            return Ok(None);
        };
        let receipt = self
            .verify_receipt_response(submission, &response)
            .await?
            .clone();
        Ok(Some(VerifiedReceipt {
            receipt,
            revision: revision_state(&response.revision)?,
        }))
    }

    /// Fetch and verify a native record and its finalized revision in one response.
    pub async fn fetch_and_verify_record(
        &self,
        module: ModuleId,
        key: &[u8],
        minimum_height: u64,
    ) -> eyre::Result<vera_permission::RecordResponse> {
        eyre::ensure!(
            key.len() <= vera_permission::current::MAX_KEY_BYTES,
            "record key exceeds limit"
        );
        let response =
            rpc::record_proof(self.transport.as_ref(), module, key, minimum_height).await?;
        self.following(&response.revision, |finality| {
            response.verify(
                module,
                key,
                minimum_height,
                finality,
                vera_permission::RECORD_PROOF_BYTES,
            )
        })
        .await??;
        Ok(response)
    }
}

impl FinalityTrust for ProofClient {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.finality.finalized_block(light)
    }
    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        self.finality.finalized_block_signed(light)
    }
    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        self.finality.home_terms()
    }
}

/// The home device that signed a revision; nothing outside a home's epoch.
pub(crate) type HomeSigner = vera_domain::HomeSigner;

#[derive(Clone)]
enum ConfiguredFinality {
    Legacy(Arc<ConsensusPublicKey>),
    #[cfg(feature = "post-quantum")]
    Transition(Arc<parking_lot::RwLock<vera_domain::Mldsa65TransitionTrust>>),
    #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
    Live(Arc<vera_client::administration::Mldsa65LiveFinality>),
    #[cfg(feature = "post-quantum")]
    Followed(Arc<FollowedSchedule>),
}

impl ConfiguredFinality {
    fn raw_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        match self {
            Self::Legacy(key) => key.finalized_block_signed(light),
            #[cfg(feature = "post-quantum")]
            Self::Transition(trust) => trust.read().finalized_block_signed(light),
            #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
            Self::Live(trust) => trust.finalized_block_signed(light),
            #[cfg(feature = "post-quantum")]
            Self::Followed(schedule) => schedule.finalized_block_signed(light),
        }
    }
}

impl FinalityTrust for ConfiguredFinality {
    fn finalized_block(&self, light: &LightBlock) -> Result<Block, LightBlockError> {
        self.finalized_block_signed(light).map(|(block, _)| block)
    }

    fn finalized_block_signed(
        &self,
        light: &LightBlock,
    ) -> Result<(Block, Option<HomeSigner>), LightBlockError> {
        let (block, signer) = self.raw_signed(light)?;
        if let Some(signer) = &signer {
            let terms = self.home_terms().unwrap_or_default();
            terms.verify_revision(&block, signer, light)?;
        }
        Ok((block, signer))
    }

    fn home_terms(&self) -> Option<vera_domain::HomeTerms> {
        match self {
            Self::Legacy(_) => None,
            #[cfg(feature = "post-quantum")]
            Self::Transition(trust) => FinalityTrust::home_terms(&*trust.read()),
            #[cfg(all(feature = "post-quantum", not(target_arch = "wasm32")))]
            Self::Live(trust) => trust.home_terms(),
            #[cfg(feature = "post-quantum")]
            Self::Followed(schedule) => schedule.home_terms(),
        }
    }
}

/// The state of a revision whose finality the caller has already verified.
pub(crate) fn revision_state(light: &LightBlock) -> eyre::Result<SyncState> {
    let block = verify::decode_block(light)?;
    Ok(SyncState {
        height: block.height,
        timestamp: block.timestamp,
        term: block.term,
        module_state_root: block.module_state_root,
        block_hash: light.block_hash.parse()?,
    })
}

pub(crate) fn decode_trusted_key(trusted_key_hex: &str) -> eyre::Result<ConsensusPublicKey> {
    vera_domain::decode_consensus_key(trusted_key_hex).wrap_err("invalid trusted consensus key")
}

#[cfg(all(test, feature = "post-quantum", not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::term::CertifiedTerm;
    use vera_domain::{TermCertificate, TermChange, TermCut, TermError, testing::TestDeployment};
    use vera_modules::vera::devices::{DeviceEntry, DeviceRecords};

    #[test]
    fn successor_device_observation_vetoes_a_later_handoff() {
        let deployment = TestDeployment::new(63);
        for hybrid in [false, true] {
            let client = ProofClient::new("http://127.0.0.1:1", deployment.key()).unwrap();
            let mut first = TermChange {
                genesis_id: B256::repeat_byte(3),
                term: 1,
                holder: B256::ZERO,
                cut: TermCut {
                    height: 4,
                    block: B256::repeat_byte(4),
                },
            };
            let device = vera_domain::DeviceApproval::sign(&[1; 32], &first).device;
            first.holder = device;
            let mut records = DeviceRecords::default();
            records.devices = vec![DeviceEntry {
                device,
                admission: 1,
                admitted: 0,
                removed: Some(6),
            }]
            .try_into()
            .unwrap();
            let listed = term::Listed {
                records,
                term: 1,
                height: 6,
            };
            let first_certificate = if hybrid {
                CertifiedTerm::Hybrid(Arc::new(vera_domain::HybridTermCertificate {
                    change: first,
                    devices: vec![],
                }))
            } else {
                CertifiedTerm::from(TermCertificate::by_operators(first, vec![]))
            };
            client
                .hold_certified(first_certificate, Some(listed))
                .unwrap();
            let second = TermChange {
                term: 2,
                cut: TermCut {
                    height: 5,
                    block: B256::repeat_byte(5),
                },
                ..first
            };
            let second_certificate = if hybrid {
                CertifiedTerm::Hybrid(Arc::new(vera_domain::HybridTermCertificate {
                    change: second,
                    devices: vec![],
                }))
            } else {
                TermCertificate::by_devices(
                    second,
                    vec![vera_domain::DeviceApproval::sign(&[1; 32], &second)],
                )
                .into()
            };
            let error = client.hold_certified(second_certificate, None).unwrap_err();
            assert_eq!(
                error.downcast_ref::<TermError>(),
                Some(&TermError::Holder(device))
            );
            assert_eq!(client.certified.read().certified_term(), 1);
        }
    }
}
