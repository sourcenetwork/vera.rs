//! A validator hosted inside another program.
//!
//! The node runs on its own thread and Commonware runtime, so the host needs no
//! particular async runtime. Stopping drops that runtime; durability relies on
//! the same recovery path as an interrupted daemon.

mod active_address;
mod approval;
#[cfg(feature = "post-quantum")]
mod backup_device_proof;
mod config;
mod custody;
mod device_set;
mod directory;
mod error;
mod launch;
mod p2p_socket;
#[cfg(feature = "post-quantum")]
mod promoted_recovery;
#[cfg(feature = "post-quantum")]
mod retired_follow;
mod retirement;
mod role;
mod rpc_socket;
#[cfg(feature = "post-quantum")]
mod succession;
mod thread;
mod thread_budget;
mod thread_setup;
mod transport_cut_offs;
#[cfg(feature = "post-quantum")]
mod transport_pin;
#[cfg(feature = "post-quantum")]
mod validator_replacement;

use std::net::SocketAddr;

use alloy_primitives::B256;
use launch::Launched;
use vera_domain::{ConsensusPublicKey, PublicKey, TermCertificate, TermChange};
use vera_genesis::VeraGenesis;
use vera_jsonrpc::LocalRpc;

pub use config::EmbeddedConfig;
#[cfg(feature = "post-quantum")]
pub use custody::migrate_legacy_mldsa65_solo_custody;
pub use custody::{has_migrated_legacy_solo_custody, migrate_legacy_solo_custody};
pub use error::EmbedError;
pub use retirement::{PlannedVoterRetirement, RetirementWatch};
pub use role::{Backup, DeviceRole, Successor};
use rpc_socket::RpcSocket;
#[cfg(feature = "post-quantum")]
pub use succession::Nomination;
pub use thread_budget::ThreadBudget;
pub use thread_setup::ThreadSetup;
#[cfg(feature = "post-quantum")]
pub use transport_pin::{
    export_retired_solo_transport_proof, install_solo_transport_pin, prepare_solo_transport_pin,
};

use crate::{
    DiscardedSubmission, SoloDeployment, SoloError, SoloKeys, TermRefusal,
    term::{Accept, Authorization, TermRecord, device_id},
};

/// A running embedded node.
#[derive(Debug)]
pub struct EmbeddedNode {
    rpc: LocalRpc,
    node: Launched,
    genesis_id: B256,
    /// Set while a switch runs, and left set by one that failed or was dropped.
    interrupted: bool,
    // Follow may replace the thread before its new term view has started.
    #[cfg(feature = "post-quantum")]
    committed_retired_follow: Option<TermChange>,
}

impl EmbeddedNode {
    /// Create or reopen the deployment and return once the node serves requests.
    ///
    /// Dropping the call before it returns leaves a node that stops by
    /// itself; until it has, the directory is in use.
    ///
    /// A backup whose blocks a later term voids learns that term's
    /// certificate from the device holding it and is started again: the
    /// second start rewinds the directory to the cut
    /// ([`TermRefusal::LaterTerm`]).
    pub async fn start(config: EmbeddedConfig) -> Result<Self, EmbedError> {
        let backup = matches!(config.role, DeviceRole::Backup(_));
        match Self::open(config.clone()).await {
            Err(EmbedError::Term(TermRefusal::LaterTerm {
                certificate: Some(_),
                ..
            })) if backup => Self::open(config).await,
            opened => opened,
        }
    }

    async fn open(config: EmbeddedConfig) -> Result<Self, EmbedError> {
        let (mut node, mut ready) = launch::launch(config, None)?;
        let rpc = node.thread.started(&mut ready).await?;
        let genesis_id = match crate::native_genesis::stored_id(&node.data_dir, &node.genesis) {
            Ok(id) => id,
            Err(error) => {
                node.thread.halt().await?;
                return Err(SoloError::Genesis(format!("{error:#}")).into());
            }
        };
        Ok(Self {
            rpc,
            node,
            genesis_id,
            interrupted: false,
            #[cfg(feature = "post-quantum")]
            committed_retired_follow: None,
        })
    }

    /// The node's methods, callable without a socket.
    #[must_use]
    pub const fn rpc(&self) -> &LocalRpc {
        &self.rpc
    }

    /// The address the network RPC listener is bound to, with the port the
    /// system chose when [`EmbeddedConfig::rpc_listen`] asked for port 0.
    /// `None` when the node has no network listener.
    #[must_use]
    pub fn rpc_addr(&self) -> Option<SocketAddr> {
        self.node.rpc_socket.as_ref().map(RpcSocket::address)
    }

    /// The address the consensus listener is bound to, with the port the
    /// system chose when [`EmbeddedConfig::p2p_listen`] asked for port 0.
    ///
    /// Another device dials this address, unless the node announces
    /// [`EmbeddedConfig::p2p_dialable`] in its place. [`Self::take_over`] and
    /// [`Self::follow`] bind the same address again, so it does not change
    /// while this node runs; a new [`Self::start`] with port 0 chooses again.
    #[must_use]
    pub const fn p2p_addr(&self) -> SocketAddr {
        self.node.p2p_addr
    }

    /// The deployment's genesis.
    #[must_use]
    pub const fn genesis(&self) -> &VeraGenesis {
        &self.node.genesis
    }

    /// The identifier of the deployment's genesis block: the parent of
    /// block 1, which term changes, device approvals and anchors name.
    ///
    /// Read from the genesis record the node keeps in its directory, so it
    /// is the same on the active device and its backups and stays available
    /// after history retention pruned block 1.
    #[must_use]
    pub const fn genesis_id(&self) -> B256 {
        self.genesis_id
    }

    /// The consensus key that finality proofs from this deployment verify against.
    #[must_use]
    pub const fn consensus_key(&self) -> &ConsensusPublicKey {
        &self.node.consensus_key
    }

    /// The key the account's other devices know this node by: the validator
    /// key on the active device, the device's transport key on a backup.
    #[must_use]
    pub const fn identity(&self) -> &PublicKey {
        &self.node.identity
    }

    /// Whether this node was launched in the backup role.
    #[must_use]
    pub const fn is_backup(&self) -> bool {
        self.node.backup
    }

    /// The deployment's genesis record and current key material, as
    /// [`EmbeddedConfig::adopt`] accepts them on another device.
    ///
    /// The result lets its holder finalize blocks for the deployment. It
    /// carries no state, and nothing prevents two devices from running it at
    /// once, which forks the deployment. See `docs/embedded-node.md`.
    ///
    /// A backup holds no key material and fails with [`SoloError::Incomplete`].
    pub fn export(&self) -> Result<SoloDeployment, SoloError> {
        if self.node.backup {
            return Err(SoloError::Incomplete("a backup holds no key material"));
        }
        self.node.deployment.as_ref().map_or_else(
            || crate::solo::export_solo(&self.node.data_dir),
            |deployment| Ok(deployment.clone()),
        )
    }

    /// Undo a handover that a node announced in `config`'s directory before
    /// it stopped, so the device can start as the active device again.
    ///
    /// For a handover whose certificate was never issued: the host quit
    /// before the operators approved. As with [`Self::resume`], resuming
    /// after the successor received a certificate forks the deployment. A
    /// device that knows another device holds a later term is refused with
    /// [`TermRefusal::Superseded`].
    pub fn resume_stopped(config: &EmbeddedConfig) -> Result<(), EmbedError> {
        let _claim = directory::claim(&config.data_dir)?;
        let storage = config.data_dir.join("commonware");
        if storage.is_dir() {
            directory::refuse_held(&storage)?;
        }
        let this = config
            .switching
            .as_ref()
            .map(|switching| device_id(&switching.device_key.public_key()))
            .ok_or(TermRefusal::NotConfigured)?;
        let mut record = TermRecord::load(&config.data_dir)?;
        if let Some(certificate) = record.deciding()
            && certificate.change().holder != this
        {
            return Err(certificate.superseded().into());
        }
        // The device is still the holder of its term, also if it started to
        // follow the successor meanwhile. If the successor did take over, the
        // start as validator is refused on the later term of its blocks.
        record.handed_over = None;
        record.followed = false;
        Ok(record.store(&config.data_dir)?)
    }

    /// The term this device holds: the term it proposes in while it is
    /// active, and the lowest it accepts above that term's cut. A deployment
    /// whose active device never changed is in term 0.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.node.term.term()
    }

    /// The certificate of the newest term this device holds, verified
    /// against the operator policy and the device list in its own state.
    /// `None` in term 0.
    #[must_use]
    pub fn term_certificate(&self) -> Option<TermCertificate> {
        self.node.term.certificate()
    }

    /// Announce that `successor`, one of [`crate::Switching::devices`] that
    /// the device list in state lists, takes the deployment over, and return
    /// the term change to certify.
    ///
    /// The node holds back new proposals, waits for the blocks it proposed
    /// to finalize, and asks the successor to confirm it holds the last of
    /// them. That block is the change's cut, so the switch loses nothing. The
    /// host has the operator policy approve the change, or a majority of the
    /// listed devices, [`Self::term_approvals_required`] of them
    /// ([`Self::approve_term`]): with more than three devices listed, this
    /// device and the successor are not enough. It gives the
    /// certificate to the successor, which calls [`Self::take_over`], and to
    /// this node, which follows with [`Self::follow`].
    ///
    /// From here on this device proposes nothing, also after a restart,
    /// until it follows or [`Self::resume`] undoes the announcement. A
    /// successor that is not connected, or does not hold the final block
    /// within [`crate::Switching::answer_timeout`], fails the call with
    /// [`TermRefusal::SuccessorNotCurrent`] and the device stays active.
    pub async fn hand_over(&self, successor: &PublicKey) -> Result<TermChange, EmbedError> {
        self.running()?;
        Ok(self.node.term.hand_over(successor.clone()).await?)
    }

    /// Undo [`Self::hand_over`] and propose again, for a handover whose
    /// certificate was never issued.
    ///
    /// Resuming after the successor received a certificate forks the
    /// deployment: only the host knows whether it did. The first block after
    /// a resume can be late by the leader timeout.
    pub async fn resume(&self) -> Result<(), EmbedError> {
        self.running()?;
        Ok(self.node.term.resume().await?)
    }

    /// The term change a certificate must approve for this backup to take
    /// the deployment over without a handover: the next term, this device as
    /// holder, and its newest block as the cut.
    ///
    /// Blocks the active device finalized and this device never received are
    /// above that cut and are lost to the switch. The host asks the user to
    /// confirm before it has the change approved: by the operator policy, or
    /// by a majority of the listed devices, [`Self::term_approvals_required`]
    /// of them, the active device counted though it cannot answer. A minority
    /// of the devices cut off from the others cannot take the deployment
    /// over; the account key can.
    pub async fn takeover_change(&self) -> Result<TermChange, EmbedError> {
        self.running()?;
        Ok(self.node.term.offer().await?)
    }

    /// Become the active device in the term `certificate` starts.
    ///
    /// The backup checks the certificate against the operator policy and the
    /// device list in its own state, that it names this device, that its term is above every
    /// term the device has seen, and that the device's newest block is the
    /// cut. It then stops and starts again in place as the deployment's
    /// validator with `keys`. A refusal leaves the backup running. Clones of
    /// [`Self::rpc`] taken before the call end with it.
    ///
    /// An error after the certificate was accepted leaves the node stopped;
    /// the certificate is stored, and a start with
    /// [`EmbeddedConfig::activated`] completes the switch.
    ///
    /// The call may be dropped. Dropped before the certificate was accepted,
    /// the backup keeps running and the call is repeated. Dropped after, the
    /// node is stopped or stopping as after an error: further calls on it
    /// fail with [`EmbedError::Interrupted`], and [`Self::stop`] joins it.
    pub async fn take_over(
        &mut self,
        keys: SoloKeys,
        certificate: TermCertificate,
    ) -> Result<(), EmbedError> {
        self.running()?;
        let config = self.node.config.activated(keys)?;
        self.node
            .term
            .accept(Authorization::Classical(certificate), Accept::TakeOver)
            .await?;
        self.restart(config).await
    }

    /// Activate this device using a hybrid certificate and its finalized cut.
    #[cfg(feature = "post-quantum")]
    pub async fn take_over_hybrid(
        &mut self,
        keys: SoloKeys,
        authorization: crate::HybridTermAuthorization,
    ) -> Result<(), EmbedError> {
        self.take_over_hybrid_with_rpc(keys, authorization, None)
            .await
    }

    /// Promote and authenticate the new active listener for shared host clients.
    #[cfg(feature = "post-quantum")]
    pub async fn take_over_hybrid_with_rpc(
        &mut self,
        keys: SoloKeys,
        authorization: crate::HybridTermAuthorization,
        endpoint: Option<vera_client::HybridRpcEndpoint>,
    ) -> Result<(), EmbedError> {
        self.running()?;
        if endpoint.is_some() && self.rpc_addr().is_none() {
            return Err(
                TermRefusal::Policy("the active device needs an RPC listener".into()).into(),
            );
        }
        let config = self.node.config.activated(keys)?;
        self.node
            .term
            .accept(
                Authorization::Hybrid(Box::new(authorization)),
                Accept::TakeOver,
            )
            .await?;
        self.restart_routed(config, endpoint).await
    }

    /// Arm this active validator to retire at its certified successor boundary
    /// when transport has no activation pin.
    ///
    /// The successor publication proof must be certified by the currently active
    /// ML-DSA committee. The destination is a different admitted device.
    #[cfg(feature = "post-quantum")]
    pub async fn arm_planned_voter_retirement(
        &mut self,
        destination: &PublicKey,
        successor_epoch: u64,
        publication_evidence: Vec<u8>,
    ) -> Result<(), EmbedError> {
        self.arm_planned_voter_retirement_with_transport(
            destination,
            successor_epoch,
            publication_evidence,
            None,
        )
        .await
    }

    /// Arm a retirement with both the finality and transport successor proofs.
    /// A deployment with a transport pin must prove its transport rotation before
    /// the retirement becomes durable.
    #[cfg(feature = "post-quantum")]
    pub async fn arm_planned_voter_retirement_with_transport(
        &mut self,
        destination: &vera_domain::PublicKey,
        successor_epoch: u64,
        publication_evidence: Vec<u8>,
        transport_evidence: Option<Vec<u8>>,
    ) -> Result<(), EmbedError> {
        self.running()?;
        if self.node.backup {
            return Err(TermRefusal::Backup.into());
        }
        let switching = self
            .node
            .config
            .switching
            .as_ref()
            .ok_or(TermRefusal::NotConfigured)?;
        let from = device_id(&switching.device_key.public_key());
        let to = device_id(destination);
        let devices = self.devices()?;
        let status: vera_jsonrpc::NodeStatus = self
            .rpc
            .request("vera_nodeStatus", vec![])
            .await
            .map_err(|error| {
                TermRefusal::Policy(format!("cannot read retirement head: {error}"))
            })?;
        let epoch_length = std::num::NonZeroU64::new(self.node.genesis.blocks_per_epoch)
            .ok_or(EmbedError::Config("epoch length must be nonzero"))?;
        if status
            .finalized_height
            .map(|height| height / epoch_length.get())
            != successor_epoch.checked_sub(1)
            || status
                .finalized_height
                .and_then(|height| height.checked_add(1))
                == successor_epoch.checked_mul(epoch_length.get())
        {
            return Err(TermRefusal::Policy(
                "retirement must be armed in the predecessor epoch before its boundary".into(),
            )
            .into());
        }
        let home = self.node.data_dir.clone();
        let genesis = vera_domain::BlockId(self.genesis_id);
        let consensus_key = self.node.consensus_key;
        let pin = self.node.config.finality_pin.clone();
        let identity = self.node.identity.clone();
        let term = self.term();
        let arming = self.node.term.retirement_arming();
        tokio::task::spawn_blocking(move || {
            let _arming = arming.lock();
            let capture = crate::checkpoint_capture::CheckpointCapture::load(
                &home,
                genesis,
                epoch_length,
                consensus_key,
                pin,
            )?
            .ok_or_else(|| anyhow::anyhow!("retirement requires a pinned ML-DSA schedule"))?;
            capture.arm_retirement(
                identity,
                (&devices, from, to),
                term,
                successor_epoch,
                &publication_evidence,
                transport_evidence.as_deref(),
            )
        })
        .await
        .map_err(|error| TermRefusal::Policy(format!("arming retirement stopped: {error}")))?
        .map_err(|error| {
            TermRefusal::Policy(format!("cannot arm planned voter retirement: {error:#}"))
        })?;
        Ok(())
    }

    /// Install the public transport proof for a live backup's exact takeover cut.
    /// The proof updates the archive only. An authenticated term certificate
    /// and the replacement keys are still required to promote.
    #[cfg(feature = "post-quantum")]
    pub async fn install_transport_proof_for_takeover(
        &mut self,
        evidence: Vec<u8>,
    ) -> Result<(), EmbedError> {
        self.running()?;
        let DeviceRole::Backup(backup) = &self.node.config.role else {
            return Err(
                TermRefusal::Policy("transport proof import requires a backup".into()).into(),
            );
        };
        let (_, participant) = crate::solo::verify_solo_backup(
            &self.node.data_dir,
            &self.node.config.genesis,
            &backup.record,
        )?;
        let change = self.takeover_change().await?;
        let home = self.node.data_dir.clone();
        let anchor = (
            vera_domain::BlockId(self.genesis_id),
            std::num::NonZeroU64::new(self.node.genesis.blocks_per_epoch)
                .ok_or(EmbedError::Config("epoch length must be nonzero"))?,
            self.node.consensus_key,
        );
        let pin = self.node.config.finality_pin.clone();
        tokio::task::spawn_blocking(move || {
            let capture = crate::checkpoint_capture::CheckpointCapture::load(
                &home, anchor.0, anchor.1, anchor.2, pin,
            )?
            .ok_or_else(|| anyhow::anyhow!("transport proof import requires pinned finality"))?;
            let (trust, epoch) = capture.planned_transition(change.cut, &participant)?;
            crate::validator_transport::install_takeover_boundary_proof(
                &home,
                (anchor.0, anchor.1),
                epoch.get(),
                change.cut,
                &evidence,
                &trust,
            )
        })
        .await
        .map_err(|error| TermRefusal::Policy(format!("transport proof import stopped: {error}")))?
        .map_err(|error| {
            TermRefusal::Policy(format!("transport proof import refused: {error:#}"))
        })?;
        Ok(())
    }

    /// Promote at a certified ML-DSA successor boundary using a rotated local voter key.
    ///
    /// The destination must already hold the successor evidence and the certified
    /// seed in its local voter directory. The predecessor and successor retain the
    /// stable validator identity in `keys`. The supplied term authorization must
    /// name the exact boundary block. Preflight runs before accepting the term.
    #[cfg(feature = "post-quantum")]
    pub async fn take_over_hybrid_planned(
        &mut self,
        keys: SoloKeys,
        authorization: crate::HybridTermAuthorization,
    ) -> Result<(), EmbedError> {
        self.take_over_hybrid_planned_with_rpc(keys, authorization, None)
            .await
    }

    /// Promote at the planned boundary and authenticate the new RPC listener.
    #[cfg(feature = "post-quantum")]
    pub async fn take_over_hybrid_planned_with_rpc(
        &mut self,
        keys: SoloKeys,
        authorization: crate::HybridTermAuthorization,
        endpoint: Option<vera_client::HybridRpcEndpoint>,
    ) -> Result<(), EmbedError> {
        self.running()?;
        let change = authorization.certificate.change;
        if change.genesis_id != self.genesis_id {
            return Err(TermRefusal::Policy(
                "planned takeover belongs to another deployment".into(),
            )
            .into());
        }
        let epoch_length = std::num::NonZeroU64::new(self.node.genesis.blocks_per_epoch)
            .ok_or(EmbedError::Config("epoch length must be nonzero"))?;
        let anchor = (
            vera_domain::BlockId(self.genesis_id),
            epoch_length,
            self.node.consensus_key,
        );
        let directory = self.node.data_dir.clone();
        let pin = self.node.config.finality_pin.clone();
        let identity = keys.public_key();
        let transport_seed = self.node.config.transport.validator.clone();
        let genesis_key = self
            .node
            .genesis
            .validator_transport_keys()
            .map_err(|error| TermRefusal::Policy(error.to_string()))?
            .and_then(|mut directory| directory.remove(&identity));
        tokio::task::spawn_blocking(move || {
            let trust = crate::checkpoint_capture::CheckpointCapture::verify_planned_voter(
                &directory, anchor, pin, change.cut, &identity,
            )?;
            crate::validator_transport::verify_planned_promotion(
                &directory,
                (anchor.0, epoch_length),
                change.cut,
                &identity,
                genesis_key.as_ref(),
                transport_seed.as_ref(),
                &trust,
            )
        })
        .await
        .map_err(|error| {
            TermRefusal::Policy(format!("planned takeover preflight stopped: {error}"))
        })?
        .map_err(|error| {
            TermRefusal::Policy(format!("planned takeover preflight failed: {error:#}"))
        })?;
        self.take_over_hybrid_with_rpc(keys, authorization, endpoint)
            .await
    }

    /// Follow the holder under a hybrid certificate and its finalized cut.
    #[cfg(feature = "post-quantum")]
    pub async fn follow_hybrid(
        &mut self,
        authorization: crate::HybridTermAuthorization,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        self.follow_hybrid_to(authorization, None).await
    }

    /// Follow a certified hybrid holder and migrate the host's shared clients.
    #[cfg(feature = "post-quantum")]
    pub async fn follow_hybrid_routed(
        &mut self,
        authorization: crate::HybridTermAuthorization,
        endpoint: vera_client::HybridRpcEndpoint,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        self.running()?;
        let rpc = authorization.rpc.as_ref().ok_or_else(|| {
            TermRefusal::Policy("hybrid follower requires a signed RPC endpoint".into())
        })?;
        endpoint
            .claim(&rpc.challenge)
            .map_err(|error| TermRefusal::Policy(error.to_string()))?;
        self.follow_hybrid_to(authorization, Some(endpoint)).await
    }

    #[cfg(feature = "post-quantum")]
    async fn follow_hybrid_to(
        &mut self,
        authorization: crate::HybridTermAuthorization,
        endpoint: Option<vera_client::HybridRpcEndpoint>,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        self.running()?;
        let holder = self.followed(&authorization.certificate.change)?;
        let config = self.node.config.following(&holder.key)?;
        self.node
            .term
            .accept(
                Authorization::Hybrid(Box::new(authorization)),
                Accept::Follow,
            )
            .await?;
        self.restart_routed(config, endpoint).await?;
        self.discarded()
    }

    /// Rebind host clients to the authenticated route for the local term.
    #[cfg(feature = "post-quantum")]
    pub async fn restore_hybrid_rpc(
        &self,
        endpoint: vera_client::HybridRpcEndpoint,
    ) -> Result<(), EmbedError> {
        self.running()?;
        Ok(self
            .node
            .term
            .restore_rpc_route(endpoint, self.rpc_addr())
            .await?)
    }

    /// The newest accepted term change, irrespective of its signature suite.
    #[must_use]
    pub fn accepted_term_change(&self) -> Option<TermChange> {
        #[cfg(feature = "post-quantum")]
        if let Some(change) = self.committed_retired_follow {
            return Some(change);
        }
        self.node.term.accepted_change()
    }

    /// Authenticate the current listener for another device’s fresh challenge.
    #[cfg(feature = "post-quantum")]
    pub async fn announce_hybrid_rpc(
        &self,
        challenge: alloy_primitives::B256,
    ) -> Result<vera_domain::HybridRpcRoute, EmbedError> {
        self.running()?;
        let address = self
            .rpc_addr()
            .ok_or_else(|| TermRefusal::Policy("the active device has no RPC listener".into()))?;
        Ok(self.node.term.rpc_route(address, challenge, None).await?)
    }

    /// Answer a route request only from a device with an active hybrid credential.
    #[cfg(feature = "post-quantum")]
    pub async fn answer_hybrid_rpc(
        &self,
        request: vera_domain::HybridRpcRequest,
    ) -> Result<vera_domain::HybridRpcRoute, EmbedError> {
        self.running()?;
        let address = self
            .rpc_addr()
            .ok_or_else(|| TermRefusal::Policy("the active device has no RPC listener".into()))?;
        Ok(self
            .node
            .term
            .rpc_route(address, request.challenge, Some(Box::new(request)))
            .await?)
    }

    /// Answer an enrolled device with a newer term and a challenge-bound listener.
    #[cfg(feature = "post-quantum")]
    pub async fn discover_hybrid_term(
        &self,
        query: vera_domain::HybridTermQuery,
    ) -> Result<crate::HybridTermAuthorization, EmbedError> {
        self.running()?;
        let address = self
            .rpc_addr()
            .ok_or_else(|| TermRefusal::Policy("the active device has no RPC listener".into()))?;
        Ok(self.node.term.discover_hybrid_term(address, query).await?)
    }

    /// The newest accepted hybrid term and the evidence retained with it.
    #[cfg(feature = "post-quantum")]
    #[must_use]
    pub fn hybrid_term_authorization(&self) -> Option<crate::HybridTermAuthorization> {
        self.node.term.hybrid_authorization()
    }

    /// Follow the device that holds the term `certificate` starts.
    ///
    /// The node checks the certificate against the operator policy and the
    /// device list in its own state, and that it names another of the
    /// account's devices that its state does not hold as removed at or below
    /// the certificate's cut; a holder the host gave no address for, or one
    /// removed there, is refused with [`TermRefusal::UnknownDevice`]. It then
    /// stops and starts again in place as a backup of that device. A refusal
    /// leaves the node running.
    ///
    /// Blocks this device finalized above the certificate's cut are void in
    /// the new term. The device drops them, takes its state again from the
    /// holder, and returns the submissions those blocks had finalized, which
    /// no other device holds; see [`Self::discarded`].
    ///
    /// An error after the certificate was accepted leaves the node stopped;
    /// a start with [`EmbeddedConfig::following`] completes the switch.
    /// Dropping the call does what dropping [`Self::take_over`] does.
    pub async fn follow(
        &mut self,
        certificate: TermCertificate,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        self.running()?;
        if self.node.config.switching.is_none() {
            return Err(TermRefusal::NotConfigured.into());
        }
        let holder = self.followed(&certificate.change)?;
        let config = self.node.config.following(&holder.key)?;
        self.node
            .term
            .accept(Authorization::Classical(certificate), Accept::Follow)
            .await?;
        self.restart(config).await?;
        self.discarded()
    }

    /// The device to follow under `certificate`: its holder, when the host
    /// gave an address for it and state does not hold it as removed at or
    /// below the cut. A holder this device cannot switch with is refused as
    /// [`Self::hand_over`] refuses such a successor.
    fn followed(&self, change: &TermChange) -> Result<crate::Device, TermRefusal> {
        if let Some(holder) = self.node.roster.holder(change) {
            return Ok(holder);
        }
        let this = self
            .node
            .config
            .switching
            .as_ref()
            .map(|switching| device_id(&switching.device_key.public_key()));
        if this == Some(change.holder) {
            return Err(TermRefusal::Holder);
        }
        Err(TermRefusal::unknown_device(&change.holder))
    }

    /// The finalized submissions that rewinds of this device voided and the
    /// host has not acknowledged, in the order they had executed.
    ///
    /// A device that follows a later term drops the blocks it finalized
    /// above that term's cut. The report is written before they are dropped
    /// and kept in the data directory, so it survives a restart. The host
    /// submits again what it still wants, to the active device, and then
    /// calls [`Self::acknowledge_discarded`].
    pub fn discarded(&self) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        Ok(crate::term::discarded(&self.node.data_dir)?)
    }

    /// Forget the report [`Self::discarded`] returns.
    pub fn acknowledge_discarded(&self) -> Result<(), EmbedError> {
        Ok(crate::term::acknowledge(&self.node.data_dir)?)
    }

    /// Resolves when this active device learns that another device holds a
    /// later term, with that term's certificate.
    ///
    /// The device asks the others before its first proposal after every
    /// start, after a gap in its own blocks longer than
    /// [`crate::Switching::freshness`] (the machine slept), and every
    /// freshness window while it proposes. Once this resolves it proposes
    /// nothing more, and the host calls [`Self::follow`] with the certificate.
    pub async fn demoted(&self) -> TermCertificate {
        self.node.term.demoted().await
    }

    /// Resolves when another device answers this active device as the
    /// deployment's validator and no certificate settles which of them holds
    /// the term.
    ///
    /// This device proposes nothing while the other keeps answering, and
    /// asks again at each of its turns. Nothing is stored. The host follows
    /// with a certificate this device can verify, or stops the other device.
    pub async fn contested(&self) -> crate::Contest {
        self.node.term.contested().await
    }

    /// Stop this node and start one with `config` in its place.
    ///
    /// The node owns the thread it stops and the thread it starts before it
    /// waits for either, so a caller dropped during a wait leaves both to
    /// [`Self::stop`].
    async fn restart(&mut self, config: EmbeddedConfig) -> Result<(), EmbedError> {
        self.restart_routed(
            config,
            #[cfg(feature = "post-quantum")]
            None,
        )
        .await
    }

    async fn restart_routed(
        &mut self,
        config: EmbeddedConfig,
        #[cfg(feature = "post-quantum")] route: Option<vera_client::HybridRpcEndpoint>,
    ) -> Result<(), EmbedError> {
        self.interrupted = true;
        let switch = Switch(self);
        switch.0.node.thread.halt().await?;
        let rpc_socket = switch.0.node.rpc_socket.take();
        let (node, mut ready) = launch::launch(config, rpc_socket)?;
        switch.0.node = node;
        switch.0.rpc = switch.0.node.thread.started(&mut ready).await?;
        #[cfg(feature = "post-quantum")]
        if let Some(endpoint) = route {
            switch
                .0
                .node
                .term
                .restore_rpc_route(endpoint, switch.0.rpc_addr())
                .await?;
        }
        switch.0.interrupted = false;
        Ok(())
    }

    /// Refuse a call on a node that a switch stopped and did not start again.
    fn running(&self) -> Result<(), EmbedError> {
        if self.interrupted {
            return Err(EmbedError::Interrupted);
        }
        if let Some(retirement) = self.node.retirement.current() {
            return Err(EmbedError::Term(retirement.refusal()));
        }
        Ok(())
    }

    /// Watch the authenticated result of a planned local voter retirement.
    ///
    /// This does not consume the thread result or borrow the node during a wait.
    #[must_use]
    pub fn retirement_watch(&self) -> RetirementWatch {
        self.node.retirement.clone()
    }

    /// Wait until the node stops on its own, which is always an error.
    ///
    /// After a switch that failed or was dropped midway this resolves at
    /// once with [`EmbedError::Interrupted`].
    pub async fn failed(&mut self) -> EmbedError {
        if self.interrupted {
            return EmbedError::Interrupted;
        }
        self.node.thread.failed().await
    }

    /// Stop the node and wait for its thread to finish.
    ///
    /// When this returns, with `Ok` or with the error the node ended on, no
    /// thread of the node runs and its directory is free. That holds after a
    /// [`Self::take_over`] or [`Self::follow`] that failed or was dropped
    /// midway: this waits for the thread that call was stopping or had
    /// started. Dropping this call before it returns leaves the thread to
    /// stop by itself, like dropping the node.
    pub async fn stop(mut self) -> Result<(), EmbedError> {
        self.node.thread.halt().await
    }
}

/// A switch in progress. One that ends before the new node serves leaves the
/// node marked as interrupted and its thread told to stop.
struct Switch<'a>(&'a mut EmbeddedNode);

impl Drop for Switch<'_> {
    fn drop(&mut self) {
        if self.0.interrupted {
            self.0.node.thread.signal();
        }
    }
}

/// Refuse a role the device's stored term rules out.
///
/// A device that announced a handover, that knows another device holds the
/// newest term, or that followed the deployment and has accepted no
/// certificate naming it since, must not validate: it would finalize blocks
/// beside the active device. A certificate naming this device that it held
/// before it followed does not count; resuming (`resume_stopped`) does.
fn refuse_role(config: &EmbeddedConfig) -> Result<(), EmbedError> {
    if matches!(config.role, DeviceRole::Backup(_)) {
        return Ok(());
    }
    if config.switching.is_some()
        && config.deployment.is_none()
        && matches!(config.role, DeviceRole::Active)
    {
        return Err(TermRefusal::KeysInFiles.into());
    }
    if let Some(switching) = &config.switching
        && config.leader_timeout <= switching.answer_timeout
    {
        return Err(EmbedError::Config(
            "the answer timeout must be shorter than the leader timeout",
        ));
    }
    let record = TermRecord::load(&config.data_dir)?;
    let this = config
        .switching
        .as_ref()
        .map(|switching| device_id(&switching.device_key.public_key()));
    let named = |certificate: &Authorization| this == Some(certificate.change().holder);
    // A takeover this device accepted is later than a handover it announced.
    if record.taking_over.as_ref().is_some_and(named) {
        return Ok(());
    }
    if let Some(change) = record.handed_over {
        return Err(TermRefusal::HandedOver(Box::new(change)).into());
    }
    match record.deciding() {
        Some(certificate) if !named(certificate) => Err(certificate.superseded().into()),
        _ if record.followed => Err(TermRefusal::NotCertified.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod cancel_tests;

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use vera_domain::{TermChange, TermCut};
    use vera_modules::vera::administration::OperatorPolicy;

    use super::*;
    use crate::{DeviceKey, SoloGenesis, Switching};

    fn switching(directory: &std::path::Path) -> (EmbeddedConfig, B256) {
        let genesis = SoloGenesis {
            sealed_bulletin: false,
            chain_id: 9_272,
            operators: OperatorPolicy {
                threshold: 1,
                keys: vec![
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into(),
                ],
            },
            timestamp: 1_800_000_000,
            policies: Vec::new(),
            devices: Vec::new(),
        };
        let listen = "127.0.0.1:0".parse().unwrap();
        let deployment = SoloDeployment::create(&genesis, listen).unwrap();
        let mut config = EmbeddedConfig::adopt(directory, deployment, listen).unwrap();
        let key = DeviceKey::generate().unwrap();
        let this = device_id(&key.public_key());
        config.switching = Some(Switching::new(key, Vec::new()));
        (config, this)
    }

    fn certificate(term: u64, holder: B256) -> TermCertificate {
        TermCertificate {
            change: TermChange {
                genesis_id: B256::repeat_byte(1),
                term,
                holder,
                cut: TermCut {
                    height: 10 * term,
                    block: B256::repeat_byte(3),
                },
            },
            approvals: Vec::new(),
            devices: Vec::new(),
        }
    }

    #[test]
    fn a_takeover_this_device_accepted_outlives_the_handover_it_announced() {
        let directory = tempfile::tempdir().unwrap();
        let (config, this) = switching(directory.path());
        let handed = certificate(1, B256::repeat_byte(8)).change;
        let mut record = TermRecord {
            handed_over: Some(handed),
            ..TermRecord::default()
        };
        record.store(directory.path()).unwrap();
        assert!(matches!(
            refuse_role(&config),
            Err(EmbedError::Term(TermRefusal::HandedOver(_)))
        ));
        record.taking_over = Some(Authorization::Classical(certificate(2, this)));
        record.store(directory.path()).unwrap();
        refuse_role(&config).unwrap();
        record.taking_over = Some(Authorization::Classical(certificate(
            2,
            B256::repeat_byte(8),
        )));
        record.store(directory.path()).unwrap();
        assert!(matches!(
            refuse_role(&config),
            Err(EmbedError::Term(TermRefusal::HandedOver(_)))
        ));
    }

    #[test]
    fn a_stopped_device_resumes_a_handover_unless_it_was_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let (config, this) = switching(directory.path());
        let mut record = TermRecord {
            handed_over: Some(certificate(1, B256::repeat_byte(8)).change),
            resync: true,
            ..TermRecord::default()
        };
        record.store(directory.path()).unwrap();
        EmbeddedNode::resume_stopped(&config).unwrap();
        refuse_role(&config).unwrap();
        assert!(TermRecord::load(directory.path()).unwrap().resync);
        record.followed = true;
        record.store(directory.path()).unwrap();
        EmbeddedNode::resume_stopped(&config).unwrap();
        refuse_role(&config).unwrap();
        record.followed = false;

        record.certificate = Some(Authorization::Classical(certificate(
            1,
            B256::repeat_byte(8),
        )));
        record.store(directory.path()).unwrap();
        assert!(matches!(
            EmbeddedNode::resume_stopped(&config),
            Err(EmbedError::Term(TermRefusal::Superseded(_)))
        ));
        record.certificate = Some(Authorization::Classical(certificate(1, this)));
        record.store(directory.path()).unwrap();
        EmbeddedNode::resume_stopped(&config).unwrap();
        refuse_role(&config).unwrap();
    }

    #[test]
    fn a_backup_directory_does_not_start_as_the_validator_without_a_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let (config, this) = switching(directory.path());
        refuse_role(&config).unwrap();
        crate::term::settle_role(directory.path(), false).unwrap();
        refuse_role(&config).unwrap();
        crate::term::settle_role(directory.path(), true).unwrap();
        assert!(matches!(
            refuse_role(&config),
            Err(EmbedError::Term(TermRefusal::NotCertified))
        ));
        // Starting as the validator does not by itself make the device one.
        crate::term::settle_role(directory.path(), false).unwrap();
        assert!(matches!(
            refuse_role(&config),
            Err(EmbedError::Term(TermRefusal::NotCertified))
        ));
        let mut record = TermRecord::load(directory.path()).unwrap();
        record.taking_over = Some(Authorization::Classical(certificate(1, this)));
        record.store(directory.path()).unwrap();
        refuse_role(&config).unwrap();
    }

    #[test]
    fn a_holder_that_followed_validates_again_only_by_resuming() {
        let directory = tempfile::tempdir().unwrap();
        let (config, this) = switching(directory.path());
        TermRecord {
            certificate: Some(Authorization::Classical(certificate(1, this))),
            ..TermRecord::default()
        }
        .store(directory.path())
        .unwrap();
        refuse_role(&config).unwrap();
        crate::term::settle_role(directory.path(), true).unwrap();
        assert!(matches!(
            refuse_role(&config),
            Err(EmbedError::Term(TermRefusal::NotCertified))
        ));
        EmbeddedNode::resume_stopped(&config).unwrap();
        refuse_role(&config).unwrap();
    }

    #[test]
    fn the_answer_timeout_stays_below_the_leader_timeout() {
        let directory = tempfile::tempdir().unwrap();
        let (mut config, _) = switching(directory.path());
        config.switching.as_mut().unwrap().answer_timeout = config.leader_timeout;
        assert!(matches!(refuse_role(&config), Err(EmbedError::Config(_))));
    }
}
