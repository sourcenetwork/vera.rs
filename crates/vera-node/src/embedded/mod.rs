//! A validator hosted inside another program.
//!
//! The node runs on its own thread and Commonware runtime, so the host needs no
//! particular async runtime. Stopping drops that runtime; durability relies on
//! the same recovery path as an interrupted daemon.

mod active_address;
mod approval;
mod config;
mod device_set;
mod directory;
mod error;
mod launch;
mod role;
mod route;
mod rpc_socket;
mod thread;
mod thread_budget;
mod thread_setup;
mod transport_cut_offs;
mod voter;

use std::net::SocketAddr;

use alloy_primitives::B256;
use launch::Launched;
use vera_domain::{ConsensusPublicKey, PublicKey, TermCertificate, TermChange};
use vera_genesis::VeraGenesis;
use vera_jsonrpc::LocalRpc;

pub use config::EmbeddedConfig;
pub use error::EmbedError;
pub use role::{Backup, DeviceRole};
use route::Route;
use rpc_socket::RpcSocket;
pub use thread_budget::ThreadBudget;
pub use thread_setup::ThreadSetup;

use crate::{
    DiscardedSubmission, SoloError, TermRefusal,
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
}

/// Query the followed device over the authenticated term channel.
#[derive(Clone, Debug)]
pub struct HolderHeadQuery(crate::term::TermControl);

impl HolderHeadQuery {
    /// Get the holder's finalized block identifier. The caller must separately
    /// verify the finality proof and bound the wait for an answer.
    pub async fn query(&self) -> Result<vera_domain::TermCut, TermRefusal> {
        self.0.holder_head().await
    }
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
        })
    }

    /// Obtain a query handle that does not keep the node running.
    #[must_use]
    pub fn holder_head_query(&self) -> HolderHeadQuery {
        HolderHeadQuery(self.node.term.clone())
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
    /// The successor votes under its own voter key, so the committee of the
    /// epoch after the cut must list it: a device enrolled during an epoch
    /// is refused with [`TermRefusal::NotListed`], naming the epoch, and this
    /// device proposes again.
    ///
    /// From here on this device proposes nothing, also after a restart,
    /// until it follows or [`Self::resume`] undoes the announcement. A
    /// successor that is not connected, or does not hold the final block
    /// within [`crate::Switching::answer_timeout`], fails the call with
    /// [`TermRefusal::SuccessorNotCurrent`] and the device stays active.
    pub async fn hand_over(&self, successor: &PublicKey) -> Result<TermChange, EmbedError> {
        self.running()?;
        let change = self.node.term.hand_over(successor.clone()).await?;
        if let Err(refusal) = self.check_listed(successor, change.cut.height) {
            self.node.term.resume().await?;
            return Err(refusal.into());
        }
        Ok(change)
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

    /// Become the active device in the term `authorization` starts.
    ///
    /// The authorization is a [`TermCertificate`] the operator policy approved
    /// or, with the `post-quantum` feature, a
    /// [`crate::HybridTermAuthorization`] a majority of the listed devices
    /// approved. The backup checks it against the operator policy and the
    /// device list in its own state, that it names this device, that its term
    /// is above every term the device has seen, and that the device's newest
    /// block is the cut. It also checks that the committee of the epoch after
    /// the cut lists this device's own voter key: a key enrolled during an
    /// epoch counts from the next one, and the call is refused with
    /// [`TermRefusal::NotListed`], naming that epoch, before then. It then
    /// stops and starts again in place as the deployment's validator, voting
    /// under its own voter key from its first block. No key material moves:
    /// the device holds no other device's key. A refusal leaves the backup
    /// running. Clones of [`Self::rpc`] taken before the call end with it.
    ///
    /// An error after the certificate was accepted leaves the node stopped;
    /// the certificate is stored, and a start with
    /// [`EmbeddedConfig::validating`] completes the switch.
    ///
    /// The call may be dropped. Once acceptance is requested, further calls
    /// on a dropped switch fail with [`EmbedError::Interrupted`], and
    /// [`Self::stop`] joins its node. A start with validating configuration
    /// completes a takeover whose certificate was stored.
    pub async fn take_over(
        &mut self,
        authorization: impl Into<Authorization>,
    ) -> Result<(), EmbedError> {
        self.take_over_to(authorization.into(), None).await
    }

    async fn take_over_to(
        &mut self,
        authorization: Authorization,
        route: Option<Route>,
    ) -> Result<(), EmbedError> {
        self.running()?;
        self.check_listed(self.identity(), authorization.change().cut.height)?;
        let config = self.node.config.validating();
        // The term actor owns the acceptance once its command is enqueued. A
        // dropped caller may leave a durable takeover behind before it gets the reply.
        self.interrupted = true;
        if let Err(refusal) = self.node.term.accept(authorization, Accept::TakeOver).await {
            self.interrupted = false;
            return Err(refusal.into());
        }
        self.restart(config, route).await
    }

    /// The newest accepted term change, irrespective of its signature suite.
    #[must_use]
    pub fn accepted_term_change(&self) -> Option<TermChange> {
        self.node.term.accepted_change()
    }

    /// Follow the device that holds the term `authorization` starts.
    ///
    /// The node checks the authorization, as [`Self::take_over`] does, against the operator policy and the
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
        authorization: impl Into<Authorization>,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        self.follow_to(authorization.into(), None).await
    }

    async fn follow_to(
        &mut self,
        authorization: Authorization,
        route: Option<Route>,
    ) -> Result<Vec<DiscardedSubmission>, EmbedError> {
        self.running()?;
        if self.node.config.switching.is_none() {
            return Err(TermRefusal::NotConfigured.into());
        }
        let holder = self.followed(authorization.change())?;
        let config = self.node.config.following(&holder.key)?;
        self.interrupted = true;
        let offered = *authorization.change();
        if let Err(refusal) = self.node.term.accept(authorization, Accept::Follow).await {
            // Locating the rewind point can fail after durable demotion.
            self.interrupted = self.node.term.accepted_change() == Some(offered);
            return Err(refusal.into());
        }
        self.restart(config, route).await?;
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

    /// Cache this device's public transport proof at the certified cut before
    /// reopening as a backup. The backup authenticates the proof on startup.
    #[cfg(feature = "post-quantum")]
    pub async fn cache_follow_transport(&self, change: &TermChange) -> Result<(), EmbedError> {
        if self.node.config.transport.device.is_none() {
            return Ok(());
        }
        let switching = self
            .node
            .config
            .switching
            .as_ref()
            .ok_or(TermRefusal::NotConfigured)?;
        let device = device_id(&switching.device_key.public_key());
        let cache = async {
            let mut evidence: vera_permission::HybridTermEvidence = self
                .rpc
                .request(
                    "vera_getHybridTermEvidence",
                    vec![serde_json::json!(change.cut), serde_json::json!([device])],
                )
                .await?;
            let record = evidence.credentials.pop().ok_or_else(|| {
                anyhow::anyhow!("certified cut returned no local device transport proof")
            })?;
            let response = vera_permission::RecordResponse {
                revision: evidence.revision,
                record,
            };
            let path = self.node.data_dir.join("device-transport-proof.json");
            let bytes = serde_json::to_vec(&response)?;
            vera_cli::write_durable(&path, &bytes)?;
            Ok::<_, anyhow::Error>(())
        };
        cache.await.map_err(|error| {
            EmbedError::Stopped(format!("caching transport at the certified cut: {error:#}"))
        })
    }

    /// Resolves when this active device learns that another device holds a
    /// later term, with that term's certificate.
    ///
    /// The device asks the others before its first proposal after every
    /// start, after a gap in its own blocks longer than
    /// [`crate::Switching::freshness`] (the machine slept), and every
    /// freshness window while it proposes. Once this resolves it proposes
    /// nothing more, and the host calls [`Self::follow`] with the certificate.
    pub async fn demoted(&self) -> Authorization {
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
    async fn restart(
        &mut self,
        config: EmbeddedConfig,
        route: Option<Route>,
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
            let address = switch.0.rpc_addr();
            switch
                .0
                .node
                .term
                .restore_rpc_route(endpoint, address)
                .await?;
        }
        #[cfg(not(feature = "post-quantum"))]
        let _ = route;
        switch.0.interrupted = false;
        Ok(())
    }

    /// Refuse a call on a node that a switch stopped and did not start again.
    const fn running(&self) -> Result<(), EmbedError> {
        if self.interrupted {
            return Err(EmbedError::Interrupted);
        }
        Ok(())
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
            blocks_per_epoch: crate::SOLO_BLOCKS_PER_EPOCH,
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
        let mut config = EmbeddedConfig::new(directory, genesis, listen);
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
        let claim = super::directory::claim(directory.path()).unwrap();
        assert!(matches!(
            super::launch::launch(config.clone(), None),
            Err(EmbedError::DirectoryInUse(_))
        ));
        drop(claim);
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

    #[test]
    fn p2p_dialable_with_port_zero_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let (mut config, _) = switching(directory.path());
        config.p2p_dialable = Some("127.0.0.1:0".parse().unwrap());
        assert!(matches!(
            super::launch::launch(config, None),
            Err(EmbedError::Config(_))
        ));
    }
}
