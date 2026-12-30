//! Starting the thread an embedded node runs on.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, OnceLock},
};

use commonware_runtime::Runner as _;
use tokio::sync::oneshot;
use vera_domain::{ConsensusPublicKey, PublicKey, UnsupportedVersion};
use vera_genesis::VeraGenesis;
use vera_jsonrpc::LocalRpc;

use super::{
    DeviceRole, EmbedError, EmbeddedConfig, directory, rpc_socket::RpcSocket, thread::NodeThread,
};
use crate::{
    NodeOptions, NodeSettings, RpcMode, TermRefusal, WatchdogMode,
    term::{TermControl, device_id},
};

/// The node's root future is polled on this thread and needs more than a spawned thread's default stack.
const NODE_STACK_BYTES: usize = 16 * 1024 * 1024;

/// Longest a stop waits for the blocks already proposed to finalize.
///
/// A block normally finalizes within a few hundred milliseconds. A stop that
/// gives up here is recovered like an interruption.
const STOP_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// A node whose thread has started, with what its host reads from it.
#[derive(Debug)]
pub(super) struct Launched {
    pub(super) rpc_socket: Option<RpcSocket>,
    pub(super) p2p_addr: SocketAddr,
    /// The account's devices as the node follows them.
    pub(super) roster: crate::DeviceRoster,
    pub(super) genesis: VeraGenesis,
    pub(super) consensus_key: ConsensusPublicKey,
    pub(super) identity: PublicKey,
    pub(super) backup: bool,
    pub(super) data_dir: PathBuf,
    pub(super) config: Box<EmbeddedConfig>,
    pub(super) term: TermControl,
    pub(super) thread: NodeThread,
    /// The committees the node verified, for the host's switching checks.
    pub(super) committees: crate::home_committees::HomeCommittees,
    pub(super) cut_offs: crate::TransportCutOffs,
}

/// Check `config`, claim its directory and start the node's thread.
///
/// Returns without waiting for the node: the receiver resolves with its
/// method table once it serves requests, and [`NodeThread::started`] waits
/// for that. The caller owns the thread from here on.
pub(super) fn launch(
    config: EmbeddedConfig,
    rpc_socket: Option<RpcSocket>,
) -> Result<(Launched, oneshot::Receiver<LocalRpc>), EmbedError> {
    let threads = config.thread_budget();
    let worker_threads = std::num::NonZeroUsize::new(threads.workers)
        .ok_or(EmbedError::Config("worker thread count must be positive"))?;
    let max_blocking_threads = std::num::NonZeroUsize::new(threads.max_blocking)
        .ok_or(EmbedError::Config("blocking thread count must be positive"))?;
    if let Some(reason) = config.history_memory.rejection() {
        return Err(EmbedError::Config(reason));
    }
    if config.p2p_dialable.is_some_and(|addr| addr.port() == 0) {
        return Err(EmbedError::Config(
            "p2p_dialable must specify a non-zero port",
        ));
    }
    let mut node_config = config.node_config();
    let mut configured = Box::new(config.clone());
    let claim = directory::claim(&config.data_dir)?;
    super::refuse_role(&config)?;
    let storage = config.data_dir.join("commonware");
    if storage.is_dir() {
        directory::refuse_held(&storage)?;
    }
    // A device runs under its own key in either role: the key the account's
    // other devices list for it, which the home's committee lists with the
    // device's own voter key.
    let device = match (&config.role, &config.switching) {
        (DeviceRole::Backup(backup), _) if backup.transport_key.is_some() => {
            backup.transport_key.clone().expect("checked above")
        }
        (_, Some(switching)) => switching.device_key.clone(),
        (_, None) => crate::DeviceKey::load_or_create(&config.data_dir)?,
    };
    let (genesis, peers, backup, home) = match &config.role {
        DeviceRole::Backup(backup) => {
            let (genesis, peers) = crate::solo::follow_solo(
                &node_config,
                &config.genesis,
                &backup.record,
                backup.active,
            )?;
            let peers = holder_route(
                &config.data_dir,
                &genesis,
                peers,
                &device,
                backup.active,
                config
                    .switching
                    .as_ref()
                    .map_or(&[][..], |switching| switching.devices.as_slice()),
            )?;
            (genesis, peers, Some(device), None)
        }
        DeviceRole::Active => {
            let (genesis, peers) =
                crate::solo::prepare_home(&node_config, &config.genesis, &device)?;
            // Refused before the consensus storage exists: term 0 is the
            // creator's, a later term its certificate's holder's.
            let holders = crate::term::TermHolders::new(
                crate::solo::creator(&genesis)?,
                crate::term::TermRecord::load(&config.data_dir)?.deciding(),
            )
            .map_err(|_| EmbedError::Config("the stored term names an invalid holder key"))?;
            if *holders.current() != device.public_key() {
                return Err(TermRefusal::NotCertified.into());
            }
            (genesis, peers, None, Some(device))
        }
    };
    let is_backup = backup.is_some();
    let offline = matches!(&config.role, DeviceRole::Backup(backup) if backup.offline);
    let p2p_listener =
        crate::p2p_listener::ReservedListener::bind(config.p2p_listen).map_err(|bind| {
            EmbedError::P2pBind {
                address: bind.address,
                source: bind.source,
            }
        })?;
    // A restart in place binds the port this start chose.
    node_config.network.listen_addr = p2p_listener.address().to_string();
    configured.p2p_listen = p2p_listener.address();
    let consensus_key = *genesis
        .decode_epoch_info()
        .map_err(|error| crate::SoloError::Genesis(error.to_string()))?
        .ok_or_else(|| crate::SoloError::Genesis("missing epoch information".into()))?
        .output
        .public()
        .public();
    crate::term::settle_role(&config.data_dir, is_backup)?;
    if is_backup {
        let this = config
            .switching
            .as_ref()
            .map(|switching| device_id(&switching.device_key.public_key()));
        crate::term::rewind(&config.data_dir, this, config.history_memory)?;
    }
    let identity = backup
        .as_ref()
        .or(home.as_ref())
        .map(crate::DeviceKey::public_key)
        .expect("a device runs under its own key");
    let verification_threads = std::num::NonZeroUsize::new(threads.verification);
    if threads.workers == 0 || threads.max_blocking == 0 || verification_threads.is_none() {
        return Err(EmbedError::Config("thread counts must be nonzero"));
    }
    crate::consensus_timeouts::validate(
        config.leader_timeout,
        config.certification_timeout,
        config.timeout_retry,
        std::time::Duration::from_millis(genesis.simplex.stall_timeout_ms),
    )
    .map_err(|error| EmbedError::Config(error.reason()))?;
    if let (Some(retained), Some(epoch_length)) = (
        config.history_retention,
        std::num::NonZeroU64::new(genesis.blocks_per_epoch),
    ) {
        crate::check_history_retention(retained, epoch_length)?;
    }
    if config
        .pacing
        .is_some_and(|pacing| pacing.idle >= config.leader_timeout)
    {
        return Err(EmbedError::Config(
            "idle wait must be shorter than the leader timeout",
        ));
    }
    let rpc_socket = match (rpc_socket, config.rpc_listen) {
        (Some(socket), Some(_)) => Some(socket),
        (_, Some(address)) => Some(RpcSocket::bind(address)?),
        (_, None) => None,
    };
    let rpc = match &rpc_socket {
        Some(socket) => RpcMode::Network(Some(socket.share()?)),
        None => RpcMode::Local,
    };
    let settings = NodeSettings {
        secrets_path: node_config.data_dir.join("secrets.json"),
        config: node_config,
        genesis: genesis.clone(),
        peers,
        // Unused without a network listener.
        rpc_addr: rpc_socket
            .as_ref()
            .map_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)), RpcSocket::address),
        leader_timeout: config.leader_timeout,
        certification_timeout: config.certification_timeout,
        timeout_retry: config.timeout_retry,
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let (table_tx, table_rx) = oneshot::channel::<LocalRpc>();
    let (stop_tx, stop_rx) = oneshot::channel();
    let (exit_tx, exit_rx) = oneshot::channel();
    let hold = crate::ProposalHold::default();
    let committees = crate::home_committees::HomeCommittees::default();
    let cut_offs = crate::TransportCutOffs::default();
    let (term, seat) = TermControl::new();
    // The list stays empty until the node has read its state, which may
    // hold a device the host names as removed. Backups do not connect to
    // each other, and a peer that never connects would still be asked for
    // blocks and state, so a backup admits none.
    let devices = crate::devices::DeviceList::new(Vec::new());
    let roster = crate::DeviceRoster::new(
        config
            .switching
            .as_ref()
            .map(|switching| switching.device_key.public_key()),
        config.backups.clone(),
        config
            .switching
            .as_ref()
            .map_or_else(Vec::new, |switching| switching.devices.clone()),
        (!is_backup).then(|| devices.clone()),
    );
    let options = NodeOptions {
        rpc,
        watchdog: WatchdogMode::Report,
        ready: Some(table_tx),
        p2p_listener: Some(p2p_listener),
        solo_pacing: config.pacing,
        verification_threads,
        history_memory: Some(config.history_memory),
        sizing: config.sizing,
        hold: Some(hold.clone()),
        home,
        committees: committees.clone(),
        devices,
        roster: Some(roster.clone()),
        backup,
        offline,
        switching: config.switching,
        transport: config.transport,
        finality_pin: config.finality_pin,
        term: Some(seat),
        cut_offs: cut_offs.clone(),
    };
    let thread_setup = config.thread_setup;
    let data_dir = config.data_dir.clone();
    let storage = config.data_dir.join("commonware");
    std::fs::create_dir_all(&storage).map_err(|source| crate::SoloError::Io {
        path: storage.clone(),
        source,
    })?;
    directory::refuse_held(&storage)?;
    let handle = std::thread::Builder::new()
        .name("vera-node".into())
        .stack_size(NODE_STACK_BYTES)
        .spawn(move || {
            // Threads take their placement from their creator, so the setup precedes the runtime.
            if let Some(setup) = thread_setup
                && let Err(error) = setup.run()
            {
                drop(claim);
                let _ = exit_tx.send(Err(EmbedError::ThreadSetup(error)));
                return;
            }
            let runtime = commonware_runtime::tokio::Config::default()
                .with_storage_directory(storage)
                .with_worker_threads(worker_threads)
                .with_max_blocking_threads(max_blocking_threads);
            let table = Arc::new(OnceLock::new());
            let served = table.clone();
            let decided = Arc::new(std::sync::Mutex::new(None));
            let recorded = decided.clone();
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                commonware_runtime::tokio::Runner::new(runtime).start(|context| async move {
                    ::tokio::spawn(async move {
                        if let Ok(rpc) = table_rx.await {
                            let _ = served.set(rpc.clone());
                            let _ = ready_tx.send(rpc);
                        }
                    });
                    let stopped = |result: anyhow::Result<()>| {
                        Err(match result {
                            Ok(()) => EmbedError::Stopped("node actors exited".into()),
                            Err(error) => match error
                                .downcast::<crate::p2p_listener::P2pBindError>()
                            {
                                Ok(bind) => EmbedError::P2pBind {
                                    address: bind.address,
                                    source: bind.source,
                                },
                                Err(error) => match error.downcast::<TermRefusal>() {
                                    Ok(refusal) => EmbedError::Term(refusal),
                                    Err(error) => match error.downcast::<UnsupportedVersion>() {
                                        Ok(version) => EmbedError::UnsupportedVersion(version),
                                        Err(error) => EmbedError::Stopped(format!("{error:#}")),
                                    },
                                },
                            },
                        })
                    };
                    let mut node =
                        std::pin::pin!(crate::run_node_with_options(context, settings, options));
                    let result = async {
                        ::tokio::select! {
                            result = &mut node => return stopped(result),
                            _ = stop_rx => {}
                        }
                        // The node keeps running until the views in flight have finalized.
                        ::tokio::select! {
                            result = &mut node => stopped(result),
                            _ = hold.settle(STOP_SETTLE) => Ok(()),
                        }
                    }
                    .await;
                    *recorded
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
                });
            }));
            let decided = decided
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let result = ended(run.is_ok(), decided);
            // The table holds the node's state, and that state holds the directory.
            // A host's clone may outlive the node, so the directory is freed here.
            if let Some(rpc) = table.get() {
                rpc.close();
            }
            drop(claim);
            // A host that dropped the node no longer observes the outcome.
            let _ = exit_tx.send(result);
        })
        .map_err(EmbedError::Thread)?;
    let launched = Launched {
        rpc_socket,
        p2p_addr: configured.p2p_listen,
        roster,
        genesis,
        consensus_key,
        identity,
        backup: is_backup,
        data_dir,
        config: configured,
        term,
        thread: NodeThread::new(stop_tx, exit_rx, handle),
        committees,
        cut_offs,
    };
    Ok((launched, ready_rx))
}

/// Reach the device that holds the stored term, or the home's creator, which
/// holds term 0, under its device key at the address the host gave.
fn holder_route(
    directory: &std::path::Path,
    genesis: &VeraGenesis,
    mut peers: crate::PeerSet,
    this: &crate::DeviceKey,
    active: SocketAddr,
    devices: &[crate::Device],
) -> Result<crate::PeerSet, EmbedError> {
    use commonware_codec::DecodeExt as _;
    let record = crate::term::TermRecord::load(directory)?;
    let holder = record.deciding().map_or_else(
        || crate::solo::creator(genesis).ok(),
        |certificate| {
            PublicKey::decode(commonware_codec::Copying(
                certificate.change().holder.as_slice(),
            ))
            .ok()
        },
    );
    // A device that held the term it knows of follows the device listening
    // where it was told the active device is.
    let holder = holder
        .filter(|holder| *holder != this.public_key())
        .or_else(|| {
            devices
                .iter()
                .find(|device| device.address == active)
                .map(|device| device.key.clone())
        });
    if let Some(holder) = holder {
        peers.participants = vec![holder.clone()];
        peers.bootstrappers = vec![(holder, active)];
    }
    Ok(peers)
}

/// How a node ended, from whether its runtime unwound and the result its root
/// returned, if it returned.
///
/// Commonware aborts the node's tasks once the root has returned, and a task
/// that observes a sibling's abort can panic then. How the node ended was
/// decided before that.
fn ended(completed: bool, decided: Option<Result<(), EmbedError>>) -> Result<(), EmbedError> {
    let result = decided.ok_or(EmbedError::Panicked)?;
    if !completed {
        tracing::warn!("a node task panicked while the stopped node's runtime shut down");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_after_the_node_returned_keeps_how_it_ended() {
        let refusal = || Err(EmbedError::Term(TermRefusal::NotCertified));
        for completed in [true, false] {
            assert!(matches!(
                ended(completed, Some(refusal())),
                Err(EmbedError::Term(TermRefusal::NotCertified))
            ));
            assert!(matches!(ended(completed, Some(Ok(()))), Ok(())));
        }
        assert!(matches!(ended(false, None), Err(EmbedError::Panicked)));
    }
}
