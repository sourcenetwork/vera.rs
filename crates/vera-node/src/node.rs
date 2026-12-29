//! Validator assembly: start every commonware actor around the vera application
//! and run until one of them stops.

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use commonware_broadcast::buffered;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Reporters,
    simplex::marshal::{
        self, Identifier, core::Actor as MarshalActor, resolver::handler, standard::Deferred,
    },
    simplex::{
        SkipBudget,
        config::{ForwardPolicy, SkipPolicy},
    },
    types::{Epoch, FixedEpocher, Height, ViewDelta},
};
use commonware_cryptography::{Digested, Digestible as _, Signer as _, certificate::Provider as _};
use commonware_glue::stateful::{
    Config as StatefulConfig, Stateful, SyncPlan,
    db::{Publisher, SyncEngineConfig, p2p as state_p2p},
};
use commonware_p2p::{Provider as _, Receiver as _, authenticated::discovery};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_runtime::{Handle, Spawner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_storage::{
    archive::{Archive as _, prunable},
    translator::TwoCap,
};
use commonware_utils::{NZDuration, NZU64, NZUsize, sequence::Unit};
use tracing::{error, info};
use vera_app::{
    ConsensusScheme, StatefulVeraApp,
    ordered_state::{OrderedState, ordered_config},
};
use vera_backend::{
    native::{self, NativeDb},
    p2p::{MAX_FETCH_OPS, Resolver as StateResolver},
};
use vera_consensus::components::InMemoryMempool;
use vera_domain::EpochMaterial;
use vera_epoch::dkg::{
    SecretStore as _,
    fence::Fence,
    orchestrator, probe, reshare,
    state_sync::{Config as StateSyncConfig, Plan as StateSyncPlan, StateSync},
    types::Payload,
};
use vera_executor::{MempoolValidator, VeraExecutor};
use vera_indexer::{BlockIndex, LightBlockIndex, StoredEpochMaterial};
use vera_jsonrpc::{IndexedStateProvider, NodeState, RpcServer, TxSubmitCallback};

use crate::{
    BACKFILL_CHANNEL, BROADCAST_CHANNEL, CERTIFICATE_CHANNEL, DKG_CHANNEL, DKG_PROBE_CHANNEL,
    DynamicProvider, IO_BUFFER_SIZE, MAILBOX_SIZE, MAX_BLOCK_TXS, MAX_PARTICIPANTS,
    MAX_SUPPORTED_MODE, MAX_TX_BYTES, MEMPOOL_CHANNEL, NAMESPACE, NodeOptions, NodeSettings,
    PAGE_SIZE, RESOLVER_CHANNEL, REVEAL, Registrar, RegistryParticipants, RpcMode, SHARING_MODE,
    TxGossip, VOTE_CHANNEL,
    peer_capacity::PeerCapacity,
    rejoin,
    runtime_scheme::{RuntimeSchedule, RuntimeScheme},
    secret_store::NodeSecretStore,
    sink::{FinalizationArtifacts, FinalizationLookup, NodeSink, SinkParts},
    spawn_tx_receiver,
    tx_admission::Admission,
    tx_gossip::SharedValidator,
};

pub(super) const PARTITION_PREFIX: &str = "vera";

/// Run a validator until one of its actors stops.
pub async fn run_node(context: tokio::Context, settings: NodeSettings) -> anyhow::Result<()> {
    run_node_with_rpc_listener(context, settings, None).await
}

/// Run with an optional prebound RPC listener; P2P still binds its configured address.
pub async fn run_node_with_rpc_listener(
    context: tokio::Context,
    settings: NodeSettings,
    rpc_listener: Option<std::net::TcpListener>,
) -> anyhow::Result<()> {
    run_node_with_options(context, settings, NodeOptions::daemon(rpc_listener)).await
}

/// Run a validator hosted by another program until one of its actors stops.
pub async fn run_node_with_options(
    context: tokio::Context,
    settings: NodeSettings,
    options: NodeOptions,
) -> anyhow::Result<()> {
    settings.genesis.validate_timestamp()?;
    settings
        .genesis
        .simplex
        .validate()
        .map_err(anyhow::Error::msg)?;
    let NodeOptions {
        rpc,
        watchdog,
        ready,
        p2p_listener,
        solo_pacing,
        verification_threads,
        history_memory,
        sizing,
        hold,
        backup,
        offline,
        home,
        committees,
        devices,
        roster,
        switching,
        transport,
        finality_pin,
        term: seat,
        cut_offs,
    } = options;
    let hold = hold.unwrap_or_default();
    if let RpcMode::Network(Some(listener)) = &rpc {
        anyhow::ensure!(
            listener.local_addr()? == settings.rpc_addr,
            "inherited RPC listener does not match configured address"
        );
    }
    let NodeSettings {
        config,
        genesis,
        peers,
        secrets_path,
        rpc_addr,
        leader_timeout,
        certification_timeout,
        timeout_retry,
    } = settings;
    crate::consensus_timeouts::validate(
        leader_timeout,
        certification_timeout,
        timeout_retry,
        Duration::from_millis(genesis.simplex.stall_timeout_ms),
    )
    .map_err(|error| {
        anyhow::anyhow!(
            "{error}; check --leader-timeout-ms, --notarization-timeout-ms and --nullify-retry-ms"
        )
    })?;
    let mut term_record = crate::term::TermRecord::load(&config.data_dir)?;
    let data_dir = config.data_dir.clone();
    let chain_id = config.chain_id;
    anyhow::ensure!(
        chain_id == genesis.chain_id,
        "config chain_id {chain_id} does not match genesis chain_id {}; fix the config",
        genesis.chain_id
    );
    let gas_limit = config.execution.gas_limit;
    let snapshot = config.snapshot.clone().unwrap_or_default();
    anyhow::ensure!(
        snapshot.record_bytes > 0
            && snapshot.peer_timeout_ms > 0
            && snapshot.initialization_timeout_ms > 0
            && snapshot.logs > 0,
        "snapshot byte limit, log limit and deadlines must be positive"
    );
    let term_length = std::num::NonZeroU64::new(genesis.simplex.term_length)
        .expect("validated leader term length");
    let blocks_per_epoch = std::num::NonZeroU64::new(genesis.blocks_per_epoch)
        .ok_or_else(|| anyhow::anyhow!("genesis blocks_per_epoch must be non-zero"))?;
    let peer_capacity = PeerCapacity::new(blocks_per_epoch, term_length)?;
    let prune_config = config
        .pruning
        .as_ref()
        .map(|pruning| {
            pruning
                .validate(blocks_per_epoch)
                .map_err(anyhow::Error::msg)?;
            Ok::<_, anyhow::Error>(commonware_glue::stateful::PruneConfig {
                maintenance_interval: pruning.maintenance_interval,
                retained_marshal_blocks: pruning.retained_consensus_revisions,
                retained_qmdb_blocks: pruning.retained_state_revisions,
            })
        })
        .transpose()?;
    let history_retention = config
        .history_retention
        .map(|retained| {
            crate::check_history_retention(retained, blocks_per_epoch)?;
            let interval =
                config
                    .pruning
                    .as_ref()
                    .map_or(crate::HISTORY_MAINTENANCE_INTERVAL, |pruning| {
                        std::num::NonZeroU64::new(pruning.maintenance_interval.get() as u64)
                            .expect("nonzero maintenance interval")
                    });
            Ok::<_, anyhow::Error>(crate::history::HistoryRetention {
                retained,
                interval,
                epoch_length: blocks_per_epoch,
            })
        })
        .transpose()?;
    // A validator's network identity is its consensus identity: peers accept
    // its votes and its replies to the epoch probe by that key. A backup is in
    // no committee and runs under a key of its own.
    let is_backup = backup.is_some();
    // A home's validator votes under its device key, which the home's
    // committee lists, and holds no consensus share.
    let is_home_validator = home.is_some();
    if is_home_validator && is_backup {
        return Err(crate::TermRefusal::ForeignKeys.into());
    }
    anyhow::ensure!(
        !genesis.is_home() || is_home_validator || is_backup,
        "a home's validator runs under its own device key"
    );
    let signing_key = match (&backup, &home) {
        (Some(device), _) | (None, Some(device)) => device.signer(),
        (None, None) => config.validator_key()?,
    };
    let local = signing_key.public_key();
    // Term 0 is its creator's. Another device validates only under the
    // newest certificate it stored, and only when that names it.
    if is_home_validator
        && local
            != *crate::term::TermHolders::new(
                crate::solo::creator(&genesis)?,
                term_record.deciding(),
            )?
            .current()
    {
        return Err(crate::TermRefusal::NotCertified.into());
    }
    let validator_index = match peers.participants.iter().position(|pk| *pk == local) {
        // A home's registry names its creator, which follows as a backup
        // once it hands the term over.
        Some(_) if is_backup && !genesis.is_home() => {
            anyhow::bail!("a backup cannot run under a validator key")
        }
        // A backup reports the validator it follows.
        _ if is_backup => 0,
        Some(index) => index,
        None => anyhow::bail!("validator key is not in peers.json"),
    };
    // A node that follows the device list sizes its network for the devices
    // its host names: it has not read its state yet.
    let admitted: Vec<_> = roster
        .as_ref()
        .map_or_else(|| devices.devices(), crate::DeviceRoster::sized)
        .into_iter()
        .filter(|key| *key != local)
        .collect();
    // A device that may switch is sized for the devices its host may add.
    let has_peers = peers.participants.len() > 1
        || is_backup
        || !admitted.is_empty()
        || switching.is_some()
        || transport.allow_backups;
    let epoch_info = genesis
        .decode_epoch_info()?
        .ok_or_else(|| anyhow::anyhow!("genesis.json is missing epoch_info"))?;
    let players = epoch_info.output.players().clone();
    let capacity = peer_capacity.participants();
    for (set, count) in [
        ("voting participants", players.len()),
        ("DKG players", epoch_info.players.len()),
        ("next DKG players", epoch_info.next_players.len()),
        ("registry validators", genesis.validators.len()),
    ] {
        anyhow::ensure!(
            count <= capacity,
            "genesis has {count} {set}, but epoch length {blocks_per_epoch} and leader term {term_length} support at most {capacity}",
        );
    }
    // The last block of every epoch reads the next participants from the registry.
    anyhow::ensure!(
        !genesis.validators.is_empty(),
        "genesis.json lists no registry validators"
    );
    let genesis_transport = genesis.validator_transport_keys()?;
    if let Some(directory) = &genesis_transport {
        anyhow::ensure!(
            directory.len() == epoch_info.next_players.len()
                && epoch_info
                    .next_players
                    .iter()
                    .all(|peer| directory.contains_key(peer))
                && players.iter().all(|peer| directory.contains_key(peer))
                && epoch_info
                    .players
                    .iter()
                    .all(|peer| directory.contains_key(peer)),
            "genesis transport directory does not match the genesis DKG roster"
        );
    }
    let requested_listen: std::net::SocketAddr = config.network.listen_addr.parse()?;
    let reserved_p2p = match p2p_listener {
        Some(reserved) => {
            anyhow::ensure!(
                reserved.address() == requested_listen,
                "inherited consensus listener does not match configured address"
            );
            reserved
        }
        None => crate::p2p_listener::ReservedListener::bind(requested_listen)?,
    };
    let bound_p2p = crate::p2p_listener::PreboundNetwork::from_reserved(
        context.child("network"),
        reserved_p2p,
    )?;
    let listen = bound_p2p.address;
    let dial: std::net::SocketAddr = config
        .network
        .dialable_addr
        .as_deref()
        .map_or(Ok(listen), str::parse)?;
    if config.network.dialable_addr.is_some() {
        anyhow::ensure!(
            dial.port() != 0,
            "dialable_addr must specify a non-zero port"
        );
    }
    let mut listener_claimed = bound_p2p.claimed;
    let prebound_slot = bound_p2p.slot;
    let prebound_network = bound_p2p.network;
    let page_cache = CacheRef::new(PAGE_SIZE, sizing.page_cache_pages);

    // The public genesis sharing always supplies the historical verifier.
    // Only a legacy validator opens a private share store for signing.
    let provider = DynamicProvider::default();
    let sharing = epoch_info.output.public().clone();
    let verifier = || ConsensusScheme::verifier(NAMESPACE, players.clone(), sharing.clone());
    // A home holds no share: no device ever signs with its BLS sharing.
    let (store, epoch_zero) = if is_backup || genesis.is_home() {
        (NodeSecretStore::observer(), verifier())
    } else {
        let mut store = NodeSecretStore::validator(secrets_path)?;
        let epoch_zero = match store.get_share(Epoch::zero()).await {
            Some(share) => {
                crate::provider::signer_scheme(&local, players.clone(), sharing.clone(), share)?
            }
            None => verifier(),
        };
        (store, epoch_zero)
    };
    provider.register(Epoch::zero(), epoch_zero);

    let verification_strategy = Rayon::new(ThreadPoolBuilder::new(
        verification_threads.unwrap_or_else(crate::options::default_verification_threads),
    ))?;
    let executor = VeraExecutor::new(chain_id)
        .with_membership_epochs(blocks_per_epoch, term_length)
        .with_native_verification_strategy(verification_strategy.clone());
    #[cfg(feature = "fault-injection")]
    let executor = executor.with_crash_marker(config.data_dir.join("module-commit-crash"));
    let modules = executor.modules().clone();
    let genesis_block =
        crate::native_genesis::load_or_create(&context, &config.data_dir, &genesis, &page_cache)
            .await?
            .with_payload(Payload::EpochInfo(epoch_info.clone()));
    let executor = executor.with_genesis_id(genesis_block.id().0.0);
    let execution_config = executor.config().clone();

    let finalization_metrics = crate::diagnostics::enabled().then(|| {
        Arc::new(crate::finalization_metrics::FinalizationMetrics::register(
            &context.child("finalization"),
        ))
    });
    let history = crate::FinalizedHistory::open_with(
        config.data_dir.join("history"),
        &genesis_block,
        history_memory,
    )?
    .with_metrics(finalization_metrics.clone());
    #[cfg(feature = "post-quantum")]
    let mut history = history;
    // A home's first committee is in its genesis record, which pins its finality.
    let home_genesis = crate::home_genesis::HomeGenesis::of(&genesis, genesis_block.id())?;
    let finality_pin = match (&home_genesis, finality_pin) {
        (Some(home), Some(pin)) if pin != home.pin() => {
            anyhow::bail!(
                "the host's finality pin is not the one the home's genesis record derives"
            )
        }
        (Some(home), _) => Some(home.pin()),
        (None, pin) => pin,
    };
    let checkpoint_capture = crate::checkpoint_capture::CheckpointCapture::load(
        &config.data_dir,
        genesis_block.id(),
        blocks_per_epoch,
        *sharing.public(),
        finality_pin,
    )?;
    if let (Some(home), Some(capture)) = (&home_genesis, &checkpoint_capture) {
        capture.install_genesis_committee(&home.record)?;
        committees.attach(capture.clone());
    }
    #[cfg(not(feature = "post-quantum"))]
    anyhow::ensure!(
        checkpoint_capture.is_none(),
        "ML-DSA finality requires the post-quantum build feature",
    );
    let startup_holders = if genesis.is_home() {
        let holders = crate::term::TermHolders::kept(
            crate::solo::creator(&genesis)?,
            &term_record,
            &config.data_dir,
        )?;
        if let Some(capture) = &checkpoint_capture {
            capture.hold_home_terms(holders.terms().clone());
            capture.drop_void_evidence(&history, holders.terms())?;
        }
        Some(holders)
    } else {
        None
    };
    let direct_proof_rpc = {
        #[cfg(feature = "post-quantum")]
        {
            is_backup
                && matches!(&term_record.certificate, Some(crate::term::Authorization::Hybrid(authorization)) if authorization.rpc.is_some())
        }
        #[cfg(not(feature = "post-quantum"))]
        {
            false
        }
    };
    #[cfg(feature = "post-quantum")]
    let mut transport = transport;
    #[cfg(feature = "post-quantum")]
    let checkpoint_capture = {
        let mut capture = checkpoint_capture;
        if is_backup
            && let Some(crate::term::Authorization::Hybrid(authorization)) =
                &term_record.certificate
            && authorization.rpc.is_some()
        {
            // Reconstruct the cut's trust from verified local evidence before
            // using a persisted socket as a recovery source.
            let mut local = capture.as_ref().map(|capture| capture.local_only());
            if let Some(local) = &mut local {
                let end = local.startup_epoch(
                    authorization
                        .certificate
                        .change
                        .cut
                        .height
                        .saturating_sub(1),
                )?;
                local.restore_for_startup(end).await?;
            }
            let verifier = crate::validator_transport::TransportFinality {
                committee: local,
                historical: *sharing.public(),
            };
            if let Some(address) =
                authorization.verified_recovery_rpc(&genesis_block.id().0, &verifier)?
            {
                let base = transport.proof_rpc.as_deref().unwrap_or("http://127.0.0.1");
                let base = base
                    .parse()
                    .map_err(|_| crate::TermRefusal::Policy("invalid backup RPC URL".into()))?;
                let url = vera_client::hybrid_rpc_url(base, address)
                    .map_err(|error| crate::TermRefusal::Policy(error.to_string()))?
                    .to_string();
                if let Some(capture) = &mut capture {
                    capture.set_archive_url(url.clone());
                }
                transport.proof_rpc = Some(url);
            }
        }
        capture
    };
    let runtime = RuntimeSchedule::new(
        checkpoint_capture
            .as_ref()
            .map(|capture| capture.activation_epoch()),
        (!is_backup).then(|| (local.clone(), config.data_dir.join("mldsa65-voters"))),
    );
    // A home's engine accepts votes from the holder of the newest term this
    // node knows alone, so a deposed device cannot finalize a block of its own;
    // a backup's, from the device it follows. The sink still refuses a block
    // signed by another device than its term's holder, where the node knows it.
    if let Some(holders) = startup_holders.as_ref() {
        let followed = followed(is_backup, &peers, holders);
        // Blocks at or below the cut are earlier holders': a node that has
        // not reached it still fetches them.
        let earlier_through = term_record
            .deciding()
            .map(|held| held.change().cut.height)
            .filter(|cut| history.head_height() < *cut)
            .map(|cut| Epoch::new(cut / blocks_per_epoch));
        runtime.hold_term(followed.clone(), earlier_through);
        devices.hold(followed.clone());
    }
    let timeout = Duration::from_millis(snapshot.initialization_timeout_ms);
    let mut restarting_with_mldsa65 = false;
    let mut verified_epoch = None;
    if let Some(capture) = &checkpoint_capture {
        let required_epoch = capture.startup_epoch(history.head_height())?;
        restarting_with_mldsa65 = runtime.is_post_quantum(Epoch::new(required_epoch));
        if let Some(schedule) = ::tokio::time::timeout(
            Duration::from_millis(snapshot.initialization_timeout_ms),
            capture.restore_for_startup(required_epoch),
        )
        .await??
        {
            verified_epoch = Some(schedule.latest_epoch());
            runtime.install(&schedule)?;
            #[cfg(feature = "post-quantum")]
            {
                // History follows the committees the capture verifies after startup.
                history = history.with_following_finality(&schedule, Arc::new(capture.clone()))?;
            }
            if restarting_with_mldsa65 {
                anyhow::ensure!(
                    runtime.verifier(Epoch::new(required_epoch)).is_some(),
                    "cannot start epoch {required_epoch} without its certified ML-DSA signer",
                );
                // A home's validator votes only in an epoch whose committee
                // lists its own voter key, and never under another device's.
                // A validator of a larger deployment follows until its
                // committee names it.
                let named = schedule
                    .checkpoint_at(required_epoch)
                    .is_some_and(|committee| {
                        committee
                            .validators
                            .iter()
                            .any(|(identity, _)| *identity == local)
                    });
                if is_home_validator && !named {
                    return Err(crate::TermRefusal::NotListed {
                        epoch: required_epoch,
                    }
                    .into());
                }
                if is_home_validator
                    && let Some(committee) = schedule.checkpoint_at(required_epoch)
                    && crate::voter_key::holds_foreign_seed(&config.data_dir, committee, &local)?
                {
                    return Err(crate::TermRefusal::ForeignKeys.into());
                }
            }
        }
    }
    let checkpoint_capture = checkpoint_capture.map(|capture| {
        let capture = capture.with_runtime(runtime.clone());
        if is_backup {
            capture.with_backup_device(&transport)
        } else {
            capture
        }
    });
    let transport_verifier = Arc::new(crate::validator_transport::TransportFinality {
        committee: checkpoint_capture.clone(),
        historical: *sharing.public(),
    });
    #[cfg(feature = "post-quantum")]
    let term_device_seed = transport.device.clone();
    #[cfg(feature = "post-quantum")]
    for authorization in [&term_record.certificate, &term_record.taking_over]
        .into_iter()
        .flatten()
    {
        authorization.verify_recovered(&genesis_block.id().0, transport_verifier.as_ref())?;
    }
    let staged_home_device = genesis.is_home() && transport.device.is_some();
    #[cfg(feature = "post-quantum")]
    if is_backup && staged_home_device && transport.proof_rpc.is_none() {
        let index = LightBlockIndex::new(blocks_per_epoch).with_mldsa65_activation(
            checkpoint_capture
                .as_ref()
                .map(|capture| capture.activation_epoch().get()),
        );
        if let Err(error) = crate::validator_transport::refresh_local_device_transport(
            context.child("device_transport_proof"),
            &history,
            &config.data_dir,
            &crate::term::device_id(&local).0,
            &index,
            transport_verifier.as_ref(),
            native::state_config(PARTITION_PREFIX, page_cache.clone()),
        )
        .await
        {
            tracing::warn!(%error, "could not refresh the local device transport proof");
        }
    }
    let proof_source = match &transport.proof_rpc {
        Some(url) if direct_proof_rpc => Some(Arc::new(vera_client::VeraClient::new_direct(url)?)),
        Some(url) => Some(Arc::new(vera_client::VeraClient::new(url))),
        None => None,
    };
    let upgrader = crate::validator_transport::ValidatorUpgrader::new(
        signing_key.clone(),
        crate::validator_transport::TransportScope::Runtime(genesis_block.id()),
    )
    .with_host_transport(transport);
    let upgrader = if is_backup {
        #[cfg(feature = "post-quantum")]
        let account_cut_proof = match term_record.deciding() {
            Some(crate::term::Authorization::Account(account)) => {
                let device = crate::term::device_id(&local);
                account
                    .evidence
                    .account_device_transport(
                        &account.certificate.change,
                        &genesis_block.id().0,
                        &device,
                        transport_verifier.as_ref(),
                    )?
                    .map(|(record, _)| vera_permission::RecordResponse {
                        revision: account.evidence.revision.clone(),
                        record: record.clone(),
                    })
            }
            _ => None,
        };
        #[cfg(not(feature = "post-quantum"))]
        let account_cut_proof = None;
        // The source's current proof may be certified in an epoch past the verified schedule.
        let credential = || {
            upgrader.clone().with_backup_credential(
                &config.data_dir,
                genesis_block.id(),
                history.head_height(),
                account_cut_proof.clone(),
                transport_verifier.as_ref(),
                direct_proof_rpc,
            )
        };
        ::tokio::time::timeout(timeout, async {
            match &checkpoint_capture {
                Some(capture) => capture.following(proof_source.as_deref(), credential).await,
                None => credential().await,
            }
        })
        .await??
    } else {
        upgrader
    };
    #[cfg(feature = "post-quantum")]
    let upgrader = if genesis.is_home()
        && let Some(authorization) = term_record.deciding()
        && let Some(binding) = authorization
            .verified_holder_transport(&genesis_block.id().0, transport_verifier.as_ref())?
    {
        let change = authorization.change();
        use commonware_codec::DecodeExt as _;
        let holder = commonware_cryptography::ed25519::PublicKey::decode(
            commonware_codec::Copying(change.holder.as_slice()),
        )?;
        let successor = change
            .cut
            .height
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("home transport cut has no successor height"))?;
        upgrader.with_home_term(
            &config.data_dir,
            successor / blocks_per_epoch,
            change.cut.height,
            holder,
            &binding,
        )?
    } else {
        upgrader
    };
    let transport_archive = ::tokio::time::timeout(
        timeout,
        crate::validator_transport::load(
            &config.data_dir,
            upgrader.clone(),
            genesis_block.id(),
            blocks_per_epoch,
            history.head_height(),
            transport_verifier.clone(),
        ),
    )
    .await??;
    let device_transport = (genesis_transport.is_some()
        || transport_archive.is_some()
        || upgrader.is_hybrid()
        || staged_home_device)
        .then(|| upgrader.clone());
    if let Some(directory) = genesis_transport
        && !upgrader.is_hybrid()
    {
        upgrader.install_directory(
            &config.data_dir,
            crate::validator_transport::TransportScope::Runtime(genesis_block.id()),
            0,
            directory,
        )?;
    }
    let history = Arc::new(history);
    let archive_provider = runtime.archive(provider.clone());
    let certificate_codec = archive_provider.certificate_codec_config_unbounded();

    // Network.
    let max_peers_per_set = peer_capacity.tracked();
    // The backups join every tracked set, and Commonware refuses a set
    // larger than the one its queues were sized for.
    let tracked: std::collections::HashSet<_> = players
        .iter()
        .chain(epoch_info.players.iter())
        .chain(epoch_info.next_players.iter())
        .chain(admitted.iter())
        .chain(std::iter::once(&local))
        .collect();
    anyhow::ensure!(
        tracked.len() <= max_peers_per_set.get(),
        "{} backup devices and the committee exceed the {max_peers_per_set} peers an epoch of {blocks_per_epoch} blocks tracks",
        admitted.len(),
    );
    let p2p_config = crate::peer_discovery::with_upgrader(
        upgrader.clone(),
        listen,
        dial,
        upgrader.bootstrappers(&peers.bootstrappers),
        max_peers_per_set,
        &config.network.discovery,
    )?;
    let tracked_peer_sets = p2p_config.tracked_peer_sets;
    let (mut p2p, oracle) = discovery::Network::new(prebound_network, p2p_config);
    let tracked = devices.clone();
    let manager = crate::devices::DeviceManager::with_registry(
        oracle.clone(),
        devices.clone(),
        local.clone(),
        crate::devices::Limits {
            capacity: max_peers_per_set.get(),
            retained: tracked_peer_sets.get(),
            peers: has_peers,
        },
        crate::devices::Registry::suites(oracle.clone(), upgrader.clone()),
    );
    let refresh = devices.weak_refresh();
    upgrader.on_suites_changed(move || {
        if let Err(error) = refresh() {
            tracing::warn!(%error, "cannot register the peer sets with their new suites");
        }
    });
    let vote_network = p2p.register(
        VOTE_CHANNEL,
        sizing.channel_rate_for(VOTE_CHANNEL, has_peers),
    );
    let certificate_network = p2p.register(
        CERTIFICATE_CHANNEL,
        sizing.channel_rate_for(CERTIFICATE_CHANNEL, has_peers),
    );
    let resolver_network = p2p.register(
        RESOLVER_CHANNEL,
        sizing.channel_rate_for(RESOLVER_CHANNEL, has_peers),
    );
    let backfill_network = p2p.register(
        BACKFILL_CHANNEL,
        sizing.channel_rate_for(BACKFILL_CHANNEL, has_peers),
    );
    let broadcast_network = p2p.register(
        BROADCAST_CHANNEL,
        sizing.channel_rate_for(BROADCAST_CHANNEL, has_peers),
    );
    let dkg_network = p2p.register(DKG_CHANNEL, sizing.channel_rate_for(DKG_CHANNEL, has_peers));
    let dkg_probe_network = p2p.register(
        DKG_PROBE_CHANNEL,
        sizing.channel_rate_for(DKG_PROBE_CHANNEL, has_peers),
    );
    let (mempool_sender, mempool_receiver) = p2p.register(
        MEMPOOL_CHANNEL,
        sizing.channel_rate_for(MEMPOOL_CHANNEL, has_peers),
    );
    let history_network = p2p.register(
        crate::HISTORY_CHANNEL,
        sizing.channel_rate_for(crate::HISTORY_CHANNEL, has_peers),
    );
    let term_rate = sizing.channel_rate_for(crate::TERM_CHANNEL, has_peers);
    let term_network = p2p.register(crate::TERM_CHANNEL, term_rate);
    let committee_network = p2p.register(
        crate::COMMITTEE_CHANNEL,
        sizing.channel_rate_for(crate::COMMITTEE_CHANNEL, has_peers),
    );
    let mut state_resolver_handles = Vec::new();
    let (snapshot_publisher, snapshots) =
        Publisher::<vera_app::ordered_state::OrderedSnapshots>::new(
            &context.child("state_snapshots"),
        );
    let members = snapshots.members();
    macro_rules! state_channel {
        ($id:tt, $db:ty) => {{
            let (actor, mailbox) = state_p2p::Actor::new(
                context.child(concat!("state_resolver_", stringify!($id))),
                state_p2p::Config {
                    peer_provider: oracle.clone(),
                    blocker: oracle.clone(),
                    operation_codec_config: (),
                    mailbox_size: NZUsize!(16),
                    me: Some(local.clone()),
                    fetch_timeout: commonware_utils::NZDuration!(Duration::from_secs(2)),
                    fetch_retry_delay: Duration::from_millis(100),
                    max_serve_ops: MAX_FETCH_OPS,
                    priority_requests: false,
                    priority_responses: false,
                },
                members.$id,
            );
            state_resolver_handles.push(actor.start(p2p.register(
                crate::QMDB_CHANNELS[$id],
                sizing.channel_rate_for(crate::QMDB_CHANNELS[$id], has_peers),
            )));
            StateResolver::<$db>::new(mailbox)
        }};
    }
    let state_resolvers = (
        state_channel!(0, NativeDb),
        state_channel!(1, NativeDb),
        state_channel!(2, NativeDb),
        state_channel!(3, NativeDb),
        (),
    );
    // A backup that refuses a block of a later term closes this network
    // before it asks the other devices for the term under the same key.
    let (close_p2p, close_requested) =
        ::tokio::sync::oneshot::channel::<::tokio::sync::oneshot::Sender<()>>();
    let p2p_handle = {
        let network = p2p.start();
        context.child("p2p_close").spawn(move |_| async move {
            ::tokio::pin!(network, close_requested);
            ::tokio::select! {
                result = &mut network => {
                    if let Err(error) = result {
                        tracing::error!(?error, "p2p network stopped");
                    }
                }
                Ok(closed) = &mut close_requested => {
                    prebound_slot.clear();
                    network.abort();
                    let _ = (&mut network).await;
                    let _ = closed.send(());
                }
            }
            prebound_slot.clear();
        })
    };
    // A backup that starts behind a home learns its later committees from
    // its peers; every node of a home answers with those it archived.
    match (&checkpoint_capture, genesis.is_home()) {
        (Some(capture), true) => {
            let capture = capture.clone();
            let (sender, receiver) = committee_network;
            // A backup takes committees from the device it follows alone.
            let source = if is_backup {
                let holders = crate::term::TermHolders::kept(
                    crate::solo::creator(&genesis)?,
                    &term_record,
                    &config.data_dir,
                )?;
                Some(followed(is_backup, &peers, &holders).clone())
            } else {
                None
            };
            state_resolver_handles.push(
                context
                    .child("committee_peer")
                    .spawn(move |_| crate::committee_peer::run(sender, receiver, capture, source)),
            );
        }
        _ => drop(committee_network),
    }

    // Marshal, broadcast, archives.
    let backfill = context.child("marshal_resolver");
    let (receiver, handler) =
        handler::init(backfill.child("handler"), backfill_network.1.capacity());
    let (engine, mailbox) = commonware_resolver::p2p::Engine::new(
        backfill.child("resolver"),
        commonware_resolver::p2p::Config {
            me: Some(local.clone()),
            consumer: handler.clone(),
            producer: crate::history::BackfillProducer::new(
                handler,
                (prune_config.is_some() && !genesis.is_home()).then(|| history.clone()),
                certificate_codec.clone(),
            ),
            peer_provider: oracle.clone(),
            blocker: oracle.clone(),
            mailbox_size: MAILBOX_SIZE,
            fetch_timeout: commonware_utils::NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        },
    );
    engine.start(backfill_network);
    let resolver = (receiver, mailbox);
    let (broadcast_engine, buffer) = buffered::Engine::new(
        context.child("broadcast"),
        buffered::Config {
            name: local.clone(),
            mailbox_size: MAILBOX_SIZE,
            deque_size: 16,
            priority: false,
            codec_config: block_cfg(),
            peer_provider: oracle.clone(),
            blocker: oracle.clone(),
            strategy: verification_strategy.clone(),
        },
    );
    let broadcast_handle = broadcast_engine.start(broadcast_network);
    let finalizations_by_height = prunable::Archive::init(
        context.child("finalizations_by_height"),
        archive_config(
            "finalizations",
            page_cache.clone(),
            certificate_codec.clone(),
        ),
    )
    .await?;
    let finalized_blocks = prunable::Archive::init(
        context.child("finalized_blocks"),
        archive_config("blocks", page_cache.clone(), block_cfg()),
    )
    .await?;

    let stateful_startup = context.child("stateful_startup");
    let mut plan = SyncPlan::init(
        stateful_startup.child("plan"),
        PARTITION_PREFIX,
        certificate_codec.clone(),
    )
    .await;
    // A home's epoch is learned from the device holding its newest known
    // term, which serves it; the registry names only the creator.
    let mut probe_participants = epoch_info.participants();
    if genesis.is_home() {
        let holders = crate::term::TermHolders::kept(
            crate::solo::creator(&genesis)?,
            &term_record,
            &config.data_dir,
        )?;
        probe_participants.dealers = commonware_utils::ordered::Set::from_iter_dedup([followed(
            is_backup, &peers, &holders,
        )
        .clone()]);
    }
    let (probe_actor, probe_mailbox) = probe::Actor::new_with_provider(probe::Config {
        floor: plan.floor().cloned(),
        context: context.child("dkg_probe"),
        manager: manager.clone(),
        bootstrap: probe::Bootstrap {
            epoch: Epoch::zero(),
            participants: probe_participants,
            directory: Unit,
        },
        verifier: runtime.probe_archive(provider.clone()),
        genesis: epoch_info.clone(),
        strategy: Sequential,
        blocker: oracle.clone(),
        blocks_per_epoch,
        retry_timeout: NZDuration!(Duration::from_millis(500)),
        mailbox_size: MAILBOX_SIZE,
        block_codec_config: block_cfg(),
    });
    let probe_handle = probe_actor.start(dkg_probe_network);

    // An embedded node changes role between starts; marshal and consensus
    // have not opened their storage yet.
    let finalizations_by_height = if seat.is_some() {
        #[cfg(feature = "fault-injection")]
        let finalizations_by_height = crate::term::fault::orphan(
            &config.data_dir,
            finalizations_by_height,
            finalized_blocks.last_index(),
            &genesis_block.id().0,
            history_memory,
            &certificate_codec,
        )
        .await?;
        let settled = crate::term::settle_seating(
            context.child("seating"),
            &config.data_dir,
            crate::term::Start {
                this: switching
                    .as_ref()
                    .map(|switching| crate::term::device_id(&switching.device_key.public_key())),
                backup: is_backup,
                newest_block: finalized_blocks.last_index(),
                executed: history.head_height(),
            },
            finalizations_by_height,
            archive_config(
                "finalizations",
                page_cache.clone(),
                certificate_codec.clone(),
            ),
        )
        .await?;
        term_record = crate::term::TermRecord::load(&config.data_dir)?;
        settled
    } else {
        finalizations_by_height
    };
    let completed_sync_height = plan.completed();
    let mut snapshot_sync = plan.should_sync(config.snapshot.is_some());
    let mut probe_artifact = None;
    let our_epoch = history.head_height() / blocks_per_epoch;
    let certified_rejoin = verified_epoch.is_some_and(|epoch| rejoin::stranded(our_epoch, epoch));
    let must_rejoin = certified_rejoin && !genesis.is_home();
    if must_rejoin && !snapshot_sync {
        // An authenticated committee already proves this validator is stranded.
        // Peer discovery can lag behind a new committee; start the snapshot
        // path now so its live archive verification runs during the probe.
        tracing::warn!(
            our_epoch,
            ?verified_epoch,
            "durable state predates the certified committee; re-arming state sync"
        );
        drop(plan);
        rejoin::reset_sync_bookkeeping(&config.data_dir)?;
        plan = SyncPlan::init(
            stateful_startup.child("plan"),
            PARTITION_PREFIX,
            certificate_codec.clone(),
        )
        .await;
        snapshot_sync = true;
    }
    // A home's backup certifies the later committees from the evidence the
    // device it follows sends first, and takes only a floor that evidence
    // covers and that device signed as the holder of the newest term it knows.
    let home_backup = checkpoint_capture
        .as_ref()
        .filter(|_| is_backup && genesis.is_home());
    if !snapshot_sync
        && (!restarting_with_mldsa65 || certified_rejoin || home_backup.is_some())
        && history.head_height() > 0
        && rejoin::asks_peers(peers.participants.len(), is_backup, offline)
    {
        let home_holders = home_backup
            .map(|_| {
                crate::term::TermHolders::kept(
                    crate::solo::creator(&genesis)?,
                    &term_record,
                    &config.data_dir,
                )
            })
            .transpose()?;
        if let Some(capture) = home_backup {
            rejoin::await_committees(capture).await;
        }
        // A completed state sync skips peer synchronization forever, which
        // strands a restart that fell too far behind to follow reshare
        // ceremonies forward. Ask the network for its epoch before
        // proceeding; a bounded wait keeps peerless cluster restarts on the
        // plain backfill path.
        let probed = ::tokio::time::timeout(Duration::from_secs(30), probe_mailbox.subscribe())
            .await
            .ok()
            .and_then(Result::ok)
            .filter(|artifact| {
                let (Some(capture), Some(holders)) = (home_backup, home_holders.as_ref()) else {
                    return true;
                };
                let epoch = artifact.floor.proposal.round.epoch();
                let signer = runtime.home_signer(epoch, &artifact.floor.certificate);
                let (at_cut, cut_block_term) = crate::home_floor::cut_block(
                    &history,
                    &artifact.floor.proposal.payload,
                    term_record.deciding().map(|held| held.change()),
                )
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "cannot read the block a term certificate cuts at");
                    (false, None)
                });
                let floor = crate::home_floor::Floor {
                    epoch: epoch.get(),
                    signer: signer.as_ref(),
                    next_committee_epoch: capture.next_committee_epoch(),
                    blocks_per_epoch: blocks_per_epoch.get(),
                    at_cut,
                    cut_block_term,
                    block: None,
                };
                let cut = term_record
                    .deciding()
                    .map(|held| (held.change().term, held.change().cut.height));
                crate::home_floor::judge(&floor, holders, cut)
                    .inspect_err(|refusal| {
                        tracing::warn!(%refusal, "a home backup does not synchronize from the probed floor");
                    })
                    .is_ok()
            });
        match probed {
            Some(artifact)
                if rejoin::stranded(our_epoch, artifact.floor.proposal.round.epoch().get())
                    || (is_backup
                        && rejoin::beyond_retention(
                            our_epoch,
                            artifact.floor.proposal.round.epoch().get(),
                            blocks_per_epoch,
                            config
                                .pruning
                                .as_ref()
                                .map(|pruning| pruning.retained_consensus_revisions),
                        )) =>
            {
                tracing::warn!(
                    our_epoch,
                    network_epoch = artifact.floor.proposal.round.epoch().get(),
                    "durable state predates reachable reshare ceremonies; re-arming state sync"
                );
                drop(plan);
                rejoin::reset_sync_bookkeeping(&config.data_dir)?;
                plan = SyncPlan::init(
                    stateful_startup.child("plan"),
                    PARTITION_PREFIX,
                    certificate_codec.clone(),
                )
                .await;
                snapshot_sync = true;
                probe_artifact = Some(artifact);
            }
            _ => {}
        }
    }
    // The epoch probe itself needs a verifier for the peer's latest floor.
    // Homes learn committees from their paired peer instead of an archive.
    let mut follow = Box::pin(async {
        if let Some(capture) = checkpoint_capture.as_ref().filter(|_| !genesis.is_home()) {
            return capture.follow_snapshot_archive().await;
        }
        std::future::pending().await
    });
    let probe_artifact = match probe_artifact {
        artifact @ Some(_) => artifact,
        // Fresh or resumed joins need the probe artifact to sync, but waiting
        // forever hides a committee that can never answer (rotated past
        // genesis, or every bootstrapper down): fail fast with an actionable
        // error instead of hanging before consensus starts.
        None if snapshot_sync => {
            let wait = Duration::from_millis(snapshot.initialization_timeout_ms);
            let outcome = ::tokio::select! {
                result = ::tokio::time::timeout(wait, probe_mailbox.subscribe()) => result,
                error = &mut follow => return Err(error.into()),
            };
            match outcome {
                Ok(Ok(artifact)) => Some(artifact),
                Ok(Err(e)) => {
                    return Err(anyhow::anyhow!(
                        "dkg probe stopped before state sync: {e:?}"
                    ));
                }
                Err(_) => {
                    return Err(anyhow::anyhow!(
                        "no peers answered the epoch probe within {}s; check peers.json bootstrappers and network reachability",
                        wait.as_secs()
                    ));
                }
            }
        }
        None => None,
    };
    if let Some(artifact) = &probe_artifact {
        let floor_epoch = artifact.floor.proposal.round.epoch().get();
        anyhow::ensure!(
            !must_rejoin || rejoin::stranded(our_epoch, floor_epoch),
            "certified committee requires rejoin, but the selected snapshot floor is too old; restart to discover a current floor"
        );
        #[cfg(feature = "fault-injection")]
        {
            let pause = config.data_dir.join("snapshot-probe-pause");
            if pause.try_exists()? {
                std::fs::write(config.data_dir.join("snapshot-probe-ready"), [])?;
                while pause.try_exists()? {
                    ::tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        provider.register(
            artifact.info.epoch,
            ConsensusScheme::verifier(
                NAMESPACE,
                artifact.info.output.players().clone(),
                artifact.info.output.public().clone(),
            ),
        );
        plan = plan.set_floor(artifact.floor.clone()).await;
    }

    let consensus_floor = if seat.is_some() && !snapshot_sync {
        crate::term::seat(
            &history,
            &finalizations_by_height,
            &finalized_blocks,
            &epoch_info,
            blocks_per_epoch,
            &certificate_codec,
        )
        .await?
    } else {
        None
    };
    // Simplex refuses to start on a floor its scheme does not verify, and a
    // home's scheme takes only the term holder's votes. The floor may be a
    // block an earlier holder finalized, so it is judged against the holder
    // of its own term here, and refused as a typed error instead.
    let start_floor = consensus_floor
        .as_ref()
        .map(|seat| &seat.floor)
        .or_else(|| plan.floor().filter(|_| snapshot_sync));
    if let Some(floor) = start_floor {
        if genesis.is_home() {
            let holders = crate::term::TermHolders::kept(
                crate::solo::creator(&genesis)?,
                &term_record,
                &config.data_dir,
            )?;
            let epoch = floor.proposal.round.epoch();
            let signer = runtime.home_signer(epoch, &floor.certificate);
            let deciding = term_record.deciding().map(|held| held.change());
            let (at_cut, cut_block_term) =
                crate::home_floor::cut_block(&history, &floor.proposal.payload, deciding)?;
            let judged = crate::home_floor::Floor {
                epoch: epoch.get(),
                signer: signer.as_ref(),
                next_committee_epoch: checkpoint_capture
                    .as_ref()
                    .map_or(u64::MAX, |capture| capture.next_committee_epoch()),
                blocks_per_epoch: blocks_per_epoch.get(),
                at_cut,
                cut_block_term,
                block: crate::home_floor::held_block(&history, &floor.proposal.payload)?,
            };
            let cut = deciding.map(|change| (change.term, change.cut.height));
            crate::home_floor::judge(&judged, &holders, cut).map_err(|refusal| {
                anyhow::Error::new(refusal).context("a home does not start consensus on its floor")
            })?;
        }
        runtime.admit_floor(commonware_codec::Encode::encode(&floor.proposal));
    }
    let (marshal_actor, marshal, floor) = MarshalActor::init(
        context.child("marshal"),
        finalizations_by_height,
        finalized_blocks,
        marshal::Config {
            provider: archive_provider,
            epocher: FixedEpocher::new(blocks_per_epoch),
            start: plan.marshal_start(
                Digested::compute(genesis_block.clone(), &verification_strategy).await,
            ),
            partition_prefix: PARTITION_PREFIX.to_string(),
            mailbox_size: MAILBOX_SIZE,
            view_retention: ViewDelta::new(10),
            prunable_items_per_section: NZU64!(256),
            page_cache: page_cache.clone(),
            replay_buffer: IO_BUFFER_SIZE,
            key_write_buffer: IO_BUFFER_SIZE,
            value_write_buffer: IO_BUFFER_SIZE,
            block_codec_config: block_cfg(),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(1),
            strategy: Sequential,
        },
    )
    .await;

    // DKG / reshare.
    let state_sync = probe_artifact.map(|artifact| StateSync {
        info: artifact.info,
        floor: plan
            .floor()
            .cloned()
            .expect("state sync startup carries a floor"),
    });
    let state_sync = StateSyncPlan::init(
        context.child("dkg_state_sync_plan"),
        StateSyncConfig {
            partition_prefix: PARTITION_PREFIX.to_string(),
            max_participants: MAX_PARTICIPANTS,
            max_supported_mode: MAX_SUPPORTED_MODE,
            block_codec_config: block_cfg(),
            certificate_codec_config: certificate_codec.clone(),
        },
        state_sync,
    )
    .await;
    // The reshare actor reads an epoch's ceremony from the blocks it holds.
    // Only Simplex is told where the node stands.
    let consensus_start = match consensus_floor {
        Some(seat) => {
            StateSyncPlan::init(
                context.child("consensus_seat"),
                StateSyncConfig {
                    partition_prefix: format!("{PARTITION_PREFIX}-seat"),
                    max_participants: MAX_PARTICIPANTS,
                    max_supported_mode: MAX_SUPPORTED_MODE,
                    block_codec_config: block_cfg(),
                    certificate_codec_config: certificate_codec.clone(),
                },
                Some(seat),
            )
            .await
        }
        None => state_sync.clone(),
    };
    let (fence, gate) = Fence::new();
    let participants_provider = RegistryParticipants::new(
        modules.clone(),
        players.clone(),
        history.clone(),
        blocks_per_epoch,
    )
    .with_marshal(marshal.clone());
    let (reshare_actor, reshare_mailbox) = reshare::Actor::new(
        context.child("reshare"),
        reshare::Config {
            signer: signing_key.clone(),
            manager: manager.clone(),
            blocker: oracle.clone(),
            participants_provider: participants_provider.clone(),
            secret_store: store,
            strategy: Sequential,
            registrar: Registrar::new(provider.clone(), local.clone())
                .with_runtime(runtime.clone()),
            marshal: marshal.clone(),
            state_sync: state_sync.clone(),
            fence,
            namespace: NAMESPACE,
            sharing_mode: SHARING_MODE,
            reveal: REVEAL,
            mailbox_size: MAILBOX_SIZE,
            partition_prefix: format!("{PARTITION_PREFIX}-reshare"),
            page_cache: page_cache.clone(),
            write_buffer: IO_BUFFER_SIZE,
            replay_buffer: IO_BUFFER_SIZE,
            max_participants: MAX_PARTICIPANTS,
            blocks_per_epoch,
        },
    );

    // Mempool, RPC plumbing, and the application.
    let mempool = InMemoryMempool::default();
    let block_index = Arc::new(BlockIndex::new());
    let light_block_index = Arc::new(
        LightBlockIndex::new(blocks_per_epoch).with_mldsa65_activation(
            checkpoint_capture
                .as_ref()
                .map(|capture| capture.activation_epoch().get()),
        ),
    );
    let initial_material = EpochMaterial::new(
        epoch_info.output.players().clone(),
        epoch_info.output.public().clone(),
    );
    light_block_index.insert_epoch_material(
        epoch_info.epoch.get(),
        StoredEpochMaterial {
            bytes: initial_material.encode().into(),
        },
    );
    let (history_peer, history_peer_handle) = crate::start_history_peer(
        context.child("history_peer"),
        history.clone(),
        light_block_index.clone(),
        oracle.clone(),
        oracle.clone(),
        local.clone(),
        history_network,
    );
    let history_peer = Arc::new(::tokio::sync::Mutex::new(history_peer));
    let node_state = NodeState::new(
        chain_id,
        validator_index as u32,
        peers.participants.len() as u32,
    );
    let (status_sets, status_upgrader) = (tracked.clone(), upgrader.clone());
    node_state.set_transport_source(vera_jsonrpc::TransportSource::new(move || {
        crate::transport_suites::status(
            &status_sets.retained_suites(),
            status_upgrader.signs_hybrid(),
            &status_upgrader.open_sessions(),
        )
    }));
    // A lone validator without backups never has a peer to count, so it skips the sampling work.
    if has_peers {
        let state = node_state.clone();
        state_resolver_handles.push(
            context
                .child("connectivity")
                .spawn(move |context| crate::connectivity::run(context, state)),
        );
        let sessions = upgrader.clone();
        let read = move || {
            crate::transport_cutoff::cut_offs(&tracked.retained_suites(), &sessions.open_sessions())
        };
        let report = cut_offs.clone();
        state_resolver_handles.push(
            context
                .child("transport_cut_offs")
                .spawn(move |_| crate::transport_cutoff::run(read, report)),
        );
    }
    if !snapshot_sync && let Some(height) = completed_sync_height {
        node_state.set_snapshot_revision(height.get());
    }
    let (headers_tx, _) = ::tokio::sync::broadcast::channel(64);

    let validator: SharedValidator = Arc::new(OnceLock::new());
    let term = seat
        .as_ref()
        .map(|seat| seat.view.guard.clone())
        .unwrap_or_default();
    let finalization_marshal = marshal.clone();
    let finalization_term = term.clone();
    let finalization_lookup: FinalizationLookup = Arc::new(move |height| {
        let marshal = finalization_marshal.clone();
        let lookup_term = finalization_term.clone();
        Box::pin(async move {
            // Marshal dispatches only after its finalized archive is durable.
            // Ancestors finalized by a descendant need not have a certificate.
            let finalization = marshal.get_finalization(Height::new(height)).await?;
            // A device that took the deployment over may hold the certificate
            // of a block of the term before whose block never arrived. The
            // archive keeps the first certificate it stored for a height.
            if lookup_term.term() > 0 {
                let block = marshal
                    .get_block(Identifier::Height(Height::new(height)))
                    .await?;
                if block.digest() != finalization.proposal.payload {
                    return None;
                }
            }
            Some(finalization).map(|finalization| FinalizationArtifacts {
                epoch: finalization.proposal.round.epoch().get(),
                certificate: finalization.certificate.encode().to_vec(),
                finalization: finalization.encode().to_vec(),
            })
        })
    });
    let certifier_marshal = marshal.clone();
    let certifier_lookup: crate::sink::CertifierLookup = Arc::new(move |above| {
        let marshal = certifier_marshal.clone();
        Box::pin(async move {
            // Marshal may hold its highest finalization without the block.
            let mut found = None;
            if let Some(block) = marshal.get_block(Identifier::Latest).await
                && block.inner().height > above
                && let Some(finalization) = marshal
                    .get_finalization(Height::new(block.inner().height))
                    .await
                && block.digest() == finalization.proposal.payload
            {
                found = Some((block, finalization));
            }
            if found.is_none() {
                for height in (above + 1..).take(CERTIFIER_SCAN) {
                    let Some(finalization) = marshal.get_finalization(Height::new(height)).await
                    else {
                        continue;
                    };
                    let block = marshal
                        .get_block(Identifier::Height(Height::new(height)))
                        .await?;
                    found = Some((block, finalization));
                    break;
                }
            }
            let (block, finalization) = found?;
            (block.digest() == finalization.proposal.payload).then(|| {
                let artifacts = FinalizationArtifacts {
                    epoch: finalization.proposal.round.epoch().get(),
                    certificate: finalization.certificate.encode().to_vec(),
                    finalization: finalization.encode().to_vec(),
                };
                (block.inner().clone(), artifacts)
            })
        })
    });
    let (term_refused, mut term_refusals) = ::tokio::sync::mpsc::unbounded_channel();
    let term_holders = if genesis.is_home() {
        Some(crate::term::TermHolders::kept(
            crate::solo::creator(&genesis)?,
            &term_record,
            &config.data_dir,
        )?)
    } else {
        None
    };
    let sink = NodeSink::new(SinkParts {
        history: history.clone(),
        index: block_index.clone(),
        light_index: light_block_index.clone(),
        headers: headers_tx.clone(),
        node_state: node_state.clone(),
        finalization_lookup: finalization_lookup.clone(),
        chain_id,
        publisher_index: validator_index as u32,
        gas_limit,
        executor: executor.clone(),
        mempool: mempool.clone(),
        validator: validator.clone(),
    })
    .with_metrics(finalization_metrics)
    .with_checkpoint_capture(checkpoint_capture.clone())
    .with_transport_archive(transport_archive.clone())
    .with_device_transport(device_transport.clone())
    .with_history_retention(history_retention)
    .with_devices(roster.clone())
    .with_term_holders(term_holders.clone(), term_refused.clone(), certifier_lookup);
    #[cfg(feature = "fault-injection")]
    let sink = sink.with_crash_directory(config.data_dir.clone());
    hold.attach({
        let index = block_index.clone();
        move || index.head_block_number()
    });
    // A device that announced a handover and now follows refuses the blocks
    // it would itself have built above the final one.
    if let (true, Some(change)) = (is_backup, &term_record.handed_over) {
        term.raise(change.term, change.cut.height);
    }
    if is_backup && let Some(certificate) = &term_record.certificate {
        term.raise(certificate.change().term, certificate.change().cut.height);
    }
    let wake = match (&switching, &seat) {
        (Some(switching), Some(seat)) if !is_backup => {
            crate::term::WakeGate::new(switching.freshness, seat.sender.clone())
        }
        _ => crate::term::WakeGate::default(),
    };
    let application = StatefulVeraApp::<_, OrderedState, RuntimeScheme>::new(
        executor.clone(),
        genesis_block.clone(),
        mempool.clone(),
        sink.clone(),
        MAX_BLOCK_TXS,
        gas_limit,
    )
    .with_proposal_batch_wait(solo_pacing.map_or_else(
        || (leader_timeout / 4).min(Duration::from_millis(100)),
        |pacing| pacing.batch,
    ))
    .with_settled_batch_wait(solo_pacing.map(|pacing| pacing.settled))
    .with_timestamp_step(
        genesis
            .timestamp_step_secs
            .unwrap_or(vera_app::MAX_TIMESTAMP_STEP_SECS),
    )
    .with_term(term.clone());

    let snapshot_history = crate::history::SnapshotHistory {
        history: history.clone(),
        genesis: genesis_block.clone(),
        index: block_index.clone(),
        epochs: light_block_index.clone(),
        trusted: *sharing.public(),
        lookup: finalization_lookup.clone(),
        limits: crate::HistoryLimits {
            record_bytes: snapshot.record_bytes,
            logs: snapshot.logs,
        },
        deadline: Duration::from_millis(snapshot.peer_timeout_ms),
        // Replaying the entire prefix before joining can outlast peers'
        // consensus retention window. A verified schedule authenticates
        // the snapshot epoch while the empty store backfills older records.
        defer: is_backup || (!genesis.is_home() && verified_epoch.is_some()),
        defer_pruned_rejoin: certified_rejoin,
        committees: checkpoint_capture.clone().map(|capture| {
            crate::checkpoint_capture::CommitteeSource {
                capture,
                fallback: proof_source.clone(),
            }
        }),
        #[cfg(feature = "fault-injection")]
        crash_marker: config.data_dir.join("snapshot-import-crash"),
    };
    let backfill = crate::backfill::Backfill {
        history: history.clone(),
        client: history_peer.clone(),
        peers: oracle.clone(),
        local: local.clone(),
        limits: snapshot_history.limits,
        deadline: snapshot_history.deadline,
        epoch_length: blocks_per_epoch,
        retained: history_retention.map(|retention| retention.retained),
        status: node_state.clone(),
        #[cfg(feature = "fault-injection")]
        crash_directory: config.data_dir.clone(),
    };
    let sync_marshal = marshal.clone();
    let mut sync_peers = oracle.clone();
    let sync_local = local.clone();
    let sync_history_peer = history_peer.clone();
    let sync_status = node_state.clone();
    let sync_term = term.clone();
    #[cfg(feature = "post-quantum")]
    let sync_home = term_holders.clone().zip(checkpoint_capture.clone());
    let handing_off = crate::snapshot_refresh::HandingOff::default();
    let sync_handing_off = handing_off.clone();
    let sync_refused = term_refused.clone();
    let actor_refused = term_refused.clone();
    let applied = crate::term::Applied::default();
    let sync_applied = applied.clone();
    let (stateful_actor, stateful_mailbox) = Stateful::new(
        context.child("stateful"),
        StatefulConfig {
            snapshot_publisher,
            application,
            strategy: verification_strategy.clone(),
            db_config: ordered_config(
                native::state_config(PARTITION_PREFIX, page_cache.clone()),
                executor.clone(),
            )
            .recover_from_marshal()
            .with_sync_handoff(move |anchor| {
                let running = sync_handing_off.enter();
                async move {
                    let _running = running;
                    let selected = sync_marshal
                        .get_block(Identifier::Height(anchor.height))
                        .await
                        .ok_or_else(|| "missing synchronized history anchor".to_string())?;
                    if selected.digest() != anchor.digest
                        || selected.inner().context.round != anchor.round
                    {
                        return Err("synchronized history anchor mismatch".into());
                    }
                    let selected = selected.inner();
                    if !sync_term.admits(selected.height, selected.term) {
                        let _ = sync_refused.send(crate::TermRefusal::LowerTerm {
                            height: selected.height,
                            term: selected.term,
                            held: sync_term.term(),
                        });
                        return std::future::pending().await;
                    }
                    let mut updates = sync_peers.subscribe().await;
                    let peers = updates
                        .recv()
                        .await
                        .ok_or_else(|| "history peer subscription closed".to_string())?;
                    let peers: Vec<_> = peers
                        .all
                        .primary
                        .into_iter()
                        .filter(|peer| *peer != sync_local)
                        .collect();
                    let mut client = sync_history_peer.lock().await;
                    // Snapshots bypass the sink. Verify the selected block's holder
                    // before importing history or publishing the synchronized state.
                    #[cfg(feature = "post-quantum")]
                    if let Some((holders, capture)) = &sync_home {
                        let height = selected.height;
                        let refusal = if let Some(finalization) =
                            sync_marshal.get_finalization(anchor.height).await
                        {
                            match capture.home_signer(selected, &finalization.encode()) {
                                Ok(signer) => holders.refusal(&signer),
                                Err(reason) => Some(crate::TermRefusal::Unheld { height, reason }),
                            }
                        } else {
                            // Marshal can archive an ancestor without a direct certificate.
                            // A peer can supply the ancestry and its descendant certificate.
                            let signer = snapshot_history
                                .home_snapshot_signer(&mut client, &peers, selected, capture)
                                .await
                                .map_err(|error| format!("verify snapshot finality: {error:#}"))?;
                            holders
                                .misplaced(selected.term, height)
                                .or_else(|| holders.refusal(&signer))
                        };
                        let at_cut = holders
                            .terms()
                            .changes()
                            .any(|change| change.cut.block == selected.id().0);
                        if let Some(refusal) = refusal.filter(|refusal| {
                            !(at_cut
                                && matches!(refusal, crate::TermRefusal::HolderUnknown { height: certified, .. } if *certified == height))
                        }) {
                            let _ = sync_refused.send(refusal);
                            return std::future::pending().await;
                        }
                    }
                    if let Err(error) = snapshot_history
                        .recover(&mut client, &peers, selected)
                        .await
                    {
                        let error = format!("{error:#}");
                        // The history this device kept is not an ancestor of the
                        // block it synchronized to: it left the deployment's
                        // history below a cut it never learned of.
                        if error.contains(crate::history::DISCONNECTED) {
                            let _ = sync_refused.send(crate::TermRefusal::Diverged {
                                height: selected.height,
                            });
                            return std::future::pending().await;
                        }
                        return Err(error);
                    }
                    sync_applied.seed(selected.height, selected.digest());
                    sync_status.set_snapshot_revision(anchor.height.get());
                    sync_term.observe(selected.height, selected.term);
                    sync_status.record_finalized(
                        selected.height,
                        selected.context.round.epoch().get(),
                        selected.context.round.view().get(),
                    );
                    Ok(())
                }
            }),
            provider: mempool.clone(),
            marshal: (marshal.clone(), floor),
            mailbox_size: MAILBOX_SIZE,
            plan,
            resolvers: state_resolvers,
            sync_config: sync_config(),
            prune_config,
        },
    );

    // Complete the activation boundary and publish the new committee's first
    // finalized evidence before waiting for application traffic.
    let demand_from = checkpoint_capture
        .as_ref()
        .filter(|_| config.demand_driven)
        .and_then(|capture| {
            capture
                .activation_epoch()
                .get()
                .checked_mul(blocks_per_epoch.get())
        })
        .and_then(|height| height.checked_add(1));
    let transition = {
        let modules = modules.clone();
        let term = term.clone();
        Arc::new(move |height: u64| {
            // The cut is certified by the previous holder. Publish the first
            // revision under the successor before waiting for user traffic.
            if term.term() != 0 && height == term.cut() {
                return true;
            }
            let state = modules.read().expect("module state lock poisoned");
            state
                .vera
                .transition_due(height / blocks_per_epoch)
                .unwrap_or_else(|error| {
                    tracing::error!(%error, "cannot determine pending committee transition");
                    true
                })
        })
    };
    let (application, application_ready) = crate::ready_application::ReadyApplication::new(
        crate::idle_pacing::IdlePacing::new(
            crate::home_boundary::HomeBoundary::new(
                reshare::Application::new(
                    stateful_mailbox.clone(),
                    reshare_mailbox.clone(),
                    blocks_per_epoch,
                ),
                stateful_mailbox.clone(),
                is_home_validator.then(|| crate::home_boundary::Carried {
                    reshare: reshare_mailbox.clone(),
                    genesis: epoch_info.clone(),
                    history: history.clone(),
                    participants: participants_provider.clone(),
                    blocks_per_epoch,
                }),
            ),
            mempool.clone(),
            solo_pacing.map_or(Duration::ZERO, |pacing| pacing.idle),
            {
                let index = block_index.clone();
                move || index.head_block_number()
            },
        )
        .on_demand_from(demand_from, transition.clone()),
        hold.clone(),
        wake.clone(),
    );
    #[cfg(feature = "fault-injection")]
    let application = application.with_stall(config.data_dir.clone());
    let deferred = Deferred::new(
        context.child("deferred"),
        application,
        marshal.clone(),
        FixedEpocher::new(blocks_per_epoch),
    );
    let skip_timeout = Duration::from_secs(5)
        .max(certification_timeout.saturating_add(Duration::from_millis(1)))
        .max(timeout_retry.saturating_add(Duration::from_millis(1)));
    let (orchestrator_actor, orchestrator_mailbox) = orchestrator::Actor::new(
        context.child("orchestrator"),
        orchestrator::Config {
            oracle: oracle.clone(),
            manager,
            provider: runtime.consensus(provider.for_consensus()),
            marshal: marshal.clone(),
            application: deferred,
            strategy: Sequential,
            simplex: orchestrator::SimplexConfig {
                elector: crate::term_elector::term_elector(genesis.simplex),
                mailbox_size: NZUsize!(3),
                replay_buffer: IO_BUFFER_SIZE,
                write_buffer: IO_BUFFER_SIZE,
                page_cache: page_cache.clone(),
                leader_timeout: commonware_utils::NonZeroDuration::new_panic(leader_timeout),
                certification_timeout,
                timeout_retry: commonware_utils::NonZeroDuration::new_panic(timeout_retry),
                fetch_timeout: commonware_utils::NZDuration!(Duration::from_secs(2)),
                fetch_retry_delay: Duration::from_millis(100),
                view_retention: ViewDelta::new(10),
                skip: SkipPolicy::Enabled {
                    timeout: skip_timeout,
                    budget: SkipBudget::Participants,
                },
                forward: ForwardPolicy::Disabled,
                track_historical_votes: false,
            },
            gate,
            state_sync: consensus_start,
            blocks_per_epoch,
            mailbox_size: MAILBOX_SIZE,
            // A backup journals apart, so it leaves the votes of the
            // validator this device may have been untouched.
            partition_prefix: format!(
                "{PARTITION_PREFIX}{}",
                crate::term::Role::of(is_backup).journals()
            ),
        },
    );
    let certificate_network = (
        certificate_network.0,
        if is_backup {
            let marshal = marshal.clone();
            crate::epoch_replay::EpochReplay::keeping(
                certificate_network.1,
                FixedEpocher::new(blocks_per_epoch),
                Arc::new(move || {
                    let marshal = marshal.clone();
                    Box::pin(async move {
                        marshal
                            .get_processed()
                            .await
                            .map(|processed| processed.height().get())
                    })
                }),
            )
        } else {
            crate::epoch_replay::EpochReplay::passing(certificate_network.1)
        },
    );
    let vote_network = (
        vote_network.0,
        crate::epoch_replay::EpochReplay::passing(vote_network.1),
    );
    let resolver_network = (
        resolver_network.0,
        crate::epoch_replay::EpochReplay::passing(resolver_network.1),
    );
    let orchestrator_handle = orchestrator_actor.start_with_engine(
        vote_network,
        certificate_network,
        resolver_network,
        crate::runtime_engine::start,
    );

    // A refused block reaches none of them: the reshare actor, like the
    // stateful one, panics on a block that does not extend its tip.
    let reporters = crate::term::TermReporter::new(
        Reporters::from((
            crate::finalization_diagnostics::Reporter::new(stateful_mailbox.clone()),
            Reporters::from((orchestrator_mailbox, reshare_mailbox)),
        )),
        term.clone(),
        applied.clone(),
        term_refused,
    );
    // Marshal delivers blocks as soon as it starts, before the recovered
    // block is read from it below: until then the reporter judges them
    // against the newest block in finalized history.
    if !snapshot_sync
        && let Some(newest) = history
            .stored_block(history.head_height())?
            .filter(|block| block.height > 0)
    {
        applied.seed(newest.height, newest.digest());
    }
    let marshal_handle = marshal_actor.start(reporters, buffer, resolver);
    // A backup that refuses a block of a term it does not hold asks the
    // other devices for that term's certificate before it stops.
    let term_evidence = crate::term::evidence_pool();
    let mut inquiry =
        switching
            .as_ref()
            .filter(|_| is_backup)
            .map(|switching| crate::term::Inquiry {
                context: context.child("term_inquiry"),
                close_network: close_p2p,
                probe: crate::term::Probe {
                    evidence: term_evidence.clone(),
                    signer: switching.device_key.signer(),
                    transport: upgrader.clone(),
                    data_dir: data_dir.clone(),
                    cached: Default::default(),
                    dialable: dial,
                    max_peers: max_peers_per_set,
                    rate: term_rate,
                    timeout: crate::term::Herald::TIMEOUT,
                },
                devices: switching.devices.clone(),
                this: crate::term::device_id(&switching.device_key.public_key()),
                modules: modules.clone(),
                genesis_id: genesis_block.id().0,
                guard: term.clone(),
                #[cfg(feature = "post-quantum")]
                finality: transport_verifier.clone(),
            });
    probe_mailbox.attach(marshal.clone(), state_sync);
    if !snapshot_sync {
        let processed_height = marshal
            .get_processed()
            .await
            .map(|processed| processed.height());
        let recovered_height = processed_height
            .into_iter()
            .chain(completed_sync_height)
            .max()
            .unwrap_or_else(Height::zero);
        let recovered = match marshal
            .get_block(Identifier::Height(recovered_height))
            .await
        {
            Some(block) => block,
            None if processed_height == Some(recovered_height) => marshal
                .get_block(Identifier::Height(recovered_height.next()))
                .await
                .ok_or_else(|| anyhow::anyhow!("missing recovered module anchor"))?,
            None => anyhow::bail!("missing recovered module anchor"),
        };
        history
            .recover(
                &genesis_block,
                recovered.inner(),
                &block_index,
                &light_block_index,
                &finalization_lookup,
            )
            .await?;
        node_state.record_finalized(
            recovered.inner().height,
            recovered.inner().context.round.epoch().get(),
            recovered.inner().context.round.view().get(),
        );
        term.observe(recovered.inner().height, recovered.inner().term);
        if recovered.inner().height == recovered_height.get() {
            applied.seed(recovered_height.get(), recovered.digest());
        }
        if !is_backup {
            // A device taking the deployment over starts on the cut. Seating
            // refused a start away from it before clearing anything; a block
            // above it, or its certificate, found here arrived from the device
            // being replaced since, and the takeover is abandoned: its
            // certificate would void a block this device already holds.
            if let Some(certificate) = term_record.taking_over.take() {
                let cut = certificate.change().cut;
                let above = crate::term::archived(marshal.clone(), cut.height + 1).await;
                let at_cut = marshal
                    .get_block(Identifier::Height(Height::new(cut.height)))
                    .await
                    .map(|block| alloy_primitives::B256::from(block.inner().id().0.0));
                if let Err(refusal) =
                    crate::term::start_at_cut(recovered.inner().height, &cut, above, at_cut)
                {
                    term_record.pending_evidence = None;
                    term_record.store(&config.data_dir)?;
                    return Err(refusal.into());
                }
                term_record.approved = term_record.approved_above(certificate.change().term);
                term_record.activate(certificate);
                term_record.hybrid_term = term_record.hybrid_term();
                term_record.handed_over = None;
                term_record.followed = false;
                term_record.store(&config.data_dir)?;
                if genesis.is_home() {
                    crate::term::TermHolders::kept(
                        crate::solo::creator(&genesis)?,
                        &term_record,
                        &config.data_dir,
                    )?;
                }
            }
            if let Some(certificate) = &term_record.certificate {
                term.raise(certificate.change().term, certificate.change().cut.height);
            }
            // A validator builds in the term it holds. Blocks of a later term
            // mean another device was certified since, and this one must follow it.
            if recovered.inner().term > term.term() {
                return Err(crate::TermRefusal::Behind {
                    seen: recovered.inner().term,
                    held: term.term(),
                }
                .into());
            }
            // A device that lists others asks them before its first proposal
            // after every start: one of them may have taken the deployment
            // over while this one was down, however briefly.
            let alone = switching
                .as_ref()
                .is_none_or(|switching| switching.devices.is_empty());
            if alone && recovered.inner().height > 0 {
                wake.seed(recovered.inner().timestamp);
            }
        }
    }
    if let Some(certificate) = &term_record.certificate {
        certificate.publish_term_certificate(&node_state);
        node_state.set_term_history(term_record.history_window());
        if let Some(evidence) = term_record.cut_evidence.as_deref() {
            node_state.set_term_evidence(evidence.clone());
        }
        if let Some(seat) = &seat {
            *seat.view.certificate.write() = Some(certificate.clone());
        }
    }
    // The stall clock starts after the history scan, which finalizes nothing
    // however long it runs, and before the stateful actor, whose state-sync
    // handoff can itself stall and must stay recoverable.
    if config.watchdog_stall_seconds > 0 {
        let stall = Duration::from_secs(config.watchdog_stall_seconds);
        let watchdog_state = node_state.clone();
        let has_durable_history = history.head_height() > 0;
        // A backup can only stall while a peer is there to follow.
        let needed_peers = if is_backup {
            1
        } else {
            crate::watchdog::peers_for_quorum(peers.participants.len())
        };
        let pool = mempool.clone();
        let index = block_index.clone();
        state_resolver_handles.push(context.child("watchdog").spawn(move |_| async move {
            crate::run_watchdog(
                watchdog_state,
                stall,
                has_durable_history,
                needed_peers,
                watchdog,
                move || {
                    demand_from.is_some_and(|height| index.head_block_number() >= height)
                        && vera_consensus::Mempool::is_empty(&pool)
                        && !transition(index.head_block_number())
                },
            )
            .await;
        }));
    }
    let reshare_handle = reshare_actor.start(dkg_network);
    let stateful_handle = stateful_actor.start();
    state_resolver_handles.extend([
        p2p_handle,
        broadcast_handle,
        probe_handle,
        orchestrator_handle,
        marshal_handle,
        stateful_handle,
        reshare_handle,
        history_peer_handle,
    ]);
    let startup_actors = Handle::select(std::mem::take(&mut state_resolver_handles));
    ::tokio::pin!(startup_actors);

    // Transaction gossip and RPC over the live committed state.
    let subscribe_databases = stateful_mailbox.subscribe_databases();
    ::tokio::pin!(subscribe_databases);
    let databases = if snapshot_sync {
        let mut refresh = crate::snapshot_refresh::FloorRefresh::new(
            Duration::from_secs(snapshot.floor_stall_seconds),
            handing_off,
        );
        let deadline = ::tokio::time::Instant::now()
            + Duration::from_millis(snapshot.initialization_timeout_ms);
        loop {
            let stalled = async {
                if refresh.enabled() {
                    ::tokio::time::sleep(refresh.stall()).await;
                    refresh.observe(&marshal).await;
                } else {
                    ::std::future::pending::<()>().await;
                }
            };
            ::tokio::select! {
                biased;
                result = &mut startup_actors => {
                    anyhow::bail!("validator actor stopped during startup: {result:?}");
                }
                databases = &mut subscribe_databases => break databases,
                Some(refusal) = term_refusals.recv() => {
                    return Err(crate::term::refused(&data_dir, inquiry.take(), refusal).await);
                }
                error = &mut follow => return Err(error.into()),
                _ = stalled => {}
                _ = ::tokio::time::sleep_until(deadline) => {
                    anyhow::bail!(
                        "snapshot initialization deadline exceeded; restart to discover a fresh certified target"
                    );
                }
            }
        }
    } else {
        ::tokio::select! {
            biased;
            result = &mut startup_actors => {
                anyhow::bail!("validator actor stopped during startup: {result:?}");
            }
            databases = &mut subscribe_databases => databases,
            Some(refusal) = term_refusals.recv() => {
                return Err(crate::term::refused(&data_dir, inquiry.take(), refusal).await);
            }
        }
    };
    drop(follow);
    let native_databases = databases.0;
    {
        // Hold the module read lock through publication so finalization cannot
        // advance nonces between loading them and enabling admission.
        let recovered_modules = modules.read().expect("module state lock poisoned");
        let mut admission =
            MempoolValidator::new(execution_config.clone()).with_committed_modules(modules.clone());
        admission.reset(recovered_modules.nonces.clone());
        let _ = validator.set(::tokio::sync::Mutex::new(Admission::new(admission)));
    }
    if let Some(upgrader) = &device_transport {
        upgrader.refresh_device_transports(&modules, block_index.head_block_number());
    }
    if let Some(roster) = &roster {
        roster.track_removals(runtime.removed());
        roster.read(&modules);
    }
    application_ready.send_replace(true);
    node_state.set_history_floor(history.floor_height()?);
    context
        .child("history_backfill")
        .spawn(move |_| backfill.run());
    if let Some((archive, client)) = transport_archive.as_ref().and_then(|archive| {
        let url = archive.refresh_source()?;
        Some((archive.clone(), vera_client::VeraClient::new(url)))
    }) {
        state_resolver_handles.push(context.child("transport_archive_refresh").spawn(move |_| async move {
            loop {
                match ::tokio::time::timeout(Duration::from_secs(10), archive.refresh(&client)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::debug!(%error, "cannot refresh certified transport directory"),
                    Err(error) => tracing::debug!(%error, "transport archive refresh timed out"),
                }
                ::tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }));
    }
    let gossip = TxGossip::new(
        context.child("tx_clock"),
        mempool.clone(),
        validator.clone(),
        execution_config.clone(),
        Some(modules.clone()),
        mempool_sender,
    );
    state_resolver_handles.push(context.child("tx_reannouncement").spawn({
        let gossip = gossip.clone();
        move |context| crate::tx_reannouncement::run(context, gossip)
    }));
    // A backup builds no block, so it admits nothing it would have to hold.
    let tx_submit: TxSubmitCallback = if is_backup {
        state_resolver_handles.push(crate::tx_gossip::spawn_tx_discard(
            context.child("tx_receiver"),
            mempool_receiver,
        ));
        Arc::new(|_| Box::pin(async { Err(vera_jsonrpc::TxSubmitError::Backup) }))
    } else {
        state_resolver_handles.push(spawn_tx_receiver(
            context.child("tx_receiver"),
            mempool_receiver,
            mempool.clone(),
            validator.clone(),
            execution_config.clone(),
            Some(modules.clone()),
        ));
        Arc::new(move |bytes| {
            let gossip = gossip.clone();
            Box::pin(async move { gossip.submit(bytes).await })
        })
    };
    let archive = vera_jsonrpc::ArchiveReader::new(node_state.clone(), {
        let history = history.clone();
        Arc::new(move |query, remaining_bytes| {
            let Some(execution) =
                history
                    .execution_bounded(query, remaining_bytes)
                    .map_err(|error| {
                        if error.downcast_ref::<vera_indexer::IndexerError>().is_some() {
                            vera_jsonrpc::RpcError::LimitExceeded(error.to_string())
                        } else {
                            crate::history::rpc_error(&error, vera_jsonrpc::RpcError::StateError)
                        }
                    })?
            else {
                return Ok(None);
            };
            let index = Arc::new(BlockIndex::new());
            let gas_used = execution
                .receipts
                .iter()
                .map(|receipt| receipt.gas_used)
                .sum();
            crate::index_finalized_block(
                &index,
                &execution.block,
                execution.block.id().0,
                execution.gas_limit,
                &execution.receipts,
                gas_used,
            );
            if let vera_indexer::IndexQuery::Submission { hash, .. } = query
                && index.get_receipt(&hash).is_none()
            {
                return Err(vera_jsonrpc::RpcError::StateError(
                    "historical submission cannot be indexed".into(),
                ));
            }
            Ok(Some(index))
        })
    });
    let state_provider = IndexedStateProvider::new(
        block_index.clone(),
        execution_config,
        gas_limit,
        modules.clone(),
    );
    if crate::diagnostics::enabled() {
        let history = history.clone();
        let index = block_index.clone();
        let proofs = light_block_index.clone();
        state_resolver_handles.push(
            context
                .child("diagnostics")
                .spawn(move |context| crate::diagnostics::run(context, history, index, proofs)),
        );
    }

    #[cfg(feature = "post-quantum")]
    let term_query = seat.as_ref().map(crate::term::TermControl::for_seat);
    let head_lookup: vera_jsonrpc::HeadLookup = {
        let history = history.clone();
        let epochs = light_block_index.clone();
        let enabled = config.demand_driven && !is_backup;
        let hold = hold.clone();
        let wake = wake.clone();
        let sign: vera_jsonrpc::HeadLookup = Arc::new(move |height, nonce| {
            let (history, epochs, runtime, hold, wake) = (
                history.clone(),
                epochs.clone(),
                runtime.clone(),
                hold.clone(),
                wake.clone(),
            );
            Box::pin(async move {
                let pending = || vera_jsonrpc::RpcError::FinalityPending(height);
                if !enabled || hold.is_held() || !wake.allow_witness().await {
                    return Err(pending());
                }
                ::tokio::task::spawn_blocking(move || {
                    let pending = || vera_jsonrpc::RpcError::FinalityPending(height);
                    let ready = || {
                        enabled
                            && !hold.is_held()
                            && wake.fresh()
                            && history.head_height() == height
                    };
                    if !ready() {
                        return Err(pending());
                    }
                    let light = history
                        .certified_light_block(height, &epochs)
                        .map_err(|error| {
                            crate::history::rpc_error(&error, vera_jsonrpc::RpcError::Internal)
                        })?
                        .ok_or_else(pending)?;
                    let challenge = vera_domain::head_witness::HeadChallenge {
                        block: vera_domain::BlockId(
                            light.block_hash.parse().map_err(|_| pending())?,
                        ),
                        nonce,
                    };
                    let reply = runtime
                        .witness(Epoch::new(light.epoch), challenge)
                        .ok_or_else(pending)?;
                    if !ready() {
                        return Err(pending());
                    }
                    Ok(reply)
                })
                .await
                .map_err(|_| pending())?
            })
        });
        sign
    };
    #[cfg(feature = "post-quantum")]
    let head_lookup: vera_jsonrpc::HeadLookup = if is_backup && config.demand_driven {
        let control = term_query.clone();
        Arc::new(move |height, nonce| {
            let control = control.clone();
            Box::pin(async move {
                let pending = || vera_jsonrpc::RpcError::FinalityPending(height);
                let control = control.ok_or_else(pending)?;
                ::tokio::time::timeout(
                    crate::term::WakeGate::WITNESS_RELAY,
                    control.witness(height, nonce),
                )
                .await
                .ok()
                .flatten()
                .ok_or_else(pending)
            })
        })
    } else {
        head_lookup
    };
    let following_announced_handover = is_backup && term_record.handed_over.is_some();
    if let Some(seat) = seat {
        let probe = switching.as_ref().map(|switching| crate::term::Probe {
            evidence: term_evidence.clone(),
            signer: switching.device_key.signer(),
            transport: upgrader.clone(),
            data_dir: data_dir.clone(),
            cached: Default::default(),
            dialable: dial,
            max_peers: max_peers_per_set,
            rate: term_rate,
            timeout: switching.answer_timeout,
        });
        // Only a device that may switch has the transport key an
        // announcement is signed with and the addresses of its backups.
        let herald = (switching.is_some() && !is_backup).then(|| crate::term::Herald {
            evidence: term_evidence.clone(),
            transport: upgrader.clone(),
            dialable: dial,
            max_peers: max_peers_per_set,
            rate: term_rate,
            timeout: crate::term::Herald::TIMEOUT,
        });
        let cut_proofs = home_genesis.as_ref().map(|_| {
            let history = history.clone();
            let epochs = light_block_index.clone();
            vera_jsonrpc::VeraApiImpl::new(Arc::new(node_state.clone()), None)
                .with_index_and_modules(block_index.clone(), modules.clone())
                .with_native_modules(native_databases.clone(), modules.clone())
                .with_light_block_index(light_block_index.clone())
                .with_light_block_lookup(Arc::new(move |height| {
                    history
                        .certified_light_block(height, &epochs)
                        .map_err(|error| {
                            crate::history::rpc_error(&error, vera_jsonrpc::RpcError::Internal)
                        })
                }))
        });
        if is_backup
            && term_record.cut_evidence.is_none()
            && let Some(certificate) = term_record
                .certificate
                .as_ref()
                .and_then(|auth| auth.classical())
            && let Some(api) = &cut_proofs
            && let Some(head) = block_index.latest_block()
            && head.number == certificate.change.cut.height
            && head.hash == certificate.change.cut.block
        {
            let evidence = api.capture_term_evidence(certificate.change.cut).await?;
            term_record.cut_evidence = Some(Box::new(evidence.clone()));
            term_record.store(&config.data_dir)?;
            node_state.set_term_evidence(evidence);
            node_state.set_term_history(term_record.history_window());
        }
        let parts = crate::term::Parts {
            evidence: term_evidence,
            cut_proofs,
            seat,
            record: term_record,
            data_dir: config.data_dir.clone(),
            switching,
            devices: roster.unwrap_or_default(),
            backup: is_backup,
            followed_holder: is_backup
                .then(|| peers.participants.first().cloned())
                .flatten(),
            genesis_id: genesis_block.id().0,
            blocks_per_epoch,
            hold: hold.clone(),
            index: block_index.clone(),
            finalized: {
                let marshal = marshal.clone();
                Arc::new(move |height| {
                    let marshal = marshal.clone();
                    Box::pin(crate::term::archived(marshal, height))
                })
            },
            hint_finalized: {
                let marshal = marshal.clone();
                Arc::new(move |height, peer| {
                    marshal.hint_finalized(
                        Height::new(height),
                        commonware_utils::vec::NonEmptyVec::new(peer),
                    );
                })
            },
            blocks: {
                let history = history.clone();
                Arc::new(move |height| Ok(history.stored_block(height)?.map(|block| block.id().0)))
            },
            history_floor: {
                let history = history.clone();
                Arc::new(move || history.floor_height())
            },
            modules: modules.clone(),
            #[cfg(feature = "post-quantum")]
            device_seed: term_device_seed,
            #[cfg(feature = "post-quantum")]
            finality: transport_verifier,
            status: node_state.clone(),
            network: term_network,
            witness: head_lookup.clone(),
            probe,
            herald,
            gate: wake.clone(),
            refused: actor_refused,
        };
        state_resolver_handles.push(
            context
                .child("term")
                .spawn(move |context| crate::term::run(context, parts)),
        );
    }

    let stored = crate::replay::stored_tip(marshal.clone()).await;
    ::tokio::select! {
        biased;
        result = &mut startup_actors => {
            anyhow::bail!("validator actor stopped during startup: {result:?}");
        }
        Some(refusal) = term_refusals.recv() => {
            return Err(crate::term::refused(&data_dir, inquiry.take(), refusal).await);
        }
        () = crate::replay::replayed(&block_index, stored, crate::replay::LIMIT) => {}
    }

    if ready.is_some() && following_announced_handover {
        // A restarted former holder must learn the successor certificate
        // before exposing RPC. The certified restart may need to rewind.
        let deadline = Duration::from_millis(snapshot.initialization_timeout_ms);
        ::tokio::select! {
            biased;
            result = &mut startup_actors => {
                anyhow::bail!("validator actor stopped while following a handover: {result:?}");
            }
            Some(refusal) = term_refusals.recv() => {
                return Err(crate::term::refused(&data_dir, inquiry.take(), refusal).await);
            }
            _ = ::tokio::time::sleep(deadline) => {
                anyhow::bail!("successor certificate did not arrive before the handover startup deadline");
            }
        }
    }

    let rpc_server = RpcServer::with_state_provider(node_state, rpc_addr, state_provider)
        .with_max_connections(config.rpc.max_connections.get())
        .with_allowed_origins(vera_jsonrpc::CorsOrigins::new(
            config.rpc.allowed_origins.entries(),
        ))
        .with_tx_submit(tx_submit)
        .with_headers_subscription(headers_tx)
        .with_vera_index_and_modules(block_index, modules.clone())
        .with_vera_native_modules(native_databases, modules)
        .with_vera_archive(archive)
        .with_vera_receipt_proof_lookup({
            let history = history.clone();
            let epochs = light_block_index.clone();
            Arc::new(move |hash, after| {
                history
                    .receipt_proof(hash, after, &epochs)
                    .map_err(|error| {
                        crate::history::rpc_error(&error, vera_jsonrpc::RpcError::Internal)
                    })
            })
        })
        .with_vera_ancestry_proof_lookup({
            let history = history.clone();
            Arc::new(move |ancestor, height| {
                history
                    .ancestry_proof(ancestor, height)
                    .map_err(|error| crate::history::ancestry_rpc_error(&error))
            })
        })
        .with_head_lookup(head_lookup)
        .with_vera_light_block_lookup({
            let epochs = light_block_index.clone();
            Arc::new(move |height| {
                history
                    .certified_light_block(height, &epochs)
                    .map_err(|error| {
                        crate::history::rpc_error(&error, vera_jsonrpc::RpcError::Internal)
                    })
            })
        })
        .with_vera_light_block_index(light_block_index);
    let rpc_server = if let Some(capture) = checkpoint_capture {
        rpc_server.with_vera_mldsa65_evidence_lookup(Arc::new(move |epoch| {
            capture.archived_evidence(epoch).map_err(|error| {
                tracing::warn!(%error, epoch, "committee evidence lookup failed");
                vera_jsonrpc::RpcError::Internal("cannot read retained committee evidence".into())
            })
        }))
    } else {
        rpc_server
    };
    let rpc_server = if let Some(archive) = transport_archive {
        rpc_server.with_vera_transport_evidence_lookup(Arc::new(move |epoch| {
            archive.evidence(epoch).map_err(|error| {
                tracing::warn!(%error, epoch, "transport evidence lookup failed");
                vera_jsonrpc::RpcError::Internal("cannot read retained transport evidence".into())
            })
        }))
    } else {
        rpc_server
    };
    #[cfg(feature = "post-quantum")]
    let rpc_server = if let Some(term_query) = term_query {
        rpc_server.with_hybrid_term_query(Arc::new(move |address, query| {
            let term = term_query.clone();
            Box::pin(async move {
                let authorization = term.discover_hybrid_term(address, query).await.map_err(
                    |error| match error {
                        crate::TermRefusal::HybridTermQueryBusy => {
                            vera_jsonrpc::RpcError::LimitExceeded(error.to_string())
                        }
                        _ => vera_jsonrpc::RpcError::InvalidParams(
                            "hybrid term query refused".into(),
                        ),
                    },
                )?;
                vera_permission::encoded_size(
                    &authorization,
                    crate::HybridTermAuthorization::RPC_RESPONSE_BYTES - 1024,
                )
                .map_err(|error| vera_jsonrpc::RpcError::LimitExceeded(error.to_string()))?;
                serde_json::to_value(authorization)
                    .map_err(|error| vera_jsonrpc::RpcError::Internal(error.to_string()))
            })
        }))
    } else {
        rpc_server
    };
    ::tokio::select! {
        biased;
        result = &mut startup_actors => {
            anyhow::bail!("validator actor stopped during startup: {result:?}");
        }
        Some(refusal) = term_refusals.recv() => {
            return Err(crate::term::refused(&data_dir, inquiry.take(), refusal).await);
        }
        claimed = &mut listener_claimed => {
            anyhow::ensure!(
                claimed.is_ok(),
                "consensus listener exited before taking its bound socket"
            );
        }
    }
    let local = match rpc {
        RpcMode::Network(listener) => {
            let (rpc_handle, local) = rpc_server.start_with_local(listener)?;
            let rpc_addr = rpc_handle.local_addr();
            context.child("rpc").spawn(move |_| async move {
                rpc_handle.stopped().await;
                error!("RPC server stopped unexpectedly");
            });
            info!(
                validator_index,
                %rpc_addr,
                p2p_addr = %listen,
                p2p_dial = %dial,
                "vera validator started"
            );
            local
        }
        RpcMode::Local => {
            info!(
                validator_index,
                p2p_addr = %listen,
                p2p_dial = %dial,
                "vera validator started without an RPC listener"
            );
            rpc_server.into_local()?
        }
    };
    if let Some(ready) = ready {
        // A host that stopped waiting no longer needs the method table.
        let _ = ready.send(local);
    }

    ::tokio::select! {
        result = &mut startup_actors => result,
        result = Handle::select(state_resolver_handles) => result,
        Some(refusal) = term_refusals.recv() => {
            return Err(crate::term::refused(&data_dir, inquiry.take(), refusal).await);
        }
    }
    .map_err(|e| anyhow::anyhow!("validator actor failed: {e:?}"))
}

pub(crate) const fn block_cfg() -> vera_domain::BlockCfg {
    vera_domain::BlockCfg {
        max_txs: MAX_BLOCK_TXS,
        tx: vera_domain::TxCfg {
            max_tx_bytes: MAX_TX_BYTES,
        },
    }
}

/// Heights above a block that are searched for the finalization certifying it.
const CERTIFIER_SCAN: usize = 4096;

const fn sync_config() -> SyncEngineConfig {
    SyncEngineConfig {
        fetch_batch_size: MAX_FETCH_OPS,
        apply_batch_size: NZU64!(64),
        max_outstanding_requests: std::num::NonZeroUsize::new(
            crate::sizing::TRANSFER_REQUESTS.get() as usize,
        )
        .unwrap(),
    }
}

pub(crate) fn archive_config<C>(
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
) -> prunable::Config<TwoCap, C> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{PARTITION_PREFIX}-{name}-metadata"),
        key_partition: format!("{PARTITION_PREFIX}-{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{PARTITION_PREFIX}-{name}-value"),
        compression: None,
        codec_config,
        items_per_section: NZU64!(256),
        key_write_buffer: IO_BUFFER_SIZE,
        value_write_buffer: IO_BUFFER_SIZE,
        replay_buffer: IO_BUFFER_SIZE,
    }
}

/// The device a home's node takes its blocks from: the one a backup was
/// routed to, or else the holder of the newest term the node knows.
fn followed<'a>(
    is_backup: bool,
    peers: &'a crate::PeerSet,
    holders: &'a crate::term::TermHolders,
) -> &'a vera_domain::PublicKey {
    peers
        .participants
        .first()
        .filter(|_| is_backup)
        .unwrap_or_else(|| holders.current())
}
