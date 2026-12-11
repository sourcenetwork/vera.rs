//! Epoch-0 DKG bootstrap and trusted setup for local test networks.

use std::{num::NonZeroU64, path::PathBuf};

use commonware_codec::Encode as _;
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    Signer as _,
    bls12381::{
        dkg::feldman_desmedt::{Output, deal},
        primitives::{group::Share, variant::MinSig},
    },
};
use commonware_glue::dkg::{
    bootstrap,
    types::{EpochInfo, EpochOutcome},
};
use commonware_p2p::{Ingress, authenticated::discovery};
use commonware_parallel::Sequential;
use commonware_runtime::{Supervisor as _, tokio};
use commonware_utils::{
    N3f1, NZU64, TestRng,
    ordered::{Map, Set},
    sequence::Unit,
};
use vera_config::NodeConfig;
use vera_domain::PublicKey;
use vera_genesis::VeraGenesis;

use crate::{
    BACKFILL_CHANNEL, BROADCAST_CHANNEL, CERTIFICATE_CHANNEL, DKG_CHANNEL, FileSecretStore,
    IO_BUFFER_SIZE, MAILBOX_SIZE, MAX_SUPPORTED_MODE, MESSAGE_RATE, NAMESPACE, PAGE_CACHE_SIZE,
    PAGE_SIZE, PeerSet, RESOLVER_CHANNEL, REVEAL, SHARING_MODE, VOTE_CHANNEL,
    peer_capacity::PeerCapacity,
};

/// Epoch-0 artifact carried by the genesis block.
pub type GenesisEpochInfo = EpochInfo<MinSig, PublicKey, Unit>;

/// Inputs for the distributed epoch-0 DKG ceremony.
#[derive(Clone, Debug)]
pub struct BootstrapSettings {
    /// Node config containing the validator identity and network addresses.
    pub config: NodeConfig,
    /// Genesis document that receives the completed epoch artifact.
    pub genesis: VeraGenesis,
    /// Validators participating in the ceremony.
    pub peers: PeerSet,
    /// Secret store that receives this validator's DKG share.
    pub secrets_path: PathBuf,
}

/// Run Commonware's one-shot bootstrap DKG and persist the local result.
pub async fn run_bootstrap(
    context: tokio::Context,
    mut settings: BootstrapSettings,
) -> anyhow::Result<GenesisEpochInfo> {
    settings.genesis.validate_timestamp()?;
    settings
        .genesis
        .simplex
        .validate()
        .map_err(anyhow::Error::msg)?;
    let term_length = NonZeroU64::new(settings.genesis.simplex.term_length)
        .expect("validated leader term length");
    let blocks_per_epoch = NonZeroU64::new(settings.genesis.blocks_per_epoch)
        .ok_or_else(|| anyhow::anyhow!("genesis blocks_per_epoch must be non-zero"))?;
    let peer_capacity = PeerCapacity::new(blocks_per_epoch, term_length)?;
    let signing_key = settings.config.validator_key()?;
    let local = signing_key.public_key();
    let participants = Set::from_iter_dedup(settings.peers.participants.iter().cloned());
    if participants.is_empty() {
        anyhow::bail!("bootstrap DKG requires at least one participant");
    }
    if participants.position(&local).is_none() {
        anyhow::bail!("validator key is not listed in peers.json");
    }
    anyhow::ensure!(
        participants.len() <= peer_capacity.participants(),
        "bootstrap has {} participants, but epoch length {blocks_per_epoch} and leader term {term_length} support at most {}",
        participants.len(),
        peer_capacity.participants(),
    );

    let listen = settings.config.network.listen_addr.parse()?;
    let dial = settings
        .config
        .network
        .dialable_addr
        .as_deref()
        .map_or(Ok(listen), str::parse)?;
    let bootstrappers = settings
        .peers
        .bootstrappers
        .iter()
        .filter(|(key, _)| *key != local)
        .map(|(key, address)| (key.clone(), Ingress::Socket(*address)))
        .collect();
    let scope = crate::validator_transport::TransportScope::Bootstrap(
        crate::native_genesis::bootstrap_transport_id(&settings.genesis)?,
    );
    let upgrader = crate::validator_transport::ValidatorUpgrader::new(signing_key.clone(), scope);
    if let Some(directory) = settings.genesis.validator_transport_keys()? {
        anyhow::ensure!(
            directory.len() == participants.len()
                && participants.iter().all(|peer| directory.contains_key(peer)),
            "genesis transport directory does not match the bootstrap participants"
        );
        upgrader.install_directory(&settings.config.data_dir, scope, 0, directory)?;
    }
    let p2p_config = crate::peer_discovery::with_upgrader(
        upgrader.clone(),
        listen,
        dial,
        bootstrappers,
        peer_capacity.tracked(),
        &settings.config.network.discovery,
    )?;
    let (mut p2p, oracle) = discovery::Network::new(context.child("network"), p2p_config);
    let votes = p2p.register(VOTE_CHANNEL, MESSAGE_RATE);
    let certificates = p2p.register(CERTIFICATE_CHANNEL, MESSAGE_RATE);
    let resolver = p2p.register(RESOLVER_CHANNEL, MESSAGE_RATE);
    let backfill = p2p.register(BACKFILL_CHANNEL, MESSAGE_RATE);
    let broadcast = p2p.register(BROADCAST_CHANNEL, MESSAGE_RATE);
    let dkg = p2p.register(DKG_CHANNEL, MESSAGE_RATE);

    let store = FileSecretStore::load(&settings.secrets_path)?;
    let engine = bootstrap::Engine::<_, MinSig, _, _, _, _, _>::new(
        context.child("bootstrap"),
        bootstrap::Config {
            signer: signing_key,
            manager: crate::validator_transport::SuiteManager::new(oracle.clone(), upgrader),
            blocker: oracle,
            secret_store: store,
            strategy: Sequential,
            namespace: NAMESPACE,
            sharing_mode: SHARING_MODE,
            reveal: REVEAL,
            max_supported_mode: MAX_SUPPORTED_MODE,
            partition_prefix: "bootstrap".to_owned(),
            page_cache: commonware_runtime::buffer::paged::CacheRef::new(
                PAGE_SIZE,
                PAGE_CACHE_SIZE,
            ),
            write_buffer: IO_BUFFER_SIZE,
            replay_buffer: IO_BUFFER_SIZE,
            mailbox_size: MAILBOX_SIZE,
            fetch_timeout: commonware_utils::NZDuration!(std::time::Duration::from_secs(2)),
            fetch_retry_delay: std::time::Duration::from_millis(100),
            items_per_section: NZU64!(256),
            participants: participants.clone(),
            directory: Unit,
            blocks_per_epoch,
        },
    );

    let p2p_handle = p2p.start();
    let (engine_handle, completion) =
        engine.start(votes, certificates, resolver, backfill, broadcast, dkg);
    let result = completion
        .await
        .map_err(|_| anyhow::anyhow!("bootstrap DKG completion channel closed"))?;
    engine_handle.abort();
    p2p_handle.abort();

    let mut info = result
        .info
        .ok_or_else(|| anyhow::anyhow!("bootstrap DKG failed"))?;
    info.outcome = EpochOutcome::Success;
    info.next_players = participants;
    settings.genesis.epoch_info = Some(epoch_info_hex(&info));
    let genesis_path = settings.config.data_dir.join("genesis.json");
    vera_cli::write_durable(
        genesis_path,
        serde_json::to_string_pretty(&settings.genesis)?.as_bytes(),
    )?;
    Ok(info)
}

/// Deal an epoch-0 sharing among `participants` deterministically from `seed`.
///
/// The sharing is reproducible from public inputs; use it for local test networks only.
pub fn trusted_setup(
    seed: u64,
    participants: impl IntoIterator<Item = PublicKey>,
) -> anyhow::Result<(GenesisEpochInfo, Map<PublicKey, Share>)> {
    let players: Set<PublicKey> = Set::from_iter_dedup(participants);
    let dealt = deal::<MinSig, _, N3f1>(TestRng::new(seed), SHARING_MODE, players.clone());
    initial_epoch(players, dealt)
}

/// Deal an epoch-0 sharing among `participants` from operating-system randomness.
pub(crate) fn random_setup(
    participants: impl IntoIterator<Item = PublicKey>,
) -> anyhow::Result<(GenesisEpochInfo, Map<PublicKey, Share>)> {
    let players: Set<PublicKey> = Set::from_iter_dedup(participants);
    let dealt = deal::<MinSig, _, N3f1>(commonware_utils::sys_rng(), SHARING_MODE, players.clone());
    initial_epoch(players, dealt)
}

type Dealt = (Output<MinSig, PublicKey>, Map<PublicKey, Share>);

fn initial_epoch<E: std::fmt::Debug>(
    players: Set<PublicKey>,
    dealt: Result<Dealt, E>,
) -> anyhow::Result<(GenesisEpochInfo, Map<PublicKey, Share>)> {
    let (output, shares) = dealt.map_err(|e| anyhow::anyhow!("trusted deal failed: {e:?}"))?;
    let info = EpochInfo {
        outcome: EpochOutcome::Success,
        epoch: Epoch::zero(),
        output,
        players: players.clone(),
        next_players: players,
        directory: Unit,
    };
    Ok((info, shares))
}

/// Hex encoding of `info` as stored in `genesis.json`.
pub fn epoch_info_hex(info: &GenesisEpochInfo) -> String {
    format!("0x{}", hex::encode(info.encode()))
}
