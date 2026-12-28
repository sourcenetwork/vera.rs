//! Vera validator node: p2p, marshal, DKG orchestration, stateful execution, and RPC.
//!
//! [`run_node`] assembles the commonware actors around the vera application in
//! `vera-app` and runs them until one stops.

#![recursion_limit = "256"]

mod allocator_memory;
mod bootstrap;
mod checkpoint_capture;
mod committee_peer;
mod evidence_frames;
pub use bootstrap::{
    BootstrapSettings, GenesisEpochInfo, epoch_info_hex, run_bootstrap, trusted_setup,
};
pub use checkpoint_capture::{
    Mldsa65ActivationPin, Mldsa65EvidenceArchive, read_mldsa65_activation_pin,
};

mod activation;
mod home_boundary;
mod home_floor;
mod home_scheme;
mod multi;
mod voter_key;
pub use voter_key::{StagedVoterKey, VoterKeyError, device_voter_key, stage_voter_key};
mod home_committees;
mod home_genesis;
pub use home_genesis::{HomeTrustRoot, home_activation_pin, home_trust_root};
mod config;
mod connectivity;
mod consensus_timeouts;
mod device_refusal;
mod device_roster;
mod devices;
pub use config::{NodeSettings, PeerSet, PeerSetError, load_peers};
pub use device_refusal::DeviceRefusal;
pub use device_roster::DeviceRoster;
pub use devices::DeviceList;

mod consts;
pub use consts::*;

mod diagnostics;
mod finalization_diagnostics;
mod finalization_metrics;

mod embedded;
pub use embedded::{
    Backup, DeviceRole, EmbedError, EmbeddedConfig, EmbeddedNode, HolderHeadQuery, ThreadBudget,
    ThreadSetup,
};

mod term;
#[cfg(feature = "post-quantum")]
pub use term::{AccountTermAuthorization, HybridFollowRoute, HybridTermAuthorization};
pub use term::{
    Authorization as TermAuthorization, Contest, Device, Switching, TermRefusal, TermSeat,
};

mod finalize;
pub use finalize::index_finalized_block;

mod history;
#[cfg(feature = "post-quantum")]
pub use history::HistoryFinalityError;
pub use history::{
    DiscardedSubmission, FinalizedHistory, HISTORY_CHUNK_BYTES, HISTORY_MAINTENANCE_INTERVAL,
    HistoricalExecution, HistoryChunk, HistoryLimits, HistoryMemory, HistoryPeer, HistoryPruned,
    RetentionTooShort, UnsupportedHistoryFormat, check_history_retention,
    minimum_history_retention, start_history_peer,
};

#[cfg(feature = "fault-injection")]
mod crash;
mod host_transport;
pub use host_transport::{DeviceTransportAnchor, HostTransport, TransportSeed};
mod marshal;
mod native_genesis;
mod node;

pub use node::{run_node, run_node_with_options, run_node_with_rpc_listener};

mod options;
pub use options::{NodeOptions, RpcMode, SoloPacing, WatchdogMode};
mod sizing;
pub use sizing::NodeSizing;

mod participants;
pub use participants::{RegistryParticipants, validator_address};

mod p2p_listener;
mod peer_capacity;
mod peer_discovery;
mod peer_kem;
mod transport_cutoff;
pub use transport_cutoff::{CutOffReason, TransportCutOff, TransportCutOffs};
mod transport_suites;
mod validator_transport;

mod proposal_hold;
pub use proposal_hold::ProposalHold;
mod backfill;
mod epoch_replay;
mod idle_pacing;
mod provider;
mod ready_application;
mod rejoin;
mod replay;
mod runtime_engine;
mod runtime_scheme;
mod snapshot_refresh;
mod watchdog;
pub use provider::{DynamicProvider, Registrar};
pub(crate) use watchdog::run as run_watchdog;

mod secret_store;
pub use secret_store::FileSecretStore;

mod solo;
pub use solo::{DeviceKey, SOLO_BLOCKS_PER_EPOCH, SOLO_STALL_TIMEOUT_MS, SoloError, SoloGenesis};
pub use solo::{SoloPublicGenesis, read_solo_public_genesis};

mod sink;
pub use sink::{FinalizationArtifacts, FinalizationLookup, NodeSink, SinkParts};

mod tx_admission;
mod tx_gossip;
mod tx_reannouncement;
pub use tx_admission::Admission;
pub use tx_gossip::{SharedValidator, TxGossip, spawn_tx_receiver};

mod term_elector;
