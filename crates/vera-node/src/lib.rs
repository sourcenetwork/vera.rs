//! Vera validator node: p2p, marshal, DKG orchestration, stateful execution, and RPC.
//!
//! [`run_node`] assembles the commonware actors around the vera application in
//! `vera-app` and runs them until one stops.

#![recursion_limit = "256"]

mod allocator_memory;
mod bootstrap;
mod checkpoint_capture;
pub use bootstrap::{
    BootstrapSettings, GenesisEpochInfo, epoch_info_hex, run_bootstrap, trusted_setup,
};
pub use checkpoint_capture::{
    Mldsa65ActivationPin, Mldsa65EvidenceArchive, read_mldsa65_activation_pin,
};

mod activation;
mod home_scheme;
mod voter_key;
pub use voter_key::{StagedVoterKey, VoterKeyError, stage_voter_key};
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
    Backup, DeviceRole, EmbedError, EmbeddedConfig, EmbeddedNode, PlannedVoterRetirement,
    RetirementWatch, Successor, ThreadBudget, ThreadSetup, has_migrated_legacy_solo_custody,
    migrate_legacy_solo_custody,
};
#[cfg(feature = "post-quantum")]
pub use embedded::{
    Nomination, export_retired_solo_transport_proof, install_solo_transport_pin,
    migrate_legacy_mldsa65_solo_custody, prepare_solo_transport_pin,
};

mod term;
pub use term::{Contest, Device, Switching, TermRefusal, TermSeat};
#[cfg(feature = "post-quantum")]
pub use term::{HybridFollowRoute, HybridTermAuthorization};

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
mod voter_retirement;
mod watchdog;
pub use provider::{DynamicProvider, Registrar};
pub(crate) use watchdog::run as run_watchdog;

mod secret_store;
pub use secret_store::FileSecretStore;

mod solo;
pub use solo::{
    DeviceKey, SOLO_BLOCKS_PER_EPOCH, SOLO_STALL_TIMEOUT_MS, SoloDeployment, SoloError,
    SoloGenesis, SoloKeys, prepare_solo,
};
pub use solo::{SoloPublicGenesis, read_solo_public_genesis};

mod sink;
pub use sink::{FinalizationArtifacts, FinalizationLookup, NodeSink, SinkParts};

mod tx_admission;
mod tx_gossip;
mod tx_reannouncement;
pub use tx_admission::Admission;
pub use tx_gossip::{SharedValidator, TxGossip, spawn_tx_receiver};

mod term_elector;
