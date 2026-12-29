//! Host-facing choices for how a node serves RPC and reports a finality stall.

use vera_jsonrpc::LocalRpc;

/// Where the node's RPC methods are reachable.
#[derive(Debug)]
pub enum RpcMode {
    /// Serve the configured address, optionally through a prebound listener.
    Network(Option<std::net::TcpListener>),
    /// Bind no RPC socket; methods are reachable in-process only.
    Local,
}

/// What a tripped finality watchdog does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogMode {
    /// Exit the process so a supervisor can restart it.
    ExitProcess,
    /// Stop the node with an error and leave the process running.
    Report,
}

/// Options for a node hosted by another program.
#[derive(Debug)]
pub struct NodeOptions {
    /// RPC exposure.
    pub rpc: RpcMode,
    /// Finality-stall handling.
    pub watchdog: WatchdogMode,
    /// Receives the in-process method table once startup recovery has completed.
    pub ready: Option<tokio::sync::oneshot::Sender<LocalRpc>>,
    /// Prebound consensus listener transferred directly to Commonware's network.
    pub(crate) p2p_listener: Option<crate::p2p_listener::ReservedListener>,
    /// Proposal pacing for a deployment whose only validator is this node.
    pub solo_pacing: Option<SoloPacing>,
    /// Threads of the verification pool. `None` uses the machine's parallelism, at most four.
    pub verification_threads: Option<std::num::NonZeroUsize>,
    /// Byte budgets of the finalized-history store. `None` keeps the store's defaults.
    pub history_memory: Option<crate::HistoryMemory>,
    /// Sizes of the allocations made at start.
    pub sizing: crate::NodeSizing,
    /// Lets the host stop the node between views.
    pub hold: Option<crate::ProposalHold>,
    /// Network identity of a node that follows the deployment as a backup.
    ///
    /// Such a node is in no committee: it verifies and re-executes finalized
    /// blocks, serves reads, and neither proposes, votes nor deals. `None`
    /// runs a validator, whose network identity is its validator key.
    pub backup: Option<crate::DeviceKey>,
    /// A backup's host knows no peer answers: a restart on durable state
    /// does not ask the network where it stands before it proceeds.
    pub offline: bool,
    /// Validate a home under this device key, which the home's committee
    /// lists with the device's own voter key, holding no consensus share.
    /// Refused together with [`Self::backup`].
    pub home: Option<crate::DeviceKey>,
    /// Where a home's node shares the committees it verified with its host.
    pub(crate) committees: crate::home_committees::HomeCommittees,
    /// Network identities of backups, accepted as peers of every epoch.
    /// The host may replace them while the node runs.
    pub devices: crate::devices::DeviceList,
    /// The account's devices as the node follows them from its finalized
    /// state. With it, the node admits by that list in place of `devices`,
    /// which starts empty.
    pub roster: Option<crate::DeviceRoster>,
    /// The account's devices, for a node that may hand the deployment over
    /// or take it over.
    pub switching: Option<crate::Switching>,
    /// In-memory hybrid keys and the endpoint for refreshing backup evidence.
    pub transport: crate::HostTransport,
    /// The host's authenticated finality configuration for this deployment.
    pub finality_pin: Option<crate::Mldsa65ActivationPin>,
    /// Where the host reads the node's term and asks it to change.
    pub term: Option<crate::term::TermSeat>,
    /// Where the node reports the peers it is about to cut off at a
    /// transport change.
    pub cut_offs: crate::TransportCutOffs,
}

/// Verification parallelism when the host does not choose one.
pub(crate) fn default_verification_threads() -> std::num::NonZeroUsize {
    const LIMIT: std::num::NonZeroUsize = std::num::NonZeroUsize::new(4).unwrap();
    std::thread::available_parallelism()
        .map_or(std::num::NonZeroUsize::MIN, |machine| machine.min(LIMIT))
}

/// How a lone validator paces proposals.
///
/// `idle` must stay below the leader timeout and the genesis stall timeout,
/// or the validator abandons its own views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoloPacing {
    /// Longest wait for a first request before proposing an empty block.
    pub idle: std::time::Duration,
    /// Window for collecting further requests once one has arrived while an
    /// earlier block is still being finalized.
    pub batch: std::time::Duration,
    /// Window for collecting further requests once one has arrived with every
    /// earlier block finalized.
    pub settled: std::time::Duration,
}

impl SoloPacing {
    /// Default batching window behind a block in flight.
    ///
    /// Shorter windows propose blocks faster than they are durably committed,
    /// which delays the receipts of real requests. See `docs/embedded-node.md`.
    pub const BATCH: std::time::Duration = std::time::Duration::from_millis(50);

    /// Default batching window with no block in flight.
    ///
    /// There is no earlier block to wait for, only requests sent together
    /// with the first one. See `docs/embedded-node.md`.
    pub const SETTLED: std::time::Duration = std::time::Duration::from_millis(8);
}

impl NodeOptions {
    /// The standalone daemon's behavior.
    #[must_use]
    pub fn daemon(listener: Option<std::net::TcpListener>) -> Self {
        Self {
            rpc: RpcMode::Network(listener),
            watchdog: WatchdogMode::ExitProcess,
            ready: None,
            p2p_listener: None,
            solo_pacing: None,
            verification_threads: None,
            history_memory: None,
            sizing: crate::NodeSizing::DAEMON,
            hold: None,
            backup: None,
            offline: false,
            home: None,
            committees: crate::home_committees::HomeCommittees::default(),
            devices: crate::devices::DeviceList::new(Vec::new()),
            roster: None,
            switching: None,
            transport: crate::HostTransport::default(),
            finality_pin: None,
            term: None,
            cut_offs: crate::TransportCutOffs::default(),
        }
    }
}
