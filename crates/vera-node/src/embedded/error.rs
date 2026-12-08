//! Failures of a node hosted inside another program.

/// Why an embedded node could not start or stopped.
#[derive(Debug, thiserror::Error)]
pub enum EmbedError {
    /// The deployment could not be created or reopened.
    #[error(transparent)]
    Deployment(#[from] crate::SoloError),
    /// The device does not switch, or may not start in the role configured.
    #[error(transparent)]
    Term(#[from] crate::TermRefusal),
    /// The data directory was written under a format version this build does
    /// not run, such as the state layout of an earlier Commonware. Nothing in
    /// it was changed.
    #[error(transparent)]
    UnsupportedVersion(#[from] vera_domain::UnsupportedVersion),
    /// The configuration cannot run.
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    /// The legacy validator could not move into protected host custody.
    #[error("cannot migrate solo validator custody: {0}")]
    CustodyMigration(&'static str),
    /// The validator cannot safely reopen after migration.
    #[error("solo validator custody preflight: {0}")]
    CustodyPreflight(#[source] anyhow::Error),
    /// The voter key of a nomination could not be generated or stored.
    #[error(transparent)]
    VoterKey(#[from] crate::VoterKeyError),
    /// A running node refused a new set of devices.
    #[error(transparent)]
    Devices(#[from] crate::DeviceRefusal),
    /// The history retention is shorter than the deployment allows.
    #[error(transparent)]
    HistoryRetention(#[from] crate::RetentionTooShort),
    /// The network RPC address could not be bound.
    #[error("cannot bind RPC listener {address}: {source}")]
    RpcBind {
        /// The address that was requested.
        address: std::net::SocketAddr,
        /// Why binding failed.
        source: std::io::Error,
    },
    /// The consensus listener's address could not be bound.
    #[error("cannot bind consensus listener {address}: {source}")]
    P2pBind {
        /// The address that was requested.
        address: std::net::SocketAddr,
        /// Why binding failed.
        source: std::io::Error,
    },
    /// Another node, or one that has not finished stopping, holds the directory.
    #[error("node directory {} is in use", .0.display())]
    DirectoryInUse(std::path::PathBuf),
    /// The node thread could not be spawned.
    #[error("cannot start node thread: {0}")]
    Thread(std::io::Error),
    /// The host's thread setup failed; no other thread was started.
    #[error("node thread setup failed: {0}")]
    ThreadSetup(std::io::Error),
    /// An earlier `take_over` or `follow` stopped the node and did not start
    /// it again: it failed, or its caller dropped it midway. The host stops
    /// the node and starts it in the role the stored certificate names.
    #[error("a switch stopped the node and did not complete")]
    Interrupted,
    /// The node has not read the device list from its state: the read
    /// failed, and the node reads it again after the next finalized block
    /// that carries requests.
    #[error("the device list has not been read from state")]
    DeviceListUnread,
    /// A node actor stopped; the node no longer makes progress.
    #[error("node stopped: {0}")]
    Stopped(String),
    /// The node thread panicked.
    #[error("node thread panicked")]
    Panicked,
}
