//! Why a device does not switch.

use std::path::PathBuf;

use vera_domain::{PublicKey, TermCertificate, TermChange, TermError};

/// Why a device refuses to hand over, take over, follow or start in a term.
#[derive(Debug, thiserror::Error)]
pub enum TermRefusal {
    /// The hybrid term query mailbox is at capacity.
    #[cfg(feature = "post-quantum")]
    #[error("hybrid term query service busy; retry later")]
    HybridTermQueryBusy,
    /// The node was started without [`crate::Switching`].
    #[error("switching the active device is not configured")]
    NotConfigured,
    /// A device could not authenticate its term probe.
    #[error("cannot authenticate term probe: {0}")]
    Transport(String),
    /// The key is not a device this one may switch with: the host gave no
    /// address for it, or the device list in state does not list it.
    #[error("device {0} is not one of the account's devices")]
    UnknownDevice(Box<PublicKey>),
    /// Only the active device hands the deployment over.
    #[error("this device is a backup")]
    Backup,
    /// Only a backup takes the deployment over.
    #[error("this device is the active device")]
    Active,
    /// A node keeps its keys in files, which a backup's directory must not hold.
    #[error("switching needs key material held by the host")]
    KeysInFiles,
    /// A device that validates under a published committee was given
    /// another device's key material, or its directory keeps it. It signs
    /// with its own keys alone.
    #[error("a successor validates with its own keys and takes no other device's key material")]
    ForeignKeys,
    /// The committee of the epoch the device would validate in does not
    /// name its key: another device replaced it, or it was never nominated.
    #[error("the committee of epoch {epoch} does not name this device")]
    NotInCommittee {
        /// The epoch the device would start in.
        epoch: u64,
    },
    /// A keyless switch moves the vote at an epoch boundary: the cut must
    /// be the last block of an epoch.
    #[error("block {height} is not the last block of an epoch")]
    NotAtBoundary {
        /// Height of the certificate's cut.
        height: u64,
    },
    /// The successor did not report the handover's final block in time.
    #[error("the successor did not confirm block {height} in time")]
    SuccessorNotCurrent {
        /// Height of the final block.
        height: u64,
    },
    /// Blocks this device proposed did not finalize before the handover.
    #[error("proposed blocks did not finalize in time")]
    Unsettled,
    /// The certificate is approved neither under the operator policy nor by
    /// two devices of the list in this device's state.
    #[error("term certificate does not verify: {0}")]
    Certificate(#[from] TermError),
    /// The certificate names another device where this one was expected, or the reverse.
    #[error("term certificate names the wrong device as holder")]
    Holder,
    /// The certificate's term is not above the one this device holds.
    #[error("term {offered} is not above term {held}")]
    Stale {
        /// The certificate's term.
        offered: u64,
        /// The newest term this device holds or has seen in a block.
        held: u64,
    },
    /// No higher term can be represented.
    #[error("the deployment has exhausted its term numbers")]
    TermExhausted,
    /// This device approved another change for the term, or a change for a
    /// later term. It approves one change per term, and none below a term it
    /// approved a change for.
    #[error("this device approved a change for term {} at block {}", .0.term, .0.cut.height)]
    Approved(Box<TermChange>),
    /// This device's newest block is not the block the term builds on.
    #[error("this device is at block {head}, and the term builds on block {cut}")]
    NotAtCut {
        /// Height of this device's newest finalized block.
        head: u64,
        /// Height of the certificate's cut.
        cut: u64,
    },
    /// This device announced a handover and has not resumed.
    #[error("this device handed the deployment over at block {}", .0.cut.height)]
    HandedOver(Box<TermChange>),
    /// Another device holds a later term than this device is active in.
    #[error("another device holds term {}", .0.change.term)]
    Superseded(Box<TermCertificate>),
    /// The active voter completed an explicitly planned retirement.
    #[error("planned ML-DSA voter retired at block {} before epoch {epoch}", cut.height)]
    PlannedVoterRetirement {
        /// Term of the certified final predecessor block.
        term: u64,
        /// Final predecessor block.
        cut: vera_domain::TermCut,
        /// First epoch the outgoing participant does not enter.
        epoch: u64,
    },
    /// Another device holds a later hybrid-authorized term.
    #[cfg(feature = "post-quantum")]
    #[error("another device holds hybrid term {0}")]
    SupersededHybrid(u64),
    /// This device followed the deployment as a backup and has accepted no
    /// certificate naming it since. It becomes active through a term
    /// certificate, or by resuming as the holder of its term
    /// (`EmbeddedNode::resume_stopped`).
    #[error("this device was a backup and has accepted no term certificate naming it since")]
    NotCertified,
    /// This device holds the newest term it knows of and was marked to take
    /// its stores again from another device. Its stores hold the votes and
    /// blocks of its own term, so they are kept; the device resumes as the
    /// active device or follows under a later certificate.
    #[error("this device holds term {0} and keeps its stores")]
    HolderResync(u64),
    /// The deployment's blocks are in a later term than this device holds.
    #[error("the deployment is in term {seen}, and this device holds term {held}")]
    Behind {
        /// Term of the newest block this device has.
        seen: u64,
        /// Term this device holds.
        held: u64,
    },
    /// A finalized block above the cut of the term this device holds is in a
    /// lower term: the device it came from was replaced.
    #[error("block {height} is in term {term}, below term {held} this device holds")]
    LowerTerm {
        /// Height of the refused block.
        height: u64,
        /// The block's term.
        term: u64,
        /// The term this device holds.
        held: u64,
    },
    /// A finalized block of a later term than this device holds does not
    /// extend the device's newest block: the device was replaced, and the
    /// term voids its blocks above the cut. It follows the term's holder
    /// once its directory is brought back to the cut.
    ///
    /// With `certificate` the node verified and stored the term's
    /// certificate, and the next start as a backup rewinds the directory to
    /// its cut; [`crate::EmbeddedNode::start`] does that by itself when the
    /// refusal comes while it starts. Without one the node reached no device
    /// that holds the term, and the directory is left as it was: the device
    /// takes the term through [`crate::EmbeddedNode::follow`].
    #[error(
        "block {height} is in term {term} and does not extend this device's history; this device holds term {held}"
    )]
    LaterTerm {
        /// Height of the refused block, or of the first block above the cut
        /// when the device learned the term from the active device's status.
        height: u64,
        /// The block's term.
        term: u64,
        /// The term this device holds.
        held: u64,
        /// The later term's certificate, stored for the next start.
        certificate: Option<Box<TermCertificate>>,
    },
    /// This device's block at the cut's height is not the cut: its history
    /// left the deployment's below the block the term builds on. The
    /// directory cannot follow; a backup started in an empty one can.
    #[error("this device's block {height} is not the block the term builds on")]
    Diverged {
        /// Height of the certificate's cut.
        height: u64,
    },
    /// Finalized history could not be read or cut back.
    #[error("finalized history: {0}")]
    History(String),
    /// Where this device's history left the holder's, or the block a cut
    /// goes back to, is below the oldest block its history retains. The
    /// directory cannot follow; a backup started in an empty one can.
    #[error(
        "this device's history is retained from block {floor}, above where it left the deployment's"
    )]
    Pruned {
        /// The oldest block this device's history retains.
        floor: u64,
    },
    /// The archive of finalization certificates could not be rebuilt.
    #[error("finalization archive: {0}")]
    Archive(String),
    /// The operator policy could not be read from this device's state.
    #[error("operator policy: {0}")]
    Policy(String),
    /// The term record in the data directory could not be read or written.
    #[error("term record {}: {source}", path.display())]
    Io {
        /// The record's path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The term record in the data directory does not decode.
    #[error("term record {}: {reason}", path.display())]
    Record {
        /// The record's path.
        path: PathBuf,
        /// Decoding failure.
        reason: String,
    },
    /// The node stopped before it answered.
    #[error("the node stopped")]
    Stopped,
}

impl TermRefusal {
    /// The refusal for a device this one may not switch with, named by the
    /// identifier a term change carries.
    pub(crate) fn unknown_device(device: &alloy_primitives::B256) -> Self {
        use commonware_codec::DecodeExt as _;
        PublicKey::decode(commonware_codec::Copying(device.as_slice()))
            .map_or(Self::Certificate(TermError::Holder(*device)), |device| {
                Self::UnknownDevice(Box::new(device))
            })
    }

    /// The refusal for finalized history that could not be read or cut back.
    pub(crate) fn history(error: &anyhow::Error) -> Self {
        error.downcast_ref::<crate::HistoryPruned>().map_or_else(
            || Self::History(format!("{error:#}")),
            |pruned| Self::Pruned {
                floor: pruned.floor,
            },
        )
    }
}
