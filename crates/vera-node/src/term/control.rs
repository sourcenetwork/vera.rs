//! The host's handle on a running node's term.

use std::sync::Arc;

use parking_lot::RwLock;
use tokio::sync::{mpsc, oneshot, watch};
use vera_app::TermGuard;
use vera_domain::{PublicKey, TermCertificate, TermChange};

use super::{Authorization, TermRefusal};

type Reply<T> = oneshot::Sender<Result<T, TermRefusal>>;

#[cfg(feature = "post-quantum")]
const MAX_PENDING_HYBRID_TERM_QUERIES: usize = 4;

/// How a device accepts a term certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Accept {
    /// As the certificate's holder: this backup becomes the active device.
    TakeOver,
    /// As any other device: it follows the holder.
    Follow,
}

pub(crate) enum Command {
    /// Hold proposals back and name the final block for `successor`.
    HandOver {
        successor: PublicKey,
        reply: Reply<TermChange>,
    },
    /// Undo an announced handover.
    Resume { reply: Reply<()> },
    /// The change a certificate must approve for this backup to take over.
    Offer { reply: Reply<TermChange> },
    /// Verify a certificate against this device's state and store it.
    Accept {
        certificate: Box<Authorization>,
        role: Accept,
        reply: Reply<()>,
    },
    /// Device approvals a device certificate of a change needs.
    Required {
        change: TermChange,
        reply: Reply<usize>,
    },
    /// Sign a change with this device's transport key.
    Approve {
        change: TermChange,
        reply: Reply<vera_domain::DeviceApproval>,
    },
    #[cfg(feature = "post-quantum")]
    ApproveHybrid {
        change: TermChange,
        evidence: Box<vera_permission::HybridTermEvidence>,
        reply: Reply<vera_domain::HybridDeviceApproval>,
    },
    #[cfg(feature = "post-quantum")]
    RpcRoute {
        address: std::net::SocketAddr,
        challenge: alloy_primitives::B256,
        request: Option<Box<vera_domain::HybridRpcRequest>>,
        reply: Reply<vera_domain::HybridRpcRoute>,
    },
    #[cfg(feature = "post-quantum")]
    DiscoverHybridTerm {
        address: std::net::SocketAddr,
        query: Box<vera_domain::HybridTermQuery>,
        admission: tokio::sync::OwnedSemaphorePermit,
        reply: Reply<crate::HybridTermAuthorization>,
    },
    #[cfg(feature = "post-quantum")]
    RestoreRpcRoute {
        endpoint: vera_client::HybridRpcEndpoint,
        address: Option<std::net::SocketAddr>,
        reply: Reply<()>,
    },
    HolderHead {
        challenge: alloy_primitives::B256,
        witness: bool,
        reply: Reply<HeadAnswer>,
    },
    /// Ask the other devices for a later term. Answers whether this device may still propose.
    Probe { reply: oneshot::Sender<Asked> },
    /// Check that the account's other devices may be replaced by these.
    Devices {
        devices: Vec<super::Device>,
        reply: oneshot::Sender<Result<(), crate::DeviceRefusal>>,
    },
}

/// What a device learned by asking the others where they stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Nobody answered as the deployment's validator.
    Clear,
    /// Another device may still validate. This device holds proposals
    /// until it can authenticate a probe and establish who is active.
    Contested,
    /// Another device holds a later term, and its certificate is stored.
    Replaced,
}

/// What the host reads without asking the node.
#[derive(Debug, Default)]
pub(crate) struct View {
    pub(crate) guard: TermGuard,
    pub(crate) certificate: RwLock<Option<Authorization>>,
    #[cfg(feature = "post-quantum")]
    hybrid_term_queries: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    pub(crate) demoted: watch::Sender<Option<TermCertificate>>,
    pub(crate) contested: watch::Sender<Option<crate::Contest>>,
    /// Where the active device last announced its consensus listener to
    /// this backup.
    pub(crate) active: watch::Sender<Option<std::net::SocketAddr>>,
}

/// The host's side: reads the term and asks the node to change it.
#[derive(Clone, Debug)]
pub(crate) struct TermControl {
    commands: mpsc::UnboundedSender<Command>,
    view: Arc<View>,
}

/// The node's side, handed to it when it starts.
#[derive(Debug)]
pub struct TermSeat {
    pub(crate) commands: mpsc::UnboundedReceiver<Command>,
    pub(crate) sender: mpsc::UnboundedSender<Command>,
    pub(crate) view: Arc<View>,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::HandOver { .. } => "HandOver",
            Self::Resume { .. } => "Resume",
            Self::Offer { .. } => "Offer",
            Self::Accept { .. } => "Accept",
            Self::Required { .. } => "Required",
            Self::Approve { .. } => "Approve",
            #[cfg(feature = "post-quantum")]
            Self::ApproveHybrid { .. } => "ApproveHybrid",
            #[cfg(feature = "post-quantum")]
            Self::RpcRoute { .. } => "RpcRoute",
            #[cfg(feature = "post-quantum")]
            Self::DiscoverHybridTerm { .. } => "DiscoverHybridTerm",
            #[cfg(feature = "post-quantum")]
            Self::RestoreRpcRoute { .. } => "RestoreRpcRoute",
            Self::HolderHead { .. } => "HolderHead",
            Self::Probe { .. } => "Probe",
            Self::Devices { .. } => "Devices",
        })
    }
}

pub(super) type HeadAnswer = (vera_domain::TermCut, Option<(u32, alloy_primitives::Bytes)>);

impl TermControl {
    #[cfg(feature = "post-quantum")]
    pub(crate) fn for_seat(seat: &TermSeat) -> Self {
        Self {
            commands: seat.sender.clone(),
            view: seat.view.clone(),
        }
    }

    pub(crate) fn new() -> (Self, TermSeat) {
        let (sender, commands) = mpsc::unbounded_channel();
        let view = Arc::new(View::default());
        (
            Self {
                commands: sender.clone(),
                view: view.clone(),
            },
            TermSeat {
                commands,
                sender,
                view,
            },
        )
    }

    pub(crate) fn term(&self) -> u64 {
        self.view.guard.term()
    }

    pub(crate) fn accepted_change(&self) -> Option<TermChange> {
        self.view
            .certificate
            .read()
            .as_ref()
            .map(|authorization| *authorization.change())
    }

    pub(crate) fn certificate(&self) -> Option<TermCertificate> {
        self.view
            .certificate
            .read()
            .as_ref()
            .and_then(Authorization::classical)
            .cloned()
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) fn hybrid_authorization(&self) -> Option<super::HybridTermAuthorization> {
        match self.view.certificate.read().as_ref()? {
            Authorization::Classical(_) | Authorization::Account(_) => None,
            Authorization::Hybrid(authorization) => Some(authorization.as_ref().clone()),
        }
    }

    /// Resolves with the certificate of a later term held by another device.
    pub(crate) async fn demoted(&self) -> TermCertificate {
        let mut demoted = self.view.demoted.subscribe();
        let certificate = demoted
            .wait_for(Option::is_some)
            .await
            .map(|value| value.clone());
        match certificate {
            Ok(certificate) => certificate.expect("a demotion carries its certificate"),
            Err(_) => std::future::pending().await,
        }
    }

    /// Resolves when another device answers as the validator without a
    /// certificate this device could verify and store.
    pub(crate) async fn contested(&self) -> crate::Contest {
        let mut contested = self.view.contested.subscribe();
        let contest = contested
            .wait_for(Option::is_some)
            .await
            .map(|value| value.clone());
        match contest {
            Ok(contest) => contest.expect("a contest carries its answer"),
            Err(_) => std::future::pending().await,
        }
    }

    pub(crate) fn active_address(&self) -> Option<std::net::SocketAddr> {
        *self.view.active.borrow()
    }

    /// Resolves once the active device has announced an address other than `known`.
    pub(crate) async fn active_moved(
        &self,
        known: Option<std::net::SocketAddr>,
    ) -> std::net::SocketAddr {
        let mut active = self.view.active.subscribe();
        let moved = active
            .wait_for(|address| address.is_some() && *address != known)
            .await
            .map(|address| *address);
        match moved {
            Ok(address) => address.expect("an announced address"),
            Err(_) => std::future::pending().await,
        }
    }

    pub(crate) async fn hand_over(&self, successor: PublicKey) -> Result<TermChange, TermRefusal> {
        self.ask(|reply| Command::HandOver { successor, reply })
            .await
    }

    pub(crate) async fn resume(&self) -> Result<(), TermRefusal> {
        self.ask(|reply| Command::Resume { reply }).await
    }

    pub(crate) async fn offer(&self) -> Result<TermChange, TermRefusal> {
        self.ask(|reply| Command::Offer { reply }).await
    }

    pub(crate) async fn accept(
        &self,
        certificate: Authorization,
        role: Accept,
    ) -> Result<(), TermRefusal> {
        self.ask(|reply| Command::Accept {
            certificate: Box::new(certificate),
            role,
            reply,
        })
        .await
    }

    pub(crate) async fn required(&self, change: TermChange) -> Result<usize, TermRefusal> {
        self.ask(|reply| Command::Required { change, reply }).await
    }

    pub(crate) async fn approve(
        &self,
        change: TermChange,
    ) -> Result<vera_domain::DeviceApproval, TermRefusal> {
        self.ask(|reply| Command::Approve { change, reply }).await
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) async fn approve_hybrid(
        &self,
        change: TermChange,
        evidence: vera_permission::HybridTermEvidence,
    ) -> Result<vera_domain::HybridDeviceApproval, TermRefusal> {
        self.ask(|reply| Command::ApproveHybrid {
            change,
            evidence: Box::new(evidence),
            reply,
        })
        .await
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) async fn rpc_route(
        &self,
        address: std::net::SocketAddr,
        challenge: alloy_primitives::B256,
        request: Option<Box<vera_domain::HybridRpcRequest>>,
    ) -> Result<vera_domain::HybridRpcRoute, TermRefusal> {
        self.ask(|reply| Command::RpcRoute {
            address,
            challenge,
            request,
            reply,
        })
        .await
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) async fn discover_hybrid_term(
        &self,
        address: std::net::SocketAddr,
        query: vera_domain::HybridTermQuery,
    ) -> Result<crate::HybridTermAuthorization, TermRefusal> {
        if query.challenge.is_zero() {
            return Err(TermRefusal::Policy("invalid term query challenge".into()));
        }
        // Keep admission with the command so a disconnected caller cannot
        // release capacity while its command is still in the mailbox.
        let admission = self
            .view
            .hybrid_term_queries
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HYBRID_TERM_QUERIES)))
            .clone()
            .try_acquire_owned()
            .map_err(|_| TermRefusal::HybridTermQueryBusy)?;
        self.ask(|reply| Command::DiscoverHybridTerm {
            address,
            query: Box::new(query),
            admission,
            reply,
        })
        .await
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) async fn restore_rpc_route(
        &self,
        endpoint: vera_client::HybridRpcEndpoint,
        address: Option<std::net::SocketAddr>,
    ) -> Result<(), TermRefusal> {
        self.ask(|reply| Command::RestoreRpcRoute {
            endpoint,
            address,
            reply,
        })
        .await
    }

    /// Whether the stored term lets `devices` replace the host's address book.
    pub(crate) async fn set_devices(
        &self,
        devices: Vec<super::Device>,
    ) -> Result<(), crate::DeviceRefusal> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Devices { devices, reply })
            .map_err(|_| crate::DeviceRefusal::Stopped)?;
        answer.await.map_err(|_| crate::DeviceRefusal::Stopped)?
    }

    pub(crate) async fn holder_head(&self) -> Result<vera_domain::TermCut, TermRefusal> {
        use rand::TryRng as _;

        let mut nonce = [0; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut nonce)
            .map_err(|error| TermRefusal::Transport(error.to_string()))?;
        self.ask(|reply| Command::HolderHead {
            challenge: alloy_primitives::B256::from(nonce),
            witness: false,
            reply,
        })
        .await
        .map(|(head, _)| head)
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) async fn witness(
        &self,
        height: u64,
        challenge: alloy_primitives::B256,
    ) -> Option<(u32, alloy_primitives::Bytes)> {
        let (head, signature) = self
            .ask(|reply| Command::HolderHead {
                challenge,
                witness: true,
                reply,
            })
            .await
            .ok()?;
        if head.height != height {
            return None;
        }
        signature
    }

    async fn ask<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, TermRefusal> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(command(reply))
            .map_err(|_| TermRefusal::Stopped)?;
        answer.await.map_err(|_| TermRefusal::Stopped)?
    }
}
