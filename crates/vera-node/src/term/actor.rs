//! The node's side of a switch: it answers the host and the other devices.

mod ancestry;
mod announce;
mod approve;
mod devices;
mod voided;

use std::{collections::HashMap, num::NonZeroU64, path::PathBuf, sync::Arc, time::Duration};

use alloy_primitives::B256;
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{IoBuf, Supervisor as _, tokio::Context};
use vera_domain::{PublicKey, TermChange, TermCut};
use vera_executor::SharedModuleState;
use vera_indexer::BlockIndex;
use vera_jsonrpc::NodeState;

use super::{
    Accept, Authorization, Device, Switching, TermRecord, TermRefusal, TermSeat, WakeGate,
    control::{Asked, Command, View},
    device_id,
    probe::{Herald, Probe},
    wire::{Message, Status},
};
use crate::{
    ProposalHold,
    evidence_frames::{Pool, Reassembly, is_fragment},
};

/// Longest a handover waits for the blocks already proposed to finalize.
const SETTLE: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(100);
/// How often an open holder head or witness query is first retransmitted over
/// the unreliable term channel, backing off exponentially up to [`HEAD_QUERY_RETRY_MAX`].
const HEAD_QUERY_RETRY_INITIAL: Duration = Duration::from_millis(200);
const HEAD_QUERY_RETRY_MAX: Duration = Duration::from_secs(1);

/// What the consensus archive holds as finalized at a height. Execution may
/// not have reached it yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Archived {
    Nothing,
    /// The block, which execution is about to apply.
    Block,
    /// A finalization certificate whose block never arrived.
    Certificate,
}

/// Reads what the consensus archive holds at a height.
pub(crate) type Finalized =
    Arc<dyn Fn(u64) -> futures::future::BoxFuture<'static, Archived> + Send + Sync>;

/// Reads the identifier of the block finalized history holds at a height
/// above genesis: `None` when it holds none there, an error when the read fails.
pub(crate) type Blocks = Arc<dyn Fn(u64) -> anyhow::Result<Option<B256>> + Send + Sync>;

/// Reads the oldest height finalized history retains: 1 until it is pruned.
/// [`Blocks`] fails for a height below it.
pub(crate) type HistoryFloor = Arc<dyn Fn() -> anyhow::Result<u64> + Send + Sync>;

/// Hints to marshal that `peer` reports a finalized block at `height`.
pub(crate) type HintFinalized = Arc<dyn Fn(u64, PublicKey) + Send + Sync>;

/// What the term actor works with.
pub(crate) struct Parts<S, R> {
    pub seat: TermSeat,
    pub record: TermRecord,
    pub data_dir: PathBuf,
    pub switching: Option<Switching>,
    /// The account's other devices, by the list in state and the host's addresses.
    pub devices: crate::DeviceRoster,
    /// Whether this node follows the deployment instead of validating it.
    pub backup: bool,
    pub witness: vera_jsonrpc::HeadLookup,
    pub followed_holder: Option<PublicKey>,
    pub genesis_id: B256,
    pub blocks_per_epoch: NonZeroU64,
    pub hold: ProposalHold,
    pub index: Arc<BlockIndex>,
    pub finalized: Finalized,
    pub hint_finalized: HintFinalized,
    pub blocks: Blocks,
    pub history_floor: HistoryFloor,
    pub modules: SharedModuleState,
    #[cfg(feature = "post-quantum")]
    pub device_seed: Option<crate::TransportSeed>,
    #[cfg(feature = "post-quantum")]
    pub finality: Arc<crate::validator_transport::TransportFinality>,
    pub status: NodeState,
    pub cut_proofs: Option<vera_jsonrpc::VeraApiImpl>,
    pub network: (S, R),
    pub evidence: Pool,
    /// What a wake check dials the other devices with.
    pub probe: Option<Probe>,
    /// What an active device makes itself known to its backups with.
    pub herald: Option<Herald>,
    /// The check proposals pass; a contest makes the next one ask again.
    pub gate: WakeGate,
    /// Ends the node with a refusal.
    pub refused: tokio::sync::mpsc::UnboundedSender<TermRefusal>,
}

struct Actor<S, R> {
    context: Context,
    view: Arc<View>,
    record: TermRecord,
    data_dir: PathBuf,
    switching: Option<Switching>,
    devices: crate::DeviceRoster,
    backup: bool,
    followed_holder: Option<PublicKey>,
    #[cfg(feature = "post-quantum")]
    requested_cut: Option<TermChange>,
    head_query: Option<HeadQuery>,
    witness: vera_jsonrpc::HeadLookup,
    signing: Option<tokio::task::JoinHandle<(PublicKey, Message)>>,
    /// Last witness query that failed to clear hold-back, suppressed from
    /// re-triggering wake probes for the same `(peer, challenge)` while this
    /// holder still holds back.
    suppressed_witness: Option<(PublicKey, B256)>,
    genesis_id: B256,
    blocks_per_epoch: NonZeroU64,
    hold: ProposalHold,
    index: Arc<BlockIndex>,
    finalized: Finalized,
    hint_finalized: HintFinalized,
    blocks: Blocks,
    history_floor: HistoryFloor,
    modules: SharedModuleState,
    #[cfg(feature = "post-quantum")]
    device_seed: Option<crate::TransportSeed>,
    #[cfg(feature = "post-quantum")]
    finality: Arc<crate::validator_transport::TransportFinality>,
    status: NodeState,
    cut_proofs: Option<vera_jsonrpc::VeraApiImpl>,
    sender: S,
    receiver: R,
    evidence: Reassembly,
    probe: Option<Probe>,
    herald: Option<Herald>,
    /// This device's announcement of where it is reached, once made.
    announcement: Option<Message>,
    /// Where the attempts to reach a backup report the backup's standing.
    reached: tokio::sync::mpsc::UnboundedSender<announce::Reached>,
    /// The devices this one does not announce itself to: their blocks are
    /// not on its history. One that was ahead names the block it stood on.
    away: HashMap<PublicKey, Option<TermCut>>,
    /// When each peer last sent this device a message on the term channel.
    connected: HashMap<PublicKey, tokio::time::Instant>,
    /// The devices of the address book that have not answered this
    /// device's announcement.
    unreached: HashMap<PublicKey, announce::Unreached>,
    /// When the device whose announcement this backup took last started
    /// listening where it announced.
    announced: u64,
    gate: WakeGate,
    refused: tokio::sync::mpsc::UnboundedSender<TermRefusal>,
    /// Whether this device holds a proposal back while it asks the others.
    /// The background check of a device that proposes does not.
    asking: bool,
    /// The device this one answered while it held back, since its own check
    /// began, that the exchange lets go on, and what that device asked with.
    yielded: Option<(PublicKey, Status)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadReply {
    Ignore,
    Accept,
    TermMismatch,
}

struct HeadQuery {
    challenge: B256,
    term: u64,
    holder: PublicKey,
    witness: bool,
    retry_delay: Duration,
    retry: std::pin::Pin<Box<tokio::time::Sleep>>,
    reply: tokio::sync::oneshot::Sender<Result<super::control::HeadAnswer, TermRefusal>>,
}

impl HeadQuery {
    fn new(
        challenge: B256,
        term: u64,
        holder: PublicKey,
        witness: bool,
        reply: tokio::sync::oneshot::Sender<Result<super::control::HeadAnswer, TermRefusal>>,
    ) -> Self {
        Self {
            challenge,
            term,
            holder,
            witness,
            retry_delay: HEAD_QUERY_RETRY_INITIAL,
            retry: Box::pin(tokio::time::sleep(HEAD_QUERY_RETRY_INITIAL)),
            reply,
        }
    }

    const fn question(&self) -> Message {
        if self.witness {
            Message::WitnessQuery {
                challenge: self.challenge,
            }
        } else {
            Message::HolderHeadQuery {
                challenge: self.challenge,
            }
        }
    }

    fn schedule_next_retry(&mut self) {
        self.retry_delay = (self.retry_delay * 2).min(HEAD_QUERY_RETRY_MAX);
        self.retry
            .as_mut()
            .reset(tokio::time::Instant::now() + self.retry_delay);
    }

    fn classify(
        &self,
        peer: &PublicKey,
        challenge: B256,
        term: u64,
        current_term: u64,
    ) -> HeadReply {
        if self.holder != *peer || self.challenge != challenge {
            return HeadReply::Ignore;
        }
        if self.term == term && term == current_term {
            HeadReply::Accept
        } else {
            HeadReply::TermMismatch
        }
    }
}

/// Answer the host and the other devices until the node stops.
pub(crate) async fn run<S, R>(context: Context, parts: Parts<S, R>)
where
    S: Sender<Name = PublicKey>,
    R: Receiver<Name = PublicKey>,
{
    let TermSeat {
        mut commands, view, ..
    } = parts.seat;
    let (reached, mut reaching) = tokio::sync::mpsc::unbounded_channel();
    let evidence = parts.evidence.stream();
    let mut actor = Actor {
        context,
        view,
        record: parts.record,
        data_dir: parts.data_dir,
        switching: parts.switching,
        devices: parts.devices,
        backup: parts.backup,
        followed_holder: parts.followed_holder,
        #[cfg(feature = "post-quantum")]
        requested_cut: None,
        head_query: None,
        witness: parts.witness,
        signing: None,
        suppressed_witness: None,
        genesis_id: parts.genesis_id,
        blocks_per_epoch: parts.blocks_per_epoch,
        hold: parts.hold,
        index: parts.index,
        finalized: parts.finalized,
        hint_finalized: parts.hint_finalized,
        blocks: parts.blocks,
        history_floor: parts.history_floor,
        modules: parts.modules,
        #[cfg(feature = "post-quantum")]
        device_seed: parts.device_seed,
        #[cfg(feature = "post-quantum")]
        finality: parts.finality,
        status: parts.status,
        cut_proofs: parts.cut_proofs,
        sender: parts.network.0,
        receiver: parts.network.1,
        evidence,
        probe: parts.probe,
        herald: parts.herald,
        announcement: None,
        reached,
        away: HashMap::new(),
        connected: HashMap::new(),
        unreached: HashMap::new(),
        announced: 0,
        gate: parts.gate,
        refused: parts.refused,
        asking: false,
        yielded: None,
    };
    // An active device that stays awake asks again every freshness window:
    // another device may have been opened as the validator, or taken over,
    // while the two could not reach each other.
    let period = match (&actor.switching, &actor.probe, actor.backup) {
        (Some(switching), Some(_), false) => Some(switching.freshness),
        _ => None,
    };
    let mut recheck = period.map(|period| {
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval
    });
    // An active device tells its backups where it is reached: one that
    // dials an address this device no longer has does not find it.
    let mut announce = (actor.herald.is_some() && !actor.backup).then(|| {
        let first = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut interval = tokio::time::interval_at(first, announce::ANNOUNCE);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval
    });
    let mut expire = tokio::time::interval(Duration::from_secs(1));
    expire.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = expire.tick() => actor.evidence.expire(tokio::time::Instant::now()),
            signed = async { actor.signing.as_mut().unwrap().await }, if actor.signing.is_some() => {
                actor.signing = None;
                let Ok((peer, answer)) = signed else { continue };
                if let Message::HolderHead { challenge, term, ref head, .. } = answer {
                    if term == actor.view.guard.term()
                        && !actor.holds_back()
                        && !actor.hold.is_held()
                        && actor.view.demoted.borrow().is_none()
                        && actor.head() == *head
                    {
                        actor.suppressed_witness = None;
                        answer.send(&mut actor.sender, &peer);
                    } else if actor.holds_back() {
                        actor.suppressed_witness = Some((peer, challenge));
                    }
                }
            }
            retransmit = async {
                let query = actor.head_query.as_mut().unwrap();
                tokio::select! {
                    () = &mut query.retry => true,
                    () = query.reply.closed() => false,
                }
            }, if actor.head_query.is_some() => {
                if retransmit {
                    actor.retry_head_query();
                } else {
                    actor.reconcile_head_query();
                }
            }
            command = commands.recv() => match command {
                Some(command) => actor.handle(command).await,
                None => return,
            },
            message = actor.receiver.recv() => match message {
                Ok((peer, bytes)) => { actor.hear(peer, bytes, false); },
                Err(_) => return,
            },
            _ = async {
                match &mut recheck {
                    Some(interval) => interval.tick().await,
                    None => std::future::pending().await,
                }
            // A periodic probe can occupy the actor for the full answer
            // timeout. Deliver the pending proof before starting another.
            }, if actor.signing.is_none() => actor.recheck().await,
            _ = async {
                match &mut announce {
                    Some(interval) => interval.tick().await,
                    None => std::future::pending().await,
                }
            } => actor.make_known(),
            Some(reached) = reaching.recv() => actor.receive(reached),
        }
    }
}

impl<S, R> Actor<S, R>
where
    S: Sender<Name = PublicKey>,
    R: Receiver<Name = PublicKey>,
{
    async fn handle(&mut self, command: Command) {
        match command {
            Command::HandOver { successor, reply } => {
                let _ = reply.send(self.hand_over(successor).await);
            }
            Command::Resume { reply } => {
                let _ = reply.send(self.resume());
            }
            Command::Offer { reply } => {
                let _ = reply.send(self.offer().await);
            }
            Command::Accept {
                certificate,
                role,
                reply,
            } => {
                let _ = reply.send(self.accept(*certificate, role).await);
            }
            // A proposal consensus dropped no longer waits for this answer,
            // and asking for it would delay the next proposal's question.
            Command::Probe { reply } if reply.is_closed() => {}
            Command::Probe { reply } => {
                let _ = reply.send(self.probe(true).await);
            }
            Command::Required { change, reply } => {
                let _ = reply.send(self.required(&change));
            }
            Command::Approve { change, reply } => {
                let _ = reply.send(self.approve(&change));
            }
            #[cfg(feature = "post-quantum")]
            Command::ApproveHybrid {
                change,
                evidence,
                reply,
            } => {
                let _ = reply.send(self.approve_hybrid(&change, &evidence));
            }
            #[cfg(feature = "post-quantum")]
            Command::RpcRoute {
                address,
                challenge,
                request,
                reply,
            } => {
                let _ = reply.send(self.rpc_route(address, &challenge, request.as_deref()));
            }
            #[cfg(feature = "post-quantum")]
            Command::DiscoverHybridTerm {
                address,
                query,
                admission: _admission,
                reply,
            } => {
                if !reply.is_closed() {
                    let _ = reply.send(self.discover_hybrid_term(address, &query));
                }
            }
            #[cfg(feature = "post-quantum")]
            Command::RestoreRpcRoute {
                endpoint,
                address,
                reply,
            } => {
                let _ = reply.send(self.restore_rpc_route(&endpoint, address));
            }
            Command::HolderHead {
                challenge,
                witness,
                reply,
            } => {
                if reply.is_closed() {
                    return;
                }
                self.reconcile_head_query();
                let Some(holder) = self.followed_holder.clone() else {
                    let _ = reply.send(Err(TermRefusal::Holder));
                    return;
                };
                if self.head_query.is_some() {
                    let _ = reply.send(Err(TermRefusal::Transport(
                        "holder head query already in progress".into(),
                    )));
                    return;
                }
                let query =
                    HeadQuery::new(challenge, self.view.guard.term(), holder, witness, reply);
                query.question().send(&mut self.sender, &query.holder);
                self.head_query = Some(query);
            }
            Command::Devices { devices, reply } => {
                let _ = reply.send(self.keeps(&devices));
            }
        }
    }

    fn hear(&mut self, peer: PublicKey, frame: IoBuf, confirming: bool) -> Option<TermCut> {
        #[cfg(feature = "post-quantum")]
        let query = self
            .requested_cut
            .as_ref()
            .filter(|_| self.followed_holder.as_ref() == Some(&peer))
            .map(|change| Message::CutQuery { cut: change.cut });
        #[cfg(not(feature = "post-quantum"))]
        let query: Option<Message> = None;
        if (self.switching.is_none() && is_fragment(frame.as_ref()))
            || !(Message::accepts_fragment(frame.as_ref())
                || query
                    .as_ref()
                    .is_some_and(|request| request.accepts_reply(frame.as_ref())))
        {
            return None;
        }
        let preferred = confirming || self.followed_holder.as_ref() == Some(&peer);
        let bytes = self
            .evidence
            .receive(&peer, frame, preferred, tokio::time::Instant::now())?;
        if self.herald.is_some() {
            self.connected
                .insert(peer.clone(), tokio::time::Instant::now());
        }
        let message =
            Message::decode(bytes.as_ref()).or_else(|| query?.decode_reply(bytes.as_ref()));
        match message {
            Some(Message::Query(asking)) => {
                let answer = self.standing();
                Message::Status(answer.clone()).send(&mut self.sender, &peer);
                // The asker may hold a later term than this device: a device
                // replaced while it could not reach the others learns it here.
                if !self.backup
                    && let Some(certificate) = asking.certificate.clone()
                    && self.learn(certificate)
                {
                    return None;
                }
                if let Some(height) = handover_hint_height(
                    self.backup,
                    self.seen(),
                    self.record.change(),
                    answer.height,
                    asking.change(),
                    asking.height,
                    self.blocks_per_epoch,
                ) {
                    (self.hint_finalized)(height, peer.clone());
                }
                self.yield_to(peer, asking, &answer);
            }
            Some(Message::Status(status)) => {
                self.judge(&peer, &status);
                self.notice(&status);
                return Some(TermCut {
                    height: status.height,
                    block: status.block,
                });
            }
            Some(Message::WitnessQuery { challenge }) => {
                let suppressed = self.holds_back()
                    && self
                        .suppressed_witness
                        .as_ref()
                        .is_some_and(|(p, c)| *p == peer && *c == challenge);
                if !self.backup
                    && !self.asking
                    && self.signing.is_none()
                    && !self.hold.is_held()
                    && self.view.contested.borrow().is_none()
                    && self.view.demoted.borrow().is_none()
                    && !suppressed
                {
                    if !self.holds_back() {
                        self.suppressed_witness = None;
                    }
                    let term = self.view.guard.term();
                    let head = self.head();
                    let lookup = self.witness.clone();
                    self.signing = Some(tokio::spawn(async move {
                        let witness = lookup(head.height, challenge).await.ok();
                        (
                            peer,
                            Message::HolderHead {
                                challenge,
                                term,
                                head,
                                witness,
                            },
                        )
                    }));
                }
            }
            Some(Message::HolderHeadQuery { challenge })
                if !self.backup
                    && !self.holds_back()
                    && !self.hold.is_held()
                    && self.view.demoted.borrow().is_none() =>
            {
                let answer = Message::HolderHead {
                    challenge,
                    term: self.view.guard.term(),
                    head: self.head(),
                    witness: None,
                };
                answer.send(&mut self.sender, &peer);
            }
            Some(Message::HolderHead {
                challenge,
                term,
                head,
                witness,
            }) => {
                self.reconcile_head_query();
                let current_term = self.view.guard.term();
                match self
                    .head_query
                    .as_ref()
                    .map(|query| query.classify(&peer, challenge, term, current_term))
                {
                    Some(HeadReply::Accept) => {
                        if let Some(query) = self.head_query.take() {
                            let _ = query.reply.send(Ok((head, witness)));
                        }
                    }
                    Some(HeadReply::TermMismatch) => {
                        if let Some(query) = self.head_query.take() {
                            let _ = query.reply.send(Err(TermRefusal::Holder));
                        }
                    }
                    Some(HeadReply::Ignore) | None => {}
                }
            }
            // A partial answer would read as a fork to the asking device;
            // without an answer it records nothing.
            Some(Message::Ancestry { heights }) => match self.held_blocks(&heights) {
                Ok((floor, blocks)) => {
                    let blocks = Message::Blocks { floor, blocks };
                    blocks.send(&mut self.sender, &peer);
                }
                Err(error) => tracing::warn!(
                    height = error.height,
                    %error,
                    "ancestry request left unanswered"
                ),
            },
            Some(Message::CutQuery { cut }) => {
                if !self.backup
                    && self.record.change().is_some_and(|change| change.cut == cut)
                    && let Some(evidence) = self.record.cut_evidence.clone()
                {
                    Message::CutProof { evidence }.send(&mut self.sender, &peer);
                }
            }
            #[cfg(feature = "post-quantum")]
            Some(Message::CutProof { evidence }) => self.receive_cut(*evidence),
            #[cfg(not(feature = "post-quantum"))]
            Some(Message::CutProof { .. }) => {}
            Some(Message::Active(announcement)) => self.heed(peer, &announcement),
            Some(Message::HolderHeadQuery { .. } | Message::Blocks { .. }) | None => {}
        }
        None
    }

    /// Note that this device answered `peer`, which asked with `asking`, and
    /// that the exchange lets the asker go on.
    ///
    /// The asker decides from the same two statuses, so a device that holds
    /// back stops whenever an exchange it answered lets the asker go on, even
    /// if its own question, asked at other heights, would have let it go on.
    fn yield_to(&mut self, peer: PublicKey, asking: Status, answer: &Status) {
        let Some(switching) = &self.switching else {
            return;
        };
        let listed = self.devices.device(&peer).is_some();
        if self.backup || !answer.waiting || !listed || self.view.demoted.borrow().is_some() {
            return;
        }
        let this = device_id(&switching.device_key.public_key());
        if super::contest::yields(device_id(&peer), &asking, this, answer) {
            self.yielded = Some((peer, asking));
        }
    }

    /// Store a certificate of a later term held by another device, if it
    /// verifies, and stop proposing for good. Returns whether it did.
    fn learn(&mut self, authorization: Authorization) -> bool {
        let Ok(this) = self.this_device() else {
            return false;
        };
        let change = *authorization.change();
        // A device that follows stores the certificate before its guard is
        // raised, at its next start; storing it again would drop the shared
        // block `follow` recorded for the rewind.
        let stored = self.record.change().map_or(0, |held| held.term);
        if change.term <= self.seen().max(stored)
            || change.holder == this
            || self.verify_authorization(&authorization).is_err()
        {
            return false;
        }
        if let Err(error) = self.store(authorization.clone(), None) {
            tracing::error!(%error, "term certificate could not be stored");
            return false;
        }
        tracing::warn!(
            term = change.term,
            cut = change.cut.height,
            "another device holds a later term; this device stops proposing"
        );
        self.hold.hold();
        // Blocks this device proposed before the hold still finalize here.
        // They are void in the new term, and the rewind that follows drops
        // them; refusing them now would stop the node.
        self.view.guard.raise(change.term, u64::MAX);
        self.view.contested.send_replace(None);
        self.view.demoted.send_replace(Some(authorization));
        true
    }

    fn supersede_followed_holder(&mut self) {
        self.followed_holder = None;
        if let Some(query) = self.head_query.take() {
            let _ = query.reply.send(Err(TermRefusal::Holder));
        }
    }

    fn reconcile_head_query(&mut self) {
        let Some(query) = self.head_query.as_ref() else {
            return;
        };
        if query.reply.is_closed() {
            self.head_query = None;
            return;
        }
        if (self.followed_holder.as_ref() != Some(&query.holder)
            || self.view.guard.term() != query.term)
            && let Some(query) = self.head_query.take()
        {
            let _ = query.reply.send(Err(TermRefusal::Holder));
        }
    }

    fn retry_head_query(&mut self) {
        self.reconcile_head_query();
        let Some(query) = self.head_query.as_mut() else {
            return;
        };
        query.question().send(&mut self.sender, &query.holder);
        query.schedule_next_retry();
    }

    /// Ask the others again while this device proposes.
    ///
    /// A device whose newest block is outside the window asks before its
    /// next proposal instead. Asking here as well would hold that question
    /// back: a device that does not answer costs each check the whole
    /// answer timeout, which can exceed the window.
    async fn recheck(&mut self) {
        if self.hold.is_held() || self.view.demoted.borrow().is_some() || !self.gate.fresh() {
            return;
        }
        self.probe(false).await;
    }

    /// The newest finalized block this node serves.
    fn head(&self) -> TermCut {
        self.index.latest_block().map_or(
            TermCut {
                height: 0,
                block: self.genesis_id,
            },
            |block| TermCut {
                height: block.number,
                block: block.hash,
            },
        )
    }

    fn standing(&self) -> Status {
        let head = self.head();
        Status {
            height: head.height,
            block: head.block,
            certificate: self
                .record
                .certificate
                .as_ref()
                .map(Authorization::for_peer),
            // A backup answers under its own key and proposes nothing: its
            // answer must not read as a device that validates.
            waiting: self.backup || self.holds_back(),
        }
    }

    /// Whether this device proposes nothing for now: a proposal waits for
    /// the others' answers, another device answered, or its newest block is
    /// too old for it to propose before it has asked.
    fn holds_back(&self) -> bool {
        self.asking || self.view.contested.borrow().is_some() || !self.gate.fresh()
    }

    /// The newest term this node holds or has seen in a finalized block.
    fn seen(&self) -> u64 {
        let guard = &self.view.guard;
        guard.term().max(guard.tip().map_or(0, |(_, term)| term))
    }

    fn switching(&self) -> Result<&Switching, TermRefusal> {
        self.switching.as_ref().ok_or(TermRefusal::NotConfigured)
    }

    fn this_device(&self) -> Result<B256, TermRefusal> {
        Ok(device_id(&self.switching()?.device_key.public_key()))
    }

    /// Why this device may not act as the active device, if it may not:
    /// another device holds a later term, or this one announced a handover.
    fn displaced(&self, this: &B256) -> Option<TermRefusal> {
        let later = self.view.demoted.borrow().clone().or_else(|| {
            self.record
                .certificate
                .clone()
                .filter(|certificate| certificate.change().holder != *this)
        });
        if let Some(certificate) = later {
            return Some(certificate.superseded());
        }
        self.record
            .handed_over
            .map(|change| TermRefusal::HandedOver(Box::new(change)))
    }

    async fn hand_over(&mut self, successor: PublicKey) -> Result<TermChange, TermRefusal> {
        let this = self.this_device()?;
        let switching = self.switching()?;
        if self.backup {
            return Err(TermRefusal::Backup);
        }
        // A device that names itself renews its term: it settles a contest
        // in its favour, and needs no other device to confirm the cut.
        let renewal = successor == switching.device_key.public_key();
        if !renewal {
            self.admits_successor(&successor)?;
        }
        // A device that already gave the deployment up, or was replaced,
        // has no term to hand over, and a failure below must not let it propose.
        if let Some(refusal) = self.displaced(&this) {
            return Err(refusal);
        }
        let wait = switching.answer_timeout;
        let held = self.hold.is_held();
        let change = self.announce(successor, wait, renewal).await;
        if change.is_err() && !held && self.displaced(&this).is_none() {
            self.hold.release();
        }
        change
    }

    async fn announce(
        &mut self,
        successor: PublicKey,
        wait: Duration,
        renewal: bool,
    ) -> Result<TermChange, TermRefusal> {
        if !self.hold.settle(SETTLE).await {
            return Err(TermRefusal::Unsettled);
        }
        let cut = self.head();
        if !renewal {
            let current = self.confirmed(&successor, &cut, wait).await;
            // Confirmation also processes incoming term changes.
            if let Some(refusal) = self.displaced(&self.this_device()?) {
                return Err(refusal);
            }
            if !current {
                return Err(TermRefusal::SuccessorNotCurrent { height: cut.height });
            }
        }
        let change =
            self.record
                .next_change(self.genesis_id, self.seen(), device_id(&successor), cut)?;
        let mut record = self.record.clone();
        record.handed_over = Some(change);
        record.store(&self.data_dir)?;
        #[cfg(feature = "fault-injection")]
        crate::crash::point(&self.data_dir, "handover-announced");
        self.record = record;
        Ok(change)
    }

    /// Whether `device` reports `cut` as its newest block before `wait` runs out.
    async fn confirmed(&mut self, device: &PublicKey, cut: &TermCut, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            Message::Query(self.standing()).send(&mut self.sender, device);
            let next_query = (tokio::time::Instant::now() + POLL).min(deadline);
            loop {
                let now = tokio::time::Instant::now();
                if now >= next_query {
                    break;
                }
                match tokio::time::timeout(next_query - now, self.receiver.recv()).await {
                    Ok(Ok((peer, bytes))) => {
                        let successor = &peer == device;
                        let reported = self.hear(peer, bytes, successor);
                        if successor && reported.as_ref() == Some(cut) {
                            return true;
                        }
                    }
                    Ok(Err(_)) => return false,
                    Err(_) => break,
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
        }
    }

    fn resume(&mut self) -> Result<(), TermRefusal> {
        let this = self.this_device()?;
        if self.backup {
            return Err(TermRefusal::Backup);
        }
        if let Some(refusal) = self.displaced(&this)
            && !matches!(refusal, TermRefusal::HandedOver(_))
        {
            return Err(refusal);
        }
        let mut record = self.record.clone();
        record.handed_over = None;
        record.store(&self.data_dir)?;
        self.record = record;
        self.hold.release();
        Ok(())
    }

    async fn offer(&self) -> Result<TermChange, TermRefusal> {
        let holder = self.this_device()?;
        if !self.backup {
            return Err(TermRefusal::Active);
        }
        let cut = self.executed(self.switching()?.answer_timeout).await?;
        self.record
            .next_change(self.genesis_id, self.seen(), holder, cut)
    }

    /// The newest block, once execution has reached every finalized block
    /// the consensus archive holds. A cut chosen below such a block would
    /// void a block this device is about to apply.
    ///
    /// A certificate stored without its block is waited for: the block is
    /// fetched from the device that built it. When that device is away the
    /// block never comes, and the cut stays below it: the term voids it, and
    /// the start under the term removes its certificate.
    async fn executed(&self, wait: Duration) -> Result<TermCut, TermRefusal> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let head = self.head();
            let above = (self.finalized)(head.height + 1).await;
            let expired = tokio::time::Instant::now() >= deadline;
            match above {
                Archived::Nothing => return Ok(head),
                Archived::Certificate if expired => return Ok(head),
                Archived::Block if expired => {
                    return Err(TermRefusal::NotAtCut {
                        head: head.height + 1,
                        cut: head.height,
                    });
                }
                Archived::Certificate | Archived::Block => tokio::time::sleep(POLL).await,
            }
        }
    }

    async fn accept(
        &mut self,
        certificate: Authorization,
        role: Accept,
    ) -> Result<(), TermRefusal> {
        // A host may follow using the account certificate it was notified
        // about. Keep the transport proof already learned for that certificate.
        #[cfg(feature = "post-quantum")]
        let certificate = match (&certificate, &self.record.certificate) {
            (Authorization::Classical(bare), Some(Authorization::Account(held)))
                if bare == &held.certificate =>
            {
                Authorization::Account(held.clone())
            }
            _ => certificate,
        };
        let this = self.this_device()?;
        let wait = self.switching()?.answer_timeout;
        let change = *certificate.change();
        match role {
            Accept::TakeOver => {
                let renewal = self.record.handed_over == Some(change);
                if !self.backup && !renewal {
                    return Err(TermRefusal::Active);
                }
                if change.holder != this {
                    return Err(TermRefusal::Holder);
                }
                let held = self.seen();
                if change.term <= held {
                    return Err(TermRefusal::Stale {
                        offered: change.term,
                        held,
                    });
                }
                // A device that approved another change for this term, or one
                // for a later term, does not become the holder under this one.
                if let Some(refusal) = self.record.contradicts(&change) {
                    return Err(refusal);
                }
                self.reach(&change.cut, wait).await?;
                // The policy is read at the cut: a block on the way to it may have rotated the operators.
                self.verify_authorization(&certificate)?;
                #[cfg(feature = "post-quantum")]
                if let Some(seed) = self.device_seed.as_ref() {
                    let holder = certificate
                        .verified_holder_transport(&self.genesis_id, self.finality.as_ref())?
                        .ok_or_else(|| {
                            TermRefusal::Policy(
                                "takeover with an enrolled transport key requires a certified holder proof".into(),
                            )
                        })?;
                    if holder.public_key != seed.public_key() {
                        return Err(TermRefusal::Policy(
                            "local transport key differs from the certified successor key".into(),
                        ));
                    }
                }
                let mut record = self.record.clone();
                // Retain the change even if seating later abandons this takeover.
                record.vote_recorded &= record.approved == Some(change);
                record.approved = Some(change);
                record.pending_evidence = match (&self.cut_proofs, certificate.classical()) {
                    (Some(api), Some(_)) => Some(Box::new(
                        api.capture_term_evidence(change.cut)
                            .await
                            .map_err(|error| TermRefusal::Policy(error.to_string()))?,
                    )),
                    _ => None,
                };
                record.taking_over = Some(certificate);
                record.hybrid_term = record.hybrid_term();
                record.store(&self.data_dir)?;
                #[cfg(feature = "fault-injection")]
                crate::crash::point(&self.data_dir, "takeover-accepted");
                self.record = record;
                self.supersede_followed_holder();
                Ok(())
            }
            Accept::Follow => {
                // A wake check or another device's question may have stored it already.
                if self.record.certificate.as_ref() != Some(&certificate) {
                    self.verify_authorization(&certificate)?;
                    if change.holder == this {
                        return Err(TermRefusal::Holder);
                    }
                    // A term this device already holds a certificate of, or one
                    // below a block it has seen, is not news. A backup may be
                    // given the certificate of the term its newest blocks are in.
                    let stored = self.record.change().map_or(0, |held| held.term);
                    let seen = self.seen();
                    let refresh = certificate.replaces_route_of(self.record.certificate.as_ref());
                    if refresh && change.term >= seen {
                        let mut record = self.record.clone();
                        record.certificate = Some(certificate.clone());
                        record.store(&self.data_dir)?;
                        self.record = record;
                        certificate.publish_term_certificate(&self.status);
                        *self.view.certificate.write() = Some(certificate);
                        // An already-following backup needs only the route;
                        // a demoted holder still needs the rewind point.
                        return if self.backup {
                            Ok(())
                        } else {
                            self.locate(&change).await
                        };
                    }
                    if change.term <= stored || change.term < seen {
                        return Err(TermRefusal::Stale {
                            offered: change.term,
                            held: stored.max(seen),
                        });
                    }
                    self.hold.hold();
                    self.store(certificate, None)?;
                }
                if self.missing_cut().is_some()
                    && let Some(evidence) = self.follow_evidence(&change).await
                {
                    self.keep_cut(evidence)?;
                }
                self.locate(&change).await
            }
        }
    }

    /// Wait until this node's newest block is `cut`. The final block of a
    /// handover may still be on its way, and so may the block of a
    /// certificate stored above the cut. A certificate whose block has not
    /// come when the wait ends is void in the term.
    async fn reach(&self, cut: &TermCut, wait: Duration) -> Result<(), TermRefusal> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let head = self.head();
            let above = (self.finalized)(cut.height + 1).await;
            let expired = tokio::time::Instant::now() >= deadline;
            if head == *cut
                && (above == Archived::Nothing || (above == Archived::Certificate && expired))
            {
                return Ok(());
            }
            let waiting = head.height < cut.height || above == Archived::Certificate;
            if !waiting || expired {
                return Err(TermRefusal::NotAtCut {
                    head: head
                        .height
                        .max(cut.height + u64::from(above == Archived::Block)),
                    cut: cut.height,
                });
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Keep a verified certificate of another device's term. The node
    /// refuses the blocks it voids from its next start on.
    fn verify_authorization(&self, authorization: &Authorization) -> Result<(), TermRefusal> {
        self.record.check_cut(authorization.change())?;
        match authorization {
            Authorization::Classical(certificate) => {
                #[cfg(feature = "post-quantum")]
                super::verify::require_holder_proof(&self.modules, &certificate.change.holder)?;
                self.verify(certificate)
            }
            #[cfg(feature = "post-quantum")]
            Authorization::Account(account) => {
                super::wire::check_transport_size(authorization)?;
                self.verify(&account.certificate)?;
                authorization.verify_recovered(&self.genesis_id, self.finality.as_ref())
            }
            #[cfg(feature = "post-quantum")]
            Authorization::Hybrid(hybrid) => {
                super::wire::check_transport_size(authorization)?;
                authorization.verify_recovered(&self.genesis_id, self.finality.as_ref())?;
                self.verify_hybrid_devices(&hybrid.certificate)
            }
        }
    }

    fn store(
        &mut self,
        certificate: Authorization,
        evidence: Option<Box<vera_permission::TermEvidence>>,
    ) -> Result<(), TermRefusal> {
        let mut record = self.record.under(certificate.clone());
        record.cut_evidence = evidence;
        record.store(&self.data_dir)?;
        self.record = record;
        *self.view.certificate.write() = Some(certificate.clone());
        certificate.publish_term_certificate(&self.status);
        self.status.set_term_history(self.record.history_window());
        if let Some(evidence) = self.record.cut_evidence.as_deref() {
            self.status.set_term_evidence(evidence.clone());
        }
        self.supersede_followed_holder();
        Ok(())
    }

    /// Ask every other device where it stands.
    ///
    /// Only a device that runs as the validator answers, so any answer means
    /// this device must not propose, with three exceptions: a device in a
    /// lower term than the one this device holds was replaced, and learns of
    /// it from the question; a device that holds the certificate of this
    /// device's term was replaced by it; and a device that holds its
    /// proposals back stops neither a device that proposes nor, of two that
    /// hold back, the one with more finalized blocks, or with as many and the
    /// lower key. A device this one answered meanwhile, whose exchange lets
    /// it go on, stops this one as well, so the two exchanges cannot let both
    /// go on. `held` says whether a proposal waits for the answer. A
    /// certificate of a later term that verifies and is stored replaces this
    /// device for good; anything else is reported to the host and asked again
    /// at the next proposal.
    async fn probe(&mut self, held: bool) -> Asked {
        let answer = self.ask_devices(held).await;
        self.gate.apply_probe(held, answer);
        answer
    }

    async fn ask_devices(&mut self, held: bool) -> Asked {
        let (Some(switching), Some(probe), false) = (&self.switching, &self.probe, self.backup)
        else {
            return Asked::Clear;
        };
        let this = device_id(&switching.device_key.public_key());
        let devices = self.devices.devices();
        if devices.is_empty() {
            self.view.contested.send_replace(None);
            return Asked::Clear;
        }
        let probe = match probe.prepare().await {
            Ok(probe) => probe,
            Err(error) => {
                tracing::warn!(%error, "cannot authenticate term probes");
                return Asked::Contested;
            }
        };
        self.asking = held;
        self.yielded = None;
        let asking = self.standing();
        let question = Message::Query(asking.clone());
        let context = self.context.child("term_probes");
        let asked = futures::future::join_all(devices.into_iter().map(|device| {
            let (probe, question) = (probe.clone(), question.clone());
            let context = context.child("term_probe");
            async move {
                let answer = probe
                    .exchange(context, &device, &question, |message| match message {
                        Message::Status(status) => Some(status),
                        _ => None,
                    })
                    .await;
                answer.map(|status| (device.key, status))
            }
        }));
        let mut asked = std::pin::pin!(asked);
        // A device asking this one at the same time is answered meanwhile.
        let answers = loop {
            tokio::select! {
                answers = &mut asked => break answers,
                message = self.receiver.recv() => match message {
                    Ok((peer, bytes)) => { self.hear(peer, bytes, false); },
                    Err(_) => break asked.await,
                },
            }
        };
        self.asking = false;
        if self.view.demoted.borrow().is_some() {
            return Asked::Replaced;
        }
        let answers: Vec<_> = answers.into_iter().flatten().collect();
        let seen = self.seen();
        let later = answers
            .iter()
            .filter_map(|(_, status)| status.certificate.clone())
            .filter(|authorization| {
                let change = authorization.change();
                change.term > seen
                    && change.holder != this
                    && self
                        .verify_authorization(authorization)
                        .inspect_err(|error| {
                            tracing::debug!(
                                term = change.term,
                                cut = change.cut.height,
                                %error,
                                "rejected a peer's later term authorization",
                            );
                        })
                        .is_ok()
            })
            .max_by_key(|authorization| authorization.change().term);
        if let Some(certificate) = later
            && self.learn(certificate)
        {
            return Asked::Replaced;
        }
        let contest = answers
            .into_iter()
            .find(|(device, status)| {
                super::contest::stops(this, &asking, device_id(device), status)
            })
            .or_else(|| self.yielded.take());
        let Some((device, status)) = contest else {
            if !probe.is_current() {
                return Asked::Contested;
            }
            self.view.contested.send_replace(None);
            return Asked::Clear;
        };
        tracing::warn!(%device, height = status.height, "another device validates this deployment");
        self.view.contested.send_replace(Some(crate::Contest {
            device,
            height: status.height,
            block: status.block,
            certificate: status.certificate,
        }));
        Asked::Contested
    }
}

/// The finalized height a backup should hint to marshal when a peer in the same
/// term queries from a higher height, capped at the end of the backup's next
/// verifiable epoch.
pub(crate) fn handover_hint_height(
    backup: bool,
    local_term: u64,
    local_certificate: Option<&TermChange>,
    local_height: u64,
    asking_certificate: Option<&TermChange>,
    asking_height: u64,
    blocks_per_epoch: NonZeroU64,
) -> Option<u64> {
    if !backup || asking_height <= local_height {
        return None;
    }
    let asking_term = asking_certificate.map_or(0, |change| change.term);
    if asking_term != local_term {
        return None;
    }
    if let (Some(local), Some(asking)) = (local_certificate, asking_certificate)
        && local != asking
    {
        return None;
    }
    let next_height = local_height.saturating_add(1);
    let epoch_len = blocks_per_epoch.get();
    let epoch_last = (next_height / epoch_len)
        .saturating_add(1)
        .saturating_mul(epoch_len)
        .saturating_sub(1);
    Some(asking_height.min(epoch_last))
}

#[cfg(test)]
#[path = "actor/head_query_tests.rs"]
mod head_query_tests;

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use alloy_primitives::B256;
    use commonware_cryptography::{Signer as _, ed25519};
    use vera_domain::{TermChange, TermCut};

    use super::{HeadQuery, HeadReply, handover_hint_height};

    fn change(term: u64, holder_byte: u8, cut: u64) -> TermChange {
        TermChange {
            genesis_id: B256::repeat_byte(1),
            term,
            holder: B256::repeat_byte(holder_byte),
            cut: TermCut {
                height: cut,
                block: B256::repeat_byte(2),
            },
        }
    }

    #[test]
    fn backup_hints_asking_height_in_the_same_term() {
        let epoch = NonZeroU64::new(60_480).unwrap();
        assert_eq!(
            handover_hint_height(true, 0, None, 20, None, 21, epoch),
            Some(21)
        );
        let term1 = change(1, 7, 10);
        assert_eq!(
            handover_hint_height(true, 1, Some(&term1), 20, Some(&term1), 21, epoch),
            Some(21)
        );
        // A backup synced directly into term 1 without storing the certificate
        // still follows term 1 and hints the asking height.
        assert_eq!(
            handover_hint_height(true, 1, None, 20, Some(&term1), 21, epoch),
            Some(21)
        );
    }

    #[test]
    fn hint_is_suppressed_for_active_devices_current_backups_and_mismatched_terms() {
        let epoch = NonZeroU64::new(60_480).unwrap();
        let term1 = change(1, 7, 10);
        let other_term1 = change(1, 8, 10);
        assert_eq!(
            handover_hint_height(false, 0, None, 20, None, 21, epoch),
            None
        );
        assert_eq!(
            handover_hint_height(true, 0, None, 21, None, 21, epoch),
            None
        );
        assert_eq!(
            handover_hint_height(true, 0, None, 22, None, 21, epoch),
            None
        );
        assert_eq!(
            handover_hint_height(true, 0, None, 20, Some(&term1), 21, epoch),
            None
        );
        assert_eq!(
            handover_hint_height(true, 1, Some(&term1), 20, None, 21, epoch),
            None
        );
        assert_eq!(
            handover_hint_height(true, 1, Some(&term1), 20, Some(&other_term1), 21, epoch),
            None
        );
    }

    #[test]
    fn hint_caps_at_the_next_verifiable_epoch_boundary() {
        let epoch = NonZeroU64::new(20).unwrap();
        // Backup at 18 only has epoch 0's scheme (heights 0..=19); fetch 19 first.
        assert_eq!(
            handover_hint_height(true, 0, None, 18, None, 21, epoch),
            Some(19)
        );
        // Once block 19 is applied, epoch 1's scheme (heights 20..=39) is verifiable.
        assert_eq!(
            handover_hint_height(true, 0, None, 19, None, 21, epoch),
            Some(21)
        );
        assert_eq!(
            handover_hint_height(true, 0, None, 20, None, 21, epoch),
            Some(21)
        );
    }

    #[tokio::test]
    async fn a_holder_head_reply_must_match_the_live_query_and_term() {
        let challenge = B256::repeat_byte(7);
        let holder = ed25519::PrivateKey::from_seed(1).public_key();
        let other = ed25519::PrivateKey::from_seed(2).public_key();
        let (reply, _answer) = tokio::sync::oneshot::channel();
        let query = HeadQuery::new(challenge, 3, holder.clone(), false, reply);
        assert_eq!(query.classify(&holder, challenge, 3, 3), HeadReply::Accept);
        assert_eq!(query.classify(&other, challenge, 3, 3), HeadReply::Ignore);
        assert_eq!(
            query.classify(&holder, B256::repeat_byte(6), 3, 3),
            HeadReply::Ignore
        );
        assert_eq!(
            query.classify(&holder, challenge, 2, 3),
            HeadReply::TermMismatch
        );
        assert_eq!(
            query.classify(&holder, challenge, 3, 4),
            HeadReply::TermMismatch
        );
    }
}
