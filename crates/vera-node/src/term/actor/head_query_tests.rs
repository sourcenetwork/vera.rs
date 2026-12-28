use std::{
    num::{NonZeroU64, NonZeroUsize},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use alloy_primitives::{B256, Bytes};
use commonware_actor::{Feedback, Unreliable};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_p2p::{CheckedSender, LimitedSender, Receiver, Recipients};
use commonware_runtime::{IoBuf, IoBufs, Runner as _, Supervisor as _, tokio as cw_tokio};
use tokio::sync::{mpsc, oneshot, watch};
use vera_domain::{PublicKey, TermCertificate, TermChange, TermCut};
use vera_executor::SharedModuleState;
use vera_indexer::BlockIndex;
use vera_jsonrpc::NodeState;
use vera_modules::{
    ModuleState,
    kv_store::InMemoryKvStore,
    vera::{
        VeraModule,
        administration::{AdministrationState, OperatorPolicy, STATE_KEY},
        devices::{DeviceRecord, device_key},
    },
};

use super::{
    super::control::{Asked, HeadAnswer, TermControl, TermSeat},
    super::wire::{Message, Status},
    Accept, Archived, Authorization, Command, Parts, Switching, TermRecord, TermRefusal, WakeGate,
    device_id, run,
};
use crate::{Contest, DeviceKey, DeviceRoster, ProposalHold, evidence_frames::Pool};

const WAIT: Duration = Duration::from_secs(3);

fn key(seed: u64) -> PublicKey {
    ed25519::PrivateKey::from_seed(seed).public_key()
}

struct LinkState {
    fail_checks: AtomicUsize,
    drop_next: AtomicUsize,
    sent: watch::Sender<usize>,
    received: watch::Sender<usize>,
}

impl LinkState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            fail_checks: AtomicUsize::new(0),
            drop_next: AtomicUsize::new(0),
            sent: watch::channel(0).0,
            received: watch::channel(0).0,
        })
    }

    fn set_fail_checks(&self, count: usize) {
        self.fail_checks.store(count, Ordering::SeqCst);
    }

    fn set_drops(&self, count: usize) {
        self.drop_next.store(count, Ordering::SeqCst);
    }

    fn sent_count(&self) -> usize {
        *self.sent.borrow()
    }

    fn received_count(&self) -> usize {
        *self.received.borrow()
    }

    async fn wait_sent(&self, at_least: usize) {
        let mut rx = self.sent.subscribe();
        tokio::time::timeout(WAIT, rx.wait_for(|&n| n >= at_least))
            .await
            .expect("expected wire send before timeout")
            .unwrap();
    }

    async fn wait_received(&self, at_least: usize) {
        let mut rx = self.received.subscribe();
        tokio::time::timeout(WAIT, rx.wait_for(|&n| n >= at_least))
            .await
            .expect("expected wire receive before timeout")
            .unwrap();
    }
}

#[derive(Clone)]
struct ChannelSender {
    from: PublicKey,
    target: PublicKey,
    tx: mpsc::UnboundedSender<(PublicKey, IoBuf)>,
    state: Arc<LinkState>,
}

struct CheckedChannelSender {
    sender: ChannelSender,
    recipient: PublicKey,
}

impl LimitedSender for ChannelSender {
    type Name = PublicKey;
    type Checked<'a> = CheckedChannelSender;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        if self
            .state
            .fail_checks
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(SystemTime::UNIX_EPOCH);
        }
        let recipient = match recipients {
            Recipients::One(peer) if peer == self.target => peer,
            _ => return Err(SystemTime::UNIX_EPOCH),
        };
        Ok(CheckedChannelSender {
            sender: self.clone(),
            recipient,
        })
    }
}

impl CheckedSender for CheckedChannelSender {
    type Name = PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
        vec![self.recipient.clone()]
    }

    fn send(self, message: impl Into<IoBufs> + Send, _priority: bool) -> Unreliable<Feedback> {
        self.sender.state.sent.send_modify(|n| *n += 1);
        let dropped = self
            .sender
            .state
            .drop_next
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if !dropped {
            let _ = self
                .sender
                .tx
                .send((self.sender.from.clone(), message.into().coalesce()));
        }
        Unreliable::new(Feedback::Ok)
    }
}

#[derive(Debug)]
struct ChannelReceiver {
    rx: mpsc::UnboundedReceiver<(PublicKey, IoBuf)>,
    received: watch::Sender<usize>,
}

impl Receiver for ChannelReceiver {
    type Error = std::io::Error;
    type Name = PublicKey;

    async fn recv(&mut self) -> Result<(Self::Name, IoBuf), Self::Error> {
        let frame =
            self.rx.recv().await.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "channel closed")
            })?;
        self.received.send_modify(|n| *n += 1);
        Ok(frame)
    }

    fn capacity(&self) -> NonZeroUsize {
        NonZeroUsize::new(64).unwrap()
    }
}

fn pipe(
    from: PublicKey,
    to: PublicKey,
) -> (
    ChannelSender,
    ChannelReceiver,
    mpsc::UnboundedSender<(PublicKey, IoBuf)>,
    Arc<LinkState>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let state = LinkState::new();
    (
        ChannelSender {
            from,
            target: to,
            tx: tx.clone(),
            state: state.clone(),
        },
        ChannelReceiver {
            rx,
            received: state.received.clone(),
        },
        tx,
        state,
    )
}

#[cfg(feature = "post-quantum")]
fn test_finality() -> Arc<crate::validator_transport::TransportFinality> {
    use commonware_cryptography::bls12381::primitives::variant::{MinSig, Variant};
    use commonware_math::algebra::CryptoGroup as _;

    Arc::new(crate::validator_transport::TransportFinality {
        committee: None,
        historical: <MinSig as Variant>::Public::generator(),
    })
}

fn base_parts(
    seat: TermSeat,
    backup: bool,
    followed_holder: Option<PublicKey>,
    genesis_id: B256,
    network: (ChannelSender, ChannelReceiver),
) -> Parts<ChannelSender, ChannelReceiver> {
    let (refused, _refused_rx) = mpsc::unbounded_channel();
    Parts {
        seat,
        record: TermRecord::default(),
        data_dir: std::env::temp_dir(),
        switching: None,
        devices: DeviceRoster::default(),
        backup,
        witness: Arc::new(|height, _| {
            Box::pin(async move { Err(vera_jsonrpc::RpcError::FinalityPending(height)) })
        }),
        followed_holder,
        genesis_id,
        blocks_per_epoch: NonZeroU64::new(60_480).unwrap(),
        hold: ProposalHold::default(),
        index: Arc::new(BlockIndex::new()),
        finalized: Arc::new(|_| Box::pin(async { Archived::Nothing })),
        hint_finalized: Arc::new(|_, _| {}),
        blocks: Arc::new(|_| Ok(None)),
        history_floor: Arc::new(|| Ok(1)),
        modules: SharedModuleState::default(),
        #[cfg(feature = "post-quantum")]
        device_seed: None,
        #[cfg(feature = "post-quantum")]
        finality: test_finality(),
        status: NodeState::new(7, 0, 1),
        cut_proofs: None,
        network,
        evidence: Pool::new(super::super::wire::MAX_BYTES, 2),
        probe: None,
        herald: None,
        gate: WakeGate::default(),
        refused,
    }
}

fn ask_holder_head(
    commands: &mpsc::UnboundedSender<Command>,
    challenge: B256,
    witness: bool,
) -> oneshot::Receiver<Result<HeadAnswer, TermRefusal>> {
    let (reply, rx) = oneshot::channel();
    commands
        .send(Command::HolderHead {
            challenge,
            witness,
            reply,
        })
        .unwrap();
    rx
}

/// FIFO happens-before barrier: sends a `Message::Query` to the peer and waits
/// for its `Message::Status` reply, asserting no `HolderHead` was emitted before it.
async fn assert_no_head_reply_before_status(
    peer_in: &mpsc::UnboundedSender<(PublicKey, IoBuf)>,
    from: &PublicKey,
    peer_out: &mut ChannelReceiver,
) {
    let ping = Message::Query(Status {
        height: 0,
        block: B256::ZERO,
        certificate: None,
        waiting: true,
    });
    peer_in
        .send((from.clone(), IoBuf::from(ping.encode())))
        .unwrap();
    let (_, raw) = tokio::time::timeout(WAIT, peer_out.recv())
        .await
        .expect("expected Status barrier reply")
        .unwrap();
    assert!(
        matches!(Message::decode(raw.as_ref()), Some(Message::Status(_))),
        "unexpected non-Status frame before barrier"
    );
}

fn certify_for_test(change: TermChange) -> (TermCertificate, SharedModuleState) {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    let operator = vera_client::Secp256k1SigningKey::from_bytes((&secret).into()).unwrap();
    let approval = vera_client::term::approve_term(&change, 0, &operator).unwrap();
    let cert = TermCertificate::by_operators(change, vec![approval]);

    let admin = AdministrationState {
        policy: OperatorPolicy {
            threshold: 1,
            keys: vec!["0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into()],
        },
        sequence: 0,
        membership_policy: None,
    };
    let record = DeviceRecord {
        admission: 1,
        admitted: 0,
        removed: None,
    };
    let store = InMemoryKvStore::from_pairs(vec![
        (STATE_KEY.to_vec(), borsh::to_vec(&admin).unwrap()),
        (
            device_key(&change.holder.0),
            borsh::to_vec(&record).unwrap(),
        ),
    ]);
    let modules = SharedModuleState::default();
    *modules.write().unwrap() = ModuleState {
        vera: VeraModule::from_store(store),
        ..ModuleState::default()
    };
    (cert, modules)
}

#[test]
fn holder_head_query_recovers_after_hold_back_backpressure_and_loss() {
    cw_tokio::Runner::default().start(|context| async move {
        let holder_key = key(1);
        let backup_key = key(2);
        let genesis = B256::repeat_byte(9);
        let expected = TermCut {
            height: 0,
            block: genesis,
        };

        let (b2h_tx, b2h_rx, _b2h_in, b2h_state) = pipe(backup_key.clone(), holder_key.clone());
        let (h2b_tx, h2b_rx, _h2b_in, h2b_state) = pipe(holder_key.clone(), backup_key.clone());

        let (backup_control, backup_seat) = TermControl::new();
        let (_holder_control, holder_seat) = TermControl::new();
        let holder_gate = WakeGate::new(Duration::from_secs(30), holder_seat.sender.clone());

        let backup_task = tokio::spawn(run(
            context.child("backup"),
            base_parts(
                backup_seat,
                true,
                Some(holder_key.clone()),
                genesis,
                (b2h_tx, h2b_rx),
            ),
        ));
        let mut holder = base_parts(holder_seat, false, None, genesis, (h2b_tx, b2h_rx));
        holder.gate = holder_gate.clone();
        let holder_task = tokio::spawn(run(context.child("holder"), holder));

        // 1. Holder holds back (stale gate) + initial local backpressure (`send == false`):
        // query stays armed, holder drops frames while holding back, retry succeeds once clear.
        b2h_state.set_fail_checks(1);
        let head = {
            let mut query = std::pin::pin!(backup_control.holder_head());
            assert!(futures::poll!(&mut query).is_pending());
            // Wait for the retry after backpressure to actually be received by the holder.
            b2h_state.wait_received(1).await;
            assert_eq!(h2b_state.sent_count(), 0);
            holder_gate.apply_probe(true, Asked::Clear);
            tokio::time::timeout(WAIT, query)
                .await
                .expect("retry must recover after backpressure and hold-back")
                .expect("holder head query should succeed")
        };
        assert_eq!(head, expected);

        // 2. Dropped request frame on TERM_CHANNEL recovers via retry.
        b2h_state.set_drops(1);
        let head = tokio::time::timeout(WAIT, backup_control.holder_head())
            .await
            .expect("retry must recover from dropped request")
            .unwrap();
        assert_eq!(head, expected);

        // 3. Dropped reply frame on TERM_CHANNEL recovers via retry.
        h2b_state.set_drops(1);
        let head = tokio::time::timeout(WAIT, backup_control.holder_head())
            .await
            .expect("retry must recover from dropped reply")
            .unwrap();
        assert_eq!(head, expected);

        backup_task.abort();
        holder_task.abort();
    });
}

#[test]
fn holder_drops_plain_head_query_while_held_demoted_or_holding_back() {
    cw_tokio::Runner::default().start(|context| async move {
        let holder_key = key(5);
        let backup_key = key(6);
        let genesis = B256::repeat_byte(3);

        let (_b2h_tx, b2h_rx, holder_in, _b2h_state) = pipe(backup_key.clone(), holder_key.clone());
        let (h2b_tx, mut holder_out, _h2b_in, _h2b_state) =
            pipe(holder_key.clone(), backup_key.clone());

        let (_holder_control, holder_seat) = TermControl::new();
        let holder_view = holder_seat.view.clone();
        let holder_hold = ProposalHold::default();
        let mut holder = base_parts(holder_seat, false, None, genesis, (h2b_tx, b2h_rx));
        holder.hold = holder_hold.clone();
        let holder_task = tokio::spawn(run(context, holder));

        let send_query = |byte| {
            let msg = Message::HolderHeadQuery {
                challenge: B256::repeat_byte(byte),
            };
            holder_in
                .send((backup_key.clone(), IoBuf::from(msg.encode())))
                .unwrap();
        };

        // 1. Handover hold suppresses plain HolderHeadQuery.
        holder_hold.hold();
        send_query(1);
        assert_no_head_reply_before_status(&holder_in, &backup_key, &mut holder_out).await;
        holder_hold.release();

        // 2. Demotion suppresses plain HolderHeadQuery.
        let (cert, _) = certify_for_test(TermChange {
            genesis_id: genesis,
            term: 1,
            holder: device_id(&backup_key),
            cut: TermCut {
                height: 0,
                block: genesis,
            },
        });
        holder_view
            .demoted
            .send_replace(Some(Authorization::Classical(cert)));
        send_query(2);
        assert_no_head_reply_before_status(&holder_in, &backup_key, &mut holder_out).await;
        holder_view.demoted.send_replace(None);

        // 3. Contest (`holds_back()`) suppresses plain HolderHeadQuery.
        holder_view.contested.send_replace(Some(Contest {
            device: backup_key.clone(),
            height: 0,
            block: genesis,
            certificate: None,
        }));
        send_query(3);
        assert_no_head_reply_before_status(&holder_in, &backup_key, &mut holder_out).await;
        holder_view.contested.send_replace(None);

        // 4. Once all guards clear, plain HolderHeadQuery is answered.
        send_query(4);
        let (_, raw) = tokio::time::timeout(WAIT, holder_out.recv())
            .await
            .expect("holder should answer once guards clear")
            .unwrap();
        assert_eq!(
            Message::decode(raw.as_ref()),
            Some(Message::HolderHead {
                challenge: B256::repeat_byte(4),
                term: 0,
                head: TermCut {
                    height: 0,
                    block: genesis,
                },
                witness: None,
            })
        );

        holder_task.abort();
    });
}

#[test]
fn witness_query_recovers_without_duplicate_signing_or_probe_amplification() {
    cw_tokio::Runner::default().start(|context| async move {
        let holder_key = key(11);
        let backup_key = key(12);
        let genesis = B256::repeat_byte(4);
        let expected_sig = (7u32, Bytes::from_static(b"witness-sig"));

        let (b2h_tx, b2h_rx, holder_in, b2h_state) = pipe(backup_key.clone(), holder_key.clone());
        let (h2b_tx, h2b_rx, _h2b_in, h2b_state) = pipe(holder_key.clone(), backup_key.clone());

        let (_backup_control, backup_seat) = TermControl::new();
        let backup_commands = backup_seat.sender.clone();
        let (_holder_control, holder_seat) = TermControl::new();
        let holder_hold = ProposalHold::default();
        holder_hold.hold();

        let sign_calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, mut entered_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        let witness_lookup: vera_jsonrpc::HeadLookup = {
            let sign_calls = sign_calls.clone();
            let sig = expected_sig.clone();
            Arc::new(move |_height, _nonce| {
                let sign_calls = sign_calls.clone();
                let entered_tx = entered_tx.clone();
                let sig = sig.clone();
                Box::pin(async move {
                    let call = sign_calls.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        let (release_tx, release_rx) = oneshot::channel();
                        let _ = entered_tx.send(release_tx);
                        let _ = release_rx.await;
                    }
                    Ok(sig)
                })
            })
        };

        let backup_task = tokio::spawn(run(
            context.child("backup"),
            base_parts(
                backup_seat,
                true,
                Some(holder_key.clone()),
                genesis,
                (b2h_tx, h2b_rx),
            ),
        ));
        let mut holder = base_parts(holder_seat, false, None, genesis, (h2b_tx, b2h_rx));
        holder.hold = holder_hold.clone();
        holder.witness = witness_lookup;
        let holder_task = tokio::spawn(run(context.child("holder"), holder));

        let rx = ask_holder_head(&backup_commands, B256::repeat_byte(33), true);
        // Wait until holder actually receives the first WitnessQuery while held.
        b2h_state.wait_received(1).await;
        assert_eq!(sign_calls.load(Ordering::SeqCst), 0);

        // Drop the first signed reply so retry must recover after reply loss.
        h2b_state.set_drops(1);
        holder_hold.release();

        // Wait via oneshot handoff (zero lost-wakeup risk) for signing #1 to start.
        let release_first = tokio::time::timeout(WAIT, entered_rx.recv())
            .await
            .expect("holder should start signing after hold releases")
            .unwrap();
        assert_eq!(sign_calls.load(Ordering::SeqCst), 1);

        // Wait for another backup retry to be received while signing #1 is active:
        // holder must ignore it and NOT spawn a duplicate signing task.
        let recv_now = b2h_state.received_count();
        b2h_state.wait_received(recv_now + 1).await;
        assert_eq!(sign_calls.load(Ordering::SeqCst), 1);

        // Release signing #1; its reply is dropped once, then retry triggers sign #2.
        let _ = release_first.send(());
        let (head, sig) = tokio::time::timeout(WAIT, rx)
            .await
            .expect("witness query must recover after reply loss")
            .unwrap()
            .unwrap();
        assert_eq!(
            head,
            TermCut {
                height: 0,
                block: genesis,
            }
        );
        assert_eq!(sig, Some(expected_sig));
        assert_eq!(sign_calls.load(Ordering::SeqCst), 2);

        backup_task.abort();
        holder_task.abort();

        // Probe-amplification guard: when a stale holder's witness lookup fails
        // to clear holds_back(), retries for the same (peer, challenge) do NOT
        // re-spawn lookup/probe while holds_back() stays true.
        let (_b2h_tx2, b2h_rx2, holder_in2, _b2h_state2) =
            pipe(backup_key.clone(), holder_key.clone());
        let (h2b_tx2, mut holder_out2, _h2b_in2, _h2b_state2) =
            pipe(holder_key.clone(), backup_key.clone());
        let (_holder_control2, holder_seat2) = TermControl::new();
        let stale_gate = WakeGate::new(Duration::from_secs(30), holder_seat2.sender.clone());
        let fail_calls = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(parking_lot::Mutex::new(Some(done_tx)));
        let failing_witness: vera_jsonrpc::HeadLookup = {
            let fail_calls = fail_calls.clone();
            Arc::new(move |height, _| {
                let fail_calls = fail_calls.clone();
                let done_tx = done_tx.clone();
                Box::pin(async move {
                    fail_calls.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = done_tx.lock().take() {
                        let _ = tx.send(());
                    }
                    Err(vera_jsonrpc::RpcError::FinalityPending(height))
                })
            })
        };
        let mut holder2 = base_parts(holder_seat2, false, None, genesis, (h2b_tx2, b2h_rx2));
        holder2.gate = stale_gate;
        holder2.witness = failing_witness;
        let holder_task2 = tokio::spawn(run(context.child("holder2"), holder2));

        let same_challenge = B256::repeat_byte(44);
        let q = Message::WitnessQuery {
            challenge: same_challenge,
        };
        holder_in2
            .send((backup_key.clone(), IoBuf::from(q.encode())))
            .unwrap();
        tokio::time::timeout(WAIT, done_rx).await.unwrap().unwrap();
        // Barrier ensures the holder's `signed` arm ran and recorded suppression.
        assert_no_head_reply_before_status(&holder_in2, &backup_key, &mut holder_out2).await;
        // Retransmit the same (peer, challenge) twice while still holding back.
        for _ in 0..2 {
            holder_in2
                .send((backup_key.clone(), IoBuf::from(q.encode())))
                .unwrap();
        }
        assert_no_head_reply_before_status(&holder_in2, &backup_key, &mut holder_out2).await;
        assert_eq!(fail_calls.load(Ordering::SeqCst), 1);

        drop(holder_in);
        holder_task2.abort();
    });
}

#[test]
fn holder_head_fails_fast_on_term_mismatch_term_advance_and_authority_supersession() {
    cw_tokio::Runner::default().start(|context| async move {
        let dir = tempfile::tempdir().unwrap();
        let holder_key = key(21);
        let next_holder_key = key(22);
        let backup_device_key = DeviceKey::generate().unwrap();
        let backup_key = backup_device_key.public_key();
        let genesis = B256::repeat_byte(5);

        let (b2h_tx, mut b2h_rx, _b2h_in, b2h_state) = pipe(backup_key.clone(), holder_key.clone());
        let (_h2b_tx, h2b_rx, h2b_in, _h2b_state) = pipe(holder_key.clone(), backup_key.clone());

        let (backup_control, backup_seat) = TermControl::new();
        let backup_commands = backup_seat.sender.clone();
        let backup_guard = backup_seat.view.guard.clone();
        backup_guard.raise(1, 0);

        let change = TermChange {
            genesis_id: genesis,
            term: 3,
            holder: device_id(&next_holder_key),
            cut: TermCut {
                height: 0,
                block: genesis,
            },
        };
        let (cert, modules) = certify_for_test(change);

        let mut backup = base_parts(
            backup_seat,
            true,
            Some(holder_key.clone()),
            genesis,
            (b2h_tx, h2b_rx),
        );
        backup.data_dir = dir.path().to_path_buf();
        backup.switching = Some(Switching::new(backup_device_key, Vec::new()));
        backup.modules = modules;
        let backup_task = tokio::spawn(run(context, backup));

        // 1. Foreign-peer and wrong-challenge replies are ignored; authenticated
        // followed-holder reply with mismatched term fails fast with Holder
        // without mutating local TermGuard.
        let c1 = B256::repeat_byte(1);
        let mut rx1 = ask_holder_head(&backup_commands, c1, false);
        let (_, raw) = tokio::time::timeout(WAIT, b2h_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(raw.as_ref()),
            Some(Message::HolderHeadQuery { challenge: c1 })
        );
        let bogus_head = TermCut {
            height: 99,
            block: B256::repeat_byte(99),
        };
        for (peer, challenge, term) in [
            (next_holder_key.clone(), c1, 1),
            (holder_key.clone(), B256::repeat_byte(2), 1),
        ] {
            let reply = Message::HolderHead {
                challenge,
                term,
                head: bogus_head,
                witness: None,
            };
            h2b_in.send((peer, IoBuf::from(reply.encode()))).unwrap();
        }
        // Wait for one retry to prove both foreign/wrong-challenge replies were ignored.
        b2h_state.wait_sent(2).await;
        assert!(rx1.try_recv().is_err());

        // Holder independently replies in term 2 for our exact challenge -> immediate refusal.
        let mismatch = Message::HolderHead {
            challenge: c1,
            term: 2,
            head: bogus_head,
            witness: None,
        };
        h2b_in
            .send((holder_key.clone(), IoBuf::from(mismatch.encode())))
            .unwrap();
        let refused = tokio::time::timeout(WAIT, &mut rx1)
            .await
            .expect("mismatched-term holder reply must fail fast")
            .unwrap();
        assert!(matches!(refused, Err(TermRefusal::Holder)));
        assert_eq!(backup_guard.term(), 1);

        // 2. External TermGuard advance fails an open query fast with Holder.
        let c2 = B256::repeat_byte(2);
        let sent_before = b2h_state.sent_count();
        let rx2 = ask_holder_head(&backup_commands, c2, false);
        b2h_state.wait_sent(sent_before + 1).await;
        backup_guard.raise(2, 10);
        let refused = tokio::time::timeout(WAIT, rx2)
            .await
            .expect("term advance must fail open query fast")
            .unwrap();
        assert!(matches!(refused, Err(TermRefusal::Holder)));

        // 3. Durable Accept::Follow supersedes followed_holder immediately (even
        // though view.guard.term() stays 2 until restart), failing an open query
        // and rejecting delayed replies or new queries.
        let c3 = B256::repeat_byte(3);
        let sent_before = b2h_state.sent_count();
        let rx3 = ask_holder_head(&backup_commands, c3, false);
        b2h_state.wait_sent(sent_before + 1).await;
        tokio::time::timeout(
            WAIT,
            backup_control.accept(Authorization::Classical(cert), Accept::Follow),
        )
        .await
        .expect("Accept::Follow should succeed")
        .unwrap();
        assert_eq!(backup_guard.term(), 2);
        let refused = tokio::time::timeout(WAIT, rx3)
            .await
            .expect("durable Accept::Follow must fail open query immediately")
            .unwrap();
        assert!(matches!(refused, Err(TermRefusal::Holder)));
        // Delayed reply from the superseded holder is ignored and new queries fail immediately.
        let delayed = Message::HolderHead {
            challenge: c3,
            term: 2,
            head: bogus_head,
            witness: None,
        };
        h2b_in
            .send((holder_key, IoBuf::from(delayed.encode())))
            .unwrap();
        let after = tokio::time::timeout(WAIT, backup_control.holder_head())
            .await
            .unwrap();
        assert!(matches!(after, Err(TermRefusal::Holder)));

        backup_task.abort();
    });
}

#[test]
fn dropping_caller_frees_head_query_slot_immediately() {
    cw_tokio::Runner::default().start(|context| async move {
        let holder_key = key(31);
        let backup_key = key(32);
        let genesis = B256::repeat_byte(6);

        let (b2h_tx, mut b2h_rx, _b2h_in, _b2h_state) =
            pipe(backup_key.clone(), holder_key.clone());
        let (_h2b_tx, h2b_rx, h2b_in, _h2b_state) = pipe(holder_key.clone(), backup_key.clone());

        let (_backup_control, backup_seat) = TermControl::new();
        let backup_commands = backup_seat.sender.clone();
        let backup_task = tokio::spawn(run(
            context,
            base_parts(
                backup_seat,
                true,
                Some(holder_key.clone()),
                genesis,
                (b2h_tx, h2b_rx),
            ),
        ));

        let c1 = B256::repeat_byte(1);
        let rx1 = ask_holder_head(&backup_commands, c1, false);
        let (_, raw) = tokio::time::timeout(WAIT, b2h_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(raw.as_ref()),
            Some(Message::HolderHeadQuery { challenge: c1 })
        );

        // Concurrent query while rx1 is live is refused.
        let dup = tokio::time::timeout(
            WAIT,
            ask_holder_head(&backup_commands, B256::repeat_byte(2), false),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(dup, Err(TermRefusal::Transport(_))));

        // Dropping rx1 frees the slot immediately; c3 is transmitted on wire and answered.
        drop(rx1);
        let c3 = B256::repeat_byte(3);
        let rx3 = ask_holder_head(&backup_commands, c3, false);
        loop {
            let (_, raw) = tokio::time::timeout(WAIT, b2h_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if Message::decode(raw.as_ref()) == Some(Message::HolderHeadQuery { challenge: c3 }) {
                break;
            }
        }
        let head3 = TermCut {
            height: 4,
            block: B256::repeat_byte(4),
        };
        let reply = Message::HolderHead {
            challenge: c3,
            term: 0,
            head: head3,
            witness: None,
        };
        h2b_in
            .send((holder_key, IoBuf::from(reply.encode())))
            .unwrap();
        let (head, witness) = tokio::time::timeout(WAIT, rx3)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(head, head3);
        assert_eq!(witness, None);

        backup_task.abort();
    });
}
