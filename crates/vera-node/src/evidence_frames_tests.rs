use commonware_cryptography::{Signer as _, ed25519};

use super::*;

fn peer(seed: u64) -> PublicKey {
    ed25519::PrivateKey::from_seed(seed).public_key()
}

fn fragment(frames: &Frames, index: usize) -> IoBuf {
    frames.0[index].clone().coalesce()
}

#[test]
fn small_messages_are_unchanged_and_large_messages_fit_the_transport_limit() {
    let now = Instant::now();
    let peer = peer(1);
    let maximum = crate::committee_peer::MAX_BYTES;
    let mut receive = Reassembly::new(maximum, 1);
    let small = b"{\"kind\":\"status\"}".to_vec();
    let frames = Frames::prepare(small.clone(), maximum).unwrap();
    assert_eq!(frames.0.len(), 1);
    assert_eq!(fragment(&frames, 0).as_ref(), small);
    assert_eq!(
        receive
            .receive(&peer, fragment(&frames, 0), false, now)
            .unwrap()
            .as_ref(),
        small
    );

    let mut large = vec![7; maximum];
    large[0] = 3;
    large[maximum - 1] = 2;
    let frames = Frames::prepare(large.clone(), maximum).unwrap();
    assert_eq!(frames.0.len(), MAX_FRAMES as usize);
    assert!(frames.0.iter().all(|frame| frame.len() <= FRAME_BYTES));
    for index in 0..frames.0.len() - 1 {
        assert!(
            receive
                .receive(&peer, fragment(&frames, index), false, now)
                .is_none()
        );
    }
    let assembled = receive
        .receive(&peer, fragment(&frames, frames.0.len() - 1), false, now)
        .unwrap();
    assert_eq!(assembled.as_ref(), large);
    assert!(Frames::prepare(vec![0; maximum + 1], maximum).is_none());
}

#[test]
fn retransmissions_complete_partial_messages_without_mixing_connections() {
    let size = FRAME_BYTES + 1;
    let frames = Frames::prepare(vec![1; size], size).unwrap();
    let now = Instant::now();
    let peer = peer(1);
    let pool = Pool::new(size, 2);
    let (mut first, mut second) = (pool.stream(), pool.stream());
    assert!(
        first
            .receive(&peer, fragment(&frames, 0), false, now)
            .is_none()
    );
    assert!(
        second
            .receive(&peer, fragment(&frames, 1), false, now)
            .is_none()
    );
    assert!(
        first
            .receive(&peer, fragment(&frames, 0), false, now)
            .is_none()
    );
    assert_eq!(
        first
            .receive(&peer, fragment(&frames, 1), false, now)
            .unwrap()
            .len(),
        size
    );
    assert!(
        second
            .receive(&peer, fragment(&frames, 0), false, now)
            .is_none()
    );
    assert_eq!(
        second
            .receive(&peer, fragment(&frames, 1), false, now)
            .unwrap()
            .len(),
        size
    );
}

#[test]
fn aggregate_budget_is_shared_and_preferred_sources_make_progress() {
    let size = FRAME_BYTES + 1;
    let frames = Frames::prepare(vec![1; size], size).unwrap();
    let now = Instant::now();
    let (a, b, c) = (peer(1), peer(2), peer(3));
    let pool = Pool::new(size, 2);
    let (mut first, mut second, mut third) = (pool.stream(), pool.stream(), pool.stream());
    assert!(
        first
            .receive(&a, fragment(&frames, 0), false, now)
            .is_none()
    );
    assert!(
        second
            .receive(
                &b,
                fragment(&frames, 0),
                false,
                now + Duration::from_millis(1)
            )
            .is_none()
    );
    assert!(
        third
            .receive(
                &c,
                fragment(&frames, 0),
                false,
                now + Duration::from_millis(2)
            )
            .is_none()
    );
    assert!(
        third
            .receive(
                &c,
                fragment(&frames, 1),
                false,
                now + Duration::from_millis(2)
            )
            .is_none()
    );
    assert_eq!(pool.0.lock().partials.len(), 2);
    assert!(
        third
            .receive(
                &c,
                fragment(&frames, 0),
                true,
                now + Duration::from_millis(3)
            )
            .is_none()
    );
    assert!(
        first
            .receive(
                &a,
                fragment(&frames, 1),
                false,
                now + Duration::from_millis(3)
            )
            .is_none()
    );
    assert!(
        third
            .receive(
                &c,
                fragment(&frames, 1),
                true,
                now + Duration::from_millis(3)
            )
            .is_some()
    );
    assert!(
        first
            .receive(
                &a,
                fragment(&frames, 0),
                false,
                now + Duration::from_millis(3)
            )
            .is_none()
    );
    assert!(
        first
            .receive(
                &a,
                fragment(&frames, 1),
                false,
                now + Duration::from_millis(3)
            )
            .is_some()
    );
    assert!(
        second
            .receive(
                &b,
                fragment(&frames, 1),
                false,
                now + Duration::from_millis(3)
            )
            .is_some()
    );
}

#[test]
fn expired_dropped_and_malformed_assemblies_release_their_slots() {
    let size = FRAME_BYTES + 1;
    let frames = Frames::prepare(vec![1; size], size).unwrap();
    let now = Instant::now();
    let (a, b) = (peer(1), peer(2));
    let pool = Pool::new(size, 1);
    let mut first = pool.stream();
    assert!(
        first
            .receive(&a, fragment(&frames, 0), false, now)
            .is_none()
    );
    first.expire(now + ASSEMBLY_TTL);
    assert!(pool.0.lock().partials.is_empty());
    assert!(
        first
            .receive(&a, fragment(&frames, 1), false, now + ASSEMBLY_TTL)
            .is_none()
    );
    assert!(
        first
            .receive(&a, fragment(&frames, 0), false, now + ASSEMBLY_TTL)
            .is_none()
    );
    drop(first);
    assert!(pool.0.lock().partials.is_empty());
    let mut second = pool.stream();
    let mut bad = fragment(&frames, 0).as_ref().to_vec();
    bad[4..8].copy_from_slice(&((size + 1) as u32).to_be_bytes());
    assert!(
        second
            .receive(&b, bad.into(), false, now + ASSEMBLY_TTL)
            .is_none()
    );
    assert!(pool.0.lock().partials.is_empty());
    assert!(
        second
            .receive(&b, fragment(&frames, 0), false, now + ASSEMBLY_TTL)
            .is_none()
    );
    let mut tampered = fragment(&frames, 1).as_ref().to_vec();
    tampered[HEADER_BYTES] ^= 1;
    assert!(
        second
            .receive(&b, tampered.into(), false, now + ASSEMBLY_TTL)
            .is_none()
    );
    assert!(pool.0.lock().partials.is_empty());
}

#[test]
fn discovery_transfers_large_evidence_with_the_ordinary_frame_limit() {
    use commonware_p2p::{Ingress, Receiver as _, TrackedPeers, authenticated::discovery};
    use commonware_runtime::{
        Clock as _, Runner as _, Spawner as _, Supervisor as _, deterministic,
    };
    use commonware_utils::{NZUsize, ordered::Map};
    use vera_config::DiscoveryConfig;

    use crate::{
        NodeSizing,
        transport_suites::{PeerSuite, TrackSuites as _},
        validator_transport::{TransportScope, ValidatorUpgrader},
    };

    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        let (left, right) = (peer(1), peer(2));
        let (left_addr, right_addr) = (([127, 0, 0, 1], 5560).into(), ([127, 0, 0, 1], 5561).into());
        let scope = TransportScope::Runtime(vera_domain::BlockId(alloy_primitives::B256::ZERO));
        let make = |seed, address, bootstrap| {
            let config = crate::peer_discovery::with_upgrader(
                ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(seed), scope),
                address, address, bootstrap, NZUsize!(2), &DiscoveryConfig::local(),
            ).unwrap();
            assert_eq!(config.max_message_size, crate::MAX_MESSAGE_SIZE);
            discovery::Network::new(context.child("evidence_network"), config)
        };
        let (mut sending, mut sending_oracle) = make(1, left_addr, Vec::new());
        let (mut receiving, mut receiving_oracle) = make(2, right_addr, vec![(left.clone(), Ingress::Socket(left_addr),PeerSuite::Classical)]);
        let peers = TrackedPeers::primary(Map::from_iter_dedup([
            (left.clone(), PeerSuite::Classical),
            (right.clone(), PeerSuite::Classical),
        ]));
        let _ = sending_oracle.track_suites(0, peers.clone());
        let _ = receiving_oracle.track_suites(0, peers);
        let rate = |channel| NodeSizing::EMBEDDED.channel_rate_for(channel, true);
        let (mut term_send, _term_in) = sending.register(crate::TERM_CHANNEL, rate(crate::TERM_CHANNEL));
        let (mut committee_send, _committee_in) = sending.register(crate::COMMITTEE_CHANNEL, rate(crate::COMMITTEE_CHANNEL));
        let (_term_out, mut term_receive) = receiving.register(crate::TERM_CHANNEL, rate(crate::TERM_CHANNEL));
        let (_committee_out, mut committee_receive) = receiving.register(crate::COMMITTEE_CHANNEL, rate(crate::COMMITTEE_CHANNEL));
        let _sending = sending.start();
        let _receiving = receiving.start();
        let size = FRAME_BYTES + 1024;
        let outgoing = Frames::prepare(vec![7; size], size).unwrap();
        context.child("send_evidence").spawn(move |context| async move {
            loop {
                outgoing.send(&mut term_send, &right, true);
                outgoing.send(&mut committee_send, &right, false);
                context.sleep(Duration::from_secs(1)).await;
            }
        });
        let (mut term, mut committee) = (Reassembly::new(size, 1), Reassembly::new(size, 1));
        let (mut term_done, mut committee_done) = (false, false);
        while !term_done || !committee_done {
            tokio::select! {
                received = term_receive.recv() => {
                    let (source, bytes) = received.unwrap();
                    assert_eq!(source, left);
                    if let Some(message) = term.receive(&source, bytes, false, Instant::now()) {
                        assert_eq!(message.len(), size);
                        assert!(message.as_ref().iter().all(|byte| *byte == 7));
                        term_done = true;
                    }
                }
                received = committee_receive.recv() => {
                    let (source, bytes) = received.unwrap();
                    assert_eq!(source, left);
                    if let Some(message) = committee.receive(&source, bytes, false, Instant::now()) {
                        assert_eq!(message.len(), size);
                        assert!(message.as_ref().iter().all(|byte| *byte == 7));
                        committee_done = true;
                    }
                }
            }
        }
    });
}
