use std::fs;

use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks};
use commonware_utils::ordered::Set;

use super::*;

const SCOPE: TransportScope = TransportScope::Runtime(BlockId(B256::repeat_byte(7)));

struct PendingRead;

impl Receiver for PendingRead {
    type Error = cups::Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        std::future::pending().await
    }
}

/// A home holding the transport seed `seed`, and the key it gives `upgrader`.
fn provisioned(
    upgrader: &ValidatorUpgrader,
    seed: [u8; 32],
) -> (tempfile::TempDir, (PublicKey, TransportPublicKey)) {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("mldsa65-transport");
    fs::create_dir(&directory).unwrap();
    let key = TransportKey::decode(Copying(seed.as_slice()))
        .unwrap()
        .public_key();
    let id = hex::encode(Sha256::hash(&[key.as_ref()]).0);
    vera_cli::write_private(directory.join(format!("{id}.seed")), &seed).unwrap();
    (home, (upgrader.name(), key))
}

type Session<T> = TransportSession<T>;
type DialSender = <Wire as Upgrader>::Sender<mocks::Stream, mocks::Sink>;
type DialReceiver = <Wire as Upgrader>::Receiver<mocks::Stream, mocks::Sink>;
type Dialed = Result<(PeerSuite, Session<DialSender>, Session<DialReceiver>), HandshakeError>;
type Listened = Result<
    (
        PublicKey,
        PeerSuite,
        PeerSuite,
        Session<DialSender>,
        Session<DialReceiver>,
    ),
    HandshakeError,
>;

/// `dialer` dials `listener` under `suite`; the listener accepts `accepted`.
async fn connect(
    context: &deterministic::Context,
    dialer: &ValidatorUpgrader,
    suite: PeerSuite,
    listener: &ValidatorUpgrader,
    accepted: Vec<PeerSuite>,
) -> (Dialed, Listened) {
    let (dial_sink, listen_stream) = mocks::Channel::init();
    let (listen_sink, dial_stream) = mocks::Channel::init();
    let expected = dialer.name();
    let namespace = SCOPE.namespace(b"transport");
    futures::join!(
        dialer.clone().dial(
            context.child("dial"),
            &namespace,
            64,
            listener.name(),
            suite,
            None,
            dial_stream,
            dial_sink,
        ),
        listener.clone().listen(
            context.child("listen"),
            &namespace,
            64,
            |name| async move {
                Admission::new(if name == expected {
                    accepted.into_iter().map(|suite| (suite, None)).collect()
                } else {
                    Vec::new()
                })
            },
            listen_stream,
            listen_sink,
        ),
    )
}

#[test]
fn genesis_uses_the_certified_suite_before_the_first_peer_set() {
    let scope = TransportScope::Bootstrap(B256::repeat_byte(7));
    let local = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(1), scope);
    let peer = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(2), scope);
    let address = ([127, 0, 0, 1], 31001).into();
    let peers = [(local.name(), address), (peer.name(), address)];
    let expected = |suite| vec![(peer.name(), Ingress::Socket(address), suite)];
    assert_eq!(local.bootstrappers(&peers), expected(PeerSuite::Classical));
    let (home, own) = provisioned(&local, [11; 32]);
    let (_other, remote) = provisioned(&peer, [12; 32]);
    let hybrid = PeerSuite::hybrid(remote.1.clone());
    local
        .install_directory(home.path(), scope, 0, BTreeMap::from([own, remote]))
        .unwrap();
    assert_eq!(local.bootstrappers(&peers), expected(hybrid));
}

#[test]
fn the_suites_of_one_peer_differ_by_scheme_and_key() {
    let ([first, second], _homes, keys) = hybrid_pair();
    let credentials = first.credentials.read();
    let wire = |suite| credentials.suite(&second.name(), &suite).unwrap();
    assert_eq!(wire(PeerSuite::Classical), wire(PeerSuite::Classical));
    let a = wire(PeerSuite::hybrid(keys[0].clone()));
    let b = wire(PeerSuite::hybrid(keys[1].clone()));
    assert_ne!(wire(PeerSuite::Classical), a);
    assert_ne!(a, b);
    assert!(
        credentials
            .local(
                &PeerSuite::hybrid(keys[1].clone()),
                Some(&PeerSuite::Classical)
            )
            .is_none()
    );
    assert!(
        credentials
            .local(
                &PeerSuite::hybrid(keys[1].clone()),
                Some(&PeerSuite::hybrid(keys[1].clone()))
            )
            .is_none()
    );
}

/// Two validators whose directory of epoch 1 names both.
fn hybrid_pair() -> (
    [ValidatorUpgrader; 2],
    [tempfile::TempDir; 2],
    [TransportPublicKey; 2],
) {
    let first = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(1), SCOPE);
    let second = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(2), SCOPE);
    let (first_home, first_binding) = provisioned(&first, [11; 32]);
    let (second_home, second_binding) = provisioned(&second, [12; 32]);
    let keys = [first_binding.1.clone(), second_binding.1.clone()];
    let directory = BTreeMap::from([first_binding, second_binding]);
    first
        .install_directory(first_home.path(), SCOPE, 1, directory.clone())
        .unwrap();
    second
        .install_directory(second_home.path(), SCOPE, 1, directory)
        .unwrap();
    ([first, second], [first_home, second_home], keys)
}

#[tokio::test]
async fn bootstrap_cutoff_retires_only_expired_links_and_rejects_late_handshakes() {
    let ([local, remote], _homes, keys) = hybrid_pair();
    let peer = remote.name();
    let hybrid = PeerSuite::hybrid(keys[1].clone());
    local.bootstrappers(&[(peer.clone(), ([127, 0, 0, 1], 31001).into())]);
    let peers = TrackedPeers::new(Set::from_iter_dedup([peer.clone()]), Set::default());
    let grace = [0, 1].map(|epoch| (epoch, peers.clone(), local.suites(epoch, &peers, &[])));
    local.retain_sessions(&grace);

    let pending = local.lease(&peer, &PeerSuite::Classical).unwrap();
    let old = pending
        .clone()
        .opened(&local.sessions, peer.clone(), PeerSuite::Classical)
        .unwrap();
    let mut idle = old.session(PendingRead).unwrap();
    let receive = idle.recv();
    tokio::pin!(receive);
    assert!(futures::poll!(receive.as_mut()).is_pending());
    let new = local
        .lease(&peer, &hybrid)
        .unwrap()
        .opened(&local.sessions, peer.clone(), hybrid.clone())
        .unwrap();

    local.retain_sessions(&grace[1..]);
    assert!(matches!(
        futures::poll!(receive.as_mut()),
        std::task::Poll::Ready(Err(SessionError::Retired))
    ));
    assert!(matches!(
        pending.opened(&local.sessions, peer.clone(), PeerSuite::Classical),
        Err(HandshakeError::Retired)
    ));
    assert!(!new.is_retired());
    assert_eq!(local.open_sessions().get(&peer), Some(&hybrid));

    local.retain_sessions(&grace);
    local.retain_sessions(&[]);
    assert!(!new.is_retired());
    assert!(matches!(
        local.lease(&peer, &PeerSuite::Classical).unwrap().opened(
            &local.sessions,
            peer,
            PeerSuite::Classical
        ),
        Err(HandshakeError::Retired)
    ));
}

#[tokio::test]
async fn retiring_the_local_credentials_ends_an_idle_session() {
    let upgrader = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(0), SCOPE);
    let lease = upgrader
        .lease(&upgrader.name(), &PeerSuite::Classical)
        .unwrap();
    let mut stream = lease.session(PendingRead).unwrap();
    {
        let receive = stream.recv();
        tokio::pin!(receive);
        assert!(futures::poll!(receive.as_mut()).is_pending());
        upgrader.disable();
        assert!(matches!(receive.await, Err(SessionError::Retired)));
    }
    assert!(matches!(
        upgrader.check_credentials(),
        Err(HandshakeError::Retired)
    ));
    assert!(matches!(stream.recv().await, Err(SessionError::Retired)));
}

#[test]
fn the_sets_of_an_epoch_register_the_suites_of_its_directory() {
    let ([first, second], _homes, keys) = hybrid_pair();
    let listed = second.name();
    let unlisted = ed25519::PrivateKey::from_seed(3).public_key();
    let device = ed25519::PrivateKey::from_seed(4).public_key();
    let incoming = ed25519::PrivateKey::from_seed(6).public_key();
    let peers = TrackedPeers::new(
        Set::from_iter_dedup([listed.clone(), unlisted.clone()]),
        Set::from_iter_dedup([device.clone(), incoming.clone()]),
    );

    let before = first.suites(0, &peers, std::slice::from_ref(&device));
    assert_eq!(
        before.primary.get_value(&listed),
        Some(&PeerSuite::Classical)
    );
    assert_eq!(
        before.primary.get_value(&unlisted),
        Some(&PeerSuite::Classical)
    );
    assert_eq!(before.secondary.len(), 2);

    let after = first.suites(1, &peers, std::slice::from_ref(&device));
    assert_eq!(
        after.primary.get_value(&listed),
        Some(&PeerSuite::hybrid(keys[1].clone()))
    );
    // A validator the directory does not name stays classical; a device
    // without a certified key is not admitted.
    assert_eq!(
        after.primary.get_value(&unlisted),
        Some(&PeerSuite::Classical)
    );
    assert_eq!(
        after.secondary.get_value(&incoming),
        Some(&PeerSuite::Classical)
    );
    assert!(after.secondary.get_value(&device).is_none());
}

#[test]
fn a_node_without_its_seed_stays_classical_until_the_seed_arrives() {
    let ([first, _], _homes, keys) = hybrid_pair();
    let late = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(5), SCOPE);
    let empty = tempfile::tempdir().unwrap();
    let (seeded, (_, late_key)) = provisioned(&late, [15; 32]);
    let directory = BTreeMap::from([(first.name(), keys[0].clone()), (late.name(), late_key)]);
    assert!(
        late.install_directory(empty.path(), SCOPE, 1, directory.clone())
            .is_err()
    );
    assert!(!late.is_hybrid());
    let peers = TrackedPeers::new(Set::from_iter_dedup([first.name()]), Set::default());
    assert_eq!(
        late.suites(1, &peers, &[]).primary.get_value(&first.name()),
        Some(&PeerSuite::Classical)
    );

    late.install_directory(seeded.path(), SCOPE, 1, directory)
        .unwrap();
    assert_eq!(
        late.suites(1, &peers, &[]).primary.get_value(&first.name()),
        Some(&PeerSuite::hybrid(keys[0].clone()))
    );
}

#[test]
fn a_listener_accepts_each_suite_a_tracked_set_registers_and_refuses_a_downgrade() {
    let runtime = deterministic::Runner::new(
        deterministic::Config::default().with_timeout(Some(Duration::from_secs(20))),
    );
    runtime.start(|context| async move {
        let ([first, second], _homes, keys) = hybrid_pair();
        let hybrid = PeerSuite::hybrid(keys[0].clone());

        // While the sets on both sides of the boundary are tracked, a peer is
        // accepted under either suite and the listener reports which one.
        let (dial, listen) = connect(
            &context.child("classical"),
            &first,
            PeerSuite::Classical,
            &second,
            vec![hybrid.clone(), PeerSuite::Classical],
        )
        .await;
        dial.unwrap();
        assert_eq!(listen.unwrap().1, PeerSuite::Classical);

        let (dial, listen) = connect(
            &context.child("hybrid"),
            &first,
            PeerSuite::hybrid(keys[1].clone()),
            &second,
            vec![hybrid.clone(), PeerSuite::Classical],
        )
        .await;
        let (_, mut sender, _) = dial.unwrap();
        let (_, suite, _, _, mut receiver) = listen.unwrap();
        assert_eq!(suite, hybrid);
        sender.send(b"hybrid".as_slice()).await.unwrap();
        assert_eq!(receiver.recv().await.unwrap().coalesce(), b"hybrid");

        // Once only the hybrid suite is registered, a classical dial is refused.
        let (_, listen) = connect(
            &context.child("downgrade"),
            &first,
            PeerSuite::Classical,
            &second,
            vec![hybrid],
        )
        .await;
        assert!(listen.is_err());
    });
}

#[test]
fn finalized_device_removal_retires_only_its_authenticated_sessions() {
    use ed25519_dalek::Signer as _;
    use vera_crypto::mldsa65::SigningKey;
    use vera_modules::{
        types::Timestamp,
        vera::{
            administration::{
                AdministrativeCommand, AdministrativeRequest, OperatorApproval, OperatorPolicy,
                SignedAdministrativeRequest,
            },
            devices::DeviceTransportEnrollment,
        },
    };

    let runtime = deterministic::Runner::new(
        deterministic::Config::default().with_timeout(Some(Duration::from_secs(20))),
    );
    runtime.start(|context| async move {
        let TransportScope::Runtime(genesis) = SCOPE else {
            unreachable!("the test scope is a runtime scope")
        };
        let validator = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(21), SCOPE);
        let peer = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(22), SCOPE);
        let device = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(23), SCOPE);
        let device_name: [u8; 32] = device.name().as_ref().try_into().unwrap();

        let (validator_home, validator_binding) = provisioned(&validator, [31; 32]);
        let (peer_home, peer_binding) = provisioned(&peer, [32; 32]);
        let (device_home, device_binding) = provisioned(&device, [33; 32]);
        let validator_key = validator_binding.1.clone();
        let peer_key = peer_binding.1.clone();
        let device_key = device_binding.1.clone();
        let directory = BTreeMap::from([validator_binding, peer_binding]);
        validator
            .install_directory(validator_home.path(), SCOPE, 0, directory.clone())
            .unwrap();
        peer.install_directory(peer_home.path(), SCOPE, 0, directory.clone())
            .unwrap();
        let mut device_directory = directory;
        device_directory.insert(device_binding.0, device_binding.1);
        device
            .install_directory(device_home.path(), SCOPE, 0, device_directory)
            .unwrap();

        let operator = ed25519_dalek::SigningKey::from_bytes(&[50; 32]);
        let modules = SharedModuleState::default();
        modules
            .write()
            .unwrap()
            .vera
            .initialize_administration(OperatorPolicy {
                threshold: 1,
                keys: vec![
                    vera_crypto::actor::ed25519_did(&operator.verifying_key().to_bytes()).unwrap(),
                ],
            })
            .unwrap();
        let apply = |sequence, command| {
            let request = AdministrativeRequest {
                genesis_id: genesis.0.0,
                sequence,
                expires_at: 100,
                command,
            };
            let signature = operator.sign(&request.signing_digest().unwrap()).to_bytes();
            let approved = SignedAdministrativeRequest {
                request,
                approvals: vec![OperatorApproval {
                    signer: 0,
                    signature: hex::encode(signature),
                    webauthn: None,
                }],
            };
            let mut modules = modules.write().unwrap();
            let modules = &mut *modules;
            modules
                .vera
                .apply_administrative_request(
                    &mut modules.acp,
                    genesis.0.0,
                    &Timestamp {
                        seconds: sequence + 10,
                        block_height: sequence + 1,
                    },
                    &approved,
                )
                .unwrap();
        };
        apply(0, AdministrativeCommand::AddDevice(device_name));
        let mut rng = context.child("enrollment");
        let enrollment = DeviceTransportEnrollment::sign(
            &genesis.0.0,
            1,
            device_name,
            0,
            &SigningKey::from_seed(&[33; 32]),
            &mut rng,
        )
        .unwrap();
        apply(
            1,
            AdministrativeCommand::EnrollDeviceTransportKey(enrollment.encode()),
        );
        validator.refresh_device_transports(&modules, 2);
        let device_suite = validator.device_suite(&device.name()).unwrap();
        assert_eq!(device_suite, PeerSuite::hybrid(device_key));

        let to_validator = PeerSuite::hybrid(validator_key);
        let (dial, listen) = connect(
            &context.child("device"),
            &device,
            to_validator.clone(),
            &validator,
            vec![device_suite.clone()],
        )
        .await;
        let (_, mut device_sender, _) = dial.unwrap();
        let (_, _, _, _, mut device_receiver) = listen.unwrap();
        let (dial, listen) = connect(
            &context.child("validator"),
            &peer,
            to_validator.clone(),
            &validator,
            vec![PeerSuite::hybrid(peer_key)],
        )
        .await;
        let (_, mut validator_sender, _) = dial.unwrap();
        let (_, _, _, _, mut validator_receiver) = listen.unwrap();

        device_sender
            .send(b"before removal".as_slice())
            .await
            .unwrap();
        assert_eq!(
            device_receiver.recv().await.unwrap().coalesce(),
            b"before removal"
        );

        apply(2, AdministrativeCommand::RemoveDevice(device_name));
        validator.refresh_device_transports(&modules, 3);
        assert!(matches!(
            device_receiver.recv().await,
            Err(SessionError::Retired)
        ));
        assert_eq!(validator.device_suite(&device.name()), None);
        let (_, reconnect) = connect(
            &context.child("revoked"),
            &device,
            to_validator,
            &validator,
            vec![device_suite],
        )
        .await;
        assert!(reconnect.is_err());
        validator_sender
            .send(b"still connected".as_slice())
            .await
            .unwrap();
        assert_eq!(
            validator_receiver.recv().await.unwrap().coalesce(),
            b"still connected"
        );
    });
}

/// `dialer` dials `listener` under `suite` in `dial_scope`, while the
/// listener runs under `listen_scope` and accepts `accepted`.
async fn connect_across(
    context: &deterministic::Context,
    (dialer, dial_scope, suite): (&ValidatorUpgrader, TransportScope, PeerSuite),
    (listener, listen_scope, accepted): (&ValidatorUpgrader, TransportScope, Vec<PeerSuite>),
) -> (bool, bool) {
    let (dial_sink, listen_stream) = mocks::Channel::init();
    let (listen_sink, dial_stream) = mocks::Channel::init();
    let expected = dialer.name();
    let dial_namespace = dial_scope.namespace(b"transport");
    let listen_namespace = listen_scope.namespace(b"transport");
    let (dial, listen) = futures::join!(
        dialer.clone().dial(
            context.child("dial"),
            &dial_namespace,
            64,
            listener.name(),
            suite,
            None,
            dial_stream,
            dial_sink,
        ),
        listener.clone().listen(
            context.child("listen"),
            &listen_namespace,
            64,
            |name| async move {
                Admission::new(if name == expected {
                    accepted.into_iter().map(|suite| (suite, None)).collect()
                } else {
                    Vec::new()
                })
            },
            listen_stream,
            listen_sink,
        ),
    );
    (dial.is_ok(), listen.is_ok())
}

#[test]
fn a_peer_of_another_deployment_or_of_the_genesis_ceremony_fails_either_suite() {
    let runtime = deterministic::Runner::new(
        deterministic::Config::default().with_timeout(Some(Duration::from_secs(20))),
    );
    runtime.start(|context| async move {
        let ([first, second], _homes, keys) = hybrid_pair();
        let hybrid = PeerSuite::hybrid(keys[0].clone());
        let accepted = vec![hybrid.clone(), PeerSuite::Classical];
        let other = TransportScope::Runtime(BlockId(B256::repeat_byte(8)));
        let ceremony = TransportScope::Bootstrap(B256::repeat_byte(7));
        assert_ne!(SCOPE.namespace(b"transport"), other.namespace(b"transport"));
        assert_ne!(
            SCOPE.namespace(b"transport"),
            ceremony.namespace(b"transport")
        );

        // Under one namespace both suites connect.
        for (label, suite) in [
            ("same_classical", PeerSuite::Classical),
            ("same_hybrid", PeerSuite::hybrid(keys[1].clone())),
        ] {
            let connected = connect_across(
                &context.child(label),
                (&first, SCOPE, suite),
                (&second, SCOPE, accepted.clone()),
            )
            .await;
            assert_eq!(connected, (true, true), "{label}");
        }

        // A dialer bound to another genesis, or to the launch configuration
        // of the ceremony with the same identifier, is refused under either suite.
        for (label, scope, suite) in [
            ("other_classical", other, PeerSuite::Classical),
            ("other_hybrid", other, PeerSuite::hybrid(keys[1].clone())),
            ("ceremony_classical", ceremony, PeerSuite::Classical),
            (
                "ceremony_hybrid",
                ceremony,
                PeerSuite::hybrid(keys[1].clone()),
            ),
        ] {
            let (_, listened) = connect_across(
                &context.child(label),
                (&first, scope, suite),
                (&second, SCOPE, accepted.clone()),
            )
            .await;
            assert!(!listened, "{label}");
        }
    });
}

#[cfg(feature = "post-quantum")]
#[test]
fn certified_home_term_uses_the_replacement_key_in_retained_peer_sets() {
    let successor = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(21), SCOPE);
    let former = ValidatorUpgrader::new(ed25519::PrivateKey::from_seed(22), SCOPE);
    let (successor_home, (_, successor_key)) = provisioned(&successor, [51; 32]);
    let (former_home, (_, former_key)) = provisioned(&former, [52; 32]);
    let binding_for = |key: &TransportPublicKey| DeviceTransportKey {
        genesis_id: [7; 32],
        admission: 1,
        public_key: key.as_ref().try_into().unwrap(),
    };
    let holder = successor.name();
    let binding = binding_for(&successor_key);
    assert!(
        successor
            .clone()
            .with_home_term(former_home.path(), 4, 39, holder.clone(), &binding)
            .is_err()
    );
    let successor = successor
        .with_home_term(successor_home.path(), 4, 39, holder.clone(), &binding)
        .unwrap();
    assert!(successor.signs_hybrid());
    assert!(successor.suite(3, &former.name(), false).is_none());

    let mut former = former;
    former.local = LocalTransport::Backup(Some(Arc::new(LocalDeviceCredential {
        height: 39,
        binding: binding_for(&former_key),
        retired: former.retired.clone(),
    })));
    let former = former
        .with_home_term(former_home.path(), 4, 39, holder.clone(), &binding)
        .unwrap();
    assert!(former.signs_hybrid());
    assert_eq!(
        former.suite(3, &holder, false),
        Some(PeerSuite::hybrid(successor_key))
    );
    assert!(matches!(
        former.lease(&holder, &PeerSuite::Classical),
        Err(HandshakeError::UnknownPeer)
    ));
}
