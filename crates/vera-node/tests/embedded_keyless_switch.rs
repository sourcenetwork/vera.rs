//! A keyless switch: another device becomes the validator under keys it made itself.
#![cfg(feature = "post-quantum")]

#[allow(dead_code, reason = "this test uses the backup settings alone")]
#[path = "support/backup.rs"]
mod backup;
#[allow(dead_code, reason = "this test uses the deployment helpers alone")]
#[path = "support/short_epochs.rs"]
mod short_epochs;
#[allow(dead_code, reason = "this test uses the shared settings alone")]
mod support;

use std::time::Duration;

use commonware_cryptography::{Hasher as _, Sha256};
use short_epochs::{BLOCKS_PER_EPOCH, deployment, listing};
use vera_client::{
    BlsSigner, Secp256k1SigningKey, VeraClient,
    administration::{
        AdministrativeCommand, AdministrativeRequest, Mldsa65EvidenceStore, Mldsa65ScheduleAnchor,
        PublishedCheckpoint, SignedAdministrativeRequest, ValidatorKey, ValidatorKeyEnrollment,
        approve_administration,
    },
};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::{BlockId, Mldsa65Checkpoint, TermCertificate};
use vera_node::{
    Device, DeviceKey, EmbedError, EmbeddedConfig, EmbeddedNode, HostTransport,
    Mldsa65ActivationPin, Mldsa65EvidenceArchive, Nomination, SoloDeployment, SoloError, Switching,
    TermRefusal, TransportSeed,
};

/// One of the account's devices: its keys, configuration and directory.
struct Phone {
    key: DeviceKey,
    seed: TransportSeed,
    config: EmbeddedConfig,
    _directory: tempfile::TempDir,
}

/// Two devices of a deployment whose finality is ML-DSA-65: `a` validates
/// under the genesis key, `b` follows it.
struct Pair {
    dealt: SoloDeployment,
    genesis_id: alloy_primitives::B256,
    anchor: Mldsa65ScheduleAnchor,
    activation: u64,
    a: Phone,
    b: Phone,
    operator_sequence: u64,
    relayer: BlsSigner,
    /// The voter key of the approved nomination.
    voter: Option<[u8; vera_crypto::mldsa65::PUBLIC_KEY_BYTES]>,
}

fn account() -> Secp256k1SigningKey {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    Secp256k1SigningKey::from_bytes((&secret).into()).unwrap()
}

fn url(node: &EmbeddedNode) -> String {
    format!("http://{}", node.rpc_addr().expect("an RPC listener"))
}

async fn height(client: &VeraClient) -> anyhow::Result<u64> {
    Ok(client.node_status().await?.finalized_height.unwrap_or(0))
}

async fn wait_for_height(client: &VeraClient, target: u64) -> anyhow::Result<u64> {
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let reached = height(client).await?;
            if reached >= target {
                return Ok(reached);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("waiting for finalized height {target}"))?
}

impl Pair {
    async fn administer(
        &mut self,
        node: &EmbeddedNode,
        command: AdministrativeCommand,
    ) -> anyhow::Result<bool> {
        let request = AdministrativeRequest {
            genesis_id: self.genesis_id.0,
            sequence: self.operator_sequence,
            expires_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs()
                + 300,
            command,
        };
        let approvals = vec![approve_administration(&request, 0, &account())?];
        let receipt = VeraClient::new(url(node))
            .native_apply_administration(
                &self.relayer,
                &SignedAdministrativeRequest { request, approvals },
            )
            .await?;
        if receipt.success {
            self.operator_sequence += 1;
        }
        Ok(receipt.success)
    }
}

fn phone(
    directory: tempfile::TempDir,
    dealt: &SoloDeployment,
    key: DeviceKey,
) -> anyhow::Result<Phone> {
    let mut config = support::config(directory.path(), 0);
    config.genesis = dealt.identity()?;
    config.pacing = None;
    config.rpc_listen = Some("127.0.0.1:0".parse()?);
    Ok(Phone {
        key,
        seed: TransportSeed::generate()?,
        config,
        _directory: directory,
    })
}

fn device(phone: &Phone) -> Device {
    Device {
        key: phone.key.public_key(),
        address: phone.config.p2p_listen,
    }
}

fn listed(key: &DeviceKey) -> [u8; 32] {
    key.public_key().as_ref().try_into().unwrap()
}

/// Start `a` as the validator of a fresh deployment listing both devices,
/// activate ML-DSA-65 finality under its genesis key, enroll `b`'s device
/// transport key and start `b` as its backup.
async fn activated_pair(chain_id: u64) -> anyhow::Result<(Pair, EmbeddedNode, EmbeddedNode)> {
    let (pair, active, follower, _) = activated(chain_id, false).await?;
    Ok((pair, active, follower))
}

/// A third device, listed at genesis, that follows without nominating itself.
type Third = Option<(Phone, EmbeddedNode)>;

/// [`activated_pair`], with a third listed device started as a backup when `third`.
async fn activated(
    chain_id: u64,
    third: bool,
) -> anyhow::Result<(Pair, EmbeddedNode, EmbeddedNode, Third)> {
    let a_key = DeviceKey::generate()?;
    let b_key = DeviceKey::generate()?;
    let c_key = DeviceKey::generate()?;
    let mut keys = vec![a_key.public_key(), b_key.public_key()];
    if third {
        keys.push(c_key.public_key());
    }
    let dealt = listing(&deployment(chain_id, chain_id), &keys);
    let mut a = phone(tempfile::tempdir()?, &dealt, a_key)?;
    let b = phone(tempfile::tempdir()?, &dealt, b_key)?;
    let c = if third {
        Some(phone(tempfile::tempdir()?, &dealt, c_key)?)
    } else {
        None
    };
    a.config.deployment = Some(dealt.clone());
    let mut book = vec![device(&b)];
    book.extend(c.as_ref().map(device));
    a.config.switching = Some(Switching::new(a.key.clone(), book));
    // The incumbent's device transport key is never enrolled: it follows
    // after the switch without a device credential to refresh.
    a.config.transport = HostTransport {
        allow_backups: true,
        ..Default::default()
    };
    let active = EmbeddedNode::start(a.config.clone()).await?;
    let genesis_id = active.genesis_id();
    let client = VeraClient::new(url(&active));
    let identity = active.identity().clone();
    let voter_seed = [0x81; 32];
    let voter = SigningKey::from_seed(&voter_seed);
    let commitment = Mldsa65Checkpoint {
        genesis: BlockId(genesis_id),
        epoch: 0,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![(identity.clone(), voter.public_key())],
    };
    let mut pair = Pair {
        dealt: dealt.clone(),
        genesis_id,
        anchor: Mldsa65ScheduleAnchor {
            genesis: BlockId(genesis_id),
            epoch_length: std::num::NonZeroU64::new(BLOCKS_PER_EPOCH).unwrap(),
            historical_key: *active.consensus_key(),
            activation_commitment: commitment.commitment(),
        },
        activation: 0,
        a,
        b,
        operator_sequence: 0,
        relayer: BlsSigner::new(70u64.into(), chain_id)?,
        voter: None,
    };
    let enrollment = ValidatorKeyEnrollment::sign(
        &genesis_id,
        0,
        vera_node::validator_address(&identity).into(),
        identity.as_ref().try_into()?,
        0,
        &voter,
        &mut commonware_utils::sys_rng(),
    )?;
    assert!(
        pair.administer(
            &active,
            AdministrativeCommand::EnrollMldsa65ValidatorKey(enrollment.encode()),
        )
        .await?
    );
    let reached = wait_for_height(&client, BLOCKS_PER_EPOCH - 1).await?;
    let activation = (reached + 1) / BLOCKS_PER_EPOCH + 2;
    let published = PublishedCheckpoint {
        genesis_id: genesis_id.0,
        epoch: activation,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators: vec![ValidatorKey {
            identity: identity.as_ref().try_into()?,
            public_key: voter.public_key(),
        }],
    };
    assert!(
        pair.administer(
            &active,
            AdministrativeCommand::PublishMldsa65Checkpoint {
                epoch: activation,
                checkpoint_digest: published.publication_digest()?,
            },
        )
        .await?
    );
    // Every listed device that runs holds a certified device transport key.
    let enrollees: Vec<_> = std::iter::once(&pair.b)
        .chain(c.as_ref())
        .map(|phone| (listed(&phone.key), phone.seed.clone()))
        .collect();
    for (key, seed) in enrollees {
        let admission = active
            .devices()?
            .get(&key)
            .expect("listed at genesis")
            .admission;
        let enrollment =
            seed.device_enrollment(&genesis_id.0, pair.operator_sequence, key, admission)?;
        let request = AdministrativeCommand::EnrollDeviceTransportKey(enrollment.encode());
        let sequence = pair.operator_sequence;
        assert!(
            pair.administer(&active, request).await?,
            "enrollment {sequence}"
        );
    }
    let commitment = Mldsa65Checkpoint {
        epoch: activation,
        ..commitment
    }
    .commitment();
    pair.anchor.activation_commitment = commitment;
    pair.activation = activation;
    let voters = pair.a.config.data_dir.join("mldsa65-voters");
    std::fs::create_dir_all(&voters)?;
    vera_cli::write_private(
        voters.join(format!(
            "{}.seed",
            hex::encode(Sha256::hash(&[&voter.public_key()]).0)
        )),
        &voter_seed,
    )?;
    let pin = Mldsa65ActivationPin {
        epoch: std::num::NonZeroU64::new(activation).unwrap(),
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        commitment,
        archive: None,
    };
    active.stop().await?;
    pair.a.config.finality_pin = Some(pin.clone());
    let active = EmbeddedNode::start(pair.a.config.clone()).await?;
    let active_url = url(&active);
    wait_for_height(
        &VeraClient::new(&active_url),
        activation * BLOCKS_PER_EPOCH + 2,
    )
    .await?;

    let mut config = EmbeddedConfig::backup(
        &pair.b.config.data_dir,
        dealt.record(),
        pair.b.config.p2p_listen,
        pair.a.config.p2p_listen,
    )?;
    config.rpc_listen = pair.b.config.rpc_listen;
    config.worker_threads = pair.b.config.worker_threads;
    config.max_blocking_threads = pair.b.config.max_blocking_threads;
    config.verification_threads = pair.b.config.verification_threads;
    config.pacing = None;
    config.catch_up_timeout = Duration::from_secs(25);
    let mut book = vec![device(&pair.a)];
    book.extend(c.as_ref().map(device));
    config.switching = Some(Switching::new(pair.b.key.clone(), book));
    config.transport = HostTransport {
        device: Some(pair.b.seed.clone()),
        validator: Some(TransportSeed::generate()?),
        proof_rpc: Some(active_url.clone()),
        ..Default::default()
    };
    config.finality_pin = Some(Mldsa65ActivationPin {
        archive: Some(Mldsa65EvidenceArchive {
            url: active_url,
            through_epoch: pin.epoch,
        }),
        ..pin
    });
    pair.b.config = config;
    let follower = EmbeddedNode::start(pair.b.config.clone()).await?;
    let third = match c {
        Some(mut c) => {
            let mut config = EmbeddedConfig::backup(
                &c.config.data_dir,
                dealt.record(),
                c.config.p2p_listen,
                pair.a.config.p2p_listen,
            )?;
            config.rpc_listen = c.config.rpc_listen;
            config.transport = HostTransport {
                device: Some(c.seed.clone()),
                proof_rpc: pair.b.config.transport.proof_rpc.clone(),
                ..Default::default()
            };
            config.pacing = None;
            config.catch_up_timeout = Duration::from_secs(25);
            config.finality_pin.clone_from(&pair.b.config.finality_pin);
            config.switching = Some(Switching::new(
                c.key.clone(),
                vec![device(&pair.a), device(&pair.b)],
            ));
            c.config = config;
            let node = EmbeddedNode::start(c.config.clone()).await?;
            Some((c, node))
        }
        None => None,
    };
    Ok((pair, active, follower, third))
}

/// Nominate `b` for the first epoch the deployment can still name, have the
/// account approve it and wait until `a` finalized the epoch's boundary.
async fn nominate_and_reach_boundary(
    pair: &mut Pair,
    active: &EmbeddedNode,
    follower: &EmbeddedNode,
) -> anyhow::Result<u64> {
    let client = VeraClient::new(url(active));
    // One epoch of margin: the approval may execute in the next epoch.
    let successor_epoch = height(&client).await? / BLOCKS_PER_EPOCH + 4;
    let request = Nomination {
        successor_epoch,
        operator_sequence: pair.operator_sequence,
        outgoing: active.identity().clone(),
    };
    // A nomination the account never approves, as one interrupted after
    // its seed was stored, leaves an unused seed and no voter.
    let abandoned = follower.nominate(&request)?;
    let nomination = follower.nominate(&request)?;
    assert_ne!(abandoned.binding.voter_key, nomination.binding.voter_key);
    assert_eq!(
        std::fs::read_dir(pair.b.config.data_dir.join("mldsa65-voters"))?.count(),
        2
    );
    pair.voter = Some(nomination.binding.voter_key);
    assert_eq!(
        nomination.binding.destination_identity,
        listed(&pair.b.key),
        "the device's own key is its consensus identity"
    );
    assert!(
        pair.administer(
            active,
            AdministrativeCommand::StageSoloSuccessor(nomination.encode()),
        )
        .await?
    );
    let boundary = successor_epoch * BLOCKS_PER_EPOCH - 1;
    wait_for_height(&client, boundary).await?;
    wait_for_height(&VeraClient::new(url(follower)), boundary).await?;
    // The outgoing validator votes in no epoch past the boundary.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(height(&client).await?, boundary);
    Ok(successor_epoch)
}

/// Verify the finalized revision at `at` under the committees `pair`'s
/// deployment published, read from `node`.
async fn verified_epoch(pair: &Pair, node: &EmbeddedNode, at: u64) -> anyhow::Result<u64> {
    let evidence = tempfile::tempdir()?;
    let client = VeraClient::new(url(node));
    let schedule = client
        .restore_mldsa65_from_archive(
            &Mldsa65EvidenceStore::new(evidence.path()),
            &pair.anchor,
            pair.activation,
            at / BLOCKS_PER_EPOCH,
        )
        .await?;
    let revision = client
        .read_finalized_revision_with_trust(at, &schedule)
        .await?;
    // The committee of the epoch is the approved nomination alone.
    let committee = schedule
        .checkpoint_at(revision.epoch)
        .expect("a verified epoch has a committee");
    assert_eq!(
        committee
            .validators
            .iter()
            .map(|(identity, key)| (identity.clone(), *key))
            .collect::<Vec<_>>(),
        vec![(pair.b.key.public_key(), pair.voter.expect("a nomination"))]
    );
    Ok(revision.epoch)
}

fn on_large_stack<F>(test: impl FnOnce() -> F + Send + 'static) -> anyhow::Result<()>
where
    F: Future<Output = anyhow::Result<()>>,
{
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(32 << 20)
                .enable_all()
                .build()?
                .block_on(test())
        })?
        .join()
        .expect("the keyless switch fixture thread panicked")
}

#[test]
fn a_planned_switch_moves_the_vote_to_the_successors_own_keys() -> anyhow::Result<()> {
    on_large_stack(|| async {
        let (mut pair, mut active, mut follower) = activated_pair(9_611).await?;
        let successor_epoch = nominate_and_reach_boundary(&mut pair, &active, &follower).await?;
        let boundary = successor_epoch * BLOCKS_PER_EPOCH - 1;

        let change = active.hand_over(&pair.b.key.public_key()).await?;
        assert_eq!(change.cut.height, boundary);
        assert_eq!(active.term_approvals_required(&change).await?, 2);
        let approvals = vec![
            active.approve_term(&change).await?,
            follower.approve_term(&change).await?,
        ];
        let certificate = TermCertificate::by_devices(change, approvals);
        follower.succeed(certificate.clone()).await?;
        active.follow(certificate.clone()).await?;
        assert!(!follower.is_backup());
        assert_eq!(follower.identity(), &pair.b.key.public_key());
        assert!(active.is_backup());

        let successor = VeraClient::new(url(&follower));
        let reached = wait_for_height(&successor, boundary + 3).await?;
        assert_eq!(
            verified_epoch(&pair, &follower, reached).await?,
            successor_epoch
        );
        wait_for_height(&VeraClient::new(url(&active)), reached).await?;
        let added = DeviceKey::generate()?;
        assert!(
            pair.administer(&follower, AdministrativeCommand::AddDevice(listed(&added)))
                .await?,
            "the successor finalizes requests"
        );

        // Both restart in their roles.
        follower.stop().await?;
        active.stop().await?;
        let succeeding = pair.b.config.succeeding()?;
        let follower = EmbeddedNode::start(succeeding.clone()).await?;
        let following = pair.a.config.following(&pair.b.key.public_key())?;
        let active = EmbeddedNode::start(following.clone()).await?;
        let reached = wait_for_height(&VeraClient::new(url(&follower)), reached + 2).await?;
        wait_for_height(&VeraClient::new(url(&active)), reached).await?;
        active.stop().await?;

        // The outgoing device does not reopen as the validator: its stored
        // term names the successor, and without that record the published
        // committee does not name its key.
        assert!(matches!(
            EmbeddedNode::start(pair.a.config.clone()).await,
            Err(EmbedError::Term(TermRefusal::Superseded(_)))
        ));
        std::fs::remove_file(pair.a.config.data_dir.join("term.json"))?;
        assert!(matches!(
            EmbeddedNode::start(pair.a.config.clone()).await,
            Err(EmbedError::Term(TermRefusal::NotInCommittee { epoch })) if epoch >= successor_epoch
        ));
        follower.stop().await?;
        refuses_foreign_key_material(&pair, &succeeding).await?;
        Ok(())
    })
}

/// A successor is given the predecessor's key material, or finds it in its
/// directory: it refuses to start either way.
async fn refuses_foreign_key_material(
    pair: &Pair,
    succeeding: &EmbeddedConfig,
) -> anyhow::Result<()> {
    let mut given = succeeding.clone();
    given.deployment = Some(pair.dealt.clone());
    assert!(matches!(
        EmbeddedNode::start(given).await,
        Err(EmbedError::Term(TermRefusal::ForeignKeys))
    ));
    let key_file = succeeding.data_dir.join("validator.key");
    vera_cli::write_private(&key_file, &pair.dealt.keys().validator_key())?;
    assert!(matches!(
        EmbeddedNode::start(succeeding.clone()).await,
        Err(EmbedError::Deployment(SoloError::Mismatch(_)))
    ));
    std::fs::remove_file(&key_file)?;
    let node = EmbeddedNode::start(succeeding.clone()).await?;
    node.stop().await?;
    Ok(())
}

#[test]
fn the_account_key_completes_a_switch_whose_incumbent_stopped_at_the_boundary() -> anyhow::Result<()>
{
    on_large_stack(|| async {
        let (mut pair, active, mut follower) = activated_pair(9_612).await?;
        let successor_epoch = nominate_and_reach_boundary(&mut pair, &active, &follower).await?;
        let boundary = successor_epoch * BLOCKS_PER_EPOCH - 1;
        active.stop().await?;

        // Two devices listed: the stopped one's approval is missing, so the
        // account key certifies the change.
        let change = follower.takeover_change().await?;
        assert_eq!(change.cut.height, boundary);
        assert_eq!(follower.term_approvals_required(&change).await?, 2);
        let certificate = TermCertificate {
            change,
            approvals: vec![vera_client::term::approve_term(&change, 0, &account())?],
            devices: Vec::new(),
        };
        follower.succeed(certificate.clone()).await?;
        let reached = wait_for_height(&VeraClient::new(url(&follower)), boundary + 3).await?;
        assert_eq!(
            verified_epoch(&pair, &follower, reached).await?,
            successor_epoch
        );

        // The stopped device returns: the committee no longer names it, so
        // it starts as a backup of the successor and follows its term.
        assert!(matches!(
            EmbeddedNode::start(pair.a.config.clone()).await,
            Err(EmbedError::Term(TermRefusal::NotInCommittee { epoch })) if epoch == successor_epoch
        ));
        let following = pair.a.config.following(&pair.b.key.public_key())?;
        let mut returned = EmbeddedNode::start(following.clone()).await?;
        returned.follow(certificate).await?;
        wait_for_height(&VeraClient::new(url(&returned)), reached).await?;
        returned.stop().await?;
        follower.stop().await?;
        let follower = EmbeddedNode::start(pair.b.config.succeeding()?).await?;
        let returned = EmbeddedNode::start(following).await?;
        let reached = wait_for_height(&VeraClient::new(url(&follower)), reached + 2).await?;
        wait_for_height(&VeraClient::new(url(&returned)), reached).await?;
        returned.stop().await?;
        follower.stop().await?;
        Ok(())
    })
}

#[test]
fn two_of_three_devices_move_the_vote_and_the_third_follows() -> anyhow::Result<()> {
    on_large_stack(|| async {
        let (mut pair, mut active, mut follower, third) = activated(9_614, true).await?;
        let (c, mut bystander) = third.expect("a third device");
        let successor_epoch = nominate_and_reach_boundary(&mut pair, &active, &follower).await?;
        let boundary = successor_epoch * BLOCKS_PER_EPOCH - 1;
        wait_for_height(&VeraClient::new(url(&bystander)), boundary).await?;

        let change = active.hand_over(&pair.b.key.public_key()).await?;
        assert_eq!(change.cut.height, boundary);
        assert_eq!(active.term_approvals_required(&change).await?, 2);
        let certificate = TermCertificate::by_devices(
            change,
            vec![
                active.approve_term(&change).await?,
                follower.approve_term(&change).await?,
            ],
        );
        follower.succeed(certificate.clone()).await?;
        active.follow(certificate.clone()).await?;
        bystander.follow(certificate).await?;
        let reached = wait_for_height(&VeraClient::new(url(&follower)), boundary + 3).await?;
        assert_eq!(
            verified_epoch(&pair, &follower, reached).await?,
            successor_epoch
        );
        for backup in [&active, &bystander] {
            wait_for_height(&VeraClient::new(url(backup)), reached).await?;
        }
        bystander.stop().await?;
        let bystander = EmbeddedNode::start(c.config.following(&pair.b.key.public_key())?).await?;
        wait_for_height(&VeraClient::new(url(&bystander)), reached + 1).await?;
        for node in [bystander, active, follower] {
            node.stop().await?;
        }
        Ok(())
    })
}

#[test]
fn a_switch_away_from_the_boundary_is_refused() -> anyhow::Result<()> {
    on_large_stack(|| async {
        let (_pair, active, mut follower) = activated_pair(9_613).await?;
        let mut change = follower.takeover_change().await?;
        change.cut.height = (change.cut.height / BLOCKS_PER_EPOCH) * BLOCKS_PER_EPOCH + 3;
        let certificate = TermCertificate {
            change,
            approvals: vec![vera_client::term::approve_term(&change, 0, &account())?],
            devices: Vec::new(),
        };
        assert!(matches!(
            follower.succeed(certificate).await,
            Err(EmbedError::Term(TermRefusal::NotAtBoundary { .. }))
        ));
        assert!(follower.is_backup());
        follower.stop().await?;
        active.stop().await?;
        Ok(())
    })
}
