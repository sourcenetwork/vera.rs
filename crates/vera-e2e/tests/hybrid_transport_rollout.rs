//! A running four-validator deployment moves from classical to hybrid
//! transport one validator at a time.
//!
//! Three validators receive their transport seed and the activation pin in
//! turn, each restarted while the other three keep finalizing. The fourth
//! never upgrades: during the activation epoch the upgraded validators
//! still reach it over the classical suite, the next epoch evicts that
//! suite and its classical dials are refused, and it is back once it
//! upgrades too.

#[path = "support/administration.rs"]
mod administration;

use std::{fs, path::Path, time::Duration};

use alloy_primitives::{Address, B256, keccak256};
use rand10::{SeedableRng, rngs::StdRng};
use vera_client::{
    BlsSigner, TransportSuite, VeraClient,
    administration::{
        AdministrativeCommand, PublishedCheckpoint, ValidatorKey, ValidatorKeyEnrollment,
    },
};
use vera_crypto::mldsa65::SigningKey;
use vera_e2e::cluster::{GenesisBuilder, KeySet, TestCluster};

const DEPLOYMENT: u64 = 9131;
const VALIDATORS: usize = 4;
const EPOCH_LENGTH: u64 = 128;
/// The validator that never upgrades until its suite is evicted.
const BEHIND: usize = 3;

fn stage_transport_seed(home: &Path, public_key: &[u8], seed: &[u8; 32]) {
    use commonware_cryptography::{Hasher as _, Sha256};
    let directory = home.join("mldsa65-transport");
    fs::create_dir_all(&directory).unwrap();
    let id = hex::encode(Sha256::hash(&[public_key]).0);
    vera_cli::write_private(directory.join(format!("{id}.seed")), seed).unwrap();
}

/// `line` without terminal colour sequences.
fn plain(line: &str) -> String {
    let mut plain = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(next) = chars.next() {
        if next == '\u{1b}' {
            chars.by_ref().find(|c| c.is_ascii_alphabetic());
        } else {
            plain.push(next);
        }
    }
    plain
}

/// Wait until `client`'s finalized height reaches `height`, failing once it
/// stops rising for `deadline`.
///
/// Some targets lie hundreds of blocks ahead, so one deadline over the whole
/// distance would assume a block rate that a loaded host does not keep.
async fn reach(client: &VeraClient, height: u64, deadline: Duration, what: &str) {
    let mut best = 0;
    loop {
        let rose = tokio::time::timeout(deadline, async {
            loop {
                let current = client.block_number().await.unwrap_or(0);
                if current >= height || current > best {
                    return current;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        match rose {
            Ok(current) if current >= height => return,
            Ok(current) => best = current,
            Err(_) => panic!("{what} did not reach height {height}: stalled at {best}"),
        }
    }
}

/// The suite `client`'s node holds an open session with `peer` under.
async fn connected(client: &VeraClient, peer: &str) -> Option<TransportSuite> {
    let status = client.node_status().await.ok()?;
    status
        .transport?
        .peers
        .into_iter()
        .find(|entry| entry.peer == peer)?
        .connected
}

async fn wait_connected(
    client: &VeraClient,
    peer: &str,
    suite: Option<TransportSuite>,
    deadline: Duration,
    what: &str,
) {
    tokio::time::timeout(deadline, async {
        while connected(client, peer).await != suite {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: expected {suite:?}"));
}

#[tokio::test]
async fn validators_move_to_hybrid_transport_one_at_a_time() {
    let keys = KeySet::builder()
        .nodes(VALIDATORS)
        .seed(DEPLOYMENT)
        .build()
        .unwrap();
    let identities: Vec<String> = keys
        .participants()
        .iter()
        .map(|identity| hex::encode(identity.as_ref()))
        .collect();
    let builder = TestCluster::builder()
        .nodes(VALIDATORS)
        .chain_id(DEPLOYMENT)
        .seed(DEPLOYMENT)
        .rust_log("info,commonware_p2p::authenticated::discovery::actors::listener=debug")
        .genesis(
            GenesisBuilder::new()
                .operators(administration::operators())
                .blocks_per_epoch(EPOCH_LENGTH)
                .simplex(vera_domain::SimplexParameters {
                    term_length: 2,
                    optimistic_views: 1,
                    ..Default::default()
                }),
        );
    #[cfg(unix)]
    let builder = builder.inherit_rpc_listener(true);
    let mut cluster = builder.build().await.unwrap();
    let deadline = vera_e2e::readiness_deadline();
    cluster.wait_ready(deadline).await.unwrap();
    let clients: Vec<VeraClient> = (0..VALIDATORS)
        .map(|index| VeraClient::new(cluster.node(index).rpc_url()))
        .collect();
    let genesis = administration::genesis_id(&clients[0]).await;
    let operator = BlsSigner::new(23u64.into(), DEPLOYMENT).unwrap();

    // Every validator enrolls a transport key; the directory naming all
    // four takes effect three epochs on.
    let mut rng = StdRng::from_seed([29; 32]);
    let mut validators = Vec::new();
    let mut seeds = Vec::new();
    for (index, identity) in keys.participants().iter().enumerate() {
        let identity: [u8; 32] = identity.as_ref().try_into().unwrap();
        let seed = [index as u8 + 61; 32];
        let key = SigningKey::from_seed(&seed);
        let enrollment = ValidatorKeyEnrollment::sign_transport(
            &genesis.0,
            index as u64,
            Address::from_slice(&keccak256(identity)[12..]).into(),
            identity,
            index as u64,
            &key,
            &mut rng,
        )
        .unwrap();
        let signed = administration::approve(
            &clients[0],
            AdministrativeCommand::EnrollMldsa65TransportKey(enrollment.encode()),
            index as u64,
        )
        .await;
        assert!(
            clients[0]
                .native_apply_administration(&operator, &signed)
                .await
                .unwrap()
                .success
        );
        validators.push(ValidatorKey {
            identity,
            public_key: key.public_key(),
        });
        seeds.push((key.public_key(), seed));
    }
    let activation = clients[0].block_number().await.unwrap() / EPOCH_LENGTH + 3;
    let directory = PublishedCheckpoint {
        genesis_id: genesis.0,
        epoch: activation,
        scheme: vera_domain::CommitteeScheme::MlDsa65,
        validators,
    };
    let digest = directory.transport_publication_digest().unwrap();
    let pin = serde_json::json!({
        "activation_epoch": activation,
        "commitment": B256::from(digest),
    });
    let upgrade = |home: &Path, index: usize, archive_url: Option<String>| {
        let (public_key, seed) = &seeds[index];
        stage_transport_seed(home, public_key, seed);
        let mut pin = pin.clone();
        if let Some(url) = archive_url {
            pin["archive_url"] = url.into();
        }
        fs::write(
            home.join("transport-activation.json"),
            serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();
    };

    // One validator at a time takes its seed and the pin while the other
    // three finalize; each is back before the next one stops.
    for index in 0..BEHIND {
        let running = &clients[(index + 1) % VALIDATORS];
        cluster.kill_node(index);
        upgrade(&cluster.node(index).data_dir, index, None);
        let stopped_at = running.block_number().await.unwrap();
        reach(
            running,
            stopped_at + 8,
            deadline,
            "the three running validators",
        )
        .await;
        cluster.restart_node(index).unwrap();
        let head = running.block_number().await.unwrap();
        reach(
            &clients[index],
            head + 8,
            deadline,
            "the restarted validator",
        )
        .await;
    }
    let published = clients[0].block_number().await.unwrap();
    assert!(
        published < (activation - 1) * EPOCH_LENGTH - 1,
        "the rolling restart ran past the publication window of epoch {activation}"
    );
    reach(
        &clients[0],
        (activation - 2) * EPOCH_LENGTH,
        deadline,
        "the publication window",
    )
    .await;
    let signed = administration::approve(
        &clients[0],
        AdministrativeCommand::PublishMldsa65TransportCheckpoint {
            epoch: activation,
            checkpoint_digest: digest,
        },
        VALIDATORS as u64,
    )
    .await;
    assert!(
        clients[0]
            .native_apply_administration(&operator, &signed)
            .await
            .unwrap()
            .success
    );

    // In the activation epoch the upgraded validators reach each other
    // hybrid and the one behind classically, through the set of the epoch
    // before.
    let start = activation * EPOCH_LENGTH;
    let evicted = start + EPOCH_LENGTH;
    reach(&clients[0], start + 8, deadline, "the activation epoch").await;
    for identity in &identities[1..BEHIND] {
        wait_connected(
            &clients[0],
            identity,
            Some(TransportSuite::Hybrid),
            deadline,
            "an upgraded validator in the activation epoch",
        )
        .await;
    }
    wait_connected(
        &clients[0],
        &identities[BEHIND],
        Some(TransportSuite::Classical),
        deadline,
        "the classical validator in the activation epoch",
    )
    .await;
    let status = clients[0].node_status().await.unwrap().transport.unwrap();
    assert!(status.hybrid_signer);
    // It names the classical validator as cut off from the next epoch.
    let cut_off = |status: &vera_client::TransportStatus| {
        status
            .cut_off()
            .map(|peer| (peer.peer.clone(), peer.cut_off_at))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        cut_off(&status),
        [(identities[BEHIND].clone(), Some(activation + 1))]
    );
    let behind = clients[BEHIND]
        .node_status()
        .await
        .unwrap()
        .transport
        .unwrap();
    assert!(!behind.hybrid_signer);
    assert!(
        behind
            .peers
            .iter()
            .all(|peer| peer.suite == Some(TransportSuite::Classical))
    );
    reach(
        &clients[BEHIND],
        start + EPOCH_LENGTH / 2,
        deadline,
        "the classical validator during the activation epoch",
    )
    .await;

    // The next epoch evicts the classical suite: the validator behind is
    // refused and cut off while the other three finalize.
    reach(
        &clients[0],
        evicted + 32,
        deadline,
        "the epoch after activation",
    )
    .await;
    wait_connected(
        &clients[0],
        &identities[BEHIND],
        None,
        deadline,
        "the classical validator after eviction",
    )
    .await;
    let stalled = clients[BEHIND].block_number().await.unwrap();
    assert!(
        stalled < evicted + 8,
        "the classical validator advanced to {stalled} after its suite was evicted at {evicted}"
    );
    let since = clients[0].block_number().await.unwrap();
    reach(
        &clients[0],
        since + 16,
        deadline,
        "the three hybrid validators",
    )
    .await;
    assert_eq!(clients[BEHIND].block_number().await.unwrap(), stalled);
    // The connection count is sampled every ten seconds.
    tokio::time::timeout(deadline, async {
        while clients[BEHIND].node_status().await.unwrap().peer_count != Some(0) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the classical validator keeps a peer after its suite was evicted");
    assert_eq!(clients[BEHIND].block_number().await.unwrap(), stalled);
    let log = fs::read_to_string(cluster.node(0).log_dir.join("stdout.log")).unwrap();
    assert!(
        log.lines().map(plain).any(|line| {
            line.contains("failed to complete handshake")
                && line.contains("UnacceptedScheme(Some(0))")
                && line.contains(&identities[BEHIND])
        }),
        "the upgraded validator never refused a classical handshake"
    );
    assert!(
        log.lines().map(plain).any(|line| {
            line.contains("classical transport suite and is cut off from epoch")
                && line.contains(&identities[BEHIND])
        }),
        "the upgraded validator never warned that it cuts the classical one off"
    );
    let status = clients[0].node_status().await.unwrap().transport.unwrap();
    assert!(cut_off(&status).is_empty());

    // Once it upgrades, it is back over the hybrid suite.
    cluster.kill_node(BEHIND);
    upgrade(
        &cluster.node(BEHIND).data_dir,
        BEHIND,
        Some(cluster.node(0).rpc_url()),
    );
    cluster.restart_node(BEHIND).unwrap();
    let head = clients[0].block_number().await.unwrap();
    reach(
        &clients[BEHIND],
        head + 8,
        deadline,
        "the validator that upgraded last",
    )
    .await;
    wait_connected(
        &clients[0],
        &identities[BEHIND],
        Some(TransportSuite::Hybrid),
        deadline,
        "the validator that upgraded last",
    )
    .await;
    let status = clients[BEHIND]
        .node_status()
        .await
        .unwrap()
        .transport
        .unwrap();
    assert!(status.hybrid_signer);
    assert_eq!(status.classical_validators().count(), 0);
}
