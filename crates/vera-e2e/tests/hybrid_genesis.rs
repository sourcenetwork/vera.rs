//! Distributed DKG and finality with an epoch-zero hybrid transport directory.

use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use commonware_codec::Encode as _;
use commonware_cryptography::{Hasher as _, Sha256};
use tokio::process::Command;
use vera_client::VeraClient;
use vera_e2e::cluster::{KeySet, NodeConfigBuilder};
use vera_genesis::{GenesisTransportKey, ValidatorConfig, VeraGenesis};

#[tokio::test]
async fn hybrid_bootstrap_runs_distributed_dkg_and_finalizes() {
    const CHAIN: u64 = 9121;
    const VALIDATORS: usize = 4;
    let binary = vera_e2e::resolve_binary().unwrap();
    let root = tempfile::tempdir().unwrap();
    let reservations: Vec<_> = (0..2 * VALIDATORS)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<_> = reservations
        .iter()
        .map(|socket| socket.local_addr().unwrap().port())
        .collect();
    let (p2p, rpc) = ports.split_at(VALIDATORS);
    let homes: Vec<_> = (0..VALIDATORS)
        .map(|index| root.path().join(format!("node{index}")))
        .collect();
    let keys = KeySet::builder()
        .nodes(VALIDATORS)
        .seed(CHAIN)
        .build()
        .unwrap();
    keys.write_to(&homes).unwrap();
    let peers = root.path().join("peers.json");
    keys.write_peers(&peers, p2p).unwrap();

    let config = NodeConfigBuilder::new().chain_id(CHAIN);
    let mut genesis = VeraGenesis::devnet();
    genesis.chain_id = CHAIN;
    genesis.timestamp = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    genesis.validators = keys
        .participants()
        .iter()
        .zip(p2p)
        .map(|(name, port)| ValidatorConfig {
            address: format!("{:?}", vera_node::validator_address(name)),
            consensus_pubkey: hex::encode(name.encode()),
            p2p_address: format!("127.0.0.1:{port}"),
        })
        .collect();
    let deadline = vera_e2e::readiness_deadline();
    let begin = |home: &Path| {
        let mut command = Command::new(&binary);
        command
            .kill_on_drop(true)
            .arg("--config")
            .arg(home.join("config.toml"));
        command
    };
    let mut directory = Vec::new();
    let mut seed_paths = Vec::new();
    for (index, home) in homes.iter().enumerate() {
        fs::remove_file(home.join("secrets.json")).unwrap();
        fs::write(
            home.join("config.toml"),
            config.build_config_toml(home, p2p[index], rpc[index]),
        )
        .unwrap();
        let output =
            tokio::time::timeout(deadline, begin(home).arg("generate-transport-key").output())
                .await
                .unwrap()
                .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let entry: GenesisTransportKey = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            entry.consensus_pubkey,
            genesis.validators[index].consensus_pubkey
        );
        let public = hex::decode(&entry.mldsa65_public_key).unwrap();
        let id = hex::encode(Sha256::hash(&[&public]).0);
        seed_paths.push(home.join("mldsa65-transport").join(format!("{id}.seed")));
        directory.push(entry);
    }
    genesis.validator_transport = Some(directory);
    for home in &homes {
        fs::write(
            home.join("genesis.json"),
            serde_json::to_vec(&genesis).unwrap(),
        )
        .unwrap();
    }

    let bootstrap = |home: &PathBuf| {
        let mut command = begin(home);
        command.arg("genesis").arg("--peers").arg(&peers);
        async move { command.output().await.unwrap() }
    };

    let original = seed_paths[0].with_extension("original");
    fs::rename(&seed_paths[0], &original).unwrap();
    vera_cli::write_private(&seed_paths[0], &[99; 32]).unwrap();
    let rejected = tokio::time::timeout(deadline, bootstrap(&homes[0]))
        .await
        .unwrap();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("transport seed differs from certified key")
    );
    assert!(!homes[0].join("secrets.json").exists());
    fs::remove_file(&seed_paths[0]).unwrap();
    fs::rename(original, &seed_paths[0]).unwrap();

    drop(reservations);
    let outputs = tokio::time::timeout(
        deadline,
        futures::future::join_all(homes.iter().map(bootstrap)),
    )
    .await
    .expect("distributed hybrid bootstrap timed out");
    for (home, output) in homes.iter().zip(outputs) {
        assert!(
            output.status.success(),
            "{home:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let shares: Vec<_> = homes
        .iter()
        .map(|home| {
            let genesis = VeraGenesis::load(&home.join("genesis.json")).unwrap();
            genesis.decode_epoch_info().unwrap().unwrap()
        })
        .collect();
    let trusted = *shares[0].output.public().public();
    for info in &shares {
        assert_eq!(info.output.public().public(), &trusted);
        assert_eq!(info.next_players.len(), VALIDATORS);
    }

    let mut running = Vec::new();
    let start = |index: usize| {
        let home = &homes[index];
        begin(home)
            .arg("validator")
            .arg("--peers")
            .arg(&peers)
            .arg("--rpc-port")
            .arg(rpc[index].to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap()
    };
    for index in 0..VALIDATORS {
        running.push(start(index));
    }
    let client = VeraClient::new(format!("http://127.0.0.1:{}", rpc[0]));
    let first = finalized(&client, 3, &trusted, deadline).await;
    running[0].kill().await.unwrap();
    running[3].kill().await.unwrap();
    let mut stopped_head = 3;
    for port in &rpc[1..3] {
        let peer = VeraClient::new(format!("http://127.0.0.1:{port}"));
        let status = peer.node_status().await.unwrap();
        stopped_head = stopped_head.max(status.finalized_height.unwrap_or_default());
    }
    running[0] = start(0);
    let reopened = finalized(&client, 3, &trusted, deadline).await;
    assert_eq!(reopened, first);
    finalized(&client, stopped_head + 3, &trusted, deadline).await;
}

async fn finalized(
    client: &VeraClient,
    height: u64,
    trusted: &vera_domain::ConsensusPublicKey,
    deadline: Duration,
) -> String {
    tokio::time::timeout(deadline, async {
        loop {
            if let Ok(revision) = client.read_finalized_revision(height, trusted).await {
                return revision.block_hash;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out verifying finalized height {height}"))
}
