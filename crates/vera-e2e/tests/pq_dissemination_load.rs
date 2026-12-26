//! Measurement, not a check: one local deployment runs the same
//! classical and hybrid command load under BLS threshold finality, moves to
//! ML-DSA-65 finality and runs it again. Ignored by default; run it alone with
//! a release `verad`, see docs/post-quantum-measurements.md.

#[path = "support/administration.rs"]
mod administration;
#[path = "support/receipt.rs"]
mod receipt;

#[path = "pq_dissemination_load/activation.rs"]
mod activation;
#[path = "pq_dissemination_load/load.rs"]
mod load;
#[path = "pq_dissemination_load/snapshots.rs"]
mod snapshots;

use std::{fmt::Write as _, fs, time::Duration};

use load::{Account, Envelope, Run};
use serde_json::{Value, json};
use vera_client::{BlsSigner, VeraClient};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::HybridSigningContext;
use vera_e2e::cluster::{GenesisBuilder, KeySet, TestCluster};
use vera_genesis::HybridCommandKey;

const DEPLOYMENT: u64 = 9131;
const DEFAULT_VALIDATORS: usize = 4;
const SIGNERS: [usize; 3] = [1, 8, 32];
/// Hybrid signers take the ML-DSA seeds 1 to this count.
const HYBRID_SIGNERS: u8 = 32;
const _: () = assert!(HYBRID_SIGNERS < activation::FINALITY_SEED);

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().expect(name))
}

#[tokio::test]
#[ignore = "measurement: run alone, with a release verad"]
async fn bls_and_mldsa65_finality_under_the_same_load() {
    run_cluster(false, false).await;
}

#[tokio::test]
#[ignore = "four local validators, including a full client freshness interval"]
async fn idle_quorum() {
    run_cluster(true, false).await;
}

#[tokio::test]
#[ignore = "four local validators with one offline through the first write"]
async fn idle_quorum_with_offline_validator() {
    run_cluster(true, true).await;
}

async fn run_cluster(demand: bool, outage: bool) {
    let validators = usize::try_from(setting("PQ_LOAD_VALIDATORS", 4)).unwrap();
    assert!(matches!(validators, 4 | 7 | 10 | 16));
    if demand || std::env::var_os("VERA_TRACE").is_some() {
        assert_eq!(
            validators, DEFAULT_VALIDATORS,
            "idle and replay fixtures use four validators"
        );
    }
    let rate = u32::try_from(setting("PQ_LOAD_RATE", 40)).unwrap();
    let burst_rate = u32::try_from(setting("PQ_BURST_RATE", 1000)).unwrap();
    let burst_count = usize::try_from(setting("PQ_BURST_COMMANDS", 1024)).unwrap();
    let seconds = setting("PQ_LOAD_SECONDS", 15);
    let burst_repeats = setting("PQ_BURST_REPEATS", 1);
    assert!((1..=20).contains(&burst_repeats));
    assert!((1..=100_000).contains(&burst_count));
    assert!((1..=100_000).contains(&burst_rate));
    assert!((1..=100_000).contains(&rate));
    let commands = u64::from(rate).checked_mul(seconds).unwrap();
    assert!((1..=100_000).contains(&commands));
    let idle_seconds = setting("PQ_IDLE_SECONDS", 65);
    let keys = KeySet::builder()
        .nodes(validators)
        .seed(DEPLOYMENT)
        .build()
        .unwrap();
    let trusted = *keys.epoch_info().output.public().public();
    let mut hybrid: Vec<_> = (1..=HYBRID_SIGNERS)
        .map(|seed| Account {
            bls: BlsSigner::new((99 + u64::from(seed)).into(), DEPLOYMENT).unwrap(),
            mldsa: Some(SigningKey::from_seed(&[seed; 32])),
            next: 0,
        })
        .collect();
    let mut classical: Vec<_> = (0..32u64)
        .map(|index| Account {
            bls: BlsSigner::new((200 + index).into(), DEPLOYMENT).unwrap(),
            mldsa: None,
            next: 0,
        })
        .collect();
    let enrollments: Vec<_> = hybrid
        .iter()
        .map(|account| HybridCommandKey {
            bls_public_key: hex::encode(account.bls.pubkey_bytes()),
            mldsa65_public_key: hex::encode(account.mldsa.as_ref().unwrap().public_key()),
        })
        .collect();
    let soak = Duration::from_secs(setting("PQ_MAINTENANCE_SECONDS", 0));
    if !soak.is_zero() {
        assert!(demand && !outage && std::env::var_os("PQ_QUIET_DEFAULT_TERMS").is_some());
    }
    let (simplex, epoch_length) = if demand && std::env::var_os("PQ_QUIET_DEFAULT_TERMS").is_some()
    {
        // Four participants need at least four leader slots in the DKG window.
        // Leave room for a day of maintenance under one certified committee.
        let length = if soak.is_zero() { 128_u64 } else { 512 };
        (vera_domain::SimplexParameters::default(), length)
    } else {
        (
            vera_domain::SimplexParameters {
                term_length: 2,
                optimistic_views: 1,
                ..Default::default()
            },
            if demand {
                64
            } else {
                setting("PQ_LOAD_EPOCH_LENGTH", 64)
            },
        )
    };
    if !demand {
        assert!(matches!(epoch_length, 64 | 128));
    }
    let storage = demand && std::env::var_os("PQ_QUIET_STORAGE").is_some();
    let builder = TestCluster::builder()
        .nodes(validators)
        .chain_id(DEPLOYMENT)
        .seed(DEPLOYMENT)
        .genesis(
            GenesisBuilder::new()
                .operators(administration::operators())
                .blocks_per_epoch(epoch_length)
                .simplex(simplex),
        )
        .node_initializer(move |dir, _| {
            if demand {
                let config = dir.join("config.toml");
                let old = fs::read_to_string(&config).unwrap();
                fs::write(config, format!("demand_driven = true\n{old}")).unwrap();
            }
            let path = dir.join("genesis.json");
            let mut genesis: vera_genesis::VeraGenesis =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            genesis.hybrid_command_keys = enrollments.clone();
            fs::write(path, serde_json::to_vec(&genesis).unwrap()).unwrap();
        })
        .rust_log(if storage {
            "warn"
        } else if std::env::var_os("PQ_PROPOSAL_TRACE").is_some() {
            "warn,vera_resource_diagnostics=debug,vera_app::app=info"
        } else {
            "warn,vera_resource_diagnostics=debug"
        });
    let builder = if demand && std::env::var_os("PQ_QUIET_LEADER_MS").is_some() {
        let leader_timeout = Duration::from_millis(setting("PQ_QUIET_LEADER_MS", 500));
        builder.consensus_params(vera_e2e::cluster::ConsensusParams {
            leader_timeout,
            notarization_timeout: leader_timeout + Duration::from_millis(500),
            nullify_retry: Duration::from_secs(2),
        })
    } else {
        builder
    };
    let mut cluster = builder.build().await.unwrap();
    let deadline = vera_e2e::readiness_deadline();
    cluster.wait_ready(deadline).await.unwrap();
    let url = cluster.node(0).rpc_url();
    let client = VeraClient::new(url.clone());
    let genesis = administration::genesis_id(&client).await;
    let context = HybridSigningContext {
        genesis_id: genesis.0,
        generation: 1,
    };

    if demand {
        use vera_domain::{
            BlockId, CommitteeScheme, Mldsa65Checkpoint, Mldsa65EpochTrust, Mldsa65TransitionTrust,
        };
        use vera_light_client::{AcpLightClient, FreshnessPolicy, HttpWsTransport};
        // Default terms double the 64-block warmup, and a storage run needs
        // 512 blocks. Require progress within each normal warmup window.
        {
            let progress = cluster.observe(Duration::from_millis(100));
            for start in (0..epoch_length).step_by(64) {
                progress
                    .wait_for_height((start + 64).min(epoch_length), deadline)
                    .await
                    .unwrap();
            }
        }
        let boundary = activation::activate(
            &mut cluster,
            &keys,
            DEPLOYMENT,
            &trusted,
            epoch_length,
            deadline,
        )
        .await;
        let height = boundary + 2;
        let checkpoint = Mldsa65Checkpoint {
            genesis: BlockId(genesis),
            epoch: height / epoch_length,
            scheme: CommitteeScheme::MlDsa65,
            validators: keys
                .participants()
                .iter()
                .cloned()
                .enumerate()
                .map(|(i, id)| {
                    (
                        id,
                        SigningKey::from_seed(&activation::finality_seed(i)).public_key(),
                    )
                })
                .collect(),
        };
        let epoch = Mldsa65EpochTrust::new(checkpoint.commitment(), checkpoint).unwrap();
        let trust =
            Mldsa65TransitionTrust::new(trusted, epoch.clone(), epoch_length.try_into().unwrap());
        let cycles = setting("PQ_MAINTENANCE_CYCLES", 0);
        let start = tokio::time::Instant::now();
        let mut completed = 0;
        while completed < cycles || start.elapsed() < soak {
            let prior = height + completed;
            assert!(storage && !outage);
            assert!(
                prior % epoch_length + 3 < epoch_length,
                "reserve room for the wake-up write"
            );
            check_maintenance(&cluster, prior, &epoch, trusted).await;
            completed += 1;
            eprintln!(
                "maintenance height={} total_seconds={}",
                height + completed,
                start.elapsed().as_secs()
            );
        }
        let height = height + completed;
        let acp = AcpLightClient::with_transition(
            std::sync::Arc::new(
                HttpWsTransport::new(&url, &url.replacen("http://", "ws://", 1)).unwrap(),
            ),
            trust,
            1,
            FreshnessPolicy::default(),
        )
        .unwrap();
        let live = validators - usize::from(outage);
        if outage {
            cluster.kill_node(live);
        }
        eprintln!("idle at {height}");
        let seconds = setting("PQ_QUIET_SECONDS", 33).max(33);
        measure_idle(&cluster, height, seconds, storage).await;
        for i in 0..validators {
            let logs = &cluster.node(i).log_dir;
            for file in ["stdout.log", "stderr.log"] {
                let samples = snapshots::read(&logs.join(file));
                let idle: Vec<_> = samples.iter().filter(|s| s.height == height).collect();
                if let [first, .., last] = idle.as_slice()
                    && first.process == last.process
                {
                    eprintln!("node={i} idle snapshot intervals={}", idle.len() - 1);
                    for (name, end) in &last.counters {
                        if (name.contains("bandwidth")
                            || name.contains("storage_write_bytes")
                            || name.contains("nullifications_total"))
                            && let Some(start) = first.counters.get(name)
                        {
                            eprintln!("node={i} {name} delta={}", end - start);
                        }
                    }
                }
            }
        }
        assert_eq!(client.block_number().await.unwrap(), height);
        assert!(acp.header_chain().fresh_state().is_err());
        let peers: Vec<std::sync::Arc<dyn vera_light_client::AcpTransport>> = (0..live)
            .map(|i| {
                std::sync::Arc::new(
                    HttpWsTransport::calls_only(&cluster.node(i).rpc_url()).unwrap(),
                ) as _
            })
            .collect();
        assert!(
            acp.header_chain()
                .refresh_head(height, &epoch, None, &peers[..2])
                .await
                .is_err()
        );
        assert!(acp.header_chain().fresh_state().is_err());
        acp.header_chain()
            .refresh_head(height, &epoch, None, &peers)
            .await
            .unwrap();
        assert!(
            acp.read_policy("idle-missing")
                .await
                .unwrap()
                .value
                .is_none()
        );
        acp.read_current_record(
            vera_domain::ModuleId::Vera,
            vera_modules::vera::administration::STATE_KEY,
        )
        .await
        .unwrap();
        assert_eq!(client.block_number().await.unwrap(), height);
        // Keep a single write outstanding so batching cannot hide a view change.
        let count = setting("PQ_QUIET_WRITES", 1);
        assert!((1..epoch_length - height % epoch_length - 1).contains(&count));
        let requests = load::sign(&mut hybrid[..1], count as usize, &context, "after-idle-");
        let clients: Vec<_> = (0..live)
            .map(|i| VeraClient::new(cluster.node(i).rpc_url()))
            .collect();
        let burst = setting("PQ_QUIET_BURST", count);
        assert!(burst > 0);
        let mut last_hash = None;
        for (index, request) in requests.iter().enumerate() {
            if index != 0 && (index as u64).is_multiple_of(burst) {
                let tip = client.block_number().await.unwrap();
                measure_idle(&cluster, tip, seconds, storage).await;
                assert_eq!(client.block_number().await.unwrap(), tip);
            }
            let started = std::time::Instant::now();
            let hash = client.send_native_tx(request).await.unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                for peer in &clients {
                    loop {
                        if let Some(receipt) = peer.get_transaction_receipt(hash).await.unwrap() {
                            assert!(receipt.success);
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            })
            .await
            .expect("all live validators serve the finalized receipt");
            eprintln!(
                "live={live} write={index} elapsed_ms={}",
                started.elapsed().as_millis()
            );
            last_hash = Some(hash);
        }
        let hash = last_hash.unwrap();
        if outage {
            cluster.restart_node(live).unwrap();
            let recovered = VeraClient::new(cluster.node(live).rpc_url());
            tokio::time::timeout(deadline, async {
                loop {
                    if let Ok(Some(receipt)) = recovered.get_transaction_receipt(hash).await {
                        assert!(receipt.success);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("restarted validator catches up without another write");
        }
        let successor = height / epoch_length + 1;
        let next = activation::rotate(&cluster, &keys, successor, DEPLOYMENT).await;
        let target = successor * epoch_length;
        cluster
            .observe(Duration::from_millis(100))
            .wait_for_height(target, deadline * 2)
            .await
            .unwrap();
        use vera_domain::FinalityTrust as _;
        for i in 0..validators {
            let peer = VeraClient::new(cluster.node(i).rpc_url());
            let light = vera_light_client::ProofClient::new(&cluster.node(i).rpc_url(), trusted)
                .unwrap()
                .get_light_block(target)
                .await
                .unwrap();
            assert_eq!(peer.block_number().await.unwrap(), target);
            next.finalized_block(&light).unwrap();
            assert!(epoch.finalized_block(&light).is_err());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(client.block_number().await.unwrap(), target);
        return;
    }
    if let Some(path) = std::env::var_os("VERA_TRACE") {
        let mut trace = Vec::new();
        for finality in ["BLS threshold", "ML-DSA-65"] {
            if finality == "ML-DSA-65" {
                tokio::time::timeout(Duration::from_secs(120), async {
                    while client.block_number().await.unwrap() < epoch_length {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
                .unwrap();
                activation::activate(
                    &mut cluster,
                    &keys,
                    DEPLOYMENT,
                    &trusted,
                    epoch_length,
                    deadline,
                )
                .await;
            }
            for index in 0..3 {
                let accounts = if finality == "ML-DSA-65" {
                    &mut hybrid
                } else {
                    &mut classical
                };
                let request = load::sign(
                    &mut accounts[..1],
                    1,
                    &context,
                    &format!("demo{}-{index}-", trace.len()),
                )
                .pop()
                .unwrap();
                let start = std::time::Instant::now();
                let hash = client.send_native_tx(&request).await.unwrap();
                let admitted = start.elapsed().as_micros();
                let mut observers = tokio::task::JoinSet::new();
                for id in 0..validators {
                    let peer = VeraClient::new(cluster.node(id).rpc_url());
                    observers.spawn(async move {
                        loop {
                            if let Some(receipt) = peer.get_transaction_receipt(hash).await.unwrap()
                            {
                                assert!(receipt.success);
                                return (
                                    id,
                                    start.elapsed().as_micros(),
                                    receipt.block_number,
                                    receipt.block_hash,
                                );
                            }
                            assert!(start.elapsed() < deadline);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    });
                }
                let mut events = vec![];
                while let Some(event) = observers.join_next().await {
                    events.push(event.unwrap());
                }
                events.sort_by_key(|e| e.0);
                let height = events[0].2;
                assert!(events.iter().all(|e| e.2 == height && e.3 == events[0].3));
                let read = std::time::Instant::now();
                let sizes = client_reads(&url, finality, height).await;
                trace.push(json!({"scheme":finality,"events":events,"request":request.len(),"admission":admitted,"read_us":read.elapsed().as_micros(),"sizes":sizes}));
                fs::write(&path, serde_json::to_vec_pretty(&trace).unwrap()).unwrap();
            }
        }
        return;
    }
    let mut report = Report {
        validators,
        epoch_length,
        ..Report::default()
    };
    for finality in ["BLS threshold", "ML-DSA-65"] {
        if finality == "ML-DSA-65" {
            let boundary = activation::activate(
                &mut cluster,
                &keys,
                DEPLOYMENT,
                &trusted,
                epoch_length,
                deadline,
            )
            .await;
            report.boundary = Some(boundary);
        }
        let idle_from = client.block_number().await.unwrap();
        tokio::time::sleep(Duration::from_secs(idle_seconds)).await;
        let idle_to = client.block_number().await.unwrap();
        report
            .windows
            .push(window(&cluster, finality, "idle", idle_from, idle_to, 0));
        report
            .client_reads
            .push(client_reads(&url, finality, idle_to).await);

        let load_from = client.block_number().await.unwrap();
        let mut committed = 0;
        for envelope in [Envelope::Bls, Envelope::Hybrid] {
            for signers in SIGNERS {
                let accounts = match envelope {
                    Envelope::Bls => &mut classical[..signers],
                    Envelope::Hybrid => &mut hybrid[..signers],
                };
                let label = format!("{finality}-{envelope:?}-{signers}-").replace(' ', "");
                let requests = load::sign(accounts, commands as usize, &context, &label);
                let run =
                    measure(&url, finality, envelope, signers, rate, requests, deadline).await;
                committed += run.commands - run.refused - run.unfinished;
                report.runs.push(run);
            }
        }
        for repeat in 0..burst_repeats {
            let label = if repeat == 0 {
                format!("{finality}-burst-")
            } else {
                format!("{finality}-burst-{repeat}-")
            }
            .replace(' ', "");
            let requests = load::sign(&mut hybrid, burst_count, &context, &label);
            let run = measure(
                &url,
                finality,
                Envelope::Hybrid,
                32,
                burst_rate,
                requests,
                deadline,
            )
            .await;
            committed += run.commands - run.refused - run.unfinished;
            report.runs.push(run);
        }
        tokio::time::sleep(Duration::from_secs(31)).await;
        let load_to = client.block_number().await.unwrap();
        report.windows.push(window(
            &cluster, finality, "loaded", load_from, load_to, committed,
        ));
    }
    let summary = report.markdown();
    let raw = json!({ "validators": validators, "epoch_length": epoch_length, "runs": report.runs, "windows": report.windows, "client_reads": report.client_reads });
    match std::env::var_os("PQ_LOAD_SUMMARY") {
        Some(path) => {
            fs::write(&path, &summary).unwrap();
            fs::write(format!("{}.json", path.to_string_lossy()), raw.to_string()).unwrap();
        }
        None => println!("{summary}\n{raw}"),
    }
}

async fn measure(
    url: &str,
    finality: &'static str,
    envelope: Envelope,
    signers: usize,
    rate: u32,
    requests: Vec<Vec<u8>>,
    deadline: Duration,
) -> Run {
    let commands = requests.len();
    let request_bytes = requests.iter().map(Vec::len).sum::<usize>() / commands;
    let load = load_average();
    let clients = usize::try_from(setting("PQ_LOAD_CLIENTS", 1)).unwrap();
    assert!(matches!(clients, 1 | 2 | 4 | 8 | 16 | 32));
    let clients = clients.min(signers);
    assert!(signers.is_multiple_of(clients));
    let offered = load::offer(url, requests, rate, clients, deadline * 2).await;
    let refused = offered.refused;
    let (unfinished, committed, [p50, p95, p99]) =
        load::summarize(&offered.latencies, offered.span);
    Run {
        finality,
        envelope,
        signers,
        clients,
        offered_per_second: rate,
        submitted_per_second: offered.submitted_per_second,
        commands,
        refused,
        unfinished: unfinished - refused,
        request_bytes,
        committed_per_second: committed,
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
        timing: offered.timing,
        progress: offered.progress,
        load_average: load,
    }
}

/// Counter growth per block summed over the validators' last snapshots.
fn window(
    cluster: &TestCluster,
    finality: &str,
    kind: &str,
    from: u64,
    to: u64,
    committed: usize,
) -> Value {
    let mut totals = std::collections::BTreeMap::<String, f64>::new();
    let mut blocks = Vec::new();
    for index in 0..cluster.node_count() {
        let logs = &cluster.node(index).log_dir;
        let mut snapshots = snapshots::read(&logs.join("stdout.log"));
        snapshots.extend(snapshots::read(&logs.join("stderr.log")));
        snapshots.sort_by_key(|snapshot| snapshot.height);
        if let Some((counted, deltas)) = snapshots::per_block(&snapshots, from, to) {
            blocks.push(counted);
            for (key, value) in deltas {
                *totals.entry(key).or_insert(0.0) += value;
            }
        }
    }
    json!({
        "finality": finality, "kind": kind, "from": from, "to": to,
        "committed_commands": committed, "nodes_counted": blocks.len(),
        "blocks_counted": blocks, "per_block_all_nodes": totals,
        "load_average": load_average(),
    })
}

/// Response sizes of a light block and of current record evidence.
async fn client_reads(url: &str, finality: &str, height: u64) -> Value {
    let http = reqwest::Client::new();
    let call = async |method: &str, params: Value| {
        let body = http
            .post(url)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            parsed.get("result").is_some_and(|value| !value.is_null()),
            "{method}: {parsed}"
        );
        (body.len(), parsed["result"].clone())
    };
    let (light_bytes, light) = call("vera_getLightBlock", json!([format!("0x{height:x}")])).await;
    let hex_bytes = |value: &Value| {
        value
            .as_str()
            .map_or(0, |hex| hex.len().saturating_sub(2) / 2)
    };
    let (record_bytes, _) = call(
        "vera_getCurrentRecordProof",
        json!([
            vera_domain::ModuleId::Vera,
            alloy_primitives::Bytes::copy_from_slice(vera_modules::vera::administration::STATE_KEY),
            height
        ]),
    )
    .await;
    json!({
        "finality": finality, "height": height,
        "light_block_response_bytes": light_bytes,
        "block_bytes": hex_bytes(&light["block"]),
        "finalization_bytes": hex_bytes(&light["finalization"]),
        "epoch_material_bytes": hex_bytes(&light["epoch_material"]),
        "record_proof_response_bytes": record_bytes,
    })
}

fn load_average() -> Option<[f64; 3]> {
    let mut load = [0.0; 3];
    // SAFETY: `load` has room for the three samples requested.
    let read = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    (read == 3).then_some(load)
}

#[derive(Default)]
struct Report {
    validators: usize,
    epoch_length: u64,
    boundary: Option<u64>,
    runs: Vec<Run>,
    windows: Vec<Value>,
    client_reads: Vec<Value>,
}

impl Report {
    fn markdown(&self) -> String {
        let mut out = format!(
            "{} loopback validators, {} revisions per epoch.\n\n",
            self.validators, self.epoch_length
        );
        if let Some(boundary) = self.boundary {
            writeln!(out, "ML-DSA-65 finality from height {}.\n", boundary + 1).unwrap();
        }
        out.push_str(
            "| Finality | Envelope | Signers | Target/s | Sent/s | Commands | Refused | Unfinished | Request bytes | Committed/s | p50 ms | p95 ms | p99 ms | Blocks | Load average 1/5/15 |\n\
             | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n",
        );
        for run in &self.runs {
            writeln!(
                out,
                "| {} | {:?} | {} | {} | {:.1} | {} | {} | {} | {} | {:.1} | {:.0} | {:.0} | {:.0} | {} | {} |",
                run.finality,
                run.envelope,
                run.signers,
                run.offered_per_second,
                run.submitted_per_second,
                run.commands,
                run.refused,
                run.unfinished,
                run.request_bytes,
                run.committed_per_second,
                run.p50_ms,
                run.p95_ms,
                run.p99_ms,
                run.timing.blocks,
                load_text(run.load_average),
            )
            .unwrap();
        }
        out.push_str(
            "\n| Run | Finality | Clients | Submission ms | Receipts first observed after submission | Drain ms |\n\
             | ---: | --- | ---: | ---: | ---: | ---: |\n",
        );
        for (index, run) in self.runs.iter().enumerate() {
            writeln!(
                out,
                "| {} | {} | {} | {:.1} | {} | {:.1} |",
                index + 1,
                run.finality,
                run.clients,
                run.timing.submission_ms,
                run.timing.receipts_after_submission,
                run.timing.drain_ms,
            )
            .unwrap();
        }
        out.push_str(
            "\n| Finality | Window | Blocks counted per node | Commands | All validators' outbound bytes per block | Vote messages sent per block | Certificate messages sent per block | Load average 1/5/15 |\n\
             | --- | --- | --- | ---: | ---: | ---: | ---: | --- |\n",
        );
        for window in &self.windows {
            let totals = window["per_block_all_nodes"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            let sum = |predicate: &dyn Fn(&str) -> bool| -> f64 {
                totals
                    .iter()
                    .filter(|(key, _)| predicate(&key.to_lowercase()))
                    .filter_map(|(_, value)| value.as_f64())
                    .sum()
            };
            if window["nodes_counted"] != self.validators {
                writeln!(
                    out,
                    "| {} | {} | {} | {} | incomplete | incomplete | incomplete | — |",
                    window["finality"].as_str().unwrap_or_default(),
                    window["kind"].as_str().unwrap_or_default(),
                    window["blocks_counted"],
                    window["committed_commands"]
                )
                .unwrap();
                continue;
            }
            let outbound = sum(&|key| key.contains("outbound_bandwidth"));
            let votes = sum(&|key| key.contains("messages_sent") && key.contains("\"data_0\""));
            let certificates =
                sum(&|key| key.contains("messages_sent") && key.contains("\"data_1\""));
            let load = window["load_average"]
                .as_array()
                .map(|values| values.iter().filter_map(Value::as_f64).collect::<Vec<_>>());
            writeln!(
                out,
                "| {} | {} | {} | {} | {:.0} | {:.1} | {:.1} | {} |",
                window["finality"].as_str().unwrap_or_default(),
                window["kind"].as_str().unwrap_or_default(),
                window["blocks_counted"],
                window["committed_commands"],
                outbound,
                votes,
                certificates,
                load.and_then(|values| values.try_into().ok())
                    .map_or("unavailable".into(), |values: [f64; 3]| load_text(Some(
                        values
                    ))),
            )
            .unwrap();
        }
        out.push_str(
            "\n| Finality | Height | Light block response bytes | Block bytes | Finalization bytes | Epoch material bytes | Record proof response bytes |\n\
             | --- | ---: | ---: | ---: | ---: | ---: | ---: |\n",
        );
        for read in &self.client_reads {
            writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                read["finality"].as_str().unwrap_or_default(),
                read["height"],
                read["light_block_response_bytes"],
                read["block_bytes"],
                read["finalization_bytes"],
                read["epoch_material_bytes"],
                read["record_proof_response_bytes"],
            )
            .unwrap();
        }
        out
    }
}

fn load_text(load: Option<[f64; 3]>) -> String {
    load.map_or("unavailable".into(), |[one, five, fifteen]| {
        format!("{one:.2} / {five:.2} / {fifteen:.2}")
    })
}

async fn measure_idle(cluster: &TestCluster, height: u64, seconds: u64, storage: bool) {
    if !storage {
        tokio::time::sleep(Duration::from_secs(seconds)).await;
        return;
    }
    #[cfg(not(unix))]
    panic!("idle storage accounting requires Unix file allocation metrics");

    #[cfg(unix)]
    {
        let start = tokio::time::Instant::now();
        sample_storage(cluster, height, "before", 0).await;
        for offset in (3600..seconds).step_by(3600) {
            tokio::time::sleep_until(start + Duration::from_secs(offset)).await;
            sample_storage(cluster, height, "during", start.elapsed().as_secs()).await;
        }
        tokio::time::sleep_until(start + Duration::from_secs(seconds)).await;
        sample_storage(cluster, height, "after", start.elapsed().as_secs()).await;
    }
}

#[cfg(unix)]
async fn sample_storage(
    cluster: &TestCluster,
    height: u64,
    phase: &'static str,
    elapsed_secs: u64,
) -> Vec<Option<u64>> {
    let roots: Vec<_> = (0..cluster.node_count())
        .map(|i| cluster.node(i).data_dir.clone())
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut allocated = Vec::with_capacity(roots.len());
        for (node, root) in roots.iter().enumerate() {
            for component in ["commonware", "history", "logs"] {
                let usage = vera_e2e::storage::storage_usage(&root.join(component));
                if component == "commonware" {
                    allocated.push(usage.as_ref().ok().map(|u| u.allocated_file_bytes));
                }
                let (usage, error) = match usage {
                    Ok(value) => (
                        Some(json!({
                            "logical_bytes": value.logical_bytes,
                            "allocated_file_bytes": value.allocated_file_bytes,
                            "regular_files": value.regular_files,
                        })),
                        None,
                    ),
                    Err(error) => (None, Some(error.to_string())),
                };
                eprintln!(
                    "{}",
                    json!({
                        "kind": "idle_storage", "height": height, "phase": phase,
                        "elapsed_secs": elapsed_secs, "node": node, "component": component,
                        "usage": usage, "error": error,
                    })
                );
            }
        }
        allocated
    })
    .await
    .expect("idle storage sampler")
}

#[cfg(not(unix))]
async fn check_maintenance(
    _: &TestCluster,
    _: u64,
    _: &vera_domain::Mldsa65EpochTrust,
    _: vera_domain::ConsensusPublicKey,
) {
    panic!("maintenance measurements require Unix file allocation metrics");
}

#[cfg(unix)]
async fn check_maintenance(
    cluster: &TestCluster,
    height: u64,
    epoch: &vera_domain::Mldsa65EpochTrust,
    trusted: vera_domain::ConsensusPublicKey,
) {
    use tokio::time::{Instant, sleep, timeout};
    use vera_domain::FinalityTrust as _;

    let start = Instant::now();
    let next = height + 1;
    sample_storage(cluster, height, "initial", 0).await;
    sleep(Duration::from_secs(180)).await;
    let peers: Vec<_> = (0..cluster.node_count())
        .map(|i| VeraClient::new(cluster.node(i).rpc_url()))
        .collect();
    for peer in &peers {
        assert_eq!(peer.block_number().await.unwrap(), height);
    }
    let before = sample_storage(cluster, height, "idle", start.elapsed().as_secs()).await;
    assert!(before.iter().all(Option::is_some));
    timeout(Duration::from_secs(420), async {
        for peer in &peers {
            while peer.block_number().await.unwrap() == height {
                sleep(Duration::from_millis(250)).await;
            }
        }
    })
    .await
    .expect("all validators must finalize maintenance");

    let mut agreed = None;
    for (i, peer) in peers.iter().enumerate() {
        assert_eq!(peer.block_number().await.unwrap(), next);
        let light = vera_light_client::ProofClient::new(&cluster.node(i).rpc_url(), trusted)
            .unwrap()
            .get_light_block(next)
            .await
            .unwrap();
        let block = epoch.finalized_block(&light).unwrap();
        assert_eq!(block.height, next);
        assert!(block.txs.is_empty());
        assert_eq!(*agreed.get_or_insert(block.id()), block.id());
    }

    // Journal pruning runs asynchronously after finalization.
    timeout(Duration::from_secs(30), async {
        loop {
            sleep(Duration::from_secs(1)).await;
            let after =
                sample_storage(cluster, next, "maintenance", start.elapsed().as_secs()).await;
            if after
                .iter()
                .zip(&before)
                .all(|(new, old)| matches!((new, old), (Some(a), Some(b)) if a < b))
            {
                return;
            }
        }
    })
    .await
    .expect("each validator must reclaim Commonware storage");
}
