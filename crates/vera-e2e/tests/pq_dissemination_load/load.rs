//! Offer pre-signed commands at a fixed rate and time each from submission to
//! the first moment node 0 reports its block finalized.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use alloy_primitives::B256;
use alloy_sol_types::SolCall;
use rand10::{SeedableRng, rngs::StdRng};
use serde::Serialize;
use tokio::time::Instant;
use vera_client::{ACP_ADDRESS, BlsSigner, VeraClient};
use vera_crypto::mldsa65::SigningKey;
use vera_domain::HybridSigningContext;
use vera_modules::acp::abi::IAcp;

/// A signer of the workload: classical, or enrolled with an ML-DSA-65 key.
pub(super) struct Account {
    pub(super) bls: BlsSigner,
    pub(super) mldsa: Option<SigningKey>,
    pub(super) next: u64,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(super) enum Envelope {
    Bls,
    Hybrid,
}

#[derive(Debug, Serialize)]
pub(super) struct Run {
    pub(super) finality: &'static str,
    pub(super) envelope: Envelope,
    pub(super) signers: usize,
    pub(super) clients: usize,
    pub(super) offered_per_second: u32,
    pub(super) submitted_per_second: f64,
    pub(super) commands: usize,
    pub(super) refused: usize,
    pub(super) unfinished: usize,
    pub(super) request_bytes: usize,
    pub(super) committed_per_second: f64,
    pub(super) p50_ms: f64,
    pub(super) p95_ms: f64,
    pub(super) p99_ms: f64,
    #[serde(flatten)]
    pub(super) timing: Timing,
    pub(super) progress: Vec<FinalizedHeight>,
    pub(super) load_average: Option<[f64; 3]>,
}

/// Sign `count` ACP policy creations round-robin across `accounts`, before timing.
pub(super) fn sign(
    accounts: &mut [Account],
    count: usize,
    context: &HybridSigningContext,
    label: &str,
) -> Vec<Vec<u8>> {
    let mut rng = StdRng::seed_from_u64(count as u64);
    (0..count)
        .map(|index| {
            let account = &mut accounts[index % accounts.len()];
            let calldata = IAcp::createPolicyCall {
                policy: format!("name: {label}{index}\nresources:\n  - name: file\n")
                    .into_bytes()
                    .into(),
                marshalType: 1,
                nonce: B256::from(alloy_primitives::U256::from(index)),
            }
            .abi_encode()
            .into();
            let sequence = account.next;
            account.next += 1;
            match &account.mldsa {
                Some(key) => account
                    .bls
                    .sign_hybrid_native_tx_with_sequence(
                        ACP_ADDRESS,
                        calldata,
                        sequence,
                        context,
                        key,
                        &mut rng,
                    )
                    .unwrap(),
                None => account
                    .bls
                    .sign_native_tx_with_sequence(ACP_ADDRESS, calldata, sequence)
                    .unwrap(),
            }
        })
        .collect()
}

/// Heights observed together by the polling client share a timestamp.
#[derive(Debug, Serialize)]
pub(super) struct FinalizedHeight {
    height: u64,
    #[serde(rename = "elapsed_ms", serialize_with = "milliseconds")]
    elapsed: Duration,
    receipts: usize,
}

fn milliseconds<S: serde::Serializer>(
    elapsed: &Duration,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u128(elapsed.as_millis())
}

fn progress(
    seen: &BTreeMap<u64, Instant>,
    started: Instant,
    start_height: u64,
    receipts: &[Option<u64>],
) -> Vec<FinalizedHeight> {
    let mut counts = BTreeMap::new();
    for height in receipts.iter().flatten() {
        *counts.entry(*height).or_insert(0) += 1;
    }
    let Some(&last) = counts.keys().next_back() else {
        return Vec::new();
    };
    seen.range(..=last)
        .filter(|(height, _)| **height > start_height)
        .map(|(&height, &observed)| FinalizedHeight {
            height,
            elapsed: observed.saturating_duration_since(started),
            receipts: counts.get(&height).copied().unwrap_or_default(),
        })
        .collect()
}

#[derive(Debug, Serialize)]
pub(super) struct Timing {
    pub(super) blocks: usize,
    pub(super) submission_ms: f64,
    pub(super) drain_ms: f64,
    pub(super) receipts_after_submission: usize,
}

fn timing(progress: &[FinalizedHeight], submission: Duration, span: Duration) -> Timing {
    Timing {
        blocks: progress.len(),
        submission_ms: submission.as_secs_f64() * 1000.0,
        drain_ms: span.saturating_sub(submission).as_secs_f64() * 1000.0,
        receipts_after_submission: progress
            .iter()
            .filter(|sample| sample.elapsed > submission)
            .map(|sample| sample.receipts)
            .sum(),
    }
}

/// Submit `requests` evenly over time and wait for every accepted one to finalize.
pub(super) async fn offer(
    url: &str,
    requests: Vec<Vec<u8>>,
    per_second: u32,
    clients: usize,
    deadline: Duration,
) -> Offered {
    let client = VeraClient::new(url.to_owned());
    let start_height = client
        .node_status()
        .await
        .unwrap()
        .finalized_height
        .unwrap();
    // Anchor the first poll so a height jump at startup is accounted for.
    let first_seen = Arc::new(Mutex::new(BTreeMap::from([(start_height, Instant::now())])));
    let watcher = tokio::spawn(watch_finality(
        VeraClient::new(url.to_owned()),
        first_seen.clone(),
    ));
    let interval = Duration::from_secs(1) / per_second;
    let senders: Vec<_> = std::iter::once(client)
        .chain((1..clients).map(|_| VeraClient::new(url.to_owned())))
        .collect();
    let mut submissions = vec![None; requests.len()];
    let started = Instant::now();
    // Signing is round-robin. Each sender owns complete signer sequences.
    let batches = futures::future::join_all(senders.iter().enumerate().map(|(lane, sender)| {
        let requests = &requests;
        async move {
            let mut batch = Vec::with_capacity(requests.len().div_ceil(clients));
            for index in (lane..requests.len()).step_by(clients) {
                tokio::time::sleep_until(started + interval * index as u32).await;
                let submitted = Instant::now();
                if let Ok(hash) = sender.send_native_tx(&requests[index]).await {
                    batch.push((index, hash, submitted));
                }
            }
            batch
        }
    }))
    .await;
    let submission_span = started.elapsed();
    for (index, hash, submitted) in batches.into_iter().flatten() {
        submissions[index] = Some((hash, submitted));
    }
    let refused = submissions.iter().filter(|entry| entry.is_none()).count();
    let mut heights = vec![None; submissions.len()];
    let wait_until = Instant::now() + deadline;
    for (slot, entry) in heights.iter_mut().zip(&submissions) {
        let Some((hash, _)) = entry else { continue };
        while Instant::now() < wait_until {
            if let Ok(Some(receipt)) = senders[0].get_transaction_receipt(*hash).await {
                assert!(receipt.success, "policy creation reverted: {hash:?}");
                *slot = Some(receipt.block_number);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    watcher.abort();
    let seen = first_seen.lock().unwrap();
    let progress = progress(&seen, started, start_height, &heights);
    let mut span = Duration::ZERO;
    let latencies = submissions
        .iter()
        .zip(heights)
        .map(|(entry, height)| {
            let (_, submitted) = (*entry)?;
            let finalized = *seen.range(height?..).next()?.1;
            span = span.max(finalized.saturating_duration_since(started));
            Some(finalized.saturating_duration_since(submitted))
        })
        .collect();
    Offered {
        latencies,
        submitted_per_second: submissions.len() as f64 / submission_span.as_secs_f64(),
        refused,
        timing: timing(&progress, submission_span, span),
        progress,
        span,
    }
}

/// What one offered run observed.
pub(super) struct Offered {
    pub(super) submitted_per_second: f64,
    pub(super) latencies: Vec<Option<Duration>>,
    pub(super) refused: usize,
    pub(super) timing: Timing,
    pub(super) progress: Vec<FinalizedHeight>,
    /// From the first submission to the last observed finalization.
    pub(super) span: Duration,
}

/// Record when each finalized height is first observed, every 10 ms.
async fn watch_finality(client: VeraClient, seen: Arc<Mutex<BTreeMap<u64, Instant>>>) {
    loop {
        if let Ok(Some(height)) = client
            .node_status()
            .await
            .map(|status| status.finalized_height)
        {
            let now = Instant::now();
            let mut seen = seen.lock().unwrap();
            let floor = seen.last_key_value().map_or(height, |(last, _)| last + 1);
            for missed in floor..=height {
                seen.entry(missed).or_insert(now);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Quantiles of the finished commands and their rate from the first submission
/// to the last finalization.
pub(super) fn summarize(latencies: &[Option<Duration>], span: Duration) -> (usize, f64, [f64; 3]) {
    let mut finished: Vec<_> = latencies.iter().flatten().copied().collect();
    finished.sort_unstable();
    let unfinished = latencies.len() - finished.len();
    if finished.is_empty() {
        return (unfinished, 0.0, [f64::NAN; 3]);
    }
    let quantile = |percent: usize| {
        let index = (finished.len() * percent).div_ceil(100) - 1;
        finished[index].as_secs_f64() * 1000.0
    };
    let rate = finished.len() as f64 / span.as_secs_f64();
    (unfinished, rate, [quantile(50), quantile(95), quantile(99)])
}

#[test]
fn progress_tracks_empty_heights_and_stops_at_the_last_receipt() {
    let start = Instant::now();
    let first = start + Duration::from_millis(10);
    let next = first + Duration::from_millis(510);
    let seen = BTreeMap::from([(62, start), (63, first), (64, next), (65, next), (66, next)]);
    let samples = progress(&seen, start, 62, &[Some(65), None, Some(65), Some(63)]);
    let rows: Vec<_> = samples
        .iter()
        .map(|s| (s.height, s.elapsed.as_millis(), s.receipts))
        .collect();
    assert_eq!(rows, [(63, 10, 1), (64, 520, 0), (65, 520, 2)]);
    assert_eq!(
        serde_json::to_value(&samples).unwrap()[1]["elapsed_ms"],
        520
    );
    let measured = timing(&samples, Duration::from_millis(10), next - start);
    assert_eq!(measured.blocks, 3);
    assert_eq!(measured.receipts_after_submission, 2);
    assert_eq!(measured.drain_ms, 510.0);
    let early = timing(&samples, Duration::from_secs(1), next - start);
    assert_eq!(early.drain_ms, 0.0);
    assert_eq!(early.receipts_after_submission, 0);
    assert!(progress(&seen, start, 62, &[None]).is_empty());
}
