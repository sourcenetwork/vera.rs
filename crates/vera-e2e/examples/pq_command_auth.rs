//! Hybrid BLS + ML-DSA-65 command authentication: the per-command envelope
//! against measurement-only signed batches of 1, 8 and 32 commands.
//!
//! Run with `cargo run --release -p vera-e2e --features post-quantum --example
//! pq_command_auth [rounds] [commands per round]`. JSON lines go to stdout and a
//! Markdown summary to the file named by `PQ_COMMAND_AUTH_SUMMARY`, if set.
//! See docs/post-quantum-measurements.md for the model and the budgets.

#[path = "pq_command_auth/batch.rs"]
mod batch;
#[path = "pq_command_auth/report.rs"]
mod report;
#[path = "pq_command_auth/schedule.rs"]
mod schedule;
#[path = "pq_command_auth/workload.rs"]
mod workload;

use std::time::Duration;

use serde_json::json;
use workload::{Fixture, Method, measure};

const SIGNERS: [usize; 3] = [1, 8, 32];
const RATES: [u32; 3] = [100, 1_000, 10_000];
const METHODS: [Method; 6] = [
    Method::PerCommand,
    Method::Batch {
        limit: 1,
        flush_ms: 0,
    },
    Method::Batch {
        limit: 8,
        flush_ms: 5,
    },
    Method::Batch {
        limit: 8,
        flush_ms: 20,
    },
    Method::Batch {
        limit: 32,
        flush_ms: 5,
    },
    Method::Batch {
        limit: 32,
        flush_ms: 20,
    },
];

fn main() {
    if cfg!(debug_assertions) {
        eprintln!("warning: timings of a debug build are not comparable; use --release");
    }
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|value| {
            value
                .parse()
                .expect("usage: pq_command_auth [rounds] [commands]")
        })
        .collect();
    let rounds = args.first().copied().unwrap_or(3);
    let count = args.get(1).copied().unwrap_or(1024);
    assert!(
        rounds > 0 && count >= 64,
        "at least one round of 64 commands"
    );
    let started = report::host(rounds, count);
    println!("{}", json!({ "kind": "configuration", "host": started }));
    let primitives = workload::primitives(&Fixture::new(64, 1), 201);
    println!("{}", json!({ "kind": "primitives", "cpu_us": primitives }));
    let mut rows = Vec::new();
    for signers in SIGNERS {
        let fixture = Fixture::new(count, signers);
        for rate in RATES {
            let interval = Duration::from_secs(1) / rate;
            for method in METHODS {
                std::hint::black_box(measure(&fixture, interval, method, 64));
            }
            let mut results: Vec<Vec<_>> = METHODS.iter().map(|_| Vec::new()).collect();
            for round in 0..rounds {
                for offset in 0..METHODS.len() {
                    let index = (round + offset) % METHODS.len();
                    let result = measure(&fixture, interval, METHODS[index], count);
                    println!(
                        "{}",
                        json!({
                            "kind": "round", "signers": signers, "rate": rate,
                            "round": round, "method": METHODS[index], "measurements": result,
                        })
                    );
                    results[index].push(result);
                }
            }
            rows.extend(report::rows(signers, rate, &METHODS, &results));
        }
    }
    let finished = report::host(rounds, count);
    let summary = report::markdown(&started, &finished, &primitives, &rows);
    println!(
        "{}",
        json!({ "kind": "summary", "host": finished, "rows": rows })
    );
    if let Some(path) = std::env::var_os("PQ_COMMAND_AUTH_SUMMARY") {
        std::fs::write(path, &summary).expect("write the summary");
    } else {
        eprintln!("{summary}");
    }
}
