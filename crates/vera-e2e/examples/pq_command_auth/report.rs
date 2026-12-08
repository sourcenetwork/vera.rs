//! Aggregate rounds into one row per method and judge each row against the budgets.

use std::{fmt::Write as _, process::Command, time::Duration};

use serde::Serialize;

use super::workload::{Measurements, Method, quantiles};

/// A batch row counts as cheaper only below this share of the per-command
/// row, so that equal costs measured with noise do not pass.
const MATERIAL: f64 = 0.9;

#[derive(Serialize)]
pub(super) struct Host {
    revision: Option<String>,
    worktree_clean: Option<bool>,
    rustc: Option<String>,
    host: Option<String>,
    cpu: Option<String>,
    load_average: Option<[f64; 3]>,
    rounds: usize,
    commands_per_round: usize,
    calldata_bytes: usize,
}

pub(super) fn host(rounds: usize, commands_per_round: usize) -> Host {
    Host {
        revision: run("git", &["rev-parse", "HEAD"]),
        worktree_clean: run("git", &["status", "--porcelain"]).map(|status| status.is_empty()),
        rustc: run("rustc", &["--version"]),
        host: run("uname", &["-smr"]),
        cpu: cpu_model(),
        load_average: load_average(),
        rounds,
        commands_per_round,
        calldata_bytes: super::workload::CALLDATA_BYTES,
    }
}

#[derive(Serialize)]
pub(super) struct Row {
    signers: usize,
    rate: u32,
    method: String,
    flush_ms: Option<u64>,
    mean_batch: f64,
    bytes_per_command: f64,
    author_proof_bytes: f64,
    sign_us_per_command: f64,
    verify_us_per_command: f64,
    p50_ms: f64,
    p99_ms: f64,
    p99_fill_ms: f64,
    p99_added_ms: f64,
    fewer_bytes: bool,
    less_verification: bool,
    within_budget: Option<bool>,
}

/// One row per method. CPU and bytes are medians across rounds; latency
/// quantiles pool every command; added latency pairs each command with the
/// same command under the per-command envelope in the same round.
pub(super) fn rows(
    signers: usize,
    rate: u32,
    methods: &[Method],
    results: &[Vec<Measurements>],
) -> Vec<Row> {
    let baseline = &results[0];
    let base_bytes = median(baseline.iter().map(|m| m.encoded_bytes_per_command));
    let base_verify = median(baseline.iter().map(|m| m.verification_cpu_us_per_command));
    methods
        .iter()
        .zip(results)
        .map(|(method, rounds)| {
            let mut added: Vec<Duration> = rounds
                .iter()
                .zip(baseline)
                .flat_map(|(this, base)| {
                    this.authenticated_ns
                        .iter()
                        .zip(&base.authenticated_ns)
                        .map(|(this, base)| Duration::from_nanos(this.saturating_sub(*base)))
                })
                .collect();
            let mut latency: Vec<Duration> = rounds
                .iter()
                .flat_map(|round| round.authenticated_ns.iter().copied())
                .map(Duration::from_nanos)
                .collect();
            let bytes = median(rounds.iter().map(|m| m.encoded_bytes_per_command));
            let verify = median(rounds.iter().map(|m| m.verification_cpu_us_per_command));
            let p99_added = quantiles(&mut added).p99;
            let latency = quantiles(&mut latency);
            let first = method != &Method::PerCommand;
            Row {
                signers,
                rate,
                method: method.label(),
                flush_ms: method.flush_ms(),
                mean_batch: median(
                    rounds
                        .iter()
                        .map(|m| m.commands as f64 / m.dispatches as f64),
                ),
                bytes_per_command: bytes,
                author_proof_bytes: median(rounds.iter().map(|m| m.author_proof_bytes)),
                sign_us_per_command: median(rounds.iter().map(|m| m.signing_cpu_us_per_command)),
                verify_us_per_command: verify,
                p50_ms: latency.p50,
                p99_ms: latency.p99,
                p99_fill_ms: median(rounds.iter().map(|m| m.fill_ms.p99)),
                p99_added_ms: p99_added,
                fewer_bytes: first && bytes < MATERIAL * base_bytes,
                less_verification: first && verify < MATERIAL * base_verify,
                within_budget: method.flush_ms().map(|budget| p99_added <= budget as f64),
            }
        })
        .collect()
}

pub(super) fn markdown(
    started: &Host,
    finished: &Host,
    primitives: &[(&str, f64)],
    rows: &[Row],
) -> String {
    let mut out = String::new();
    let load = |host: &Host| {
        host.load_average
            .map_or("unavailable".into(), |[one, five, fifteen]| {
                format!("{one:.2} / {five:.2} / {fifteen:.2}")
            })
    };
    writeln!(
        out,
        "Revision `{}` (clean worktree: {}), {}, {}, {}.\n\
         {} interleaved rounds of {} commands with {}-byte calldata per row.\n\
         Load average (1 / 5 / 15 min): {} at start, {} at end.\n",
        started.revision.as_deref().unwrap_or("unknown"),
        started
            .worktree_clean
            .map_or("unknown".into(), |clean| clean.to_string()),
        started.cpu.as_deref().unwrap_or("unknown CPU"),
        started.host.as_deref().unwrap_or("unknown host"),
        started.rustc.as_deref().unwrap_or("unknown rustc"),
        started.rounds,
        started.commands_per_round,
        started.calldata_bytes,
        load(started),
        load(finished),
    )
    .unwrap();
    out.push_str("| Primitive | Thread CPU µs (median) |\n| --- | ---: |\n");
    for (name, micros) in primitives {
        writeln!(out, "| {name} | {micros:.1} |").unwrap();
    }
    out.push('\n');
    out.push_str(
        "| Signers | Offered/s | Method | Mean batch | Bytes/command | Author proof bytes | Sign µs/command | Verify µs/command | p50 ms | p99 ms | p99 added ms | Fewer bytes | Less verification | Added within flush |\n\
         | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |\n",
    );
    for row in rows {
        let yes = |value: bool| if value { "yes" } else { "no" };
        let first = row.method != "per command";
        writeln!(
            out,
            "| {} | {} | {} | {:.2} | {:.1} | {:.0} | {:.1} | {:.1} | {:.2} | {:.2} | {:.2} | {} | {} | {} |",
            row.signers,
            row.rate,
            row.method,
            row.mean_batch,
            row.bytes_per_command,
            row.author_proof_bytes,
            row.sign_us_per_command,
            row.verify_us_per_command,
            row.p50_ms,
            row.p99_ms,
            row.p99_added_ms,
            if first { yes(row.fewer_bytes) } else { "—" },
            if first { yes(row.less_verification) } else { "—" },
            row.within_budget.map_or("—", yes),
        )
        .unwrap();
    }
    out
}

fn median(values: impl Iterator<Item = f64>) -> f64 {
    let mut values: Vec<f64> = values.collect();
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    }
}

fn load_average() -> Option<[f64; 3]> {
    let mut load = [0.0; 3];
    // SAFETY: `load` has room for the three samples requested.
    let read = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    (read == 3).then_some(load)
}

fn run(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn cpu_model() -> Option<String> {
    if cfg!(target_os = "macos") {
        return run("sysctl", &["-n", "machdep.cpu.brand_string"]);
    }
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()?
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == "model name").then(|| value.trim().to_owned())
        })
}
