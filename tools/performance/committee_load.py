"""Compare validator counts on fresh, sequential loopback deployments."""
import argparse
import csv
import hashlib
from itertools import groupby
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
TEST = "bls_and_mldsa65_finality_under_the_same_load"
SIZES = (4, 7, 10, 16)


def write_intervals(result, path):
    """Group heights seen in one poll. The first observation has no preceding interval."""
    epoch = result["epoch_length"]
    with path.open("w", newline="") as stream:
        rows = csv.writer(stream)
        rows.writerow(["finality", "envelope", "signers", "offered_per_second",
                       "first_height", "last_height", "crosses_epoch", "gap_ms", "receipts", "run"])
        for index, run in enumerate(result["runs"], 1):
            previous = None
            for elapsed, items in groupby(run["progress"], key=lambda item: item["elapsed_ms"]):
                group = list(items)
                first, last = group[0]["height"], group[-1]["height"]
                gap = "" if previous is None else elapsed - previous
                rows.writerow([run["finality"], run["envelope"], run["signers"],
                               run["offered_per_second"], first, last,
                               (first - 1) // epoch != last // epoch, gap,
                               sum(item["receipts"] for item in group), index])
                previous = elapsed


def validate(result, nodes, rate, seconds, burst_rate, burst_count, epoch_length=64, burst_repeats=1,
             clients=1):
    if result["epoch_length"] != epoch_length:
        raise ValueError("unexpected epoch length")
    if result["validators"] != nodes:
        raise ValueError("unexpected committee size")
    expected = [
        (envelope, signers, rate, rate * seconds)
        for envelope in ("Bls", "Hybrid") for signers in (1, 8, 32)
    ] + [("Hybrid", 32, burst_rate, burst_count)] * burst_repeats
    failed = []
    for phase in ("BLS threshold", "ML-DSA-65"):
        runs = [run for run in result["runs"] if run["finality"] == phase]
        if [(r["envelope"], r["signers"], r["offered_per_second"], r["commands"])
                for r in runs] != expected:
            raise ValueError(f"{phase}: missing or unexpected measurements")
        for run in runs:
            if run["clients"] != min(clients, run["signers"]):
                raise ValueError(f"{phase}: unexpected client count")
            observed = sum(item["receipts"] for item in run["progress"])
            if observed + run["refused"] + run["unfinished"] != run["commands"]:
                failed.append(f"{phase}: incomplete finality observations")
            if run["refused"] or run["unfinished"]:
                failed.append(f"{phase} {run['envelope']} {run['signers']} signers: "
                              f"{run['refused']} refused, {run['unfinished']} unfinished")
        windows = [w for w in result["windows"] if w["finality"] == phase]
        if [w["kind"] for w in windows] != ["idle", "loaded"]:
            raise ValueError(f"{phase}: missing measurement window")
        for window in windows:
            if window["nodes_counted"] != nodes:
                failed.append(f"{phase} {window['kind']}: incomplete validator counters")
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--nodes", type=int, choices=SIZES, nargs="+", default=SIZES)
    parser.add_argument("--epoch-length", type=int, choices=(64, 128), default=64)
    parser.add_argument("--rate", type=int, default=100)
    parser.add_argument("--clients", type=int, choices=(1, 2, 4, 8, 16, 32), default=1,
                        help="maximum concurrent submitters, capped at the signer count")
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--burst-rate", type=int, default=2000)
    parser.add_argument("--burst-count", type=int, default=2048)
    parser.add_argument("--burst-repeats", type=int, choices=range(1, 21), default=1)
    args = parser.parse_args()
    if len(set(args.nodes)) != len(args.nodes):
        parser.error("choose each validator count once")
    if not all(1 <= n <= 100_000 for n in (
            args.rate, args.seconds, args.rate * args.seconds, args.burst_rate, args.burst_count)):
        parser.error("rates and command counts must be between 1 and 100000")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PQ_", "VERA_TRACE"))}
    target = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    binary = target / "release/verad"
    env.update(CARGO_TARGET_DIR=str(target), VERAD_BINARY=str(binary),
               PQ_LOAD_CLIENTS=str(args.clients),
               PQ_LOAD_EPOCH_LENGTH=str(args.epoch_length),
               PQ_LOAD_RATE=str(args.rate), PQ_LOAD_SECONDS=str(args.seconds),
               PQ_BURST_REPEATS=str(args.burst_repeats),
               PQ_BURST_RATE=str(args.burst_rate), PQ_BURST_COMMANDS=str(args.burst_count))
    env.setdefault("VERA_E2E_DEADLINE_SCALE", "4")
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "verad"],
                   cwd=ROOT, env=env, check=True)
    with (output / "provenance.txt").open("w") as stream:
        for cmd in (["git", "rev-parse", "HEAD"], ["git", "status", "--short"],
                    ["rustc", "-Vv"], ["uname", "-sm"]):
            subprocess.run(cmd, cwd=ROOT, stdout=stream, check=True)
        for path in (ROOT / "Cargo.lock", binary):
            print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, file=stream)
    failures = []
    for nodes in args.nodes:
        print(f"Starting {nodes} validators", flush=True)
        report = output / f"{nodes}.md"
        env.update(PQ_LOAD_VALIDATORS=str(nodes), PQ_LOAD_SUMMARY=str(report))
        with (output / f"{nodes}.log").open("w") as log:
            subprocess.run(["cargo", "test", "--release", "--locked", "-p", "vera-e2e",
                            "--features", "post-quantum", "--test", "pq_dissemination_load",
                            TEST, "--", "--ignored", "--exact", "--nocapture"],
                           cwd=ROOT, env=env, check=True, stdout=log, stderr=subprocess.STDOUT)
        result = json.loads(report.with_suffix(".md.json").read_text())
        issues = validate(result, nodes, args.rate, args.seconds, args.burst_rate,
                          args.burst_count, args.epoch_length, args.burst_repeats, args.clients)
        write_intervals(result, output / f"{nodes}-intervals.csv")
        failures.extend(f"{nodes} validators: {issue}" for issue in issues)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
