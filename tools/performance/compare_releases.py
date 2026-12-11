#!/usr/bin/env python3
"""Run matched, interleaved loopback workloads with each release's own driver."""

import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from record import digest


def measure(binary_dir, output, label, count, rate):
    node = binary_dir / "verad"
    driver = binary_dir / "operation_baseline"
    output.mkdir()
    environment = dict(
        os.environ,
        VERAD_BINARY=str(node),
        VERA_E2E_DIR=str(output),
        VERA_E2E_KEEP="0",
        VERA_E2E_DEADLINE_SCALE="4",
    )
    arguments = [str(count), str(rate), "128", "1", "normal", "100", "192"]
    log = output / "workload.jsonl"
    with log.open("w") as stdout, (output / "stderr.log").open("w") as stderr:
        subprocess.run(
            [str(driver), *arguments],
            env=environment,
            stdout=stdout,
            stderr=stderr,
            check=True,
            timeout=600,
        )
    records = {}
    with log.open() as stream:
        for line in stream:
            entry = json.loads(line)
            if entry["kind"] in {"configuration", "summary", "verification", "recovery"}:
                records[entry["kind"]] = entry
    configuration = records["configuration"]
    summary = records["summary"]
    verification = records["verification"]
    recovery = records["recovery"]
    if (
        configuration["nodes"] != 4
        or summary["offered"] != count
        or summary["completed_workflows"] != count
        or summary["verification_failures"]
        or verification["replicas"] != 4
        or verification["verified"] != count
        or verification["unresolved"]
        or recovery["inspected_operations"] != count
        or recovery["receipt_mismatches"]
        or recovery["state_mismatches"]
    ):
        raise ValueError(f"{label}: workload or recovery failed; see {log}")
    return {
        "node_sha256": digest(node),
        "driver_sha256": digest(driver),
        "confirmed_per_second": summary["confirmed_per_second"],
        "receipt_p95_ms": summary["scheduled_to_certified_receipt_ms"]["p95"],
        "workflow_p95_ms": summary["scheduled_to_workflow_ms"]["p95"],
        "permission_read_p95_ms": summary["permission_read_ms"]["p95"],
        "restart_to_probe_ms": recovery["restart_to_probe_observed_ms"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--count", default=600, type=int)
    parser.add_argument("--rate", default=40, type=int)
    args = parser.parse_args()
    if args.count < 1 or args.rate < 1:
        parser.error("count and rate must be positive")
    output = args.output.resolve()
    output.mkdir(parents=True)
    paths = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    results = {label: [] for label in paths}
    for index, label in enumerate(("baseline", "candidate", "candidate", "baseline"), 1):
        print(f"Measuring {index}: {label}", flush=True)
        results[label].append(
            measure(paths[label], output / f"{index}-{label}", label, args.count, args.rate)
        )
        (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")

    lines = [
        f"Four loopback validators, {args.count} certified registrations per run "
        f"at {args.rate}/s. Two runs per version, medians shown.",
        "",
        "| Metric | Vera 0.2.0 | Vera candidate |",
        "| --- | ---: | ---: |",
    ]
    for title, key in (
        ("Committed registrations/s", "confirmed_per_second"),
        ("Certified receipt p95 (ms)", "receipt_p95_ms"),
        ("Registration and verified read p95 (ms)", "workflow_p95_ms"),
        ("Permission read p95 (ms)", "permission_read_p95_ms"),
        ("Restart to probe observed (ms)", "restart_to_probe_ms"),
    ):
        baseline, candidate = (
            median(row[key] for row in results[label]) for label in paths
        )
        lines.append(f"| {title} | {baseline:.2f} | {candidate:.2f} |")
    report = "\n".join(lines) + "\n"
    (output / "comparison.md").write_text(report)
    print(report)


if __name__ == "__main__":
    main()
