"""Run the four-validator wake benchmark or summarize completed harness logs."""
import argparse
import csv
import hashlib
import os
from pathlib import Path
import re
from statistics import median
import subprocess

ROOT = Path(__file__).resolve().parents[2]
TIMERS = (500, 3500)
WRITES = 100
TEST = "idle_quorum_with_offline_validator"


def parse(log):
    if not re.search(rf"^test {TEST} \.\.\. ok$", log, re.M) or not re.search(
        r"^test result: ok\. 1 passed; 0 failed;", log, re.M
    ):
        raise ValueError("missing successful recovery and rotation result")
    if log.count("idle at ") != 1:
        raise ValueError("expected exactly one run")
    rows = re.findall(r"^live=(\d+) write=(\d+) elapsed_ms=(\d+)$", log, re.M)
    if [(int(n), int(i)) for n, i, _ in rows] != [(3, i) for i in range(WRITES)]:
        raise ValueError("expected 100 ordered writes with three validators online")
    return [int(ms) for _, _, ms in rows]


def summary(samples):
    if len(samples) != WRITES:
        raise ValueError("incomplete wake sample")
    ordered = sorted(samples)
    return median(ordered), ordered[94], ordered[98], ordered[-1], sum(v > 1000 for v in samples)


def report(directory):
    results = {t: parse((directory / f"{t}.log").read_text()) for t in TIMERS}
    with (directory / "wakes.csv").open("w", newline="") as output:
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(["wake", "leader_500_ms", "leader_3500_ms"])
        for i, pair in enumerate(zip(*results.values()), 1):
            writer.writerow([i, *pair])
    print("| Leader timeout (ms) | Median (ms) | p95 | p99 | Max | Above 1 s |")
    print("|---:|---:|---:|---:|---:|---:|")
    for timer, samples in results.items():
        print("| " + " | ".join(map(str, (timer, *summary(samples)))) + " |")


def run(directory):
    directory.mkdir(parents=True, exist_ok=False)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PQ_QUIET_")}
    env.setdefault("VERA_E2E_DEADLINE_SCALE", "4")
    env.update(PQ_QUIET_DEFAULT_TERMS="1", PQ_QUIET_SECONDS="33",
               PQ_QUIET_WRITES=str(WRITES), PQ_QUIET_BURST="1", CARGO_TERM_COLOR="never")
    target = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    env["CARGO_TARGET_DIR"] = str(target)
    binary = target / "release/verad"
    env["VERAD_BINARY"] = str(binary)
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "verad"],
                   cwd=ROOT, env=env, check=True)
    with (directory / "provenance.txt").open("w") as output:
        for command in (["git", "rev-parse", "HEAD"], ["git", "status", "--short"],
                        ["rustc", "-Vv"]):
            subprocess.run(command, cwd=ROOT, stdout=output, check=True)
        for path in (ROOT / "Cargo.lock", binary):
            with path.open("rb") as source:
                digest = hashlib.sha256()
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
                print(digest.hexdigest(), path.name, file=output)
    for timer in TIMERS:
        env["PQ_QUIET_LEADER_MS"] = str(timer)
        with (directory / f"{timer}.log").open("w") as output:
            subprocess.run(["cargo", "test", "--locked", "--release", "-p", "vera-e2e",
                            "--features", "post-quantum", "--test", "pq_dissemination_load",
                            TEST, "--", "--ignored", "--exact", "--nocapture"],
                           cwd=ROOT, env=env, stdout=output, stderr=subprocess.STDOUT, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--summarize-only", action="store_true",
                        help="read existing 500.log and 3500.log in the directory")
    args = parser.parse_args()
    if not args.summarize_only:
        run(args.directory)
    report(args.directory)
