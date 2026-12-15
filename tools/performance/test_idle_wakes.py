"""Check the extended benchmark and its published measurements without running nodes."""
import csv
import json
import re
from statistics import median
import unittest

from idle_wakes import ROOT, TEST, TIMERS, WRITES, parse, summary

DOCS = ROOT / "docs"
RACE = ROOT / "tools/request-race"
REPORT = (DOCS / "post-quantum-measurements.md").read_text()


class IdleWakeTests(unittest.TestCase):
    def test_recovery_is_required_even_after_all_receipts(self):
        log = "idle at 385\n" + "".join(
            f"live=3 write={i} elapsed_ms={i + 1}\n" for i in range(WRITES)
        )
        with self.assertRaises(ValueError):
            parse(log)
        log += f"test {TEST} ... ok\ntest result: ok. 1 passed; 0 failed;\n"
        self.assertEqual(summary(parse(log)), (50.5, 95, 99, 100, 0))
        for bad in (log + log, log.replace("write=9 ", "write=8 "),
                    log.replace("live=3", "live=4"), log.replace("... ok", "... FAILED")):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_published_wake_table(self):
        with (DOCS / "idle-wakes-20261215.csv").open() as source:
            rows = list(csv.DictReader(source))
        self.assertEqual([int(row["wake"]) for row in rows], list(range(1, 101)))
        for timer in TIMERS:
            values = [int(row[f"leader_{timer}_ms"]) for row in rows]
            mid, p95, p99, high, slow = summary(values)
            self.assertIn(f"| {timer:,} / {timer + 500:,} ms | {mid:,.1f} ms | "
                          f"{p95:,} ms | {p99:,} ms | {high:,} ms | {slow}/100 |", REPORT)

    def test_worker_replay(self):
        page = (RACE / "index.html").read_text()
        pairs = json.loads(re.search(r"const runs = (.*);", page)[1])
        self.assertEqual(len(pairs), 9)
        self.assertEqual((RACE / "template.html").read_text().replace(
            "TRACE_DATA", json.dumps(pairs)), page)
        for name, lane in zip(("BLS", "BLS + ML-DSA-65"), zip(*pairs)):
            sizes = {row[3] for row in lane}
            self.assertEqual(len(sizes), 1)
            values = [median(row[i] - (row[i-1] if i else 0) for row in lane)
                      for i in range(3)]
            values.append(median(row[2] for row in lane))
            times = " | ".join(f"{ns / 1e6:.2f} ms" for ns in values)
            self.assertIn(f"| {name} | {sizes.pop():,} | {times} |", REPORT)

    def test_cluster_replay(self):
        samples = json.loads((RACE / "cluster.json").read_text())
        self.assertEqual(len(samples), 6)
        template = (RACE / "cluster-template.html").read_text()
        self.assertEqual(template.replace("CLUSTER_DATA", json.dumps(samples)),
                         (RACE / "cluster.html").read_text())
        for sample in samples:
            self.assertEqual([e[0] for e in sample["events"]], list(range(4)))
            self.assertEqual(len({tuple(e[2:]) for e in sample["events"]}), 1)
            self.assertEqual(sample["events"][0][2], sample["sizes"]["height"])
        for group in (samples[:3], samples[3:]):
            sizes = {(s["scheme"], s["request"], s["sizes"]["finalization_bytes"])
                     for s in group}
            self.assertEqual(len(sizes), 1)
            name, request, cert = sizes.pop()
            rpc = median(s["sizes"]["light_block_response_bytes"] for s in group)
            last = median(max(e[1] for e in s["events"]) for s in group)
            self.assertIn(f"| {name} | {request:,} B | {cert:,} B | {rpc:,} B | "
                          f"{last / 1000:.1f} ms |", REPORT)
