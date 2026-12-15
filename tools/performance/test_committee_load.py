"""Reject incomplete scale measurements before comparing committees."""
import csv
from pathlib import Path
import tempfile
import unittest

from committee_load import validate, write_intervals


class CommitteeLoadTests(unittest.TestCase):
    def setUp(self):
        self.result = {"validators": 7, "epoch_length": 64, "runs": [], "windows": []}
        for phase in ("BLS threshold", "ML-DSA-65"):
            for envelope in ("Bls", "Hybrid"):
                for signers in (1, 8, 32):
                    self.result["runs"].append(dict(
                        finality=phase, envelope=envelope, signers=signers, clients=1,
                        offered_per_second=100, commands=1500, progress=[{"receipts": 1500}], refused=0, unfinished=0))
            self.result["runs"].append(dict(self.result["runs"][-1],
                                            offered_per_second=2000, commands=2048, progress=[{"receipts": 2048}]))
            for kind in ("idle", "loaded"):
                self.result["windows"].append(dict(finality=phase, kind=kind, nodes_counted=7))

    def check(self):
        return validate(self.result, 7, 100, 15, 2000, 2048)

    def test_matched_runs(self):
        self.assertEqual(self.check(), [])

    def test_repeated_bursts_required_in_both_phases(self):
        runs = self.result["runs"]
        runs.insert(7, runs[6].copy())
        with self.assertRaisesRegex(ValueError, "ML-DSA-65"):
            validate(self.result, 7, 100, 15, 2000, 2048, burst_repeats=2)
        runs.append(runs[-1].copy())
        self.assertEqual(validate(self.result, 7, 100, 15, 2000, 2048, burst_repeats=2), [])
        runs[-1]["progress"] = []
        self.assertEqual(validate(self.result, 7, 100, 15, 2000, 2048, burst_repeats=2),
                         ["ML-DSA-65: incomplete finality observations"])

    def test_concurrency_is_limited_by_signer_count(self):
        for run in self.result["runs"]:
            run["clients"] = min(16, run["signers"])
        self.assertEqual(validate(self.result, 7, 100, 15, 2000, 2048, clients=16), [])
        self.result["runs"][-1]["clients"] = 1
        with self.assertRaisesRegex(ValueError, "unexpected client count"):
            validate(self.result, 7, 100, 15, 2000, 2048, clients=16)

    def test_missing_burst(self):
        self.result["runs"].pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_partial_counters_and_failed_commands(self):
        self.result["windows"][-1]["nodes_counted"] = 6
        self.result["runs"][0]["progress"][0]["receipts"] -= 1
        self.result["runs"][0]["refused"] = 1
        self.result["runs"][-1]["progress"][0]["receipts"] -= 1
        self.result["runs"][-1]["unfinished"] = 1
        self.assertEqual(len(self.check()), 3)

    def test_lost_observation(self):
        self.result["runs"][0]["progress"] = []
        self.assertEqual(self.check(), ["BLS threshold: incomplete finality observations"])

    def test_wrong_epoch_length(self):
        self.result["epoch_length"] = 128
        with self.assertRaisesRegex(ValueError, "epoch length"):
            self.check()

    def test_interval_groups_heights_observed_together(self):
        run = self.result["runs"][0]
        run["progress"] = [dict(height=h, elapsed_ms=t, receipts=r)
                           for h, t, r in [(62, 1, 1), (63, 50, 2), (64, 50, 3), (65, 80, 4)]]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "intervals.csv"
            write_intervals({"epoch_length": 64, "runs": [run, run]}, path)
            with path.open() as stream:
                rows = list(csv.DictReader(stream))
        self.assertEqual([row["run"] for row in rows], ["1"] * 3 + ["2"] * 3)
        self.assertEqual([row["gap_ms"] for row in rows], ["", "49", "30"] * 2)
        self.assertEqual(rows[1]["crosses_epoch"], "True")
        self.assertEqual(rows[1]["receipts"], "5")
        self.assertEqual(rows[2]["crosses_epoch"], "False")
