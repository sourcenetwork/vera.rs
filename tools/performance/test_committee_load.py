"""Reject incomplete scale measurements before comparing committees."""
import unittest

from committee_load import validate


class CommitteeLoadTests(unittest.TestCase):
    def setUp(self):
        self.result = {"validators": 7, "runs": [], "windows": []}
        for phase in ("BLS threshold", "ML-DSA-65"):
            for envelope in ("Bls", "Hybrid"):
                for signers in (1, 8, 32):
                    self.result["runs"].append(dict(
                        finality=phase, envelope=envelope, signers=signers,
                        offered_per_second=100, commands=1500, refused=0, unfinished=0))
            self.result["runs"].append(dict(self.result["runs"][-1],
                                            offered_per_second=2000, commands=2048))
            for kind in ("idle", "loaded"):
                self.result["windows"].append(dict(finality=phase, kind=kind, nodes_counted=7))

    def check(self):
        return validate(self.result, 7, 100, 15, 2000, 2048)

    def test_matched_runs(self):
        self.assertEqual(self.check(), [])

    def test_missing_burst(self):
        self.result["runs"].pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_partial_counters_and_failed_commands(self):
        self.result["windows"][-1]["nodes_counted"] = 6
        self.result["runs"][0]["refused"] = 1
        self.result["runs"][-1]["unfinished"] = 1
        self.assertEqual(len(self.check()), 3)
