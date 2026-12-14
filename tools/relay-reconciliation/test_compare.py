import unittest

from compare import Policy, measure, workload
from relay import EXPERIMENT, Peer


class ComparisonTests(unittest.TestCase):
    def test_duplicate_sources_need_one_getdata_and_one_delivery_per_recipient(
        self,
    ) -> None:
        only = Peer(frozenset({bytes(32)}), EXPERIMENT)
        empty = Peer(frozenset(), EXPERIMENT)
        peers = [only, only, empty, empty, empty]
        inv = measure(peers, Policy.INV)
        recon = measure(peers, Policy.REPLACE)
        extended = measure(peers, Policy.EXTRA)
        control = measure(peers, Policy.EXTRA_INV)
        self.assertEqual(inv["announcement_bytes"], 4 * 61)
        self.assertEqual(inv["total_bytes"], 4 * 61 + 2 * (61 + 24 + 250))
        self.assertEqual(inv["p95_ms"], 75)
        self.assertEqual(recon["p95_ms"], 150)
        for result in (inv, recon):
            self.assertEqual(result["delivered"], 2)
            self.assertEqual(result["unreached"], 1)
        for result in (extended, control):
            self.assertEqual(result["delivered"], 3)
            self.assertEqual(result["unreached"], 0)
            self.assertEqual(
                result["total_bytes"] - result["announcement_bytes"],
                3 * (61 + 24 + 250),
            )
        self.assertEqual(extended["p50_ms"], 75)
        self.assertEqual(extended["p95_ms"], 150)

    def test_same_degree_coverage_and_negative_control_survive_failures(self) -> None:
        peers = workload(8, 16, missing=1)
        inv = measure(peers, Policy.INV)
        recon = measure(peers, Policy.REPLACE)
        failed = measure(peers, Policy.REPLACE, drop=True)
        self.assertEqual(recon["delivered"], inv["delivered"])
        self.assertEqual(failed["delivered"], inv["delivered"])
        self.assertLess(recon["announcement_bytes"], inv["announcement_bytes"])
        self.assertGreater(failed["announcement_bytes"], inv["announcement_bytes"])
        self.assertGreater(failed["fallback"], 0)
        self.assertGreater(recon["inv"], 0)
        self.assertGreater(recon["reconciled"], 0)
        self.assertEqual(measure(peers, Policy.REPLACE), recon)

    def test_disjoint_holes_charge_fallback_and_leave_no_unreachable_transactions(
        self,
    ) -> None:
        peers = workload(8, 64, missing=8)
        baseline = measure(peers, Policy.INV)
        attempt = measure(peers, Policy.REPLACE)
        self.assertEqual(attempt["fallback"], 4)
        self.assertEqual(attempt["unreached"], 0)
        self.assertEqual(attempt["delivered"], 64)
        self.assertEqual(attempt["delivered"], baseline["delivered"])
        self.assertGreater(attempt["total_bytes"], baseline["total_bytes"])

    def test_no_transfers_do_not_produce_a_latency_sample(self) -> None:
        peers = workload(8, 16, missing=0)
        for policy in Policy:
            result = measure(peers, policy)
            self.assertEqual(result["delivered"], 0)
            self.assertIsNone(result["p50_ms"])
            self.assertIsNone(result["p95_ms"])
            self.assertEqual(result["total_bytes"], result["announcement_bytes"])


if __name__ == "__main__":
    unittest.main()
