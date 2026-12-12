"""Offline regression tests for the Phase A calculations and G-03 reader."""
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

import phase_a_budget as budget
from report import same_single_target

HERE = Path(__file__).resolve().parent


class EvidenceTests(unittest.TestCase):
    def test_offline_replay_with_locale_defaults(self):
        # On Chinese Windows this exercises GBK. On other locales reject implicit
        # encodings with EncodingWarning when the interpreter supports it.
        flags = ["-X", "utf8=0", "-B"]
        if sys.version_info >= (3, 10):
            flags += ["-X", "warn_default_encoding", "-W", "error::EncodingWarning"]
        for script, args in (("verify.py", []), ("report.py", ["results", "--controls"])):
            result = subprocess.run([sys.executable, *flags, script, *args],
                                    cwd=HERE, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"control_MLDSA65", result.stdout)

    def test_tolerance_is_local(self):
        data = json.loads((HERE / "results/summary.json").read_text(encoding="utf-8"))
        a = data["MLDSA65Default_two_corrupt"]
        b = copy.deepcopy(a)
        key = "bdd_mitm_hybrid"
        b["lattice"][key] = 342.6261559390925  # observed independent rerun
        self.assertTrue(same_single_target(a, b))
        self.assertNotEqual(a, b)
        for method, difference in [(key, 2e-12), ("bdd", 2e-13)]:
            c = copy.deepcopy(b)
            c["lattice"][method] += difference
            self.assertFalse(same_single_target(a, c))
        for field, value in (("core_beta", 567), ("cheapest", "bdd")):
            self.assertFalse(same_single_target(a, {**b, field: value}))


class BudgetTests(unittest.TestCase):
    def test_slot_and_precision_limits(self):
        expected = {
            "MLDSA44": (1024, 539, 874),
            "MLDSA65Default": (512, 571, 905),
            "MLDSA65ExportCompat": (160, 569, 901),
        }
        for name, slots, d, count in budget.profiles():
            groups, f, b = expected.pop(name)
            self.assertEqual(slots, groups << 30)
            self.assertTrue(budget.reference_ok(slots, d, count, f, b))
            self.assertTrue(budget.reference_ok(slots, d, count, 576, 960))
            self.assertFalse(budget.reference_ok(slots, d, count, f-6, b))
            self.assertFalse(budget.reference_ok(slots, d, count, f, b-6))
        self.assertFalse(expected)

    def test_budget_report(self):
        output = subprocess.check_output([sys.executable, "-B", "phase_a_budget.py"], cwd=HERE)
        self.assertIn(b"D_step_bits<=2^-182 delta<=2^-96", output)
        self.assertIn(b"F=576 b=960 T=1728 TV_total<=2^-272", output)


if __name__ == "__main__":
    unittest.main()
