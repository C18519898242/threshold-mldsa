"""Offline regression tests for the Phase A calculations and G-03 reader."""
import copy
import csv
from statistics import median
from dataclasses import replace
import json
import subprocess
import sys
import unittest
from pathlib import Path

import bench_sampler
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
    def test_profile_chain(self):
        # lambda, slots/2^30, step exponent, coordinate exponent, a, p, F0, F, b0, b, T, terms
        expected = {
            "MLDSA44": (128, 1024, 62, 42, 17, 49, 232, 256, 306, 513, 320, 88),
            "MLDSA65Default": (192, 512, 61, 42, 20, 49, 295, 320, 386, 657, 448, 104),
            "MLDSA65ExportCompat": (192, 160, 59, 41, 20, 48, 293, 320, 384, 656, 448, 104),
        }
        for row in budget.profiles():
            w = budget.derive(row)
            self.assertEqual(row.slots % (1 << 30), 0)
            self.assertEqual((row.target, row.slots >> 30, w.step, w.rel, w.a, w.p, w.floor,
                              w.f, w.b0, w.b, w.t, w.terms), expected.pop(row.name))
            budget.validate(row, w)
        self.assertFalse(expected)

    def test_insufficient_precision_rejected(self):
        for row in budget.profiles():
            w = budget.derive(row)
            # Adjust entropy consistently so a bad F or b0 reaches its own bound.
            cases = [
                ("boundary allocation", replace(w, f=w.floor-1, b=w.b0+w.floor-1-w.p)),
                ("lifted relative error", replace(w, b0=w.b0-6, b=w.b-6)),
                ("entropy split", replace(w, b=w.b-1)),
                ("slot divergence", replace(w, rel=w.rel-1)),
                ("CDF certificate", replace(w, t=w.b0)),
                ("tail allocation", replace(w, a=w.a-1)),
                ("CDF truncation", replace(w, terms=w.terms-8)),
                ("path divergence", replace(w, step=w.step-1)),
            ]
            for reason, bad in cases:
                with self.subTest(row=row.name, case=reason), self.assertRaisesRegex(ValueError, reason):
                    budget.validate(row, bad)

    def test_published_widths_and_costs(self):
        docs = HERE.parents[1] / "docs" / "audit"
        for lang in ("", ".zh-CN"):
            lines = (docs / f"G01_SAMPLER{lang}.md").read_text(encoding="utf-8").splitlines()
            for row in budget.profiles():
                w = budget.derive(row)
                cells = [row.target, budget.ceil_log2(3*row.slots), w.rel, w.a, w.p, w.floor,
                         w.f, w.b0, w.b, w.t, w.terms]
                prefix = f"| `{row.name}` | "
                self.assertIn(prefix + " | ".join(map(str, cells)) + " |", lines)
                size, steps, table = budget.cost(row, w)
                limbs = f"{w.f//64} / {w.t//64} / {(2*w.f+125)//64}"
                self.assertIn(prefix + f"{size:,} | {steps:,} | {limbs} |", lines)
                scans = " | ".join(f"{x:,}" for x in budget.scan_cost(row, w))
                self.assertIn(prefix + f"{row.parallel} | {steps*row.parallel:,} | {table:,} | {scans} |",
                              lines)

    def test_rejection_contract(self):
        for row in budget.profiles():
            w = budget.derive(row)
            self.assertLess(budget.rejection_bounds(row, w), budget.neg(46))
            with self.assertRaisesRegex(ValueError, "exp error"):
                budget.rejection_bounds(row, w, degree=10)
            with self.assertRaisesRegex(ValueError, "retry cap"):
                budget.rejection_bounds(row, w, cap=1024)
        self.assertEqual(len(list(bench_sampler.exp_cases())), 2146)

    def test_integrated_series(self):
        # Compare the fixture recurrence with direct expansion at small degrees.
        from decimal import Decimal as D, localcontext
        from math import comb, factorial
        with localcontext() as ctx:
            ctx.prec = 80
            for u in (D(0), D("19.875")):
                for n in (1, 2, 8, 19):
                    direct = [D(0)]*(2*n-1)
                    for i in range(n):
                        for j in range(i+1):
                            x = u**(i-j) if i > j else D(1)
                            direct[i+j] += ((-1)**i*comb(i,j)*x /
                                            ((1 << j)*factorial(i)*(i+j+1)))
                    for got, want in zip(bench_sampler.integral(u, n), direct):
                        self.assertLess(abs(got-want), D("1e-60"))

    def test_benchmark_evidence(self):
        with (HERE / "sampler_bench.csv").open(encoding="utf-8", newline="") as f:
            runs = list(csv.DictReader(f))
        self.assertEqual(len(runs), 48)
        for row in budget.profiles():
            medians = []
            w = budget.derive(row)
            count = row.parallel*(row.d+2)
            for source in ("synthetic", "system"):
                for method in ("cdf", "reject"):
                    group = [r for r in runs if (r["profile"], r["method"], r["source"]) ==
                             (row.name, method, source)]
                    self.assertEqual(sorted(r["round"] for r in group), list("0123"))
                    for r in group:
                        self.assertEqual(int(r["coordinates"]), count)
                        trials = int(r["trials"])
                        if method == "cdf":
                            self.assertEqual(trials, 0)
                        else:
                            self.assertTrue(count <= trials <= 4096*count)
                        extra = count*w.t//8 if method == "cdf" else trials*64
                        self.assertEqual(int(r["coin_bytes"]), count*w.f//8+extra)
                        self.assertGreater(float(r["ms"]), 0)
                    medians.append(median(float(r["ms"]) for r in group if r["round"] != "0"))
            table = f"| `{row.name}` | " + " | ".join(f"{t:.3f}" for t in medians)
            table += f" | {medians[2]/medians[3]:.1f}× |"
            for lang in ("", ".zh-CN"):
                path = HERE.parents[1] / "docs" / "audit" / f"G01_SAMPLER{lang}.md"
                self.assertIn(table, path.read_text(encoding="utf-8").splitlines())

    def test_budget_report(self):
        output = subprocess.check_output([sys.executable, "-B", "phase_a_budget.py"], cwd=HERE)
        self.assertIn(b"D_total_bits<=2^-20", output)
        self.assertIn(b"transfer=1.000000660391", output)
        self.assertIn(b"MLDSA65ExportCompat", output)

    def test_cell_bound(self):
        # Rounded cells include the entire unit cube, even at an ellipsoid edge.
        for row in budget.profiles():
            self.assertLess(budget.cell_factor(row), 1 << 14)
            with self.assertRaisesRegex(ValueError, "cover volume"):
                budget.cell_factor(replace(row, outer=100000))
            with self.assertRaisesRegex(ValueError, "shell derivative"):
                budget.cell_factor(replace(row, radius=100))
            self.assertLess(budget.boundary_error(row, budget.derive(row)), budget.neg(row.target+16))


if __name__ == "__main__":
    unittest.main()
