"""Recompute the fixed-width Go tables and the stratified timing diagnostics."""
import csv
import json
import math
from pathlib import Path
from statistics import median
import unittest

import phase_a_budget as budget

HERE = Path(__file__).resolve().parent
IDS = {"MLDSA44": "3", "MLDSA65Default": "1", "MLDSA65ExportCompat": "2"}


def observations(kind, run="direct"):
    with (HERE / f"g01_{run}_{kind}.csv").open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


class FixedMaskTests(unittest.TestCase):
    def test_go_config(self):
        expected = {}
        for p in budget.profiles():
            w = budget.derive(p)
            budget.validate(p, w)
            budget.rejection_bounds(p, w)
            self.assertEqual(w.f % 64, 0)
            expected[IDS[p.name]] = {"Limbs": w.f // 64, "A": w.a}
        fixture = budget.ROOT / "testdata" / "g01_config.json"
        self.assertEqual(json.loads(fixture.read_text(encoding="utf-8")), expected)

    def test_newton(self):
        for p in budget.profiles():
            w = budget.derive(p)
            budget.normalization_bound(p, w)
            with self.assertRaisesRegex(ValueError, "inverse accuracy"):
                budget.normalization_bound(p, w, 10)

    def test_batch_tables(self):
        self.check_batches("direct")
        self.check_batches("windows")

    def check_batches(self, run, runs=None):
        if runs is None:
            runs = observations("batch", run)
        modes = ("float", "normalize", "direct", "strip-direct")
        self.assertEqual(len(runs), len(IDS)*len(modes)*6)
        for p in budget.profiles():
            count = (p.d+2)*p.parallel
            extra = count*budget.derive(p).f//8
            times, usage = [], []
            for mode in modes:
                group = [r for r in runs if r["profile"] == IDS[p.name] and r["mode"] == mode]
                self.assertEqual(sorted(r["round"] for r in group), list("012345"))
                for row in group:
                    trials = int(row["trials"])
                    self.assertGreater(float(row["ms"]), 0)
                    if mode in ("float", "normalize"):
                        self.assertEqual((trials, int(row["logical_bytes"])), (0, 0))
                    else:
                        self.assertTrue(count <= trials <= 4096*count)
                        self.assertEqual(int(row["logical_bytes"]), trials*64+extra)
                kept = [r for r in group if r["round"] != "0"]
                times.append(median(float(r["ms"]) for r in kept))
                if mode in ("direct", "strip-direct"):
                    rate = 5*count/sum(int(r["trials"]) for r in kept)
                    volume = sum(int(r["logical_bytes"]) for r in kept)/5e6
                    usage.extend([f"{rate:.2%}", f"{volume:.3f}"])
            if run is None:  # A fresh hardware run has no published table.
                continue
            cells_ms = [f"{v:.3f}" for v in times]
            if run == "direct":
                cells_ms.append(f"{times[3]/times[0]:.2f}×")
            for lang in ("", ".zh-CN"):
                path = HERE.parents[1]/"docs"/"audit"/f"G01_SAMPLER{lang}.md"
                lines = path.read_text(encoding="utf-8").splitlines()
                for cells in ([cells_ms, usage] if run == "direct" else [cells_ms]):
                    self.assertIn(f"| `{p.name}` | " + " | ".join(cells) + " |", lines)

    def test_welch(self):
        self.check_welch("direct")
        self.check_welch("windows")

    def test_measurement_log(self):
        lines = []
        for name in ("batch", "welch"):
            saved = (HERE / f"g01_windows_{name}.csv").read_text(encoding="utf-8")
            lines.extend(f"{name},{row}" for row in saved.splitlines())
        log = "\n".join(lines)
        passed = "\n--- PASS: TestG01Measure (1.00s)\nPASS\n"
        self.assertGreaterEqual(check_measurement(log + passed), 0)
        with self.assertRaises(ValueError):
            check_measurement(log + "\nPASS\n")
        with self.assertRaises(AssertionError):
            check_measurement("\n".join(lines[:-1]) + passed)

    def check_welch(self, run, rows=None):
        if rows is None:
            rows = observations("welch", run)
        single_slot = {"normalize"}
        if run != "direct":
            single_slot.add("decision")
        expected = {(pid, scope, k) for pid in IDS.values()
                    for scope in single_slot | {"coordinate32", "strip32"}
                    for k in ([0] if scope in single_slot else [1, 4])}
        for r in rows:
            expected.remove((r["profile"], r["scope"], int(r["count"])))
            n = 1000 if r["scope"] in single_slot else 10000
            self.assertEqual((int(r["n0"]), int(r["n1"])), (n, n))
            diff = float(r["mean0_ns"])-float(r["mean1_ns"])
            se = math.sqrt((float(r["var0_ns2"])+float(r["var1_ns2"]))/n)
            self.assertAlmostEqual(diff/se, float(r["t"]), delta=0.000001)
        self.assertFalse(expected)
        # Check the recorded observation. No significance threshold or CT claim.
        peak = max(abs(float(r["t"])) for r in rows)
        if run is None:
            return peak
        for lang in ("", ".zh-CN"):
            path = HERE.parents[1]/"docs"/"audit"/f"G01_SAMPLER{lang}.md"
            self.assertIn(f"{peak:.6f}", path.read_text(encoding="utf-8"))


def check_measurement(log):
    """Validate TestG01Measure stdout independently of historical timings."""
    lines = log.splitlines()
    if "PASS" not in lines or not any(s.startswith("--- PASS: TestG01Measure ") for s in lines):
        raise ValueError("missing successful TestG01Measure run")

    def records(prefix):
        return list(csv.DictReader(s[len(prefix):] for s in lines if s.startswith(prefix)))

    checks = FixedMaskTests()
    checks.check_batches(None, records("batch,"))
    return checks.check_welch(None, records("welch,"))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=check_measurement.__doc__)
    parser.add_argument("log", type=Path)
    peak = check_measurement(parser.parse_args().log.read_text(encoding="utf-8"))
    print(f"72 batches, 18 Welch groups, max |t| = {peak:.6f} (diagnostic only)")
