"""Check the A-R2 review inputs and accounting. No hardness claim."""
from fractions import Fraction as F
from math import ceil
import re
import unittest

from ideal_simulation import ring_checks
from models import N, PROFILES, Q
from phase_a_budget import ROOT, profiles


def review_rows():
    """Derive both radii and the single-path loss multiplier from Go parameters."""
    ring_checks()
    schemes = (ROOT / "internal/fips204/scheme.go").read_text(encoding="utf-8")
    for row, model in zip(profiles(), PROFILES):
        sc = schemes.split("scheme" + row.name[:7] + " = Scheme{")[1].split("}")[0]
        k = int(re.search(r"PackedModQSize:\s*(\d+)\s*\*\s*ring.N\s*\*\s*4,", sc)[1])
        if k != model.k:
            raise ValueError("PackModQ dimension mismatch")
        p = F(row.radius, row.outer)**row.d
        yield (row.name, k, model.ell, row.nu, N*model.ell, N*k, row.d,
               row.outer, row.radius, 4*N*k, ceil(3*row.slots*p))


class AR2Tests(unittest.TestCase):
    def test_profiles_and_documents(self):
        rows = list(review_rows())
        self.assertEqual((N, Q), (256, 8380417))
        self.assertEqual(rows, [
            ("MLDSA44", 4, 4, 2, 1024, 1024, 2048, 305192, 305000, 4096, 909055827169),
            ("MLDSA65Default", 6, 5, 6, 1280, 1536, 2816, 480195, 480000, 6144, 525483507614),
            ("MLDSA65ExportCompat", 6, 5, 6, 1280, 1536, 2816, 470115, 470000, 6144, 258785281412),
        ])
        for lang in ("", ".zh-CN"):
            path = ROOT / "docs" / "audit" / f"A_R2{lang}.md"
            lines = path.read_text(encoding="utf-8").splitlines()
            actual = [s for s in lines if s.startswith("| MLDSA")]
            self.assertEqual(actual, ["| " + " | ".join(map(str, r)) + " |" for r in rows])

    def test_joint_support(self):
        # Both extreme marginal cells intersect the interior separately.
        # Their product cell misses it, even at its closest corner.
        for row in profiles():
            for radius in (row.outer, row.radius):
                x = (row.nu*radius - F(1, 2))/row.nu
                y = radius - F(1, 2)
                self.assertTrue(0 < x < radius and 0 < y < radius)
                self.assertGreater(x*x + y*y, radius**2)

    def test_uniform_bridge(self):
        # Toy image laws in Z/7. A quarter of histories never reach the slot.
        # The output test can stop at disclosure or inspect a later flag.
        histories = [(F(1, 2), 2, {0}), (F(1, 4), 1, {1, 6}), (F(1, 4), None, set())]
        outer = {0: F(3, 4), 1: F(1, 4)}
        inner = {0: F(1, 2), 2: F(1, 2)}
        uniform = {w: F(1, 7) for w in range(7)}

        def game(law, translate):
            return sum(weight*mass for weight, shift, event in histories
                       if shift is not None for w, mass in law.items()
                       if (w - (shift if translate else 0)) % 7 in event)

        o, v = game(outer, False), game(inner, True)
        u = game(uniform, False)
        self.assertEqual((o, v, u), (F(7, 16), F(1, 2), F(1, 7)))
        self.assertEqual(u, game(uniform, True))
        self.assertNotEqual(v, game(inner, False))
        self.assertEqual(abs(o-v), F(1, 16))
        self.assertLess(abs(o-v), abs(o-u) + abs(u-v))
        # A shift chosen after reading the sample need not preserve uniformity.
        self.assertNotEqual({(w-w) % 7 for w in uniform}, set(uniform))


if __name__ == "__main__":
    unittest.main()
