"""Independent small cases and frozen numerical targets for G-02 §4.7."""
from collections import Counter
from fractions import Fraction as F
from itertools import product
from math import comb, factorial
import unittest

import average_cap as cap
from phase_a_budget import ROOT, neg, profiles


class AverageCapTests(unittest.TestCase):
    def test_profiles(self):
        rows = cap.results()
        self.assertEqual({k: r.cells() for k, r in rows.items()}, {
            "MLDSA44": (104, 101, 36, 231, 190, 135),
            "MLDSA65Default": (90, 243, 29, 221, 181, 134),
            "MLDSA65Default (E)": (128, 1, 55, 247, 206, 134),
            "MLDSA65ExportCompat": (135, 1, 59, 253, 213, 137),
        })
        self.assertGreater(rows["MLDSA65Default"].cost, neg(192))
        self.assertLess(rows["MLDSA65Default (E)"].cost + neg(201), neg(192))
        self.assertLess(rows["MLDSA65ExportCompat"].cost, neg(192))
        self.assertLess(rows["MLDSA44"].cost, neg(128))
        for lang in ("", ".zh-CN"):
            doc = (ROOT / "docs" / f"SECURITY_PROOF{lang}.md").read_text(encoding="utf-8")
            for name, r in rows.items():
                line = " | ".join([name, *map(str, r.cells())])
                self.assertIn(f"| {line} |", doc.splitlines())

    def test_exponential_enclosure(self):
        # Independent binomial lower and upper bounds at rational inputs.
        n = 2**12
        for x in map(F, (-8, -1, 0, 1, 32, 120)):
            result = cap.exp_upper(x)
            self.assertGreaterEqual(result, (1+x/n)**n)
            self.assertLessEqual(result, (1-x/n)**(-n))
        with self.assertRaises(ValueError):
            cap.exp_upper(F(257))

    def test_signed_support(self):
        # Enumerate every accepted index sequence and every sign sequence.
        n, w = 6, 3
        samples = Counter()
        for indices in product(*(range(i+1) for i in range(n-w, n))):
            for signs in product((-1, 1), repeat=w):
                c = [0]*n
                for i, (j, sign) in enumerate(zip(indices, signs), n-w):
                    c[i], c[j] = c[j], sign
                self.assertEqual(sum(x*x for x in c), w)
                samples[tuple(c)] += 1
        self.assertEqual(len(samples), comb(n, w)*2**w)
        self.assertEqual(set(samples.values()), {factorial(w)})

    def test_laplace_and_variance(self):
        # Block projections with nonzero off-diagonals. Equality in the
        # trace bound makes factor-of-two errors in the variance visible.
        n, w, t = 6, 3, F(8)
        for m in (2, 3):
            delta = F(1, m)
            hist = Counter()
            for c in product((-1, 0, 1), repeat=n):
                if sum(x*x for x in c) == w:
                    z = delta*sum(sum(c[j:j+m])**2 for j in range(0, n, m))
                    hist[z] += 1
            count = sum(hist.values())
            self.assertEqual(sum(z*k for z, k in hist.items())/count, w*delta)
            variance = sum(k*(z-w*delta)**2 for z, k in hist.items())/count
            self.assertEqual(variance, 2*w*(w-1)*delta*(1-delta)/(n-1))
            exact_upper = sum(k*cap.exp_upper(-t*z) for z, k in hist.items())/count
            moment = cap.laplace(n, w, delta, F(2, 5), t)
            self.assertLessEqual(exact_upper, moment)
            for x in (F(4, 5), F(19, 20), F(1)):
                mass = sum(k for z, k in hist.items() if z <= w*(1-x*x))
                self.assertLessEqual(F(mass, count), cap.tail(n, w, delta, t, moment, x))

    def test_setup(self):
        row = next(p for p in profiles() if p.name == "MLDSA65Default")
        model = next(m for m in cap.PROFILES if m.name == row.name)
        first, risk = cap.setup_tail(row, model)
        cut = F(690**2, 98) - F(5*256*4, 36)
        self.assertLessEqual(first-1, cut)
        self.assertGreater(first, cut)
        mgf = sum(F(3, 2)**(x*x) for x in range(-2, 3))/5
        self.assertEqual(risk, mgf**1536 * F(2, 3)**first)
        self.assertLess(2**256*risk, neg(201))
        with self.assertRaises(ValueError):
            cap.certificate(row, cap.PROFILES[0], True)


if __name__ == "__main__":
    unittest.main()
