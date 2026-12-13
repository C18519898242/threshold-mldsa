"""Regression checks for the conditional statistical A-R2 argument."""
from collections import Counter
from fractions import Fraction as F
from itertools import product
from math import ceil, comb, factorial
import unittest

from a_r2_statistical import CUT, WIDTH, gaussian_proxy, large_subsets, results
from models import N, PROFILES, Q
from phase_a_budget import ROOT, profiles


class StatisticalTests(unittest.TestCase):
    def test_exact_tables(self):
        rows = results()
        self.assertEqual(list(rows.values()), [
            (5156, 4211, 4211, 2106), (5154, 4211, 4211, 2106),
            (7632, 4757, 4757, 2379), (7631, 4760, 4760, 2381),
            (7546, 4834, 4834, 2418), (7545, 4835, 4835, 2418),
        ])
        exact = ["| " + " | ".join(map(str, (*key, *values))) + " |"
                 for key, values in rows.items()]
        heuristic = []
        for row, model in zip(profiles(), PROFILES):
            for radius in (row.outer, row.radius):
                s, length, p = gaussian_proxy(row, model, radius)
                heuristic.append(f"| {row.name} | {radius} | {s:.2f} | {length:.6f} | {p:.1f} |")
        for lang in ("", ".zh-CN"):
            path = ROOT / "docs" / "audit" / f"A_R2_STATISTICAL{lang}.md"
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual([s for s in lines if s.startswith("| MLDSA")], heuristic + exact)

    def test_ungrouped_large_sum(self):
        # Repeat one radius with individual rational factors, without grouping
        # by the ceiling exponent or cancelling the Gaussian widths.
        row, model = next(profiles()), PROFILES[0]
        r, d = row.radius, row.d
        h = ceil(F(2200, 483)*F(r+27, WIDTH)**2)
        envelope = 2**h * factorial(d//2) * F(WIDTH, r)**d / 3**(d//2)
        total = F(0)
        for j in range(CUT+1, N+1):
            upper = 2**ceil(F(23*j, N))
            term = F(comb(N, j), Q**(model.ell*j))
            for width, count in [(row.nu*WIDTH, model.ell), (WIDTH, model.k)]:
                t = F(upper, width)
                term *= min(1+8*t, 8+t)**(N*count)
            total += term
        self.assertEqual(envelope*total, large_subsets(row, model, r))

    def test_inverse_root_pairing(self):
        roots = {pow(1753, i, Q) for i in range(1, 2*N, 2)}
        # Dot products of evaluation rows depend on the product of the roots.
        products = {a*b % Q for a in roots for b in roots}
        self.assertEqual(len(products), N)
        for t in products:
            self.assertEqual(sum(pow(t, i, Q) for i in range(N)) % Q, N if t == 1 else 0)
        self.assertEqual({pow(a, -1, Q) for a in roots}, roots)

    def test_correlated_projections(self):
        # R_5 = F_5[X]/(X^2+1), roots 2 and 3. Independent uniform constant
        # polynomials a,e give uniform single-root pairs and identical projections.
        q = 5
        vectors = list(product(range(q), repeat=2))

        def crt(v):
            return tuple((v[0] + z*v[1]) % q for z in (2, 3))

        def chi(samples, size):
            counts = Counter(samples)
            return F(size*sum(x*x for x in counts.values()), sum(counts.values())**2)-1

        inputs = [(crt((x, 0)), crt((y, 0))) for x, y in vectors]
        projected = [chi(((a[i], e[i]) for a, e in inputs), q**2) for i in range(2)]
        joint = chi(inputs, q**4)
        self.assertEqual(projected, [0, 0])
        self.assertEqual(joint, q*q-1)
        mean = F(0)
        for matrix in map(crt, vectors):
            ws = [tuple((b*x+y) % q for b, x, y in zip(matrix, a, e)) for a, e in inputs]
            mean += chi(ws, q**2)/q**2
        self.assertEqual(mean, F(4, 5))
        self.assertLessEqual(mean, F(sum(projected), q) + joint/q**2)


if __name__ == "__main__":
    unittest.main()
