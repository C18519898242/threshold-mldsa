"""Regression checks for G-02 §§4.3–4.5. No computational assumption is tested."""
from collections import Counter
from fractions import Fraction
import unittest

from ideal_simulation import bits, results
from phase_a_budget import ROOT


class IdealSimulationTests(unittest.TestCase):
    def test_exponents(self):
        self.assertEqual([bits(Fraction(i, 16)) for i in (1, 2, 3, 16)], [4, 3, 2, 0])
        rows = results()
        self.assertEqual(rows, {
            "MLDSA44": (1912, 2015, 175, 135),
            "MLDSA65Default": (2202, 2033, 173, 134),
            "MLDSA65ExportCompat": (2197, 2033, 175, 137),
        })
        for lang in ("", ".zh-CN"):
            doc = (ROOT / "docs" / f"SECURITY_PROOF{lang}.md").read_text(encoding="utf-8")
            for profile, values in rows.items():
                self.assertIn(f"| {' | '.join([profile, *map(str, values)])} |", doc)

    def test_signed_mass(self):
        # Unit intervals cut in half at rounding boundaries. Midpoints give
        # exact masses for integer radii and shifts, even with image collisions.
        r, outer = 4, 6
        p = Fraction(r, outer)

        def points(radius):
            return [Fraction(j, 4) for j in range(-4*radius+1, 4*radius, 2)]

        def rounded(y):
            return (y + Fraction(1, 2)) // 1

        def image(y):
            return 3*rounded(y) % 7

        for v in (-5, -2, 0, 2, 5):
            with self.subTest(shift=v):
                real, sim, correction = Counter(), Counter(), Counter()
                for y in points(outer):
                    w = image(y)
                    z = rounded(y+v) if abs(y+v) <= r else None
                    real[w, z] += Fraction(1, 4*outer)
                    sim[w, None] += (1-p)/(4*outer)
                    correction[w, None] += p/(4*outer)
                missing = 0
                for u in points(r):
                    w, z = (3*rounded(u)-3*v) % 7, rounded(u)
                    self.assertEqual(w, image(u-v))
                    mass = p/(4*r)
                    sim[w, z] += mass
                    correction[w, None] -= mass
                    if abs(u-v) > outer:
                        missing += mass
                        correction[w, None] += mass
                        correction[w, z] -= mass
                self.assertEqual(missing > 0, abs(v) > outer-r)
                self.assertEqual(sum(real.values()), 1)
                self.assertEqual(sum(sim.values()), 1)
                self.assertEqual(sum(m for (_, z), m in real.items() if z is not None),
                                 p-missing)
                # Each atom includes the opening and its later response. Keep
                # negative coefficients (Counter subtraction would drop them).
                for event in real.keys() | sim.keys() | correction.keys():
                    self.assertEqual(real[event]-sim[event], correction[event])
                    if event[1] is not None:
                        self.assertLessEqual(real[event], sim[event])
                # missing = p*e_v. Work with the rejection submeasure, even
                # when e_v is zero and the cap-conditioned law is undefined.
                reject = 1-p+missing
                positive = negative = 0
                for w in range(7):
                    outer_w = Fraction(sum(image(y) == w for y in points(outer)), 4*outer)
                    inner_w = Fraction(sum(image(u-v) == w for u in points(r)), 4*r)
                    # Stop at disclosure. The two missing-cap terms cancel.
                    self.assertEqual(sum(m for (x, _), m in correction.items() if x == w),
                                     p*(outer_w-inner_w))
                    # With a rejection flag the centered cap term remains.
                    cap_w = Fraction(sum(abs(u-v) > outer and image(u-v) == w
                                         for u in points(r)), 4*r)
                    centered = p*cap_w - missing*outer_w
                    self.assertEqual(real[w, None] - reject*outer_w,
                                     p*(outer_w-inner_w) + centered)
                    positive += max(0, centered)
                    negative += max(0, -centered)
                # Extremal tests with values in [0,1] select one sign.
                self.assertEqual(positive, negative)
                self.assertLessEqual(positive, missing)
                if missing:
                    self.assertGreater(positive, 0)


if __name__ == "__main__":
    unittest.main()
