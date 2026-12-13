"""Recompute the conditional G-02 programming and cap bounds with rationals."""
from fractions import Fraction
from math import comb, factorial, isqrt
import re

from models import N, PROFILES, Q
from phase_a_budget import ROOT, check, neg, profiles


def bits(x):
    """Largest integer b such that 0 < x <= 2^-b."""
    check(0 < x <= 1, "invalid probability")
    return (x.denominator // x.numerator).bit_length() - 1


def ring_checks():
    go = (ROOT / "internal/ring/poly.go").read_text(encoding="utf-8")
    check(re.search(r"\bQ\s*=\s*8380417\b", go) and Q == 8380417, "modulus")
    check(all(Q % j for j in range(2, isqrt(Q) + 1)), "field")
    roots = {pow(1753, j, Q) for j in range(1, 2*N, 2)}
    check(len(roots) == N == 256 and all(pow(x, N, Q) == Q-1 for x in roots), "roots")
    check(3 * 2**256 * neg(876) < neg(618), "union over profiles and seeds")


def draw_bound(row):
    # Proof sampler only. Use ln(2)<0.7 for both exponential tails.
    a, d = neg(320), row.d
    check(512**4096 * 2**320 < factorial(4096), "Taylor error")
    check(Fraction(1, 64)-3*a > Fraction(1, 128), "acceptance")
    check(65536//128 > 700*7//10 and 32**2//2*10 >= 731*7, "tails")
    check(d+2 < 64**2 and row.nu*row.outer < 2**22, "displacement")
    check(Fraction(4, 5)**(d+2) < neg(650), "small norm")
    check(9*d**3 < 4*row.radius**2, "covering ratio")  # 2/3 < ln(2)
    total = a + (d+2)*(192*a + neg(700) + neg(730)) + neg(650) + 4*d*2**28*a
    return 3*row.slots*total


def bounds(row, model):
    check(row.name == model.name, "profile order")
    go = (ROOT / "params.go").read_text(encoding="utf-8")
    block = re.search(r"Profile:\s*" + row.name + r",([^}]+)", go)[1]
    b = int(re.search(r"BMax:\s*(\d+),", block)[1])
    check(b == model.bmax, "shift bound")
    fips = (ROOT / "internal/fips204/scheme.go").read_text(encoding="utf-8")
    sc = fips.split("scheme" + row.name[:7] + " = Scheme{")[1].split("}")[0]
    divisor = int(re.search(r"Gamma2:\s*\(ring.Q - 1\) / (\d+),", sc)[1])
    gamma, rem = divmod(Q - 1, divisor)
    check(not rem and divisor == (88 if model.k == 4 else 32), "high bits")

    d, r, outer = row.d, row.radius, row.outer
    s, radius = 144, row.nu * outer
    check(d % 2 == 0 and 2*radius + 1 < Q, "slice injectivity")
    roots = comb(N, s) * Fraction(d, 6*radius**2)**(s//2)
    image = Fraction(4*gamma+1, Q)**((N-s+1)*model.k)
    check(roots + image <= neg(1900), "matrix average")
    check((roots + image)/neg(1024) <= neg(876), "exceptional matrices")

    t = Fraction(outer**2 - r**2 - b**2, 2*r*b)
    check(0 < t < 1 and outer - r < b, "cap geometry")
    cap = Fraction(4**(d//2), 3*comb(d, d//2)) * (1-t*t)**(d//2)/((d+1)*t)
    p = Fraction(r, outer)**d
    loss = 3*row.slots*p*cap
    check(draw_bound(row) < neg(234), "finite simulator draws")
    return bits(roots), bits(image), bits(cap), bits(loss)


def results():
    ring_checks()
    rows = list(profiles())
    check(len(rows) == len(PROFILES) == 3, "profiles")
    return {r.name: bounds(r, m) for r, m in zip(rows, PROFILES)}


if __name__ == "__main__":
    print("Floor of -log2(upper bound), uniform matrix for first two columns")
    print("profile | roots | image | cap | 3 L p cap")
    for name, values in results().items():
        print(name, *values, sep=" | ")
