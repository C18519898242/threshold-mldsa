"""G-02 §4.7. Rational upper bounds for the challenge tail and cap cost."""
from dataclasses import dataclass
from fractions import Fraction as F
from math import comb, factorial
import re

from ideal_simulation import bits, bounds
from models import N, PROFILES
from phase_a_budget import ROOT, check, neg, profiles

SLACK = neg(110)
BAD_TABLE = neg(512)


def exp_upper(x):
    """Outward dyadic bound. No floating point, including negative exponents."""
    y = abs(x)/F(256)
    check(y <= 1, "exponential range")
    series = sum(y**j/factorial(j) for j in range(33))
    a = 1/series if x <= 0 else series + 2*y**33/factorial(33)
    scale = 1 << 128
    k = -(-a.numerator*scale // a.denominator)
    for _ in range(8):
        k = (k*k + scale-1)//scale
    return F(k, scale)


def laplace(n, tau, delta, u, t):
    """Bound E exp(-t Z) after conditioning the ternary proposal on weight."""
    check(0 < u < F(1, 2) and t > 0, "positive cosine factor")
    j = int(delta*n)
    check(j == delta*n and F(1, 3) <= delta < 1, "diagonal grid")
    a, b = 1-u, u
    c = exp_upper(-t*delta)
    c2, c3 = (1+c**4)/2, (3*c+c**9)/4
    m1 = a+b*c
    m2 = a*a+2*a*b*c+b*b*c2
    m3 = a**3+3*a*a*b*c+3*a*b*b*c2+b**3*c3
    # Log-convex interpolation between adjacent integer moments.
    if 2*j >= n:
        joint = m1**(2*j-n) * m2**(n-j)
    else:
        joint = m2**(3*j-n) * m3**(n-2*j)
    return min(F(1), joint/(comb(n, tau)*u**tau*a**(n-tau)))


def tail(n, tau, delta, t, moment, ratio):
    """Upper bound at x = ratio*BMax, including finite seed-table slack."""
    check(0 <= ratio <= 1, "threshold")
    z = tau*(1-ratio**2)
    gap = tau*delta-z
    if gap <= 0:
        return F(1)
    var = 2*tau*(tau-1)*delta*(1-delta)/(n-1)
    return min(F(1), SLACK + min(var/(var+gap**2), exp_upper(t*z)*moment))


def setup_tail(row, model):
    """One fresh, unscreened Mode A candidate, never a posterior on acceptance."""
    check(row.name == model.name == "MLDSA65Default" and model.eta == 2, "setup model")
    cut = F(model.bmax**2, 2*model.tau)-F(N*model.ell*model.eta**2, row.nu**2)
    first = int(cut)+1
    a = F(3, 2)
    mgf = (1+2*a+2*a**4)/5
    return first, mgf**(N*model.k)/a**first


@dataclass(frozen=True)
class Certificate:
    diagonal: F
    tail85: F
    tail95: F
    mean: F
    cost: F
    previous: int

    def cells(self):
        # Tail entries are upper endpoints in units of 1/1000 and bits.
        return (int(N*self.diagonal), -(-1000*self.tail85//1),
                bits(self.tail95), bits(self.mean), bits(self.cost), self.previous)


def certificate(row, model, low_energy=False):
    previous = bounds(row, model)[-1]  # also checks Go BMax, radii and profile
    w, b = model.tau, model.bmax
    check(w <= 64 and row.d <= 2816 and model.eta <= 2, "ROM union parameters")
    energy = N*model.eta**2*(model.k+F(model.ell, row.nu**2))
    if low_energy:
        check(row.name == "MLDSA65Default", "unexpected energy case")
        energy = F(b*b, 2*w)
    delta = F((N*(1-w*energy/(b*b)))//1, N)
    u = F(3, 10) if delta < F(1, 2) else F(37, 100)

    # Tangent to (d/2) log f(z) at z = tau/7, f(z) = 1 - t_cap(z)^2.
    r, outer, m = row.radius, row.outer, row.d//2
    a, h = F(b*b, 4*r*r), F(outer**2-r**2, b*b)
    z0, y = F(w, 7), F(6, 7)
    f = 1-a*(h-y)**2/y
    check(0 < f < 1 and h > 1, "cap tangent")
    t = m*a*(h*h/(y*y)-1)/(w*f)
    moment = laplace(N, w, delta, u, t)
    t_min = F(outer**2-r**2-b*b, 2*r*b)
    prefactor = F(4**m, 3*comb(row.d, m))/((row.d+1)*t_min)
    worst = prefactor*(1-t_min**2)**m
    uniform = prefactor*f**m*exp_upper(t*z0)*moment
    mean = min(worst, uniform + SLACK*worst)
    # With chronological hybrids a group can open at only one honest receiver.
    # Precharge all three potential recipients. Include bad tables separately.
    p = F(r, outer)**row.d
    cost = 9*row.slots*p*(mean + BAD_TABLE*worst)
    check(cost <= 3*row.slots*p*worst, "no improvement")
    return Certificate(delta, tail(N, w, delta, t, moment, F(17, 20)),
                       tail(N, w, delta, t, moment, F(19, 20)), mean, cost, previous)


def results():
    # At most 4 rows, 5^2816 shares and 3^256+2 tests per share.
    count = 4*5**2816*(3**N+2)
    check(2*2**256*SLACK**2 >= count.bit_length()+512, "Hoeffding union")
    fips = (ROOT / "internal/fips204/scheme.go").read_text(encoding="utf-8")
    rows = list(profiles())
    check(len(rows) == len(PROFILES) == 3, "profiles")
    out = {}
    for row, model in zip(rows, PROFILES):
        sc = fips.split("scheme" + row.name[:7] + " = Scheme{")[1].split("}")[0]
        size = int(re.search(r"CTildeSize:\s*(\d+),", sc)[1])
        check(size == (32 if model.k == 4 else 48), "seed length")
        out[row.name] = certificate(row, model)
        if row.name == "MLDSA65Default":
            first, risk = setup_tail(row, model)
            check(first == 4716 and risk < neg(457), "Mode A candidate bound")
            out[row.name + " (E)"] = certificate(row, model, True)
    return out


if __name__ == "__main__":
    print("profile | 256 delta | tail85 per mille | tail95 bits | mean bits | cost bits | old bits")
    for name, cert in results().items():
        print(name, *cert.cells(), sep=" | ")
    print("(E): energy condition only. Default Mode A fresh candidate exception < 2^-457.")
