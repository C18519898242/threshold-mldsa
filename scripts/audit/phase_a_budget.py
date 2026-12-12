"""G-02/G-01 review arithmetic. All acceptance checks use integers or fractions."""
from dataclasses import dataclass
from fractions import Fraction
from math import factorial, isqrt, pi, sqrt
from pathlib import Path
import re

from models import N, PROFILES

ROOT = Path(__file__).resolve().parents[2]
ALPHA = 1024
D_BITS = 20
EXTRA = 16
TARGET = {"MLDSA44": 128, "MLDSA65Default": 192, "MLDSA65ExportCompat": 192}


@dataclass(frozen=True)
class Inputs:
    name: str
    target: int
    slots: int
    parallel: int
    d: int
    nu: int
    radius: int
    outer: int


@dataclass(frozen=True)
class Widths:
    step: int
    rel: int
    a: int
    p: int
    floor: int
    f: int
    b0: int
    b: int
    t: int
    terms: int


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def ceil_log2(n):
    return (n - 1).bit_length()


def align(n):
    return 64 * ((n + 63) // 64)


def neg(n):
    return Fraction(1, 1 << n)


def profiles():
    go = (ROOT / "params.go").read_text(encoding="utf-8")
    fips = (ROOT / "internal/fips204/scheme.go").read_text(encoding="utf-8")
    for p in PROFILES:
        block = re.search(r"Profile:\s*" + p.name + r",([^}]+)", go)
        check(block, p.name)
        v = {k: int(x) for k, x in re.findall(r"(\w+):\s*(\d+),", block[1])}
        check((v["K"], v["L"], v["Nu"], v["EtaShare"]) == (p.k, p.ell, p.nu, p.eta), p.name)
        sc = fips.split("scheme" + p.name[:7] + " = Scheme{")[1].split("}")[0]
        check(int(re.search(r"Tau:\s*(\d+),", sc)[1]) == p.tau, p.name)
        check(re.search(r"MaxQSign:\s*1\s*<<\s*" + str(v["Log2QSign"]) + r",", block[1]), p.name)
        slots = v["ParallelSlots"] * v["MaxBatches"] * 2**v["Log2QSign"]
        d = N*(p.k + p.ell)
        check(N == 256 and 2048 <= d < 4094 and v["R"] + 1 < v["RPrime"], p.name)
        check(300000 < v["RPrime"] and p.nu*v["RPrime"] < 2**22 and 1 <= p.nu <= 6, p.name)
        check(p.tau*p.eta <= 98, p.name)
        yield Inputs(p.name, TARGET[p.name], slots, v["ParallelSlots"], d, p.nu,
                     v["R"], v["RPrime"])


def density_bits(a):
    # phi(a) >= 2^-g via ln(2)>0.693 and sqrt(2*pi)<4.
    return (500*a*a + 692)//693 + 2


def derive(row):
    h = ceil_log2(3*row.slots)
    n = ceil_log2(row.d+2)
    step = D_BITS + h
    rel = (step + n + ceil_log2(ALPHA) + 1)//2
    # Truncated normal, conditional on [-a,a]. Use ln(2)<0.7 for the tail.
    share = row.target + EXTRA + 2 + h
    a = next(i for i in range(1, 33) if 5*i*i >= 7*(share+n+1))
    p = rel + 7
    floor = share + 14 + 30
    f = align(floor)
    b0 = p + density_bits(a) + rel + 4
    b = b0 + f - p
    t = align(b0 + 8)
    # Integrating across at most 1/8 gives three spare bits for truncation.
    terms = next(m for m in range(8, 512, 8) if (3**m << b0) <= factorial(m))
    return Widths(step, rel, a, p, floor, f, b0, b, t, terms)


def cell_factor(row):
    root = isqrt(row.d-1)+1
    # All intersecting cubes fit inside the ellipsoid enlarged by sqrt(d).
    check(1000*row.d*root < 693*row.outer, "cover volume")
    check(row.radius > 4*root+4 and row.outer > row.radius+1, "shell derivative")
    return 2*(2*row.d + 4*row.nu*root)


def boundary_error(row, w):
    tail = 2*neg(5*w.a*w.a//7)
    return 3*row.slots*((row.d+2)*tail + neg(650) + cell_factor(row)*neg(w.f-30))


def validate(row, w):
    check(1 <= w.a <= 20 and 3 <= w.p <= w.f and w.f >= 31, "domain")
    check(w.b == w.b0 + w.f - w.p, "entropy split")
    check(w.t >= w.b0 and w.terms > 0, "CDF parameters")
    # x = u+h in the positive half, 0 <= h <= 1/8. Bound u*h+h^2/2.
    check(16*w.a + 1 < 3*128, "segment exponent")
    truncation = Fraction(3**w.terms, 8*factorial(w.terms))
    check(truncation <= neg(w.b0+3), "CDF truncation")
    error = truncation + 4*neg(w.t)
    check(error <= neg(w.b0), "CDF certificate")
    # Density oscillation on one bin and the mass error from its two endpoints.
    u = w.a*neg(w.p)
    check(u <= Fraction(1, 2), "density variation")
    mass = 3*neg(w.b0)*(1 << (w.p + density_bits(w.a)))
    delta = neg(w.rel)
    check((1+2*u)*(1+mass)-1 <= delta, "lifted relative error")
    check((ALPHA-2)*delta <= Fraction(1, 4), "Taylor factor")
    check((row.d+2)*ALPHA*delta**2 <= neg(w.step), "slot divergence")
    check(3*row.slots*neg(w.step) <= neg(D_BITS), "path divergence")
    check(Fraction(4, 5)**(row.d+2) < neg(650), "short norm")
    check(cell_factor(row) < 2**14 and row.nu*row.outer < 2**22, "geometry")
    # Normalization, radius shrinkage and rounding to a residue class.
    root = isqrt(row.d+1)+1
    check(3*root < 256 and 2*root*row.nu*row.outer + 256*row.nu + 3*root < 2**30,
          "direction error")
    share = neg(row.target + EXTRA + 2 + ceil_log2(3*row.slots))
    check((row.d+2)*2*neg(5*w.a*w.a//7) <= share, "tail allocation")
    check(neg(650) <= share, "short norm allocation")
    check((1 << 14)*neg(w.f-30) <= share, "boundary allocation")
    check(boundary_error(row, w) <= neg(row.target+EXTRA), "coupling budget")
    normalization_bound(row, w)


def cost(row, w):
    # Assume one coefficient table for the positive half and whole 64-bit words.
    random_bytes = ((row.d+2)*w.b + 7)//8
    horner = (row.d+2)*(w.p-3)*(2*w.terms-1)
    coeff_bytes = 8*w.a * (2*w.terms) * (align(w.t+34)//8)
    return random_bytes, horner, coeff_bytes


def normalization_bound(row, w, rounds=12):
    # Scaled Newton recurrence versus its real trajectory plus per-step floors.
    check(w.f in (256, 320), "supported Q widths")
    scale = 1 << (2*w.f+64)
    ideal = scale*Fraction(2, 3)*Fraction(3, 4)**(1 << rounds)
    error = ideal + 2*(Fraction(3, 2)**rounds-1)
    check(error < 260, "inverse accuracy")
    check((1+260*row.nu*row.outer)*neg(58) < neg(27), "factor accuracy")
    q = 2*(w.f//64)+1
    check(3*q+1 <= 34 and 2*q+2*(w.f//64+1) <= 34, "Newton product width")


def rejection_bounds(row, w, degree=18, cap=4096):
    """Bound unnormalized acceptance error first, then normalize the fine masses."""
    check(17 <= w.a <= 20 and w.f >= 56, "proposal range")
    # ln(2) = 2 atanh(1/3), lower series bound and geometric remainder.
    lower = sum(Fraction(2, (2*i+1)*3**(2*i+1)) for i in range(20))
    upper = lower + Fraction(18, 8*41*3**41)
    den = 49946518145322873
    check(den <= lower*2**56 and upper*2**56 < den+1, "Q56 log")
    check((w.a*w.a << 55) < 289*den, "exponent range")
    # For any point in the proposed cell, |log weight difference| <= z.
    z = (w.a+1+288)*neg(56)
    trunc = Fraction(7, 10)**(degree+1)/factorial(degree+1)
    poly = trunc + 7*neg(60)  # two rounding units per step, ratio < 0.7
    beta = (1+2*z)*(1+2*poly)-1
    check(beta < neg(46), "exp error")
    check(2*beta/(1-beta) <= neg(w.rel), "normalized rejection error")
    # Integrate the odd Taylor partial sum of exp(-x^2/2) on [0,2].
    area = sum(Fraction(2*(-2)**k, (2*k+1)*factorial(k)) for k in range(8))
    check((1-w.a*neg(64))*(1-beta)*area/w.a > Fraction(1, 20), "acceptance rate")
    # Availability diagnostic for 3L blocks only. Aborted Round 1 is separate.
    check(3*row.slots*(row.d+2)*Fraction(19, 20)**cap < neg(row.target+18),
          "retry cap")
    # The alternative strip weights cancel exactly, including the clipped tail.
    weights = [1 << (32-min(32, (j*j << 55)//den)) for j in range(w.a)]
    total = sum(weights)
    check(total < 2**34 and (1-total*neg(64))*(1-beta)*area*2**32/total > Fraction(1, 2),
          "strip acceptance")
    return beta


def scan_cost(row, w):
    table = cost(row, w)[2]
    cuts = (8*w.a)*(w.t//8+8)
    count = (row.d+2)*row.parallel
    return table*count, table+cuts, (table+cuts)*count


def main():
    # ln 2 = 2 atanh(1/3). Bound the remainder by a geometric series.
    partial = sum(Fraction(2, (2*j+1)*3**(2*j+1)) for j in range(3))
    check(Fraction(693, 1000) < partial and partial + Fraction(2*9, 7*3**7*8) < Fraction(7, 10),
          "log bounds")
    # For x = kappa*B*ln(2), exp(x) <= 1/(1-x).
    x = Fraction(ALPHA-1, ALPHA)*neg(D_BITS)*Fraction(7, 10)
    check(0 < x < 1 and x/(1-x) < Fraction(1, 10**6), "transfer factor")
    check(5*max(TARGET.values()) <= ALPHA < 10*max(TARGET.values()), "order penalty")
    kappa = 1 - 1/ALPHA  # floating point only for display
    print(f"alpha={ALPHA} D_total_bits<=2^-{D_BITS} transfer={2**(kappa*2**-D_BITS):.12f}")
    print("profile lambda L ceil_log2(3L) step_bits rel_bits TV_bits a p F_rule F b0 b T terms")
    for row in profiles():
        w = derive(row)
        validate(row, w)
        rejection_bounds(row, w)
        print(row.name, row.target, row.slots, ceil_log2(3*row.slots), w.step, w.rel,
              row.target+EXTRA, w.a, w.p, w.floor, w.f, w.b0, w.b, w.t, w.terms)
        random_bytes, horner, table_bytes = cost(row, w)
        print("  loss_bound_bits=%.9f" % (row.target/ALPHA + kappa*2**-D_BITS + 2**-15),
              "bytes/slot", random_bytes, "Horner_steps/slot", horner,
              "F/T/norm limbs", (w.f+63)//64, w.t//64, (2*w.f+62+63)//64)
        print("  Horner_steps/batch", horner*row.parallel, "coefficient_bytes", table_bytes)
        coeff, per_coord, total = scan_cost(row, w)
        print("  coeff_scan/batch", coeff, "scan_with_cuts/coord", per_coord,
              "scan_with_cuts/batch", total)
        # Ignore negligible truncation, multiply-high rejection and approximation error.
        attempts = (row.d+2)*row.parallel*w.a*sqrt(2/pi)
        print("  reject_beta<2^-46 expected_trials/batch=%.0f" % attempts,
              "expected_coin_bytes/batch=%.0f" % (attempts*64+(row.d+2)*row.parallel*w.f/8))
    print("Conditional hybrid bounds only. CDF tables and implementation still require certification.")


if __name__ == "__main__":
    main()
