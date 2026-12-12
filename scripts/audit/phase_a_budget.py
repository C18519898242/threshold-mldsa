"""Review arithmetic for G-02/G-01. No random sampling or cryptographic operations."""
from fractions import Fraction
from math import comb, factorial
from pathlib import Path
import re

from models import N, PROFILES

ROOT = Path(__file__).resolve().parents[2]
ALPHA = 1024
D_BITS = 140                 # D_total <= 2^-140 bits
TV_BITS = 272                # separate, additive reference target
TERMS = 4096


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
        check(300000 < v["RPrime"] and p.nu*v["RPrime"] < 2**22 and p.nu <= 6, p.name)
        check(p.tau*p.eta <= 98 and 6*d*d < 2**26 and 2*d < v["RPrime"], p.name)
        count = comb(N, p.tau) * 2**p.tau
        yield p.name, slots, d, count


def reference_ok(slots, d, count, f, b):
    # Union bound, per honest share-slot, then per path. No float logarithms.
    if f < 31 or b <= f + 7:
        return False
    grid = (d+2) * (neg(700) + neg(b-f-7))
    small_norm = neg(650)
    boundary = (2**26 + count) * neg(f-30)
    return 3*slots*(grid + small_norm + boundary) <= neg(TV_BITS)


def main():
    rows = list(profiles())
    m = max(3*slots for _, slots, _, _ in rows)
    step = D_BITS + ceil_log2(m)
    rel = (step + ceil_log2(ALPHA) + 1)//2
    delta = neg(rel)
    # (1+delta)^(a-2) <= 1/(1-(a-2)*delta) <= 4/3, ln(2) > 2/3.
    check((ALPHA-2)*delta <= Fraction(1, 4), "Taylor factor")
    check(ALPHA*delta**2 <= neg(step) and m*neg(step) <= neg(D_BITS), "Renyi cap")
    check(ALPHA*(2*delta)**2 > neg(step), "coarse sufficient rule should fail at one bit less")
    print(f"alpha={ALPHA} M_max={m} D_total_bits<=2^-{D_BITS} D_step_bits<=2^-{step} delta<=2^-{rel}")
    print("profile L ceil_log2(3L) challenge_bits F b")
    floors = []
    for name, slots, d, count in rows:
        h = ceil_log2(3*slots)
        c = ceil_log2(2**26 + count)
        f = TV_BITS + 2 + h + c + 30
        b = f + TV_BITS + 2 + h + 12 + 7
        check(reference_ok(slots, d, count, f, b), name)
        print(name, slots, h, c, f, b)
        floors.append((f, b-f))
    f = align(max(v[0] for v in floors))
    b = align(f + max(v[1] for v in floors))
    t = b + 768
    check(all(reference_ok(s, d, n, f, b) for _, s, d, n in rows), "common widths")
    check(Fraction(4, 5)**2050 < neg(650), "short norm")
    check(sum(Fraction(2, (2*j+1)*3**(2*j+1)) for j in range(3)) > Fraction(693, 1000)
          and 739*693 > 512000, "exp(512) upper bound")
    check(Fraction(32*512**TERMS, factorial(TERMS)) < neg(b+8), "CDF Taylor remainder")
    check(32*TERMS*(2**739+1)*neg(t) + neg(b+8) + 36*neg(t) < neg(b),
          "CDF error assuming a certified constant and exact intermediate products")
    print(f"reference F={f} b={b} T={t} TV_total<=2^-{TV_BITS}")
    print("Arithmetic only. Neither a per-output Renyi certificate nor a constant-time implementation.")


if __name__ == "__main__":
    main()
