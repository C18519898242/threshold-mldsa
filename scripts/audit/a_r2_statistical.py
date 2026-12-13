"""A-R2: diagnostic Gaussian proxy and separate rational CRT bounds."""
from fractions import Fraction as F
from math import ceil, comb, factorial, lgamma, log, log2, pi, sqrt

from ideal_simulation import bits, ring_checks
from models import N, PROFILES, Q
from phase_a_budget import check, neg, profiles

CUT = 48
WIDTH = 1 << 14
MEAN_BITS = 4000
GOOD_BITS = 2048


def gaussian_proxy(row, model, radius):
    """Continuous Gaussian and dual volume heuristic. No proof uses these floats."""
    d = row.d
    sigma = radius / sqrt(d + 2)
    log_det = N * (model.ell * log2(row.nu) - model.k * log2(Q))
    log_ball = d/2 * log2(pi) - lgamma(d//2 + 1)/log(2)
    shortest = 2**((log_det - log_ball)/d)
    log_mass = -log_det - d * log2(2*sqrt(pi)*sigma)
    return sigma, shortest, 1 - log_mass/2


def small_subsets(row, model, radius):
    """Bound sum for 1..CUT roots, retaining the nonconstant frequencies only."""
    d, m = row.d, row.d//2
    check(Q**CUT <= 32**N and 6*radius >= 4*32, "dual spacing and Bessel range")
    shells = 2 * (10*(m+1))**2 * F(32, 6*radius) * F(160*m, 3*radius)**d
    # binomial(n,j) <= n^j. Extend only the positive weights to infinity.
    return shells * F(N, Q**model.ell - N)


def large_subsets(row, model, radius):
    """Sum over CUT+1..N roots using one common denominator for all terms."""
    d, m, nu, ell, k = row.d, row.d//2, row.nu, model.ell, model.k
    check(d <= 54**2 and nu >= 1, "rounding displacement")
    check(factorial(N//2) < 49**(N//2) and 4*49*10 < 64*31, "packing constant")
    h = ceil(F(2200*(radius+27)**2, 483*WIDTH**2))

    def numerator(u, upper):
        # u times min(primal, dual) after factoring out q^-j per polynomial.
        return min(8*u + upper, u + 8*upper)

    weights = {}
    for j in range(CUT+1, N+1):
        upper = 1 << ((23*j + N-1)//N)
        check(upper**N >= Q**j, "root determinant scale")
        weights[upper] = weights.get(upper, 0) + comb(N, j)*Q**(ell*(N-j))
    total = sum(weight * numerator(nu*WIDTH, upper)**(N*ell)
                * numerator(WIDTH, upper)**(N*k) for upper, weight in weights.items())
    return F((1 << h) * factorial(m) * total, 3**m * radius**d * (nu*Q)**(N*ell))


def certificate(row, model, radius):
    check(row.name == model.name and row.d == N*(model.k + model.ell), "profile")
    check(row.d % 2 == 0 and radius in (row.outer, row.radius), "ball")
    small = small_subsets(row, model, radius)
    large = large_subsets(row, model, radius)
    mean = small + large
    check(mean <= neg(MEAN_BITS), "uniform matrix chi-square")
    return bits(small), bits(large), bits(mean), bits(mean/4)//2


def results():
    ring_checks()
    rows = list(profiles())
    check(len(rows) == len(PROFILES) == 3, "profile count")
    result = {}
    for row, model in zip(rows, PROFILES):
        for radius in (row.outer, row.radius):
            result[row.name, radius] = certificate(row, model, radius)
        check(3*row.slots < 2**42, "single-path multiplier")
    bad = len(result) * 2**256 * neg(MEAN_BITS) / neg(GOOD_BITS)
    check(len(result) == 6 and bad < neg(1693), "all-seed union")
    check(GOOD_BITS == 2048 and bad + neg(1025) < neg(1024), "one unconditioned game")
    check(2**42 * 2 * neg(1024) == neg(981), "single-path image term")
    return result


if __name__ == "__main__":
    print("Gaussian heuristic only | R | sigma | dual length | -log2(SD proxy)")
    for row, model in zip(profiles(), PROFILES):
        for radius in (row.outer, row.radius):
            sigma, shortest, proxy = gaussian_proxy(row, model, radius)
            print(row.name, radius, f"{sigma:.2f}", f"{shortest:.6f}", f"{proxy:.1f}", sep=" | ")
    print("Rational bounds, floor(-log2) | R | small | large | mean chi-square | joint SD")
    for (name, radius), values in results().items():
        print(name, radius, *values, sep=" | ")
    print("Unconditioned matrix ROM: bad table < 2^-1693, single-path image term < 2^-981")
