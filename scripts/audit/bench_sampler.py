"""Generate public test fixtures and time two offline coordinate samplers on Linux."""
import argparse
from decimal import Decimal as D, localcontext
from math import comb, factorial
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from phase_a_budget import check, derive, profiles, validate

HERE = Path(__file__).resolve().parent
UNIT = 1 << 56
SCALE = 1 << 60


def probability(x):
    """Independent integer division oracle for the reciprocal-based C++ reduction."""
    den = int(D(2).ln()*UNIT)
    e, r = divmod(x*x >> 57, den)
    v = 0
    for k in reversed(range(19)):
        v = SCALE//factorial(k) - ((v*r) >> 56)
    return e, v


def exp_cases():
    with localcontext() as context:
        context.prec = 100
        points = {0, 1, 20*UNIT-1}
        for i in range(1, 289):
            x = int((2*i*D(2).ln()).sqrt()*UNIT)
            points.update([x-1, x, x+1])
        points.update(i*UNIT//64 for i in range(20*64))
        for x in sorted(points):
            e, v = probability(x)
            exact = (-(D(x)/UNIT)**2/2).exp()
            check(0 <= e <= 288 and 0 < v <= SCALE, "Bernoulli range")
            check(abs(D(v)/(SCALE << e)/exact-1) < D(2)**-46, "exp probe")
            yield (x, e, v)


def integral(u, n=None):
    """Coefficients of the integrated exponential on [u,u+1/8], before scaling.

    With n terms, differentiate the truncated series S_n to obtain
    S_n' = -(u+h)(S_n - (-u*h-h*h/2)^(n-1)/(n-1)!).
    Without n, use a longer expansion for anchor and probe generation.
    """
    size = 2*n-1 if n else 360
    last = [D(0)]*(size+1)
    if n:
        for j in range(n):
            power = u**(n-1-j) if j < n-1 else D(1)
            last[n-1+j] = (-1)**(n-1)*comb(n-1, j)*power/((1 << j)*factorial(n-1))
    prev, cur = D(0), D(1)
    result = []
    for i in range(size):
        result.append(cur/(i+1))
        z = cur-last[i]
        prev, cur = z, -(u*z+prev)/(i+1)
    return result


def evaluate(coeff, h):
    y = D(0)
    for x in reversed(coeff):
        y = (x+y)*h
    return y


def fixture(out, w):
    """High-precision decimal fixtures for timing only. No interval certification."""
    with localcontext() as context:
        context.prec = 210
        scale = 1 << w.t
        width = w.t//8 + 8
        def encode(x):
            return int((x*scale).to_integral_value()).to_bytes(width, "little", signed=True)

        anchors = [D(0)]
        data = []
        for i in range(8*w.a):
            u = D(i)/8
            phi = (-u*u/2).exp()
            ref = integral(u)
            anchors.append(anchors[-1]+phi*evaluate(ref, D(1)/8))
            data.append((u, phi, ref))
        norm = 2*anchors[-1]
        cuts, table, probes = [], [], []
        for i, (u, phi, ref) in enumerate(data):
            start = D("0.5")+anchors[i]/norm
            cuts.append(encode(start))
            table.append(cuts[-1])
            table.extend(encode(phi*x/norm) for x in integral(u, w.terms))
            # Probe both ends of each segment using interior coarse-bin midpoints.
            for j in (0, (1 << (w.p-3))-1):
                h = (D(j)+D("0.5"))/(1 << w.p)
                q = start + phi*evaluate(ref, h)/norm
                mid = (2*int(q*(1 << w.b0))+1) << (w.t-w.b0-1)
                for sign in (0, 1):
                    probes.append(mid.to_bytes(width, "little") +
                                  struct.pack("<QQ", sign, (i << (w.p-3))+j))
        out.write(b"".join(cuts+table))
        out.write(struct.pack("<Q", len(probes)))
        out.write(b"".join(probes))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rounds", type=int, default=3, choices=range(101), metavar="0..100")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as tables:
        exe = Path(tmp)/"bench_sampler"
        opts = ["g++", "-std=c++17", "-O3", "-march=native", "-Wall", "-Wextra", "-Werror"]
        subprocess.run([*opts, HERE/"bench_sampler.cpp", "-o", exe], check=True)
        cases = list(exp_cases())
        tables.write(struct.pack("<Q", len(cases)))
        for case in cases:
            tables.write(struct.pack("<QQQ", *case))
        for row in profiles():
            w = derive(row)
            validate(row, w)
            fixture(tables, w)
        tables.seek(0)
        print(f"Checked {len(cases)} exp inputs. Round 0 is warm-up.", file=sys.stderr)
        subprocess.run([exe, str(args.rounds)], stdin=tables, check=True)


if __name__ == "__main__":
    main()
