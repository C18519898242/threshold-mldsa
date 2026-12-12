"""Independent Monte Carlo check of the pre-screen i.i.d. law in §3.3."""
import json
import math

import numpy as np
import scipy
from scipy.stats import beta

from models import N, PROFILES


def sample(p, seed):
    rng = np.random.Generator(np.random.PCG64(seed))
    trials, chunk = 20000, 100
    passed = 0
    margin = p.bmax - 1e-3
    nearest = math.inf
    for _ in range(trials // chunk):
        x = rng.integers(-p.eta, p.eta + 1, (chunk, p.ell + p.k, N))
        power = np.abs(np.fft.fft(x, 2*N, axis=-1)[:, :, 1::2]) ** 2
        score = power[:, :p.ell].sum(axis=1) / p.nu**2 + power[:, p.ell:].sum(axis=1)
        bounds = np.sqrt(p.tau * score.max(axis=1))
        passed += int(np.count_nonzero(bounds <= margin))
        nearest = min(nearest, float(np.abs(bounds - margin).min()))
    # Exact one-sided binomial interval, for each profile separately.
    low = float(beta.ppf(0.01, passed, trials - passed + 1)) if passed else 0.0
    return dict(trials=trials, seed=seed, passed=passed, rate=passed/trials,
                lower_99=low, closest_to_threshold=nearest,
                conditional_bits_at_lower=[-j*math.log2(low) for j in (1, 2, 3)])


if __name__ == "__main__":
    print("numpy", np.__version__, "scipy", scipy.__version__, "PCG64")
    for i, profile in enumerate(PROFILES):
        print("screening", json.dumps(dict(profile=profile.name,
              **sample(profile, 204000 + i)), sort_keys=True, allow_nan=False))
