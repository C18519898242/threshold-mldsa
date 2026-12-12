"""Independent classical checks using the CRYSTALS authors' unmodified optimizer."""
import json
import math
import os
import sys

from MLWE_security import MLWE_optimize_attack, LWE_primal_cost, LWE_dual_cost
from models import CONTROLS, N, Q


print("CRYSTALS revision", os.environ["CRYSTALS_SHA"])
name = sys.argv[1].removeprefix("reference_")
k, ell, eta, beta = CONTROLS[name]
print(name, dict(N=N, ell=ell, k=k, eta=eta, q=Q))
sigma = math.sqrt(eta * (eta + 1) / 3)
for kind, cost in (("primal", LWE_primal_cost), ("dual", LWE_dual_cost)):
    m, block, bits = MLWE_optimize_attack(Q, N * ell, N * k, sigma, cost_attack=cost)
    print("reference", json.dumps(dict(name=name, route=kind, table_beta=beta,
                                      m=m, beta=block, log2_cost=bits)))
