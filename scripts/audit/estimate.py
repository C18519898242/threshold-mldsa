"""One process per public input. Run inside the locked Sage image."""
import json
import os
import sys

from sage.all import RR, log, oo, set_random_seed
from sage.version import version
from estimator import LWE, ND, RC, Simulator
from models import plan


def emit(key, value):
    print(key + " " + json.dumps(value, sort_keys=True, ensure_ascii=False,
                                 allow_nan=False), flush=True)


def cost_fields(cost):
    # Include fields that the upstream pretty-printer shortens or suppresses.
    fields = {str(k): str(v) for k, v in cost.items()}
    if cost["rop"] != oo:
        fields["log2_rop"] = float(log(RR(cost["rop"]), 2))
    if "beta" in cost and cost["beta"] != oo:
        fields["block_size"] = int(cost["beta"])
    return fields


def main(label):
    spec = plan()[label]
    if version != os.environ["SAGE_VERSION"]:
        raise RuntimeError("Sage version mismatch")
    emit("environment", dict(sage=version, estimator=os.environ["ESTIMATOR_SHA"],
                             image=os.environ["SAGE_IMAGE"], python=sys.version))
    emit("input", dict(label=label, **spec))
    set_random_seed(204)
    eta = spec["eta"]
    dist = (ND.Uniform(-eta, eta) if spec["summands"] == 1
            else ND.DiscreteGaussian(RR(eta * (eta + 1)).sqrt()))
    params = LWE.Parameters(n=spec["n"], m=spec["m"], q=spec["q"],
                            Xs=dist, Xe=dist, tag=label)
    print("parameters", repr(params), flush=True)
    # A separate GSA/Core-SVP invocation for comparison to published estimates.
    core = LWE.primal_usvp(params, red_cost_model=RC.ADPS16, red_shape_model="gsa")
    print("ADPS16/GSA", repr(core), flush=True)
    emit("core", cost_fields(core))
    print("LWE.estimate MATZOV/GSA", flush=True)
    estimates = LWE.estimate(params, red_cost_model=RC.MATZOV,
                             red_shape_model=Simulator.GSA, jobs=1,
                             catch_exceptions=False, quiet=False)
    emit("results", {name: cost_fields(cost) for name, cost in estimates.items()})
    required = {"usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual", "dual_hybrid"}
    if not required.issubset(estimates):
        raise RuntimeError("Incomplete estimates: " + repr(required - estimates.keys()))


if __name__ == "__main__":
    main(sys.argv[1])
