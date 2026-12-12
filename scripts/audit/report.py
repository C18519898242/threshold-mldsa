"""Validate the complete set of raw outputs and derive a machine-readable table."""
import argparse
import json
from math import floor, isclose
from pathlib import Path

from models import CONTROLS, PROFILES, plan

# Dilithium v3.1 Table 1, LWE classical and quantum Core-SVP columns.
PUBLIC_CORE = {"MLDSA44": (123, 112), "MLDSA65": (182, 165)}


def records(path, key):
    return [json.loads(line[len(key)+1:]) for line in path.read_text(encoding="utf-8").splitlines()
            if line.startswith(key + " ")]


def one(path, key):
    values = records(path, key)
    if len(values) != 1:
        raise ValueError(f"{path}: expected one {key} record")
    return values[0]


def same_single_target(a, b):
    # Across independent runs, only this Sage log cost showed last-bit drift.
    key = "bdd_mitm_hybrid"
    left, right = a["lattice"][key], b["lattice"][key]
    if not isclose(left, right, rel_tol=0, abs_tol=1e-12):
        return False
    return dict(a, lattice={**a["lattice"], key: right}) == b


def summarize(root, controls):
    summary = {}
    for name, spec in plan().items():
        if controls and spec["view"] != "control":
            continue
        path = root / "raw" / (name + ".log")
        if one(path, "input") != dict(label=name, **spec):
            raise ValueError(f"{name}: mismatched input")
        environment = one(path, "environment")
        if environment != summary.setdefault("environment", environment):
            raise ValueError(f"{name}: environment mismatch")
        core = one(path, "core")
        results = one(path, "results")
        required = ("usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual", "dual_hybrid")
        if set(results) != set(required) | {"arora-gb", "bkw"}:
            raise ValueError(f"{name}: missing or unexpected estimator method")
        for method in required:
            if "log2_rop" not in results[method]:
                raise ValueError(f"{name}: no finite result for {method}")
        best = min(required, key=lambda key: results[key]["log2_rop"])
        beta = core["block_size"]
        ref = spec["reference"]
        delta = beta - ref if ref is not None else None
        print(name, "reference", ref, "GSA beta", beta, "delta", delta,
              best, f'{results[best]["log2_rop"]:.2f}', flush=True)
        summary[name] = dict(core_beta=beta, delta=delta, reference=ref,
                             core_log2_rop=core["log2_rop"], cheapest=best,
                             lattice={m: results[m]["log2_rop"] for m in required})
    for label in CONTROLS:
        row = summary["control_" + label]
        beta = row["core_beta"]
        # Table 1 reports integer costs. The table beta is NOT a primal-only target.
        if not isclose(row["core_log2_rop"], 0.292 * beta):
            raise ValueError(f"{label}: ADPS16 cost mismatch")
        costs = (floor(row["core_log2_rop"]), floor(0.265 * beta))
        if costs != PUBLIC_CORE[label]:
            raise ValueError(f"{label}: public Core-SVP mismatch {costs}")
        row["integer_core_costs"] = costs
        if not controls:
            checks = records(root / "raw" / ("reference_" + label + ".log"), "reference")
            if [(r["name"], r["route"]) for r in checks] != [(label, "primal"), (label, "dual")]:
                raise ValueError(f"{label}: missing independent reference")
            row["crystals_classical"] = checks
    if not controls:
        rows = records(root / "raw/screening.log", "screening")
        if [r["profile"] for r in rows] != [p.name for p in PROFILES]:
            raise ValueError("Missing or duplicate screening result")
        summary["screening"] = rows
        for p in PROFILES:
            # Only the sequential work multiplier changes for exposed-T views.
            for view in ("one_corrupt", "zero_transcript"):
                if not same_single_target(summary[p.name+"_"+view], summary[p.name+"_two_corrupt"]):
                    raise ValueError(f"{p.name}: inconsistent single-share estimates")
        (root/"summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True,
                                                   allow_nan=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    summarize(args.root, args.controls)
