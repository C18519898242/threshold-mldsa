"""Offline integrity and consistency checks. Requires only the Python standard library."""
import argparse
import hashlib
import json
import math
import re
import shutil
import tempfile
from pathlib import Path

from models import CONTROLS, N, PROFILES, Q, plan
from report import one, summarize

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def manifest(root, path, expected):
    lines = path.read_text(encoding="utf-8").splitlines()
    entries = dict(reversed(line.split("  ", 1)) for line in lines)
    require(len(lines) == len(entries) and entries.keys() == expected, f"file list in {path}")
    for name, checksum in entries.items():
        actual = hashlib.sha256((root / name).read_bytes()).hexdigest()
        require(actual == checksum, f"SHA-256 mismatch for {name}")


def check_mapping():
    # Check this snapshot without importing or running the Go module.
    ring = (REPO / "internal/ring/poly.go").read_text(encoding="utf-8")
    for key, value in (("N", N), ("Q", Q)):
        require(re.search(rf"^\s*{key}\s*=\s*{value}\s*$", ring, re.M), key)
    params = (REPO / "params.go").read_text(encoding="utf-8")
    schemes = (REPO / "internal/fips204/scheme.go").read_text(encoding="utf-8")
    for p in PROFILES:
        match = re.search(r"Profile:\s*" + p.name + r",([^}]+)", params)
        require(match, f"unknown Go profile {p.name}")
        values = dict(re.findall(r"(\w+):\s*(\d+),", match[1]))
        for key, value in dict(K=p.k, L=p.ell, EtaShare=p.eta, BMax=p.bmax, Nu=p.nu).items():
            require(int(values[key]) == value, f"{p.name} {key}")
        control = next(label for label in CONTROLS if p.name.startswith(label))
        scheme = schemes.split("scheme" + control + " = Scheme{")[1].split("}")[0]
        fields = dict(re.findall(r"(\w+):\s*(\d+),", scheme))
        k, ell, eta, _ = CONTROLS[control]
        require((k, ell) == (p.k, p.ell), control)
        for key, value in dict(K=k, L=ell, Eta=eta, Tau=p.tau).items():
            require(int(fields[key]) == value, f"{control} {key}")


def check_screening(rows):
    for i, r in enumerate(rows):
        n, k, low = r["trials"], r["passed"], r["lower_99"]
        require(n == 20000 and r["seed"] == 204000+i and r["rate"] == k/n, r["profile"])
        # Independently invert the one-sided interval using the binomial upper tail.
        tail = math.fsum(math.exp(math.lgamma(n+1) - math.lgamma(j+1) - math.lgamma(n-j+1)
                                  + j*math.log(low) + (n-j)*math.log1p(-low))
                         for j in range(k, n+1))
        require(math.isclose(tail, 0.01, rel_tol=1e-7), r["profile"] + " confidence limit")
        bits = r["conditional_bits_at_lower"]
        require(len(bits) == 3 and all(math.isclose(bits[h-1], -h*math.log2(low))
                                       for h in (1, 2, 3)), r["profile"] + " conditioning")


def log_cost(value):
    # Some Sage dual-hybrid costs print as a rounded symbolic sum. Never eval a log.
    parts = re.fullmatch(r"([0-9.eE+-]+)\*e\^\((-?\d+)\) \+ ([0-9.eE+-]+)", value)
    if parts:
        return math.log2(float(parts[1]) * math.exp(int(parts[2])) + float(parts[3]))
    return math.log2(float(value))


def verify(root):
    check_mapping()
    raw = {"raw/" + name + ".log" for name in plan()} | {"raw/screening.log"}
    raw.update("raw/reference_" + name + ".log" for name in CONTROLS)
    manifest(root, root / "SHA256SUMS", raw | {"scripts.sha256", "image-id.txt", "summary.json"})
    manifest(HERE, root / "scripts.sha256", {"g03.lock", "reference.py", "models.py",
             "estimate.py", "screening.py", "report.py", "run.sh"})
    lock = dict(line.split("=", 1) for line in (HERE / "g03.lock").read_text(encoding="utf-8").splitlines()
                if "=" in line and not line.startswith("#"))
    require((root / "image-id.txt").read_text(encoding="utf-8").strip() == lock["IMAGE_ID"], "image ID")
    data = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    env = data["environment"]
    for key, var in dict(sage="SAGE_VERSION", estimator="ESTIMATOR_SHA", image="SAGE_IMAGE").items():
        require(env[key] == lock[var], key)
    for label in CONTROLS:
        log = root / "raw" / ("reference_" + label + ".log")
        require(log.read_text(encoding="utf-8").splitlines()[0] == "CRYSTALS revision " + lock["CRYSTALS_SHA"], label)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "raw").mkdir()
        for name in raw:
            shutil.copyfile(root / name, work / name)
        summarize(work, controls=False)
        require(data == json.loads((work / "summary.json").read_text(encoding="utf-8")), "stale summary")
    for name in plan():
        path = root / "raw" / (name + ".log")
        for cost in [one(path, "core"), *one(path, "results").values()]:
            if cost["rop"] != "+Infinity":
                require(math.isclose(log_cost(cost["rop"]), cost["log2_rop"], abs_tol=2e-7), name)
    check_screening(data["screening"])
    print(f"OK: {len(raw)} logs, script and output hashes, Go mapping, costs and intervals")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("root", nargs="?", type=Path, default=HERE / "results")
    verify(cli.parse_args().root)
