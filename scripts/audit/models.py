"""Public scalar-LWE inputs only. No keys, traces or network inputs."""
from dataclasses import asdict, dataclass
from math import log2

Q = 8380417
N = 256


@dataclass(frozen=True)
class Profile:
    name: str
    k: int
    ell: int
    eta: int
    nu: int
    tau: int
    bmax: int
    reference: int


PROFILES = (
    Profile("MLDSA44", 4, 4, 2, 2, 39, 580, 424),
    Profile("MLDSA65Default", 6, 5, 2, 6, 49, 690, 566),
    Profile("MLDSA65ExportCompat", 6, 5, 1, 6, 49, 405, 519),
)
# Dilithium round 3 spec, table 1. These are not the repo's GSA numbers.
CONTROLS = {"MLDSA44": (4, 4, 2, 423), "MLDSA65": (6, 5, 4, 624)}
# Views with individual T use the same single-target instance. The multiplier
# describes one sequential strategy, never an increase in the security claim.
VIEWS = {
    "two_corrupt": (1, 1),
    "one_corrupt": (2, 2),
    "zero_transcript": (3, 3),
    "zero_pk_only_proxy": (3, 1),
}


def model(k, ell, eta, terms):
    return dict(n=N * ell, m=N * k, q=Q, eta=eta, summands=terms,
                distribution="uniform" if terms == 1 else "matched_gaussian",
                variance=terms * eta * (eta + 1) / 3)


def plan():
    rows = {}
    for label, (k, ell, eta, beta) in CONTROLS.items():
        rows["control_" + label] = dict(**model(k, ell, eta, 1),
                                          view="control", reference=beta)
    for p in PROFILES:
        for view, (unknown, targets) in VIEWS.items():
            hidden = view == "zero_pk_only_proxy"
            rows[p.name + "_" + view] = dict(
                **model(p.k, p.ell, p.eta, 3 if hidden else 1),
                profile=asdict(p), view=view, unknown=unknown, targets=targets,
                sequential_log2_factor=log2(targets),
                reference=None if hidden else p.reference,
            )
    return rows
