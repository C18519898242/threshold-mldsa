# Threshold ML-DSA · Phase A review brief

[简体中文](PHASE_A.zh-CN.md) · [One-page brief / 单页总览](docs/phase-a/OVERVIEW.pdf) · [Evidence and replay](docs/phase-a/REVIEW.md) · [Reduction draft](docs/phase-a/REDUCTION.md)

**Decision requested.** Which steps support a conditional threshold EUF-CMA claim, which require repair, and which require a different assumption or protocol? The first inequality in [§4.1](docs/SECURITY_PROOF.md) has a candidate additive proof. The second remains open. We request design and proof review only.

**Protocol.** Three parties jointly generate a Mode A key and can derive hardened children. All three must sign. Each batch commits to masks, charges before opening, then reveals responses or rejection flags. The final signature uses the ML-DSA verifier. The three profiles are 44, 65Default and opt-in 65ExportCompat. Their share distributions differ from standard single-party key generation.

**Boundary.** Assume semi-honest setup, at most two static corruptions, classical random oracles, a single target path and the [G-08 host contract](docs/THREAT_MODEL.md). Treat all per-party public values as visible. An honest signer's authorization counts even if the request later aborts. Availability, malicious setup, adaptive corruption, QROM, host validation and hardware timing acceptance are outside this engagement.

## Questions in priority order

1. **Reduction from J.** Can the screened joint view of individual T values, corrupt shares and the shared matrix be supplied from MLWE? Can a fresh forgery be mapped to the specified SelfTargetMSIS or MSIS game with explicit loss? Start with the [open transitions](docs/phase-a/REDUCTION.md).
2. **Online simulation.** Do extraction, programming and the §4.9 accounting cover forks, early stops and openings without a response? Are the matrix ROM and fresh-source premises of A-R2 acceptable?
3. **Average cap.** Does §4.7 handle adaptive delivery under one shared challenge oracle? Is condition (E) sufficient for the Default KS2 row, and when can it be established for KS1?
4. **Finite precision.** Does Theorem 1 apply to the implemented v5 sampler, including the rounding cells, trial counts and entropy assumptions?
5. **Parameter evidence.** What can G-03 support after joint screening, shared-matrix preprocessing and multiple targets? Identify any limits specific to ExportCompat.

**Record.** Implementation `25575d76ebfe1f0b23aa9b91366900dbf469d959` · [CI 49086283303](https://github.com/C18519898242/threshold-mldsa/actions/runs/49086283303). Return a disposition, assumptions, losses and required changes per question. AI systems drafted and reviewed most proof material. Independent expert confirmation is pending. No release or Phase B approval is sought.
