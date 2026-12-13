# Phase A · Review guide and evidence register

[简体中文](REVIEW.zh-CN.md) · [Brief](../../PHASE_A.md) · [Open reduction](REDUCTION.md) · [Scope and G-items](../AUDIT_SCOPE.md)

**Start with the second inequality in [G-02 §4.1](../SECURITY_PROOF.md).** Review transitions S0–S3 in the [draft](REDUCTION.md) before assigning any security level. The five records below are inputs to that decision. Internal review accepted the additive route as a candidate under its premises. No external finding has been recorded.

## 1. Premises requiring a written disposition

| ID | Premise | What must be checked |
| --- | --- | --- |
| M1 | Classical ROM | One lazy SHAKE256 stream per exact input, consistent prefixes and suffixes, explicit programming and query counts. Confirm the commitment and echo domains, seed reuse and challenge prequeries. QROM is excluded. |
| M2 | [ExpandA](../../internal/fips204/sample.go) | Independent, unprogrammed classical SHAKE128 oracle for §§4.3 and 4.8. The fixed-seed marginal is uniform under this premise. An all-seed union covers selection. Review any conditioning on setup success and any later change in the matrix oracle. |
| M3 | Setup and corruption | Semi-honest Mode A, coefficient limits, exact spectral premise, and (E) where required. No remote proof of compliance. Separate 0, 1 and 2 static corruptions. Public per-party T, adversarial scheduling, retries and selective delivery remain visible. |
| M4 | [G-08](../THREAT_MODEL.md) | Authenticated party and frame binding, authorization including external `mu`, durable atomic reservations and batch consumption, fencing at send, anti-rollback across clones, AEAD with trusted metadata, fresh entropy and no extra observable side channels. The memory guard is a reference. Host evidence is pending. |
| M5 | Claim and history | Start with one fresh target path. Keep authorized aborts in the authorization set. Account for related paths, multiple users, historical floating-point masks and previously uncharged openings separately. Exclude availability, proactive refresh, malicious DKG and online key export. |

## 2. Five review records

Run the commands below from the extracted root **after §3 integrity verification**. Use Python 3.11+ with the standard library and Go 1.25.0 with dependencies from [go.mod](../../go.mod) and [go.sum](../../go.sum). Go needs cached modules or network access. The conventional shell commands use `python`, which may be named `python3`.

### A1 · Theorem 1, finite precision

[Proof §§1–3](../SECURITY_PROOF.md) · [G-01 §§1–4, 7](../audit/G01_SAMPLER.md) · [Mask implementation](../../g01_mask.go)

**Premises.** M1, M3–M5. For $h=3-t$ honest parties, $M\le hL$ where $L=K\,\mathrm{MaxBatches}\,Q_{\rm sign}$ per party. Check the padded independent tape, strip likelihood ratio, shared trial counts, fixed-width arithmetic, single decision and information visible before that decision.

**Claim.** With $\kappa=1-1/1024$ and $B=2^{-20}$ bits, $P(E)\le2^{\kappa B}\min(1,I(E)+\eta)^\kappa$. Check the cell integral and $\eta=2^{-144}$ for 44 or $2^{-208}$ for either 65. Entropy replacement and delaying commitments stay outside the exponent. The active sampler is the strip route. Inverse CDF is historical.

```sh
python -B scripts/audit/phase_a_budget.py
python -B -m unittest discover -s scripts/audit -p test_g01_go.py
go test -count=1 -tags g01proto -run 'G01|Oracle' -skip '^TestG01Measure$' .
```

### A2 · Online simulation and first inequality

[Proof §§4.2–4.6 and 4.9](../SECURITY_PROOF.md) · [Signing](../../sign.go) · [Six v5 vectors](../../testdata/sign_v5.json)

**Premises.** M1–M5. Freeze corrupt commitments at the first local export. Program honest commitments at disclosure. Choose private group seeds and program challenges only on unused inputs before the last necessary frame. Count unanswered openings, retries and forks. Distinguish private hybrid failures from protocol attribution.

**Claim.** Sample accepted z first and set $W=Az_1+z_2-cT_i$. Verify the signed rejection submeasure, including missing cap mass. A3 and A4 complete the proposed additive comparison. Sum binding, exceptional-matrix and programming costs separately. Include finite-draw error $<2^{-234}$ once. The vectors check identities on examples only.

```sh
python -B scripts/audit/ideal_simulation.py
python -B -m unittest discover -s scripts/audit -p test_ideal_simulation.py
go test -count=1 -run 'TestG01SignV5Golden|TestSigningGuard|TestSignPerKeySequentialLease' .
```

### A3 · Average cap and (E)

[Proof §4.7](../SECURITY_PROOF.md) · [Root](../../dkg.go) · [Child](../../derive.go) · [Energy check](../../keyshare.go) · [Suite change](../../CHANGELOG.md)

**Premises.** M1, M3–M5. Check the Gaussian covariance order in Chen–Dafnis–Paouris Theorem 1(i), the finite seed table, all-share union and charging every possible honest contributor before selective delivery. Each Default KS2 honest share obeys $U_1+36U_2\le174893$ with $U_i=\|s_i\|_2^2$. KS1 eligibility needs separate evidence per share and path.

**Claim.** For the unconditioned single-path calculation, cap costs are below $2^{-190}$ (44), $2^{-206}$ (Default with E), $2^{-181}$ (Default universal) and $2^{-213}$ (ExportCompat). These are one component of the bound.

```sh
python -B scripts/audit/average_cap.py
python -B -m unittest discover -s scripts/audit -p test_average_cap.py
go test -count=1 -run 'TestDefaultEnergy|TestG07' .
```

### A4 · A-R2 statistical lemma

[Games](../audit/A_R2.md) · [Statistical argument §§2–6](../audit/A_R2_STATISTICAL.md) · [Proof §4.8](../SECURITY_PROOF.md)

**Premises.** M1–M5. Each target is fresh with shift fixed before insertion. Use the whole rounded ellipsoid and the common forced rejection continuation. Check joint CRT projections, dual spacing, periodization, both subset sums, the all-seed union and any conditioning factor. The Gaussian proxy in §1 is excluded from the proof.

**Claim.** For uniform A the common mean chi-square bound is $2^{-4000}$. In the unconditioned matrix ROM, $Mp\Delta\le Mp(\alpha_{r'}+\alpha_r)<2^{-981}$. The exponent applies to the weighted single-path term. This comparison does not cover conditioning on actual rejection or the full response pair.

```sh
python -B scripts/audit/a_r2_statistical.py
python -B -m unittest discover -s scripts/audit -p 'test_a_r2*.py'
```

### A5 · G-03 estimates and conditioning

[Report §§2–5](../audit/G03_ESTIMATES.md) · [Pinned inputs](../../scripts/audit/g03.lock) · [Saved results](../../scripts/audit/results/summary.json) · [Independent replay instructions](../../scripts/audit/README.md)

**Premises.** Check the two controls before the threshold models. Distinguish public full T from the aggregate proxy. These estimates use independent coefficient models before screening. Conditional event bounds require justified joint probabilities. The historical pass-rate experiment covers the spectral screen alone.

**Evidence.** Single-share classical Core-SVP estimates in profile order 44, Default, ExportCompat are 123.808, 165.272 and 151.548. Keep MATZOV, screening losses and event probabilities separate. Review repeated targets sharing A on one path and different expansions across paths. The command checks 17 saved logs and their summaries offline. It does not rerun Sage or establish a base advantage.

```sh
python -B scripts/audit/verify.py
```

## 3. Snapshot and reproducibility

**Implementation.** `audit-prep` at `25575d76ebfe1f0b23aa9b91366900dbf469d959`. [Run 49086283303](https://github.com/C18519898242/threshold-mldsa/actions/runs/49086283303) completed successfully. [CI.json](CI.json) records the selected run, job IDs, steps and conclusions. It is a transcript of selected API fields. Check the original run for provenance. The [workflow](../../.github/workflows/ci.yml) ran tests and two race builds. The run predates the packaging files.

**Inventory.** The ZIP root has `REVISION.json` (implementation and materials commits) and `SHA256SUMS` (every other file, including that revision record). [FILES.txt](FILES.txt) lists the 165 Git files. [The builder](../../scripts/phase_a_package.py) reads committed blobs only. It pins all 155 baseline files except the two scope ledgers and the [progress memo](../PRE_AUDIT_MEMO.zh-CN.md), which track this delivery. The ten additions are this review material and the packaging script. Historical [BASELINE.json](../audit/BASELINE.json) belongs to an earlier snapshot. Excluded directories include `docs/opus-review/`, `docs/superpowers/` and external `reviews/`. The supplied binary fixtures use public test inputs.

**Verify before running tests.** Obtain the archive digest through a trusted channel. The accompanying `.zip.sha256` alone cannot establish authenticity. From the delivery directory, with exactly one such archive, use the first command on systems with GNU coreutils. On PowerShell compare `(Get-FileHash -Algorithm SHA256 -Path .\threshold-mldsa-phase-a-*.zip).Hash` with the published digest. Extract to an empty directory and run the second block there. Do not copy the sidecar into that directory.

```sh
sha256sum -c threshold-mldsa-phase-a-*.zip.sha256
```

```sh
python -B scripts/phase_a_package.py verify
python -B -m unittest discover -s scripts/audit
go mod verify
go test -count=1 -timeout=30m ./...
go test -count=1 -timeout=30m -tags mldsa_testing ./...
```

The first command checks the exact file set and hashes offline. The next runs 29 checks. To reproduce CI's race coverage use a supported Go race platform with CGO and a C compiler. The [interop tests](../../internal/fips204/fips204_test.go), [signing tests](../../sign_test.go), [guard tests](../../sign_guard_test.go), [six signing vectors](../../testdata/sign_v5.json) and [27 legacy fixtures](../../testdata/legacy_v1/manifest.json) are supporting evidence. Mode B is testing-only.

```sh
go test -race -count=1 -timeout=30m ./...
go test -race -count=1 -timeout=30m -tags mldsa_testing ./...
```

**Rebuild.** In a full Git checkout at the exact `materials` commit from `REVISION.json` with the implementation commit available, run `python -B scripts/phase_a_package.py build ../phase-a-rebuilt`. Compare both the ZIP digest and the internal manifest. The PDF is a pinned blob. Rebuilding the ZIP needs no fonts, PDF tools or local working-tree edits. No tag is assigned.

## 4. Disclosure and response format

AI systems produced most proof drafts and much of the preliminary review, including algebraic arguments, verification scripts and revisions after project feedback. Several checks share formulas and parameters with the prose. Re-derive critical steps independently and report any missing premise. Project review and green CI are supporting evidence only. Hardware timing validation on bare-metal x86-64 and physical ARM64, host integration, Phase B implementation audit and final release freeze remain outstanding and outside this request.

Please return one row per question, S0–S3 transition or finding. Indicate which conclusions survive if a premise is rejected.

| ID / location | Disposition | Premises and scope | Quantified loss or gap | Priority and minimum change |
| --- | --- | --- | --- | --- |
|  |  |  |  |  |
