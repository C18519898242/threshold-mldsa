# G-03 · Lattice estimates for three threshold ML-DSA profiles

[简体中文](G03_ESTIMATES.zh-CN.md) · [Audit ledger](../AUDIT_SCOPE.md#6-execution-status) · [Reproduction and offline checks](../../scripts/audit/README.md) · [Machine-readable summary](../../scripts/audit/results/summary.json)

**2026-12-12 · `audit-prep` · source `4b8137e` · Phase A review pending.** With individual `PartyPublicT` values exposed, the three single-share primal-uSVP block sizes are **424, 566 and 519**, matching the simplified [§3.3 estimates](../PROTOCOL_SPEC.md). Dual-hybrid costs less than the primal methods for both ML-DSA-65 share profiles. Review the cost and success criterion of each method. These measurements establish neither a security lower bound nor production readiness.

## 1. Standard controls first

The [lock file](../../scripts/audit/g03.lock) pins the Linux amd64 image by digest, Sage 10.6, `malb/lattice-estimator` at `67e4e7d7f658b572128c22698a0fb6226e1e8358` and the CRYSTALS sources. Both standard controls ran through the full `LWE.estimate` before the threshold cases. A separate comparison uses the [authors’ classical optimizer](https://github.com/pq-crystals/security-estimates/blob/75c26949a902ca297b181375bfb7cfaf22cce784/MLWE_security.py). C44 and C65 use standard η values of 2 and 4 respectively.

The reference is [Dilithium v3.1 Table 1 and Appendix C.2](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf). Here β denotes the BKZ block size. Both author columns give β / selected samples. The final two columns give classical / quantum integer Core-SVP exponents.

| Control and author log | Published β | Estimator primal β | Author primal | Author dual | Published exponents | ADPS16 here |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [C44](../../scripts/audit/results/raw/reference_MLDSA44.log) | 423 | 424 | 424 / 977 | 422 / 1014 | 123 / 112 | 123 / 112 |
| [C65](../../scripts/audit/results/raw/reference_MLDSA65.log) | 624 | 624 | 624 / 1319 | 622 / 1286 | 182 / 165 | 182 / 165 |

**Extent of reproduction.** Applying `floor(0.292β)` and `floor(0.265β)` to the primal β with the pinned [ADPS16 coefficients](https://github.com/malb/lattice-estimator/blob/67e4e7d7f658b572128c22698a0fb6226e1e8358/estimator/reduction.py) recovers all four integers. The quantum column rescales cost without a separate optimization. Both implementations agree on primal β. C44 differs from the paper by +1 for primal and −1 for the authors’ classical dual at 422. The authors’ classical dual β for C65 is 622, a difference of −2. An initial check stopped because it required the authors’ returned dual β to equal the table. The recorded run separates the methods, preserves β differences and checks the integer exponents. **The published table is only partially reproduced.** No η, dimensions, sample limits or search steps were adjusted to fit it.

## 2. Inputs and four views

Appendix C.2 expands module equations into scalar LWE with `n = 256ℓ`, `m ≤ 256k` and `q = 8380417`. Here `m` limits the available equations. The rotated rows have structure. A generic estimate does not prove equivalence to independent random rows. See the [share profiles](../../params.go), [standard profiles](../../internal/fips204/scheme.go) and [model](../../scripts/audit/models.py). All threshold inputs model ideal independent Mode A samples before screening.

| Profile | k, ℓ | n, max m | Share η | ν, τ, Bmax | Share variance | Sum variance |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `MLDSA44` | 4, 4 | 1024, 1024 | 2 | 2, 39, 580 | 2 | 6 |
| `MLDSA65Default` | 6, 5 | 1280, 1536 | 2 | 6, 49, 690 | 2 | 6 |
| `MLDSA65ExportCompat` | 6, 5 | 1280, 1536 | 1 | 6, 49, 405 | 2/3 | 2 |

Each link below is a complete, distinct run. In the first three views the target satisfies $T^{(i)}=As_1^{(i)}+s_2^{(i)}\pmod q$. Both `Xs` and `Xe` use `ND.Uniform(-η,η)`. The [share format](../../keyshare.go) persists all three `PartyPublicT` values, making the exposed single-share target the main reference.

| Profile | Two corrupt | One corrupt | Zero, public transcript | Zero, PK-only proxy |
| --- | --- | --- | --- | --- |
| `MLDSA44` | [two_corrupt](../../scripts/audit/results/raw/MLDSA44_two_corrupt.log) | [one_corrupt](../../scripts/audit/results/raw/MLDSA44_one_corrupt.log) | [zero_transcript](../../scripts/audit/results/raw/MLDSA44_zero_transcript.log) | [zero_pk_only_proxy](../../scripts/audit/results/raw/MLDSA44_zero_pk_only_proxy.log) |
| `MLDSA65Default` | [two_corrupt](../../scripts/audit/results/raw/MLDSA65Default_two_corrupt.log) | [one_corrupt](../../scripts/audit/results/raw/MLDSA65Default_one_corrupt.log) | [zero_transcript](../../scripts/audit/results/raw/MLDSA65Default_zero_transcript.log) | [zero_pk_only_proxy](../../scripts/audit/results/raw/MLDSA65Default_zero_pk_only_proxy.log) |
| `MLDSA65ExportCompat` | [two_corrupt](../../scripts/audit/results/raw/MLDSA65ExportCompat_two_corrupt.log) | [one_corrupt](../../scripts/audit/results/raw/MLDSA65ExportCompat_one_corrupt.log) | [zero_transcript](../../scripts/audit/results/raw/MLDSA65ExportCompat_zero_transcript.log) | [zero_pk_only_proxy](../../scripts/audit/results/raw/MLDSA65ExportCompat_zero_pk_only_proxy.log) |

- **Individual values exposed (T)**. There are `h` = 1, 2 or 3 unknown honest parties. Each of the first three views costs one target. Sequentially repeating a single-target procedure multiplies nominal work by `h`, adding 0, 1 or about 1.585 on the `log2` scale. This calculation does not fix joint success probability or model shared-matrix preprocessing, joint solving or adaptive transcripts.
- **Phase A question**. Three parties on one key path share A. Analyze preprocessing amortization, joint success and single-target versus multi-target costs. [Child derivation](../../derive.go) uses [`computeDerivedRho`](../../keyshare.go) on the root context and canonical path before `ExpandA`. Distinct paths do not mandate a common matrix. Independence across paths still requires justification.
- **Individual values hidden (Σ)**. This sensitivity check assumes no disclosure through shares, backups, DKG or derivation records. The exact sum law on $[-3\eta,3\eta]$ counts ordered uniform triples for each value and divides by $(2\eta+1)^3$. Both distributions use `ND.DiscreteGaussian` with standard deviation $\sqrt{\eta(\eta+1)}$ as a proxy. Its support and tails differ, especially for guessing costs. Three unknown shares form one aggregate target.
- **Additional information**. [FIPS 204 Algorithm 6](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf#page=33) encodes `ρ,t1` in the PK. The standard controls and Σ give the estimator unrounded `t`, exposing extra low bits compared with a PK-only observer. The model omits rounding noise. The direction of the Gaussian approximation error is unknown.

## 3. Results and differences

β and Core use a separate `primal_usvp` call with GSA and ADPS16. Core is classical `log2(rop)`. Δ subtracts the published control β or §3.3 single-share reference. Σ has no single-share comparison. The next six columns show `log2(rop)` from the [full estimator](https://github.com/malb/lattice-estimator/blob/67e4e7d7f658b572128c22698a0fb6226e1e8358/estimator/lwe.py) using MATZOV/GSA. BH, MITM and DH abbreviate `bdd_hybrid`, `bdd_mitm_hybrid` and `dual_hybrid`. The three T views agree for every listed cost and share one row.

| Input | β | Δ | Core | uSVP | BDD | BH | MITM | dual | DH | Lowest of six |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| [C44](../../scripts/audit/results/raw/control_MLDSA44.log) | 424 | +1 | 123.808 | 150.187 | 148.044 | 148.046 | 264.322 | 154.059 | 148.458 | `bdd` |
| [C65](../../scripts/audit/results/raw/control_MLDSA65.log) | 624 | 0 | 182.208 | 206.208 | 203.767 | 203.783 | 441.356 | 212.082 | 204.000 | `bdd` |
| [44 / T](../../scripts/audit/results/raw/MLDSA44_two_corrupt.log) | 424 | 0 | 123.808 | 150.187 | 148.044 | 148.046 | 264.322 | 154.059 | 148.458 | `bdd` |
| [65Default / T](../../scripts/audit/results/raw/MLDSA65Default_two_corrupt.log) | 566 | 0 | 165.272 | 190.004 | 187.683 | 187.700 | 342.626 | 194.971 | 186.658 | `dual_hybrid` |
| [65ExportCompat / T](../../scripts/audit/results/raw/MLDSA65ExportCompat_two_corrupt.log) | 519 | 0 | 151.548 | 176.872 | 174.645 | 174.667 | 257.916 | 181.321 | 172.050 | `dual_hybrid` |
| [44 / Σ](../../scripts/audit/results/raw/MLDSA44_zero_pk_only_proxy.log) | 466 | — | 136.072 | 161.853 | 159.538 | 159.540 | 333.827 | 166.227 | 160.489 | `bdd` |
| [65Default / Σ](../../scripts/audit/results/raw/MLDSA65Default_zero_pk_only_proxy.log) | 619 | — | 180.748 | 204.794 | 202.278 | 202.296 | 460.249 | 210.354 | 202.434 | `bdd` |
| [65ExportCompat / Σ](../../scripts/audit/results/raw/MLDSA65ExportCompat_zero_pk_only_proxy.log) | 566 | — | 165.272 | 190.004 | 187.683 | 187.700 | 414.644 | 194.971 | 186.658 | `dual_hybrid` |

The minimum uses unrounded values. Dual methods can involve distinguishing. These outputs do not establish identical full-key recovery events across methods. Differences between cost models cannot be interpreted as security losses. Raw `results` records retain `bkw`, `arora-gb`, infinite values and hybrid rows hidden by the upstream console.

**Reproduction note.** The UTF-8 fix leaves the 17 original `29ad851` logs and summary byte-identical. A separate Linux run showed last-place numerical differences only in `bdd_mitm_hybrid` for three `MLDSA65Default` logs. The maximum `log2(rop)` difference was about 2.27×10⁻¹³. Only that cross-view cost comparison allows an absolute difference of 10⁻¹². Each bundle's hashes and summary rebuilt from its own raw records still require exact agreement. See the [reproduction notes](../../scripts/audit/README.md).

## 4. Conditioning on spectral screening

[DKG](../../dkg.go) and [derivation](../../derive.go) resample by counter using the [same spectral test](../../internal/ring/fft.go). Fix public parameters and known corrupt inputs and assume independent ideal draws across parties and attempts. Let $S_i$ denote $\widehat B_{\rm spec}\le B_{\max}-10^{-3}$. For single-draw pass probability $p_i>0$, the first passing sample lies in any set $A$ with probability $\sum_{j\ge0}(1-p_i)^j\Pr[X_i\in A,S_i]=\Pr[X_i\in A\mid S_i]$. With a retry cap this holds conditional on success. Exhaustion and observable retry information need separate treatment. Coefficients within an accepted share can be correlated.

For independent screening events with $p_i\ge p_{\min}>0$ for every unknown party, any event $E$ in the same base experiment satisfies

$$
\Pr[E\mid \bigcap_{i=1}^h S_i]
=\frac{\Pr[E\cap\bigcap_{i=1}^h S_i]}{\prod_{i=1}^h p_i}
\le \frac{\Pr[E]}{p_{\min}^h}.
$$

Use `h=1` for two corruptions, `h=2` for one and `h=3` for both zero-corruption views. This does not automatically hold after fixing a particular public output or justify subtracting bits from work estimates or β. For Σ the inequality concerns the exact three-share experiment. It provides no guarantee for the Gaussian substitution.

The [independent screening experiment](../../scripts/audit/screening.py) uses PCG64 seeds 204000–204002 and 20,000 trials per profile. It zero-pads each polynomial to 512 points, takes odd FFT bins and tests the square root of `τ max_j(Σ|s1|²/ν² + Σ|s2|²)`. The [raw log](../../scripts/audit/results/raw/screening.log) includes the closest threshold distance. `L` is the individual one-sided 99% Clopper–Pearson lower limit `BetaQuantile(0.01, x, 20000−x+1)`. The final columns substitute `L` into `−h log2 L`, the log of the probability multiplier.

| Profile | Passes x | Rate | L | h=1 | h=2 | h=3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 19753 | 98.765% | 0.985709 | 0.02077 | 0.04153 | 0.06230 |
| `MLDSA65Default` | 19560 | 97.800% | 0.975466 | 0.03584 | 0.07167 | 0.10751 |
| `MLDSA65ExportCompat` | 19736 | 98.680% | 0.984799 | 0.02210 | 0.04420 | 0.06630 |

These per-profile statistical estimates provide no simultaneous coverage claim, analytic lower bound or proof of numerical equivalence with the Go implementation.

## 5. Review boundary and next work

[Verification constants](../../internal/fips204/scheme.go) preserve the verification relation in [FIPS 204 Algorithm 8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=37). The infinity norm of `z1` must be strictly below `γ1−β` and hint weight at most `ω`. These limits are 130994 and 80 for 44, and 524092 and 55 for both 65 profiles. Verification β is unrelated to BKZ block size.

Phase A should review the table discrepancies, shared-matrix targets, conditioning and the aggregate proxy. G-02 still needs a threshold EUF-CMA reduction stating MLWE and SelfTargetMSIS / MSIS assumptions, differences in key distributions and simulation of additional transcripts and signing queries. This run did not estimate forgery costs or cover finite-precision sampling or a QROM proof.
