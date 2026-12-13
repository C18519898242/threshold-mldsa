# G-01 · Fixed-point Drop-2 hybrid lemma and precision criteria

[简体中文](G01_SAMPLER.zh-CN.md) · [G-02 budget](../SECURITY_PROOF.md) · [Current implementation](../../sign.go) · [Integer replay](../../scripts/audit/phase_a_budget.py)

**Phase A status.** Project review accepted Newton scaling and strip cancellation at `82e36d1`. The active [v5 signer](../../sign.go) uses [fixed-width masks](../../g01_mask.go), §3.4 strips and direct `crypto/rand`. `g01proto` adds test oracles, a historical float comparator and timing diagnostics.

## 1. Hybrid lemma and order

Fix valid shares, a static corruption set and one path. In the G-02 delayed commitment experiment, allocate fresh blocks in first-opening order for each honest party, padding unused blocks up to $M\le3L$. Write $d=256(k+\ell)$ and $m=\lceil\log_2(3L)\rceil$. Assume $d+2$ independent coordinates per block and no side channels on secret intermediates. All games use the same protocol and adversary.

| Game | Sampling and output |
| --- | --- |
| P | Select fine indices with finite coins as in §2 and apply the fixed-point map |
| Q | Select the same indices from exact standard normal masses truncated to $[-a,a]$ and renormalized, then apply the identical fixed-point map |
| I | Use untruncated continuous standard normals, ideal real Drop-2 and the specified decisions |

If P versus Q meets the per-coordinate fine-mass bound in §2 and the Q to I coupling meets §4, then for every observable event A, $P(A)\le 2^{\kappa B}\min(1,I(A)+\eta)^\kappa$ with $\kappa=1-1/\alpha$. Charge external game changes separately under G-02 §3.

**Proof.** The discrete coordinate ratio error $u=P_j/Q_j-1$ has mean zero under Q. Expand $(1+u)^\alpha$ to second order and use $\ln(1+x)\le x$, $(1+\delta)^{1022}\le4/3$ and $\ln2>2/3$. For the relative error technique see [Prest, 2017/480, archived 2019-02-25, §3.2 Lemma 3](https://opencryptology.org/2017/480/versions/20190225T174111Z.pdf#page=8).

$$
D_\alpha^{\rm bits}\le\frac{\alpha(1+\delta)^{\alpha-2}}{2\ln 2}\delta^2
\le1024\delta^2\qquad(\alpha=1024,\ \delta\le2^{-35}).
$$

For $B=2^{-20}$ and $d_*=2^{-(20+m)}$, a direct whole-slot relative error of $2^{-36}$ would suffice uniformly. Split the same allowance among coordinates using $\delta=2^{-\xi}$,

$$
\xi=\left\lceil\frac{20+m+\lceil\log_2(d+2)\rceil+10}{2}\right\rceil,\qquad
(d+2)\,1024\,2^{-2\xi}\le d_*.
$$

Conditional composition bounds the log divergence of the full index tape by $Md_*\le B$. Protocol, challenges, rounding and scheduling are post-processing of that tape and common coins. Apply data processing and Hölder from P to Q, then substitute $Q(A)\le I(A)+\eta$. The comparison never conditions on a good set, so no extra normalizer is needed. This avoids assuming stable ratios for rare public outcomes in boundary cells or uniqueness of y given w.

**Meaning of the tape.** The proof tape holds independent coordinate output indices, regardless of the number of random bits consumed. For rejection sampling, retry counts and exhaustion flags are auxiliary coins common to all three games under §2.2. Implementations need not allocate lifetime tapes.

## 2. Two fine-grid samplers

### 2.1 A · Inverse CDF

Use $p=\xi+7$ fractional bits for coarse bins of width $2^{-p}$ on the truncated interval. With $g=2+\lceil500a^2/693\rceil$, the inequalities $\ln2>0.693$ and $\sqrt{2\pi}<4$ give each coarse bin truncated mass at least $2^{-(p+g)}$. Set $b_0=p+g+\xi+4$. Independently draw $b=b_0+F-p$ bits per coordinate from `crypto/rand`. Never derive them from a session ID. Abort on entropy failure independently of secrets.

1. Use the first $b_0$ bits to invert the truncated CDF at the uniform midpoint $(J+1/2)2^{-b_0}$. Allow absolute CDF error at most $2^{-b_0}$ on every coarse boundary, pinning the endpoints to 0 and 1. The minimum mass exceeds twice this error, so thresholds strictly increase. Go right on equality. Two endpoint errors plus midpoint counting change any bin mass by at most $3\cdot2^{-b_0}$.
2. Use the remaining independent $F-p$ bits to choose a uniform sub-bin and take its midpoint $\hat g_j=G_j/2^{F+1}$ with odd $G_j$. Within a coarse bin the absolute log density derivative is at most a. The ratio at any two points is at most $\exp(a2^{-p})\le1+2a2^{-p}$. This factor bounds both directions of uniform subdivision versus exact fine masses. For every fine bin j,

$$
\left|\frac{P_j}{Q_j}-1\right|
\le (1+2a\,2^{-p})(1+3\cdot2^{p+g-b_0})-1\le 2^{-\xi}.
$$

Here $a\le20$. The bound holds on every fine bin and implies common support. Folding tails into edge bins would change the ratio analysis. Use normalized truncation and charge tails separately.

### 2.2 B · Isochronous rejection candidate

See [Howe–Prest–Ricosset–Rossi](https://www.h2020prometheus.eu/sites/default/files/2021-09/Howe2020_Chapter_IsochronousGaussianSamplingFro.pdf) for isochrony and [FACCT](https://eprint.iacr.org/2018/1234.pdf) for polynomial approximation. Here the target is fine-bin mass under a continuous normal. The proposal, constants and bounds below require separate review. Isochrony means the runtime distribution is independent of the final coordinate. Each trial requires fixed access and control flow. The trial count varies.

1. Draw a uniform sign, integer part and 56 fractional bits for magnitude $x< a$. Multiply an independent uniform 64-bit U by a. Use the high word and mark the trial invalid if the low word is below $2^{64}\bmod a$. Each high word retains exactly $\lfloor2^{64}/a\rfloor$ preimages. Complete all computations even if invalid.
2. Accept valid proposals with the weight in §3.2. On success draw $F-56$ independent low bits and apply the sign to the magnitude midpoint. Equivalently pre-draw these bits, giving uniform proposals on all fine bins. Target weights are bin averages of $\exp(-u^2/2)$. If relative weight error is bounded by $\beta=2^{-46}$, the total mass has the same relative bound. Normalization must account for both numerator and denominator.
3. Let s be the fixed profile success rate, C the first success index and J the fine bin. Independent identical trials give

$$
\Pr[C=k,J=j]=(1-s)^{k-1}sP_j,\qquad
\left|P_j/Q_j-1\right|\le\frac{2\beta}{1-\beta}<2^{-\xi}.
$$

Thus draw count and output index independently. Cap each coordinate at 4096 trials. Abort and clear the batch on exhaustion without fallback. All games use P's count law, including identical aborts on exhaustion, with independent proof indices padding unused positions. To simulate timing, generate equivalent counts with independent dummy trials. Assume fresh independent entropy and leakage limited to counts and their functions. Branches inside a successful trial, caches, entropy failures and other microarchitectural leakage need separate analysis.

Integrate the degree-seven lower Taylor sum for the exponential on $[0,2]$ to get $\sum_{k=0}^{7}2(-2)^k/((2k+1)k!)>1.19$, so $s>1/20$ even with invalid proposals and approximation loss. Over $3L(d+2)$ coordinate calls the exhaustion union bound is $3L(d+2)(19/20)^{4096}<2^{-(\lambda+18)}$. This is an availability diagnostic at that call volume. Round 1 attempts alone are not bounded by L. For N actual calls use $N(19/20)^{4096}$. Common aborts do not spend the §4 allowance.

## 3. Shared fixed-point map and two arithmetic paths

Let $d=256(k+\ell)$ and $s_j=\nu$ in the first block or 1 in the second. The ideal vector g has $d+2$ independent standard normal coordinates. Its direction is uniform on the sphere. Projection to d coordinates has density proportional to $(1-\|x\|^2)^{2/2-1}=1$. Dropping two coordinates and scaling by $s_jr'$ gives the target ellipsoid.

1. Let $H=\sum_{j=1}^{d+2}G_j^2>0$. Round the §3.3 approximation to $s_j(2^Fr'-256)G_j/\sqrt H$ to the closest integer $N_j$ congruent to 1 modulo 4 for the first coordinate and 2 for all others. Break ties upwards. Total coordinate error is below $2+2^{-27}$ units. Set $\hat y_j=N_j2^{-F}$ and $y_j=\lfloor\hat y_j+1/2\rfloor$ using signed floor. Retain the exact residual $N_j-2^Fy_j$.
2. Enforce G-04/G-05 before opening $w=Ay_1+y_2\bmod q$. For a legal challenge compute $v=(cs_1,cs_2)$ in the integer ring and form $z=y+v$ directly. Accept by the following comparison without re-rounding z.

$$
\sum_{j\in 1}(N_j+2^Fv_j)^2+\nu^2\sum_{j\in 2}(N_j+2^Fv_j)^2
\le(\nu r\,2^F)^2.
$$

Always emit the slot flag in a response. Include z only on acceptance. The rejected slot's w is already public. Clear G, N, residuals and undelivered responses on every exit. G-07 must bind algorithm, precision, rounding, scaling and version with a new `samplerTag` and `SignSuiteID` and reject mixed versions. Account separately for legacy counters and floating-point history.

**Support check.** Shrinking the radius by $256\cdot2^{-F}$ dominates weighted grid error $3\sqrt d\,2^{-F}$. The point lies strictly inside the outer ellipsoid. At $F\ge3$ both residue classes avoid half-integers. The left side of the norm test is 1 modulo 4, the right side 0. Integer translations never tie. Each candidate point therefore has a positive-volume neighborhood giving identical rounding and decisions. For a fixed finite tape of peer and public coins, common public error semantics and a finite interaction without side channels, take these neighborhoods slot by slot. Every candidate observable path has positive ideal mass. This only gives $P\ll I$ for observable paths. The relation $P\ll Q$ in §1 follows directly from §2.

### 3.1 A · Piecewise CDF

Use symmetry with positive segments of width 1/8. Fold the quantile midpoint to the upper half. Scan all $8a$ positive segment starts and the entire coefficient table with masked selection. For negative signs use strict comparison to preserve rightward ties in the original coordinates. Bisect within it for exactly $p-3$ steps. For $x=u+h$, $0\le h\le1/8$, precompute the normalized CDF and density at the segment start. Integrate the first n exponential series terms of $\exp(-ut-t^2/2)$ from 0 to h, multiply by the starting density and add the starting CDF. Degree is at most $2n-1$. Since $ut+t^2/2<3$ and the normalized density is below 1, integrating over at most 1/8 gives remainder at most $3^n/(8n!)$. Certify anchors and coefficients offline with rational intervals.

Take the smallest positive multiple n of eight with $3^n/(8n!)\le2^{-(b_0+3)}$. Use $T=\mathrm{align}_{64}(b_0+8)$. Allow one T-bit fractional unit per final coefficient and per Horner multiply-add. Since $h\le1/8$, combined coefficient and evaluation error is below $4\cdot2^{-T}$. Adding truncation still meets §2. Segment scans and bisection must use identical thresholds at shared endpoints. The coefficient absolute sum is at most $1+e^{20.5}<2^{31}$. Reserve $T+34$ signed accumulator bits and p extra bits for the unrounded product by dyadic h.

$|G_j|<2^{F+6}$ and $H<2^{2F+24}$. For $|v_j|\le98$ the weighted norm sum is below $2^{2F+62}$. Check signs, carries and all intermediates separately in implementation.

### 3.2 B · Fixed-point exponential and Bernoulli split

Let $X=2^{56}x$, $t=\lfloor X^2/2^{57}\rfloor$ and $D=\lfloor2^{56}\ln2\rfloor=49946518145322873$. Split $t=eD+r$. Shift $t\lfloor2^{112}/D\rfloor$ right by 112 bits. Since $t<2^{64}$ the quotient is at most one low. Correct once with a masked remainder comparison. We have $e\le288$ and both wide products are below $2^{128}$. This applies to proposal weights only. Output and normalization still require F bits or more.

Use $c_i=\lfloor2^{60}/i!\rfloor$. Starting from $v=c_{18}$, for i from 17 down to 0 compute $v\gets c_i-\lfloor rv/2^{56}\rfloor$. Nonincreasing coefficients and $r/2^{56}<\ln2$ keep each value nonnegative and bounded by its coefficient. Read five 64-bit words and an independent uniform 60-bit number. Mask-test that the first e bits are zero and that the number is below v. Decide only after all reads. The actual weight is exactly $2^{-e}v/2^{60}$ with no exponent-dependent reads.

For every point in the proposal interval the absolute exponent errors from the left endpoint, square truncation and log approximation are bounded by $a2^{-56}$, $2^{-56}$ and $288\cdot2^{-56}$. Bound the Taylor remainder by the order-19 term. Coefficient and product rounding accumulate less than $2\cdot2^{-60}/(1-0.7)$. The exact residual factor is at least 1/2 so double the absolute error. Using $\exp(z)\le1+2z$,

$$
z=(a+1+288)2^{-56},\qquad
b_{\rm poly}=0.7^{19}/19!+7\cdot2^{-60},\qquad
(1+2z)(1+2b_{\rm poly})-1<\beta.
$$

Integrate the pointwise ratio bound over each bin and apply §2.2. B uses eight 64-bit words and 18 polynomial products per trial without secret indexing. Check compiled control flow per platform.

### 3.3 One reciprocal square root per slot

Set $S=2^{2F+64}$ and $Y^*=S/\sqrt H$. Scan every bit pair of H to set $Y_0=S/2^{\lceil\mathrm{bitlen}(H)/2\rceil}$ with masks, without indexing by a secret bit length. Since $H\ge d+2$, the seed lies in $[Y^*/2,Y^*]$. Run 12 integer Newton steps per slot and precompute both scale factors. Each coordinate needs one signed multiword product.

$$
Y_{i+1}=\left\lfloor Y_i(3S^2-HY_i^2)/(2S^2)\right\rfloor,\quad
m_s=\left\lfloor s(2^Fr'-256)Y_{12}/2^F\right\rfloor,\quad
u_j=G_j m_{s_j}/2^{F+64}.
$$

Without floors the relative error satisfies $e_{i+1}=e_i^2(3-e_i)/2$. On $[0,Y^*]$ the map is monotone with derivative between 0 and 3/2. Each floor introduces less than one unit of absolute error. Compare the exact and rounded trajectories using $S\le2^{704}$ and $|G_j|<2^{F+6}$ to get

$$
0\le Y^*-Y_{12}
\le S(2/3)(3/4)^{4096}+2[(3/2)^{12}-1]<260,\qquad
|u_j-s_j(2^Fr'-256)G_j/\sqrt H|
<(1+260\nu r')2^{-58}<2^{-27}.
$$

With $c=1$ for the first coordinate and 2 elsewhere, take $N_j=4\lfloor(\lfloor u_j\rfloor+2-c)/4\rfloor+c$. Use two's complement and signed floor for negatives. Rounding to the residue class costs at most 2 units. Bound the combined error by 3. Since $3\sqrt d<256$ the point remains strictly inside. Recheck §4 using $2\sqrt{d+2}\nu r'+256\nu+3\sqrt d<2^{30}$ with unchanged F. Near ties the result can differ from exact cross-products, so bind a new algorithm version.

Let $f=F/64$ and $q=2f+1$. H uses $2f+2$ words and Y uses q. The squared product with H needs $2q+2f+2$ words of scratch and the Newton numerator needs $3q+1$, both at most 34. Very short vectors rule out assuming typical H. For $m_s<2^{2F+86}$ reserve $2f+2$ words and for coordinate products reserve $3f+3$. As $|G_j|\le\sqrt H$, signed N needs just $f+1$ words. See [fixed-width code](../../g01_mask.go) and [independent big-integer tests](../../g01_oracle_test.go).

### 3.4 Strip proposal for B

Keep §2.2 as the uniform baseline. Alternatively assign integer powers of two to magnitude strips j. D is from §3.2. Clipping only limits the proposal table width. Every tail strip has positive mass.

$$
k_j=\min(32,\lfloor j^2 2^{55}/D\rfloor),\quad w_j=2^{32-k_j},\quad
W=\sum_{j=0}^{a-1}w_j<2^{34}.
$$

Use W as the multiply-high range in §2.2. Scan cumulative weights with arithmetic masks to select j and $k_j$. Invalid proposals still run the scan and Bernoulli check. Keep signs and fractional bits unchanged. Monotonicity of e in §3.2 ensures $e\ge k_j$. Change only the zero-bit test to $e-k_j$, still reading all five words. Thus $w_j2^{-(e-k_j)}=2^{32}2^{-e}$ with a coordinate-independent factor. Conditional on success both proposals give exactly the same P, retaining β and §4. Use each proposal's own count law. Multiplying the §2.2 integral lower bound by $(1-W/2^{64})(1-\beta)2^{32}/W$ gives success above 1/2. Retain the 4096 cap. This is an independent proposal design.

## 4. Coupling Q to I at boundaries

Couple untruncated and truncated normals by keeping in-range samples and resampling tails from the truncated law only in the proof. Each coordinate tail is at most $2e^{-a^2/2}\le2^{1-\lfloor5a^2/7\rfloor}$. A norm below 1 requires every coordinate to have magnitude below 1. Bounding its density by $1/\sqrt{2\pi}$ gives probability at most $(4/5)^{d+2}<2^{-650}$. Outside these events the normal vector error is at most $\sqrt{d+2}\,2^{-F}$ and normalization costs at most twice that. Including $\nu r'<2^{22}$, shrinkage and residue rounding, both the physical Euclidean and weighted errors on the first d coordinates are below $E=2^{30-F}$.

**Why the challenge union disappears.** Salt hides a commitment input without ensuring freshness of `mu || PackW1`. Fix other tapes, oracle and scheduler coins, then partition by the ideal rounded y into unit cubes. Provided all information from the slot before its first decision enters the public view only via y, continuation and the single challenge shift v are fixed within each cube. They may vary arbitrarily with y. Abort gives no decision shell. Multiple responses to one mask, leaked residuals or residual-dependent timing violate the premise.

1. Whole unit cubes meeting the outer ellipsoid fit inside weighted radius $r'+\sqrt d$. Their total volume relative to the original ellipsoid is at most $\exp(d\sqrt d/r')<2$. Bound bad volume on full cubes and divide by the original ellipsoid volume. No posterior assumption on thin intersections is needed.
2. Rounding disagreement requires a face strip within E of a boundary, of total volume at most $2dE$ per cube. Shell disagreement requires $|\|x+v\|_{\nu,2}-r|\le E$. If the cube meets this shell, at a witness choose an axis j with largest absolute scaled coordinate, at least $(r-E)/\sqrt d$. Across the cube this coordinate varies by at most 1 without changing sign and the norm is at most $r+E+\sqrt d$.
3. Throughout the cube the absolute norm derivative along that axis is at least $((r-E)/\sqrt d-1)/[\nu(r+E+\sqrt d)]\ge1/(2\nu\sqrt d)$. Integrate along lines to bound shell volume by $4\nu\sqrt d E$ per cube. In total this gives $2(2d+4\nu\sqrt d)E<2^{14}E$. Mark points in strips and shells only, never whole intersecting cubes.
4. Union over the first divergence on the ideal run. Schedules and frames agree up to that point. With other tapes fixed, integrate over the full ideal slot distribution. Never apply this bound conditional on a chosen w or on continuation. Unused slots contribute no divergence.

$$
\Pr[{\rm Bad}]\le 3L\left[(d+2)\,2^{1-\lfloor5a^2/7\rfloor}+2^{-650}
+2^{14}2^{30-F}\right]\le\eta.
$$

Take $\eta=2^{-(\lambda+16)}$. Allocate $\eta/4$ each to tails, short norms and boundaries, leaving one share spare. Set $s=\lambda+18+m$ and choose the smallest positive integer a with $\lfloor5a^2/7\rfloor\ge s+\lceil\log_2(d+2)\rceil+1$. Use $F_0=s+14+30$ and $F=\mathrm{align}_{64}(F_0)$. These are sufficient rules, not necessary minima.

## 5. Replay, cost and acceptance

### 5.1 A · Inverse CDF cost

Both routes share λ, m, ξ, a, F₀ and F. Only A uses p, b₀, b, T and n.

| Profile | λ | m | ξ | a | p | F₀ | F | b₀ | b | T | n |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 128 | 42 | 42 | 17 | 49 | 232 | 256 | 306 | 513 | 320 | 88 |
| `MLDSA65Default` | 192 | 41 | 42 | 20 | 49 | 295 | 320 | 386 | 657 | 448 | 104 |
| `MLDSA65ExportCompat` | 192 | 39 | 41 | 20 | 48 | 293 | 320 | 384 | 656 | 448 | 104 |

| Profile | Random bytes/slot | Horner multiply-adds/slot | 64-bit limbs for F fraction / T fraction / norm sum |
| --- | ---: | ---: | ---: |
| `MLDSA44` | 131,457 | 16,502,500 | 4 / 5 / 9 |
| `MLDSA65Default` | 231,429 | 26,832,996 | 5 / 7 / 11 |
| `MLDSA65ExportCompat` | 231,076 | 26,249,670 | 5 / 7 / 11 |

Pack $\lceil(d+2)b/8\rceil$ bytes per slot and count $(d+2)(p-3)(2n-1)$ multiply-adds. Horner counts exclude the scans below. Use [Go `math/big`](https://pkg.go.dev/math/big#Int) only as an offline reference. Evaluate fixed-width, fixed-access integers on secret paths. Ban secret indexing and floating-point fallback. The old 576/960/1728 design allocated b differently. The new F counts fractional bits only. The midpoint integers and accumulators require wider registers per §3.

| Profile | K | Horner steps/batch | Table bytes | Coefficients/batch (bytes) | With cuts/coordinate (bytes) | With cuts/batch (bytes) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 32 | 528,080,000 | 1,148,928 | 75,369,676,800 | 1,155,456 | 75,797,913,600 |
| `MLDSA65Default` | 16 | 429,327,936 | 2,129,920 | 96,033,832,960 | 2,140,160 | 96,495,534,080 |
| `MLDSA65ExportCompat` | 10 | 262,496,700 | 2,129,920 | 60,021,145,600 | 2,140,160 | 60,309,708,800 |

With symmetry, store the positive half in whole 64-bit words. Each coefficient takes $8\lceil(T+34)/64\rceil$ bytes. The table has $8a\cdot2n$ coefficients plus separate segment cutoffs. Each segment has one additional same-width threshold. Scan all entries once per coordinate and multiply by $K(d+2)$ per batch. These are logical reads. Caching affects DRAM traffic. Local array accesses are excluded.

### 5.2 B · Rejection cost

Estimate $s\approx\sqrt{2\pi}/(2a)$ ignoring truncation, invalid integer proposals and approximation error. Expect $K(d+2)/s$ trials per batch. With whole-word reads, success consumes another $F/8$ bytes for low bits, discarding unused bits. Byte estimates use unrounded trial counts.

| Profile | Coordinates/batch | Acceptance | Trials/batch | Coin bytes/batch |
| --- | ---: | ---: | ---: | ---: |
| `MLDSA44` | 65,600 | 7.37% | 889,801 | 59,046,455 |
| `MLDSA65Default` | 45,088 | 6.27% | 719,500 | 47,851,544 |
| `MLDSA65ExportCompat` | 28,180 | 6.27% | 449,688 | 29,907,215 |

### 5.3 Same-host timings

[Prototype and replay](../../scripts/audit/README.md) · [Raw CSV](../../scripts/audit/sampler_bench.csv). i5-14600KF, WSL2, one thread pinned to logical CPU 2. Warm up one batch per combination, then alternate method order for three batches and report median milliseconds. System includes `getrandom` buffered in 64 KiB blocks. Synthetic uses SplitMix64. The last column divides system medians.

| Profile | A synthetic | B synthetic | A system | B system | A/B |
| --- | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 4000.748 | 28.285 | 4017.253 | 109.803 | 36.6× |
| `MLDSA65Default` | 4369.276 | 19.705 | 4358.654 | 86.030 | 50.7× |
| `MLDSA65ExportCompat` | 2760.447 | 12.708 | 2791.735 | 53.441 | 52.2× |

Time starts with coin generation and ends with all fine indices written for one party and batch, including A scans and B retries. Exclude offline tables, normalization, ring operations, network, erasure and signing retries. These timings cannot predict signature throughput. See §6 for complete Go mask timings. Neither prototype has undergone constant-time review. Decimal fixtures for A are timing inputs only. Defer interval certification until A is selected.

### 5.4 Acceptance

- Run `python -B scripts/audit/phase_a_budget.py` and `python -B -m unittest discover -s scripts/audit -v`. Check Go constants, analytic inequalities, widths and negative cases. These tools do not certify production coefficients.
- Use independent high-precision intervals for tails, minimum norm, signed half-integers, modulo 4 ties, both sides of the shell, maximal shifts and accumulator extremes. Exhaust reduced-dimensional masses including rejected w and open-only paths. See §7 for the regression vectors.
- Require fixed control flow and memory access for masks, fixed-round division and square-root comparisons, `NegacyclicMulInt`, `IntPolyToPoly`, responses and rejection. Inspect assembly, carries and erasure per platform. Only branch on the flag for encoding once it is public. Use chi-square, KS and Welch timing checks for diagnostics only.
- Project review accepted the strip weights and Newton bound. Audit still needs to verify retry timing, common aborts and entropy assumptions. G-02 ideal transcript simulation and historical losses remain open.

## 6. Fixed-width Go mask batches

[Replay](../../scripts/audit/README.md) · [Batch records](../../scripts/audit/g01_direct_batch.csv) · [Welch statistics](../../scripts/audit/g01_direct_welch.csv) · [Timing code](../../g01_measure_test.go). Go 1.25.0, Linux amd64, WSL2 i5-14600KF, logical CPU 2, single-threaded. Warm up once per mode, then rotate order for five batches and report median milliseconds. U is the uniform control and S is the selected strip sampler. Each reads `crypto/rand` directly through a fresh 64 KiB buffer per batch.

| Profile | Float | Normalize alone | U direct | S direct | S / float |
| --- | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 16.314 | 5.822 | 121.083 | 26.162 | 1.60× |
| `MLDSA65Default` | 11.312 | 5.379 | 100.189 | 19.887 | 1.76× |
| `MLDSA65ExportCompat` | 6.957 | 3.304 | 60.814 | 12.622 | 1.81× |

Float calls the historical `sampleDrop2MaskFrom(rand.Reader, ...)` K times. Fixed-width totals include batch setup, fresh entropy, trials, normalization, quantization and scratch cleanup. Output N and integer y determine the exact residual. All columns include allocation and exclude output erasure. The isolated normalization measurement uses pre-generated batches. Normalization is already included in fixed totals. Salt, w, commitments, rejection decisions and later signing are outside the timer. Divide total coordinates by total trials across five direct batches per route. MB means average logical coin bytes per batch divided by one million, excluding unused final buffer bytes.

| Profile | U acceptance | U MB | S acceptance | S MB |
| --- | ---: | ---: | ---: | ---: |
| `MLDSA44` | 7.37% | 59.094 | 55.27% | 9.695 |
| `MLDSA65Default` | 6.27% | 47.793 | 55.30% | 7.021 |
| `MLDSA65ExportCompat` | 6.28% | 29.827 | 55.46% | 4.379 |

**Diagnostics.** For each profile and proposal fix success at trial 1 or 4 separately. Time 10,000 fixed and 10,000 fresh synthetic inputs in randomized pairs per stratum. Each observation repeats the same coordinate 32 times, excluding preparation and refills. Separately compare 1,000 very short and 1,000 fresh vectors per profile for single-slot normalization. Maximum absolute t was 2.336331 over 15 groups without outlier removal. A finite virtualized run cannot prove isochrony and does not test system entropy or other platforms.

Inspected `g01Probability`, `g01Bernoulli`, `g01Trial` and the inlined strip scan in the measured Linux amd64 binary. Shifts use `SHLQ CL` and masks use `SBBQ`. Observed conditional jumps correspond to public configuration, loops, lengths or stack checks. Each trial uses eight words and 18 steps. Only aggregate acceptance selects a retry. The `82e36d1` review also inspected the same functions for Windows amd64 and cross-compiled Linux arm64. The former also used `SHLQ` and `SBBQ`. The latter used `LSL` for the variable shift. No ARM hardware timing was performed. Full platform, compiler, cache and erasure validation remains open.

## 7. Active v5 suite and regression vectors

`drop2-fx-strip-v1` pins route B, §§3.2–3.4, 4096 trials per coordinate, F = 256/320 and the integer norm in [§7.3](../PROTOCOL_SPEC.md). [Binding](../../sign_suite.go) compares the computed ID to a constant for each profile. Before Round 1 output, a sampler cap or short entropy read terminates the session without a charge. The [oracle](../../g01_oracle_test.go) compares shifted sums to big integers and tests the weighted threshold and its neighbors at distance one. The §6 timings predate integration. Hardware timing and full proof review remain open.

[Six vectors](../../testdata/sign_v5.json) replay [Pure signing](../../sign_vectors_test.go) on frozen KS1 roots and deterministic KS2 roots from `g07Roots`. Message `sign-v5`, context `vectors`, session ID 05 followed by 31 zero bytes. For public tests only, each batch reads SHAKE256 over ASCII `sign-v5-vector`, single bytes profile, format and party, then uint32BE batch. Include the unused tail of the last 64 KiB mask refill before the salts. Hash the full signing context with SHA-256. For the transcript hash concatenate all batches including retries, then phases 31–33 and parties 1–3 in order within each batch. Each record is `phase || from || sessionID || uint32BE(payload length) || payload` with byte-sized phase and sender. Store SHA-256 of that stream and the complete verified FIPS signature.

### 7.1 Arithmetic checks and Windows diagnostics · 2026-12-13

The [shared fixture](../../testdata/g01_config.json) ties the active configuration to the Python derivation of F/64 and a. In the integer norm, limb 2f+1 retains any discarded square word or carry. The final comparison combines that marker with the weight and addition carries, high threshold word and borrow. Synthetic overflow tests require rejection and clearing. The bounds above exclude these events for valid inputs.

The batch factory is deliberately out of line. Go 1.25.0 escape reports place its 64 KiB coin buffer on the heap for windows/amd64, linux/amd64 and linux/arm64. The previous windows/amd64 build already did so. [Go leaves placement to the implementation](https://go.dev/doc/faq#stack_or_heap). Recheck each toolchain. Wiping the live buffer cannot guarantee erasure of other copies.

[Batch observations](../../scripts/audit/g01_windows_batch.csv) and [Welch statistics](../../scripts/audit/g01_windows_welch.csv) used the Windows 10.0.26300 host, i5-14600KF, logical CPU 2, Go 1.25.0, amd64 v1, CGO disabled, `g01proto`, direct `crypto/rand`. These are per-party mask batch medians in ms over rounds 1–5, excluding warmup and signing.

| Profile | Historical float | Normalize only | Uniform | Strips |
| --- | ---: | ---: | ---: | ---: |
| `MLDSA44` | 5.607 | 5.656 | 37.122 | 13.218 |
| `MLDSA65Default` | 4.059 | 5.178 | 30.281 | 10.531 |
| `MLDSA65ExportCompat` | 2.561 | 3.002 | 18.573 | 7.000 |

In addition to §6, `decision` measures the two fixed-width sums and final predicate for a single slot with shifts +1 and −1 in the two blocks. Compare fixed small residuals to fresh synthetic fractions with y = 0, 1,000 samples per class, both accepting. Across 18 groups the largest absolute t was 2.326413. Keep all samples. Scheduling noise is substantial and `HypervisorPresent=True`. These are diagnostic data only. Neither required hardware run is complete.

**Platform acceptance.** After production integration repeat the batch comparison, stratified Welch diagnostics and assembly checks on bare-metal x86-64 and physical ARM64 using target kernels. Record CPU, kernel, Go version, entropy path, build flags and raw statistics. CI runs functional and oracle tests without timing thresholds. The WSL run cannot replace either hardware check.
