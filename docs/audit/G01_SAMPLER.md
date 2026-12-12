# G-01 · Fixed-point Drop-2 hybrid lemma and precision criteria

[简体中文](G01_SAMPLER.zh-CN.md) · [G-02 budget](../SECURITY_PROOF.md) · [Current implementation](../../sign.go) · [Integer replay](../../scripts/audit/phase_a_budget.py)

**Phase A revision.** Preserve the continuous ellipsoid, integer shifts and half-up rounding of §7.3. Compare smooth masses before rounding and rejection, then charge boundary disagreements separately. These sufficient conditions await independent review. Go still uses floating point.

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

## 2. Two grids and a relative error bound

Use $p=\xi+7$ fractional bits for coarse bins of width $2^{-p}$ on the truncated interval. With $g=2+\lceil500a^2/693\rceil$, the inequalities $\ln2>0.693$ and $\sqrt{2\pi}<4$ give each coarse bin truncated mass at least $2^{-(p+g)}$. Set $b_0=p+g+\xi+4$. Independently draw $b=b_0+F-p$ bits per coordinate from `crypto/rand`. Never derive them from a session ID. Abort on entropy failure independently of secrets.

1. Use the first $b_0$ bits to invert the truncated CDF at the uniform midpoint $(J+1/2)2^{-b_0}$. Allow absolute CDF error at most $2^{-b_0}$ on every coarse boundary, pinning the endpoints to 0 and 1. The minimum mass exceeds twice this error, so thresholds strictly increase. Go right on equality. Two endpoint errors plus midpoint counting change any bin mass by at most $3\cdot2^{-b_0}$.
2. Use the remaining independent $F-p$ bits to choose a uniform sub-bin and take its midpoint $\hat g_j=G_j/2^{F+1}$ with odd $G_j$. Within a coarse bin the absolute log density derivative is at most a. The ratio at any two points is at most $\exp(a2^{-p})\le1+2a2^{-p}$. This factor bounds both directions of uniform subdivision versus exact fine masses. For every fine bin j,

$$
\left|\frac{P_j}{Q_j}-1\right|
\le (1+2a\,2^{-p})(1+3\cdot2^{p+g-b_0})-1\le 2^{-\xi}.
$$

Here $a\le20$. The bound holds on every fine bin and implies common support. Folding tails into edge bins would change the ratio analysis. Use normalized truncation and charge tails separately.

## 3. Fixed-point map and CDF cost

Let $d=256(k+\ell)$ and $s_j=\nu$ in the first block or 1 in the second. The ideal vector g has $d+2$ independent standard normal coordinates. Its direction is uniform on the sphere. Projection to d coordinates has density proportional to $(1-\|x\|^2)^{2/2-1}=1$. Dropping two coordinates and scaling by $s_jr'$ gives the target ellipsoid.

1. Let $H=\sum_{j=1}^{d+2}G_j^2>0$. Round $s_j(2^Fr'-256)G_j/\sqrt H$ to the closest integer $N_j$ congruent to 1 modulo 4 for the first coordinate and 2 for all others. Break ties upwards. Use fixed-round signed comparisons with squared cross-products. The coordinate error is at most 2 units. Set $\hat y_j=N_j2^{-F}$ and $y_j=\lfloor\hat y_j+1/2\rfloor$ using signed floor. Retain the exact residual $N_j-2^Fy_j$.
2. Enforce G-04/G-05 before opening $w=Ay_1+y_2\bmod q$. For a legal challenge compute $v=(cs_1,cs_2)$ in the integer ring and form $z=y+v$ directly. Accept by the following comparison without re-rounding z.

$$
\sum_{j\in 1}(N_j+2^Fv_j)^2+\nu^2\sum_{j\in 2}(N_j+2^Fv_j)^2
\le(\nu r\,2^F)^2.
$$

Always emit the slot flag in a response. Include z only on acceptance. The rejected slot's w is already public. Clear G, N, residuals and undelivered responses on every exit. G-07 must bind algorithm, precision, rounding, scaling and version with a new `samplerTag` and `SignSuiteID` and reject mixed versions. Account separately for legacy counters and floating-point history.

**Support check.** Shrinking the radius by $256\cdot2^{-F}$ dominates weighted grid error $2\sqrt d\,2^{-F}$. The point lies strictly inside the outer ellipsoid. At $F\ge3$ both residue classes avoid half-integers. The left side of the norm test is 1 modulo 4, the right side 0. Integer translations never tie. Each candidate point therefore has a positive-volume neighborhood giving identical rounding and decisions. For a fixed finite tape of peer and public coins, common public error semantics and a finite interaction without side channels, take these neighborhoods slot by slot. Every candidate observable path has positive ideal mass. This only gives $P\ll I$ for observable paths. The relation $P\ll Q$ in §1 follows directly from §2.

**Piecewise CDF.** Use symmetry with positive segments of width 1/8. Scan the endpoints of all $16a$ signed segments and select the segment with masks. Bisect within it for exactly $p-3$ steps. For $x=u+h$, $0\le h\le1/8$, precompute the normalized CDF and density at the segment start. Integrate the first n exponential series terms of $\exp(-ut-t^2/2)$ from 0 to h, multiply by the starting density and add the starting CDF. Degree is at most $2n-1$. Since $ut+t^2/2<3$ and the normalized density is below 1, integrating over at most 1/8 gives remainder at most $3^n/(8n!)$. Certify anchors and coefficients offline with rational intervals.

Take the smallest positive multiple n of eight with $3^n/(8n!)\le2^{-(b_0+3)}$. Use $T=\mathrm{align}_{64}(b_0+8)$. Allow one T-bit fractional unit per final coefficient and per Horner multiply-add. Since $h\le1/8$, combined coefficient and evaluation error is below $4\cdot2^{-T}$. Adding truncation still meets §2. Segment scans and bisection must use identical thresholds at shared endpoints. The coefficient absolute sum is at most $1+e^{20.5}<2^{31}$. Reserve $T+34$ signed accumulator bits and p extra bits for the unrounded product by dyadic h.

$|G_j|<2^{F+6}$ and $H<2^{2F+24}$. Keep squared-comparison midpoint magnitudes below $2^{F+23}$, with products below $2^{4F+70}$. For $|v_j|\le98$ the weighted norm sum is below $2^{2F+62}$. Check signs, carries and all intermediates separately in implementation.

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

Pack $\lceil(d+2)b/8\rceil$ bytes per slot and count $(d+2)(p-3)(2n-1)$ multiply-adds. Costs exclude salt, scans, multiword products, normalization and clearing. Throughput remains unmeasured. Use [Go `math/big`](https://pkg.go.dev/math/big#Int) only as an offline reference. Evaluate fixed-width, fixed-access integers on secret paths. Ban secret indexing, variable rounds and floating-point fallback. The old 576/960/1728 design allocated b differently. The new F counts fractional bits only. The midpoint integers and accumulators require wider registers per §3.

| Profile | Slots K | Horner multiply-adds per party per batch | Positive coefficient table bytes |
| --- | ---: | ---: | ---: |
| `MLDSA44` | 32 | 528,080,000 | 1,148,928 |
| `MLDSA65Default` | 16 | 429,327,936 | 2,129,920 |
| `MLDSA65ExportCompat` | 10 | 262,496,700 | 2,129,920 |

With symmetry, store the positive half in whole 64-bit words. Each coefficient takes $8\lceil(T+34)/64\rceil$ bytes. The table has $8a\cdot2n$ coefficients plus separate segment cutoffs. Scanning the whole table per coordinate may be expensive. Time coefficient selection, Horner evaluation and normalization separately before assessing batch latency.

- Run `python -B scripts/audit/phase_a_budget.py` and `python -B -m unittest discover -s scripts/audit -v`. Check Go constants, analytic inequalities, widths and negative cases. These tools do not certify production coefficients.
- Use independent high-precision intervals for tails, minimum norm, signed half-integers, modulo 4 ties, both sides of the shell, maximal shifts and accumulator extremes. Exhaust reduced-dimensional masses including rejected w and open-only paths. Production vectors await stabilization.
- Require fixed control flow and memory access for masks, fixed-round division and square-root comparisons, `NegacyclicMulInt`, `IntPolyToPoly`, responses and rejection. Inspect assembly, carries and erasure per platform. Only branch on the flag for encoding once it is public. Use chi-square, KS and Welch timing checks for diagnostics only.
- Phase A should check the two-grid ratio, one shift per slot and cube integration first. Before freezing, supply interval certificates for normalizers and all coefficients, a fixed-width prototype, platform costs and side-channel evidence. G-02 ideal transcript simulation and historical losses remain open.
