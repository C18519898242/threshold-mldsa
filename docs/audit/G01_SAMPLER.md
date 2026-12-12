# G-01 · Fixed-point Drop-2 candidate and precision criteria

[简体中文](G01_SAMPLER.zh-CN.md) · [G-02 total budget](../SECURITY_PROOF.md) · [Existing implementation](../../sign.go) · [Integer checks](../../scripts/audit/phase_a_budget.py)

**Phase A draft.** Preserve the continuous ellipsoid, translation and rounding semantics in §7.3. We first derive a distribution target per slot and then a separate conservative additive route. They have distinct acceptance criteria. This reference algorithm has not replaced the Go floating-point path. No production precision has been approved.

## 1. Derive the observable target from G-02

At each reachable history and for each admissible continuation strategy, P and Q are the candidate and ideal laws of the same discrete observable kernel. Assume equal support and relative error $|P(x)/Q(x)-1|\le\delta$ for every positive-mass output. See [Prest, ePrint 2017/480, archived 2019-02-25, §3.2 Lemma 3, pp. 8–9](https://opencryptology.org/2017/480/versions/20190225T174111Z.pdf#page=8). To keep the denominator explicit, set $u=P/Q-1$ and expand $(1+u)^\alpha$. Use $\mathbb E_Q u=0$, a second-order remainder and $\ln(1+x)\le x$.

$$
D_\alpha^{\rm bits}
\le \frac{\alpha(1+\delta)^{\alpha-2}}{2\ln 2}\delta^2
\le 1024\delta^2\le 2^{-182}
\quad(\alpha=1024,\ \delta\le2^{-96}).
$$

Here $(1+\delta)^{1022}\le1/(1-1022\delta)\le4/3$ and $\ln 2>2/3$. Thus 96 describes the **per-output relative precision** in this sufficient rule. A separate certificate $\delta\le A2^{-F}$ would imply $F\ge96+\lceil\log_2 A\rceil$. For an entire K-slot interaction one may instead prove the conditional moment $\mathbb E_Q[(P/Q)^\alpha]\le2^{(\alpha-1)K2^{-182}}$ directly without imposing two-sided pointwise bounds.

**Missing lemma.** For each integer mask y partition its rounding cell inside the outer ellipsoid by the shifted norm tests for reachable challenges. Bound the mass ratios or conditional moments for the relevant public paths, including rejections, opening-only paths, other slots and subsequent scheduling. Thin boundary regions can have tiny ideal mass. Coordinate accuracy, support inclusion and statistical distance alone do not imply the desired ratio. Neither A nor a moment certificate is established yet.

## 2. Reference algorithm for checking the arithmetic

Let $d=256(k+\ell)$ and $s_j=\nu$ in the first block or 1 in the second. The ideal vector g has $d+2$ independent standard normal coordinates. Its direction is uniform on the sphere. Projection to d coordinates has density proportional to $(1-\|x\|^2)^{2/2-1}=1$. Dropping two coordinates and scaling by $s_jr'$ gives the target ellipsoid. The candidate uses fixed-round inverse-CDF bisection in place of Box-Muller for this same ideal target.

1. For each coordinate draw an independent b-bit integer J from `crypto/rand`. Compare $(J+1/2)2^{-b}$ to the standard normal CDF. Partition $[-32,32]$ into $2^{F+6}$ equal bins and bisect for exactly $F+6$ steps with tails folded into the end bins. Use midpoint $\hat g_j=G_j/2^{F+1}$ with odd $G_j$. On equality go right. No secret-dependent retries, early exits or floating-point fallback. Abort independently on entropy failure.
2. Let $H=\sum_{j=1}^{d+2}G_j^2>0$. Round $s_j(2^Fr'-256)G_j/\sqrt H$ to the closest integer $N_j$ congruent to 1 modulo 4 for the first coordinate and 2 for all others. Break ties upwards. Use fixed-round signed comparisons with squared cross-products. The coordinate error is at most 2 units. Set $\hat y_j=N_j2^{-F}$ and $y_j=\lfloor\hat y_j+1/2\rfloor$ using signed floor. Retain the exact residual $N_j-2^Fy_j$.
3. Enforce G-04/G-05 before opening $w=Ay_1+y_2\bmod q$. For a legal challenge compute $v=(cs_1,cs_2)$ in the integer ring and form $z=y+v$ directly. Accept by the following comparison without re-rounding z.

$$
\sum_{j\in 1}(N_j+2^Fv_j)^2+\nu^2\sum_{j\in 2}(N_j+2^Fv_j)^2
\le(\nu r\,2^F)^2.
$$

Emit the slot flag and z on acceptance only. The rejected slot's w is already public. Clear G, N, residuals and undelivered responses on every exit. G-07 must bind algorithm, precision, rounding, scaling and version with a new `samplerTag` and `SignSuiteID` and reject mixed versions. Account separately for legacy counters and floating-point history.

**Support check.** Shrinking the radius by $256\cdot2^{-F}$ dominates weighted grid error $2\sqrt d\,2^{-F}$. The point lies strictly inside the outer ellipsoid. At $F\ge3$ both residue classes avoid half-integers. The left side of the norm test is 1 modulo 4, the right side 0. Integer translations never tie. Each candidate point therefore has a positive-volume neighborhood giving identical rounding and decisions. For a fixed finite tape of peer and public coins, common public error semantics and a finite interaction without side channels, take these neighborhoods slot by slot. Every candidate observable path has positive ideal mass. This establishes the support direction $P\ll Q$ under those assumptions only. Reverse inclusion and ratio bounds remain open.

## 3. CDF and integer arithmetic contract

At every comparison point $|x|\le32$ require absolute error $\le2^{-b}$. The reference bound uses $T=b+768$ fractional bits and 4096 terms. Set $w_0=1$, $w_{j+1}=-w_j x^2/(2(j+1))$ and evaluate $1/2+x\sum_{j=0}^{4095}w_j/(2j+1)/\sqrt{2\pi}$. Threshold x is exactly dyadic. Round the multiply-divide recurrence once in total. Each odd division, multiplication by x and final constant multiplication loses at most one T-bit unit. Sum exactly. Certify the constant independently to one T-bit unit using rational intervals.

The integrated Taylor remainder for the exponential on the nonpositive real axis is at most $32\cdot512^{4096}/4096!$. Cumulative amplification of recurrence errors into any term is bounded by $\sum_{i\ge0}512^i/i!=e^{512}<2^{739}$. Add $32\cdot4096(2^{739}+1)2^{-T}$ to the integral error and allow $36\cdot2^{-T}$ for multiplication by x, the constant and final rounding. A fixed-time clamp to [0,1] is permitted. The argument needs no monotonicity of the approximate CDF.

$|G_j|<2^{F+6}$ and $H<2^{2F+24}$. Squared comparisons for midpoints of magnitude below $2^{F+23}$ use products below $2^{4F+70}$. Each $|v_j|\le\tau\eta_{\rm share}\le98$ and the weighted norm sum is below $2^{2F+62}$. Reserve at least $T+744$ signed bits for CDF accumulation, $T+744+2F+12$ for unrounded products involving squared thresholds and $2T+744$ for the final fixed constant product. Target platforms still need carry, sign and intermediate range proofs.

## 4. Separate additive route and candidate widths

Consider a separate coupling target of total statistical distance $\le2^{-272}$ per path, 16 bits beyond the upper end of G-02's reference range. This covers sampler replacement under G-02's delayed commitments and fresh independent entropy assumptions. Couple each ideal uniform to its b-bit prefix. At any bin boundary the interval allowing a first different branch has length at most $2^{1-b}$ from CDF error and midpoint quantization. Summing over all boundaries gives $2^{F+7-b}$ even for adaptive bisection. Each normal tail is at most $2e^{-512}<2^{-700}$ and $\Pr[\|g\|<1]\le(4/5)^{d+2}<2^{-650}$.

Off these events the Gaussian vector error is at most $\sqrt{d+2}\,2^{-F}$ and the direction error at most twice that. With $\nu r'<2^{22}$, radius shrinkage and grid rounding included, both physical Euclidean error and weighted error are below $E=2^{30-F}$.

- A marginal density is bounded by $d/(s_jr')$ from the central slice of width $2/d$ in the unit ball with cross-sectional ratio at least 1/2. At most $2s_jr'+2$ half-integer boundaries occur. A union bound over all coordinates gives rounding disagreement at most $6d^2 E<2^{26}E$.
- For fixed v the decisions differ only in a shell of radii $r\pm E$. Normalize by the entire unconditioned outer ball volume to get $2Ed(r+E)^{d-1}/(r')^d\le E$. Union over all $C=2^\tau\binom{256}{\tau}$ legal challenges to allow selection after seeing w. The shell ratio is not a posterior bound at a fixed w.

$$
\epsilon_{\rm slot}\le
(d+2)(2^{-700}+2^{F+7-b})+2^{-650}+
(2^{26}+C)2^{30-F}.
$$

Set $h_*=\lceil\log_2(3L)\rceil$ and $c_*=\lceil\log_2(C+2^{26})\rceil$. Allow each of four terms $2^{-274}$ over the whole experiment. Since $d+2<2^{12}$, sufficient widths are $F=274+h_*+c_*+30$ and $b=F+274+h_*+12+7$. Tail and small-norm terms also fit their shares.

| Profile | h* | c* | F | b |
| --- | ---: | ---: | ---: | ---: |
| `MLDSA44` | 42 | 193 | 539 | 874 |
| `MLDSA65Default` | 41 | 226 | 571 | 905 |
| `MLDSA65ExportCompat` | 39 | 226 | 569 | 901 |

Round the worst F up to a multiple of 64, then recompute b with the largest $b-F$ and align again. The conservative reference gives **F=576, b=960, T=1728**. These widths address only the additive calculation. The per-output argument in §1 remains open. One 65 slot consumes 338,160 independent uniform bytes and more than six billion series terms. Production feasibility is unknown. Faster approximations require new error, support and timing evidence.

## 5. Acceptance and rejection criteria

- Run `python -B scripts/audit/phase_a_budget.py` at the repository root. Verify Go parameters, profile L values, both allocations and CDF margins. The tool checks arithmetic only.
- Compare with independent high-precision intervals at tails, minimum norm, signed half-integers, modulo-4 ties, both sides of the shell, extreme shifts and accumulator limits. Exhaust small dimensions including rejected w and opening-only paths. Final vectors await design selection.
- Masks, fixed-round divisions and square-root comparisons, `NegacyclicMulInt`, `IntPolyToPoly`, responses and rejection tests need fixed control flow and memory access. Inspect assembly, carries and erasure on each platform. Branch on the public flag only after its computation. Chi-square, KS and Welch timing checks are diagnostics.
- The original Rényi route still requires the §1 conditional moment proof. Choosing §4 requires separate approval of coupling, entropy and ROM premises, integer realization and cost. Both routes leave full signing simulation open.
