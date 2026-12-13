# G-02 · Layered security reduction and finite-precision budget

[简体中文](SECURITY_PROOF.zh-CN.md) · [Specification §§2.1 and 7.3](PROTOCOL_SPEC.md) · [G-01 design](audit/G01_SAMPLER.md) · [Recompute the budget](../scripts/audit/phase_a_budget.py)

**Phase A · v5 implementation baseline `1908737`, conditional theorem pending review.** The claims require delayed commitments, accounting for openings and the implementation premises of the [G-01 hybrid lemma](audit/G01_SAMPLER.md). Current Go code uses fixed-width masks and charges before opening in Round 2. The full threshold EUF-CMA reduction remains open.

## 1. Allocate the total loss first

A single-key experiment fixes one `(KeyContext, pathBytes)`. Each honest party opens at most $L=K\cdot\mathrm{MaxBatches}\cdot Q_{\rm sign}$ distinct slots with $K$ equal to `ParallelSlots`. Replacing the samplers of $h=3-t$ honest parties takes at most $M=hL$ share-slot replacements. Their sets of openings may differ. Sum over their ledgers. Multiple keys or paths require $\sum_i h_iL_i$ and a new allocation.

| Profile | K | MaxBatches | Qsign | L per party | ⌈log₂(3L)⌉ | Target λ | Slot d* (bits) | Additive η |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 32 | 32 | 2³⁰ | 1,099,511,627,776 | 42 | 128 | 2⁻⁶² | 2⁻¹⁴⁴ |
| `MLDSA65Default` | 16 | 32 | 2³⁰ | 549,755,813,888 | 41 | 192 | 2⁻⁶¹ | 2⁻²⁰⁸ |
| `MLDSA65ExportCompat` | 10 | 16 | 2³⁰ | 171,798,691,840 | 39 | 192 | 2⁻⁵⁹ | 2⁻²⁰⁸ |

**Review choices.** Set $B=2^{-20}$ bits, $\alpha=1024$ and $\kappa=1-1/\alpha$. Require $2^{\kappa B}<1+10^{-6}$ for the smooth distribution change. The factor is about 1.000000660391. We withdraw the previous $2^{-140}$ allocation because the unrelated §3.3 local diagnostic did not justify a transfer target. The previous 576-bit width came from the separate additive argument and would not change with B alone.

Use 128, 192 and 192 for **sensitivity analysis** by profile following [FIPS 204 Table 1](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf#page=25). They neither assert threshold security levels nor come from lattice work estimates. At orders 512 / 1024 / 2048 the penalty $\lambda/\alpha$ is 0.25 / 0.125 / 0.0625 bits for 44 and 0.375 / 0.1875 / 0.09375 bits for both 65 profiles. Order 1024 is the smallest power of two keeping both penalties within 0.2 bits.

Set $m=\lceil\log_2(3L)\rceil$, $d_*=2^{-(20+m)}$ bits and $\eta=2^{-(\lambda+16)}$. Each honest share-slot gets $R_\alpha\le2^{d_*}$ and a K-slot batch shares a log allowance of $Kd_*$. The additive η covers all boundary and truncation differences across honest slots on one path. The 16-bit margin allows a fraction $2^{-16}$ of the reference probability. Reallocate both budgets across paths.

## 2. Distribution contract with G-01 and composition

**Three experiments.** First delay unopened commitments in the classical ROM, charging rewrite failures separately. P uses the actual grid indices selected for quantized normal coordinates. Q integrates the exact truncated normal density over the same fine bins. Both use identical fixed-point mapping and interaction. I runs ideal continuous Drop-2. Use Rényi for P → Q and coupling for Q → I. The condition $P_H\ll Q_H$ below concerns new index blocks at every reachable history. No comparison between continuous residuals and registers is required.

Assign a fresh block to each slot in order of opening at each honest party, deferring sampling to just before disclosure and padding unused blocks. Earlier observations must be independent of that block. Handle entropy failures and timing separately. Compare the full tapes in an enlarged proof space and process both with the same interaction and scheduler. Observations include commitments, salts, rejected `w`, openings without responses, other slots, challenges, flags, accepted integer responses, retries and aborts. Internal indices stay private. The same error bound need not hold for a posterior at a fixed public prefix.

For [G-01 route B](audit/G01_SAMPLER.md) the fixed tape consists of output indices. With independent trials and profile-only acceptance rates, draw retry counts separately under P's law in all games, even for unopened attempts. Couple cap aborts identically. If timing reveals more than counts and common public behavior, the argument requires an additional leakage analysis. L does not bound the number of Round 1 calls.

$$
R_\alpha(P\Vert Q)=
\left(\sum_{x:Q(x)>0}Q(x)(P(x)/Q(x))^\alpha\right)^{1/(\alpha-1)},
\quad D_\alpha^{\rm bits}=\log_2 R_\alpha,\quad
D_\alpha^{\rm nats}=(\ln 2)D_\alpha^{\rm bits}.
$$

Let $Z_j$ be the joint likelihood ratio up to step j with $Z_0=1$. Common adversary kernels leave the ratio unchanged. Pad stopped runs with identical empty outputs. If every history has conditional log divergence at most the predetermined $d_j$, take the conditional expectation over the last step and iterate backwards.

$$
\mathbb E_Q[Z_j^\alpha\mid H_{j-1}]
\le Z_{j-1}^\alpha\,2^{(\alpha-1)d_j},\qquad
D_{\alpha,\rm total}^{\rm bits}\le\sum_{j=1}^M d_j
\le M d_*\le B.
$$

The last expression uses slot-equivalent charges. This allows adaptive retries without independence of queries. See conditional multiplicativity in [Bai et al., Journal of Cryptology 2018](https://doi.org/10.1007/s00145-017-9265-9), numbered in the [six-author full text, Lemma 2.9, p. 8](https://opencryptology.org/2015/483/versions/20190225T170753Z.pdf#page=8). See also the logarithmic formulation in [Mironov, Proposition 1](https://arxiv.org/pdf/1702.07476#page=4).

### 2.1 Theorem 1 · Conditional finite-precision transfer for v5

Fix one profile and path, valid Mode A shares, a static corruption set and an interactive adversary in the classical ROM. Let $d=256(k+\ell)$. In the three delayed experiments above, every event A of the complete observable execution satisfies

$$
   \Pr_P[A]\ \le\ 2^{\kappa B}
   \min\{1,\Pr_I[A]+\eta\}^{\kappa},
   \qquad \kappa=1-1/\alpha,\quad \alpha=1024.
$$

**Hypotheses.** The following conditions apply to the entire execution, including adversarial stopping.

1. G-04 commits S and a unique batch record B before disclosure. G-05 and the host prevent stale sends, rollback and reuse. Count the first opening of each honest slot once, including unanswered slots. An exact retransmission uses the same block. Thus $M\le hL$. This uses the ledger record B and the divergence budget $B$ of §1 in distinct roles.
2. Delayed commitments and independent entropy allow unused indices to remain hidden up to first opening. All games use the same auxiliary randomness for trial counts and cap aborts, including attempts ending in Round 1. Conditioned on those coins, success indices are independent with the laws in [G-01 §§1–3](audit/G01_SAMPLER.md). The fixed-width map obeys its error bounds and never overflows for registered inputs.
3. Each honest slot has at most one challenge decision. For fixed other tapes, oracle and scheduler coins, before that decision the slot influences observations only via its rounded integer y. Its shift $v(y)$ may depend arbitrarily on y. Neither residuals nor further timing information are visible.

**Proof, P to Q.** By strip cancellation and normalization, the per-coordinate likelihood error $u=P_j/Q_j-1$ has $|u|\le\delta=2^{-\xi}$ and $\mathbb E_Q u=0$. Here $P_j,Q_j$ denote coordinate laws, with $\xi=42,42,41$ in §1 table order. Taylor expansion of $(1+u)^\alpha$ and $\ln(1+x)\le x$ give

$$
 D_\alpha^{\rm bits}(P_j\Vert Q_j)
 \le \frac{\alpha(1+\delta)^{\alpha-2}}{2\ln 2}\delta^2
 \le 1024\delta^2,\qquad
 M(d+2)1024\delta^2\le M d_*\le B.
$$

Apply the bound to the padded index tape. The transcript is common post-processing, even with adaptive scheduling. Hölder applied to its event indicator gives $P(A)\le 2^{\kappa B}Q(A)^\kappa$. No conditional bound given a particular opening is used.

**Proof, Q to I.** Couple each ideal normal to a truncated one by resampling tails, then use its fine bin for Q. Apart from tails and ideal norms below one, [G-01 §4](audit/G01_SAMPLER.md) bounds physical and weighted displacement by $E=2^{30-F}$. Integrate the first possible discrepancy on the ideal run, fixing other tapes. The continuous mask is uniform in the outer ellipsoid. In each unit rounding cube, y fixes whether a decision occurs and its shift. Face strips have volume at most $2dE$. If a decision occurs and the shell intersects the cube, choose a largest scaled coordinate at a witness. Its sign stays fixed and the absolute derivative of the shifted norm along it is at least $1/(2\nu\sqrt d)$ throughout the cube since $r\ge 3E+3\sqrt d$. The shell thus occupies at most $4\nu\sqrt d\,E$ by line integration. There is no union over challenges.

All intersecting cubes have combined volume at most $\exp(d\sqrt d/r')<2$ times that of the ellipsoid. Integrate over full cubes using the original ellipsoid volume as denominator. Off the bad sets rounding and decisions agree, so the integer responses, scheduling and observations agree by induction. Union over the padded slots, without conditioning on continuation, gives

$$
 \Pr[{\rm first\ difference}]\le
 M\left[(d+2)2^{1-\lfloor5a^2/7\rfloor}
       +2^{-650}+2(2d+4\nu\sqrt d)\,E\right]\le\eta .
$$

Thus $Q(A)\le\min(1,I(A)+\eta)$, proving the claim. [Budget replay](../scripts/audit/phase_a_budget.py) checks the profile inequalities. Theorem 1 transfers an event bound only. The cost of reaching P from real execution is outside the power in §3. An ideal transcript simulator and a bound on $I(A)$ are still required.

## 3. Event and order of reductions

Fix a static corruption set with $t\le2$. The adversary schedules, selects messages, retries and aborts. The event is a valid forgery on a fresh unauthorized message under the target key. Record the mode, context and message in the actual verification domain. External `mu` requires trusted binding. Count authorized requests in the freshness set once accepted by an honest signer, even when it sent its response but never received a signature. This excludes the stronger property concerning authorized but aborted requests. The ledger counts openings separately.

Let E be the forgery event. If $U_{\rm ideal}$ bounds its probability in I, then $Q(E)\le\min(1,U_{\rm ideal}+\eta)$. Apply Hölder to transfer this bound to P.

$$
\Pr_{\rm real}[E]\le \epsilon_{\rm pre}
+2^{(1-1/\alpha)B}
\min(1,U_{\rm ideal}+\eta)^{1-1/\alpha},\quad
U_{\rm ideal}=U_{\rm base}+\epsilon_{\rm setup}+\epsilon_{\rm transcript}
+\epsilon_{\rm oracle}+\epsilon_{\rm other}.
$$

$\epsilon_{\rm pre}$ includes external losses for delaying commitments and replacing entropy. Keep η inside the power. For $U_{\rm ideal}\le2^{-\lambda}$, the exponent loss relative to the reference, excluding external additive terms, is at most $\lambda/\alpha+\kappa[B+\log_2(1+2^{-16})]$. Using $\log_2(1+2^{-16})<2^{-15}$ gives less than 0.125032 and 0.187532 bits for 44 and 65 respectively. This sensitivity calculation is conditional on an ideal probability bound still to be proved.

**Direct entropy.** The production design selects [strip proposals](audit/G01_SAMPLER.md) and direct `crypto/rand`. With no library seed expansion, $\epsilon_{\rm pre}=\epsilon_{\rm delay}+\epsilon_{\rm entropy}+\epsilon_{\rm residual}$. The term $\epsilon_{\rm entropy}$ covers replacing the Go and OS random source under the underlying entropy assumptions. Only after this replacement can §2 use independent tapes and factor out trial counts.

Each honest party starts every batch with a fresh buffer of directly read bytes. Never derive coins from a session ID or reuse them across batches, restarts or purposes. Sample salts independently. Cover all starts, prefetches, retries, aborts and Round 1-only attempts in the entropy assumption. L cannot bound those calls. Returnable read errors abort and clear buffers and partial masks without fallback. Platform failure behavior, compiler copies and erasure still need verification.

**Applicability.** Do not apply the L bound to deployed signing until the G-04/G-05 library checks are backed by durable host accounting, rollback protection and fenced outbound admission. G-07 binds `drop2-fx-strip-v1`, `SignSuiteID` and `sign-ctx/v5` for both key generations. Legacy floating-point sampling and historical losses still require separate treatment.

**Two kinds of prior queries.** Salt guessing concerns unopened `comWForSlot` inputs. [Signing](../sign.go) hashes `mu || PackW1(HighBits(sum w))` and derives the challenge with `SampleInBall`. That input omits the salt and may be queried early or repeated. Exact challenge uniformity is unnecessary here. If simulation requires freshness, charge prior hits, intra-batch repeats and programming conflicts separately in $\epsilon_{\rm oracle}$. G-01 §4 permits y-dependent challenges without treating those events as covered by the salt.

## 4. Obligations and gaps by layer

| Layer | Evidence and failure conditions |
| --- | --- |
| Setup and derivation | Assume semi-honest Mode A key establishment, valid `KeyShare` objects and trusted norm and spectral compliance. Commit-reveal, `EchoSeedComHash` and `EchoTComHash` supply no zero-knowledge range proof. $\epsilon_{\rm setup}$ covers screening, exhaustion, related derivations, public per-party T and corrupt views. Malicious DKG is out of scope. |
| Round 1 | Each slot uses an independent hidden 32-byte salt. In the classical ROM first return a uniform 64-byte commitment, then program the full context, slot, party, salt and `w` at opening. Count all honest commitments n and relevant queries q. In the independent delayed experiment pre-hits and salt reuse have union bound $nq/2^{256}+n(n-1)/2^{257}$ with secret fresh salts. If output uniqueness is required add $(q+n)(q+n-1)/2^{513}$. Check programming consistency, concurrency, errors and timing. L does not cap Round 1-only attempts. QROM requires separate analysis. |
| Round 2 | [G-04 and G-05](audit/STAGE1_BATCH3.md) require durable S, unique B and only then `w`. No refunds. Count exact retransmission once. Reject stale generations and replay across restarts. Local validation before charging emits no secret response. Use fresh `crypto/rand` entropy per batch even on same-session restarts. Verify host serialization, fencing and rollback protection. |
| Round 3 and selection | $\epsilon_{\rm transcript}$ must cover all openings without responses, R2-02 rejections and accepted but unselected `w` and responses. Separate rejected-commitment indistinguishability from posterior share Hint-MLWE. Cover no-echo forks, R3-02 deterministic full scan, `IdentifiableAbortError`, exhaustion and successful signatures despite cleanup failure. Slot attribution does not guarantee availability. |
| Forgery and oracles | $U_{\rm base}$ requires explicit MLWE, SelfTargetMSIS / MSIS instances, advantages, running times and query losses. $\epsilon_{\rm oracle}$ must cover challenge programming, query collisions and freshness. [G-03](audit/G03_ESTIMATES.md) gives work estimates only. Review shared matrices and multiple targets separately. Classical ROM first, QROM remains open. |
| Upgrades | $\epsilon_{\rm other}$ includes multi-user selection, legacy `drop2-f64-v1` and historical uncharged Round 2 openings. G-07 retains ledgers and separates `SignSuiteID` and `sign-ctx/v5`. Without reliable history, restrict the claim to fresh DKG keys. |

### 4.1 Next proof obligations for the ideal game

**Online simulation.** Fix the public setup, corrupt view and authorized request interface. Specify a stateful simulator without honest shares that answers each scheduled step before learning future delivery choices. Its state must preserve the same commitment, salt and opening on replay, the same challenge on a repeated oracle input and a consistent joint distribution across honest parties. The distinguishing experiment must allow stopping after any prefix, including a disclosed w without a decision. Bound the gap for the whole execution by $\epsilon_{\rm transcript}$, assigning any oracle programming failures once to $\epsilon_{\rm oracle}$. A simulator given only the final signature has no such guarantee.

**Reduction interface.** Define a simulated game J with the same authorization log and verification event E as §3. The outstanding inequalities are

$$
 I(E)\le J(E)+\epsilon_{\rm transcript}+\epsilon_{\rm oracle},\qquad
 J(E)\le U_{\rm base}+\epsilon_{\rm setup}+\epsilon_{\rm other}.
$$

For the second inequality, specify how the MLWE instance supplies the public per-party T values, aggregate key and corrupt shares after screening. For each remaining forgery case identify the exact SelfTargetMSIS or MSIS instance, the nonzero witness and norm bound, the success probability and resource loss of the reduction. Account for shared matrices, oracle query counts and related paths. No implication from a single ordinary ML-DSA public key to this joint view has been assumed. Neither inequality follows from Theorem 1.

**Phase A criteria.** Review freshness and opening counts, G-01 bin probabilities and cell volumes, and the order of the two transfers. Certify fixed-point tables and the implemented law. Full ideal simulation, concrete reductions and historical losses remain open. Unknown terms cannot be set to zero.
