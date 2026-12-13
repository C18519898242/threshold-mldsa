# G-02 · Layered security reduction and finite-precision budget

[简体中文](SECURITY_PROOF.zh-CN.md) · [Specification §§2.1 and 7.3](PROTOCOL_SPEC.md) · [G-01 design](audit/G01_SAMPLER.md) · [Recompute the budget](../scripts/audit/phase_a_budget.py)

**Phase A · v5 implementation baseline `1908737`, Theorem 1 reviewed internally. Section 4.9 summarizes the additive candidate pending independent review.** The claims require delayed commitments, accounting for openings and the implementation premises of the [G-01 hybrid lemma](audit/G01_SAMPLER.md). Current Go code uses fixed-width masks and charges before opening in Round 2. The full threshold EUF-CMA reduction remains open.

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
3. Each honest slot has at most one challenge decision. For fixed other tapes, oracle and scheduler coins, before that decision the slot influences observations only via its rounded integer y. Fix the independent fresh 32-byte salt per party, batch and slot, and the delayed digest. Round 1 binds the context, salt and W computed from y. Round 2 reveals the same salt and W. Its shift $v(y)$ may depend arbitrarily on y. Neither residuals nor further timing information are visible.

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

### 4.1 Proof obligations for the ideal game

**Online simulation.** Fix the public setup, corrupt view and authorized request interface. Specify a stateful simulator without honest shares that answers each scheduled step before learning future delivery choices. Its state must preserve the same commitment, salt and opening on replay, the same challenge on a repeated oracle input and a consistent joint distribution across honest parties. The distinguishing experiment must allow stopping after any prefix, including a disclosed w without a decision. Bound the gap for the whole execution by $\epsilon_{\rm transcript}$, assigning any oracle programming failures once to $\epsilon_{\rm oracle}$. A simulator given only the final signature has no such guarantee.

**Reduction interface.** Define a simulated game J with the same authorization log and verification event E as §3. See §4.9 for the first inequality. The second is the primary open question.

$$
 I(E)\le J(E)+\epsilon_{\rm transcript}+\epsilon_{\rm oracle},\qquad
 J(E)\le U_{\rm base}+\epsilon_{\rm setup}+\epsilon_{\rm other}.
$$

For the second inequality, specify how the MLWE instance supplies the public per-party T values, aggregate key and corrupt shares after screening. For each remaining forgery case identify the exact SelfTargetMSIS or MSIS instance, the nonzero witness and norm bound, the success probability and resource loss of the reduction. Account for shared matrices, oracle query counts and related paths. No implication from a single ordinary ML-DSA public key to this joint view has been assumed. Neither inequality follows from Theorem 1.

### 4.2 Online schedule in the classical ROM

**Scope.** Use one path, static corruption, authenticated party and session labels, the host premises of §3 and the delayed ideal game I. Keep the same authorization, lease, accounting, error and delivery state per honest instance. The scheduler can stop after any frame. The following is a distributional simulation. Section 4.6 gives a finite sampler. The resource losses of the full reduction remain open.

**One oracle.** Use one lazy SHAKE256 stream per exact byte string, including adversary, protocol and verification queries. A short read reserves the same entire stream. Program only unused inputs and leave the unseen suffix random. For [v5 signing](../sign.go), `BE` means four bytes, `i` one byte and `W` a canonical `PackModQ` encoding in the first line. The echo orders all commitments by party and then slot.

```
mldsa-tss/sign-r1/v5   || signCtx || BE(batch) || BE(slot) || 0x01 || i || salt[32] || W
mldsa-tss/sign-echo/v5 || signCtx || BE(batch) || commitments[3*K][64]
X = mu[64] || PackW1(HighBits(W_1 + W_2 + W_3 mod q))
```

**Delay.** In the real-to-P hop give every fresh honest commitment an independent 64-byte digest and an independent private 32-byte salt. Immediately before its first disclosure install that digest at the first input above, then reveal the salt and opening together. A replay on the original lease returns the cached bytes. A restart creates new tickets even for a reused session ID. Never open an unused ticket. Until disclosure a fresh salt is hidden, so guessing an input or repeating a salt costs at most $nq_s2^{-256}+\binom n2 2^{-256}$ for n honest tickets and $q_s$ candidate input queries, including late guesses of unopened tickets. Charge this once in $\epsilon_{\rm delay}$ outside the power, including Round 1-only attempts. Use the same conflict rule throughout P, Q, I and J.

**Extraction lemma.** At each local first Round 2 export, after validation and charging, freeze its entire Round 1 vector. Look up the corrupt targets in the oracle log at this instant, requiring the exact prefix through party ID, a 32-byte salt and a canonical opening. Store the unique match or a private missing marker. Never infer blame or change delivery from this lookup. Validate actual frames in code order, including the echo before checking openings. A missing match matters only if a valid opening subsequently passes.

Let C count frozen corrupt target occurrences across receivers. Let $Q_D$ bound fresh streams and delayed digests, counting partial reads and verification of previously unqueried openings. Outside a collision, a valid opening absent from the snapshot requires a fresh 512-bit prefix to hit an already fixed target. Include collisions of distinct echo inputs. Commitment and echo prefixes are distinct and their input lengths exceed the 832-byte challenge input. No other programming of these domains is allowed. A union bound gives

$$
 \epsilon_{\rm bind}\le (C Q_D+\tbinom{Q_D}{2})2^{-512}.
$$

**Scheduling the challenge.** Group by signCtx, batch and the full ordered vector, keeping the original honest instances. In the absence of these failures, an honest response requires all honest openings in that group. Echo equality forces identical vectors, and every validated corrupt opening agrees with the first snapshot. A fork can still release openings. Do not require a global barrier or predict which peers will deliver.

1. At the first honest opening in a group privately draw one independent seed per slot, shared by its honest parties. Use 32 bytes for 44 and 48 for 65. Apply `SampleInBall` on the same oracle, respecting existing queries and repeated seeds. No uniformity of the resulting polynomial c is assumed.
2. At each actual opening prepare only this party's slots, caching latent flags and responses. First consider game I′ with genuine ideal masks. Earlier openings are independent of the private seeds in I′. J will use §4.4–4.5 instead.
3. Immediately **before returning the last required honest Round 2 frame**, if all corrupt openings were extracted, compute each X using the frozen contributions. In slot order set the stream prefix at X to its seed. Count any prior assignment once as a conflict, including a repeat within this batch. Never overwrite. With incomplete extraction or a missing honest opening, no programming is needed since all peer slots must validate before any response.
4. Release the cached decisions only at the actual successful Round 3 transition. Run public verification, selection, retry and cleanup unchanged. Discard unreleased state on abort. A proof failure stops the hybrid privately with event E false. It generates no protocol error or accusation.

In I′ the seeds can be deferred until step 3 since earlier frames use genuine masks and the `SampleInBall` streams are shared, private reads. Thus absent prior assignments this is ordinary lazy sampling, even if no Round 3 follows. Couple I to I′ up to the first failure. Bound conflicts there, before replacing any mask law. Use the same stopping tests in all later hybrids without conditioning on success.

### 4.3 Freshness of the aggregate high bits

Write $P_A(x)=Ax_1+x_2\bmod q$, $\|x\|_\nu^2=\|x_1\|^2/\nu^2+\|x_2\|^2$ and $\mathcal E(r)=\{x:\|x\|_\nu\le r\}$. Let $O_A$ be the law of $W=P_A(\lfloor Y\rceil)$ for Y uniform in $\mathcal E(r')$, rounding by $\lfloor x+1/2\rfloor$. For fixed A take two independent draws from this law. Define

$$
 C(A)=\Pr[\forall j,\ |W_j-W'_j|_q\le 2\gamma_2],
 \qquad |x|_q=\min_{n\in\mathbb Z}|x-nq|.
$$

For any fixed aggregate offset and target packed high bits the hit probability is at most $\sqrt{C(A)}$. Two hits land in the same bucket in every coefficient. Each bucket contains at most $2\gamma_2+1$ consecutive cyclic residues, including the wrap at zero, and high-bit packing is injective. See [FIPS 204, Decompose and HighBits](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf#page=50). This argument needs a fresh last summand in I′, independent of the offset, target list and previous slots. It does not require the full W to be pseudorandom.

**Uniform matrix lemma.** For a matrix of independent uniform ring elements let $s=144$, $R=\nu r'$, $N=256$, $q=8380417$. The polynomial $X^{256}+1$ splits over this field with the odd powers of 1753 as distinct roots. For the difference of the first rounded polynomials of the two first blocks, bound the chance of at least s zero evaluations. Fix the second draw, s specified roots and all but the first s **real** coordinates of the first draw. The Vandermonde system fixes the remaining rounded coefficients modulo q. Since $2R+1<q$ each has at most one integer lift. Rescale to the unit ball. Each such slice has admissible volume at most $R^{-s}$. Integrate over the entire projected ball of volume $V_{d-s}$ and divide by $V_d$. This avoids a uniform conditional-density assumption on thin slices.

Otherwise multiplication by that difference has rank at least $N-s+1$ by evaluation at the roots. Fix both draws and all other columns. In each of k independent rows a projection onto that many coefficient positions is uniform by choosing independent rows of the multiplication map. Each position allows at most $4\gamma_2+1$ residues. Using $V_{d-s}/V_d\le(d/(2\pi))^{s/2}$ gives

$$
 \mathbb E_A C(A)\le
 \underbrace{\binom{256}{s}\left(\frac{d}{6R^2}\right)^{s/2}}_{\rm roots}
 +\underbrace{\left(\frac{4\gamma_2+1}{q}\right)^{k(N-s+1)}}_{\rm image}
 \le 2^{-1900}.
$$

Markov gives $\Pr_A[C(A)>2^{-1024}]\le2^{-876}$ for **one uniform draw**. Let $\delta_A$ be the probability of this exceptional set in the actual setup. With $Q_X$ bounding all previously occupied candidate inputs per installation, including other protocol uses and earlier slots, a union bound in I′ gives

$$
 I(E)\le I'(E)+\epsilon_{\rm bind}+\delta_A+M Q_X 2^{-512}.
$$

Charge the three terms once in $\epsilon_{\rm oracle}$ for this hop. Public A may determine the offsets and target lists. The fixed-A bound is simultaneous over both. This is a classical-query argument only.

**Setup model for numerical additive bounds.** In an independent unprogrammed SHAKE128 ROM, [ExpandA](../internal/fips204/sample.go) uses distinct column and row suffixes for each fixed 32-byte seed. Rejecting out-of-range 23-bit integers yields independent uniform NTT coordinates. The NTT is invertible. A union over every seed and all three profiles gives $\delta_A\le3\cdot2^{256}2^{-876}<2^{-618}$ even with prior queries, adaptive selection and reuse across paths. Independence across matrices is unnecessary. Conditioning on setup success with probability $s_0>0$ requires division by $s_0$. Keep $\delta_A$ symbolic outside this model or with a programmed matrix oracle.

### 4.4 Accepted slots and the missing cap

Fix the private challenge and the other coins before inserting this mask. Let $v=cs_i$ be the integer shift with $\|v\|_\nu\le b=B_{\max}$ under the screening premise. Define

$$
 p=(r/r')^d,\quad U\sim{\rm Unif}(\mathcal E(r)),\quad
 D_v=\{u\in\mathcal E(r):u-v\notin\mathcal E(r')\},\quad e_v=\Pr[U\in D_v].
$$

Here p is the reciprocal expansion in [specification §3.3](PROTOCOL_SPEC.md). M in this proof counts honest slots. Changing variables $u=Y+v$ has unit Jacobian. The accepted submeasure is p times the inner uniform law restricted to $D_v^c$, with mass $p(1-e_v)$. Exact containment would give p. All three profiles have $r'-r<b$, so the norm premise alone does not imply containment.

**J, acceptance branch.** Privately take this branch with probability p, draw U from the whole inner ellipsoid and form

$$
 z=\lfloor U\rceil,\qquad W=P_A(z)-cT_i=Az_1+z_2-cT_i\bmod q.
$$

This uses the full public `PartyPublicT`. On the true accepted region integer translation commutes with rounding, so $z=\lfloor Y\rceil+v$ and $P_A(v)=cT_i$ give exactly the earlier opening. J never checks the secret-dependent cap. [Six v5 vectors](../sign_vectors_test.go) check both hash inputs and this identity on actual accepted responses including unselected slots. They do not test the continuous law.

**Cap bound.** The zero shift has no missing mass. Otherwise scale the inner ellipsoid to the unit ball. A missing point projects in the direction opposite the scaled shift beyond $t=(r'^2-r^2-b^2)/(2rb)\in(0,1)$ by expanding the squared norm and maximizing the shift length. The marginal density at x is $4^{d/2}(1-x^2)^{(d-1)/2}/(\pi\binom{d}{d/2})$. Integrate from t to 1 using $1\le x/t$, $\pi>3$ and round the exponent down.

$$
 e_v\le\bar e=\frac{4^{d/2}(1-t^2)^{d/2}}{3\binom{d}{d/2}(d+1)t}.
$$

[Exact rational replay](../scripts/audit/ideal_simulation.py) reports $\lfloor-\log_2(\text{upper bound})\rfloor$. A larger value means a smaller bound.

| Profile | roots | image | $\bar e$ | $3L p\bar e$ |
| --- | ---: | ---: | ---: | ---: |
| MLDSA44 | 1912 | 2015 | 175 | 135 |
| MLDSA65Default | 2202 | 2033 | 173 | 134 |
| MLDSA65ExportCompat | 2197 | 2033 | 175 | 137 |

### 4.5 Conditional rejection lemma · additive route

**J, rejection branch.** With probability $1-p$ draw an independent opening from $O_A$ and cache rejection. Both branches supply the opening at Round 2. J needs only public data and the simulated state, never an honest signing share. The following argument compares whole executions including prefixes with no visible flag.

**Signed measures.** Let V be the law of $P_A(\lfloor U\rceil)-cT_i$ from §4.4 and $V_D$ its restriction on the source event $U\in D_v$, of mass $e_v$. The genuine rejection submeasure on W is $O_A-pV+pV_D$, by subtracting the accepted openings from all openings. This is an identity of measures, not a sampling algorithm. It does not require recovering a unique y from W.

Let $D_R(w)$ and $D_A(z,w)$ in $[0,1]$ be continuation probabilities of E if we insert the indicated latent rejection or acceptance. They run the same later code, including oracle conflicts, selective delivery, other parties, unselected slots, failures and stopping immediately after disclosure. Until a flag is released no continuation can inspect it. For a fixed prefix before the draw, true minus simulated success is exactly

$$
 p\big(\mathbb E_{O_A}D_R-\mathbb E_V D_R\big)
 +p\,\mathbb E_U\!\left[{\bf1}_{D_v}(U)\big(D_R(W)-D_A(z,W)\big)\right],
 \qquad W=P_A(z)-cT_i.
$$

The second term costs at most $p\bar e$ once. [Small exact tests](../scripts/audit/test_ideal_simulation.py) check every signed atom with and without containment. For the first term define $\Delta$ to bound the absolute **averaged** difference in parentheses for each chronological replacement. Average over the real joint setup and the hybrid's reached states, weighting an unreached slot by zero. Include the private seed, oracle state, public per-party T, corrupt view, correlated paths and all continuation resources in the experiment. The distinguisher receives only the prescribed view. No pointwise computational bound after fixing a secret is asserted.

Telescope over at most M honest openings, including those with no response. For a finite simulator with additional total error $\epsilon_{\rm impl}$ this yields the conditional first inequality of §4.1 with

$$
 I'(E)\le J(E)+M p(\Delta+\bar e)+\epsilon_{\rm impl}.
$$

Here J in the inequality denotes the finite version. Use the last two terms as the contribution to $\epsilon_{\rm transcript}$. The cap is an ideal-interaction cost separate from G-01's η. Even setting $\Delta=0$, this additive estimate with $h=3$ cannot certify the 192-bit reference for either 65 profile. The table bounds a proof cost and gives no lower bound on actual leakage. Section 4.7 refines the cap term in the classical ROM.

**Reading the units.** The 134 and 137 in §4.4 are rounded-down values of $-\log_2$ of an upper bound on an additive event-probability term for the two 65 profiles. [G-03 §3](audit/G03_ESTIMATES.md) reports 165.272 and 151.548 as estimated $\log_2$ work factors for a single share under the classical Core-SVP model. These quantities cannot be compared directly or combined into a security level.

<details>
<summary>Note · multiplicative alternative and conditioning on the cap, outside the main proof</summary>

**Alternative requiring a separate assumption.** Write $R_v=(O_A-pV+pV_D)/(1-p+pe_v)$. Assume a bound $\epsilon_R$ for each reached hybrid on the averaged, rejection-mass-weighted difference between $R_v$ and $O_A$ against the same continuations. Replace only the conditional rejection law first. The remaining accepted submeasure is dominated by J's, and the rejection mass ratio is at most $g=1+p\bar e/(1-p)$. Thus for hybrids with the first j openings replaced, $H_j(E)\le g H_{j+1}(E)+\epsilon_R$, also on paths stopping early. For the ideal-law J this gives

$$
 I'(E)\le g^M J(E)+\epsilon_R\sum_{j=0}^{M-1}g^j.
$$

If used, substitute this whole bound inside §3 before applying Hölder, accounting also for any approximation to J. Do not add both routes or infer a small $\epsilon_R$ from $\Delta$ alone.

**Why the cap returns.** Set $\rho_v=1-p+pe_v$. Subtracting $\rho_v O_A$ from the genuine rejection submeasure gives

$$
 \rho_v(R_v-O_A)=p(O_A-V)+p(V_D-e_v O_A).
$$

For any $0\le D_R\le1$, the integrals against $V_D$ and $e_v O_A$ both lie in $[0,e_v]$. Their difference has magnitude at most $e_v$. With the same reached-state averaging and continuations as for $\Delta$, the resulting bound on the weighted gap is $p\Delta+p\bar e$. No division by $\rho_v$ is needed because $\epsilon_R$ already includes the rejection mass. Substitution contributes $p\bar e\sum_{j=0}^{M-1}g^j$ **additively** to the bound even if $\Delta=0$.

For $e_v>0$, the second term is $pe_v(V_D/e_v-O_A)$. For $e_v=0$ it vanishes without defining a conditional law. To improve this step one must control the weighted cap difference or bound the full rejection gap directly. Indistinguishability of the cap-conditioned opening $V_D/e_v$ from $O_A$ with the same auxiliary view and weighting would suffice for the cap term. It is an additional, unproved claim.

</details>

**R2-02 additive route provisionally closed pending independent review.** The [A-R2 review draft](audit/A_R2.md) formalizes the sufficient condition below as two single-image experiments. With matching resources and auxiliary views, their advantages would give $\Delta\le\alpha_{r'}+\alpha_r$. These subscripts denote radii, independently of the Rényi order in §1. Section 4.8 proposes a conditional statistical bound pending independent review.

Both experiments use full `PackModQ` images. Both rounded blocks come from a single ellipsoid draw, preserving the scaling of the first block. Translation by a fixed $cT_i$ preserves uniformity. Section 4.6 bounds finite sampling and §4.9 combines the losses.

The subtraction approach is informed by [Efficient Threshold ML-DSA, Appendix G, Lemma G.2](https://eprint.iacr.org/2026/013.pdf#page=29). Open Cryptology also provides [page 29 of the PDF](https://opencryptology.org/2026/013.pdf#page=29) and [searchable text](https://opencryptology.org/2026/013/text). [Hint-MLWE §3](https://eprint.iacr.org/2023/623.pdf#page=11) and [Threshold Raccoon](https://eprint.iacr.org/2024/184) provide comparisons for auxiliary leakage and protocol organization. Applying any of them requires a distribution and interface reduction. Residual min-entropy alone gives no such reduction.

### 4.6 Finite draws for the simulated slots

This construction bounds only the additional cost of drawing J's branch and rounded vectors. It is a proof algorithm with a large running time. Preserve §2's independent trial counts and errors separately, for example by running the public G-01 trials on independent coins and discarding their indices. Count every start for this work. Keep all internal sampler times private.

1. Take $a_0=2^{-320}$. Round the rational p down to a multiple of $a_0$ and use 320 uniform bits. For either radius draw $d+2$ normal coordinates. Per trial use 326 bits for a uniform cell of width $a_0$ in $[-32,32)$ with midpoint x. Accept with the 320-bit downward quantization of $\exp(-x^2/2)$ approximated by the first 4096 Taylor terms in exact rational arithmetic, clipped to the unit interval.
2. The Taylor remainder is at most $512^{4096}/4096!<a_0$. The density kernel has derivative of magnitude at most 1. Thus each trial differs in acceptance probability from the exact cell average by at most $3a_0$. Exact mean acceptance is above $1/64$ by integrating on $[-1,1]$. Normalizing the two submeasures costs at most $192a_0$ in total variation by the triangle inequality. Actual acceptance exceeds $1/128$. Stop after 65536 trials per coordinate, charging failure at most $\exp(-512)<2^{-700}$.
3. Couple to the cells of the exact truncated normals and project the midpoint vector as in [G-01 §3](audit/G01_SAMPLER.md), directly to radius r or $r'$. Determine each rounded integer by signed comparisons and squaring, with exact ties rounded up. Outside tails and norm below 1, displacement is at most $E_0=2^{28}a_0$ since $\sqrt{d+2}<64$ and $\nu r'<2^{22}$. For either ellipsoid the covering ratio is below 2 since $d\sqrt d/r<\ln 2$. Only the rounding faces matter because J already chose its branch.

Using §2's tail and norm arguments, the extra event error for these draws over one path is

$$
 \epsilon_{\rm draw}\le M\left[a_0+(d+2)(192a_0+2^{-700}+2^{-730})
 +2^{-650}+4d E_0\right]<2^{-234}.
$$

Charge this once within $\epsilon_{\rm impl}$ in the additive route, or replace $J(E)$ by its finite counterpart plus $\epsilon_{\rm draw}$ before multiplying by $g^M$. This bounds at most $M(d+2)2^{16}$ kernel evaluations. The full reduction still needs resource accounting for the remaining protocol and oracle work.

### 4.7 Average cap cost for a random challenge

**Scope.** Refine only the cap part of §4.5. Keep the worst-case table in §4.4. The per-share proof assumes the exact spectral bound of [specification §3.3](PROTOCOL_SPEC.md) and the coefficient bounds of the profile. A numerical guarantee for [FFT screening](../internal/ring/fft.go) is a separate premise. The auxiliary energy condition (E) below is not an extra production check.

#### 4.7.1 One fixed share and a reference challenge

Take $n=256$, $w=\tau$, $b=B_{\max}$ and a fixed share $s=(s_1,s_2)$. Start with a uniform w-subset of positions and independent uniform signs. For one fresh ideal XOF stream, [SampleInBall](../internal/fips204/sample.go) consumes an independent 8-byte sign header, with $w\le64$. Rejection gives a uniform index in $[0,i]$ at each insertion. Moving the old entry to i and inserting the new sign is partial Fisher–Yates. Each final signed support has $w!$ histories, one per ordering of the inserted entries. The actual finite seed table is handled in §4.7.3.

Let $L_s x=(xs_1/\nu,xs_2)$ use real negacyclic products. The spectral premise bounds the operator on **all** real x by Parseval. The columns are signed shifts with the same squared length $S=\|s\|_\nu^2$. Define

$$
 H=I-\frac{w}{b^2}L_s^\top L_s,\quad 0\preceq H\preceq I,\quad
 H_{ii}=\delta_s=1-wS/b^2,\qquad
 Z=c^\top Hc=w(1-\|cs\|_\nu^2/b^2).
$$

Set $S_* = n\eta_{\rm share}^2(k+\ell/\nu^2)$ or use a smaller certified ceiling. Choose $\delta=\lfloor n(1-w S_*/b^2)\rfloor/n$. In the table $1/3\le\delta\le\delta_s$. Then $H_0=(\delta/\delta_s)H$ is a positive contraction with diagonal δ and $Z_0=c^\top H_0c\le Z$. For $x\in[0,b]$ put $z_x=w(1-x^2/b^2)$. A tail bound for any $\lambda_c>0$ is

$$
 \Pr[\|cs\|_\nu\ge x]\le
 \min\left(1,\frac{\sigma^2}{\sigma^2+(w\delta-z_x)_+^2},
 e^{\lambda_c z_x} B_c\right),\qquad
 \sigma^2=\frac{2w(w-1)\delta(1-\delta)}{n-1}.
$$

Indeed $\mathbb E Z_0=w\delta$. In the variance only matching off-diagonal pairs survive the signs. Each ordered pair is selected with probability $w(w-1)/(n(n-1))$ and $\sum_{i\ne j}(H_0)_{ij}^2\le n\delta(1-\delta)$ by $H_0^2\preceq H_0$. This gives the stated variance bound and the one-sided Chebyshev term. The exponential term follows by Markov from the following bound on $\mathbb E\exp(-\lambda_c Z)$.

**Laplace bound.** Draw independent ternary coordinates with masses $(u/2,1-u,u/2)$ for $0<u<1/2$. Conditioning their weight on w gives exactly the reference law. For the nonnegative exponential of the quadratic form with $H_0$, keeping only weight w costs at most the reciprocal of its binomial probability. By the Gaussian characteristic function, the unconditioned expectation is $\mathbb E\prod_i f(G_i)$ where

$$
 G\sim N(0,H_0/\delta),\qquad f(g)=1-u+u\cos(\sqrt{2\lambda_c\delta}\,g).
$$

The marginals are standard normal, the covariance is at most $I/\delta$ and f is positive. Apply [Chen, Dafnis and Paouris, Theorem 1(i)](https://arxiv.org/pdf/1306.2410#page=1) with $p_i=1/\delta$, so $T=\mathrm{Cov}(G)\preceq\mathrm{diag}(p_i T_{ii})=I/\delta$. For $M_j=\mathbb E[f(G_1)^j]$ and $a=\lfloor1/\delta\rfloor$, Hölder interpolation gives

$$
 \mathbb E\prod_i f(G_i)\le M_{1/\delta}^{n\delta}
 \le M_a^{n((a+1)\delta-1)}M_{a+1}^{n(1-a\delta)},\qquad
 B_c=\frac{M_a^{n((a+1)\delta-1)}M_{a+1}^{n(1-a\delta)}}
 {\binom nw u^w(1-u)^{n-w}}.
$$

Omit zero powers. Both exponents are nonnegative integers. For $C=\exp(-\lambda_c\delta)$ the first three cosine moments are $C,(1+C^4)/2,(3C+C^9)/4$. Expand the powers of f using these moments. Thus $\mathbb E e^{-\lambda_c Z}\le\mathbb E e^{-\lambda_c Z_0}\le B_c$. The ternary proposal is only a proof device.

#### 4.7.2 Integrate the cap using an exponential envelope

One threshold such as $0.85b$ can give a loose split. Use the whole Laplace bound instead. Set $m=d/2$, $y=1-z/w$, $a_0=b^2/(4r^2)$ and $h_0=(r'^2-r^2)/b^2>1$. For $z=Z$ the squared cap threshold of §4.4 is $1-F(z)$ with

$$
 F(z)=1-a_0(h_0-y)^2/y,\qquad t_b=(r'^2-r^2-b^2)/(2rb),\quad
 K_0=\frac{4^m}{3\binom d m(d+1)t_b}.
$$

For $y=0$ or $F(z)\le0$ the cap is empty up to a null set. Otherwise $e_{cs}\le K_0 F(z)^m$ since its threshold is at least $t_b$. The term $-a_0 h_0^2/y$ makes F concave, so $\log F$ is concave on its positive interval. Take its tangent at $z_*=w/7$, with $y_*=6/7$ and

$$
 \lambda_c=-m F'(z_*)/F(z_*)=
 \frac{ma_0(h_0^2/y_*^2-1)}{w F(z_*)}>0,\qquad
 \mathbb E_{\rm ref} e_{cs}\le K_0 F(z_*)^m e^{\lambda_c z_*} B_c.
$$

Use $u=0.30$ for $\delta<1/2$ and $0.37$ otherwise. These are fixed witness choices. No substitution of an RMS norm into a nonlinear cap function is needed.

#### 4.7.3 Shared oracle and adaptive delivery

Reserve the 32- and 48-byte input tables of the classical SHAKE256 ROM conceptually. These inputs are never programmed in §4.2. Existing queries, repeated seeds and the two 65 profiles all use the same streams. For each fixed profile the entries over distinct seeds are independent reference challenges before conditioning on any view.

For a fixed eligible share, apply the bounded-variable Hoeffding inequality to $e_{cs}/\bar e$ and each distinct tail indicator over this table. Here $\bar e=K_0 F(0)^m$ is the §4.4 worst case. For each test in $[0,1]$, the chance its table mean exceeds its reference mean by $\xi_c=2^{-110}$ is at most $\exp(-2\cdot2^{256}\xi_c^2)$. There are at most $4\cdot5^{2816}(3^{256}+2)$ tests across the four rows, every eligible share and all thresholds, since there are at most $3^{256}$ challenge values. A union bound costs $\beta_{\rm tab}<2^{-512}$. This argument uses no independence between profiles.

On a good table the tail bound gains at most $\xi_c$, truncated at one, and the mean cap for a fresh uniform seed is at most

$$
 e_*=\min\{\bar e,\ K_0 F(z_*)^m e^{\lambda_c z_*}B_c+\xi_c\bar e\}.
$$

**Charge at group creation.** In §4.5 replace the earliest j openings first. Just before the next replacement, its reached prefix has J's law. Consequently the sum of the cap penalties is at most p times the expectation under J of the sum of $e_{cs_i}$ over actual honest openings. A later opening may have been selected using an earlier frame correlated with c. At each group-slot's first opening, before its private seed is sampled, charge all h possible honest contributors, whether they open or not. The charges are nonnegative. There are at most M group-slots since each has at least one distinct honest opening. This yields the following single-path additive replacement, with $h\le3$, $M=hL$.

$$
 I'(E)\le J(E)+Mp\Delta+C_{\rm cap}+\epsilon_{\rm impl},\qquad
 C_{\rm cap}=\min\{Mp\bar e,\ hMp(e_*+\beta_{\rm tab}\bar e)\}.
$$

Use the same ideal J prefix until the finite-draw transfer. On exceptional tables use the pointwise bound for the cap only. The table failure is already included above for the unconditioned experiment. For setup conditioned on success of probability $s_0$, replace $\beta_{\rm tab}$ by at most $\min(1,2^{-512}/s_0)$. No mean bound is asserted after conditioning on a later opening or successful programming. The same charge bounds the centered cap contribution in §4.5's weighted difference, with the geometric factors retained if that recurrence is used. The pointwise multiplier g still uses $\bar e$. Do not replace it with a mean.

#### 4.7.4 Results and the scope of the energy condition

[Exact replay](../scripts/audit/average_cap.py) takes $h=3$. The third column rounds $\Pr[\|cs\|_\nu\ge0.85b]$ **up in thousandths**. The last four columns give $\lfloor-\log_2(\text{upper bound})\rfloor$ for the 0.95b tail, the mean cap, total cap cost and previous total cost. Tails and means refer to good tables. Costs include the exceptional-table charge.

| Profile | $256\delta$ | 0.85b (‰) | 0.95b | $e_*$ | $C_{\rm cap}$ | §4.4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| MLDSA44 | 104 | 101 | 36 | 231 | 190 | 135 |
| MLDSA65Default | 90 | 243 | 29 | 221 | 181 | 134 |
| MLDSA65Default (E) | 128 | 1 | 55 | 247 | 206 | 134 |
| MLDSA65ExportCompat | 135 | 1 | 59 | 253 | 213 | 137 |

**(E) for Default.** Write $U_i=\|s_i\|_2^2$. For every honest share require $S=U_1/\nu^2+U_2\le b^2/(2w)=238050/49$. This permits the common choice $\delta=1/2$ in §4.7.1. The exact integer test is

$$
 2w(U_1+\nu^2 U_2)\le\nu^2 b^2
 \quad\Longleftrightarrow\quad U_1+36U_2\le\left\lfloor36\cdot690^2/98\right\rfloor=174893.
$$

**KS2.** The Default [key suite](../suite.go) binds `fft-negacyclic-energy-v1`. Both [root](../dkg.go) and [child](../derive.go) accept the first candidate passing the FFT screen and (E). [Recovery, decoding and use](../keyshare.go) enforce (E) without a new FFT search. The 206-bit cap row therefore needs no share-query budget or energy exception. A local check establishes only the local share's energy. Spectral compliance, the honest-generation or authenticated-history premise and the oracle conditions remain separate. In the second inequality the public shares still follow a law conditioned by both screens.

**KS1.** Preserve the original derivation, acceptance and encoding. Use the 181-bit row unless (E) has been independently verified for every relevant honest share. The [regression](../energy_test.go) exhibits a share that passes the FFT alone and fails (E). Check children separately. Never apply (E) to an aggregate recovery key. For eligible 44 and ExportCompat shares the respective cap bounds remain 190 and 213 bits. These are additive proof costs.

### 4.8 Conditional statistical lemma for A-R2 (pending independent review)

The [derivation and six-case replay](audit/A_R2_STATISTICAL.md) use the full rounded ellipsoid. Group output frequencies by their NTT root support. Up to 48 roots, periodization controls the joint collision excess over uniform. For larger supports use a Gaussian upper envelope on lattice cosets. The proposed conclusion for each radius and independent uniform ring entries of A is $\mathbb E_A[q^{kn}\mathrm{CP}(W_R\mid A)-1]\le2^{-4000}$, where CP is the collision probability of two independent outputs at fixed A.

Under the independent unprogrammed classical matrix oracle model of §4.3, a union over every seed, profile and radius costs $\delta_{\rm img}<2^{-1693}$. Compare pointwise on good tables. Suppose the [A-R2 §2](audit/A_R2.md) ideal source is fresh and independent, later interaction uses it only via W, and any setup event conditioned on has probability $s_0>0$. Then

$$
 \Delta\le\alpha_{r'}+\alpha_r,\qquad
 \alpha_R\le 2^{-1025}+\min(1,\delta_{\rm img}/s_0).
$$

For the unconditioned experiment take $s_0=1$, giving $Mp\Delta<2^{-981}$ per path. The advantages already include the bad-table cost. Retain §4.3 programming, §4.6 finite simulation and §4.7 cap losses separately. This argument does not bound the multiplicative route's $\epsilon_R$ or cover arbitrary fixed matrices or concrete SHAKE outside the model.

### 4.9 First inequality · additive route provisionally closed pending independent review

Under §§4.2–4.8, combine the $I\to I'$ hop with the chronological replacements and one finite-draw transfer to J. For one path take

$$
 \begin{aligned}
 I(E)&\le J(E)+\epsilon_{\rm oracle}+\epsilon_{\rm transcript},\\
 \epsilon_{\rm oracle}&=\epsilon_{\rm bind}+\delta_A+M Q_X 2^{-512},\\
 \epsilon_{\rm transcript}&=Mp(\alpha_{r'}+\alpha_r)+C_{\rm cap}+\epsilon_{\rm impl}.
 \end{aligned}
$$

Here $\epsilon_{\rm impl}$ includes §4.6's finite-draw error once. Section 4.8 bounds the **weighted** image contribution by $2^{-981}$ in the unconditioned matrix ROM. Apply any setup conditioning separately to the bad-table terms of §§4.3, 4.7 and 4.8. Delayed commitments stay in §3. Query counts and path multiplicities remain parameters. The candidate requires neither the multiplicative route nor a cap-conditioned image assumption. Independent review must check the full schedule, model, constants and implementation correspondence.

**Primary open question for Phase A.** Establish the second inequality in §4.1 from J to MLWE and SelfTargetMSIS/MSIS. J uses public inputs for honest responses, but the opening and response are correlated. The marginal statistical comparison does not justify replacing W independently of its response. The joint setup view, resource losses and historical exposure remain open.
