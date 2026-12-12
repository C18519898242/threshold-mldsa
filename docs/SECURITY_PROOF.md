# G-02 · Layered security reduction and finite-precision budget

[简体中文](SECURITY_PROOF.zh-CN.md) · [Specification §§2.1 and 7.3](PROTOCOL_SPEC.md) · [G-01 design](audit/G01_SAMPLER.md) · [Recompute the budget](../scripts/audit/phase_a_budget.py)

**Phase A draft · baseline `29ad851`.** This document gives conditional composition results and acceptance criteria. Current `sign.go` uses floating-point masks and charges in Round 3, so the opening bound below does not apply to it. The full threshold EUF-CMA reduction remains open.

## 1. Allocate the total loss first

A single-key experiment fixes one `(KeyContext, pathBytes)`. Each honest party opens at most $L=K\cdot\mathrm{MaxBatches}\cdot Q_{\rm sign}$ distinct slots with $K$ equal to `ParallelSlots`. Replacing the samplers of $h=3-t$ honest parties takes at most $M=hL$ share-slot replacements. Their sets of openings may differ. Sum over their ledgers. Multiple keys or paths require $\sum_i h_iL_i$ and a new allocation.

| Profile | K | MaxBatches | Qsign | L per party | ⌈log₂(3L)⌉ |
| --- | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 32 | 32 | 2³⁰ | 1,099,511,627,776 | 42 |
| `MLDSA65Default` | 16 | 32 | 2³⁰ | 549,755,813,888 | 41 |
| `MLDSA65ExportCompat` | 10 | 16 | 2³⁰ | 171,798,691,840 | 39 |

**Proposed criterion.** Allocate $B=2^{-140}$ bits of total log divergence to replacing fixed-point sampling with ideal real sampling in the same protocol. This is below each §3.3 local ideal rejection diagnostic. Those diagnostics have different observables and distributions and cannot simply be added to B. Choose $\alpha=1024$ so that for reference event exponents $\lambda\le256$ the power penalty is $\lambda/\alpha\le0.25$ bits. The upper endpoint 256 describes the sensitivity calculation only. B, the order and the separate additive alternative all need review.

Use $M<2^{42}$ for all three profiles. One honest party's slot has a sufficient cap $d_*=2^{-182}$ bits, equivalently $R_\alpha\le2^{d_*}$. A full batch kernel for one honest party must satisfy $D_\alpha^{\rm bits}\le Kd_*$. All messages in the batch share that allowance. All coefficients in one slot share the slot allowance.

## 2. Distribution contract with G-01 and composition

P is the proposed fixed-point protocol. Q uses ideal real Drop-2 with the same keys, sessions and adversarial strategy. First move to delayed sampling of unopened commitments in the classical ROM, charging failures in §4. Fix public inputs, valid keys and the adversary's random tape. Compare the next observable interaction kernel at each history H of positive P probability. Require $P_H\ll Q_H$ step by step. A P-visible event with zero Q mass immediately fails finite-order certification.

The joint observation includes openings, salts, rejected `w`, adaptive peer inputs, challenges, flags, integer responses on acceptance, timeouts and early stops. The history includes the commitment prefix. A bound for independent challenges cannot be applied directly after deriving challenges from `w`. When the adversary sees the batch before responding, prove a whole-batch bound or condition each slot on all admissible continuation strategies. Retain sufficient common information about any state needed later. Continuous residuals and discrete registers live on incompatible internal supports.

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
\le 3\cdot2^{40}2^{-182}<2^{-140}.
$$

The last expression uses slot-equivalent charges. This allows adaptive retries without independence of queries. See conditional multiplicativity in [Bai et al., Journal of Cryptology 2018](https://doi.org/10.1007/s00145-017-9265-9), numbered in the [six-author full text, Lemma 2.9, p. 8](https://opencryptology.org/2015/483/versions/20190225T170753Z.pdf#page=8). See also the logarithmic formulation in [Mironov, Proposition 1](https://arxiv.org/pdf/1702.07476#page=4).

## 3. Event and order of reductions

Fix a static corruption set with $t\le2$. The adversary schedules, selects messages, retries and aborts. The event is a valid forgery on a fresh unauthorized message under the target key. Record the mode, context and message in the actual verification domain. External `mu` requires trusted binding. Count authorized requests in the freshness set once accepted by an honest signer, even when it sent its response but never received a signature. This excludes the stronger property concerning authorized but aborted requests. The ledger counts openings separately.

For forgery event E apply Hölder's inequality to the finite-precision transition. Let $U_{\rm ideal}$ bound the event probability in the same protocol with ideal sampling.

$$
\Pr_{\rm real}[E]\le \epsilon_{\rm pre}
+2^{(1-1/\alpha)B}
\min(1,U_{\rm ideal})^{1-1/\alpha},\quad
U_{\rm ideal}=U_{\rm base}+\epsilon_{\rm setup}+\epsilon_{\rm transcript}
+\epsilon_{\rm oracle}+\epsilon_{\rm other}.
$$

$\epsilon_{\rm pre}$ includes failures of the commitment rewrite and random-source replacement before this transition. For $U_{\rm ideal}\le2^{-\lambda}$ the exponent loss excluding external additive terms is at most $\lambda/\alpha+(1-1/\alpha)B$. B is a divergence budget. The separate coupling proposal in [G-01 §4](audit/G01_SAMPLER.md) gives a candidate $\epsilon_{\rm pre}+U_{\rm ideal}+2^{-272}$ subject to independent review. Use one transfer argument at a time.

## 4. Obligations and gaps by layer

| Layer | Evidence and failure conditions |
| --- | --- |
| Setup and derivation | Assume semi-honest Mode A key establishment, valid `KeyShare` objects and trusted norm and spectral compliance. Commit-reveal, `EchoSeedComHash` and `EchoTComHash` supply no zero-knowledge range proof. $\epsilon_{\rm setup}$ covers screening, exhaustion, related derivations, public per-party T and corrupt views. Malicious DKG is out of scope. |
| Round 1 | Each slot uses an independent hidden 32-byte salt. In the classical ROM first return a uniform 64-byte commitment, then program the full context, slot, party, salt and `w` at opening. Count all honest commitments n and relevant queries q. In the independent delayed experiment pre-hits and salt reuse have union bound $nq/2^{256}+n(n-1)/2^{257}$ with secret fresh salts. If output uniqueness is required add $(q+n)(q+n-1)/2^{513}$. Check programming consistency, concurrency, errors and timing. L does not cap Round 1-only attempts. QROM requires separate analysis. |
| Round 2 | [G-04 and G-05](audit/STAGE1_BATCH3.md) require durable S, unique B and only then `w`. No refunds. Count exact retransmission once. Reject stale generations and replay across restarts. Local validation before charging emits no secret response. Use fresh `crypto/rand` entropy per batch even on same-session restarts. Verify host serialization, fencing and rollback protection. |
| Round 3 and selection | $\epsilon_{\rm transcript}$ must cover all openings without responses, R2-02 rejections and accepted but unselected `w` and responses. Separate rejected-commitment indistinguishability from posterior share Hint-MLWE. Cover no-echo forks, R3-02 deterministic full scan, `IdentifiableAbortError`, exhaustion and successful signatures despite cleanup failure. Slot attribution does not guarantee availability. |
| Forgery and oracles | $U_{\rm base}$ requires explicit MLWE, SelfTargetMSIS / MSIS instances, advantages, running times and query losses. $\epsilon_{\rm oracle}$ must cover challenge programming, query collisions and freshness. [G-03](audit/G03_ESTIMATES.md) gives work estimates only. Review shared matrices and multiple targets separately. Classical ROM first, QROM remains open. |
| Upgrades | $\epsilon_{\rm other}$ includes multi-user selection, legacy `drop2-f64-v1` and historical uncharged Round 2 openings. G-07 retains ledgers and separates `SignSuiteID` and `sign-ctx/v5`. Without reliable history, restrict the claim to fresh DKG keys. |

**Phase A decisions.** Review freshness, per-path limits and α. Choose a per-output certificate or explicitly accept an alternative coupling proof. G-01 still needs a conditional moment bound from the actual algorithm. Ideal transcript simulation, concrete reductions and historical losses are open. Unknown terms cannot be set to zero.
