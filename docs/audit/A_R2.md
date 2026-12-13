# A-R2 · One opening in the Phase A review

[简体中文](A_R2.zh-CN.md) · [G-02 §§4.2–4.8](../SECURITY_PROOF.md) · [Scope](../AUDIT_SCOPE.md) · [Checks](../../scripts/audit/test_a_r2.py)

**Decision requested.** Does the [proposed statistical lemma](A_R2_STATISTICAL.md) bound both advantages under the intended setup and signing view? Review this route first. Consider a computational assumption separately if the premises fail. R2-02 remains under review. The sole proposed use is the $\Delta$ term of the additive route in G-02 §4.5.

## 1. Distribution to review

Fix one enabled profile and one signing path. Let $R_q=\mathbb Z_q[X]/(X^{256}+1)$ with $q=8380417$, $n=256$, $d=n(\ell+k)$. Interpret the [expanded matrix](../../internal/fips204/sample.go) $A\in R_q^{k\times\ell}$ in coefficient form. The implementation stores it in NTT form as in [FIPS 204, Algorithm 32](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf#page=48). Keep the path's actual public seed, matrix, per-party $T_i$ and aggregate key together.

For each radius $R\in\{r',r\}$ sample **one** continuous point uniformly by volume and round it coordinatewise. The outer and inner comparisons are separate experiments.

$$
 \mathcal E_\nu(R)=\{(x,y)\in\mathbb R^{n\ell}\times\mathbb R^{nk}:
 \|x\|_2^2/\nu^2+\|y\|_2^2\le R^2\},\qquad
 (a,e)=\lfloor (x,y)+1/2\rfloor,\qquad W_R=Aa+e\pmod q.
$$

Pack consecutive blocks of n signed coefficients into ring elements. The MLWE-shaped sample uses a temporary vector a and an error vector e. They are independent of the long-term shares given the fixed inputs. Their **joint** mass at $z\in\mathbb Z^d$ is

$$
 \Pr[(a,e)=z]=
 \frac{\operatorname{vol}(\mathcal E_\nu(R)\cap(z+[-1/2,1/2)^d))}
      {\operatorname{vol}(\mathcal E_\nu(R))}.
$$

The two blocks remain dependent after rounding. For example, a first-block coordinate can round to $\nu R$ and a second-block coordinate can round to R, each with positive probability separately. Jointly their minimum squared weighted norm is $(R-1/(2\nu))^2+(R-1/2)^2>R^2$ for every radius below. An independent product model assigns mass to an impossible pair. The outer sample uses the ideal mask of game I, before any finite-precision correction. The inner sample uses the whole ball in G-02 §4.4 with no conditioning on acceptance or the missing cap.

### Profile inputs and accounting

| Profile | k | ℓ | ν | nℓ | nk | d | Outer r′ | Inner r | W bytes | ⌈3Lp⌉ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| MLDSA44 | 4 | 4 | 2 | 1024 | 1024 | 2048 | 305192 | 305000 | 4096 | 909055827169 |
| MLDSA65Default | 6 | 5 | 6 | 1280 | 1536 | 2816 | 480195 | 480000 | 6144 | 525483507614 |
| MLDSA65ExportCompat | 6 | 5 | 6 | 1280 | 1536 | 2816 | 470115 | 470000 | 6144 | 258785281412 |

Use the full [`PackModQ`](../../internal/fips204/pack.go) encoding. W bytes exclude the salt, batch, echo and framing. Uniform means uniform on $R_q^k$ with canonical encoding. Independent uniform bytes would admit invalid residues. The last column rounds up the maximum single-path multiplier with $p=(r/r')^d$, $L=K\,\mathrm{MaxBatches}\,Q_{\rm sign}$ and three honest parties. It is a count factor, with no security estimate assigned.

## 2. The comparison game

The isolated comparison $(A,W_R)$ versus $(A,U_q)$, with $U_q$ independently uniform on $R_q^k$, describes the algebraic inputs. A-R2 additionally binds the following environment. The statistical route preserves the joint view directly on good matrix tables. A computational reduction starting with a standalone sample must reconstruct the joint setup and continuation, with losses.

1. **Fix the experiment before the run.** Choose the profile, path, setup law, static corrupt set of size $t\le2$, scheduler, final test and target ordinal $1\le j\le M=(3-t)L$. Count distinct honest party-slot openings chronologically. Within a frame use slot order, with one fixed ordering for concurrent returns. An exact replay retains its ordinal. Include both key generations only under the separate historical premises of G-02 §3.
2. **Run the common prefix.** Use the actual setup and authorization interface of §§3–4.2, including the public per-party T, corrupt state, any allowed related-path view, one shared oracle and all earlier scheduling choices. Simulate the first $j-1$ openings by the ideal-law J of §§4.4–4.5. At the target use the group seed and c fixed by §4.2, before inserting this mask and before testing its programming conflicts. If j is never reached, both experiments output 0. No resampling until delivery.
3. **Insert exactly one image.** Privately draw $B=W_R$ in the image experiment or $B=U_q$ in the uniform experiment. Use fresh coins independent of the prefix. Insert the following value and cache a latent rejection in both experiments. The shift is fixed before B is drawn.

$$
 W=\begin{cases}
 B & R=r',\\
 B-cT_i\bmod q & R=r .
 \end{cases}
$$

4. **Run the same continuation.** Feed W through the usual salt commitment, echo, aggregate high bits and oracle programming rules. Execute the remaining genuine slots as in I′, preserving the same group challenges, retries, stopping rules, accounting and verification. Expose W only at its scheduled disclosure. Reveal the rejection only if the Round 3 response is delivered. Return the fixed test bit, in particular E of §3. A test may stop after any public prefix.

This forced branch evaluates $D_R$ of §4.5 on a chosen input. It does **not** draw from the true conditional rejection law. There is no Bernoulli factor in this experiment. The party observes only its protocol view. The game keeps the source pair, private group seed, choice of experiment and honest shares private. It never exposes B separately. The game runs the honest continuation internally. A reduction to a simpler problem would have to supply that capability.

## 3. Conditional implication for G-02

**A-R2 comparison target.** Fix a setup law and a specified class $\mathcal B$ of scheduler and test pairs $\mathcal D$. Write G for the games in §2. The two claims requiring justification are

$$
 \max_{1\le j\le M}\ \sup_{\mathcal D\in\mathcal B}
 \left|\Pr[G_{R,j}^{\rm image}(\mathcal D)=1]-
       \Pr[G_{R,j}^{\rm uniform}(\mathcal D)=1]\right|
 \le\alpha_R,\qquad R\in\{r',r\}.
$$

Use the same pair in both experiments and include the §3 forgery test of G-02 in the class. Take the absolute value **after** averaging over the complete setup, reached prefixes and continuations. A computational budget must bound time, memory, setup and related-path access, oracle queries, sessions and openings, including work to simulate genuine suffixes. Charge Round 1-only attempts separately. The [statistical route §6](A_R2_STATISTICAL.md) proposes resource-independent bounds under its matrix oracle and fresh-draw premises.

**Uniform intermediate experiment.** For each reached prefix, translating fresh $U_q$ by the fixed $-cT_i$ is a bijection. The continuation sees only W and the same latent flag. Therefore the two uniform experiments have identical output probabilities, even when later decisions depend on W. Let $o_j,v_j,u_j$ be these output-one probabilities for the outer image, shifted inner image and common uniform case. The triangle inequality gives

$$
 |o_j-v_j|\le |o_j-u_j|+|u_j-v_j|
 \le \alpha_{r'}+\alpha_r .
$$

The left side is the averaged gap in §4.5 for this replacement. Substitute the sum once for $\Delta$. With the applicable §4.7 cap charge the sufficient bound is

$$
 I'(E)\le J(E)+Mp(\alpha_{r'}+\alpha_r)+C_{\rm cap}+\epsilon_{\rm impl}.
$$

Here J on the right is the finite simulator after charging its approximation once in $\epsilon_{\rm impl}$. The factor p comes from subtraction of the accepted submeasure. Do not multiply by the rejection probability or charge a second factor M. Keep the §4.3 oracle hop, setup exceptions, finite-draw transfer and §3 exponent in their original positions. For an allocated image budget $b_{\rm img}$, reviewers should require $Mp(\alpha_{r'}+\alpha_r)\le b_{\rm img}$ for the stated resources. A-R2 gives no bound on the cap-conditioned law, the multiplicative route's $\epsilon_R$, or the reduction from J to the underlying forgery problem.

## 4. Phase A review record

| Question | Evidence to request | Status |
| --- | --- | --- |
| Does a statistical argument cover both radii? | Check the [joint CRT sum, dual spacing, rounded periodization and both subset bounds](A_R2_STATISTICAL.md). | Pending independent review |
| Does the joint public matrix and auxiliary view survive? | Check the all-seed union, setup conditioning, target independence and use of the source solely via W in later responses. | Open |
| Is the bound sufficient for this protocol? | Specify the resources, both advantages, any setup loss, and the single-path or multi-path allocation. | Open |

[Efficient Threshold ML-DSA, Appendix G, Lemma G.2](https://opencryptology.org/2026/013/text) motivates comparing two source laws. Its interface and distributions require a separate mapping. [G-03](G03_ESTIMATES.md) covers different inputs. No cost there is used as either advantage. The [regressions](../../scripts/audit/test_a_r2.py) check parameter transcription, a joint-support witness and the uniform translation argument in a toy experiment. They cannot establish hardness.

**Decision point.** Request a written disposition for each row. If the proof requires adopting a new critical assumption or changing the protocol, escalate this question to Phase A before investing in dependent final validation. This document records no external approval.
