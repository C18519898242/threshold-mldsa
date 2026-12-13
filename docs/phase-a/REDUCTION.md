# From J to the base problems · incomplete reduction

[简体中文](REDUCTION.zh-CN.md) · [Brief](../../PHASE_A.md) · [Review record](REVIEW.md) · [G-02 §§3–4.9](../SECURITY_PROOF.md)

**Primary Phase A question.** Can the following second inequality be justified for the actual joint setup? Only the conditional probability identity, the indicated distributional identities and the verifier algebra below are proposed as local steps. The transition to standard assumptions remains open.

$$
 \Pr_J[E]\ \stackrel{?}{\le}\ U_{\rm base}+\epsilon_{\rm setup}+\epsilon_{\rm other}.
$$

Use the finite J reached by §4.9. Its approximation error has already been charged. E means successful verification for a fresh, unauthorized input under the target key, including the mode and context. A request accepted for signing by any honest party is authorized even after an abort. External `mu` needs trusted binding. Do not assume that the input to the final challenge hash is fresh just because the message is fresh.

## 1. Which view must survive?

Start with one fixed fresh Mode A root, one target path, one profile and a fixed corrupt set $C$ of size $t\in\{0,1,2\}$. Set $h=3-t$. Work over $R_q=\mathbb Z_q[X]/(X^{256}+1)$, $q=8380417$. With the notation of [key generation](../../dkg.go),

$$
 T_i=A s_{1,i}+s_{2,i},\qquad T=\sum_{i=1}^3T_i=2^{13}t_1+t_0\pmod q,
 \quad {\rm pk}=\mathrm{Pack}(\rho,t_1).
$$

Supply $\rho,A$, all full $T_i$, the aggregate public key and hash, contexts, setup transcript, path metadata, visible counters, corrupt seeds and shares, the authorization ledger and consistent oracle answers. The adversary can recompute each corrupt $T_i$. A challenge containing only a compressed public key leaves this joint view unspecified.

**Useful simplification.** After setup J uses public $T_i$ for honest accepted responses, with $W_i=Az_1+z_2-cT_i$. It samples the rejection branch independently as in §4.5. Preserve the accepted pair, salt, repeated queries, aborts and common challenges. The A-R2 lemma concerns the forced rejection comparison. Replacing every W by independent uniform values would destroy the accepted relation.

## 2. Candidate setup hybrids

**S0 · Isolate setup.** Define an auxiliary game F with the same public and corrupt view and J continuation. In F, draw one unscreened independent coefficient pair for each honest party, using the profile's uniform law on $[-\eta_{\rm share},\eta_{\rm share}]$ for both blocks. Let S be their joint eligibility event, including the Default KS2 energy test. The idealized F needs a specified rule for all ancillary data, including counters.

If the J setup can be coupled to $F\mid S$ with whole-view cost $d_0$ and $\Pr_F[S]\ge p_S>0$, then

$$
 \Pr_J[E]\le d_0+\Pr_F[E\mid S]\le d_0+\Pr_F[E]/p_S .
$$

For independent identically distributed hidden trials in a fixed context, the first passing sample has the conditional law, independently of its successful trial index. Indeed the joint mass at index j starting at 1 and value in B is $(1-p)^{j-1}\Pr[X\in B\cap S_i]$, with $p=\Pr[S_i]$. This calculation alone omits counter exhaustion and the coupling to actual streams.

**Open S0.** Account for prior queries, reused root material, restarts, stream consistency, sampling counters and all visible setup choices. Draw corrupt parties according to the actual game and keep their shares consistent. Do not divide by a measured pass rate. A lower bound for the relevant joint event is required. G-03 measured the original spectral screen alone. Enforcing (E) removes an exception from the cap argument, while screening still changes the setup law here.

**S1 · Replace honest public columns one at a time.** In $F_j$, the first j honest $T_i$ in fixed order are uniform independent ring vectors, the remaining honest ones use unscreened draws, and corrupt values remain genuine. Recompute the aggregate, compression, public hash, commitments and all dependent transcript data each time. For the next position consider a decision-MLWE input $(A_*,b_*)$ with $A_*\in R_q^{k\times\ell}$ and $b_*$ either a genuine unscreened column or uniform. Use the **same** $A_*$ for the entire view.

| Profile | k × ℓ | η share | t = 0, 1, 2 → h |
| --- | --- | ---: | --- |
| MLDSA44 | 4 × 4 | 2 | 3, 2, 1 |
| MLDSA65Default | 6 × 5 | 2 | 3, 2, 1 |
| MLDSA65ExportCompat | 6 × 5 | 1 | 3, 2, 1 |

**Open S1.** A standard MLWE input need not supply a compatible public seed. Specify when $\rho$ is fixed, how a prescribed matrix is embedded into consistent SHAKE128 streams, and how to bound prior assignments and aborts. A-R2's unprogrammed-matrix lemma was used before this transition. It gives no simulation of a programmed expansion. Explain why the honest column needs no hidden witness in the setup transcript. Require an explicit loss $d_j$ for each imperfect embedding.

**S2 · Uniform aggregate.** With $h\ge1$, conditional on fixed A and genuine corrupt columns, independent uniform honest columns sum with the corrupt ones to a uniform T. Conversely, given uniform T independent of those values, sample $h-1$ honest columns independently and set the last by subtraction. This is a bijection on the honest tuple including the aggregate as one coordinate. This identity concerns columns alone. Every auxiliary value must still be generated consistently.

## 3. A local identity for the final verification event

Follow [VerifyMu](../../internal/fips204/verify.go), [rounding](../../internal/fips204/rounding.go) and [FIPS 204, Algorithms 8, 35, 36 and 40](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf#page=37). Use z for the public signature's $z_1$, $\tilde c$ for the seed, $c=\mathrm{SampleInBall}(\tilde c)$, and H for the hint vector. Let $a=2\gamma_2$, with $a\mid(q-1)$. All vector identities below are modulo q.

$$
 r=Az-c\,2^{13}t_1,\quad b=\mathrm{UseHint}(H,r),\quad
 u=a b,\quad d=\mathrm{center}_q(u-r),\quad e=d+c t_0.
$$

The product $ct_0$ uses integer negacyclic convolution. For each coordinate of r write $r=a b_0+r_0$ as in Decompose. With no hint the difference is $-r_0$. With a hint the change of high part is one step in the direction of the low part, using the negative step at zero. The high-part wrap adds at most one unit because $a\cdot((q-1)/a)=q-1$. Thus $\|d\|_\infty\le a+1$. Since $\|t_0\|_\infty\le4096$ and c has weight $\tau$ with unit signs,

$$
 [I_k\mid A\mid -T]\,(e,z,c)^\top=u,\qquad
 \|e\|_\infty\le 2\gamma_2+1+4096\tau,\qquad
 \|z\|_\infty\le\gamma_1-\beta-1 .
$$

| Profile | τ | γ₂ | max z | bound on e | seed bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| MLDSA44 | 39 | 95232 | 130993 | 350209 | 32 |
| MLDSA65Default / MLDSA65ExportCompat | 49 | 261888 | 524091 | 724481 | 48 |

The tuple is nonzero because $c\ne0$. The public verification predicate includes the following equation with canonical packing. Here $H_{256}$ denotes the SHAKE256 stream, not a 256-bit fixed digest.

$$
 \tilde c=\mathrm{prefix}_{|\tilde c|}\,
 H_{256}\!\left(\mu\parallel\mathrm{PackW1}(b)\right).
$$

**Open S3.** If $(A,-T)$ is uniform, its dimensions match a matrix with k rows and $\ell+1$ columns over the ring. But the hash sees packed b, not the raw vector u. On the allowed highs, $u=a b$ is injective. Specify the oracle on this image and on its complement, the two-stage seed-to-challenge map, and consistency with all other SHAKE256 inputs. Handle prior queries, signing-programmed points, repeated seeds, context or digest collisions and the final verification query. Show that the target game supplies the required challenge interface with explicit loss. The displayed relation alone does not give this reduction.

For comparison see [Dilithium round 3 specification](https://pq-crystals.org/dilithium/data/dilithium-specification-round3.pdf#page=24) and [Barbosa et al., 2023/246](https://opencryptology.org/2023/246). Check the precise game and proof version. Explain whether a separate MSIS branch is needed for this fresh-message event. If used, state the nonzero condition, norm, success probability and query loss. Do not silently import a strong-unforgeability case.

## 4. Accounting requested from reviewers

If S0–S3 hold, one possible single-target structure would be

$$
 \Pr_J[E]\ \stackrel{?}{\le}\ d_0+
 \frac{\displaystyle\sum_{j=1}^{h}(\mathrm{Adv}^{\rm MLWE}_j+d_j)
       +U_{\rm target}+d_{\rm oracle}}{p_S}.
$$

Here $U_{\rm target}$ is the unresolved cost of the target relation, including any justified MSIS branch. $d_{\rm oracle}$ covers only new target-game losses. Each advantage requires a specified time, memory, queries and simulation overhead. The screening denominator multiplies the entire numerator. It cannot simply be omitted when allocating terms to §3. Keep the earlier §4.9 charges out of this sum.

Please mark each transition **accepted**, **requires a bound**, **requires a new assumption**, or **invalid**. State the smallest repair and any scope restriction. Extend beyond the fresh fixed target only with separate costs for key or path selection, correlations, historical openings and older sampling laws. No numerical base advantage is claimed.
