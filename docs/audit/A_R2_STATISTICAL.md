# A-R2 · Statistical comparison of rounded openings

[简体中文](A_R2_STATISTICAL.zh-CN.md) · [Games](A_R2.md) · [G-02](../SECURITY_PROOF.md) · [Recompute](../../scripts/audit/a_r2_statistical.py) · [Tests](../../scripts/audit/test_a_r2_statistical.py)

**Reviewed internally, pending independent review.** [G-02 §4.9](../SECURITY_PROOF.md) uses this lemma on the additive route. Review the proof, matrix oracle model and application to the games. The numerical checks verify arithmetic only.

**Proposed lemma.** Take any of the six cases in [A-R2 §1](A_R2.md). Use a matrix A of independent uniform ring elements and an independent fresh ideal draw. Let $P_{A,R}$ be the law of $W_R=Aa+e$ for fixed A and let U be uniform on $R_q^k$. Write $\mathrm{CP}(P)=\sum_z P(z)^2$ and $\mathrm{SD}(P,Q)=\tfrac12\sum_z|P(z)-Q(z)|$. The proposed common bound is

$$
 X_R(A)=q^{kn}\mathrm{CP}(P_{A,R})-1,\qquad
 \mathbb E_A X_R(A)\le 2^{-4000},\qquad
 \mathrm{SD}((A,W_R),(A,U))
 =\mathbb E_A\mathrm{SD}(P_{A,R},U)\le\tfrac12\sqrt{\mathbb E_A X_R(A)}\le 2^{-2001}.
$$

The distance step uses Cauchy–Schwarz and Jensen. Section 6 handles adaptive seed selection with an additional oracle premise. The input is the entire rounded ellipsoid for each radius. Conditioning on actual rejection would change the distribution.

## 1. Gaussian diagnostic only

Set $n=256$, $q=8380417$, $d=n(\ell+k)=2m$ and $T=\operatorname{diag}(\nu I_{n\ell},I_{nk})$. The source before rounding is uniform on the image under T of the radius-R ball. For orientation replace it by a continuous Gaussian of covariance $\sigma^2T^2$ with $\sigma=R/\sqrt{d+2}$. The integer kernel $K_A$ of the full map has index $q^{kn}$ since the second block maps onto the output. The scaled dual $T K_A^*$ has covolume $D=\nu^{n\ell}/q^{kn}$.

Use one expected point per volume D to estimate the shortest length. Replace the sum of squared nonzero Gaussian Fourier coefficients by the density times the integral. With $V_d=\pi^m/m!$ this gives

$$
 \lambda_{\rm GH}=(D/V_d)^{1/d},\qquad
 H=D^{-1}\int_{\mathbb R^d}e^{-4\pi^2\sigma^2\|x\|^2}\,dx
   =D^{-1}(2\sqrt\pi\,\sigma)^{-d},\qquad
 b_{\rm proxy}=-\log_2(\sqrt H/2).
$$

| Profile | R | σ | λ GH | b proxy |
| --- | ---: | ---: | ---: | ---: |
| MLDSA44 | 305192 | 6740.56 | 0.005361 | 3631.2 |
| MLDSA44 | 305000 | 6736.32 | 0.005361 | 3630.3 |
| MLDSA65Default | 480195 | 9045.80 | 0.004860 | 5068.5 |
| MLDSA65Default | 480000 | 9042.13 | 0.004860 | 5067.7 |
| MLDSA65ExportCompat | 470115 | 8855.92 | 0.004860 | 5025.4 |
| MLDSA65ExportCompat | 470000 | 8853.75 | 0.004860 | 5024.9 |

This proxy ignores rounding, the hard boundary and dual structure. It estimates the scale of a distance bound. None of its values enter the proof.

## 2. Sum over joint CRT projections

Work in the evaluation basis at the n roots of $X^n+1$ over $\mathbb F_q$. For any nonempty subset S of j roots, let $\mu_S$ be the joint evaluations of all $\ell+k$ rounded polynomials on S. Define $X_S=q^{j(\ell+k)}\mathrm{CP}(\mu_S)-1$. We claim

$$
 \mathbb E_A X_R(A)\ \le\ \sum_{\varnothing\ne S}q^{-\ell |S|} X_S . \tag{1}
$$

For probability measures use the Fourier transform $\widehat P(b)=\mathbb E_{x\sim P}e^{2\pi i\langle b,x\rangle/q}$. Parseval expresses each X as the sum of squared moduli over nonzero frequencies. Group output frequencies $\beta$ by the exact support S of their nonzero k-vectors $\beta_i$. At each such root the input frequency is $(A_i^\top\beta_i,\beta_i)$. By CRT the first components are independent uniform $\ell$-vectors across S for fixed $\beta$. Therefore the expected contribution of this group is

$$
 q^{-\ell j}\sum_{\beta:\,\mathrm{supp}(\beta)=S}\ \sum_{\gamma\in\mathbb F_q^{\ell j}}
 |\widehat\mu_S(\gamma,\beta|_S)|^2\ \le\ q^{-\ell j}X_S .
$$

The enlargement keeps the zero pair excluded. The two masks in a collision agree on S with probability $\mathrm{CP}(\mu_S)$. No independence between projected mask coordinates is used. The [toy test](../../scripts/audit/test_a_r2_statistical.py) has uniform one-root marginals and positive joint deviation.

The cutoff at 48 gives a common dual spacing of $1/32$. Small subsets need the collision excess after subtracting the uniform term. For large subsets the weight $q^{-\ell j}$ allows a coarser maximum coset mass bound.

### Kernel and dual spacing

Let $L_S\subset\mathbb Z^n$ consist of coefficient vectors vanishing modulo q on S. Vandermonde surjectivity gives $\det L_S=q^j$. Write $D_j=q^{j/n}$. Then

$$
 \lambda_1(L_S)\ge D_j,\qquad \lambda_1(L_S^*)\ge D_j^{-1}. \tag{2}
$$

For nonzero $v\in L_S$, multiplication by v modulo $X^n+1$ has full rank over the rationals. Indeed $X^n+1$ is irreducible by Eisenstein at 2 after shifting X by 1. Its multiplication matrix has signed shifts of v as columns, all in $L_S$. Its absolute determinant is a positive multiple of $q^j$ and at most $\|v\|^n$ by Hadamard.

For $u\in L_S^*$, $qu$ is integral since $q\mathbb Z^n\subset L_S$. Modulo q it lies in the row span of the S evaluation map by orthogonality to its kernel. A row $(1,\zeta,\ldots,\zeta^{n-1})$ evaluated at another root $\xi$ gives a geometric sum, zero unless $\xi=\zeta^{-1}$. Thus $qu$ vanishes at the $n-j$ roots outside the inverse set. Apply the first bound there and divide by q, including the empty complement with lattice $\mathbb Z^n$.

## 3. Small subsets, 1 through 48 roots

Let $f$ be the normalized density of the real ellipsoid, $\Lambda=L_S^{\oplus(\ell+k)}$, $V=\det\Lambda=q^{j(\ell+k)}$. Periodize $g(x)=\sum_{\lambda\in\Lambda} f(x+\lambda)$. A fundamental region F consists of the unit half-open cubes centered at representatives of $\mathbb Z^d/\Lambda$. Integrating g on each cube gives its **rounded** coset probability. Cauchy–Schwarz on each volume-one cube and Parseval on the torus give

$$
 X_S=V\sum_c(\mu_S(c)-1/V)^2
 \le V\int_F|g-1/V|^2
 =\sum_{0\ne u\in\Lambda^*}|\widehat f(u)|^2 . \tag{3}
$$

Here the continuous transform uses $e^{-2\pi i\langle u,x\rangle}$, so the Fourier coefficients of g are $\widehat f(u)/V$. The periodization is bounded on F. Only the squared series is needed, with no pointwise inversion at the boundary.

Write $x=2\pi R\|Tu\|$. For a uniform unit-ball point Y the first-coordinate density is proportional to $(1-y^2)^{m-1/2}$ on $[-1,1]$. The beta integral gives $\mathbb E Y_1^{2a}=(2a)!\,m!/(4^a a!(m+a)!)$. Expand the characteristic function using symmetry and the [Bessel series](https://dlmf.nist.gov/10.2#E2). This yields

$$
 \widehat f(u)=m!(2/x)^m J_m(x),\qquad
 |J_m(x)|\le 10(m+1)x^{-1/2}\quad (x\ge4).
$$

For the inequality take the real part of $\pi^{-1}\int_0^\pi e^{im\theta}e^{-ix\sin\theta}\,d\theta$ using the [integer-order integral](https://dlmf.nist.gov/10.9#E2). Put $a=x^{-1/2}$. The middle interval around $\pi/2$ costs at most $2a$ before division by $\pi$. On each remaining interval $|\cos\theta|\ge\sin a\ge a/2$. Integrate the phase by parts using $(-ix\cos\theta)^{-1}$. Per interval the two endpoints cost at most $4/(xa)$ and the total variation of the reciprocal cosine costs at most $2/(xa)$ after scaling. The derivative of the amplitude costs at most $2\pi m/(xa)$ across both intervals. This implies the displayed bound.

Since $q^{48}<32^n$, (2) gives spacing at least $1/32$ for $\Lambda^*$. For integer $t\ge0$ the shell $[2^t/32,2^{t+1}/32)$ contains at most $(1+4\cdot2^t)^d\le(5\cdot2^t)^d$ points by packing disjoint balls of radius $1/64$. On it $x\ge6R\,2^t/32>4$. Using $m!\le m^m$ and summing $\sum_t 2^{-t}=2$ gives

$$
 X_S\le H_R=2[10(m+1)]^2\frac{32}{6R}
              \left(\frac{160m}{3R}\right)^d,\qquad
 \sum_{1\le |S|\le48} q^{-\ell|S|} X_S
 \le H_R\frac{n}{q^\ell-n}.
$$

The last step bounds $\binom nj$ by $n^j$ and extends the weights alone to infinity. In particular $1\le q^{j(\ell+k)}\mathrm{CP}(\mu_S)\le1+H_R$ holds for every such S. The extra decay matters. Using only $|J_m(x)|\le1$ would leave a constant bound per shell and this infinite sum would diverge.

## 4. Large subsets, 49 through 256 roots

Use a pointwise upper envelope for the true rounded law. Each integer cell has mass at most $m!/(\nu^{n\ell}\pi^m R^d)$. Every cell of positive mass has center z satisfying $\|T^{-1}z\|\le R+\sqrt d/2\le R+27$. Set $s=2^{14}$ and take widths $u_b=\nu s$ on the first $\ell$ blocks and s on the last k. With $\pi<22/7$, $\ln 2>69/100$ and $\pi>3$ we obtain

$$
 h_R=\left\lceil\frac{2200(R+27)^2}{483s^2}\right\rceil,\qquad
 C_R=\frac{2^{h_R}m!s^d}{3^m R^d},\qquad
 \Pr[(a,e)=z]\le C_R\prod_{b=1}^{\ell+k}u_b^{-n}e^{-\pi\|z_b\|^2/u_b^2}. \tag{4}
$$

Indeed the exponential product on the support is at least $2^{-h_R}$. Only the upper envelope factors across blocks.

For an n-dimensional lattice coset with spacing at least a, write $\rho_u$ for the sum of $e^{-\pi\|v\|^2/u^2}$ over its points. This sum equals the expected number in a ball of radius $u\sqrt{Y/\pi}$ for a mean-one exponential variable Y. Packing bounds the count within radius t by $(1+2t/a)^n$. The $L^n$ triangle inequality then gives

$$
 \rho_u^{1/n}\le1+\frac{2u}{a\sqrt\pi}((n/2)!)^{1/n}
 \le1+8u/a,
$$

since $128!<49^{128}$ and $\pi>31/10$. Apply this to $L_S+c$ using (2). Also apply [Gaussian Poisson summation](https://cseweb.ucsd.edu/classes/wi24/cse206A-a/LecGaussian.pdf#page=7), drop the phases by the triangle inequality and apply packing to the dual with width $1/u$. Thus

$$
 \frac{\rho_u(L_S+c)}{u^n}
 \le\min\left\{(1/u+8/D_j)^n,\ q^{-j}\rho_{1/u}(L_S^*)\right\}
 \le q^{-j}B_j(u)^n,\quad
 B_j(u)=\min\{8+d_j/u,1+8d_j/u\},\quad d_j=2^{\lceil23j/n\rceil}\ge D_j .
$$

Sum (4) over a product of cosets. Use $\mathrm{CP}(\mu_S)\le\max_c\mu_S(c)$ and drop the subtraction of 1 only in this range. Each $q^{-j}$ cancels one factor from $q^{j(\ell+k)}$. This gives

$$
 \sum_{49\le |S|\le n}q^{-\ell |S|}X_S
 \le C_R\sum_{j=49}^n \binom nj q^{-\ell j} B_j(\nu s)^{n\ell}B_j(s)^{nk}. \tag{5}
$$

## 5. Rational bounds

Each entry after R is $\lfloor-\log_2(\text{upper bound})\rfloor$. The small and large columns bound the two parts of (1). Sum before taking logarithms. The last column uses half the square root of the total.

| Profile | R | Small | Large | Mean X | Joint SD |
| --- | ---: | ---: | ---: | ---: | ---: |
| MLDSA44 | 305192 | 5156 | 4211 | 4211 | 2106 |
| MLDSA44 | 305000 | 5154 | 4211 | 4211 | 2106 |
| MLDSA65Default | 480195 | 7632 | 4757 | 4757 | 2379 |
| MLDSA65Default | 480000 | 7631 | 4760 | 4760 | 2381 |
| MLDSA65ExportCompat | 470115 | 7546 | 4834 | 4834 | 2418 |
| MLDSA65ExportCompat | 470000 | 7545 | 4835 | 4835 | 2418 |

Run from the repository root. The [script](../../scripts/audit/a_r2_statistical.py) reads Go parameters, verifies the field and roots, and groups (5) by $d_j$ using exact integers. Tests also redo one sum without grouping. The exponents measure bounds on these distributions alone.

```
python -B scripts/audit/a_r2_statistical.py
python -B -m unittest discover -s scripts/audit -p 'test_a_r2*.py'
```

## 6. From a uniform matrix to the two games

**Matrix model.** As in [G-02 §4.3](../SECURITY_PROOF.md), assume an independent unprogrammed classical SHAKE128 random oracle for [ExpandA](../../internal/fips204/sample.go). For each fixed 32-byte seed, distinct column and row suffixes and 23-bit rejection give uniform independent NTT coordinates, equivalent to uniform ring elements by invertibility. See [FIPS 204, Algorithms 30 and 32](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf#page=48). This is a model assumption about the streams.

Declare the whole matrix table bad if $X_R(A)>2^{-2048}$ for any seed, profile or radius. By Markov and a union bound, with no independence across seeds or profiles required,

$$
 \delta_{\rm img}=\Pr[\mathrm{bad}]\le 6\cdot2^{256}\cdot2^{2048}\cdot2^{-4000}<2^{-1693}.
$$

On a good table **every** such matrix has $\mathrm{SD}(P_{A,R},U)\le2^{-1025}$. This permits previous queries, adaptive selection, reuse and public auxiliary data. An average over A alone would not justify this step.

**Continuation.** Fix a good table and the common state just before the target draw in [A-R2 §2](A_R2.md), including the private state for analysis. The target ideal draw must still be fresh and independent. An unreached target contributes zero. For the inner game $-cT_i$ is fixed before the draw and translation preserves uniformity. Given this state, only the translated or untranslated W and the same forced rejection flag enter the continuation. Neither the source nor its coins can be used again. Thus the conditional output probability is a common function of W in $[0,1]$, even with adaptive scheduling, programming failures and prefix tests. Its expectation gap is bounded by the pointwise distance. No efficient reconstruction of the private state from a separate sample is needed.

**Accounting.** Average over the common prefix. If the experiment conditions on successful setup of probability $s_0>0$, the bad-table cost is at most $\min(1,\delta_{\rm img}/s_0)$. Take $s_0=1$ for the unconditioned game, including failures. A sufficient bound per comparison and its single-path consequence in that latter case are

$$
 \alpha_R\le 2^{-1025}+\min(1,\delta_{\rm img}/s_0),\qquad
 s_0=1\ \Longrightarrow\ \alpha_R<2^{-1024},\quad
 Mp(\alpha_{r'}+\alpha_r)<2^{-981},
 \qquad M\le3L<2^{42},\quad p=(r/r')^d\le1 .
$$

This conservative calculation includes the table cost in each advantage. Do not add it again. Keep the separate §4.3 programming cost and §4.7 cap cost. Sum over paths when required. The proof would avoid a new computational assumption for the additive image term **within these premises**. It gives no guarantee for arbitrary fixed A, concrete SHAKE streams outside the model, programmed matrix oracles, dependent target coins, cap-conditioned images, or the multiplicative rejection gap. The reduction from J and the full protocol claim remain open.
