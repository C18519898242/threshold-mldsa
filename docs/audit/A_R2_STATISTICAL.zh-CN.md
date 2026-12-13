# A-R2 · 舍入后开启值的统计比较

[English](A_R2_STATISTICAL.md) · [比较实验](A_R2.zh-CN.md) · [G-02](../SECURITY_PROOF.zh-CN.md) · [复算](../../scripts/audit/a_r2_statistical.py) · [测试](../../scripts/audit/test_a_r2_statistical.py)

**项目复核通过，待独立复核。** [G-02 §4.9](../SECURITY_PROOF.zh-CN.md) 在加法路线中使用下述统计引理。请复核其推导、矩阵预言机模型和实验衔接。数值检查只验证算术。

**候选引理。** 取 [A-R2 §1](A_R2.zh-CN.md) 的任一组参数。矩阵 A 的各环元素独立均匀，理想掩码独立新鲜抽取。记固定 A 下 $W_R=Aa+e$ 的分布为 $P_{A,R}$，$R_q^k$ 上的均匀分布为 U。令 $\mathrm{CP}(P)=\sum_z P(z)^2$，$\mathrm{SD}(P,Q)=\tfrac12\sum_z|P(z)-Q(z)|$。六组参数共同满足的候选界为

$$
 X_R(A)=q^{kn}\mathrm{CP}(P_{A,R})-1,\qquad
 \mathbb E_A X_R(A)\le 2^{-4000},\qquad
 \mathrm{SD}((A,W_R),(A,U))
 =\mathbb E_A\mathrm{SD}(P_{A,R},U)\le\tfrac12\sqrt{\mathbb E_A X_R(A)}\le 2^{-2001}.
$$

距离界使用 Cauchy–Schwarz 和 Jensen 不等式。第 6 节在附加预言机前提下处理自适应选种。每个半径的输入均来自整个椭球的舍入分布。按真实拒绝事件条件化会改变分布。

## 1. Gaussian 启发式诊断

令 $n=256$、$q=8380417$、$d=n(\ell+k)=2m$、$T=\operatorname{diag}(\nu I_{n\ell},I_{nk})$。舍入前的源分布是半径 R 的球经 T 变换后的均匀体积分布。仅为估算，替换为协方差 $\sigma^2T^2$ 的连续高斯，其中 $\sigma=R/\sqrt{d+2}$。第二块满射到输出，因此完整映射的整数核格 $K_A$ 的指数为 $q^{kn}$。缩放对偶格 $T K_A^*$ 的余体积为 $D=\nu^{n\ell}/q^{kn}$。

用体积 D 内期望有一个点来估计最短长度。将高斯非零 Fourier 系数的平方和估成点密度乘积分。令 $V_d=\pi^m/m!$，得到

$$
 \lambda_{\rm GH}=(D/V_d)^{1/d},\qquad
 H=D^{-1}\int_{\mathbb R^d}e^{-4\pi^2\sigma^2\|x\|^2}\,dx
   =D^{-1}(2\sqrt\pi\,\sigma)^{-d},\qquad
 b_{\rm proxy}=-\log_2(\sqrt H/2).
$$

| 配置 | R | σ | λ GH | b 估算 |
| --- | ---: | ---: | ---: | ---: |
| MLDSA44 | 305192 | 6740.56 | 0.005361 | 3631.2 |
| MLDSA44 | 305000 | 6736.32 | 0.005361 | 3630.3 |
| MLDSA65Default | 480195 | 9045.80 | 0.004860 | 5068.5 |
| MLDSA65Default | 480000 | 9042.13 | 0.004860 | 5067.7 |
| MLDSA65ExportCompat | 470115 | 8855.92 | 0.004860 | 5025.4 |
| MLDSA65ExportCompat | 470000 | 8853.75 | 0.004860 | 5024.9 |

此估算忽略舍入、硬边界和对偶格结构，只提示距离上界的量级。证明不使用表中数值。

## 2. 对 CRT 联合投影求和

在 $\mathbb F_q$ 上用 $X^n+1$ 的 n 个根的求值坐标。对任意包含 j 个根的非空子集 S，记全部 $\ell+k$ 个舍入多项式在 S 上的联合求值分布为 $\mu_S$。定义 $X_S=q^{j(\ell+k)}\mathrm{CP}(\mu_S)-1$。则有

$$
 \mathbb E_A X_R(A)\ \le\ \sum_{\varnothing\ne S}q^{-\ell |S|} X_S . \tag{1}
$$

概率分布的 Fourier 变换取 $\widehat P(b)=\mathbb E_{x\sim P}e^{2\pi i\langle b,x\rangle/q}$。由 Parseval 恒等式，各 X 等于非零频率上变换模方之和。将输出频率 $\beta$ 按其非零 k 维向量 $\beta_i$ 的精确支撑集 S 分组。每个这样的根上的输入频率为 $(A_i^\top\beta_i,\beta_i)$。固定 $\beta$ 后，由 CRT 可知第一部分在 S 上是相互独立的均匀 $\ell$ 维向量。因此该组的期望贡献为

$$
 q^{-\ell j}\sum_{\beta:\,\mathrm{supp}(\beta)=S}\ \sum_{\gamma\in\mathbb F_q^{\ell j}}
 |\widehat\mu_S(\gamma,\beta|_S)|^2\ \le\ q^{-\ell j}X_S .
$$

扩大求和范围时仍排除全零频率对。两个独立掩码在 S 上求值相同的概率为 $\mathrm{CP}(\mu_S)$。没有使用掩码投影坐标间的独立性。[小环测试](../../scripts/audit/test_a_r2_statistical.py)中各单根边缘都均匀，联合偏差仍为正。

选 48 为分界只为得到统一的 $1/32$ 对偶间距。小子集需要保留碰撞概率扣除均匀项后的差值。大子集的权重 $q^{-\ell j}$ 已足以配合较粗的最大陪集质量界。

### 核格与对偶格的间距

令 $L_S\subset\mathbb Z^n$ 为在 S 上模 q 取值全为零的系数向量格。Vandermonde 满射给出 $\det L_S=q^j$。记 $D_j=q^{j/n}$。则

$$
 \lambda_1(L_S)\ge D_j,\qquad \lambda_1(L_S^*)\ge D_j^{-1}. \tag{2}
$$

对非零 $v\in L_S$，模 $X^n+1$ 乘以 v 的变换在有理数上满秩。将 X 平移 1 后可用素数 2 的 Eisenstein 判别法证明 $X^n+1$ 不可约。乘法矩阵各列为 v 的带符号移位，都在 $L_S$ 中。行列式绝对值是 $q^j$ 的正整数倍，由 Hadamard 不等式至多为 $\|v\|^n$。

对 $u\in L_S^*$，由 $q\mathbb Z^n\subset L_S$ 知 $qu$ 是整数向量。模 q 后它与求值映射的核正交，故在 S 对应的行空间内。将行 $(1,\zeta,\ldots,\zeta^{n-1})$ 在根 $\xi$ 上求值，得到几何级数，除 $\xi=\zeta^{-1}$ 外均为零。因此 $qu$ 在逆元集合外的 $n-j$ 个根上为零。对该集合用第一个界再除以 q，补集为空时格为 $\mathbb Z^n$。

## 3. 小子集，1 至 48 个根

令 $f$ 为实椭球上的归一化密度，$\Lambda=L_S^{\oplus(\ell+k)}$，$V=\det\Lambda=q^{j(\ell+k)}$。作周期化 $g(x)=\sum_{\lambda\in\Lambda} f(x+\lambda)$。以 $\mathbb Z^d/\Lambda$ 的代表元为中心的半开单位立方体构成基本域 F。在每个立方体上积分 g 正好得到**舍入后**的陪集概率。对每个体积为 1 的立方体使用 Cauchy–Schwarz，再在环面上使用 Parseval，得到

$$
 X_S=V\sum_c(\mu_S(c)-1/V)^2
 \le V\int_F|g-1/V|^2
 =\sum_{0\ne u\in\Lambda^*}|\widehat f(u)|^2 . \tag{3}
$$

连续变换使用 $e^{-2\pi i\langle u,x\rangle}$，故 g 的 Fourier 系数为 $\widehat f(u)/V$。周期化函数在 F 上有界。这里只用模方级数，无须在边界上逐点反演。

记 $x=2\pi R\|Tu\|$。单位球均匀点 Y 的首坐标密度在 $[-1,1]$ 上正比于 $(1-y^2)^{m-1/2}$。由 beta 积分得 $\mathbb E Y_1^{2a}=(2a)!\,m!/(4^a a!(m+a)!)$。利用对称性和 [Bessel 级数](https://dlmf.nist.gov/10.2#E2)展开特征函数，得到

$$
 \widehat f(u)=m!(2/x)^m J_m(x),\qquad
 |J_m(x)|\le 10(m+1)x^{-1/2}\quad (x\ge4).
$$

为证不等式，对[整数阶积分](https://dlmf.nist.gov/10.9#E2) $\pi^{-1}\int_0^\pi e^{im\theta}e^{-ix\sin\theta}\,d\theta$ 取实部。令 $a=x^{-1/2}$。以 $\pi/2$ 为中心、半宽 a 的区间在除以 $\pi$ 前贡献至多 $2a$。两侧均有 $|\cos\theta|\ge\sin a\ge a/2$。用 $(-ix\cos\theta)^{-1}$ 对相位分部积分。每侧两个端点合计至多 $4/(xa)$，余弦倒数的总变差经缩放后至多贡献 $2/(xa)$。振幅导数在两侧合计至多贡献 $2\pi m/(xa)$。合并即得上界。

由 $q^{48}<32^n$ 和式 (2) 知 $\Lambda^*$ 间距至少 $1/32$。整数 $t\ge0$ 对应的壳层 $[2^t/32,2^{t+1}/32)$ 中，按半径 $1/64$ 的不交球堆积计数，点数至多 $(1+4\cdot2^t)^d\le(5\cdot2^t)^d$。该层上 $x\ge6R\,2^t/32>4$。用 $m!\le m^m$ 和 $\sum_t 2^{-t}=2$，得到

$$
 X_S\le H_R=2[10(m+1)]^2\frac{32}{6R}
              \left(\frac{160m}{3R}\right)^d,\qquad
 \sum_{1\le |S|\le48} q^{-\ell|S|} X_S
 \le H_R\frac{n}{q^\ell-n}.
$$

最后一步用 $n^j$ 控制 $\binom nj$，只对权重求无穷和。特别地，每个这样的小子集都满足 $1\le q^{j(\ell+k)}\mathrm{CP}(\mu_S)\le1+H_R$。 此处需要额外衰减。仅用 $|J_m(x)|\le1$ 会使逐壳上界与 t 无关，无法按本方法求无穷和。

## 4. 大子集，49 至 256 个根

对真实舍入律作逐点上界。每个整数格胞质量至多 $m!/(\nu^{n\ell}\pi^m R^d)$。正质量格胞的中心 z 满足 $\|T^{-1}z\|\le R+\sqrt d/2\le R+27$。令 $s=2^{14}$，前 $\ell$ 块宽度 $u_b=\nu s$，后 k 块宽度为 s。由 $\pi<22/7$、$\ln 2>69/100$、$\pi>3$ 得

$$
 h_R=\left\lceil\frac{2200(R+27)^2}{483s^2}\right\rceil,\qquad
 C_R=\frac{2^{h_R}m!s^d}{3^m R^d},\qquad
 \Pr[(a,e)=z]\le C_R\prod_{b=1}^{\ell+k}u_b^{-n}e^{-\pi\|z_b\|^2/u_b^2}. \tag{4}
$$

支撑集上指数因子之积至少为 $2^{-h_R}$。只有上界按块分解。

对间距至少 a 的 n 维格陪集，记 $\rho_u$ 为其各点 $e^{-\pi\|v\|^2/u^2}$ 之和。取均值为 1 的指数随机变量 Y，该和即半径 $u\sqrt{Y/\pi}$ 球内的期望点数。堆积界给出半径 t 内的点数至多 $(1+2t/a)^n$。用 $L^n$ 三角不等式，得到

$$
 \rho_u^{1/n}\le1+\frac{2u}{a\sqrt\pi}((n/2)!)^{1/n}
 \le1+8u/a,
$$

这里 $128!<49^{128}$ 且 $\pi>31/10$。结合式 (2) 将此界用于 $L_S+c$。另用[高斯 Poisson 求和](https://cseweb.ucsd.edu/classes/wi24/cse206A-a/LecGaussian.pdf#page=7)，以三角不等式去掉相位，再对宽度 $1/u$ 的对偶格使用堆积界。于是

$$
 \frac{\rho_u(L_S+c)}{u^n}
 \le\min\left\{(1/u+8/D_j)^n,\ q^{-j}\rho_{1/u}(L_S^*)\right\}
 \le q^{-j}B_j(u)^n,\quad
 B_j(u)=\min\{8+d_j/u,1+8d_j/u\},\quad d_j=2^{\lceil23j/n\rceil}\ge D_j .
$$

在陪集的直积上对式 (4) 求和。用 $\mathrm{CP}(\mu_S)\le\max_c\mu_S(c)$，仅在此区间舍去减 1 项。每个 $q^{-j}$ 抵消 $q^{j(\ell+k)}$ 中的一个因子。得到

$$
 \sum_{49\le |S|\le n}q^{-\ell |S|}X_S
 \le C_R\sum_{j=49}^n \binom nj q^{-\ell j} B_j(\nu s)^{n\ell}B_j(s)^{nk}. \tag{5}
$$

## 5. 有理数复算

R 后各列均取 $\lfloor-\log_2(\text{upper bound})\rfloor$。小、大子集两列分别对应式 (1) 的两部分，先相加再取对数。末列对应总和平方根的一半。

| 配置 | R | 小子集 | 大子集 | X 期望 | 联合 SD |
| --- | ---: | ---: | ---: | ---: | ---: |
| MLDSA44 | 305192 | 5156 | 4211 | 4211 | 2106 |
| MLDSA44 | 305000 | 5154 | 4211 | 4211 | 2106 |
| MLDSA65Default | 480195 | 7632 | 4757 | 4757 | 2379 |
| MLDSA65Default | 480000 | 7631 | 4760 | 4760 | 2381 |
| MLDSA65ExportCompat | 470115 | 7546 | 4834 | 4834 | 2418 |
| MLDSA65ExportCompat | 470000 | 7545 | 4835 | 4835 | 2418 |

在仓库根目录执行以下命令。[脚本](../../scripts/audit/a_r2_statistical.py)读取 Go 参数，检查有限域和根，用整数按 $d_j$ 对式 (5) 分组。测试还对一组参数不分组重新求和。指数只度量这些分布的界。

```
python -B scripts/audit/a_r2_statistical.py
python -B -m unittest discover -s scripts/audit -p 'test_a_r2*.py'
```

## 6. 从均匀矩阵到两个比较实验

**矩阵模型。** 沿用 [G-02 §4.3](../SECURITY_PROOF.zh-CN.md) 的附加前提，[ExpandA](../../internal/fips204/sample.go) 使用独立、未编程的经典 SHAKE128 随机预言机。固定任意 32 字节种子，列行后缀各异，23 位拒绝抽样产生独立均匀 NTT 坐标，由可逆性等价于均匀环元素。见 [FIPS 204 算法 30、32](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf#page=48)。随机流性质属于模型假设。

任一种子、配置、半径满足 $X_R(A)>2^{-2048}$ 即把整张矩阵表标为坏表。由 Markov 不等式和并集界，无须种子或配置之间独立，

$$
 \delta_{\rm img}=\Pr[\mathrm{bad}]\le 6\cdot2^{256}\cdot2^{2048}\cdot2^{-4000}<2^{-1693}.
$$

在好表上，**每个**这样的矩阵均满足 $\mathrm{SD}(P_{A,R},U)\le2^{-1025}$。这允许先前查询、自适应选种、复用和公开辅助信息。只对 A 取平均无法直接得到该结论。

**后续交互。** 固定一张好表和 [A-R2 §2](A_R2.zh-CN.md) 目标抽样前的共同状态，分析时包括私有状态。目标理想抽样仍须新鲜独立。未到达目标时贡献为零。内层实验的 $-cT_i$ 在抽样前固定，平移保持均匀。给定该状态，只有平移后或原样的 W 和同一个强制拒绝标志进入后续交互。不得再使用源向量或其随机带。因此即便有自适应调度、编程失败和前缀测试，条件输出概率仍是 W 上同一个取值于 $[0,1]$ 的函数，其期望差由逐矩阵距离控制。无需从孤立样本高效重建私有状态。

**计费。** 对共同前缀取平均。若实验以概率 $s_0>0$ 的建钥成功事件为条件，坏表代价至多 $\min(1,\delta_{\rm img}/s_0)$。包含失败的无条件实验取 $s_0=1$。每次比较的充分界及无条件时的单路径推论为

$$
 \alpha_R\le 2^{-1025}+\min(1,\delta_{\rm img}/s_0),\qquad
 s_0=1\ \Longrightarrow\ \alpha_R<2^{-1024},\quad
 Mp(\alpha_{r'}+\alpha_r)<2^{-981},
 \qquad M\le3L<2^{42},\quad p=(r/r')^d\le1 .
$$

这里保守地在每个优势中计入坏表代价，勿重复计费。仍须另计 §4.3 编程和 §4.7 球冠代价，需要时按路径求和。**在上述前提下**，若推导成立，加法路线的像分布项可免引入新计算假设。任意指定的 A、模型外的具体 SHAKE 流、经编程的矩阵预言机、相关的目标随机带、球冠条件分布和乘性路线的拒绝差距均不在结论内。从 J 出发的底层归约与完整协议安全结论仍待解决。
