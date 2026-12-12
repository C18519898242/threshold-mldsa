# G-03 · 三档门限 ML-DSA 的格估值

[English](G03_ESTIMATES.md) · [审计台账](../AUDIT_SCOPE.zh-CN.md#6-执行状态) · [运行与离线校验](../../scripts/audit/README.md) · [机器汇总](../../scripts/audit/results/summary.json)

**2026-12-12 · `audit-prep` · 源码基线 `4b8137e` · Phase A 待评审。** 在逐方 `PartyPublicT` 可见时，三个单分片目标的 primal-uSVP 块大小依次为 **424、566、519**，与[规格 §3.3](../PROTOCOL_SPEC.zh-CN.md)的简化值相符。两档 ML-DSA-65 分片的 dual-hybrid 成本均低于 primal 路线。应同时审查各路线的成本和成功条件。这里没有给出安全位数下界或生产批准。

## 1. 先核对标准参数

[锁文件](../../scripts/audit/g03.lock)固定 Linux amd64 镜像摘要、Sage 10.6、`malb/lattice-estimator` 版本 `67e4e7d7f658b572128c22698a0fb6226e1e8358` 和 CRYSTALS 源码。两组标准参数先跑完整 `LWE.estimate`，通过控制检查后再跑门限输入。独立复算使用[作者的经典优化器](https://github.com/pq-crystals/security-estimates/blob/75c26949a902ca297b181375bfb7cfaf22cce784/MLWE_security.py)。C44 与 C65 分别使用标准 η = 2、4。

对照来源为 [Dilithium v3.1 表 1 与附录 C.2](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf)。表中 β 指 BKZ 块大小。作者两列以 β / 选用样本数表示。末两列分别列出经典 / 量子 Core-SVP 整数指数。

| 对照及作者日志 | 公开 β | estimator primal β | 作者 primal | 作者 dual | 公开指数 | 本次 ADPS16 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [C44](../../scripts/audit/results/raw/reference_MLDSA44.log) | 423 | 424 | 424 / 977 | 422 / 1014 | 123 / 112 | 123 / 112 |
| [C65](../../scripts/audit/results/raw/reference_MLDSA65.log) | 624 | 624 | 624 / 1319 | 622 / 1286 | 182 / 165 | 182 / 165 |

**复现范围。** 按锁定版 [ADPS16](https://github.com/malb/lattice-estimator/blob/67e4e7d7f658b572128c22698a0fb6226e1e8358/estimator/reduction.py) 系数对 primal β 计算 `floor(0.292β)` 和 `floor(0.265β)`，四个整数吻合。量子列只换算成本，没有独立优化量子攻击。两套实现的 primal β 一致。C44 对公开表差 +1，作者经典 dual 得到 422，差 −1。C65 的作者经典 dual 为 622，差 −2。首次试算将作者函数返回的 dual β 视作必须等于表值，因而中止。正式运行分列各路线、保留 β 偏差，检查整数指数。**未逐项精确复现公开表。** 未改变 η、维数、样本上限或搜索步长来对齐结果。

## 2. 输入与四个视角

按附录 C.2 把模格关系写成标量 LWE，`n = 256ℓ`，`m ≤ 256k`，`q = 8380417`。`m` 是可用方程上限。旋转展开的行存在结构，通用估值器没有证明它们等同于独立随机行。参数见[分片配置](../../params.go)、[标准配置](../../internal/fips204/scheme.go)和[模型](../../scripts/audit/models.py)。三个门限配置都针对 Mode A 建钥、筛选前的理想独立抽样。

| 配置 | k, ℓ | n, m 上限 | 分片 η | ν, τ, Bmax | 单方方差 | 三方和方差 |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `MLDSA44` | 4, 4 | 1024, 1024 | 2 | 2, 39, 580 | 2 | 6 |
| `MLDSA65Default` | 6, 5 | 1280, 1536 | 2 | 6, 49, 690 | 2 | 6 |
| `MLDSA65ExportCompat` | 6, 5 | 1280, 1536 | 1 | 6, 49, 405 | 2/3 | 2 |

下表每个链接均对应一次独立运行，保留完整输出。前三列中目标满足 $T^{(i)}=As_1^{(i)}+s_2^{(i)}\pmod q$，`Xs` 与 `Xe` 均取 `ND.Uniform(-η,η)`。[分片格式](../../keyshare.go)持久化全部三份 `PartyPublicT`，因此公开单分片是当前审计的主参考。

| 配置 | 两方共谋 | 一方失陷 | 零方，公开记录 | 零方，仅 PK 的近似 |
| --- | --- | --- | --- | --- |
| `MLDSA44` | [two_corrupt](../../scripts/audit/results/raw/MLDSA44_two_corrupt.log) | [one_corrupt](../../scripts/audit/results/raw/MLDSA44_one_corrupt.log) | [zero_transcript](../../scripts/audit/results/raw/MLDSA44_zero_transcript.log) | [zero_pk_only_proxy](../../scripts/audit/results/raw/MLDSA44_zero_pk_only_proxy.log) |
| `MLDSA65Default` | [two_corrupt](../../scripts/audit/results/raw/MLDSA65Default_two_corrupt.log) | [one_corrupt](../../scripts/audit/results/raw/MLDSA65Default_one_corrupt.log) | [zero_transcript](../../scripts/audit/results/raw/MLDSA65Default_zero_transcript.log) | [zero_pk_only_proxy](../../scripts/audit/results/raw/MLDSA65Default_zero_pk_only_proxy.log) |
| `MLDSA65ExportCompat` | [two_corrupt](../../scripts/audit/results/raw/MLDSA65ExportCompat_two_corrupt.log) | [one_corrupt](../../scripts/audit/results/raw/MLDSA65ExportCompat_one_corrupt.log) | [zero_transcript](../../scripts/audit/results/raw/MLDSA65ExportCompat_zero_transcript.log) | [zero_pk_only_proxy](../../scripts/audit/results/raw/MLDSA65ExportCompat_zero_pk_only_proxy.log) |

- **公开逐方值（T）**。剩余未知诚实方数 `h` 分别为 1、2、3。前三列各估一个目标，逐个重复同一算法的名义工作量为 `h` 倍，`log2` 增量分别为 0、1、约 1.585。该换算未固定联合成功率，也未建模共享矩阵下的预处理、联合求解或自适应 transcript。
- **Phase A 开放问题**。同一密钥路径的三方共用 A，需评估预处理分摊、联合成功率和单目标与多目标之间的关系。[子路径](../../derive.go)通过 [`computeDerivedRho`](../../keyshare.go) 从根上下文及规范路径派生 ρ，再调用 `ExpandA`。不同路径没有固定共用同一矩阵的设计，也不能据此断言它们彼此独立。
- **隐藏逐方值（Σ）**。仅作敏感性比较，须假设分片、备份、DKG 和派生记录均不泄露逐方值。三个独立均匀变量之和在 $[-3\eta,3\eta]$ 上的概率为各取值对应的有序三元组数除以 $(2\eta+1)^3$。两侧分布都用 `ND.DiscreteGaussian` 近似，标准差取 $\sqrt{\eta(\eta+1)}$。该近似改变支撑与尾部，尤其影响猜测成本。三个未知分片在这里形成一个聚合目标。
- **额外信息**。[FIPS 204 算法 6](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf#page=33) 的 PK 编码 `ρ,t1`。标准对照与 Σ 均把未舍入的 `t` 交给估值器，因而比真实仅 PK 观察者多给了低位。没有对舍入误差建模，也没有证明高斯近似的误差方向。

## 3. 结果与差异

β 和 Core 列来自单独的 `primal_usvp`、GSA、ADPS16 运行，Core 为经典 `log2(rop)`。Δ 为 β 减去标准表值或 §3.3 的同档单分片值。Σ 不与单分片作差。其后六列为[完整估值](https://github.com/malb/lattice-estimator/blob/67e4e7d7f658b572128c22698a0fb6226e1e8358/estimator/lwe.py)在 MATZOV/GSA 下的 `log2(rop)`，BH 和 MITM 分别指 `bdd_hybrid` 和 `bdd_mitm_hybrid`，DH 指 `dual_hybrid`。三个 T 视角逐项相同，下表合并显示。

| 输入 | β | Δ | Core | uSVP | BDD | BH | MITM | dual | DH | 六项最低 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| [C44](../../scripts/audit/results/raw/control_MLDSA44.log) | 424 | +1 | 123.808 | 150.187 | 148.044 | 148.046 | 264.322 | 154.059 | 148.458 | `bdd` |
| [C65](../../scripts/audit/results/raw/control_MLDSA65.log) | 624 | 0 | 182.208 | 206.208 | 203.767 | 203.783 | 441.356 | 212.082 | 204.000 | `bdd` |
| [44 / T](../../scripts/audit/results/raw/MLDSA44_two_corrupt.log) | 424 | 0 | 123.808 | 150.187 | 148.044 | 148.046 | 264.322 | 154.059 | 148.458 | `bdd` |
| [65Default / T](../../scripts/audit/results/raw/MLDSA65Default_two_corrupt.log) | 566 | 0 | 165.272 | 190.004 | 187.683 | 187.700 | 342.626 | 194.971 | 186.658 | `dual_hybrid` |
| [65ExportCompat / T](../../scripts/audit/results/raw/MLDSA65ExportCompat_two_corrupt.log) | 519 | 0 | 151.548 | 176.872 | 174.645 | 174.667 | 257.916 | 181.321 | 172.050 | `dual_hybrid` |
| [44 / Σ](../../scripts/audit/results/raw/MLDSA44_zero_pk_only_proxy.log) | 466 | — | 136.072 | 161.853 | 159.538 | 159.540 | 333.827 | 166.227 | 160.489 | `bdd` |
| [65Default / Σ](../../scripts/audit/results/raw/MLDSA65Default_zero_pk_only_proxy.log) | 619 | — | 180.748 | 204.794 | 202.278 | 202.296 | 460.249 | 210.354 | 202.434 | `bdd` |
| [65ExportCompat / Σ](../../scripts/audit/results/raw/MLDSA65ExportCompat_zero_pk_only_proxy.log) | 566 | — | 165.272 | 190.004 | 187.683 | 187.700 | 414.644 | 194.971 | 186.658 | `dual_hybrid` |

最低项按未舍入值选出。dual 路线可以涉及判别，表中未把每种方法都归约到同一完整密钥恢复事件。两套成本模型不可相减推导安全损失。`bkw`、`arora-gb`、无穷大结果以及上游默认省略的 hybrid 项均保留在原始 `results` 行。

**复算记录。** 修复 UTF-8 读写后，原 `29ad851` 的 17 份日志及汇总均逐字节不变。另一次 Linux 运行仅三份 `MLDSA65Default` 日志中的 `bdd_mitm_hybrid` 数值存在末位差异，`log2(rop)` 最大偏差约 2.27×10⁻¹³。只有跨视角比较的这一项允许绝对差 10⁻¹²。每套证据的哈希及从其原始记录重建的汇总仍精确校验。见[复算说明](../../scripts/audit/README.md)。

## 4. 谱筛选的条件化

[建钥](../../dkg.go)与[派生](../../derive.go)按计数器重新抽样，使用[相同的谱检查](../../internal/ring/fft.go)。固定公开参数和视角内已知的共谋方输入，假定各方及每次尝试的理想抽样相互独立。令 $S_i$ 表示 $\widehat B_{\rm spec}\le B_{\max}-10^{-3}$。单次通过率 $p_i$ 若为正，首次成功样本对任意集合 $A$ 的概率为 $\sum_{j\ge0}(1-p_i)^j\Pr[X_i\in A,S_i]=\Pr[X_i\in A\mid S_i]$。有重试上限时此结论以成功为条件，耗尽与被观察的重试信息另计。通过筛选后同一分片的系数可以相关。

若各未知方有 $p_i\ge p_{\min}>0$ 且筛选事件独立，则对同一基础实验中的任意事件 $E$，

$$
\Pr[E\mid \bigcap_{i=1}^h S_i]
=\frac{\Pr[E\cap\bigcap_{i=1}^h S_i]}{\prod_{i=1}^h p_i}
\le \frac{\Pr[E]}{p_{\min}^h}.
$$

两方共谋取 `h=1`，一方失陷取 `h=2`，两个零方视角均取 `h=3`。不能把该式直接应用到已固定某次公开值后的后验分布，也不能由此把工作量或 β 直接减去若干位。对 Σ 而言该式约束精确的三方抽样实验，不能证明高斯替代有效。

[独立筛选实验](../../scripts/audit/screening.py)用 PCG64 种子 204000–204002，各 20,000 次。对每个多项式补零至 512 点，取 FFT 奇数频点，按 `τ max_j(Σ|s1|²/ν² + Σ|s2|²)` 的平方根判定。[原始记录](../../scripts/audit/results/raw/screening.log)含最近边界距离。`L` 为单档单侧 99% Clopper–Pearson 下限 `BetaQuantile(0.01, x, 20000−x+1)`。末三列为代入 `L` 的 `−h log2 L`，仅表示概率倍率的对数。

| 配置 | 通过 x | 通过率 | L | h=1 | h=2 | h=3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `MLDSA44` | 19753 | 98.765% | 0.985709 | 0.02077 | 0.04153 | 0.06230 |
| `MLDSA65Default` | 19560 | 97.800% | 0.975466 | 0.03584 | 0.07167 | 0.10751 |
| `MLDSA65ExportCompat` | 19736 | 98.680% | 0.984799 | 0.02210 | 0.04420 | 0.06630 |

这些是逐档统计估计，未给出三档同时覆盖率、解析下界或 Go 浮点实现等价证明。

## 5. 评审边界与后续

[验证参数](../../internal/fips204/scheme.go)沿用 [FIPS 204 算法 8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=37) 的验证关系。`z1` 无穷范数严格小于 `γ1−β`，提示重量不超过 `ω`。44 对应 130994 和 80，两档 65 对应 524092 和 55。这里的 β 是标准验签常量，与 BKZ 块大小无关。

Phase A 需要复核公开表差异、共享矩阵多目标、条件化及聚合近似。G-02 另需给出 MLWE 与 SelfTargetMSIS / MSIS 假设、门限密钥分布差异、额外公开 transcript 和签名查询模拟的 EUF-CMA 归约。本次未计算伪造成本，也未覆盖有限精度采样或 QROM 证明。
