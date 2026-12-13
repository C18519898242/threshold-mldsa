# Threshold ML-DSA (3-of-3) 协议规格书（Protocol Specification）

[English](PROTOCOL_SPEC.md) | **简体中文**

- **文档状态**：`v0.5-proto-ready`（在已验收的 `v0.4.4-proto-ready` `ML-DSA-65` 规格与代码基础上，正式扩展启用面向 Solana `PQ Key Registry` 与 Tron `TIP-899` 的 **`ML-DSA-44`**（`profileID = 3`），继续保留 `ML-DSA-87` 禁用；**尚未获生产安全批准**，上线前待闭合义务见 §9）
- **目标模块**：`github.com/C18519898242/threshold-mldsa`（独立 Go 语言纯无 I/O 状态机密码库） · [Go API v0.6.0 升级说明](../CHANGELOG.md)，线上使用 v5。
- **集成目标**：后续供 `mpc-node-api` 与 `go-mpc-sdk` 接入，并以未修改的官方 `github.com/cloudflare/circl/sign/mldsa`（`mldsa44` 与 `mldsa65`）作为标准验证参考

---

## 修订记录（`v0.4.2-proto-ready` -> `v0.5-proto-ready`）

| 审查编号 | 级别 | 核心修复与调整 | 对应章节 |
| :--- | :---: | :--- | :--- |
| **`OP8-P2-1..6`** | P2（`v0.5` Opus 代码复审） | 将 §4.3 宿主静态分片存储升级为**强制认证加密（AEAD，如 AES-256-GCM / ChaCha20-Poly1305）**，明示 `UnmarshalKeyShare` 代数校验不覆盖对端 `PartyPublicT` 低 13 位、派生子密钥 `Profile`/`WalletInstanceID`/`ChainCode`/`ShareCtr` 与无 `rootSeed` 时的 `prfKeyShare`（`OP8-P2-1`/`OP8-P2-2`），并强制 `KeyOriginModeBImport` 的 `ShareCtr == 0`；在 `NewDeriveSession` 与签名构造入口补全 `KeyShare` 元信息/套件/维度/边界校验（`OP8-P2-3`）；补清 `computePublicT`、`combineAndVerifySharesInto` 中的临时模 $q$ 中间值与 `CombineExportExtendedKey` 中的局部 `prfK`（`OP8-P2-4`）；在 `internal/fips204` 新增零值 fail-closed 校验 `Scheme.valid()`、`W1Bits` 显式字段与只读副本访问函数 `MLDSA44()`/`MLDSA65()`（`OP8-P2-5`/`OP8-P2-6`）。 | §4.3、`fips204`、`dkg`、`derive`、`sign`、`keyshare` |
| **`OP7-P2-1..4`** | P2（`v0.5` Opus 复审） | 统一 §3.3、§7.4 与 §9 中 ML-DSA-44 诚实基线 `p_fail_model(32)` 为 `~2.89e-5`（对应 `p_slot ≈ 0.0102`）（`OP7-P2-1`）；明确 `uncenteredCosine` 须先在 `int64` 中累加 `dot`/`normA2`/`normB2`，**再先转为 `float64` 后做乘法与开方**（防止 `normA2 * normB2` 在 `int64` 中溢出），任一范数为 0 返回 `0`，并补充 `Z2L2Cap` 满额上限防溢出单测（`OP7-P2-2`）；将 §7.4 常量偏置下的中心化 Pearson 描述修正为“均值约 `0`、标准差约 `0.044`（低于 `0.3`）”（`OP7-P2-3`）；在修订记录明确标注 §8 Go API 签名变更为 **API Breaking**（与线协议及 `MLDSAKS1` v1 持久化对 ML-DSA-65 的 100% 向后兼容区分开）（`OP7-P2-4`）。 | §1, §7.4, §8 |
| **`44-P2-01..04`** | P2（`v0.5` 复审） | 披露中心化 Pearson 对共同常量 `z2` 偏置的盲区，将 `"z2_corr"` 遥测升级为非中止的**未中心化余弦相似度**（`> 0.3`，各向同性标准差 `1/sqrt(d2)`，ML-DSA-44 误报 `<= 2^-74.1`/槽、ML-DSA-65 `<= 2^-109.3`/槽），补充 `8094` 常量偏置回归用例，并明写 `"z1_inf"` 与 `"z2_corr"` 均不能排除全部 hint 膨胀攻击且遥测绝不自动触发 `IdentifiableAbort` 或收紧诚实拒采域（`44-P2-01`）；将 §3.3 通用谱界证明从写死的 `tau = 49` 参数化为 `tau(profile)`，把旧 `R2-01` 向量标为 ML-DSA-65 并补充 ML-DSA-44 专用向量 `s1[0]=2`、`c=1+X+...+X^38`、`nu=2`（`44-P2-02`）；将 ML-DSA-44 `beta_BKZ ≈ 424` 对比严格限定为未筛选简化 primal-uSVP/GSA 模型同值、不作无条件总体安全等价声明（`44-P2-03`）；冻结 `phi_min` / 保守外取 `phi` 与 `epsilon` 统一公式并重算 3 档数值（`MLDSA44`: `phi = 3.029`、`log2(eps) <= -175.8`；`MLDSA65Default`: `phi = 3.547`、`log2(eps) <= -173.5`、Rényi `<= 2^-135.0`、A.1 `<= 2^-131.7`；`MLDSA65ExportCompat`: `phi = 3.527`、`log2(eps) <= -175.5`、Rényi `<= 2^-137.6`、A.1 `<= 2^-135.2`）（`44-P2-04`），同时统一二进制 `KiB` 线协议单位、修正 §2.3 ML-DSA-65 Mode B 占比措辞（`11.1%` / `2.12 bit/系数`）并补充 §7.2 `f = gamma2 + 1` 失败点数（`44` vs `16`）。 | §1–§8 |
| **`ML-DSA-44` 扩展（`v0.5`）** | 特性 + **API Breaking**（`v0.5`） | 新增已验算 **`MLDSA44`** 配置（`profileID = 3`、`eta_share = 2`、`B_max = 580`、`nu = 2`、`r = 305,000`、`r' = 305,192`、`K = 32`、`MaxBatches = 32`、`L = 2^40`）：在未筛选简化 primal-uSVP/GSA 估算下 2 方共谋与标准 ML-DSA-44 同为 $\beta_{\text{BKZ}} \approx 424$（不作无条件总体安全等价声明，§9 仍待完成）、`p_fail_model(32) ≈ 2.89e-5`、局部 Rényi $\le 2^{-136.6}\text{ bits}$、黄金 `ParameterHash`/`SuiteID`、`gamma2 = 95,232` `MakeHint` 向量与全 $q$ 验算、`z2_corr`/对齐 `z2` DoS 指标及 Mode B 互信息披露；同步参数化线协议尺寸（`PackModQ = 4*k*n` B、Round 2/3 帧、`MLDSAKS1` / `MLDSAXK1` 持久化）。**Go API 不兼容变更（`OP7-P2-4`）**：§8 Go 接口将 `KeyShare.PK` 改为 `[]byte` / `PublicKeyBytes() []byte`、`CombineExportStandardPrivateKey` 返回类型从 `[4032]byte` 改为 `([]byte, error)`，并为 `SplitFromSeed(profile, ...)` / `SplitStandardPrivateKey(profile, ...)` 新增 `profile` 参数（下游 `go-mpc-sdk`/`mpc-node-api` 需同步适配并相应处理模块版本号）；现有 `ML-DSA-65` 线协议帧与 `MLDSAKS1` v1 持久化编码保持 100% 向后兼容。 | §1–§9 |
| **`d0ce39f` P1/P2** | P1 + P2（`v0.4.4`） | 披露 Mode B 单方互信息泄露（ML-DSA-65 约 `0.352 bit/系数`、约 `992 bit`）并禁止迁移真实资产私钥（`P1-1`）；新增带版本号的 `KeyShare` 二进制持久化及加载全量代数/上下文校验（`P1-2`）；Mode B 导入校验 `t0`/`tr` 并以 3 方 XOR 保留原 `K` 实现逐字节导出一致（`P1-3`）；补齐放弃会话 `Zeroize` / durable 租约 TTL 与 `ConsumeBatch` 去重约束（`P2-A/B`）、Round 3 无回显导致宿主状态分叉说明（`P2-H`）、`PackModQ` 与 DKG/派生/签名全套 wire 布局（`P2-F`）、Phase 编号分段（`11..12`、`21..24`、`31..33`）与 `ErrSessionTerminated`（`P2-I`）。 | §2.1–§2.4, §4–§8 |
| **OP3-W1** | 措辞（`v0.4.3`） | 明确“接近 100% 触发 `ErrMaxBatchesExhausted`”仅针对 `z1` 尖峰攻击；2 个共谋方将 `z2` 范数控制在 `400,000` 内并对齐符号属于**显著降效（例如每槽成功率从约 61% 降至 10–20%）**，未必接近 100% 失败。 | §2.1, §7.4 |
| **OP3-W2 + Telemetry** | 措辞/加固（`v0.4.3`） | 明确 `"z1_inf"` `SuspectEvidence` 仅在 `z1` 无穷范数超界时记录，**推高 hint 数量的攻击不会留下 `"z1_inf"` 记录**；同时新增低开销、非中止的 **`z2` 对端相关系数遥测**（`Reason: "z2_corr"`）：原由诚实方计算两个对端 `z2` 向量的 Pearson 相关系数（`v0.5` 已按 `44-P2-01` 升级为**未中心化余弦相似度**），超过 `0.3` 即触发遥测记录。 | §2.1, §7.4, §8, §9 |
| **Host Guard API** | 设计（`v0.4.3`） | 在 §8 新增纯 Go **必选** `SessionGuard` 接口（`AcquireKeyLease`、`ReleaseKeyLease`、`ReserveSession`、`ConsumeBatch`，传入 `nil` 报 `ErrMissingGuard`）及单进程测试用 `NewInMemoryGuard()`，便于上层宿主（如 `mpc-node-api` ACID 事务）在不引入 I/O 耦合的前提下直接落盘执行 §2.2 串行租约、配额与消费屏障。 | §2.2, §8 |

*（上一轮 `v0.4.1 -> v0.4.2`（`OP2-P1-A`、`OP2-P2-4`）、`v0.4 -> v0.4.1`（`OP-P1-B`、`OP-P2-1..3`）与 `v0.3 -> v0.4` 修复均完整保留。）*

---

## 1. 目标与范围（Scope & Goals）

本规格书定义一套面向 **3 签 3（3-of-3）** 场景的后量子门限签名协议，底层密码原语对齐 **NIST FIPS 204（ML-DSA）**，协议构造参考 **Mithril（IACR ePrint 2026/013, *Efficient Threshold ML-DSA*）** 的 3-of-3 特化形态（纯加法秘密共享 + 不平衡超球面局部拒绝采样）。

### 核心设计目标

1. **纯 3-of-3 加法秘密共享**：所有签名均需 3 个参与方 $P_1, P_2, P_3$ 共同完成，消除系数膨胀。
2. **100% 兼容标准 FIPS 204 验证器**：产出的最终签名与单方 ML-DSA **逐比特兼容**，可直接通过未修改的 `github.com/cloudflare/circl/sign/mldsa` 验签。
3. **`v0.5` 参数支持范围**：启用 **`ML-DSA-44`**（`MLDSA44`，$\eta_{\text{share}} = 2$，对准 Solana `PQ Key Registry` 与 Tron `TIP-899`）与 **`ML-DSA-65`** 双配置（主配置 `ML-DSA-65-Default` $\eta_{\text{share}} = 2$，显式可选 `ML-DSA-65-ExportCompat` $\eta_{\text{share}} = 1$）。仅 **`ML-DSA-87`** 在完成专用谱上界、Rényi 预算与完整 `lattice-estimator` 评估前于 `v0.5` 继续显式禁用（`ErrUnsupportedParameterSet`）。
4. **标准私钥导出与原生 `circl` 交叉验证**：`ML-DSA-65-ExportCompat`（4032B）与模式 B（支持 `ML-DSA-44` 2560B 与 `ML-DSA-65` 4032B）支持导出标准 FIPS 204 私钥；`MLDSA44` 与 `ML-DSA-65-Default` 使用扩展恢复格式（`MLDSAXK1`），签名均由未修改原生 `circl`（`mldsa44` / `mldsa65`）验证。
5. **分布式硬化路径派生（`chainPath`）与助记词备份**：绑定不可变钱包上下文，一份根助记词配合公开上下文即可恢复全部历史子地址。
6. **纯无 I/O 状态机**：零网络、零数据库耦合。

---

## 2. 安全模型、矩阵与信任边界（Security Model, Matrix & Trust Boundaries）

### 2.1 分阶段安全矩阵（`Go API v0.6.0`）

| 阶段 / 维度 | `v0.5` 安全模型 | 显式边界与限制说明 |
| :--- | :--- | :--- |
| **DKG（模式 A）** | **半诚实 / 遵守采样规范假设**（含 Commit-Reveal + Echo 防 Rogue-Key） | **不包含**格 ZK 范围/谱合规证明，**也不宣称** covert 检测概率；恶意 DKG 留待后续版本升级。 |
| **签名（`Sign`）** | **非诚实多数（$t_{\text{corrupt}} \le 2$）**主动敌手（给定合法 `KeyShare`） | Round 3 前通过 64B `EchoComHash` 消除诚实节点间的分叉错怪，配合 Round 3 代数、分块 $L_2$ 与加权 $L_2$ 校验实现**可识别中止**。逐方 $\ell_\infty$（`650,000 / 110,000` 见于 ML-DSA-65；`165,000 / 82,500` 见于 ML-DSA-44）仅作**防 `int64` 溢出与畸形超界保护（非 DoS 防护）**；分块 $L_2$ 上界（`2,280,000 / 400,000` 见于 ML-DSA-65；`520,000 / 260,000` 见于 ML-DSA-44）可确定性拦截 `flat-z2` 满额填充攻击（`IdentifiableAbort(j)`）。**Round 3 无回显异步性**：Round 3 无回显确认轮，恶意方给两个诚实方发送不同 Round 3 响应可能导致一方成功完成签名、另一方重试（重新采样，无 nonce 重用）或触发 `IdentifiableAbort`。**固有残余 DoS 风险**：因 $\gamma_1 - \beta \approx 9.7\sigma_1$ 且诚实 $E[h]$ 逼近 $\omega$（ML-DSA-65 为 `53.3` vs `55`；ML-DSA-44 为 `80.8` vs `80`），合规响应下 **`z1` 尖峰攻击（$\ell_\infty$ 界内）会接近 100% 触发 `ErrMaxBatchesExhausted`**；而 **2 个共谋方在分块 $L_2$ 界内对齐 `z2` 符号**在 ML-DSA-65 下会显著降低单槽成功率（如从约 61% 降至 10–20%），在 ML-DSA-44 下（若共同施加常量偏置 `y2 = 8094*1`，`||y2||_2 = 259,008`）会使 $E[h] \approx 101.7$、hint 通过率从 `~49%` 骤降至 **`~1.15%`**（仅单个诚实方承担 $1/M$ 局部拒采时理想 32 批耗尽率升至 **`~3.9%`**），均不触发 `IdentifiableAbort`。防御依赖 `SuspectEvidence` 遥测（`"z1_inf"` 与 `"z2_corr"`）及宿主具体告警/隔离阈值（§7.4、§9）。须明确：即使同时没有触发 `"z1_inf"` 和 `"z2_corr"` 也不能排除全部 hint 膨胀攻击（例如中心化 Pearson 会消掉共同常量偏置——`v0.5` 已改用未中心化余弦补齐——而正交支撑集 `z2` 膨胀仍不触发）；遥测异常绝不自动等同 `IdentifiableAbort` 也不得收紧诚实拒采域，宿主失败率监控与隔离策略仍须保留。宿主仅签名 Round 1 帧时仅提供 Round 1 出处与分叉证据；若需第三方运维/仲裁验证 `(w^(j), z^(j))`，宿主必须对 **Round 1、Round 2、Round 3** 全帧签名（仍不构成可靠广播协议）。 |
| **并发控制** | **同密钥严格串行签名** | 每方按 `(keyContext, pathBytes)` 排他持有有限期租约。同一 `sessionID` 也不得并发获取。宿主必须串行校验原代次并防止回滚。 |
| **查询预算** | **单密钥会话上限 $Q_{\text{sign}} \le 2^{30}$** | Round 2 组装开启帧前预留会话并消费整批，包含只到 Round 2 的中止和所有拒绝槽。持久账本下不同开启槽数 $L \le K \cdot \text{MaxBatches}\cdot Q_{\text{sign}}$。仅有承诺的尝试另计。 |
| **侧信道 / 时序** | **待平台验收** | 已启用定宽采样和整数拒采。各支持平台仍需复核机器码并实测时序。 |
| **静态 vs 自适应** | **基于静态腐败模型** | `v0.5` 不宣称一般自适应安全归约。 |

### 2.2 状态、配额与 Nonce 一次性安全边界

> [第 3 批设计 §1–2](audit/STAGE1_BATCH3.zh-CN.md) 规定 G-04/G-05 的 Go 接口变更，租约代次仅限本地。签名套件切换见 §2.4。

- 每批依次经历以下本地状态。持久消费在进入 `Opened` 前完成。
  $$\texttt{Idle} \longrightarrow \texttt{R1Committed} \longrightarrow \texttt{Opened} \longrightarrow \texttt{Responded}$$
- **原子消费、配额计费与防回滚边界**：
  1. 构造时固定 `D = (keyContext, pathBytes)`、`sessionID` 和参数，根路径为 `uint32BE(0)`。`StartBatch` 检查批次上限，首次获取非零递增 token，溢出报 `ErrCounterOverflow`。仅租约忙时可稍后再取。重试批复核原租约，每批取新熵，返回承诺前再查。
  2. `AdvanceRound2` 复核租约，验证两方承诺帧并计算回显。`ReserveSession` 对 `(D, sessionID)` 幂等，新预留与计数递增同时提交，超限报 `ErrQuotaExhausted`。`ConsumeBatch` 要求已预留，唯一提交 `(D, sessionID, batch)`，重复报 `ErrSlotAlreadyConsumed`。两次确认后才组装盐和 `w`，返回前复核租约。token 不参与记账键。
  3. 每次写入均在事务内按存储时间验证持有者、代次和 `now < expiresAt`，否则报 `ErrLeaseLost`。TTL 至少为 `MaxBatches × (T1 + T2 + T3) + Δ`，含各轮超时和正余量，不续租。Round 3 入口、读秘密前、响应返回前以及允许重试前均复核。必要检查或记账失败、结果不明均停止，已提交记录不退。
  4. 只允许 `ReplayRound2(batch)` 在原 `Opened` 和有效原租约下返回缓存副本。重复推进报 `ErrSlotAlreadyConsumed`。宿主须在发送准入时校验原代次，对相同帧去重，拒绝冲突及活动快照恢复。生产账本须持久、防回滚且同方共享。`NewInMemoryGuard` 仅供单进程演示，TTL 10 分钟。
  5. 清零掩码、残差和本地响应，放弃会话须调用 `Zeroize()`。终止时限时条件释放一次，保留代次高水位。`CleanupErr()` 单独报告 `ErrLeaseReleaseFailed` 和原始原因，不改变自验通过的签名或原协议错误。不得因此重签。

### 2.3 Trusted Dealer 与外部私钥导入边界（模式 B）
- 将标准 FIPS 204 私钥 $(s_1, s_2) \in [-\eta, \eta]^D$ 的每个系数按 $\{(a, b, c) \in [-2, 2]^3 : a + b + c = s\}$ 均匀拆分，**即使只有单个参与方**也会泄漏条件秘密信息：
  - **ML-DSA-65**（$\eta = 4, D = 2816$，假设 $s \in [-4, 4]$ 均匀分布）：单方互信息 $I(s; s^{(1)}) = \mathbf{0.352\text{ bit/系数}}$（共约 $\mathbf{992\text{ bit}}$，约占先验熵 $\log_2(9) \approx 3.170\text{ bit}$ 的 $11.1\%$，例如 $s=4 \implies \Pr[s^{(1)}=2]=1/2$），2 方共谋约 $1.05\text{ bit/系数}$（剩余约 $2.12\text{ bit/系数}$）；
  - **ML-DSA-44**（$\eta = 2, D = 2048$，假设 $s \in [-2, 2]$ 均匀分布）：单方互信息 $I(s; s^{(1)}) = \mathbf{0.093\text{ bit/系数}}$（共约 $\mathbf{191\text{ bit}}$，约占先验熵 $\log_2(5) \approx 2.322\text{ bit}$ 的 $4.0\%$），2 方共谋 $\mathbf{0.471\text{ bit/系数}}$（共约 `965 bit`，剩余约 $1.85\text{ bit/系数}$）。
  *（注：上述数值来自“逐系数独立均匀”简化模型，不能直接当作可从格安全级别中相减的攻击工作量，也不构成含全局谱筛导入分布下的完整上界。）*
- 因此，**严禁将模式 B 用于导入或迁移真实生产资产私钥**；在 `v0.5` 中模式 B（`SplitFromSeed` / `SplitStandardPrivateKey`）已隔离在 `//go:build mldsa_testing` 编译标签下，严格限用于**功能测试与原生 `circl` 交叉验证**；默认生产构建不导出模式 B 拆片接口，且在加载、签名、派生与导出路径拒绝任何 `KeyOriginModeBImport` 分片（真实密钥须通过模式 A DKG 生成，除非后续引入宽范围掩码 profile）。

### 2.4 传输、承诺长度与规范 `suiteID` / `signCtx` 编码

> **版本边界**　新建钥输出 KS2。两代密钥均只使用 v5 签名，KS1 身份和派生规则不变。见[版本化编码 §3](audit/STAGE1_BATCH3.zh-CN.md)与[签名向量](../testdata/sign_v5.json)。

- **承诺输出长度**：所有承诺与回显摘要统一使用 **`SHAKE256(..., 64)`**（64 字节 / 512 bit）。
- **`RoundMessage.Phase` 分段编号**：
  - 硬化路径派生（`DeriveSession`）：`11`（`CommitT`）、`12`（`RevealT`）；
  - DKG（`DKGSession`）：`21`（`CommitSeeds`）、`22`（`RevealSeeds`）、`23`（`CommitT`）、`24`（`RevealT`）；
  - 签名（`SignSession`）：`31`（`CommitW`）、`32`（`RevealW`）、`33`（`Respond`）——注意 §7.4 Round 1 的 `comWForSlot` 哈希内部绑定的轮次号仍固定为 `uint8(1)`。
- **规范序列化约定与分层**：
  - 长度、计数器、批次/槽位索引与路径元素统一用 `uint32BE`（如 `uint32BE(len(walletInstanceID)) || walletInstanceID`）；`profileID`、`partyID`、`round`、`phase`、`msgMode` 用 `uint8`；DKG、派生与签名哈希中的参与方编号统一编码为 `uint8(i)`；所有承诺盐值（`salt_seed^(i)`、`salt_T^(i)`、`salt^(i,m)`）统一为 **32 字节**；`Round3Msg` 传输的带符号多项式系数用规范 `int32LE`；**`PackModQ(VecK)` 将 $k \cdot n$ 个 $[0, q)$ 整数按每系数 4 字节 `uint32BE` 编码（ML-DSA-44 $k=4$ 共 `4096` 字节，ML-DSA-65 $k=6$ 共 `6144` 字节）**。
  - **层次隔离与溢出保护**：FIPS 204 `MPrime` 固定使用单字节 `uint8(len(ctx))`（且 `len(ctx) <= 255`），绝不使用通用 wire 的 `uint32BE` 长度前缀；任何 `uint32` 长度或 `ctr` 溢出必须报错（`ErrCounterOverflow`），严禁截断或回绕。
- **KS1 冻结的 `suiteID` 与 `parameterHash` 编码（41 字节输入 -> 32 字节哈希）**：
  $$\text{parameterHash} = \text{SHAKE256}\big(\text{uint8}(\text{profileID}) \parallel \text{uint32BE}(k) \parallel \text{uint32BE}(\ell) \parallel \text{uint32BE}(\eta_{\text{share}}) \parallel \text{uint32BE}(B_{\max}) \parallel \text{uint32BE}(\nu) \parallel \text{uint32BE}(r) \parallel \text{uint32BE}(r') \parallel \text{uint32BE}(K) \parallel \text{uint32BE}(\text{MaxBatches}) \parallel \text{uint32BE}(\log_2 Q_{\text{sign}}),\; 32\big)$$
  $$\text{suiteID} = \text{uint8}(\text{len}(\text{ver})) \parallel \text{"mldsa-tss/v4"} \parallel \text{uint8}(\text{profileID}) \parallel \text{uint8}(\text{len}(\text{samp})) \parallel \text{"drop2-f64-v1"} \parallel \text{parameterHash}$$
  其中 `"mldsa-tss/v4"` 保持对 `ML-DSA-65`（`profileID` `1`、`2`）100% 向后兼容，`profileID = 3` 对应 `MLDSA44`，下列各行先列出 32 字节 `parameterHash`。三档完整的 59 字节 `suiteID` 见[旧版公开向量](audit/LEGACY_V1_VECTORS.json)。
  - `MLDSA65Default`（`profileID = 1`）：`572fe8b3ebc13752cd8c07329d3945d7dcc2187544088f5114b77407198a6b54`
  - `MLDSA65ExportCompat`（`profileID = 2`）：`021bbaeafdbcd2cbdf997353d71879ae1af10e78132456e4ed0ddb80a067be0e`
  - `MLDSA44`（`profileID = 3`）：`b335773f5fe5d6e72b8b56773d3808db5163c7d0470edda9aaf04dfae7fddf7f`（59B `suiteID`：`0c6d6c6473612d7473732f7634030c64726f70322d6636342d7631b335773f5fe5d6e72b8b56773d3808db5163c7d0470edda9aaf04dfae7fddf7f`）
- **v5 签名上下文**。KS1 的 `keyID` 为冻结的 59 字节套件，KS2 使用 32 字节 `KeySuiteID`。按[设计 §3.2](audit/STAGE1_BATCH3.zh-CN.md)以 `samplerTag = "drop2-fx-strip-v1"` 计算 `SignSuiteID`。
  `signCtx = "mldsa-tss/sign-ctx/v5" || uint8(format) || uint32BE(len(keyID)) || keyID || SignSuiteID || keyContext || pathBytes || pkHash || orderedPartyIDs || uint8(msgMode) || mu || sessionID`
  其中 `pkHash = SHAKE256(pk, 64)`，`msgMode` 区分纯 ML-DSA（`0x00`）与外部 $\mu$（`0x01`）；每条承诺同时绑定 `uint32BE(batch) || uint32BE(slot) || uint8(round) || uint8(fromParty)`。

---

## 3. 符号约定、参数配置与修正后数值验算

### 3.1 符号与代数约定

| 符号 | 含义 |
| :--- | :--- |
| $q$ | ML-DSA 素数模数，$q = 8380417 = 2^{23} - 2^{13} + 1$ |
| $n$ | 多项式环次数，$n = 256$ |
| $R, R_q$ | 分圆多项式环 $R = \mathbb{Z}[X]/(X^{256}+1)$，$R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ |
| $d$ | `Power2Round` 舍入丢弃比特数，$d = 13$ |
| $D$ | 秘密向量总维数，$D = n(\ell + k)$ |
| 上标 $(i)$ / $(i,m)$ | 参与方编号 $i \in \{1,2,3\}$；当前批次中第 $m \in \{0,\dots,K-1\}$ 个并行槽位 |
| 对称中心化区间 | $\left[-\frac{q-1}{2}, \frac{q-1}{2}\right] = [-4190208, +4190208]$ |
| $\|(a, b)\|_{\nu, 2}$ | 不平衡超球面加权 $L_2$ 范数：$\sqrt{\|a\|_2^2 / \nu^2 + \|b\|_2^2}$ |
| $\text{SHAKE256}(x, B)$ | 域分离 `SHAKE256`，固定输出 **$B$ 字节** |

> **精确整数响应 vs 模 $q$ 运算**：`Round3Msg` 传输的 $(z_1^{(i,m)}, z_2^{(i,m)})$ 为**精确带符号整数**（规范定长 `int32` 编码，不模 $q$），所有相加与范数判断均在整数上完成；验算 $A z_1^{(j)} + z_2^{(j)} \equiv w^{(j)} + c T^{(j)} \pmod q$ 时再模 $q$ 约简。

### 3.2 FIPS 204 基准参数

| 参数 | ML-DSA-44（`v0.5` **支持**） | ML-DSA-65（`v0.5` **支持**） | ML-DSA-87（`v0.5` **不支持**） |
| :--- | :---: | :---: | :---: |
| 矩阵维度 $(k, \ell)$ | $(4, 4)$ | $(6, 5)$ | $(8, 7)$ |
| 总维数 $D = 256(\ell+k)$ | $2048$（$d_1=1024, d_2=1024$） | $2816$（$d_1=1280, d_2=1536$） | $3840$ |
| 标准私钥界 $\eta$ / $\tau$ / $\beta$ | $2$ / $39$ / $78$ | $4$ / $49$ / $196$ | $2$ / $60$ / $120$ |
| $\gamma_1$ / $\gamma_2$ / $\omega$ | $2^{17}$ / $95232$ / $80$ | $2^{19}$ / $261888$ / $55$ | $2^{19}$ / $261888$ / $75$ |
| 挑战种子 $|\tilde{c}|$ / `PackW1` 编码 | $32\text{ B}$ / $6\text{ bit/coeff}$ ($768\text{ B}$) | $48\text{ B}$ / $4\text{ bit/coeff}$ ($768\text{ B}$) | $64\text{ B}$ / $4\text{ bit/coeff}$ ($1024\text{ B}$) |
| 公钥 / 展开私钥 / 签名长度 | $1312\text{ B}$ / $2560\text{ B}$ / $2420\text{ B}$ | $1952\text{ B}$ / $4032\text{ B}$ / $3309\text{ B}$ | $2592\text{ B}$ / $4896\text{ B}$ / $4627\text{ B}$ |

### 3.3 `ML-DSA-44` 与 `ML-DSA-65` 已验算参数配置与谱筛选规则（`R2-01`）

> [G-03 估值和原始输出](audit/G03_ESTIMATES.zh-CN.md)将下表简化值与固定版本的 i.i.d. 模型对照，分别列出标准参数、公开单分片目标和假设隐藏逐方公开值时的聚合近似。筛选论证给出特定前提下的事件概率界。

#### 修正后的 $X^n+1$ 本原根与确定性 Parseval 谱筛选（`R2-01` 修复）
取 $X^n + 1 = 0$（$n=256$）的 $n$ 个精确复根：
$$\zeta_j = e^{i\pi(2j+1)/n}, \qquad j = 0, \dots, n-1 \qquad (\zeta_j^n = e^{i\pi(2j+1)} = -1)$$
*（注：`v0.2` 误写作除以 $2n$，导致 $\zeta_j^n = \pm i \neq -1$，无法对角化否定循环卷积。）*

记未归一化评估 $p(\zeta_j) = \sum_{u=0}^{n-1} p_u \zeta_j^u$，定义频点加权能量：
$$S_j = \frac{1}{\nu^2}\sum_{a=0}^{\ell-1} |s_{1,a}^{(i)}(\zeta_j)|^2 + \sum_{b=0}^{k-1} |s_{2,b}^{(i)}(\zeta_j)|^2, \qquad B_{\text{spec}}(s^{(i)}) := \sqrt{\tau \cdot \max_{0 \le j < n} S_j}$$
在精确算术下，Parseval 恒等式保证对**所有**合法挑战 $c$（$\|c\|_2^2 = \tau(\text{profile})$，其中 ML-DSA-44 为 $39$、ML-DSA-65 为 $49$）均有：
$$\|(c s_1^{(i)}, c s_2^{(i)})\|_{\nu, 2}^2 = \frac{1}{n} \sum_{j=0}^{n-1} |c(\zeta_j)|^2 S_j \le \tau(\text{profile}) \max_{0 \le j < n} S_j = B_{\text{spec}}(s^{(i)})^2$$

- **确定性有限精度筛选与跨构建恢复合同**：
  - **保守性**：固定采用纯 Go IEEE-754 `float64` 的**冻结旋转因子表（twiddle）+ 固定蝶形顺序的 512 点零填充基-2 Cooley-Tukey FFT 奇频点 $2j+1$** 计算 $\widehat{B}_{\text{spec}}(s^{(i)})$，并强制执行 $\widehat{B}_{\text{spec}}(s^{(i)}) \le B_{\max} - 10^{-3}$。
  - **Default KS2 的附加能量条件 (E)**。令 $U_i=\|s_i\|_2^2$。根和子路径均须通过原谱筛选，并按整数检查 $98(U_1+36U_2)\le36\cdot690^2$，即 $U_1+36U_2\le174893$。失败时清除候选并推进计数器。保存计数器恢复、解码和使用前复查 (E)，失败返回 `ErrInvalidMessage`，不重新搜索。KS1、44 和 ExportCompat 保持原规则。见[套件标识](audit/STAGE1_BATCH3.zh-CN.md)和[证明 §4.7](SECURITY_PROOF.zh-CN.md)。下表的实测通过率只覆盖原谱筛选。
  - **恢复一致性**：因不同编译器/CPU/FMA 指令可能在阈值边界附近产生微小差异，**确定性恢复禁止仅靠“从 `ctr = 0` 重跑 FFT 筛选”作为唯一手段**。`KeyShare` 与备份元数据须额外持久化被选中的 `ctr`（`rootCtr` / 子路径 `pathCtr`），恢复时直接按该 `ctr` 生成分片并核验 $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$（并配合冻结 FFT 的跨构建黄金测试向量）。
- **强制谱界回归测试向量**：
  - **`ML-DSA-65`（`R2-01`）**（$n=256, \tau=49, s_1=0$）：$s_2$ 单非零多项式 $s(X) = -2 + X^{64} - X^{128} - X^{192}$，挑战 $c(X) = \sum_{j=0}^{15} X^j (-1 + X^{128} - X^{192}) + X^{16}$（权重 49），精确整数卷积范数 $= \sqrt{599} \approx 24.474477 \le$ 修正后谱上界 $24.903531$。
  - **`ML-DSA-44`（`44-P2-02`）**（$n=256, \tau=39, \nu=2$）：$s_1[0] = 2$ 为常数多项式、其余 $s_1/s_2$ 分量全为零，挑战 $c(X) = 1 + X + \dots + X^{38}$（权重 39），精确加权卷积范数平方 $\|(c s_1, c s_2)\|_{\nu, 2}^2 = 39 \cdot 2^2 / 2^2 = 39 = B_{\text{spec}}^2$（误用 $\tau = 49$ 会将 $\widehat{B}_{\text{spec}}$ 放大 $\sqrt{49/39} \approx 1.1209$ 倍）。

#### 参数配置与实验查询预算对照（$Q_{\text{sign}} \le 2^{30}$）

| 属性 / 指标 | `ML-DSA-44`（`MLDSA44`，Solana / Tron 主配置） | `ML-DSA-65-Default`（**主配置**） | `ML-DSA-65-ExportCompat`（**显式可选**） |
| :--- | :--- | :--- | :--- |
| **分片分布与确定性筛选** | $[-2, 2]$ 均匀（$\eta_{\text{share}}=2$），$\widehat{B}_{\text{spec}} \le 580 - 10^{-3}$（$\tau=39$） | $[-2, 2]$ 均匀（$\eta_{\text{share}}=2$），$\widehat{B}_{\text{spec}} \le 690 - 10^{-3}$（$\tau=49$），KS2 另加 (E) | $\{-1, 0, 1\}$ 三元（$\eta_{\text{share}}=1$），$\widehat{B}_{\text{spec}} \le 405 - 10^{-3}$（$\tau=49$） |
| **谱筛选通过率 / 单侧 99% 下限 p / −log₂ p（bit）** *（[G-03 §4](audit/G03_ESTIMATES.zh-CN.md)，各 20,000 次 MC，单方统计估计）* | 98.765% / 0.985709 / 0.02077 | 97.800% / 0.975466 / 0.03584 | 98.680% / 0.984799 / 0.02210 |
| **标准单方参考基线** *（同口径简化 primal-uSVP/GSA；前导 $0.292\beta$ 启发式，非 NIST 安全等级直接换算）* | $\beta_{\text{BKZ}} \approx 424$（~123.8 bit 经典 core-SVP，$\eta=2$） | $\beta_{\text{BKZ}} \approx 624$（~182.2 bit 经典 core-SVP，$\eta=4$） | $\beta_{\text{BKZ}} \approx 624$（~182.2 bit 经典 core-SVP，$\eta=4$） |
| **单分片、单目标攻击工作量参考** *（两方共谋后剩一个目标，逐方 $T^{(i)}$ 公开时也可针对单个分片；未筛选简化 primal-uSVP/GSA，i.i.d. dual/hybrid 结果和条件化限制见 G-03）* | $\beta_{\text{BKZ}} \approx 424$（~123.8 bit，仅在该未筛选简化模型下与标准 ML-DSA-44 同值——**不作完整安全性等强声明**） | $\beta_{\text{BKZ}} \approx 566$（~165.3 bit，**较标准 ML-DSA-65 低约 17 bit** / 含 $\log_2(8d)$ ~179.6 bit） | $\beta_{\text{BKZ}} \approx 519$（~151.5 bit，**较标准 ML-DSA-65 低约 31 bit** / 含 $\log_2(8d)$ ~165.8 bit —— **降低强度**） |
| **单分片 T，MATZOV/GSA 六项最低 log₂(rop)** *（[G-03 §3](audit/G03_ESTIMATES.zh-CN.md)，与上行 Core-SVP 口径不同，不能直接换算）* | 148.044 (bdd) | 186.658 (dual_hybrid) | 172.050 (dual_hybrid) |
| **仅在全部逐方 $T^{(i)}$ 保密时的聚合秘密参考值** *（同口径 primal-uSVP/GSA，不代表公开 transcript 下的安全主张）* | 3 个 $[-2,2]$ 均匀分片求和（方差 $6$）：**$\beta_{\text{BKZ}} \approx 466$（~136.1 bit，仅在该受限模型下高于标准 ML-DSA-44 +12.3 bit）** | 3 个 $[-2,2]$ 均匀分片求和（方差 $6$，仅在该受限模型下接近标准 $\eta=4$ 方差 $6.67$） | 3 个三元分片求和（方差 $2$）：**$\beta_{\text{BKZ}} \approx 566$（~165.3 bit，仅在该受限模型下较标准低约 17 bit）** |
| **$\nu$ / 连续拒绝半径 $r$ / 外层半径 $r'$** | $\nu=2$ / $r = 305{,}000$ / $r' = 305{,}192$ | $\nu=6$ / $r = 480{,}000$ / $r' = 480{,}195$ | $\nu=6$ / $r = 470{,}000$ / $r' = 470{,}115$ |
| **并行槽位数 $K$ / 最大批数 `MaxBatches`** | $K = 32$ / `MaxBatches = 32` | $K = 16$ / `MaxBatches = 32` | $K = 10$ / `MaxBatches = 16` |
| **本地 Round 2 不同开启槽上限 $L = \text{MaxBatches} \cdot K \cdot Q_{\text{sign}}$（$Q_{\text{sign}} = 2^{30}$）** *（持久记账时计入无响应的开启）* | $L = 1024 \cdot 2^{30} = 2^{40}$ | $L = 512 \cdot 2^{30} = 2^{39}$ | $L = 160 \cdot 2^{30}$ |
| **理想膨胀比 $M$ / 完全包含时的单方接受率参考值 $1/M$（见 [G-02 §4.4](SECURITY_PROOF.zh-CN.md)）** | $M = 3.629$（$1/M = 0.276$） | $M = 3.139$（$1/M = 0.319$） | $M = 1.992$（$1/M = 0.502$） |
| **球冠参数 $\phi$ / $\log_2(\epsilon)$** *（统一公式并保守外取）* | $\phi = 3.029$（$\phi_{\min} \approx 3.0286$） / $\log_2(\epsilon) \le -175.8$ | $\phi = 3.547$（$\phi_{\min} \approx 3.5468$） / $\log_2(\epsilon) \le -173.5$ | $\phi = 3.527$（$\phi_{\min} \approx 3.5267$） / $\log_2(\epsilon) \le -175.5$ |
| **最多 $L$ 个 Round 3 槽的局部理想实数 $z$/ABORT 组合界** *（不含任何已公开的 $w$，包括仅进行到 Round 2 的公开，也不含有限精度误差）* | $\le \mathbf{2^{-136.6}\text{ bits}}$ | $\le \mathbf{2^{-135.0}\text{ bits}}$ | $\le \mathbf{2^{-137.6}\text{ bits}}$ |
| **Theorem A.1 加法平滑诊断项** *（早期论文附录参考；非完整证明）* | $\le \mathbf{2^{-133.0}}$ | $\le \mathbf{2^{-131.7}}$ | $\le \mathbf{2^{-135.2}}$ |
| **接收方整数范数界** | $\delta_{\text{round}} = 17.8885$：加权 $L_2 \le 305{,}020$；分块 $L_2$：$\|z_1^{(j)}\|_2 \le 520{,}000$（$\le 2^{-176.0}$/槽）、$\|z_2^{(j)}\|_2 \le 260{,}000$（$\le 2^{-175.9}$/槽）；防溢出/格式 $\ell_\infty$：$\|z_1^{(j)}\|_\infty \le 165{,}000$、$\|z_2^{(j)}\|_\infty \le 82{,}500$（各 $\le 2^{-106.23}$/槽）；合并诚实误判 $\le 2^{-105.23}$/槽（$\le 2^{-65.23}$/全生命周期） | $\delta_{\text{round}} = 19.8214$：加权 $L_2 \le 480{,}020$；分块 $L_2$：$\|z_1^{(j)}\|_2 \le 2{,}280{,}000$（$\le 2^{-128.7}$/槽）、$\|z_2^{(j)}\|_2 \le 400{,}000$（$\le 2^{-103.9}$/槽）；防溢出/格式 $\ell_\infty$：$\|z_1^{(j)}\|_\infty \le 650{,}000$、$\|z_2^{(j)}\|_\infty \le 110{,}000$；合并诚实误判 $\le 2^{-99.60}$/槽（$\le 2^{-60.60}$/全生命周期） | $\delta_{\text{round}} = 19.8214$：加权 $L_2 \le 470{,}020$；分块 $L_2$：$\|z_1^{(j)}\|_2 \le 2{,}280{,}000$（$\le 2^{-173.1}$/槽）、$\|z_2^{(j)}\|_2 \le 400{,}000$（$\le 2^{-152.4}$/槽）；防溢出/格式 $\ell_\infty$：$\|z_1^{(j)}\|_\infty \le 650{,}000$、$\|z_2^{(j)}\|_\infty \le 110{,}000$；合并诚实误判 $\le 2^{-104.42}$/槽（$\le 2^{-67.10}$/全生命周期） |
| **诚实执行模型外推指标** *（理想球 + 独立均匀 $w, t_0$；不适用恶意中止）* | $E[h] \approx 80.8$, `p_slot ≈ 0.0102`, `p_batch ≈ 0.279`（平均 3.59 批）, `p_fail_model(32) ≈ 2.89e-5` | $E[h] \approx 53.3$, `p_slot ≈ 0.0200`, `p_batch ≈ 0.277`, `p_fail_model(32) ≈ 3.17e-5` | $E[h] \approx 52.8$, `p_slot ≈ 0.0820`, `p_batch ≈ 0.575`, `p_fail_model(16) ≈ 1.14e-6` |
| **每批单方 Round 2 / Round 3 帧体积** | R2：`132,164 B`（`129.1 KiB`，单槽 4096B）；R3（单通过槽 8,192 B）：平均 ~`70.6 KiB` / 上限 `262,180 B`（`256.0 KiB`） | R2：`98,884 B`（`96.6 KiB`，单槽 6144B）；R3（单通过槽 11,264 B）：平均 ~`56.1 KiB` / 上限 `180,244 B`（`176.0 KiB`） | R2：`61,828 B`（`60.4 KiB`，单槽 6144B）；R3（单通过槽 11,264 B）：平均 ~`55.2 KiB` / 上限 `112,654 B`（`110.0 KiB`） |
| **标准 FIPS 204 验签 / 标准私钥导出** | 100% 兼容 `mldsa44` / 扩展导出（Mode B 2560B 仅测试） | 100% 兼容 `mldsa65` / 扩展导出（Mode B 4032B 仅测试） | 100% 兼容 `mldsa65` / **支持原生 4032B 导出** |

> **统一球冠与预算计算规则（`44-P2-04`）**：各档位严格按 $\phi_{\min} = \frac{2 r B_{\max}}{r'^2 - r^2 - B_{\max}^2}$ 计算引理等号点，再向上取整到 3 位小数 $\phi = \lceil 10^3 \phi_{\min} \rceil / 10^3$ 以确保 $r'^2 \ge r^2 + B_{\max}^2 + \frac{2 r B_{\max}}{\phi}$ 成立；随后在同一保守 $\phi$ 下计算 $\epsilon = \frac{1}{2} I_{1 - 1/\phi^2}\!\left(\frac{D+1}{2}, \frac{1}{2}\right)$ 及 $L \log_2(1 + \epsilon/(M-1))$、$L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon}$，全部按保守方向（向 0）外取保留 1 位小数。
>
> **档位设计说明与安全强度警示（`OP-P1-B` + `ML-DSA-44` + `44-P2-03`）**：
> - **`ML-DSA-44` 仅设单一主配置**：标准 `ML-DSA-44` 的 $\eta = 2$，即使三方采 $\{-1,0,1\}$ 求和仍落入 $[-3,3] > 2$，既无法打包标准 2560B 私钥又会把 2 方共谋强度降至 $\beta_{\text{BKZ}} \approx 387$（~113.0 bit）。因此 **`ML-DSA-44` 仅启用 `MLDSA44`（$\eta_{\text{share}} = 2$）**。在未筛选秘密的同口径简化 primal-uSVP/GSA 估算中，2 方共谋后剩余实例与标准 ML-DSA-44 得到相同 $\beta \approx 424$（~123.8 bit 前导 core-SVP，非 NIST 安全等级直接换算）；筛选后分布及完整 transcript 下的总体安全强度尚待评估（§9），当前不作完整安全性零降级声明。
> - **`ML-DSA-65` 双配置**：两套 3-of-3 配置均不等价于标准单方 ML-DSA-65（$\eta=4, \beta_{\text{BKZ}} \approx 624, \sim 182.2\text{ bit}$）。`ML-DSA-65-ExportCompat`（$\eta_{\text{share}}=1$）的 ~165.3 bit 仅为全部逐方 $T^{(i)}$ 保密时的聚合秘密参考值；在 `PartyPublicT` 公开时，未筛选单分片单目标参考为 ~151.5 bit（也是两方共谋后剩余目标的参考值）。这些是简化攻击工作量估值，不是经证明的安全下限。`ExportCompat` 仅用于显式选择的测试与迁移场景，主配置仍为 `ML-DSA-65-Default`；Mode B 不得迁移真实生产资产私钥（§2.3）。

---

## 4. 密钥生成协议（KeyGen）

下列公式适用于 v1。v2 建钥以 `KeySuiteID` 取代旧套件，域改为 `/v5`，根上下文在套件后、钱包前加入来源字节 1。KS2 仍用 `MLDSAKS1`，版本为 2，在来源与参与方之间加入 32 字节套件和 32 字节参数哈希。v2 不允许 Mode B。旧分片保留原始字节。

### 4.1 模式 A：无 Dealer 3-of-3 DKG（显式 4 阶段）

- **Phase 1 — `CommitSeeds`**：生成 32B $\rho^{(i)}, \text{cc}^{(i)}, \text{salt}_{\text{seed}}^{(i)}$（不提前采秘密），广播 64B 承诺：
  $$\text{com}_{\text{seed}}^{(i)} = \text{SHAKE256}\big(\text{"mldsa-tss/dkg-p1/v4"} \parallel \text{suiteID} \parallel \text{walletInstanceID} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_{\text{seed}}^{(i)} \parallel \rho^{(i)} \parallel \text{cc}^{(i)},\; 64\big)$$
- **Phase 2 — `RevealSeeds`**：计算 64B $\text{EchoSeedComHash} = \text{SHAKE256}(\text{"mldsa-tss/dkg-echo1/v4"} \parallel \dots,\; 64)$ 并广播 $(\rho^{(i)}, \text{cc}^{(i)}, \text{salt}_{\text{seed}}^{(i)}, \text{EchoSeedComHash})$。
- **Phase 3 — `CommitT`**（收齐 Phase 2 后执行）：
  1. 校验三方 `EchoSeedComHash` 一致（否则 `ErrEquivocationDetected`）及 $\text{com}_{\text{seed}}^{(j)}$ 一致（否则 `IdentifiableAbort(j)`）；
  2. 计算 $\rho = \text{SHAKE256}(\text{"mldsa-tss/rho/v4"} \parallel \rho^{(1)} \parallel \rho^{(2)} \parallel \rho^{(3)},\; 32)$、$\text{chainCode} = \text{SHAKE256}(\text{"mldsa-tss/cc/v4"} \parallel \dots,\; 32)$、$\text{keyContext} = \text{SHAKE256}(\text{"mldsa-tss/key-ctx/v4"} \parallel \text{suiteID} \parallel \text{walletInstanceID} \parallel \text{orderedPartyIDs} \parallel \rho \parallel \text{chainCode},\; 32)$；
  3. **锁定上下文后再派生/采样秘密（`F-01` 修复）**：递增 $\text{ctr} = 0, 1, \dots$：
     - 打开 **`SHAKE256-XOF` 流式读取器**，输入种子 $\text{"mldsa-tss/share/v4"} \parallel \text{rootSeed}^{(i)} \parallel \text{uint8}(i) \parallel \text{keyContext} \parallel \text{uint32BE}(4) \parallel \text{"root"} \parallel \text{uint32BE}(\text{ctr})$（非助记词模式用 `crypto/rand`）；
     - 按固定**先多项式后系数（polynomial-major, coefficient-major）**遍历顺序，逐字节拒绝抽样并做显式有符号映射：
       ```text
       b = xof.ReadByte()          // 每次确实消费 1 字节，包括被拒绝字节
       t = b & mask                // eta_share=2 用 0x07；eta_share=1 用 0x03
       if t > 2*eta_share: 拒绝并继续读取
       coeff = int32(eta_share) - int32(t)   // t=0..2*eta_share 映射为 +eta_share..-eta_share
       ```
       随后从同一 XOF 流读取 32B 作为 $K^{(i)}$。（若 `ctr` 溢出 `uint32`，返回 `ErrCounterOverflow`。）
     - 取首个满足 $\widehat{B}_{\text{spec}}(s^{(i)}) \le B_{\max} - 10^{-3}$ 且通过 §3.3 适用能量检查的 $\text{ctr}$，并将 **`rootCtr = ctr` 持久化进 `KeyShare`**。
  4. 计算 $T^{(i)} = A s_1^{(i)} + s_2^{(i)} \pmod q$，采样 32B $\text{salt}_T^{(i)}$，广播 64B $\text{com}_T^{(i)} = \text{SHAKE256}(\text{"mldsa-tss/dkg-p3/v4"} \parallel \text{keyContext} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_T^{(i)} \parallel \text{PackModQ}(T^{(i)}),\; 64)$。
- **Phase 4 — `RevealT` 与 `Finalize`**：广播 $(T^{(i)}, \text{salt}_T^{(i)}, \text{EchoTComHash})$；校验 `EchoTComHash` 与全部 $\text{com}_T^{(j)}$ 后聚合 $t, t_1, t_0, \text{pk}, tr = \text{SHAKE256}(\text{pk}, 64)$。
- **DKG 线协议 `Payload` 字节布局（`RoundMessage.Payload`）**：
  - `Phase 21`（`CommitSeeds`，`64 B`）：`com_seed^(i) (64B)`
  - `Phase 22`（`RevealSeeds`，`160 B`）：`rho^(i) (32B) || cc^(i) (32B) || salt_seed^(i) (32B) || EchoSeedComHash (64B)`
  - `Phase 23`（`CommitT`，`64 B`）：`com_T^(i) (64B)`
  - `Phase 24`（`RevealT`，`4*k*n + 96 B` —— ML-DSA-44 为 `4192 B`，ML-DSA-65 为 `6240 B`）：`PackModQ(T^(i)) (4*k*n B) || salt_T^(i) (32B) || EchoTComHash (64B)`

### 4.2 模式 B：Trusted Dealer 拆片与外部私钥导入
- 将 32B 种子或标准 FIPS 204 私钥 $\text{sk} = (\rho \parallel K \parallel tr \parallel s_1 \parallel s_2 \parallel t_0)$（`MLDSA44` 为 `2560 B`，`MLDSA65Default` 为 `4032 B`）拆分为 3 份 `[-2, 2]` 加法分片并通过对应 profile 的谱筛选。
- **导入校验与 `K` 保留**：`SplitStandardPrivateKey` 导入时重算 $t = A s_1 + s_2 \pmod q$、$(t_1, t_0') = \text{Power2Round}(t)$ 与 $tr' = \text{SHAKE256}(\text{pk}', 64)$，若 $t_0' \neq t_0$ 或 $tr' \neq tr$ 直接拒绝；同时对原私钥的 `K` 做 3 方 XOR 拆分存入 `prfKeyShare`（$K^{(1)}, K^{(2)} \xleftarrow{\$} \{0,1\}^{256}$，$K^{(3)} = K \oplus K^{(1)} \oplus K^{(2)}$），确保重新导出时逐字节还原原私钥（`2560 B` 或 `4032 B`）。
- **适用边界**：已隔离至 `//go:build mldsa_testing`（`modeb_testing.go`），仅用于功能测试与 `circl` 交叉验证；默认生产构建（`modeb_disabled.go`）拒绝任何序列化或内存中的 `KeyOriginModeBImport` 分片，且严禁用于迁移真实生产资产私钥（第 2.3 节）。

### 4.3 本地持久化 `KeyShare` 结构与序列化
- **机密字段**：`s1Share`（$\ell \times n$ 带符号整数）、`s2Share`（$k \times n$ 带符号整数，受 `±eta_share` 约束）、`prfKeyShare`（$K^{(i)}$，32B —— **门限签名阶段不使用**，仅用于完整导出私钥时合成/还原 FIPS 204 `K` 字段）、可选 `rootSeed`（用后清零，静态加密存储）。
- **公共元信息与上下文**：`origin`（通过只读访问器 `Origin() KeyOrigin` 暴露：`1=ModeADKG`、`2=ModeADerive`、`3=ModeBImport`［默认构建禁用，仅 `-tags mldsa_testing` 启用］）、`suiteID`、`profileID`、`parameterHash`（32B）、`walletInstanceID`、`orderedPartyIDs`、`partyID`、`shareCtr`（`uint32`：根分片为 `rootCtr`，子分片为 `pathCtr`）、`path`、`pathBytes`、`rho`、`chainCode`、`keyContext`、`t1`、`t0`、`tr`、`pk`（ML-DSA-44 为 `1312 B`，ML-DSA-65 为 `1952 B`）、`pkHash`、`partyPublicT`（按 `profile` 维度参数化）。
- **带版本号的规范持久化格式（`MLDSAKS1` v1）**：宿主**必须**对 `(*KeyShare).MarshalBinary()` 输出使用**认证加密（AEAD，如 AES-256-GCM 或 ChaCha20-Poly1305）**落盘保护（布局：`"MLDSAKS1" || uint8(1) || profile || origin || partyID || flags || uint32BE(shareCtr) || lenPrefixed(walletInstanceID) || lenPrefixed(pathBytes) || rho || chainCode || keyContext || pk (PKSize(profile)) || tr || PackModQ(T^(1..3)) (3*4*k*n B) || int8Vec(s1) (l*n B) || int8Vec(s2) (k*n B) || prfKeyShare [|| rootSeed]`）。向后 100% 兼容 `v0.4.4` `ML-DSA-65` 数据；`UnmarshalKeyShare` 加载时拒绝截断/尾部冗余、系数超 `eta_share`、非法路径/`origin`、默认构建中的任何 `KeyOriginModeBImport`（以及 `-tags mldsa_testing` 下模式 B 非零 `ShareCtr`）、`keyContext` 或子路径 `rho` 不匹配、带有 `rootSeed` 但不能在 `ShareCtr` 下确定性重生成 `(s1Share, s2Share, prfKeyShare)` 的损坏分片、$A s_1^{(i)} + s_2^{(i)} \not\equiv T^{(i)} \pmod q$ 以及不一致的 `PK`/`TR`。**AEAD 完整性边界说明**：`UnmarshalKeyShare` 的代数校验只覆盖本地分片 $T^{(i)}$ 与公开 $(t_1, \text{PK}, \text{TR})$（高位截断），**不覆盖**对端 `PartyPublicT` 的低 13 位、派生子密钥的 `Profile`/`WalletInstanceID`/`ChainCode`/`ShareCtr` 以及无 `rootSeed` 时的 `prfKeyShare`；若宿主不使用带认证的 AEAD 存储，磁盘比特篡改可绕过加载校验并在签名时冤枉诚实对端或误用参数集签名（`OP8-P2-1`/`OP8-P2-2`）。

---

## 5. 私钥导出与原生 `circl` 交叉验证

三方必须同代且来源相同。XK1 魔数后直接为 profile。XK2 按 `MLDSAXK2 || profile || origin || KeySuiteID || KeyParameterHash` 编码头部，后接从 `KeyContext` 开始的同布局正文。v2 使用 `export-K/v5`。两代均要求宿主对完整记录与预期身份做认证。

1. 收集三方 $(s_1^{(i)}, s_2^{(i)}, K^{(i)})$，校验上下文与元信息自洽（含规范 `PathBytes`、`PK == Pack(rho, t1)`、`TR == SHAKE256(PK, 64) == PKHash`、根 `keyContext` 或子 `rho_path`），整数求和并验证逐方 $|s^{(i)}|_\infty \le \eta_{\text{share}}$、$A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$ 与 $\text{Power2Round}(\sum T^{(i)}) == (t_1, t_0)$，随后按来源合成/还原 32B FIPS 204 `K` 字段：
   - **模式 A（`KeyOriginModeADKG` / `KeyOriginModeADerive`）**：
     $$K = \text{SHAKE256}\big(\text{"mldsa-tss/export-K/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel K^{(1)} \parallel K^{(2)} \parallel K^{(3)},\; 32\big)$$
   - **模式 B（`KeyOriginModeBImport`）**：
     $$K = K^{(1)} \oplus K^{(2)} \oplus K^{(3)}$$
     保证导出的标准私钥（ML-DSA-44 为 `2560 B`、ML-DSA-65 为 `4032 B`）与原始导入私钥**逐字节完全一致**（包括确定性签名行为）。
2. 满足 $\|s_1\|_\infty, \|s_2\|_\infty \le \eta$ 时导出标准 FIPS 204 私钥（显式可选的 `ExportCompat` 4032B，以及 `-tags mldsa_testing` 下的模式 B 2560B 或 4032B）；否则返回 `ErrExceedsStandardEta` 并按带符号 `int8` 扩展恢复格式（`"MLDSAXK1"`）导出；反序列化严格拒绝 `-128`、超出 `±3·eta_share` 的 `s`、超出 `(-4096, 4096]` 的 `t0`、非法 `PathBytes` 与代数不一致载荷。`CombineExportStandardPrivateKey` 与 `CombineExportExtendedKey` 均为**显式 opt-in 的 3-of-3 离线恢复接口**（在单机内存中重构完整私钥），在线签名节点严禁调用，调用方须立即清零返回值并要求宿主对 `MLDSAXK1` 强制使用 AEAD 加密落盘（AEAD 不防存储回滚）；
3. 原生 `circl`（`mldsa44.Verify` / `mldsa65.Verify`）验证全部 MPC 签名；`ExportCompat`（默认构建）与模式 B（`-tags mldsa_testing`）额外通过 `UnmarshalBinary` 做双向 `SignTo`/`Verify` 闭环验证。

---

## 6. 分布式硬化路径派生（`chainPath`）与助记词备份

子分片继承根的格式、密钥套件和 `KeyContext`。v1 保持下列域，v2 的 `hd-*` 和 `share` 使用 `/v5`。恢复使用已保存的计数器和本方公开 T，不重新搜索筛选边界。子记录不含根 rho，独立的 v2 恢复需可信根元数据。

0. **空路径与根种子检查**：若 `len(path) == 0`，必须立即返回 **`ErrEmptyPath`**（消除与根密钥 `pathBytes = uint32BE(0)` 配额键的编码冲突）。若当前 `KeyShare` 不含 `rootSeed`，调用确定性路径派生必须立即返回 **`ErrMissingRootSeed`**（严禁用全零种子替代；根密钥自身仍可正常签名）。
1. $\text{pathBytes} = \text{uint32BE}(\text{len}(path)) \parallel \text{uint32BE}(path[0]) \parallel \dots$（若 `len(path)` 溢出 `uint32` 返回错误）。
2. $\rho_{\text{path}} = \text{SHAKE256}(\text{"mldsa-tss/hd-rho/v4"} \parallel \text{keyContext} \parallel \text{pathBytes},\; 32)$，展开 $A_{\text{path}}$。
3. 递增 $\text{ctr}$ 打开 **`SHAKE256-XOF` 流式读取器**（种子 $\text{"mldsa-tss/share/v4"} \parallel \text{rootSeed}^{(i)} \parallel \text{uint8}(i) \parallel \text{keyContext} \parallel \rho_{\text{path}} \parallel \text{pathBytes} \parallel \text{uint32BE}(\text{ctr})$），按与 §4.1 完全相同的遍历、拒绝抽样与 `coeff = int32(eta_share) - int32(t)` 映射生成直至满足 $\widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$ 且通过 §3.3 适用的能量检查，并将 `ShareCtr = ctr`（`pathCtr`）与子公钥上下文一并持久化（或直接 `MarshalBinary` 落盘子分片）。
4. **2 阶段子公钥聚合（`Phase 11..12`）**：
   - **Phase 11（`CommitT`）**：采样 32B $\text{salt}_T^{(i)}$，广播 64B 承诺：
     $$\text{com}_{T,\text{path}}^{(i)} = \text{SHAKE256}\big(\text{"mldsa-tss/hd-p1/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_T^{(i)} \parallel \text{PackModQ}(T_{\text{path}}^{(i)}),\; 64\big)$$
     线协议 `Payload`（`64 B`）：`com_(T,path)^(i) (64B)`。
   - **Phase 12（`RevealT` + `EchoTComHash`）**：计算回显摘要：
     $$\text{EchoTComHash}_{\text{path}} = \text{SHAKE256}\big(\text{"mldsa-tss/hd-echo/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{sessionID} \parallel \text{com}_{T,\text{path}}^{(1)} \parallel \text{com}_{T,\text{path}}^{(2)} \parallel \text{com}_{T,\text{path}}^{(3)},\; 64\big)$$
     线协议 `Payload`（`4*k*n + 96 B` —— ML-DSA-44 为 `4192 B`，ML-DSA-65 为 `6240 B`）：`PackModQ(T_path^(i)) (4*k*n B) || salt_T^(i) (32B) || EchoTComHash_path (64B)`。
   - **Finalize**：校验 `EchoTComHash_path`（`ErrEquivocationDetected`）与各方承诺（`IdentifiableAbort(j)`）并聚合子公钥上下文。

---

## 7. 3-of-3 门限签名协议（`Sign`）

阶段 31–33 的线上载荷均为 `0x05 || SignSuiteID[32] || 帧体`。§7.4 所列帧体长度均需加 33 字节。依次检查双方外层、双方帧头、帧体。套件冲突以 `ErrSuiteMismatch` 终止且不归责。Round 1 冲突不扣费，后续冲突不退款。套件与租约代次均不进入配额键。

### 7.1 输入、入口域校验与消息预处理（`R3-01` 修复）
- **强制入口前置校验（创建 `SignSession` / 调用 `StartBatch()` 之前，严禁延后到 `Finalize`）**：
  - **纯 ML-DSA 模式（`NewPureSignSession(share, sessionID, msg, ctx)`）**：构造时必须立即校验 **`len(ctx) <= 255`**，不满足直接返回 **`ErrContextTooLong`**，**严禁采样 nonce 或发出任何 Round 1 承诺 / Round 3 部分响应**。（若仅靠 `uint8(len(ctx))` 截断，会导致 `ctx=256*'A', msg=""` 与 `ctx="", msg=256*'A'` 产生逐字节相同的 $\mu$ 编码别名。）
  - **外部 $\mu$ 模式（`NewExternalMuSignSession(share, sessionID, mu []byte)`）**：直接接收原始切片 `mu []byte`，在构造器内严格校验 **`len(mu) == 64`**（不满足返回 `ErrInvalidMuLength`，禁止预先截取或补零），随后拷贝至内部 `[64]byte`；禁止与 `msg`/`ctx` 混用或隐式自动切换模式。
  - **强制 `R3-01` 回归测试向量**：单测必须覆盖 `len(ctx) == 0`、`255`（正常进入协议）与 `256`（在 Round 1 前即拒绝）。
- **消息摘要 $\mu$**：纯 ML-DSA（已保证 `len(ctx) <= 255`）计算 $\mu = \text{SHAKE256}(tr \parallel \text{0x00} \parallel \text{uint8}(\text{len}(ctx)) \parallel ctx \parallel msg,\; 64)$；外部 $\mu$ 模式直接使用传入的 64B $\mu$。
- **串行执行**：同密钥严格串行分批运行（`b = 0, 1, ..., MaxBatches - 1`）。

### 7.2 代数结构与明确分离的 `DecomposeFIPS` / `MakeHint` 接口（`F-03`）
- 局部掩码 $w^{(i)} = A y_1^{(i)} + y_2^{(i)} \pmod q$，精确整数响应 $z_1^{(i)} = y_1^{(i)} + c s_1^{(i)}$、$z_2^{(i)} = y_2^{(i)} + c s_2^{(i)}$，满足 $A z_1^{(i)} + z_2^{(i)} - w^{(i)} \equiv c T^{(i)} \pmod q$ 与 $w' = w - (z_2 - c t_0) \pmod q$。
- **独立接口定义**：
  - `DecomposeFIPS(r, gamma2) -> (r1, r0)`（FIPS 204 Algorithm 36，高位在前）；
  - `MakeHintFIPS(z, r, gamma2)`（`z = f mod q, r = w'`）；
  - `MakeHintFromLowBits(z0ModQ, w1, gamma2)`（`circl` 优化接口：入参严格规定为规范模 $q$ 整数 `z0ModQ = (w0 - f) mod q` $\in [0, q)$ 与 `w1`）。
- **强制回归向量**：
  - `ML-DSA-65`（$\gamma_2 = 261{,}888$）：`(w=523776, w1=1, w0=0, f=261888) => h=1`；`(w=8118529=q-gamma2, w1=0, w0=-261888, f=0) => h=0`。
  - `ML-DSA-44`（$\gamma_2 = 95{,}232$）：`(w=190464, w1=1, w0=0, f=95232) => h=1`；`(w=8285185=q-gamma2, w1=0, w0=-95232, f=0) => h=0`。
  - 此外，Go 单元测试必须对 $\mathbb{Z}_q$ 中全部 $q = 8{,}380{,}417$ 个 $w$ 值在**两档 $\gamma_2$（`95,232` 下 `w1` 在 `43 <-> 0` 回绕；`261,888` 下 `w1` 在 `15 <-> 0` 回绕）**下穷举验证 `MakeHintFromLowBits` 与 `MakeHintFIPS` / `UseHint` 零不一致（含 `z0 = q - gamma2` 边界及 `f = gamma2 + 1` 对照组：`ML-DSA-44` 应产生 **`44`** 个恢复失败点，`ML-DSA-65` 应产生 **`16`** 个失败点；实现中绝不可把 `16` 计数或 `& 15` 回绕照搬到 ML-DSA-44）。

### 7.3 双层采样与拒绝采样规范（R2-02 加法路线及 V-01 待独立复核）

Layer A 定义连续参考实验，Layer B 按 [G-01 §3](audit/G01_SAMPLER.zh-CN.md) 使用定宽运算和精确判定。[G-02 定理 1](SECURITY_PROOF.zh-CN.md#21-定理-1--v5-有限精度的条件迁移)基于 G-01 §1 混合引理与 §4 格胞积分，在所列前提下迁移事件概率界。

- **Layer A — 理想实数参考模型（$\mathbb{R}^D$）**：
  - 精确连续 Drop-2 在 $\mathcal{E}_\nu(0, r')$ 上均匀采样 $\tilde{y}$，平移 $\tilde{z} = \tilde{y} + v$，连续内球拒采 $\|\tilde{z}\|_{\nu, 2} \le r$，然后释放 $z = \lfloor \tilde{z} + 0.5 \rfloor = \lfloor \tilde{y} + 0.5 \rfloor + v$，由 Rényi 数据处理不等式导出表 §3.3 局部 $(z, \text{ABORT})$ 组成界。
- **Layer B — v5 定宽实现**
  1. **Round 1**。按 [G-01 §2–3](audit/G01_SAMPLER.zh-CN.md) 路线 B 分段提议，直接使用 `crypto/rand`。44 取 F = 256，65 取 320。单坐标连续失败 4096 次以 `ErrSamplerExhausted` 中止，不回退。
  2. 每槽用 12 步 Newton 迭代归一化，量化 N 的首坐标模 4 余 1，其余坐标余 2。令 `y = floor(N/2^F + 1/2)`，按整数 y 计算 w。
  3. **Round 3**。仅接受时公开精确整数 `z = y + c*s`。用下式作整数判定，其中 r 为 `ProfileParams.R`。
     $$T=N+2^F(z-y),\quad \sum_j T_{1,j}^2+\nu^2\sum_j T_{2,j}^2\le(\nu r)^2\,2^{2F}.$$
  4. **接收方界**：验证规范整数加权 $L_2$ 范数 $\|z^{(j,m)}\|_{\nu, 2} \le R$（$R = r + 20$）、分块 $L_2$ 集中性上界（`Z1L2Cap`, `Z2L2Cap`）以及防溢出/格式 $\ell_\infty$ 上界（`Z1InfCap`, `Z2InfCap`：ML-DSA-65 为 `650k/110k` 与 `2,280k/400k`；ML-DSA-44 为 `165k/82.5k` 与 `520k/260k`），不改变诚实方 Round 3 的超球拒采判定域。

> **V-01 仍待闭合**。需复核证明、支持平台的时序和清零，并处理完整 transcript 中被拒槽位的公开信息。

> **G-02 证明义务**　在第 3 批的拟议预算中，`L` 只计不同的开启槽。仅走到 Round 1 的尝试需在 ROM 下单独论证未开启承诺的隐藏性，明确每槽独立 32 字节随机盐、承诺数、预言机查询数和相应损失。QROM 结论需另证。

> [G-02](SECURITY_PROOF.zh-CN.md) 依赖 [G-01](audit/G01_SAMPLER.zh-CN.md) 与宿主持久记账，单靠内存账本无法满足前提。

### 7.4 完整 3 轮签名流程

1. **Round 1（`Phase 31`: `CommitW`）**：运行 Layer B 步骤 1–2，槽位迁至 `R1Committed`，采样 32 字节 $\text{salt}^{(i,m)}$ 并广播 64B 承诺 `SHAKE256("mldsa-tss/sign-r1/v5" || signCtx || uint32BE(b) || uint32BE(m) || uint8(1) || uint8(i) || salt^(i,m) || PackModQ(w^(i,m)), 64)`。帧体（`4 + 64K B`）：`uint32BE(b) || com^(i,0) || ... || com^(i,K-1)`。
2. **Round 2（`Phase 32`: `RevealW + EchoComHash`）**：校验两份承诺帧，计算回显，按 §2.2 预留并消费后，进入 `Opened` 并返回 64B `EchoComHash = SHAKE256("mldsa-tss/sign-echo/v5" || signCtx || uint32BE(b) || Commitments^(1) || Commitments^(2) || Commitments^(3), 64)` 与揭露数据，其中 `Commitments^(j) = com^(j,0) || ... || com^(j,K-1)`（按槽位升序拼接全部 $K$ 条 64B 承诺，每方 $64K$ 字节）；帧体（`68 + K*(32 + 4*k*n) B` —— ML-DSA-44 为 `68 + 4128K B`，ML-DSA-65 为 `68 + 6176K B`）：`uint32BE(b) || EchoComHash (64B) || slot[0..K-1]: (salt^(i,m) (32B) || PackModQ(w^(i,m)) (4*k*n B))`。收齐后核验 `EchoComHash`（否则 `ErrEquivocationDetected`）与承诺（否则 `IdentifiableAbort(j)`），聚合 $w^{(m)}$，分解 $(w_1^{(m)}, w_0^{(m)}) = \text{DecomposeFIPS}(w^{(m)}, \gamma_2)$，并按 FIPS 204 计算 **$|\tilde{c}|$ 字节挑战种子**（ML-DSA-44 为 `32 B` / $\tau=39$，ML-DSA-65 为 `48 B` / $\tau=49$；不追加自定义字段）：
   $$\tilde{c}^{(m)} = \text{SHAKE256}\big(\mu \parallel \text{PackW1}(w_1^{(m)}),\; |\tilde{c}|\big),\qquad c^{(m)} = \text{SampleInBall}(\tilde{c}^{(m)}, \tau)$$
3. **Round 3（`Phase 33`: `Respond & Reject`）**：复核原租约，无需再次记账。随后计算精确整数 $z^{(i,m)}$、按 §7.3 第 3 步判定、清零秘密状态并广播；帧体：`uint32BE(b) || slot[0..K-1]: (拒绝为 uint8(0)，接受为 uint8(1) || int32LE(z1^(i,m)) (4*l*n B) || int32LE(z2^(i,m)) (4*k*n B))`（ML-DSA-44 为 `4096B + 4096B = 8192B`，ML-DSA-65 为 `5120B + 6144B = 11264B`）。
   - *Round 3 无回显说明（`P2-H`）*：Round 3 无一致性回显，恶意方发送不同 Round 3 响应可能导致诚实方一方出签、另一方重试（重新采样，无 nonce 重用）或触发追责；宿主应做分叉兜底（共享已出签名或对滞后会话调用 `Zeroize()`）。
4. **Finalize / Combine（`R3-02` 全槽遍历 + 防溢出 `int64` 范数检查）**：
   按 `m = 0 .. K-1` 顺序遍历**全部**候选槽：
   ```text
   for m = 0 .. K-1:
       if 任意对端 Accepted == false:
           continue // 正常局部拒采
       // 逐方防溢出整数范数检查 (R = r + 20) 与代数校验：
       // 1) 先把每个 int32 系数提升为 int64（严禁先对 int32 取 abs）；
       // 2) 预检所有坐标满足 |z1_j| <= Z1InfCap 与 |z2_j| <= Z2InfCap（ML-DSA-65 为 650k/110k，ML-DSA-44 为 165k/82.5k；仅作防溢出与畸形检查，非 DoS 防护）；
       // 3) 用 int64 计算并比较 sum1 = sum(z1_j^2) <= Z1L2Cap^2、sum2 = sum(z2_j^2) <= Z2L2Cap^2
       //    及 sum1 + nu^2*sum2 <= nu^2*R^2（可证无 int64 溢出，且可拦截 flat-z2 满额填充）；
       // 4) 校验 A*z1^(j,m) + z2^(j,m) == w^(j,m) + c^(m)*T^(j) (mod q)。
       if 任一逐方检查失败:
           return IdentifiableAbort(j)

       // 计算两个远端对端 z2 向量的未中心化余弦相似度（非中止遥测；v0.5 替代中心化 Pearson 以避免消掉共同常量偏置）。
       // dot、normA2、normB2 必须用 int64 累加，再先转 float64 后做乘法与开方（normA2*normB2 超过 int64 上限）；任一范数为 0 返回 0。
       if corr := uncenteredCosine(z2_peer1, z2_peer2); corr > 0.3 {
           记录 SuspectEvidence{Batch: b, Slot: m, Reason: "z2_corr", Z2Corr: corr}
       }

       // 聚合精确整数 z1^(m), z2^(m)，执行全局 FIPS 204 检查：
       if ||z1^(m)||_inf >= gamma1 - beta:
           记录 SuspectEvidence{Batch: b, Slot: m, Reason: "z1_inf", Coord: argmax, PartyContribs: [3]int32{...}} // 非中止遥测
           continue // 正常全局拒绝路径，继续检查下一槽 m+1
       if ||z2^(m) - c^(m)*t0||_inf > gamma2:
           continue // 正常全局拒绝，继续检查下一槽 m+1
       h^(m) = MakeHintFromLowBits((w0^(m) - (z2^(m) - c^(m)*t0)) mod q, w1^(m), gamma2)
       if weight(h^(m)) > omega:
           continue // 正常 hint 超重拒绝，继续检查下一槽 m+1

       sig = PackSig(cTilde^(m), z1^(m), h^(m))
       if !VerifyFIPS204(pk, msgOrMu, ctx, sig):
           return ErrInternalSelfVerifyFailed // 内部一致性错误；保留 Consumed 状态，绝不复用 nonce
       return sig

   if batch + 1 < MaxBatches:
       return retry = true
   return ErrMaxBatchesExhausted
   ```
   *（正常全局拒绝不是作恶证据，必须继续检查后续槽；自验失败须保留 `Consumed` 状态且严禁复用该槽随机数。）*

   - **接收方界、误判概率与固有不可追责 DoS 风险（`OP2-P1-A`、`OP3-W1/W2`、`ML-DSA-44`）**：
     - 逐方 $\ell_\infty$ 界（ML-DSA-65 为 `650k/110k`；ML-DSA-44 为 `165k/82.5k`）仅作**防 `int64` 溢出与畸形越界检查，不构成 DoS 防护**：因 $\gamma_1 - \beta \approx 9.7\sigma_1$，任何误判率可接受的 $\ell_\infty$ 上限都允许单坐标尖峰留在限内。分块 $L_2$ 界（ML-DSA-65 `2,280k/400k`；ML-DSA-44 `520k/260k`）可对满额 `flat-z2` 攻击确定性触发 `IdentifiableAbort(j)`。
     - 在 Layer A 下（计入 $0.5$ 取整余量与球冠分布），$\ell_\infty$ 与分块 $L_2$ 对诚实方的合并误判率为：`ML-DSA-44` 单槽 $\le 2^{-106.23}$（$\ell_\infty$）、$\le 2^{-175.88}$（$\|z_2\|_2$）、$\le 2^{-175.95}$（$\|z_1\|_2$），合并 **$\le 2^{-105.23}$/槽**、全生命周期 $L = 2^{40}$ 下 **$\le 2^{-65.23}$**；`ML-DSA-65-Default` 单槽 $\le 2^{-99.68}$（$\ell_\infty$）、$\le 2^{-103.87}$（$\|z_2\|_2$）、$\le 2^{-128.72}$（$\|z_1\|_2$），合并 **$\le 2^{-99.60}$/槽**、$L = 2^{39}$ 下 **$\le 2^{-60.60}$**；`ML-DSA-65-ExportCompat` 单槽 $\le 2^{-104.42}$（$\ell_\infty$）、$\le 2^{-152.41}$（$\|z_2\|_2$）、$\le 2^{-173.09}$（$\|z_1\|_2$），合并 **$\le 2^{-104.42}$/槽**、$L = 160 \cdot 2^{30}$ 下 **$\le 2^{-67.10}$**。
     - **固有残余 DoS、遥测盲区与 `44-P2-01` 常量偏置升级**：在完全合规响应下，**`z1` 尖峰攻击（$\ell_\infty$ 界内）会以接近 100% 概率触发 `ErrMaxBatchesExhausted`**；2 个共谋方在分块 $L_2$ 界内对齐 `z2` 符号，在 ML-DSA-65 下会显著降低单槽成功率（如从约 61% 降至 10–20%），在 ML-DSA-44 下若共同施加常量偏置 `y1 = 0`、`y2 = 8094 * 1`（`||y2||_2 = 259,008`、`||z2||_2 <= 259,588 < 260,000`），可通过所有逐方范数与代数校验，将 $E[h]$ 从约 `80.8` 推高至 `~101.7`、hint 通过率从 `~49%` 降至 **`~1.15%`**（理想 32 批耗尽率从诚实基线 **`~2.89e-5`**〔对应 `p_slot ≈ 0.0102`〕升至 **`~3.9%`**，此处仅单个诚实方承担 $1/M$ 局部拒采），均不会触发 `IdentifiableAbort`。须特别注意：**`"z1_inf"` 仅在 `z1` 超界时记录**，而**中心化 Pearson 相关系数会先减去各自均值（`corr(c*1 + u, c*1 + v) = corr(u, v)`）**，在随机挑战下对上述常量偏置攻击的实测值为**均值约 `0`、标准差约 `0.044`（低于 `0.3`）**，导致两类旧遥测均漏报。为此 **`v0.5` 将 `"z2_corr"` 遥测升级为未中心化余弦相似度** $\cos(z_2^{(a)}, z_2^{(b)}) = \langle z_2^{(a)}, z_2^{(b)} \rangle / (\|z_2^{(a)}\|_2 \|z_2^{(b)}\|_2)$（`8094` 用例实得 `~0.999999`）。实现**必须**先在 `int64` 中精确累加 `dot = sum(int64(a_j)*int64(b_j))`、`normA2 = sum(int64(a_j)^2)` 与 `normB2 = sum(int64(b_j)^2)`（上限 `1536 * 110,000^2 ≈ 1.86e13 << 2^63 - 1`），**先转为 `float64` 再计算 `float64(dot) / (math.Sqrt(float64(normA2)) * math.Sqrt(float64(normB2)))`**（严禁在 `int64` 中直接计算 `normA2 * normB2`，其可达 `~2e21–2.56e22 >> 2^63 - 1`），任一范数为 0 时返回 0。在 Layer A 独立各向同性向量假设下，其均值为 0、标准差为 $1/\sqrt{d_2}$（ML-DSA-44 $d_2 = 1024$ 为 `0.03125`，ML-DSA-65 $d_2 = 1536$ 为 `0.02552`），使 `> 0.3` 阈值在 ML-DSA-44 下位于 **`9.60σ`**（误报 $\le 2^{-74.1}$/槽）、在 ML-DSA-65 下位于 **`11.76σ`**（误报 $\le 2^{-109.3}$/槽）。**残余盲区与非中止契约**：即使升级为未中心化余弦，未触发 `"z1_inf"` 与 `"z2_corr"` 仍不能排除所有 hint 膨胀攻击（如两共谋方分别膨胀互不正交重叠的坐标子集使 $\langle z_2^{(a)}, z_2^{(b)} \rangle = 0$）；遥测异常绝不能自动等同 `IdentifiableAbort`，也绝不得据此收紧诚实方 Round 3 拒采域，宿主失败率告警/隔离监控（§9）仍须保留。单元测试必须纳入 **`44-P2-01` 常量偏置回归用例**（ML-DSA-44 下两恶意方取 `y1 = 0, y2 = 8094*1`，验证逐方校验全过、中心化 Pearson `< 0.3`、未中心化 `"z2_corr"` `> 0.99` 触发遥测且不触发 `IdentifiableAbort`、诚实拒采域保持不变），**以及满额防溢出边界测试**（输入取到 `Z2L2Cap` 上限的向量校验 `uncenteredCosine` 返回有限值 `≈ 1.0` 且无 `int64` 溢出）。若需第三方仲裁验证 `(w^(j), z^(j))`，宿主必须同时对 **Round 1、Round 2 与 Round 3** 帧签名。
   - **自验签接口说明（`OP2-P2-4`）**：已按 `go.mod` 锁定的 `github.com/cloudflare/circl v1.6.5`（`sign/mldsa/mldsa44` 与 `sign/mldsa/mldsa65`）源码核实：`Verify(pk, msg, ctx, sig)` 与 `SignTo` 为导出接口，而 **`VerifyMu` 与 `ComputeMu` 均未导出**。因此 `VerifyFIPS204` 在纯 ML-DSA 模式下调用官方 `mldsa44.Verify` / `mldsa65.Verify`，在外部 $\mu$ 模式下由本库按 `profile` 内部实现标准 FIPS 204 `ComputeMu` 与 `VerifyMu(pk, mu, sig)`（`ML-DSA.Verify_internal`），并以 `VerifyMu(pk, ComputeMu(tr, msg, ctx), sig)` 与 `circl v1.6.5` 做交叉测试以确保逐比特等价。

---

## 8. Go 纯状态机接口草案（API Draft）

`GetParams` 固定 v1，`GetParamsV2` 提供 v2。`ProfileParams`、`KeyShare`、`ExtendedRecoveryKey` 的 `FormatVersion()`、`KeySuiteID()` 和 `KeyParameterHash()` 返回值副本。v1 的新套件字段为零，v2 的旧字段为零。XK1 的 `Origin()` 为零。原恢复入口固定为 v1。`RecoverRootShareV2` 和 `RecoverDerivedShareV2` 需要经认证的 [RecoveryContextV2](../suite.go)，包括根 rho、来源和预期上下文。

```go
package mldsa

import "errors"

type Profile uint8

const (
	MLDSA65Default Profile = iota + 1 // profileID=1: eta_share=2, B_max=690, nu=6, r=480000, r'=480195, K=16, MaxBatches=32
	MLDSA65ExportCompat               // profileID=2: eta_share=1, B_max=405, nu=6, r=470000, r'=470115, K=10, MaxBatches=16 (opt-in)
	MLDSA44                           // profileID=3: eta_share=2, B_max=580, nu=2, r=305000, r'=305192, K=32, MaxBatches=32
	MLDSA87                           // v0.5 返回 ErrUnsupportedParameterSet
)

var (
	ErrUnsupportedParameterSet  = errors.New("mldsa: parameter set unsupported")
	ErrContextTooLong           = errors.New("mldsa: context string exceeds 255 bytes")
	ErrInvalidMuLength          = errors.New("mldsa: external mu must be 64 bytes")
	ErrEquivocationDetected     = errors.New("mldsa: peer commitment echo mismatch (equivocation)")
	ErrSlotAlreadyConsumed      = errors.New("mldsa: signing slot already consumed")
	ErrQuotaExhausted           = errors.New("mldsa: per-key query quota exhausted")
	ErrMaxBatchesExhausted      = errors.New("mldsa: max signing batches exhausted")
	ErrInternalSelfVerifyFailed = errors.New("mldsa: internal self-verify failed")
	ErrMissingRootSeed          = errors.New("mldsa: deterministic path derivation requires root seed")
	ErrEmptyPath                = errors.New("mldsa: derivation path must not be empty")
	ErrCounterOverflow          = errors.New("mldsa: counter or length overflow")
	ErrSuiteMismatch = errors.New("mldsa: incompatible suite")
	ErrLeaseLost = errors.New("mldsa: key lease lost or expired")
	ErrLeaseReleaseFailed = errors.New("mldsa: key lease release failed")
	ErrExceedsStandardEta       = errors.New("mldsa: summed share exceeds standard FIPS 204 eta")
	ErrMissingGuard             = errors.New("mldsa: non-nil shared SessionGuard is required")
	ErrConcurrentSessionActive  = errors.New("mldsa: another signing session is already active for this key")
	ErrInvalidMessage           = errors.New("mldsa: invalid protocol message")
	ErrModeBDisabled            = errors.New("mldsa: Mode B key shares are disabled in default production builds (requires -tags mldsa_testing)")
	ErrSessionTerminated        = errors.New("mldsa: session already completed or aborted")
)

type KeyOrigin uint8

const (
	KeyOriginModeADKG    KeyOrigin = 1
	KeyOriginModeADerive KeyOrigin = 2
	KeyOriginModeBImport KeyOrigin = 3 // 仅限功能测试与 circl 交叉验证（需 -tags mldsa_testing）
)

// 多档位公钥与 3-of-3 离线恢复私钥导出/导入接口（v0.5 起 PK/SK 按 ML-DSA-44 与 ML-DSA-65 尺寸参数化返回切片）：
func (k *KeyShare) Origin() KeyOrigin
func (k *KeyShare) PublicKeyBytes() []byte                                                  // v0.5 API Breaking：KeyShare.PK 由 [1952]byte 改为 []byte（ML-DSA-44 为 1312B / ML-DSA-65 为 1952B）
func (k *KeyShare) MarshalBinary() ([]byte, error)
func UnmarshalKeyShare(data []byte) (*KeyShare, error)
func CombineExportStandardPrivateKey(shares [3]*KeyShare) ([]byte, error)                   // Opt-in 3-of-3 离线恢复接口（v0.5 API Breaking：返回值改为 ([]byte, error)）
func CombineExportExtendedKey(shares [3]*KeyShare) (*ExtendedRecoveryKey, error)             // Opt-in 3-of-3 离线恢复接口（MLDSAXK1；静态需宿主 AEAD）
// 仅限测试构建标签的模式 B 拆片接口（//go:build mldsa_testing）：
func SplitFromSeed(profile Profile, seed [32]byte, walletInstanceID []byte) ([3]*KeyShare, error)          // v0.5 API Breaking：新增前置 profile 参数；仅 -tags mldsa_testing
func SplitStandardPrivateKey(profile Profile, skBytes []byte, walletInstanceID []byte) ([3]*KeyShare, error) // v0.5 API Breaking：新增前置 profile 参数；仅 -tags mldsa_testing

// SessionGuard 执行 §2.2 同密钥串行租约、不可回滚配额预留与原子批次消费屏障。
// 签名构造器强制要求传入非空且在同一方/同密钥跨会话复用的 SessionGuard（传入 nil 报 ErrMissingGuard）；
// SignSession 在 StartBatch 获取同密钥排他租约（并发会话报 ErrConcurrentSessionActive），并在完成、致命 abort 或 Zeroize 时由持有者释放。
// 宿主对放弃的会话必须调用 Zeroize()，持久化 guard 必须设置租约 TTL 上限；
// ReserveSession 对同一 sessionID 幂等，因此持久化 ConsumeBatch 必须执行 (keyContext, pathBytes, sessionID, batch) 唯一去重。
// batch < MaxBatches 由 SignSession 执行。
type SessionGuard interface {
	AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) (uint64, error)
	CheckKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64) error
	ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token, maxQ uint64) error
	ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64, batch uint32) error
	ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64) error
}

func NewInMemoryGuard() SessionGuard
func NewPureSignSession(share *KeyShare, sessionID [32]byte, msg, ctx []byte, guard SessionGuard) (SignSession, error)
func NewExternalMuSignSession(share *KeyShare, sessionID [32]byte, mu []byte, guard SessionGuard) (SignSession, error)

type PartyID uint8 // 1, 2, 3

type RoundMessage struct {
	SessionID [32]byte
	From      PartyID
	Phase     uint8
	Payload   []byte
}

// SuspectEvidence 记录罕见全局 z1inf 拒绝或 z2 对端相关系数异常时的非中止遥测证据
type SuspectEvidence struct {
	Batch         uint32
	Slot          uint32
	Reason        string   // "z1_inf" 或 "z2_corr"
	Coord         uint16   // Reason == "z1_inf" 时为越界 z1 坐标索引 [0, l*256)（ML-DSA-44 为 1024，ML-DSA-65 为 1280）
	PartyContribs [3]int32 // Reason == "z1_inf" 时为各方 z1^(j)[Coord] 精确值
	Z2Corr        float64  // Reason == "z2_corr" 时为两对端 z2 未中心化余弦相似度（> 0.3 触发，非中止遥测）
}

// DKGSession 驱动显式 4 阶段 DKG 状态机
type DKGSession interface {
	Phase1CommitSeeds() (RoundMessage, error)                      // 广播 com_seed
	Phase2RevealSeeds(p1 [2]RoundMessage) (RoundMessage, error)    // 计算 EchoSeedComHash 并揭露种子与盐
	Phase3CommitT(p2 [2]RoundMessage) (RoundMessage, error)        // 校验回显与种子承诺，锁定 keyContext，采样有界分片，广播 com_T
	Phase4RevealT(p3 [2]RoundMessage) (RoundMessage, error)        // 计算 EchoTComHash 并揭露 T 与盐
	Finalize(p4 [2]RoundMessage) (*KeyShare, error)                // 校验回显与 T 承诺，聚合 pk, t0, tr
	Zeroize()
}

// SignSession 驱动同密钥串行 + 原子 Consumed 状态的 3-of-3 签名状态机
type SignSession interface {
	StartBatch() (RoundMessage, error)                               // Round 1: CommitW
	AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error)
	ReplayRound2(batch uint32) (RoundMessage, error)
	AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error)
	CleanupErr() error
	Finalize(r3 [2]RoundMessage) (sig []byte, retry bool, err error) // 逐方校验 + 全局检查 + Fail-Closed 验签
	SuspectEvents() []SuspectEvidence                                // 返回 z1_inf 或 z2_corr > 0.3 时的非中止宿主遥测证据
	Zeroize()
}
```

---

## 9. `v0.5` 多档位扩展范围与上线前待闭合义务

基于源码的[威胁模型](THREAT_MODEL.zh-CN.md)和[送审范围／证据台账](AUDIT_SCOPE.zh-CN.md)区分当前实现与计划加固。安全分析视 `PartyPublicT` 为公开值；在逐方 $T^{(i)}$ 可得时，§3.3 的聚合秘密参考行不构成零共谋安全强度结论。单分片估值是攻击工作量参考，不是经证明的安全下限。库已实现 Round 2 记账、租约代次和原生 fuzz，宿主证据与审计确认待补。

在已验收的 `v0.4.4-proto-ready` `ML-DSA-65` 实现基础上，`v0.5-proto-ready` 补齐了面向 Solana `PQ Key Registry` 与 Tron `TIP-899` 的 **`ML-DSA-44`** 规范（含谱界、Rényi 预算、接收方范数界、`MakeHint` 全 $q$ 边界与多档位持久化/线协议参数化），就绪进入规格复审与代码多档位改造。

**上线前仍须闭合的正式义务**（不阻塞 `v0.5` 合成原型编码，但阻塞任何生产安全声明）：
1. 验证定点实现、有限精度证明和目标平台时序（`V-01`）。
2. 覆盖已公开/被拒承诺 $w$ 的完整 transcript 安全归约证明；
3. 复核 [G-03](audit/G03_ESTIMATES.zh-CN.md)，论证 i.i.d. primal/dual/hybrid 估值向筛选后分布的适用范围，显式覆盖 **`ML-DSA-44`**（$\eta_{\text{share}} = 2, \widehat{B}_{\text{spec}} \le 580 - 10^{-3}$）与 **`ML-DSA-65`**（$\eta_{\text{share}} \in \{1, 2\}, \widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$）的 hybrid 与 dual 攻击；
4. 宿主持久化不可回滚 `Consumed` 与 `Q_sign` 配额屏障（`ErrQuotaExhausted`，由持久化 `SessionGuard` 实现）端到端实现与审计、具体 DoS 告警隔离策略（诚实基线 `p_fail_model(32)`：ML-DSA-44 约 `2.89e-5`、ML-DSA-65-Default 约 `3.17e-5`，**连续 $N = 2$ 或 $3$ 次 `ErrMaxBatchesExhausted` 或 `"z1_inf"` / `"z2_corr"` `SuspectEvidence` 异常即告警并隔离该参与方组合**），以及需要第三方仲裁可转移证据时的 Round 1/2/3 全帧签名。
