# Threshold ML-DSA (3-of-3) 协议规格书（Protocol Specification）

[English](PROTOCOL_SPEC.md) | **简体中文**

- **文档状态**：`v0.4.4-proto-ready`（在 Opus 第四轮代码复审验收 `REVIEW-code-d0ce39f` 基础上闭合 3 项 P1 与 9 项 P2：明文披露 Mode B 单方泄露并禁止迁移真实资产私钥、新增带版本校验的 `KeyShare` 持久化序列化、补齐 Mode B 导入 `t0`/`tr` 一致性校验与 XOR 拆分原 `K` 实现逐字节往返导出，并完善接口契约与互操作线协议说明；就绪进入 Phase 3 宿主集成，**尚未获生产安全批准**，上线前待闭合义务见 §9）
- **目标模块**：`github.com/C18519898242/threshold-mldsa`（独立 Go 语言纯无 I/O 状态机密码库）
- **集成目标**：后续供 `mpc-node-api` 与 `go-mpc-sdk` 接入，并以未修改的官方 `github.com/cloudflare/circl/sign/mldsa` 作为标准验证参考

---

## 修订记录（`v0.4.2-proto-ready` -> `v0.4.4-proto-ready`）

| 审查编号 | 级别 | 核心修复与调整 | 对应章节 |
| :--- | :---: | :--- | :--- |
| **`d0ce39f` P1/P2** | P1 + P2（`v0.4.4`） | 披露 Mode B 单方互信息泄露（`0.352 bit/系数`，约 `992 bit`）并禁止迁移真实资产私钥（`P1-1`）；新增带版本号的 `KeyShare` 二进制持久化及加载全量代数/上下文校验（`P1-2`）；Mode B 导入校验 `t0`/`tr` 并以 3 方 XOR 保留原 `K` 实现逐字节导出一致（`P1-3`）；补齐放弃会话 `Zeroize` / durable 租约 TTL 与 `ConsumeBatch` 去重约束（`P2-A/B`）、Round 3 无回显导致宿主状态分叉说明（`P2-H`）、`PackModQ` 与 DKG/派生/签名全套 wire 布局（`P2-F`）、Phase 编号分段（`11..12`、`21..24`、`31..33`）与 `ErrSessionTerminated`（`P2-I`）。 | §2.1–§2.4, §4–§8 |
| **OP3-W1** | 措辞（`v0.4.3`） | 明确“接近 100% 触发 `ErrMaxBatchesExhausted`”仅针对 `z1` 尖峰攻击；2 个共谋方将 `z2` 范数控制在 `400,000` 内并对齐符号属于**显著降效（例如每槽成功率从约 61% 降至 10–20%）**，未必接近 100% 失败。 | §2.1, §7.4 |
| **OP3-W2 + Telemetry** | 措辞/加固（`v0.4.3`） | 明确 `"z1_inf"` `SuspectEvidence` 仅在 `z1` 无穷范数超界时记录，**推高 hint 数量的攻击不会留下 `"z1_inf"` 记录**；同时新增低开销、非中止的 **`z2` 对端相关系数遥测**（`Reason: "z2_corr"`）：诚实方计算两个对端 `z2` 向量的 Pearson 相关系数（诚实标准差 $\approx 0.026$），超过 `0.3` 即触发遥测记录。 | §2.1, §7.4, §8, §9 |
| **Host Guard API** | 设计（`v0.4.3`） | 在 §8 新增纯 Go **必选** `SessionGuard` 接口（`AcquireKeyLease`、`ReleaseKeyLease`、`ReserveSession`、`ConsumeBatch`，传入 `nil` 报 `ErrMissingGuard`）及单进程测试用 `NewInMemoryGuard()`，便于上层宿主（如 `mpc-node-api` ACID 事务）在不引入 I/O 耦合的前提下直接落盘执行 §2.2 串行租约、配额与消费屏障。 | §2.2, §8 |

*（上一轮 `v0.4.1 -> v0.4.2`（`OP2-P1-A`、`OP2-P2-4`）、`v0.4 -> v0.4.1`（`OP-P1-B`、`OP-P2-1..3`）与 `v0.3 -> v0.4` 修复均完整保留。）*

---

## 1. 目标与范围（Scope & Goals）

本规格书定义一套面向 **3 签 3（3-of-3）** 场景的后量子门限签名协议，底层密码原语对齐 **NIST FIPS 204（ML-DSA）**，协议构造参考 **Mithril（IACR ePrint 2026/013, *Efficient Threshold ML-DSA*）** 的 3-of-3 特化形态（纯加法秘密共享 + 不平衡超球面局部拒绝采样）。

### 核心设计目标

1. **纯 3-of-3 加法秘密共享**：所有签名均需 3 个参与方 $P_1, P_2, P_3$ 共同完成，消除系数膨胀。
2. **100% 兼容标准 FIPS 204 验证器**：产出的最终签名与单方 ML-DSA **逐比特兼容**，可直接通过未修改的 `github.com/cloudflare/circl/sign/mldsa` 验签。
3. **`v0.4` 收敛为 `ML-DSA-65` 双配置**：提供默认主配置 `ML-DSA-65-Default`（$\eta_{\text{share}} = 2$）与显式可选配置 `ML-DSA-65-ExportCompat`（$\eta_{\text{share}} = 1$）。`ML-DSA-44` 与 `ML-DSA-87` 在专用谱上界、Rényi 预算与完整 `lattice-estimator` 评估完成前于 `v0.4` 显式禁用（`ErrUnsupportedParameterSet`）。
4. **标准私钥导出与原生 `circl` 交叉验证**：`ML-DSA-65-ExportCompat` 与模式 B 支持导出标准 4032B FIPS 204 私钥；`ML-DSA-65-Default` 使用扩展恢复格式，签名均由原生 `circl` 验证。
5. **分布式硬化路径派生（`chainPath`）与助记词备份**：绑定不可变钱包上下文，一份根助记词配合公开上下文即可恢复全部历史子地址。
6. **纯无 I/O 状态机**：零网络、零数据库耦合。

---

## 2. 安全模型、矩阵与信任边界（Security Model, Matrix & Trust Boundaries）

### 2.1 分阶段安全矩阵（`v0.4`）

| 阶段 / 维度 | `v0.4` 安全模型 | 显式边界与限制说明 |
| :--- | :--- | :--- |
| **DKG（模式 A）** | **半诚实 / 遵守采样规范假设**（含 Commit-Reveal + Echo 防 Rogue-Key） | **不包含**格 ZK 范围/谱合规证明，**也不宣称** covert 检测概率；恶意 DKG 留待后续版本升级。 |
| **签名（`Sign`）** | **非诚实多数（$t_{\text{corrupt}} \le 2$）**主动敌手（给定合法 `KeyShare`） | Round 3 前通过 64B `EchoComHash` 消除诚实节点间的分叉错怪，配合 Round 3 代数、分块 $L_2$ 与加权 $L_2$ 校验实现**可识别中止**。逐方 $\ell_\infty$（`650,000 / 110,000`）仅作**防 `int64` 溢出与畸形超界保护（非 DoS 防护）**；分块 $L_2$ 上界（`||z1^(j)||_2 <= 2,280,000`、`||z2^(j)||_2 <= 400,000`）可确定性拦截 `flat-z2` 满额填充攻击（`IdentifiableAbort(j)`）。**Round 3 无回显异步性**：Round 3 无回显确认轮，恶意方给两个诚实方发送不同 Round 3 响应可能导致一方成功完成签名、另一方重试（重新采样，无 nonce 重用）或触发 `IdentifiableAbort`。**固有残余 DoS 风险**：因 $\gamma_1 - \beta = 524{,}092 \approx 9.7\sigma_1$ 且诚实 $E[h] \approx 53$ 逼近 $\omega = 55$，合规响应下 **`z1` 尖峰攻击（$\le 649{,}999$）会接近 100% 触发 `ErrMaxBatchesExhausted`**，而 **2 个共谋方在 `400,000` 内对齐 `z2` 符号会显著降低单槽成功率（如从约 61% 降至 10–20%）**，均不触发 `IdentifiableAbort`；防御依赖 `SuspectEvidence` 遥测（`"z1_inf"` 与 `"z2_corr"`）及宿主具体告警/隔离阈值（§7.4、§9）。宿主仅签名 Round 1 帧时仅提供 Round 1 出处与分叉证据；若需第三方运维/仲裁验证 `(w^(j), z^(j))`，宿主必须对 **Round 1、Round 2、Round 3** 全帧签名（仍不构成可靠广播协议）。 |
| **并发控制** | **同密钥严格串行签名** | `v0.4` **禁止**同 `KeyShare` 并发跑多个 `SignSession`；此限制主要用于保障 **nonce / `Consumed` / 配额的状态安全**（Commit-Reveal、`EchoComHash` 与诚实方自算 $c$ 已能防御 ROS 类并发攻击）；进程内原子 `Consumed` 防止重复调用，防回滚/快照重放需由宿主持久化不可回滚屏障保障。 |
| **查询预算** | **单密钥实验上限 $Q_{\text{sign}} \le 2^{30}$（会话预留模型）** | 按 `(keyContext, pathBytes)` 独立建账（根密钥取 `pathBytes = uint32BE(0)`）。每个新会话在 Round 3 前原子预留 **1 次 $Q_{\text{sign}}$**（耗尽报 `ErrQuotaExhausted`），失败/断连/换新 `sessionID` 重试均不退还；单个已预留会话内最多 `MaxBatches * K` 个槽不重复扣会话配额，保证 $L \le \text{MaxBatches} \cdot K \cdot Q_{\text{sign}}$。 |
| **侧信道 / 时序** | **浮点采样非常量时间声明** | `v0.4` 的 `float64` Box-Muller 采样**不具备常量时间保证**；生产化前须替换为定点数 / 常量时间采样。 |
| **静态 vs 自适应** | **基于静态腐败模型** | `v0.4` 不宣称一般自适应安全归约。 |

### 2.2 状态、配额与 Nonce 一次性安全边界
- 每个槽位严格遵循单调状态机：
  $$\texttt{Idle} \longrightarrow \texttt{R1Committed} \longrightarrow \texttt{R2Opened} \longrightarrow \texttt{Consumed}$$
- **原子消费、配额计费与防回滚边界**：
  1. 每个密钥身份 `(keyContext, pathBytes)`（根密钥 `pathBytes = uint32BE(0)`）维护各自不可回滚的会话配额计数器（上限 $Q_{\text{sign}} = 2^{30}$）。在会话首次进入 Round 3 释放响应前，宿主**必须预留 1 次 $Q_{\text{sign}}$**（耗尽报 `ErrQuotaExhausted`；失败、断连或换新 `sessionID` 重启均不退还）。
  2. 同时，在该会话任意批次的任意槽位读取 $(s_1^{(i)}, s_2^{(i)})$ 之前，仍必须先将该槽位原子标记为 `Consumed`——已预留会话绝不允许复用已消费槽位。
  3. **幂等预留 vs 批次去重与租约 TTL 契约**：`ReserveSession` 对同一 `(keyContext, pathBytes, sessionID)` 是幂等的（保证会话内重试批次不重复扣 $Q_{\text{sign}}$），因此持久化 `SessionGuard` 实现**必须**在 `ConsumeBatch` 中强制 `(keyContext, pathBytes, sessionID, batch)` 唯一约束（重复返回 `ErrSlotAlreadyConsumed`）并拒绝未预留会话，否则复用 `sessionID` 将绕过 $Q_{\text{sign}}$；此外，可重试的对端输入校验失败会保持租约持有，宿主对任何放弃的会话**必须**调用 `Zeroize()`，持久化实现**必须**设置租约 TTL 上限防止进程崩溃后永久锁死密钥。
  4. 内存 CAS/锁仅防同进程重入；**防御快照回滚、进程克隆或通过对象别名/复制重置配额，必须由宿主在发出 Round 3 响应前落盘按键 `(keyContext, pathBytes)` 索引的不可回滚消费与配额记录**。
- **清零 $(y^{(i,m)}, \delta_{\text{frac}}^{(i,m)})$ 是强制操作，不能替代 `Consumed` 状态**。

### 2.3 Trusted Dealer 与外部私钥导入边界（模式 B）
- 将标准 FIPS 204 私钥 $(s_1, s_2) \in [-4, 4]^D$ 的每个系数按 $\{(a, b, c) \in [-2, 2]^3 : a + b + c = s\}$ 均匀拆分，**即使只有单个参与方**也会泄漏条件秘密信息：若假设 $s$ 在 $[-4, 4]$ 均匀分布，单方获得的互信息为 $I(s; s^{(1)}) = 0.352\text{ bit/系数}$（全 $D=2816$ 系数共约 $992\text{ bit}$，约占 $1/3$ 熵，例如 $s=4 \implies \Pr[s^{(1)}=2]=1/2$），2 方共谋约 $1.05\text{ bit/系数}$（剩余约 $2.8\text{ bit/系数}$）。
- 因此，**严禁将模式 B 用于导入或迁移真实生产资产私钥**；在 `v0.4` 中模式 B 严格限用于**功能测试与原生 `circl` 交叉验证**（真实密钥须通过模式 A DKG 生成，除非后续引入宽范围掩码 profile）。

### 2.4 传输、承诺长度与规范 `suiteID` / `signCtx` 编码
- **承诺输出长度**：所有承诺与回显摘要统一使用 **`SHAKE256(..., 64)`**（64 字节 / 512 bit）。
- **`RoundMessage.Phase` 分段编号**：
  - 硬化路径派生（`DeriveSession`）：`11`（`CommitT`）、`12`（`RevealT`）；
  - DKG（`DKGSession`）：`21`（`CommitSeeds`）、`22`（`RevealSeeds`）、`23`（`CommitT`）、`24`（`RevealT`）；
  - 签名（`SignSession`）：`31`（`CommitW`）、`32`（`RevealW`）、`33`（`Respond`）——注意 §7.4 Round 1 的 `comWForSlot` 哈希内部绑定的轮次号仍固定为 `uint8(1)`。
- **规范序列化约定与分层**：
  - 长度、计数器、批次/槽位索引与路径元素统一用 `uint32BE`（如 `uint32BE(len(walletInstanceID)) || walletInstanceID`）；`profileID`、`partyID`、`round`、`phase`、`msgMode` 用 `uint8`；DKG、派生与签名哈希中的参与方编号统一编码为 `uint8(i)`；所有承诺盐值（`salt_seed^(i)`、`salt_T^(i)`、`salt^(i,m)`）统一为 **32 字节**；`Round3Msg` 传输的带符号多项式系数用规范 `int32LE`；**`PackModQ(VecK)` 将 $k \cdot n = 1536$ 个 $[0, q)$ 整数按每系数 4 字节 `uint32BE` 编码，共 `6144` 字节**。
  - **层次隔离与溢出保护**：FIPS 204 `MPrime` 固定使用单字节 `uint8(len(ctx))`（且 `len(ctx) <= 255`），绝不使用通用 wire 的 `uint32BE` 长度前缀；任何 `uint32` 长度或 `ctr` 溢出必须报错（`ErrCounterOverflow`），严禁截断或回绕。
- **规范 `suiteID` 与 `parameterHash` 编码（41 字节输入 -> 32 字节哈希）**：
  $$\text{parameterHash} = \text{SHAKE256}\big(\text{uint8}(\text{profileID}) \parallel \text{uint32BE}(k) \parallel \text{uint32BE}(\ell) \parallel \text{uint32BE}(\eta_{\text{share}}) \parallel \text{uint32BE}(B_{\max}) \parallel \text{uint32BE}(\nu) \parallel \text{uint32BE}(r) \parallel \text{uint32BE}(r') \parallel \text{uint32BE}(K) \parallel \text{uint32BE}(\text{MaxBatches}) \parallel \text{uint32BE}(\log_2 Q_{\text{sign}}),\; 32\big)$$
  $$\text{suiteID} = \text{uint8}(\text{len}(\text{ver})) \parallel \text{"mldsa-tss/v4"} \parallel \text{uint8}(\text{profileID}) \parallel \text{uint8}(\text{len}(\text{samp})) \parallel \text{"drop2-f64-v1"} \parallel \text{parameterHash}$$
  其中 `profileID` 为 `1`（`MLDSA65Default`）或 `2`（`MLDSA65ExportCompat`），对应 59 字节 `suiteID` 与如下已验算 `parameterHash` 黄金向量：
  - `MLDSA65Default`: `572fe8b3ebc13752cd8c07329d3945d7dcc2187544088f5114b77407198a6b54`
  - `MLDSA65ExportCompat`: `021bbaeafdbcd2cbdf997353d71879ae1af10e78132456e4ed0ddb80a067be0e`
- **规范 `signCtx` 编码**：
  $$\text{signCtx} = \text{suiteID} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{pkHash} \parallel \text{orderedPartyIDs} \parallel \text{uint8}(\text{msgMode}) \parallel \mu \parallel \text{sessionID}$$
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

| 参数 | ML-DSA-65（`v0.4` 支持） | ML-DSA-44（`v0.4` **不支持**） | ML-DSA-87（`v0.4` **不支持**） |
| :--- | :---: | :---: | :---: |
| 矩阵维度 $(k, \ell)$ | $(6, 5)$ | $(4, 4)$ | $(8, 7)$ |
| 总维数 $D = 256(\ell+k)$ | $2816$（$d_1=1280, d_2=1536$） | $2048$ | $3840$ |
| 标准私钥界 $\eta$ / $\tau$ / $\beta$ | $4$ / $49$ / $196$ | $2$ / $39$ / $78$ | $2$ / $60$ / $120$ |
| $\gamma_1$ / $\gamma_2$ / $\omega$ | $2^{19}$ / $261888$ / $55$ | $2^{17}$ / $95232$ / $80$ | $2^{19}$ / $261888$ / $75$ |
| 挑战种子长度 $|\tilde{c}|$ | $48\text{ B}$ | $32\text{ B}$ | $64\text{ B}$ |
| 公钥 / 签名长度 | $1952\text{ B}$ / $3309\text{ B}$ | $1312\text{ B}$ / $2420\text{ B}$ | $2592\text{ B}$ / $4627\text{ B}$ |

### 3.3 `ML-DSA-65` 已验算参数配置与修正后的谱筛选规则（`R2-01`）

#### 修正后的 $X^n+1$ 本原根与确定性 Parseval 谱筛选（`R2-01` 修复）
取 $X^n + 1 = 0$（$n=256$）的 $n$ 个精确复根：
$$\zeta_j = e^{i\pi(2j+1)/n}, \qquad j = 0, \dots, n-1 \qquad (\zeta_j^n = e^{i\pi(2j+1)} = -1)$$
*（注：`v0.2` 误写作除以 $2n$，导致 $\zeta_j^n = \pm i \neq -1$，无法对角化否定循环卷积。）*

记未归一化评估 $p(\zeta_j) = \sum_{u=0}^{n-1} p_u \zeta_j^u$，定义频点加权能量：
$$S_j = \frac{1}{\nu^2}\sum_{a=0}^{\ell-1} |s_{1,a}^{(i)}(\zeta_j)|^2 + \sum_{b=0}^{k-1} |s_{2,b}^{(i)}(\zeta_j)|^2, \qquad B_{\text{spec}}(s^{(i)}) := \sqrt{\tau \cdot \max_{0 \le j < n} S_j}$$
在精确算术下，Parseval 恒等式保证对**所有**合法挑战 $c$（$\|c\|_2^2 = \tau = 49$）均有：
$$\|(c s_1^{(i)}, c s_2^{(i)})\|_{\nu, 2}^2 = \frac{1}{n} \sum_{j=0}^{n-1} |c(\zeta_j)|^2 S_j \le \tau \max_{0 \le j < n} S_j = B_{\text{spec}}(s^{(i)})^2$$

- **确定性有限精度筛选与跨构建恢复合同**：
  - **保守性**：固定采用纯 Go IEEE-754 `float64` 的**冻结旋转因子表（twiddle）+ 固定蝶形顺序的 512 点零填充基-2 Cooley-Tukey FFT 奇频点 $2j+1$** 计算 $\widehat{B}_{\text{spec}}(s^{(i)})$，并强制执行 $\widehat{B}_{\text{spec}}(s^{(i)}) \le B_{\max} - 10^{-3}$。
  - **恢复一致性**：因不同编译器/CPU/FMA 指令可能在阈值边界附近产生微小差异，**确定性恢复禁止仅靠“从 `ctr = 0` 重跑 FFT 筛选”作为唯一手段**。`KeyShare` 与备份元数据须额外持久化被选中的 `ctr`（`rootCtr` / 子路径 `pathCtr`），恢复时直接按该 `ctr` 生成分片并核验 $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$（并配合冻结 FFT 的跨构建黄金测试向量）。
- **强制 `R2-01` 回归反例测试向量**（$n=256, \tau=49, s_1=0$）：
  - $s_2$ 单非零多项式 $s(X) = -2 + X^{64} - X^{128} - X^{192}$；
  - 挑战 $c(X) = \sum_{j=0}^{15} X^j (-1 + X^{128} - X^{192}) + X^{16}$（权重 49）；
  - 精确整数卷积范数 $= \sqrt{599} \approx 24.474477 \le$ 修正后谱上界 $24.903531$。

#### 参数配置与实验查询预算对照（$Q_{\text{sign}} \le 2^{30}$）

| 属性 / 指标 | `ML-DSA-65-Default`（**主配置**） | `ML-DSA-65-ExportCompat`（**显式可选**） |
| :--- | :--- | :--- |
| **分片分布与确定性筛选** | $[-2, 2]$ 均匀（$\eta_{\text{share}}=2$），$\widehat{B}_{\text{spec}} \le 690 - 10^{-3}$ | $\{-1, 0, 1\}$ 三元（$\eta_{\text{share}}=1$），$\widehat{B}_{\text{spec}} \le 405 - 10^{-3}$ |
| **修正根筛选通过率与支持集最小熵变化** *（1万次 MC；非格攻击界）* | $98.03\%$（$\approx 0.0287\text{ bit}$） | $98.72\%$（$\approx 0.0186\text{ bit}$） |
| **标准单方 ML-DSA-65（$\eta=4$）参考基线** *（同口径简化 primal-uSVP/GSA）* | $\beta_{\text{BKZ}} \approx 624$（~182.2 bit 经典 core-SVP） | $\beta_{\text{BKZ}} \approx 624$（~182.2 bit 经典 core-SVP） |
| **2 方共谋启发式工作量** *（未筛选分布简化 primal-uSVP/GSA；dual/hybrid 与条件分布待跑 estimator）* | $\beta_{\text{BKZ}} \approx 566$（~165.3 bit，**较标准 ML-DSA-65 低约 17 bit** / 含 $\log_2(8d)$ ~179.6 bit） | $\beta_{\text{BKZ}} \approx 519$（~151.5 bit，**较标准 ML-DSA-65 低约 31 bit** / 含 $\log_2(8d)$ ~165.8 bit —— **降低共谋强度**） |
| **无共谋时聚合私钥强度** *（同口径 primal-uSVP/GSA 对比标准 ~182.2 bit）* | 3 个 $[-2,2]$ 均匀分片求和（方差 $6$，接近标准 $\eta=4$ 方差 $6.67$） | 3 个三元分片求和（方差 $2$）：**$\beta_{\text{BKZ}} \approx 566$（~165.3 bit，即使无任何共谋仍较标准低约 17 bit）** |
| **$\nu$ / 连续拒绝半径 $r$ / 外层半径 $r'$** | $\nu=6$ / $r = 480{,}000$ / $r' = 480{,}195$ | $\nu=6$ / $r = 470{,}000$ / $r' = 470{,}115$ |
| **并行槽位数 $K$ / 最大批数 `MaxBatches`** | $K = 16$ / `MaxBatches = 32` | $K = 10$ / `MaxBatches = 16` |
| **总局部预算 $L = \text{MaxBatches} \cdot K \cdot Q_{\text{sign}}$（$Q_{\text{sign}} = 2^{30}$）** | $L = 512 \cdot 2^{30} = 2^{39}$ | $L = 160 \cdot 2^{30}$ |
| **理想膨胀比 $M$ / 单方接受率 $1/M$** | $M = 3.139$（$1/M = 0.319$） | $M = 1.992$（$1/M = 0.502$） |
| **球冠参数 $\phi$ / $\log_2(\epsilon)$** | $\phi = 3.547$ / $\log_2(\epsilon) = -173.6$ | $\phi = 3.527$ / $\log_2(\epsilon) = -175.6$ |
| **局部理想实数 $z$/ABORT 组成界** *（未含公开/被拒 $w$ 与浮点误差）* | $\approx \mathbf{2^{-135.1}\text{ bits}}$ | $\approx \mathbf{2^{-137.7}\text{ bits}}$ |
| **Theorem A.1 加法平滑诊断项** *（早期论文附录参考；非 `v0.4` 完整证明）* | $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon} \approx \mathbf{2^{-131.8}}$ | $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon} \approx \mathbf{2^{-135.2}}$ |
| **接收方整数范数界**（$\delta_{\text{round}} = 19.8214$） | 加权 $L_2$：$\|(z_1^{(j)}, z_2^{(j)})\|_{\nu, 2} \le 480{,}020$；分块 $L_2$：$\|z_1^{(j)}\|_2 \le 2{,}280{,}000$（$\le 2^{-128.7}$/槽）、$\|z_2^{(j)}\|_2 \le 400{,}000$（$\le 2^{-103.9}$/槽）；防溢出/格式 $\ell_\infty$：$\|z_1^{(j)}\|_\infty \le 650{,}000$、$\|z_2^{(j)}\|_\infty \le 110{,}000$；合并诚实误判 $\le 2^{-99.60}$/槽（$\le 2^{-60.60}$/全生命周期） | 加权 $L_2$：$\|(z_1^{(j)}, z_2^{(j)})\|_{\nu, 2} \le 470{,}020$；分块 $L_2$：$\|z_1^{(j)}\|_2 \le 2{,}280{,}000$（$\le 2^{-173.1}$/槽）、$\|z_2^{(j)}\|_2 \le 400{,}000$（$\le 2^{-152.4}$/槽）；防溢出/格式 $\ell_\infty$：$\|z_1^{(j)}\|_\infty \le 650{,}000$、$\|z_2^{(j)}\|_\infty \le 110{,}000$；合并诚实误判 $\le 2^{-104.42}$/槽（$\le 2^{-67.10}$/全生命周期） |
| **诚实执行模型外推指标** *（理想球 + 独立均匀 $w, t_0$；不适用恶意中止）* | $E[h] \approx 53.3$, `p_slot ≈ 0.0200`, `p_batch ≈ 0.277`, `p_fail_model(32) ≈ 3.17e-5` | $E[h] \approx 52.8$, `p_slot ≈ 0.0820`, `p_batch ≈ 0.575`, `p_fail_model(16) ≈ 1.14e-6` |
| **Round 3 `int32` 传输量** *（单通过槽 11,264 B）* | 单帧平均 ~57.5 KB / 上限 180.2 KB（每批双对端总出站平均 ~115 KB / 上限 360 KB） | 单帧平均 ~56.5 KB / 上限 112.6 KB（每批双对端总出站平均 ~113 KB / 上限 225 KB） |
| **标准 FIPS 204 验签 / 4032B 标准私钥导出** | 100% 兼容验签 / 仅扩展导出 | 100% 兼容验签 / **支持原生 4032B 导出** |

> **安全强度警示（`OP-P1-B`）**：两套 3-of-3 配置均不等价于标准单方 ML-DSA-65（$\eta=4, \beta_{\text{BKZ}} \approx 624, \sim 182.2\text{ bit}$）。其中 `ML-DSA-65-ExportCompat`（$\eta_{\text{share}}=1$）即使在零共谋下聚合私钥对外部攻击者也仅约 165.3 bit，2 方共谋下仅约 151.5 bit。因此继续以 `ML-DSA-65-Default` 为**主配置**，`ML-DSA-65-ExportCompat` 严格仅用于测试与迁移场景（不建议作默认选项）。

---

## 4. 密钥生成协议（KeyGen）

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
     - 取首个满足 $\widehat{B}_{\text{spec}}(s^{(i)}) \le B_{\max} - 10^{-3}$ 的 $\text{ctr}$，并将 **`rootCtr = ctr` 持久化进 `KeyShare`**。
  4. 计算 $T^{(i)} = A s_1^{(i)} + s_2^{(i)} \pmod q$，采样 32B $\text{salt}_T^{(i)}$，广播 64B $\text{com}_T^{(i)} = \text{SHAKE256}(\text{"mldsa-tss/dkg-p3/v4"} \parallel \text{keyContext} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_T^{(i)} \parallel \text{PackModQ}(T^{(i)}),\; 64)$。
- **Phase 4 — `RevealT` 与 `Finalize`**：广播 $(T^{(i)}, \text{salt}_T^{(i)}, \text{EchoTComHash})$；校验 `EchoTComHash` 与全部 $\text{com}_T^{(j)}$ 后聚合 $t, t_1, t_0, \text{pk}, tr = \text{SHAKE256}(\text{pk}, 64)$。
- **DKG 线协议 `Payload` 字节布局（`RoundMessage.Payload`）**：
  - `Phase 21`（`CommitSeeds`，`64 B`）：`com_seed^(i) (64B)`
  - `Phase 22`（`RevealSeeds`，`160 B`）：`rho^(i) (32B) || cc^(i) (32B) || salt_seed^(i) (32B) || EchoSeedComHash (64B)`
  - `Phase 23`（`CommitT`，`64 B`）：`com_T^(i) (64B)`
  - `Phase 24`（`RevealT`，`6240 B`）：`PackModQ(T^(i)) (6144B) || salt_T^(i) (32B) || EchoTComHash (64B)`

### 4.2 模式 B：Trusted Dealer 拆片与外部私钥导入
- 将 32B 种子或 4032B 标准 FIPS 204 私钥 $\text{sk} = (\rho \parallel K \parallel tr \parallel s_1 \parallel s_2 \parallel t_0)$ 拆分为 3 份 `[-2, 2]` 加法分片并通过 `MLDSA65Default` 谱筛选。
- **导入校验与 `K` 保留**：`SplitStandardPrivateKey` 导入时重算 $t = A s_1 + s_2 \pmod q$、$(t_1, t_0') = \text{Power2Round}(t)$ 与 $tr' = \text{SHAKE256}(\text{pk}', 64)$，若 $t_0' \neq t_0$ 或 $tr' \neq tr$ 直接拒绝；同时对原私钥的 `K` 做 3 方 XOR 拆分存入 `prfKeyShare`（$K^{(1)}, K^{(2)} \xleftarrow{\$} \{0,1\}^{256}$，$K^{(3)} = K \oplus K^{(1)} \oplus K^{(2)}$），确保重新导出时逐字节还原原私钥。
- **适用边界**：严禁用于迁移真实生产资产私钥，仅用于功能测试与 `circl` 交叉验证（第 2.3 节）。

### 4.3 本地持久化 `KeyShare` 结构与序列化
- **机密字段**：`s1Share`、`s2Share`（受 `±eta_share` 约束）、`prfKeyShare`（$K^{(i)}$，32B —— **门限签名阶段不使用**，仅用于完整导出私钥时合成/还原 FIPS 204 `K` 字段）、可选 `rootSeed`（用后清零，静态加密存储）。
- **公共元信息与上下文**：`origin`（通过只读访问器 `Origin() KeyOrigin` 暴露：`1=ModeADKG`、`2=ModeADerive`、`3=ModeBImport`）、`suiteID`、`profileID`、`parameterHash`（32B）、`walletInstanceID`、`orderedPartyIDs`、`partyID`、`shareCtr`（`uint32`：根分片为 `rootCtr`，子分片为 `pathCtr`）、`path`、`pathBytes`、`rho`、`chainCode`、`keyContext`、`t1`、`t0`、`tr`、`pk`、`pkHash`、`partyPublicT`。
- **带版本号的规范持久化格式（`MLDSAKS1` v1）**：宿主通过 `(*KeyShare).MarshalBinary()` 加密落盘（布局：`"MLDSAKS1" || uint8(1) || profile || origin || partyID || flags || uint32BE(shareCtr) || lenPrefixed(walletInstanceID) || lenPrefixed(pathBytes) || rho || chainCode || keyContext || pk || tr || PackModQ(T^(1..3)) || int8Vec(s1) || int8Vec(s2) || prfKeyShare [|| rootSeed]`）。`UnmarshalKeyShare` 加载时拒绝截断/尾部冗余、系数超 `eta_share`、非法路径/`origin`、`keyContext` 或子路径 `rho` 不匹配、带有 `rootSeed` 但不能在 `ShareCtr` 下确定性重生成 `(s1Share, s2Share, prfKeyShare)` 的损坏分片、$A s_1^{(i)} + s_2^{(i)} \not\equiv T^{(i)} \pmod q$ 以及不一致的 `PK`/`TR`。

---

## 5. 私钥导出与原生 `circl` 交叉验证

1. 收集三方 $(s_1^{(i)}, s_2^{(i)}, K^{(i)})$，校验上下文与元信息自洽（含规范 `PathBytes`、`PK == Pack(rho, t1)`、`TR == SHAKE256(PK, 64) == PKHash`、根 `keyContext` 或子 `rho_path`），整数求和并验证逐方 $|s^{(i)}|_\infty \le \eta_{\text{share}}$、$A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$ 与 $\text{Power2Round}(\sum T^{(i)}) == (t_1, t_0)$，随后按来源合成/还原 32B FIPS 204 `K` 字段：
   - **模式 A（`KeyOriginModeADKG` / `KeyOriginModeADerive`）**：
     $$K = \text{SHAKE256}\big(\text{"mldsa-tss/export-K/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel K^{(1)} \parallel K^{(2)} \parallel K^{(3)},\; 32\big)$$
   - **模式 B（`KeyOriginModeBImport`）**：
     $$K = K^{(1)} \oplus K^{(2)} \oplus K^{(3)}$$
     保证导出的 4032B 标准私钥与原始导入私钥**逐字节完全一致**（包括确定性签名行为）。
2. 满足 $\|s_1\|_\infty, \|s_2\|_\infty \le \eta$ 时导出标准 4032B FIPS 204 私钥（`ExportCompat` / 模式 B）；否则返回 `ErrExceedsStandardEta` 并按带符号 `int8` 扩展恢复格式（`"MLDSAXK1"`）导出；反序列化严格拒绝 `-128`、超出 `±3·eta_share` 的 `s`、超出 `(-4096, 4096]` 的 `t0`、非法 `PathBytes` 与代数不一致载荷；
3. 原生 `circl` `mldsa65.Verify` 验证全部 MPC 签名；`ExportCompat` 与模式 B 额外通过 `UnmarshalBinary` 做双向 `SignTo`/`Verify` 闭环验证。

---

## 6. 分布式硬化路径派生（`chainPath`）与助记词备份

0. **空路径与根种子检查**：若 `len(path) == 0`，必须立即返回 **`ErrEmptyPath`**（消除与根密钥 `pathBytes = uint32BE(0)` 配额键的编码冲突）。若当前 `KeyShare` 不含 `rootSeed`，调用确定性路径派生必须立即返回 **`ErrMissingRootSeed`**（严禁用全零种子替代；根密钥自身仍可正常签名）。
1. $\text{pathBytes} = \text{uint32BE}(\text{len}(path)) \parallel \text{uint32BE}(path[0]) \parallel \dots$（若 `len(path)` 溢出 `uint32` 返回错误）。
2. $\rho_{\text{path}} = \text{SHAKE256}(\text{"mldsa-tss/hd-rho/v4"} \parallel \text{keyContext} \parallel \text{pathBytes},\; 32)$，展开 $A_{\text{path}}$。
3. 递增 $\text{ctr}$ 打开 **`SHAKE256-XOF` 流式读取器**（种子 $\text{"mldsa-tss/share/v4"} \parallel \text{rootSeed}^{(i)} \parallel \text{uint8}(i) \parallel \text{keyContext} \parallel \rho_{\text{path}} \parallel \text{pathBytes} \parallel \text{uint32BE}(\text{ctr})$），按与 §4.1 完全相同的遍历、拒绝抽样与 `coeff = int32(eta_share) - int32(t)` 映射生成直至满足 $\widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$，并将 `ShareCtr = ctr`（`pathCtr`）与子公钥上下文一并持久化（或直接 `MarshalBinary` 落盘子分片）。
4. **2 阶段子公钥聚合（`Phase 11..12`）**：
   - **Phase 11（`CommitT`）**：采样 32B $\text{salt}_T^{(i)}$，广播 64B 承诺：
     $$\text{com}_{T,\text{path}}^{(i)} = \text{SHAKE256}\big(\text{"mldsa-tss/hd-p1/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_T^{(i)} \parallel \text{PackModQ}(T_{\text{path}}^{(i)}),\; 64\big)$$
     线协议 `Payload`（`64 B`）：`com_(T,path)^(i) (64B)`。
   - **Phase 12（`RevealT` + `EchoTComHash`）**：计算回显摘要：
     $$\text{EchoTComHash}_{\text{path}} = \text{SHAKE256}\big(\text{"mldsa-tss/hd-echo/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{sessionID} \parallel \text{com}_{T,\text{path}}^{(1)} \parallel \text{com}_{T,\text{path}}^{(2)} \parallel \text{com}_{T,\text{path}}^{(3)},\; 64\big)$$
     线协议 `Payload`（`6240 B`）：`PackModQ(T_path^(i)) (6144B) || salt_T^(i) (32B) || EchoTComHash_path (64B)`。
   - **Finalize**：校验 `EchoTComHash_path`（`ErrEquivocationDetected`）与各方承诺（`IdentifiableAbort(j)`）并聚合子公钥上下文。

---

## 7. 3-of-3 门限签名协议（`Sign`）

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
- **强制回归向量**：`(w=523776, w1=1, w0=0, f=261888) => h=1`；`(w=8118529=q-gamma2, w1=0, w0=-261888, f=0) => h=0`。此外，Phase 2 Go 单元测试必须移植对 $\mathbb{Z}_q$ 中全部 $q = 8{,}380{,}417$ 个 $w$ 值的穷举验证，确认 `MakeHintFromLowBits` 与 `MakeHintFIPS` / `UseHint` 零不一致（涵盖 `w1` 在 `15` 与 `0` 间回绕、`z0 = q - gamma2` 边界及 `f = gamma2 + 1` 对照组）。

### 7.3 双层采样与拒绝采样规范（`R2-02`，`V-01` 保持未闭合）

- **Layer A — 理想实数参考模型（$\mathbb{R}^D$）**：
  - 精确连续 Drop-2 在 $\mathcal{E}_\nu(0, r')$ 上均匀采样 $\tilde{y}$，平移 $\tilde{z} = \tilde{y} + v$，连续内球拒采 $\|\tilde{z}\|_{\nu, 2} \le r$，然后释放 $z = \lfloor \tilde{z} + 0.5 \rfloor = \lfloor \tilde{y} + 0.5 \rfloor + v$，由 Rényi 数据处理不等式导出表 §3.3 局部 $(z, \text{ABORT})$ 组成界。
- **Layer B — 可执行 `float64` 实验原型（Go 代码实际执行流程）**：
  1. **Round 1**：用 `crypto/rand` 生成 `float64` Box-Muller 正态随机数并 Drop-2 归一化、$\nu$-缩放到 $\tilde{y}$；
  2. **Round 1 整数拆分**：用 `math.Floor(x + 0.5)`（严禁 `RoundToEven`）拆分整数 $y_j = \lfloor \tilde{y}_j + 0.5 \rfloor$ 与残差 $\delta_{\text{frac}, j} = \tilde{y}_j - \text{float64}(y_j)$，用整数 $y$ 算 $w^{(i,m)}$；
  3. **Round 3 直接输出精确整数与有限精度范数检验**：
     - 原子标记 `Consumed` 后，**直接计算并输出精确整数响应 $z^{(i,m)} := y^{(i,m)} + v^{(i,m)}$**（**严禁对 `float64(z) + delta_frac` 重新取整**，避免 `nextafter(1.5, -inf)` 反例）；
     - 仅使用 $\tilde{z}_{\text{approx}}^{(i,m)} = \text{float64}(z^{(i,m)}) + \delta_{\text{frac}}^{(i,m)}$ 评估 $\|\tilde{z}_{\text{approx}}^{(i,m)}\|_{\nu, 2} \le r$，随后**立即清零** $(y^{(i,m)}, \delta_{\text{frac}}^{(i,m)})$；
  4. **接收方界**：验证规范整数加权 $L_2$ 范数 $\|z^{(j,m)}\|_{\nu, 2} \le r + 20$、分块 $L_2$ 集中性上界 $\|z_1^{(j,m)}\|_2 \le 2{,}280{,}000$ 与 $\|z_2^{(j,m)}\|_2 \le 400{,}000$，以及防溢出/格式 $\ell_\infty$ 上界 $|z_1^{(j,m)}| \le 650{,}000$、$|z_2^{(j,m)}| \le 110{,}000$（不改变诚实方 Round 3 的超球拒采判定域）。

> **未闭合 `V-01` 状态说明**：理想实数模型已对齐，**但有限精度与全 transcript 证明仍未闭合**。上线前仍须完成：(1) PRNG 离散化、Box-Muller 与浮点范数误差进入总查询预算的正式界定；(2) 覆盖已公开/被拒承诺 $w^{(i)}$ 的完整模拟证明（区分被拒承诺不可区分性与后验共享 Hint-MLWE）。

### 7.4 完整 3 轮签名流程

1. **Round 1（`Phase 31`: `CommitW`）**：运行 Layer B 步骤 1–2，槽位迁至 `R1Committed`，采样 32 字节 $\text{salt}^{(i,m)}$ 并广播 64B 承诺 `SHAKE256("mldsa-tss/sign-r1/v4" || signCtx || uint32BE(b) || uint32BE(m) || uint8(1) || uint8(i) || salt^(i,m) || PackModQ(w^(i,m)), 64)`。线协议 `Payload`（`4 + 64K B`）：`uint32BE(b) || com^(i,0) || ... || com^(i,K-1)`。
2. **Round 2（`Phase 32`: `RevealW + EchoComHash`）**：计算并广播 64B `EchoComHash = SHAKE256("mldsa-tss/sign-echo/v4" || signCtx || uint32BE(b) || Commitments^(1) || Commitments^(2) || Commitments^(3), 64)` 与揭露数据，其中 `Commitments^(j) = com^(j,0) || ... || com^(j,K-1)`（按槽位升序拼接全部 $K$ 条 64B 承诺，每方 $64K$ 字节）；线协议 `Payload`（`68 + 6176K B`）：`uint32BE(b) || EchoComHash (64B) || slot[0..K-1]: (salt^(i,m) (32B) || PackModQ(w^(i,m)) (6144B))`。收齐后核验 `EchoComHash`（否则 `ErrEquivocationDetected`）与承诺（否则 `IdentifiableAbort(j)`），槽位迁至 `R2Opened`，聚合 $w^{(m)}$，分解 $(w_1^{(m)}, w_0^{(m)}) = \text{DecomposeFIPS}(w^{(m)}, \gamma_2)$，并按 FIPS 204 计算 **48 字节挑战种子**（不追加自定义字段）：
   $$\tilde{c}^{(m)} = \text{SHAKE256}\big(\mu \parallel \text{PackW1}(w_1^{(m)}),\; 48\big),\qquad c^{(m)} = \text{SampleInBall}(\tilde{c}^{(m)}, 49)$$
3. **Round 3（`Phase 33`: `Respond & Reject`）**：先原子标 `Consumed`，再计算精确整数 $z^{(i,m)}$、检查 $\|\tilde{z}_{\text{approx}}^{(i,m)}\|_{\nu, 2} \le r$、清零秘密状态并广播；线协议 `Payload`：`uint32BE(b) || slot[0..K-1]: (拒绝为 uint8(0)，接受为 uint8(1) || int32LE(z1^(i,m)) (5120B) || int32LE(z2^(i,m)) (6144B))`。
   - *Round 3 无回显说明（`P2-H`）*：Round 3 无一致性回显，恶意方发送不同 Round 3 响应可能导致诚实方一方出签、另一方重试（重新采样，无 nonce 重用）或触发追责；宿主应做分叉兜底（共享已出签名或对滞后会话调用 `Zeroize()`）。
4. **Finalize / Combine（`R3-02` 全槽遍历 + 防溢出 `int64` 范数检查）**：
   按 `m = 0 .. K-1` 顺序遍历**全部**候选槽：
   ```text
   for m = 0 .. K-1:
       if 任意对端 Accepted == false:
           continue // 正常局部拒采
       // 逐方防溢出整数范数检查 (R = r + 20) 与代数校验：
       // 1) 先把每个 int32 系数提升为 int64（严禁先对 int32 取 abs）；
       // 2) 预检所有坐标满足 |z1_j| <= 650,000 与 |z2_j| <= 110,000（仅作防溢出与畸形越界检查，非 DoS 防护）；
       // 3) 用 int64 计算并比较 sum1 = sum(z1_j^2) <= 2,280,000^2、sum2 = sum(z2_j^2) <= 400,000^2
       //    及 sum1 + 36*sum2 <= 36*R^2（可证无 int64 溢出，且可拦截 flat-z2 满额填充）；
       // 4) 校验 A*z1^(j,m) + z2^(j,m) == w^(j,m) + c^(m)*T^(j) (mod q)。
       if 任一逐方检查失败:
           return IdentifiableAbort(j)

       // 计算两个远端对端 z2 向量的 Pearson 相关系数（非中止遥测）：
       if corr := pearsonCorr(z2_peer1, z2_peer2); corr > 0.3 {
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

   - **接收方界、误判概率与固有不可追责 DoS 风险（`OP2-P1-A`、`OP3-W1/W2`）**：
     - 逐方 $\ell_\infty$ 界（`650,000 / 110,000`）仅作**防 `int64` 溢出与畸形越界检查，不构成 DoS 防护**：因 $\gamma_1 - \beta = 524{,}092 \approx 9.7\sigma_1$，任何误判率可接受的 $\ell_\infty$ 上限都允许单坐标尖峰留在限内。新增分块 $L_2$ 界（`||z1^(j)||_2 <= 2,280,000`、`||z2^(j)||_2 <= 400,000`）可对满额 `flat-z2` 攻击确定性触发 `IdentifiableAbort(j)`。
     - 在 Layer A 下（计入 $0.5$ 取整余量与球冠分布），$\ell_\infty$ 与分块 $L_2$ 对诚实方的合并误判率为：`ML-DSA-65-Default` 单槽 $\le 2^{-99.68}$（$\ell_\infty$）、$\le 2^{-103.87}$（$\|z_2\|_2$）、$\le 2^{-128.72}$（$\|z_1\|_2$），合并 **$\le 2^{-99.60}$/槽**、全生命周期 $L = 2^{39}$ 下 **$\le 2^{-60.60}$**；`ML-DSA-65-ExportCompat` 单槽 $\le 2^{-104.42}$（$\ell_\infty$）、$\le 2^{-152.41}$（$\|z_2\|_2$）、$\le 2^{-173.09}$（$\|z_1\|_2$），合并 **$\le 2^{-104.42}$/槽**、全生命周期 $L = 160 \cdot 2^{30}$ 下 **$\le 2^{-67.10}$**。
     - **固有残余 DoS 与遥测边界**：在完全合规响应下，**`z1` 尖峰攻击（$\le 649{,}999$）会以接近 100% 概率触发 `ErrMaxBatchesExhausted`**；而 **2 个共谋方将 `z2` 范数压在 `400,000` 内并对齐符号会显著降低单槽成功率（如从约 61% 降至 10–20%）**，均不会触发 `IdentifiableAbort`。须特别注意：**`"z1_inf"` `SuspectEvidence` 仅在 `z1` 超界时记录，推高 hint 数量的攻击不会产生 `"z1_inf"` 记录**，绝不能把“无 `"z1_inf"` 记录”等同于“未受攻击”。为此诚实方同时计算两个对端 `z2` 向量的 Pearson 相关系数（诚实标准差 $\approx 0.026$），当 `corr > 0.3` 时额外记录非中止的 **`"z2_corr"` `SuspectEvidence`**；若需第三方仲裁验证 `(w^(j), z^(j))`，宿主必须同时对 **Round 1、Round 2 与 Round 3** 帧签名。
   - **自验签接口说明（`OP2-P2-4`）**：已按 `go.mod` 锁定的 `github.com/cloudflare/circl v1.6.5`（`sign/mldsa/mldsa65/dilithium.go`）源码核实：`mldsa65.Verify(pk, msg, ctx, sig)` 与 `mldsa65.SignTo` 为导出接口，而 **`VerifyMu` 与 `ComputeMu` 均未导出**。因此 `VerifyFIPS204` 在纯 ML-DSA 模式下调用 `mldsa65.Verify`，在外部 $\mu$ 模式下由本库内部实现标准 FIPS 204 `ComputeMu` 与 `VerifyMu(pk, mu, sig)`（`ML-DSA.Verify_internal`），并以 `VerifyMu(pk, ComputeMu(tr, msg, ctx), sig)` 与 `mldsa65.Verify(pk, msg, ctx, sig)` 做交叉测试以确保逐比特等价。

---

## 8. Go 纯状态机接口草案（API Draft）

```go
package mldsa

import "errors"

type Profile uint8

const (
	MLDSA65Default Profile = iota + 1 // eta_share=2, B_max=690, r=480000, r'=480195, K=16, MaxBatches=32
	MLDSA65ExportCompat               // eta_share=1, B_max=405, r=470000, r'=470115, K=10, MaxBatches=16 (opt-in)
	MLDSA44                           // v0.4 返回 ErrUnsupportedParameterSet
	MLDSA87                           // v0.4 返回 ErrUnsupportedParameterSet
)

var (
	ErrUnsupportedParameterSet  = errors.New("mldsa: parameter set unsupported in v0.4")
	ErrContextTooLong           = errors.New("mldsa: context string exceeds 255 bytes")
	ErrInvalidMuLength          = errors.New("mldsa: external mu must be 64 bytes")
	ErrEquivocationDetected     = errors.New("mldsa: peer commitment echo mismatch (equivocation)")
	ErrSlotAlreadyConsumed      = errors.New("mldsa: signing slot already consumed")
	ErrQuotaExhausted           = errors.New("mldsa: per-key query quota exhausted")
	ErrMaxBatchesExhausted      = errors.New("mldsa: max signing batches exhausted")
	ErrInternalSelfVerifyFailed = errors.New("mldsa: internal self-verify failed")
	ErrMissingRootSeed          = errors.New("mldsa: deterministic path derivation requires root seed")
	ErrEmptyPath                = errors.New("mldsa: derivation path must not be empty")
	ErrCounterOverflow          = errors.New("mldsa: uint32 counter or length overflow")
	ErrExceedsStandardEta       = errors.New("mldsa: summed share exceeds standard FIPS 204 eta")
	ErrMissingGuard             = errors.New("mldsa: non-nil shared SessionGuard is required")
	ErrConcurrentSessionActive  = errors.New("mldsa: another signing session is already active for this key")
	ErrInvalidMessage           = errors.New("mldsa: invalid protocol message")
	ErrSessionTerminated        = errors.New("mldsa: session already completed or aborted")
)

type KeyOrigin uint8

const (
	KeyOriginModeADKG    KeyOrigin = 1
	KeyOriginModeADerive KeyOrigin = 2
	KeyOriginModeBImport KeyOrigin = 3 // 仅限功能测试与 circl 交叉验证
)

func (k *KeyShare) Origin() KeyOrigin
func (k *KeyShare) MarshalBinary() ([]byte, error)
func UnmarshalKeyShare(data []byte) (*KeyShare, error)

// SessionGuard 执行 §2.2 同密钥串行租约、不可回滚配额预留与原子批次消费屏障。
// 签名构造器强制要求传入非空且在同一方/同密钥跨会话复用的 SessionGuard（传入 nil 报 ErrMissingGuard）；
// SignSession 在 StartBatch 获取同密钥排他租约（并发会话报 ErrConcurrentSessionActive），并在完成、致命 abort 或 Zeroize 时由持有者释放。
// 宿主对放弃的会话必须调用 Zeroize()，持久化 guard 必须设置租约 TTL 上限；
// ReserveSession 对同一 sessionID 幂等，因此持久化 ConsumeBatch 必须执行 (keyContext, pathBytes, sessionID, batch) 唯一去重。
// batch < MaxBatches 由 SignSession 执行。
type SessionGuard interface {
	AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) error
	ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte)
	ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, maxQ uint64) error
	ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, batch uint32) error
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
	Coord         uint16   // Reason == "z1_inf" 时为越界 z1 坐标索引 [0, 1280)
	PartyContribs [3]int32 // Reason == "z1_inf" 时为各方 z1^(j)[Coord] 精确值
	Z2Corr        float64  // Reason == "z2_corr" 时为两对端 z2 Pearson 相关系数（> 0.3 触发）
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
	AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error)          // Round 2: RevealW + EchoComHash
	AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error)          // 校验 EchoComHash 与承诺，原子标 Consumed，清零 y/delta，局部拒采
	Finalize(r3 [2]RoundMessage) (sig []byte, retry bool, err error) // 逐方校验 + 全局检查 + Fail-Closed 验签
	SuspectEvents() []SuspectEvidence                                // 返回 z1_inf 或 z2_corr > 0.3 时的非中止宿主遥测证据
	Zeroize()
}
```

---

## 9. `v0.4.3` Phase 2 原型范围与上线前待闭合义务

经 `2026-12-08-crypto-review-v04` 与 Opus 三轮独立审查复核并完成修订后，`v0.4.3-proto-ready` 已闭合全部已识别的 P1 与 P2 规范缺口（界定 `z1`/`z2` 残余 DoS 差异、`"z1_inf"`/`"z2_corr"` 遥测边界与 `SessionGuard` 接口），**已就绪进入 Phase 2 合成数据 Go 原型实现与互操作性测试**（环算子、确定性状态机、边界/别名/溢出/全 $q$ `MakeHint` 回归测试及原生 `circl` 交叉验证）。

**上线前仍须闭合的正式义务**（不阻塞 Phase 2 合成原型编码，但阻塞任何生产安全声明）：
1. 有限精度 `float64` / 定点数采样与范数舍入误差正式证明，及常量时间采样升级（`V-01`）；
2. 覆盖已公开/被拒承诺 $w$ 的完整 transcript 安全归约证明；
3. 固定版本 `lattice-estimator` 对筛选后秘密分布（$\widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$）的 primal/dual/hybrid 全攻击评估（须显式覆盖三元分片 $\eta_{\text{share}} = 1$ 与 $\eta_{\text{share}} = 2$ 的 hybrid 与 dual 攻击）；
4. 宿主持久化不可回滚 `Consumed` 与 `Q_sign` 配额屏障（`ErrQuotaExhausted`，由持久化 `SessionGuard` 实现）端到端实现与审计、具体 DoS 告警隔离策略（诚实基线 `p_fail_model(32) ≈ 3.17e-5`，**连续 $N = 2$ 或 $3$ 次 `ErrMaxBatchesExhausted` 或 `"z1_inf"` / `"z2_corr"` `SuspectEvidence` 异常即告警并隔离该参与方组合**），以及需要第三方仲裁可转移证据时的 Round 1/2/3 全帧签名。
