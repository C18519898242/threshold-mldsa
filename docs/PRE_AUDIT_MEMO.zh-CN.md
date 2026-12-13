# `threshold-mldsa` 送审前完善备忘录（v9.3）

日期：2026-12-09（2026-12-10 修订旧格式验收口径）

目标仓库：`threshold-mldsa`（以下文档与源码路径均相对仓库根目录，如 `sign.go`、`docs/PROTOCOL_SPEC.md`）  
历史基线：**`dev` @ `27d0057`**（`v0.5-proto-ready`，含 `ML-DSA-44` + `ML-DSA-65`、`OP8-P2-1..6` 加固修复与中英文 README 同步；3 个包 32 个顶层测试 + WSL `-race` 通过；`sign.go` 当时使用 `drop2-f64-v1`）。注：操作前请先以 `git log -n 3 --oneline --decorate main dev` 确认 `main` 与 `dev` 关系（若远端 `main` 曾超前仅文档提交如 `b58b6b2`，请先核对对齐）。

> **当前策略**　范围限于 `threshold-mldsa` 密码库，`mpc-node-api` 与 `go-mpc-sdk` 的宿主集成另计。先按 Phase B 交付标准准备内部候选包，以提交和清单预冻结，暂不打标签。首次对外仅委托 Phase A 设计与证明评审，收到意见后再决定正式 Phase B 和最终冻结。若必须采纳新的关键假设或改变协议，提前评审相关问题。详见[审计台账 §4](AUDIT_SCOPE.zh-CN.md#4-评审顺序与委托范围)。

---

## 当前进度（2026-12-13）

沿用原有 12 个工作项，保留十三列历史状态。最右列为本轮库内进度，宿主联验与审计确认另记。详见[审计台账 §6](AUDIT_SCOPE.zh-CN.md#6-执行状态)。

| 工作项 | `4154e3e` | `29ad851` | `82e36d1` | `0273266` | `bba2c99` | `982bbcc` | `1908737` | `9c36707` | `1084364` / `0e9a3ff` | `0c5bab8` | `0750aa5` | `cdf689d` | `25575d7` | 本轮 Phase A 材料 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 双语威胁模型、审计范围、证据基线 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 | ✅ 已建立 |
| 规格书 §3.3 安全估值措辞 | ✅ 已完成 | ✅ 已完成 | ✅ 已补充筛选实测与 MATZOV 口径 | ✅ 已完成 | ✅ 已完成 | ✅ 已完成 | ✅ 已完成 | ✅ 已完成 | ✅ 已同步 Round 2 开启计数与接受率前提 | ✅ 已同步 Round 2 开启计数与接受率前提 | ✅ 已同步 Round 2 开启计数与接受率前提 | ✅ 已同步 Round 2 开启计数与接受率前提 | ✅ 已同步 Round 2 开启计数与接受率前提 | ✅ 已同步 Round 2 开启计数与接受率前提 |
| G-06 Mode B 隔离 | ✅ 已实现 | ✅ 已实现 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 |
| G-09 五个原生 Fuzz 目标及 CI | ✅ 已实现 | ✅ 已实现 | ✅ 已实现，待状态机变更后回归及审计确认 | ✅ 已实现，待状态机变更后回归 | ✅ 已实现，待状态机变更后回归 | ✅ 已实现，待状态机变更后回归 | ✅ 已适配 v5，待审计确认 | ✅ 已适配 v5，待审计确认 | ✅ 已适配 v5，待审计确认 | ✅ 已适配 v5，待审计确认 | ✅ 已适配 v5，待审计确认 | ✅ 已适配 v5，待审计确认 | ✅ 已适配 v5，待审计确认 | ✅ 已适配 v5，待审计确认 |
| G-11 私钥导出安全边界 | ✅ 已实现 | ✅ 已实现 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 | ✅ 已实现，待审计确认 |
| G-04 Round 2 配额前移 | 🔴 待处理 | 🟡 设计通过，待实现 | 🟡 [设计通过](audit/STAGE1_BATCH3.zh-CN.md)，待实现和验收 | 🟡 下一批实现，公开前记账 | 🟢 公开前记账与重传已实现，待复核 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 |
| G-05 SessionGuard 租约机制 | 🔴 待处理 | 🟡 设计通过，待实现 | 🟡 P2-1 复审通过，待[实现和验收](audit/BATCH3_TEST_PLAN.zh-CN.md) | 🟡 与 G-04 一并实现租约校验 | 🟢 代次、TTL、清理诊断已实现，待复核 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 | ✅ 库内复核通过 |
| G-07 新旧密钥套件兼容 | 🔴 待处理 | 🟡 设计通过，待实现 | 🟡 设计通过，待实现和验收 | 🟡 设计通过，待 G-04、G-05 落实后实现 | 🟡 设计通过，下一项实施 | 🟢 两代密钥兼容已实现，v5 测试通过，待复核 | 🟢 库内复审通过，反向判定已修，v5 已启用 | ✅ v5 激活复审通过，宿主联验另计 | ✅ v5 激活复审通过，宿主联验另计 | ✅ v5 激活复审通过，宿主联验另计 | ✅ v5 激活复审通过，宿主联验另计 | ✅ v5 激活复审通过，宿主联验另计 | 🟢 [Default KS2 新筛选套件](../CHANGELOG.md)已实现，待复核 | ✅ Default KS2 能量检查通过项目复核 |
| G-03 格攻击建模 | ⏳ 未开始 | 🟢 估值完成，待评审 | 🟢 [基线估值](audit/G03_ESTIMATES.zh-CN.md)复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 | 🟢 基线复审通过，多目标问题待 Phase A 评审 |
| G-01 V-01 定点采样器 | ⏳ 未开始 | ⏳ 未开始详细设计 | 🟠 [定宽 Go 原型](audit/G01_SAMPLER.zh-CN.md)已完成计时，尚未接入生产签名 | 🟠 Newton 和分段提议复审通过，选定直接 `crypto/rand`，未接入生产 | 🟠 Newton 和分段提议复审通过，选定直接 `crypto/rand`，未接入生产 | 🟠 Newton 和分段提议复审通过，选定直接 `crypto/rand`，未接入生产 | 🟢 定宽签名已接入，待复核和实机验收 | 🟢 算术复审通过，P3 已处理，待实机验收 | 🟢 四项修正复核通过，待裸机 x86-64 与实体 ARM64 验收 | 🟢 四项修正复核通过，待裸机 x86-64 与实体 ARM64 验收 | 🟢 四项修正复核通过，待裸机 x86-64 与实体 ARM64 验收 | 🟢 四项修正复核通过，待裸机 x86-64 与实体 ARM64 验收 | 🟢 四项修正复核通过，待裸机 x86-64 与实体 ARM64 验收 | 🟢 四项修正复核通过，待裸机 x86-64 与实体 ARM64 验收 |
| G-02 完整安全归约证明 | ⏳ 未开始 | ⏳ 未开始完整证明 | 🟠 [分档预算和归约框架](SECURITY_PROOF.zh-CN.md)已建立，完整证明未闭合 | 🟠 已更新熵源假设，完整证明未闭合 | 🟠 已同步库内记账前提，完整证明未闭合 | 🟠 已同步库内记账前提，完整证明未闭合 | 🟠 已同步 v5 前提，完整证明未闭合 | 🟠 有限精度条件定理待复核，理想模拟与底层归约未闭合 | 🟠 [定理 1 与在线模拟结构通过项目复核](SECURITY_PROOF.zh-CN.md)，拒绝槽与底层归约未闭合 | 🟠 [平均球冠界待复核](SECURITY_PROOF.zh-CN.md)，65Default 需额外能量条件，R2-02 未闭合 | 🟠 [A-R2 候选定义](audit/A_R2.zh-CN.md)已起草，区分优势与底层归约未闭合 | 🟠 [条件统计引理](audit/A_R2_STATISTICAL.zh-CN.md)待独立复核，底层归约未闭合 | 🟠 [加法路线候选闭合，待独立复核](SECURITY_PROOF.zh-CN.md)，J 到底层问题仍待归约 | 🟠 [第二式归约草案](phase-a/REDUCTION.zh-CN.md)已列四步，尚未闭合 |
| G-10 最终冻结送审 | ⏳ 未开始 | ⏳ 未开始 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 未开始，等待 Phase B 验收 | ⏳ 内部预冻结未开始，正式冻结另定 | ⏳ 内部预冻结未开始，正式冻结另定 | ⏳ 内部预冻结未开始，正式冻结另定 | 🟡 [Phase A 交付包](../PHASE_A.zh-CN.md)已整理，未送审，最终冻结待定 |

`1908737` 通过 [CI 48985912600](https://github.com/C18519898242/threshold-mldsa/actions/runs/48985912600) 和项目复审，G-01 算术与 G-07 切换无阻塞项。后续补齐溢出拒绝、参数对照、缓冲区逃逸核验及规格交叉引用。[Windows 诊断](audit/G01_SAMPLER.zh-CN.md)保留 72 条批次记录和 18 组 Welch 统计，系统报告启用虚拟化，不计入裸机验收。

`9c36707` 通过 [CI 49051545473](https://github.com/C18519898242/threshold-mldsa/actions/runs/49051545473) 和项目复核。[G-02 §4.2–4.6](SECURITY_PROOF.zh-CN.md)已起草经典 ROM 的提取、延迟开启、聚合高位编程、接受槽模拟及有限抽样界。六组 v5 黄金向量核对承诺、挑战和公开等式，另有[三档数值复算](../scripts/audit/ideal_simulation.py)。

`1084364` 通过 [CI 49055300441](https://github.com/C18519898242/threshold-mldsa/actions/runs/49055300441)。项目复核认可 §4.2–4.4 的结构和 §4.5 的有符号测度恒等式。§4.3 的矩阵期望界和 §4.6 的有限采样常数尚未独立复核。`0e9a3ff` 补充[乘性路线的球冠项推导](SECURITY_PROOF.zh-CN.md)和数值口径说明。

`0e9a3ff` 通过 [CI 49070384006](https://github.com/C18519898242/threshold-mldsa/actions/runs/49070384006)。[G-02 §4.7](SECURITY_PROOF.zh-CN.md) 给出挑战尾界和[平均球冠复算](../scripts/audit/average_cap.py)。在精确谱界、系数界和经典 ROM 前提下，44、65Default、65ExportCompat 的单路径球冠项分别小于 $2^{-190}$、$2^{-181}$、$2^{-213}$。65Default 满足分片能量条件 (E) 时可到 $2^{-206}$。当时需另计候选选择和条件化代价。球冠界只处理几何损失。

`0c5bab8` 通过 [CI 49077263197](https://github.com/C18519898242/threshold-mldsa/actions/runs/49077263197)。[A-R2 评审稿](audit/A_R2.zh-CN.md)已列出三档配置的六组分布、辅助视图、区分实验及加法损失计数。只提出候选假设，未采纳新假设、未改变签名协议。

`0750aa5` 通过 [CI 49079129491](https://github.com/C18519898242/threshold-mldsa/actions/runs/49079129491)。项目复核重现 §4.7 数值并核对 A-R2 实验。Chen–Dafnis–Paouris 定理 1(i) 的协方差条件仍请专家确认。

`cdf689d` 通过 [CI 49081393397](https://github.com/C18519898242/threshold-mldsa/actions/runs/49081393397) 和项目复核。[A-R2 统计引理](audit/A_R2_STATISTICAL.zh-CN.md)覆盖三档配置、内外两个半径。[复算脚本](../scripts/audit/a_r2_statistical.py)将 Gaussian 启发式和有理数上界分开计算。在独立、未编程的经典矩阵预言机和新鲜理想源等前提下，若不按建钥成功条件化，单路径加法路线的像分布项 $Mp\Delta<2^{-981}$。该项不含球冠、预言机编程和有限模拟损失。

`25575d7` 通过 [CI 49086283303](https://github.com/C18519898242/threshold-mldsa/actions/runs/49086283303) 和项目复核。[Default KS2](../keyshare.go) 对根与子路径强制精确能量条件 (E)。206 位球冠项不再依赖分片查询预算，缺少单独能量证据的 Default KS1 仍按 181 位核算。[迁移说明](../CHANGELOG.md)列出旧开发版 Default KS2/XK2 的兼容边界。另两档、KS1/XK1 及所有 `SignSuiteID` 保持不变。

本轮已整理 [Phase A 双语总览](../PHASE_A.zh-CN.md)、[复核清单](phase-a/REVIEW.zh-CN.md)与[第二式归约草案](phase-a/REDUCTION.zh-CN.md)。打包以 `25575d7` 为实现基线，记录独立的材料提交和 SHA-256。只准备设计与证明评审，尚未对外提交，未完成 Phase B 或 G-10 最终冻结。

**待办**　[G-02 §4.9](SECURITY_PROOF.zh-CN.md) 已汇总 §4.1 第一式，R2-02 加法路线候选闭合，待独立复核。Phase A 首要开放问题为第二式，即 J 到 MLWE 与 SelfTargetMSIS / MSIS 的归约。须确认矩阵预言机前提、统计引理、平均球冠界、有限模拟和历史损失。G-01 实机验收与 G-08 宿主联验单列，未推送预发布标签。

下文“当前状态”和任务缺口均以 v0.5 初始基线为准。

## 一、硬约束（修改全程必须遵守）

1. **禁止触碰审查归档目录**：不修改、不暂存、不提交未跟踪目录 `docs/opus-review/`（及仓库外本地审查记录 `reviews/`）。
2. **标准 FIPS 204 对拍**：未修改的 `github.com/cloudflare/circl v1.6.5`（`mldsa44` / `mldsa65`）双向闭环与 `VerifyMu` 必须持续 100% 通过。
3. **关键耦合约束——`SuiteID` / `ParameterHash` 与 `samplerTag` 解耦（保证旧分片与 `Q_sign` 配额兼容）**：
   - 在当前实现中（`params.go`），`ParameterHash` 同时哈希了**密钥参数**（`profileID, k, l, eta_share, B_max`）和**签名参数**（`nu, R, RPrime, ParallelSlots, MaxBatches, Log2QSign`）；`SuiteID` 编码拼接了协议版本、`profileID`、`samplerTag` 和 `ParameterHash`。`KeyShare` 加载时严格校验 `k.SuiteID == params.SuiteID` 与 `k.ParameterHash == params.ParameterHash`，且旧 `keyContext` 直接哈希了包含 `samplerTag` 与签名参数在内的旧 59 字节 `SuiteID`。因此，**简单地把 `samplerTag` 从新 `SuiteID` 中删掉并不能自动保持旧 `keyContext` 不变**——输入变了，旧 `keyContext` 必然变化，导致旧 `KeyShare` 失效或配额重置。
   - **可选方案二选一（设计阶段必须明确拍板）**：
     - **方案 A（推荐：冻结 Legacy 密钥套件 + 拆分新套件参数）**：
       1. **对已有 `MLDSAKS1` v1 旧分片**：v1 字节流没有存储 `SuiteID` 和 `ParameterHash`。`UnmarshalKeyShare` 应按 `(formatVersion=1, profile)` 查找冻结的 legacy 参数。根分片应使用冻结的 legacy `SuiteID` 和文件中的钱包标识、根 rho、chain code 重算 `wantKC`。派生子分片只保存子 rho，加载时用保存的 `KeyContext` 与路径校验子 rho。`MLDSAXK1` 缺少钱包标识和 chain code，不能独立重算根 `KeyContext`，应保留现有子 rho（如适用）和密钥代数校验。宿主通过 AEAD 绑定记录身份和元信息。新密钥套件必须使用明确的新格式版本或显式套件判别字段。旧钥延续原 `(keyContext, pathBytes)` 配额，新的 `SignSuiteID`、`samplerTag` 和签名参数绑定进 `signCtx` 与签名帧；
          - **Legacy 命名与混跑运维约束**：（a）在文档中明确冻结 legacy `SuiteID` 字面值里的 `"drop2-f64-v1"` 字段在升级后仅作为历史密钥套件标识符，**不再代表当前实际运行的新采样器**；（b）因新 `SignSuiteID` 进入 `signCtx`，新旧版本节点混跑会算出不同 `signCtx`，必须要求三方同步升级或在签名帧头中显式携带签名套件版本号以便不匹配时尽早、明确报错拒绝；
       2. **对新生成密钥**：把 `ParameterHash` 拆分为**允许重叠的两组参数**：`KeyParameterHash`/`KeySuiteID` 绑定**全部决定分片生成与筛选的参数**（`profileID, k, l, eta_share, B_max, nu` 并固定谱筛选算法版本与阈值规则 $1/\nu^2$ 权重）；`SignParameterHash`/`SignSuiteID` 同样绑定签名使用的 **`nu`**（以及 `R, RPrime, ParallelSlots, MaxBatches, Log2QSign, samplerTag`），且启动签名时必须校验签名套件的 `nu` 等公共参数与密钥套件兼容。
       3. **验收与遗留声明**：使用冻结的 `v0.5` 二进制样本。`MLDSAKS1` 根分片验证冻结 legacy `SuiteID` 下的 `wantKC`。子分片与 `MLDSAXK1` 验证读取和序列化的逐字节兼容性、密钥代数自洽，以及适用时的子 rho 关系。另行验证根密钥与子密钥恢复一致及 `SessionGuard` 的 `Q_sign` 计数连续性。旧钥曾使用 `drop2-f64-v1` 的有限精度损失需要独立论证。若审计要求严格零浮点历史，须切换到重新 DKG 建立的密钥。
     - **方案 B（破坏性升级）**：若随 `V-01` 顺带升级协议主版本并更换全部 `SuiteID`/`keyContext`，则必须在升级说明与操作规范中强制规定 **严禁把任何旧分片迁移或在新 `keyContext` 下用同一私钥重签（必须重新 DKG 建钥）**，绝不允许同一底层密钥横跨两个 `keyContext` 消费配额。
4. **中英文文档同步**：所有安全边界、参数与算法修改须同步更新 `docs/PROTOCOL_SPEC.md` 与 `docs/PROTOCOL_SPEC.zh-CN.md`（正文按章节号 `§` 与符号名引用，避免行号漂移）。

---

## 二、待完成的 3 项核心任务

### 任务 1（V-01）：定点 / 常量时间采样器设计、Rényi 误差归约与实现

#### 当前状态与涉及符号
- `sign.go`：`randUniformOpenZeroOne`、`sampleDrop2Mask` 目前使用 `float64` Box-Muller 变换（`math.Log`、`math.Sqrt`、`math.Cos`、`math.Sin` + 53-bit 截断 `u1 >= 2^-53`）；`AdvanceRound3` 中使用 `delta1`/`delta2`（`float64`）与平方范数进行超球面局部拒绝判定。
- `internal/ring/`：`NegacyclicMulInt`（`ntt.go`）、`IntPolyToPoly`（`poly.go`）及 Round 3 秘密响应拼接路径。

#### 路线定型（二选一明确推荐路线 2）
- **明确采用路线 2（优先推荐，证明风险最小）**：使用**高精度纯整数 / 定点数实现逼近现有的“连续超球面 Drop-2 + 取整”目标分布**，沿用并规约回规范现有的局部 Rényi 拒绝采样界（约 $2^{-135}\sim 2^{-138}$），而不推倒重做一套全新离散目标分布的拒绝采样证明。（仅当 Phase A 审计方明确倾向于全新原生离散分布时，再切换至路线 1 重写完整拒绝证明。）
- **比较对象与绝对连续条件**：
  - 比较的分布 $P_{\text{impl}}$（实际定点数实现）与 $Q_{\text{ideal}}$（模拟器/规范连续理想模型），应当建立在**对外可观测的公开联合输出 `(z, accept/reject, 被拒槽的 w)`** 上，而不是内部的 $\tilde{y}$ 或浮点 `delta`——以此绕开“连续实数 $\tilde{y}$ 与定点内部态支撑集不同”的困难。
  - 必须显式验证并证明支撑包含 / 绝对连续条件 **$P_{\text{impl}} \ll Q_{\text{ideal}}$**（对任意公开输出 $x$，只要 $Q_{\text{ideal}}(x) = 0$，则 $P_{\text{impl}}(x) = 0$；否则有限 Rényi 散度退化为 $\infty$）。
  - 优先采用 **Prest (2017) 相对误差引理**（[ePrint 2017/480](https://eprint.iacr.org/2017/480)，阶段 2 需核对并标注所引用的精确版本与引理编号）：当逐点满足 $|P(x)/Q(x) - 1| \le \delta$ 且满足支撑约束时，直接导出单步 $R_\alpha$ 上界，并将定点数位宽、缩放与取整误差代入计算。

#### 数学验收口径：自适应组合、单位统一与提前中止边界
1. **自适应条件组合与统一 Rényi 单位（严禁直接套用 $P^{\otimes L}$ 独立同分布记号）**：
   - 敌手可根据此前 transcript 历史自适应选择消息、决定重试或提前中止，因此 **不得** 假设多次执行之间独立同分布而直接使用 $P^{\otimes L}$；
   - 必须对**任意可达历史（reachable transcript history）$h$** 下的单次条件分布 $P(\cdot \mid h)$ 与 $Q(\cdot \mid h)$，证明一致成立的单步散度上界 $\sup_{h} R_\alpha(P(\cdot \mid h) \| Q(\cdot \mid h)) \le R_{\alpha,\max}$，再以 **Bai–Langlois–Lepoint–Stehlé–Steinfeld（*Journal of Cryptology*, 2018）针对自适应查询的乘性组合引理**为主引用（辅以 **Mironov (2017), Proposition 1**，[arXiv:1702.07476](https://arxiv.org/pdf/1702.07476)）逐层对本文条件分布执行自适应组合得到总计次数 $L$ 下的界；
   - **统一 Rényi 散度单位**（杜绝自然对数与 $\log_2$ 混淆）：整份文档统一以乘法形式 $R_\alpha$ 或明确标注下标区分 $D_\alpha^{\text{bits}} = \log_2 R_\alpha$ 与 $D_\alpha^{\text{nats}} = (\ln 2)\, D_\alpha^{\text{bits}}$；在写出由全局 $R_\alpha$（或 $D_\alpha^{\text{nats}}$）转换到伪造者 EUF-CMA 优势损失的概率保持不等式时（如 $\Pr[E]_{\text{impl}} \le (\Pr[E]_{\text{ideal}})^{1 - 1/\alpha} \cdot \left(R_{\alpha,\text{total}}\right)^{(\alpha-1)/\alpha}$ 或等效 $\exp\!\big(\frac{\alpha-1}{\alpha} D_{\alpha,\text{total}}^{\text{nats}}\big)$），公式两边单位必须完全严格一致。
2. **Round 2 提前公开 `w` 的配额收口（直接采用选择 2：前移 `ReserveSession` 与 `ConsumeBatch`）**：
   - 原实现在 `AdvanceRound2` 公开 `w`，却到 `AdvanceRound3` 才调用 `ReserveSession` 与 `ConsumeBatch`——若先公开 `w` 后在 Round 2 提前中止，次数不受 `MaxQSign` 限制，而模拟器为继续 Round 3 的会话构造 `w`（反推路线）又带误差，会导致归约中误差次数无界。
   - **直接采用选择 2（改动极小，彻底闭合 $L$ 的覆盖范围）**：将 `AdvanceRound3` 中的 `ReserveSession` 与 `ConsumeBatch` 提前到 `AdvanceRound2` 公开 `w` 之前执行（同步更新 `PROTOCOL_SPEC` §2.2 中的配额预留与消费时机描述）：
     - 依然严格满足“先占配额、再消费批次、最后读取秘密”；
     - 每个批次的 `w` 对外公开前都会占用唯一的 `(sessionID, batch)`，从而保证**所有已公开 `w` 的次数严格被 $L = \text{MaxBatches} \cdot K \cdot Q_{\text{sign}}$ 覆盖**，无需在证明中额外处理无界 Round 2 中止的条件散度；
     - 不引入新的 DoS 放大（恶意方原本就能在 Round 3 故意中止消耗配额）。
   - **归约中必须明写两条硬性不变量**：
     1. 区分本地输入校验与依赖秘密的签名计算：构造函数阶段对分片结构/范数界的本地合法性校验（`validateKeyShareForUse`）不对外发出任何协议输出；**在调用 `ReserveSession` 与 `ConsumeBatch` 之前，任何协议轮次绝不将基于秘密分片 $(s_1^{(i)}, s_2^{(i)})$ 算出的签名响应或秘密相关信息发送给对端**；
     2. **`(y1, y2)` 永远不得由 `(sessionID, key)` 等确定性方式派生**（必须保持每次批次从真实熵源 `crypto/rand` 重新采样），否则用同一 `sessionID` 重启会复用 nonce。
3. **精准界定常量时间改造范围**：
   - 每个槽位最终的接受/拒绝布尔结果以及被拒槽位的 `w` **本来就是协议公开输出**，按该公开结果分支不构成秘密泄露；
   - 必须严格常量时间化（使用 `crypto/subtle` 等无分支/恒定访存原语）的是**得出该公开结论之前的秘密计算路径**：掩码采集与定点缩放、秘密相关范数累加、`NegacyclicMulInt`、`IntPolyToPoly`、局部响应 `z1`/`z2` 组装与拒绝阈值比较。
4. **辅助测试的准确角色**：
   - 分布统计回归测试（卡方 / KS）与 dudect 风格计时测试（Welch $t$-test）纳入单测，并**严格标注为排错回归检查，不充当有限精度误差界证明或绝对常量时间证明**。

---

### 任务 2：格攻击建模（`lattice-estimator`）与分层 Transcript 归约证明

#### 2A. 固定版本 `lattice-estimator` 评估（区分威胁视角 + 密钥恢复 MLWE + 伪造 MSIS + 条件化论证）
- **当前规格已核对基线**（`docs/PROTOCOL_SPEC.md` §3.3）：
  - 简化 primal-uSVP/GSA 模型参考值：`MLDSA44`（2 方共谋 $\beta_{\text{BKZ}} \approx 424$；0 方共谋 $\approx 466$，*需 $T^{(i)}$ 严格保密，按当前架构不可达*）；`MLDSA65Default`（2 方共谋 $\approx 566$，标准单方参考 $\approx 624$）；`MLDSA65ExportCompat`（2 方共谋 $\approx 519$；0 方共谋 $\approx 566$，*需 $T^{(i)}$ 严格保密，按当前架构不可达*）。*（`387` 仅为已弃用 ML-DSA-44 三元分片对比参考值。）*
- **完整执行要求**：
  1. 锁定 `malb/lattice-estimator` 的具体 Git commit SHA，并在 `scripts/audit/` 提交可一键复现脚本与环境说明；
  2. **MLWE（密钥恢复方向）i.i.d. 基线估算——覆盖 2/1/0 方共谋全视角，并以单分片单目标估算作为参考基线**：
     - 因为 `KeyShare` 中默认持久化并序列化了全部三方的 `PartyPublicT [3]ring.Vec`（见 `keyshare.go` `KeyShare` 与 `MarshalBinary`），**$T^{(i)} = A s_1^{(i)} + s_2^{(i)} \pmod q$ 按设计属于公开值**。因此，**`0 方共谋`下通过隐藏 $T^{(i)}$ 得到的聚合秘密较高估值在当前代码架构下实际拿不到，现实的单目标攻击估算参考基线应锚定单分片实例**（`MLDSA44 ≈ 424`、`MLDSA65Default ≈ 566`、`MLDSA65ExportCompat ≈ 519`；注：该数字仅为特定单目标攻击路线的估算基线，不构成“安全强度下限”证明，也不能排斥更低成本的多目标、联合或 transcript 攻击）。
     - 参照 [estimator.lwe_parameters 文档](https://lattice-estimator.readthedocs.io/en/latest/_apidoc/estimator.lwe_parameters.html)（`LWEParameters` 的 `Xs`/`Xe` 模型）对 3 个档位运行完整 **primal / dual / hybrid** 攻击模型，严格区分以下 **4 种视角**：
       - **2 方共谋视角**：敌手掌握 2 方分片及被攻击方公开的 $T^{(i)}$，恢复剩余 **1 个**单方分片；
       - **1 方被攻破视角（现实中最常见）**：敌手仅偷取到 **1 个节点**的分片文件，即可直接读出另外两方的 `PartyPublicT`（$T^{(j)}, T^{(k)}$），从而**逐个独立求解剩余 2 个单方分片后再相加**——每份难度与“2 方共谋”相同，若仅按**顺序复用单目标攻击算法**换算，总工作量约为 **2 倍**单分片成本（约高 **1 bit**，不宣称为经证明的安全增益，仍须评估联合/多目标攻击）；
       - **0 方共谋——仅持有最终 FIPS 204 公钥 `PK`**：攻击聚合秘密 $s = \sum s^{(i)}$（仅在假设所有分片文件、备份与 DKG 网络流量中的 $T^{(i)}$ 均保密时才成立）；
       - **0 方共谋——持有公开 DKG/派生 Transcript 或任一份分片公开段（含三份独立 $T^{(i)}$）**：若按**顺序复用单目标攻击算法**逐个求解 3 个单方分片再相加，总工作量约为 **3 倍**单分片实例（在单分片估算上约加 **1.6 bit**，同样不视作无条件安全增益保证）。
     - **同步修正规格书表格措辞（`docs/PROTOCOL_SPEC.md` & `.zh-CN.md` §3.3）**：目前表内两处说法（`MLDSA44` 的“+12.3 bit / 466”以及 `MLDSA65Default` 的“0 方共谋接近标准 $\eta=4$”）依赖“$T^{(i)}$ 全程机密”的前提；阶段 1/2 必须同步修订中英文规格书，**改为以单分片单目标估算基线为主指标，或在同一单元格中显式加注“仅当三方 $T^{(i)}$ 对敌手严格机密时才成立；按当前代码架构 $T^{(i)}$ 为公开值”**。
  3. **谱筛选联合条件分布到 i.i.d. 模型的严谨论证（区分单方事件与三方联合事件，写为符号公式）**：
     - 谱筛选按 `ctr` 独立重采样直至事件 $S_i$（第 $i$ 方的 $\widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$）通过为止，实际分片分布正是 i.i.d. 分片分布以筛选事件为条件的条件分布（由于施加在多项式 FFT 模上界上，分片坐标间具有相关性）；
     - 设单方筛选通过率的下界为 $p_{\min}$：
       - **2 方共谋视角（仅剩 1 个未知诚实方事件 $S_h$）**：条件是“$S_h$ 与两个已知共谋方分片相互独立且 $S_h$ 仅依赖诚实方本方分片与公开参数”，对任意攻击事件 $E$ 有 $\Pr[E \mid S_h] \le \Pr[E] / p_{\min}$；在实测通过率约 $0.98$ 下约为 $0.98^{-1} \approx 1.02\times$（~0.029 bit 损失）；
       - **1 方被攻破视角（剩余 2 个未知诚实方均独立通过筛选，联合事件 $S_j \cap S_k$）**：条件是两方独立抽样，对任意攻击事件 $E$ 有 $\Pr[E \mid S_j \cap S_k] \le \Pr[E] / p_{\min}^2$；在通过率约 $0.98$ 下约为 $0.98^{-2} \approx 1.041\times$（约 **0.058 bit** 损失）；
       - **0 方共谋视角（3 个未知分片均各自独立通过筛选，联合事件 $S_1 \cap S_2 \cap S_3$）**：条件是三方独立抽样，对任意攻击事件 $E$ 有 $\Pr[E \mid S_1 \cap S_2 \cap S_3] \le \Pr[E] / p_{\min}^3$；在通过率约 $0.98$ 下约为 $0.98^{-3} \approx 1.062\times$（约 **0.087 bit** 损失，**不能用单方的 `< 0.03 bit` 覆盖零共谋或 1 方被攻破场景**）；
     - **形式化结论与经验估计严格区分**：正式证明与规格表格结论写成依赖 $p_{\min}$ 的符号公式；10k–20k MC 实测通过率（~98.03%–98.72%）及 99% Clopper–Pearson 下界明确标注为 **经验/统计估计（empirical estimate）**，不冒充无条件解析下界。
  4. **伪造方向（`SelfTargetMSIS` / `MSIS`）的严谨表述**：在评估章节明确写出：**3-of-3 门限签名复用与标准 FIPS 204（见 [NIST FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) §3.2）完全相同的验证关系以及相同的 `(z1, hint)` 验证边界（$\gamma_1 - \beta$、$\omega$）；完整的 EUF-CMA 安全归约必须显式说明底层 `MLWE` 与 `SelfTargetMSIS` / `MSIS` 假设、门限密钥分布差异以及额外公开 transcript 和签名查询的模拟影响**。

#### 2B. 分层安全的 Transcript 归约证明（严格对齐 `PROTOCOL_SPEC` §2.1 安全矩阵）
- 文档（新增中英文 `docs/SECURITY_PROOF.md` / `.zh-CN.md`）必须将建钥与签名拆开论述：
  1. **DKG 与派生境界（`Mode A` — 半诚实 / 可信范数合规）**：
     - 显式写明：`v0.5` DKG **没有**针对 $\|s^{(i)}\|_\infty \le \eta_{\text{share}}$ 与谱界 $\widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$ 的零知识范围证明，仅通过 Commit-Reveal + `EchoSeedComHash` + `EchoTComHash` 防御 rogue-key 与 equivocation；
     - 签名不可伪造性归约明确**以“已建立合法 `KeyShare`（各分片满足范数与谱界）”为前置假设**；是否补充恶意安全 DKG ZK 证明单列为后续协议演进决策项。
  2. **签名阶段（`Sign` — 静态不诚实多数 $t_{\text{corrupt}} \le 2$ 主动敌手，以有效 `KeyShare` 建立为前提）**：
     - 在 ROM/QROM 假设边界下给出 EUF-CMA 模拟归约，完整覆盖：`ReserveSession`/`ConsumeBatch` 前移至 `AdvanceRound2` 公开 `w` 之前（所有公开 `w` 严格被 $L$ 覆盖，见任务 1.2）、多批次重试（`MaxBatches`）中被拒槽位公开的 $w^{(j)}$（含 `R2-02` 拒绝路径）、Round 3 无回显非对称状态、`R3-02` 确定性选槽、单槽可追责中止（`IdentifiableAbortError`）、per-key 串行租约与 $Q_{\text{sign}}$ 不可回滚配额，并绑定任务 1 定点采样器的自适应 Rényi-EUF-CMA 优势界。

---

### 任务 3：送审前代码隔离、完整性边界、Fuzz 与威胁模型定型

#### 3A. 高风险 / 测试专用导出接口隔离决策与评估
- **`Mode B`（`SplitFromSeed`、`SplitStandardPrivateKey`）**：存在单方互信息泄露（`dkg.go`），建议迁入 `//go:build mldsa_testing` 编译标签文件或独立测试辅助包，使默认生产构建彻底不导出单方泄露私钥的拆片接口。
- **私钥重构导出接口（`CombineExportStandardPrivateKey`、`CombineExportExtendedKey`，`keyshare.go`）**：这两个公开 API 会在单机内存合体还原完整私钥（风险不低于 Mode B），**必须与 Mode B 一并评审决策**：是同样收进 `//go:build mldsa_testing`，还是保留为显式 opt-in 恢复能力并强化高危标注；同时**必须评估并记录将接口移入编译标签后对公开 Go API 及下游 `go-mpc-sdk` 的破坏性影响**。
- **`MLDSA65ExportCompat`**：持续明确其为“刻意降低格强度以换取 4032B 导出兼容的 opt-in profile”。

#### 3B. `KeyShare` 与 `ExtendedRecoveryKey` 落盘完整性与防回滚边界定型
- **不采用“文件内自附明文摘要”替代认证**：若无外部独立密钥/认证锚点，攻击者可同步伪造字段与摘要。
- **定型方案**：
  - **`MLDSAKS1` v1 与 `ExtendedRecoveryKey`（`MLDSAXK1`，`keyshare.go`）必须均纳入宿主强制 AEAD 保护清单**：后者保存完整重构私钥 $(s_1, s_2, K)$，泄露风险高于单个 `KeyShare`；
  - **显式划清 AEAD 能力边界**：AEAD（如 AES-256-GCM / ChaCha20-Poly1305）只提供**机密性与密文真实性/防篡改完整性**，**不能防止存储回滚、虚拟机快照重放或磁盘旧版本覆盖（anti-rollback 严格依赖宿主的持久化不可回滚存储 / ACID 事务屏障）**。

#### 3C. 原生 Fuzz 目标建设 + 威胁模型（`THREAT_MODEL`）+ 送审交付包
1. **补建仓库缺失的原生 `Fuzz*` 用例与 CI 冒烟**：
   - 当前仓库尚无 Go 原生 `Fuzz*` 测试函数，CI 也无 fuzz 步骤。必须在阶段 1 或阶段 3 补建原生 `Fuzz*`（`FuzzUnmarshalKeyShare`、`FuzzUnmarshalExtendedRecoveryKey`、Round 1/2/3 与 DKG/Derive 消息解析及状态机驱动，覆盖 ML-DSA-44 与 ML-DSA-65）并在 `.github/workflows/ci.yml` 增加定时冒烟 step。
2. **编写中英文威胁模型 `docs/THREAT_MODEL.md` / `.zh-CN.md`**（严格对齐 `PROTOCOL_SPEC` §2.1）：
   - 精确区分 **DKG（半诚实/可信范数合规）** vs **Signing（静态 $t \le 2$ 主动敌手，不保活跃性）**，并**显式声明 `PartyPublicT`（$T^{(i)}$）按设计属于公开值，绝不作为抗密钥恢复的安全依赖**；
   - **明确收窄“可追责”承诺**：规范范围内的 `z1` 尖峰、符号对齐 / `8094` 常量偏置 `z2` 攻击、正交支撑集 hint 膨胀均可通过逐方校验并制造 DoS，**不会触发 `IdentifiableAbort`**；
   - **遥测定位**：`SuspectEvents()`（`"z1_inf"`、`"z2_corr"`）仅作非中止遥测与宿主告警依据，**绝不能当作加密可验证恶意证据**或自动触发惩罚；第三方仲裁 `(w^(j), z^(j))` 争议需依赖宿主签名全部 Round 1/2/3 帧；
   - **内存边界**：Go `clear()` 仅作尽力擦除，不承诺防冷启动/内核转储/Spectre；
   - **对宿主的 4 项强制契约**：
     1. 节点间 **mTLS + `From` 身份校验**；
     2. **`MLDSAKS1` 与 `MLDSAXK1` 均由宿主以 AEAD 加密落盘**（且 AEAD 不防回滚）；
     3. **持久化不可回滚 ACID `SessionGuard`（解决 `TTL` 僵尸持有人，需接口方案二选一拍板）**：
        - 当前 `SessionGuard.ConsumeBatch(keyContext, pathBytes, sessionID, batch)` 接口参数里**没有携带租约代次 / fencing token 的字段**，且 `ReserveSession` 对同一 `sessionID` 幂等——因此仅靠 TTL 到期释放，暂停后恢复的旧持有者仍能通过 `ConsumeBatch`。
        - 阶段 1 必须从下面两条路径中明确选定一条并记录其对公开 Go API 的破坏性影响（与 3A 的 API 评估联动）：
          - **接口方案 A（推荐，API Breaking）**：升级 `SessionGuard` 接口——让 `AcquireKeyLease` 返回单调递增 `leaseToken`（如 `uint64`），并将其作为参数传入 **`ReserveSession`、`ConsumeBatch` 与 `ReleaseKeyLease`**，在 ACID 事务内部原子校验 `active_lease.token == leaseToken && active_lease.session_id == sessionID`（确保失效的僵尸持有者连 `ReserveSession` 也无法通过，避免白白消耗 `Q_sign` 配额）；
          - **接口方案 B（兼容签名）**：保持现有方法签名不变，但在接口契约中强约束宿主构造的 `SessionGuard` 实例必须按单次租约生命周期绑定；**且各个每租约句柄底层必须共享同一套持久化 `Q_sign` 配额与批次数去重数据库记录，句柄失效校验与配额/消费写入必须在同一个数据库原子事务内执行**（绝不能只靠进程内存中的失效标记）。
     4. 连续 `ErrMaxBatchesExhausted` 与遥测告警熔断。
3. **编写 `docs/AUDIT_SCOPE.md`**：列明审计范围、前置假设、开放缺口清单（Gap List）与全部自动化检查/Fuzz/格估计复现命令。

---

## 三、原始推进顺序（历史基线，现行顺序见审计台账 §4）

1. **阶段 1：威胁模型 + 缺口定界 + 低风险隔离 + Fuzz 起步**
   - 落地 **任务 3A**（Mode B 及导出私钥 API 评估/隔离）、**任务 3B**（`MLDSAKS1` + `MLDSAXK1` AEAD 与防回滚边界定型）、**任务 3C**（`THREAT_MODEL` 明确 `PartyPublicT` 为公开值、`SessionGuard` fencing token 接口选型、收窄可追责边界、`AUDIT_SCOPE`、补建 `Fuzz*` 原生函数、同步修订中英文 `PROTOCOL_SPEC` §3.3 表格措辞及 `KeySuiteID`/`SignSuiteID` 解耦选型）。
2. **阶段 2：格攻击建模 + `V-01` 采样器设计与归约框架（→ 提交审计方做 Phase A 设计评审）**
   - 完成 **任务 2A**（`lattice-estimator` primal/dual/hybrid 脚本覆盖 **2 方 / 1 方 / 0 方**全视角并以单分片单目标估算作参考基线 + 条件概率 $1/p_{\min}$、$1/p_{\min}^2$ 与 $1/p_{\min}^3$ 论证 + 经验置信区间 + `SelfTargetMSIS`/`MSIS` 声明）、**任务 1 设计稿**（路线 2 + $P_{\text{impl}} \ll Q_{\text{ideal}}$ + Prest 2017 引理 + 统一比特/纳特单位 + Bai et al. 2018 主引用的自适应历史条件组合 + 选择 2 在 Round 2 公开 `w` 前预留/消费配额以全量纳入 $L$）、**任务 2B**（分层 `SECURITY_PROOF` 框架）。
   - **强烈建议在此节点请密码学审计方先审设计和证明框架**，定型后再写代码。
3. **阶段 3：`V-01` 实现与回归验证**
   - 实现常量时间／定点采样器和公开结论前的秘密计算路径，将 `ReserveSession`／`ConsumeBatch` 前移至 `AdvanceRound2`，并落实选定的 `SessionGuard` 租约方案。更新 `SignSuiteID`、`samplerTag` 与黄金向量，按 §一第 3 项方案 A 的验收条件覆盖根分片 `wantKC` 和旧格式逐字节／代数回归。更新规格 §2.2 与 `SECURITY_PROOF` 终稿，补全分布、dudect 与 fuzz 覆盖。
4. **阶段 4：全量验收与冻结送审（Phase B 终审）**
   - 在 Linux CI 环境跑通 `gofmt -l .`、`go vet ./...`、`go test -race -count=1 ./...`、全部 `Fuzz*` 冒烟与 `scripts/audit/` 格估计复现脚本，冻结最终 commit / tag 交付审计方。
