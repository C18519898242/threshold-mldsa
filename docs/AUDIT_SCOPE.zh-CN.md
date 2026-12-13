# 送审范围与证据台账

[English](AUDIT_SCOPE.md) | **简体中文**

## 1. 身份与状态

首次记录于 2026-12-09，进度更新于 2026-12-13。`audit-prep` 分支以 `27d0057` 为基线，首个提交 `9210b84e063b7d379531adbd4bfcbfa141ef442b` 加入了 `docs/PRE_AUDIT_MEMO.zh-CN.md` v9。实施时以备忘录当前版本为准。最终送审版本将另行确定提交和标签（§7）。

**Phase A 快照。** `25575d76ebfe1f0b23aa9b91366900dbf469d959` 通过[运行 49086283303](https://github.com/C18519898242/threshold-mldsa/actions/runs/49086283303)和 Default KS2 项目复审。按[总览](../PHASE_A.zh-CN.md)、[复核清单](phase-a/REVIEW.zh-CN.md)和[第二式归约草案](phase-a/REDUCTION.zh-CN.md)定位材料。包内 `REVISION.json` 单列实际打包提交，`SHA256SUMS` 核对清单和内容。

[audit/BASELINE.json](audit/BASELINE.json) 记录 Git blob 原始字节的 SHA-256 和源码清点数量。`files` 按 `code_baseline` 复核，历史备忘录按 `memo.commit` 复核。在 Bash 等保留原始字节的 shell 中，将记录的提交和路径代入 `git cat-file blob "$revision:$path" | sha256sum`。该命令在各平台使用相同字节，不受检出文件的换行格式影响。历史测试结果对应此前的运行记录。

## 2. 范围

审阅和加固根包 Go 源码、`internal/ring`、`internal/fips204`、测试／样本、`go.mod`／`go.sum`、`.github/workflows/ci.yml`、双语 README、双语规格和新增审计／证明材料。覆盖三个启用配置 `MLDSA44`、`MLDSA65Default`、`MLDSA65ExportCompat`；禁用的 `MLDSA87` 必须继续 fail closed。

禁止修改并排除出交付包：未跟踪的 `docs/opus-review/` 及外部 `reviews/`。`docs/superpowers/` 中的内部计划仅保留在本地。最终交付使用明确的文件清单，并纳入受版本控制的执行简报 `docs/PRE_AUDIT_MEMO.zh-CN.md`。宿主／SDK 实现、部署服务、生产密钥、付费 API 调用与发布不属于本次密码库准备范围；宿主义务仍是必要前提，排除其实现不代表已证明其合规。

## 3. 开放义务

下列各项是工程／证明义务，不是独立验证的漏洞或严重等级。**全部保持开放。** 写出契约不等于已提供实现证据。

| ID | 当前源码依据 | 闭合所需证据 |
| --- | --- | --- |
| G-01 | [定宽分段采样](../g01_mask.go)直接使用 `crypto/rand`，[sign.go](../sign.go) 执行精确整数拒采 | 待复核[混合引理](audit/G01_SAMPLER.zh-CN.md)、机器码、清零和硬件时序。 |
| G-02 | [定理 1 与在线模拟](SECURITY_PROOF.zh-CN.md) | **Phase A 首要开放问题为 §4.1 的第二个不等式。** 如何从 J 归约到 MLWE 与 SelfTargetMSIS/MSIS，并处理筛选后的逐方公开 T、共享矩阵、腐化分片和关联路径？复核 §4.9 的加法证明、历史损失及 ROM/QROM 边界。 |
| G-03 | [两组标准对照和 12 个场景](audit/G03_ESTIMATES.zh-CN.md)已获准进入 Phase A | **开放问题：同一路径的三方共享 A，预处理能在多个目标间分摊多少？** 跨路径按各自派生的 ρ 另审。顺序重复的 +1、+1.585 bit 不能计作安全增益。复核公开表差异、条件化、聚合近似和伪造假设。 |
| G-04 | `sign.go` 先预留和消费再返回 Round 2 | **库内实现复核通过** 核对 [G04 用例](audit/BATCH3_TEST_PLAN.zh-CN.md)及 fuzz 中的实际提交记录，持久账本与重启证据待宿主提供。 |
| G-05 | `guard.go` 单调代次、原子校验与到期，`sign.go` 条件释放及独立清理诊断 | **库内实现复核通过** [迁移说明](../CHANGELOG.md)列出宿主事务和发送要求。防回滚与实际发送隔离待 G-08 验证。 |
| G-06 | `modeb_disabled.go`、`modeb_testing.go`、`errors.go`、`keyshare.go` | **已实现，待审计方确认。** 默认构建已将 Mode B 构造函数隔离在 `//go:build mldsa_testing` 后，并在加载／序列化／签名／派生／导出路径拒绝 `KeyOriginModeBImport`（返回包装 `ErrModeBDisabled` 的 `ErrInvalidMessage`；无 `rootSeed` 的合法 Mode B 派生返回 `ErrMissingRootSeed`；`TestModeB_RejectedInDefaultBuild`）作为防止误用的 API／格式策略（明文防篡改仍依赖宿主 AEAD）。`-tags mldsa_testing` 保留 Mode B + CIRCL 交叉验证，并已核查工作区 `go-mpc-sdk` 与 `mpc-node-api` 尚未导入 `threshold-mldsa`。已通过 Linux CI run `48820473874`（`6b5c351`，`ubuntu-latest`，`-race`）；后续 `ErrModeBDisabled` 细分已在本地 Windows Go 1.25.0 复测。 |
| G-07 | 冻结 v1 映射，支持 KS2/XK2，新建钥默认 KS2，两代密钥均使用 v5 签名 | G-08 联验宿主迁移和防回滚，保留历史公开量及配额记录。 |
| G-08 | 纯库把认证传输、AEAD 和持久状态交给宿主 | [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md) 记录必要契约；后续验证身份绑定、需要时的全帧签名、防回滚及运行告警／隔离。 |
| G-09 | `fuzz_test.go`、`sign.go`、`.github/workflows/ci.yml` | **已实现，待审计方确认。** 已补建 5 个有界原生 fuzz 目标（`FuzzUnmarshalKeyShare`、`FuzzUnmarshalExtendedRecoveryKey`、`FuzzDecodeRound3Payload`、`FuzzDKGAndDeriveStateMachine`、`FuzzSignStateMachine`），含 ML-DSA-44/65 确定性种子（直接调用生产 `startBatch`/`sampleMasks`）、规范往返与中止／租约释放／原始缓冲区清零不变量，及 CI 5s 冒烟步骤。已通过 Linux CI run `48820473874`（`6b5c351`，`ubuntu-latest`，`-race` 与 5 个 fuzz 冒烟）；后续 `startBatch` 去重重构已在本地 Windows Go 1.25.0 复测。 |
| G-10 | 未形成最终审计发行版或可复现交付清单 | 冻结准确 commit／tag、选定的受跟踪文件清单和哈希；真实命令输出／工具版本；排除审查归档与生产秘密。 |
| G-11 | `keyshare.go`、`params.go`、`dkg_derive_test.go` | **已实现，待审计方确认。** 已将 `CombineExportStandardPrivateKey` / `CombineExportExtendedKey` 定性为显式 opt-in 3-of-3 离线恢复接口（在线签名节点禁用，强制用后清零与 AEAD 静态保护且声明不防回滚），明确 `MLDSA65ExportCompat` 为降格强度 opt-in 配置，并补充 `TestCombineExport_RecoveryBoundariesAndZeroize`。已通过 Linux CI run `48820473874`（`6b5c351`，`ubuntu-latest`，`-race`）。 |

分析时视 `T^(i)` 为公开值，不因 AEAD 落盘而自动假定密码学公开 transcript 保密。单目标格攻击估值是参考工作量，不是经证明的安全下限。顺序重复单目标算法两／三次是一条攻击路线，不保证增加一／1.6 bit 安全性。条件概率惩罚使用对应的联合筛选事件，通过率测量属于经验数据。

G-07 还要求 `KeyParameterHash` 与 `SignParameterHash` 都绑定 `nu`，并将谱筛选算法／版本、余量和 `1/nu^2` 权重冻结为建钥规则；签名启动必须检查密钥／签名套件兼容性。新的 v2 格式还必须把 `origin` 纳入经认证的套件／元数据绑定，避免明文中 `KeyOriginModeBImport` 被改写为 `KeyOriginModeADKG`。说明 legacy `"drop2-f64-v1"` 字节仅识别历史密钥套件，不代表活跃采样器。要求三方同步升级，或在帧中显式携带签名套件版本以尽早拒绝不匹配，并补充混跑版本拒绝测试。子分片样本必须覆盖无法独立重算根上下文的边界，不能把子 rho 关系当成套件认证。

### G-02 的 Phase A 前提清单

- **矩阵预言机。** 请确认能否将 [ExpandA](../internal/fips204/sample.go) 建模为独立、未编程的经典 SHAKE128 随机预言机。[FIPS 204 算法 30、32](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf#page=48)规定展开方式，均匀随机流是证明前提。§4.3 和 §4.8 的全种子界无法认证某个具体 A。建钥成功条件化须另计。
- **调度与新鲜源。** 复核延迟承诺、共享 SHAKE256 流、每次开启的独立新鲜目标、查询上限及单路径账本。另计关联路径和历史公开量。
- **分片。** 须满足精确谱界和系数界。Default 采用 206 位球冠项时须逐个核对诚实分片的 (E)，包括子路径。[Default KS2](../keyshare.go) 在本地强制执行，未单独核验的 Default KS1 保留 181 位通用行。套件头无法证明对端分片的能量或来源。

## 4. 评审顺序与委托范围

1. **内部准备 Phase B 候选包。** 按 §7 整理证明、实现、测试和实机证据。用提交号和文件清单标识可复现的候选版本，列全未闭合假设，预冻结时不打标签。内部候选包仍在准备中。
2. **首次对外只委托 Phase A。** 评审设计、假设、证明义务及其与实现的对应关系。源码和测试记录作为辅助证据。先评估 J 到底层问题的归约。独立复核 [A-R2 统计引理](audit/A_R2_STATISTICAL.zh-CN.md)和 [§4.7 平均球冠引理](SECURITY_PROOF.zh-CN.md)，并检查矩阵及有限抽样论证。记录书面意见和处理结果。
3. **提前评审条件。** 若继续完成证明必须采纳新的关键假设或改动协议，先把相关问题提至 Phase A，再继续依赖这些结论的验证。起草候选假设不代表已经采纳。
4. **收到 Phase A 意见后。** 逐条处理并重跑受影响的验证，再决定正式 Phase B 实现审计范围和最终冻结安排。仅通过 Phase A 不构成发布批准。

## 5. 复现命令与缺失目标

基线 Go／模块要求以 `go.mod` 为准：Go 1.25.0、未修改 CIRCL v1.6.5。目标代码仅在适当隔离环境中执行：无外网、环境变量白名单、源码／工具链／依赖只读、仅 scratch 可写，且限制资源和运行时间。禁止模块／工具链自动下载，依赖需预置。本文不隐含授权安装依赖或下载 estimator。

Linux CI 检查（`.github/workflows/ci.yml` 在 `main`、`dev` 与 `audit-prep` 触发；已在 GitHub Actions run `48820473874` 于 `ubuntu-latest` 对提交 `6b5c351` 执行通过）：

```sh
gofmt -l .
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet -tags mldsa_testing ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1 go test -race -count=1 -timeout=10m ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1 go test -tags mldsa_testing -race -count=1 -timeout=10m ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -run=NONE -bench=. -benchtime=1x -timeout=10m ./...
```

`gofmt -l .` 必须输出空列表，仅退出码为零不足以通过。`-race` 需要受支持的 C 工具链。结果需附硬件、系统、Go 版本与构建标签。`.github/workflows/ci.yml` 在 `main`、`dev` 与 `audit-prep` 推送及 PR 时触发，覆盖格式化、`vet`、默认与 `-tags mldsa_testing` 的 `-race` 测试、有界 5s fuzz 冒烟与 benchmark 冒烟。

`fuzz_test.go` 中已实现的原生 fuzz 目标：`FuzzUnmarshalKeyShare`、`FuzzUnmarshalExtendedRecoveryKey`、`FuzzDecodeRound3Payload`、`FuzzDKGAndDeriveStateMachine`、`FuzzSignStateMachine`。在隔离环境中逐个用有界命令 `go test -run='^$' -fuzz='^TargetName$' -fuzztime=5s -parallel=1 .` 执行。解析器 round trip 只对接受的规范输入执行；状态机 fuzz 必须检查失败状态不变量（中止／结束状态、租约释放与原始底层缓冲区清零），不能仅检查无 panic。

[复算说明](../scripts/audit/README.md)覆盖 G-03 离线校验、G-02 数值界、A-R2 评审输入与统计界及 G-01 坐标和整批掩码计时。计时范围不含完整签名。

## 6. 执行状态

### 2026-12-13 进度

阶段 1 第 3 批从 `audit-prep` 的 `4154e3e` 开始。阶段 2 以通过复审的 `4b8137e` 为源码基线。各项正式闭合仍以 §3 的证据和评审记录为准。

| 工作项 | 当前状态 | 下一步或验收依据 |
| --- | --- | --- |
| 双语威胁模型、审计范围、证据基线 | 已建立 | 保留历史输入与执行证据 |
| 规格书 §3.3 安全估值措辞 | 已修正 | 新的数值评估由 G-03 负责 |
| G-06 Mode B 隔离 | 已实现，待审计确认 | 默认拒绝和测试标签对拍 |
| G-09 五个原生 Fuzz 目标及 CI | 已实现，待审计确认 | `1908737` 已通过 v5 回归 |
| G-11 私钥导出安全边界 | 已实现，待审计确认 | 核对离线恢复限制 |
| **G-04 Round 2 配额前移** | **库内实现复核通过** | 公开前记账、重传、提交回执丢失与同 ID 重启回归 |
| **G-05 SessionGuard 租约** | **库内实现复核通过** | 代次、TTL、并发争用及 G05-06 清理诊断回归 |
| **G-07 新旧密钥套件兼容** | **v5 激活复审通过** | [旧样本清单](../testdata/legacy_v1/manifest.json)、[验收矩阵](audit/BATCH3_TEST_PLAN.zh-CN.md)、[签名向量](../testdata/sign_v5.json) |
| G-08 宿主契约 | 已记录，待集成验证 | 认证传输、发送端租约校验、AEAD、防回滚和告警 |
| G-03 格攻击建模 | [基线复审无阻塞](audit/G03_ESTIMATES.zh-CN.md) | Phase A 复核共享矩阵多目标、标准对照、聚合近似与条件概率界 |
| G-01 V-01 定点采样器 | [v5 算术复审通过，已记录 Windows 诊断](audit/G01_SAMPLER.zh-CN.md) | 待裸机 x86-64 和实体 ARM64 验收 |
| G-02 完整安全归约 | [§4.9 第一式与 R2-02 加法路线候选闭合](SECURITY_PROOF.zh-CN.md)，待独立复核 | [A-R2 引理](audit/A_R2_STATISTICAL.zh-CN.md)及球冠界已通过项目复核。Default KS2 已强制 (E)。第二式与历史损失待证 |
| G-10 最终冻结送审 | [Phase A 评审材料](../PHASE_A.zh-CN.md)已整理，尚未送审 | §7 的实机、宿主和正式冻结另计，未打标签 |

**本批交付**包括[评审记录](audit/BATCH3_REVIEW.zh-CN.md)、[详细设计](audit/STAGE1_BATCH3.zh-CN.md)、[测试验收方案](audit/BATCH3_TEST_PLAN.zh-CN.md)和[旧版公开向量](audit/LEGACY_V1_VECTORS.json)。评审范围 `4154e3e..7a79762`，阶段 2 可使用 G-04 预算界和 G-07 签名上下文。`7a79762` 的 [CI 48929613919](https://github.com/C18519898242/threshold-mldsa/actions/runs/48929613919) 通过。此次提交没有改变 Go 行为，CI 未执行第 3 批计划用例。

`7a79762..4b8137e` 复审确认六项修订均已到位。`4b8137e` 的 [Linux CI 48930673859](https://github.com/C18519898242/threshold-mldsa/actions/runs/48930673859) 已通过格式检查、双构建 vet 和 race、五个 fuzz 冒烟及 benchmark 冒烟。G-03 另有本地 Linux 运行证据。

`4b8137e..29ad851` 的 [CI 48933214189](https://github.com/C18519898242/threshold-mldsa/actions/runs/48933214189) 通过。项目方复核了 20 项清单与 17 份日志，并报告 Go 独立抽样通过率依次为 98.640%、97.865%、98.535%。这些是评审观察，未替换 G-03 数据。四条 P3 已在脚本、规格 §3.3 和本台账处理。

`29ad851..4d09f81` 的 [CI 48969097557](https://github.com/C18519898242/threshold-mldsa/actions/runs/48969097557) 通过。复审后按 P1-1、P1-2 改为迁移因子和分档 λ 定预算。P2-1 以逐格胞积分去掉全挑战并集，未假定盐能保证挑战新鲜。P2-2 按索引分布和边界耦合分两步证明。P3 的分段 CDF 与[成本复算](../scripts/audit/phase_a_budget.py)供评审，尚无实测。

`4d09f81..030db49` 的 [CI 48971399175](https://github.com/C18519898242/threshold-mldsa/actions/runs/48971399175) 通过。混合引理可进入 Phase A。按 P1、P3 补充全表扫描量、等时拒绝设计与[同机计时](../scripts/audit/sampler_bench.csv)。G-02 分档预算不变。

`030db49..a7aa074` 的 [CI 48973729766](https://github.com/C18519898242/threshold-mldsa/actions/runs/48973729766) 通过。项目复核接受均匀提议。随后完成每槽一次 Newton 归一化、分段提议和[初版计时](../scripts/audit/g01_go_welch.csv)。

`a7aa074..82e36d1` 的 [CI 48976120848](https://github.com/C18519898242/threshold-mldsa/actions/runs/48976120848) 通过。当时 CI 未覆盖原型。项目复核接受 Newton 界与概率抵消。AES-CTR 退出候选，现有通用切换界不足以支撑目标。SHAKE256 扩展未带来实测收益，也已删除。本轮 CI 新增 `g01proto` 非计时测试。[直接随机源复测](../scripts/audit/g01_direct_batch.csv)与[分层 Welch 记录](../scripts/audit/g01_direct_welch.csv)仅覆盖 WSL。

`0273266` 通过 [CI 48977792054](https://github.com/C18519898242/threshold-mldsa/actions/runs/48977792054)，该运行只覆盖本次 Go API 变更之前的版本。随后实现 G-04/G-05，测试见 [guard_test.go](../guard_test.go)、[sign_guard_test.go](../sign_guard_test.go)、[sign_test.go](../sign_test.go) 和 [fuzz_test.go](../fuzz_test.go)。本地 Windows/amd64、Go 1.25.0 已验证三档配置的公开前记账、同 ID 换主、重传和清理异常，以及 ML-DSA-44 第 32 批成功与全拒绝。故障注入使用内存账本，不覆盖真实数据库重开、快照回滚和网络准入。

`bba2c99` 通过 [CI 48979986092](https://github.com/C18519898242/threshold-mldsa/actions/runs/48979986092) 及项目复审。补测 Round 3 可重试外层错误后的 Round 2 原样重传。`3b5f096` 单独冻结三档 27 份公开合成样本。

`982bbcc` 通过 [CI 48982159417](https://github.com/C18519898242/threshold-mldsa/actions/runs/48982159417)。G-07 项目复审提出的反向帧分类问题已在 `aff5774` 修正。`TestG07FrameBoundary` 覆盖两个方向，`TestG07SignBothGenerations` 使用当前套件覆盖两种消息模式和两代根、子密钥。`TestG01SignV5Golden` 冻结六组公开签名向量。G-08 宿主证据与外审仍待完成。

### 阶段 1 第 2 批验证记录

阶段 1 第 2 批（`G-06`、`G-09`、`G-11`）**已实现，待审计方确认**，且已有 GitHub Actions run `48820473874`（`6b5c351` 于 `ubuntu-latest`：通过 `gofmt`、默认与 `-tags mldsa_testing` 的 `go vet` 与 `-race`、5 个有界 fuzz 冒烟与 benchmark 冒烟）。后续巩固（`startBatch` 去重重构与 `ErrModeBDisabled`）已在本地 Windows Go 1.25.0 完成复测（`go vet`、双构建 `go test` 与 5s fuzz 冒烟）。`4154e3e` 的 [CI 48822762603](https://github.com/C18519898242/threshold-mldsa/actions/runs/48822762603) 已在 `ubuntu-latest` 通过格式检查、双构建 vet 与 `-race`、5 个 fuzz 冒烟和 benchmark 冒烟。

`1908737` 通过 [CI 48985912600](https://github.com/C18519898242/threshold-mldsa/actions/runs/48985912600) 和 G-01 算术、G-07 激活项目复审。本轮补充溢出拒绝、预算与参数对照以及堆分配核验。Windows 检测到虚拟化。两项硬件验收、宿主联验与 G-02 §4.1 的两个不等式仍待完成。

`9c36707` 通过 [CI 49051545473](https://github.com/C18519898242/threshold-mldsa/actions/runs/49051545473)。项目复核确认 G-01 四项修正已落实，定理 1 可交外部评审。[G-02 §4.2–4.6](SECURITY_PROOF.zh-CN.md)给出本地提取、延迟开启、挑战编程与接受响应反推开启的步骤。[有理数复算](../scripts/audit/ideal_simulation.py)给出的球冠加法界按配置顺序为 135、134、137 位，后两档未达 192 位参考目标。备选乘性界依赖独立的条件拒绝假设。

`1084364` 通过 [CI 49055300441](https://github.com/C18519898242/threshold-mldsa/actions/runs/49055300441)。项目复核认可 §4.2–4.4 的结构和 §4.5 的有符号测度恒等式。§4.3 的矩阵期望界和 §4.6 的有限采样常数尚未独立复核。[§4.5](SECURITY_PROOF.zh-CN.md) 已说明仅凭无条件像的区分界推导乘性路线仍会留下球冠加法项，并区分了该概率界与 G-03 工作量估值。

`0e9a3ff` 通过 [CI 49070384006](https://github.com/C18519898242/threshold-mldsa/actions/runs/49070384006)。[G-02 §4.7](SECURITY_PROOF.zh-CN.md) 给出挑战尾界和[平均球冠复算](../scripts/audit/average_cap.py)。在精确谱界、系数界和经典 ROM 前提下，44、65Default、65ExportCompat 的单路径球冠项分别小于 $2^{-190}$、$2^{-181}$、$2^{-213}$。65Default 满足分片能量条件 (E) 时可到 $2^{-206}$。当时的估计依赖候选选择与条件化，当前 Default KS2 直接检查 (E)。球冠界只处理几何损失。

`0c5bab8` 通过 [CI 49077263197](https://github.com/C18519898242/threshold-mldsa/actions/runs/49077263197)。[A-R2 评审稿](audit/A_R2.zh-CN.md)定义三档配置的内外层实验及其与 G-02 加法界的关系。该提交只定义比较目标。

`0750aa5` 通过 [CI 49079129491](https://github.com/C18519898242/threshold-mldsa/actions/runs/49079129491)。项目复核重现 §4.7 数值并核对 A-R2 实验。请 Phase A 独立确认 Chen–Dafnis–Paouris 定理 1(i) 的协方差条件及其在 §4.7.1 的应用。[§4.8 复算](../scripts/audit/a_r2_statistical.py)覆盖三档六组半径，待复核重点为联合支撑求和、舍入和选种后的实验衔接。

`cdf689d` 通过 [CI 49081393397](https://github.com/C18519898242/threshold-mldsa/actions/runs/49081393397)。项目复核重现六组统计界，核对联合支撑、对偶间距、两段求和及全种子迁移。当前 [Default KS2 测试](../energy_test.go)覆盖精确边界、通过 FFT 的超能量样本、KS1 保持兼容及旧开发版 KS2/XK2 标识拒绝。

## 7. 冻结清单

内部预冻结使用下列清单，版本标签留到正式冻结阶段。候选包中明确标记缺失证据、待复核项及其依赖。

- 最终准确代码 commit／tag、脏工作区声明、源码／依赖／样本哈希及选定的受跟踪文件清单。
- 将 `docs/PRE_AUDIT_MEMO.zh-CN.md` 纳入清单，排除 `docs/superpowers/`、`docs/opus-review/`、`docs/opus-review.zip` 及外部 `reviews/`。
- 指向该最终版本的双语规格、威胁模型、证明、范围／缺口台账及格估值报告。
- 默认及 opt-in 构建测试、CIRCL 双向／VerifyMu 对拍、race、fuzz corpus／冒烟、benchmark、计时／分布诊断的实际输出。
- 采样／签名套件黄金向量和 legacy 根／子／恢复样本；配额／消费／fencing 回归。
- 全部 G-ID 以证据闭合，或由负责评审方明确接受为限制；不得隐含宣称生产安全。
