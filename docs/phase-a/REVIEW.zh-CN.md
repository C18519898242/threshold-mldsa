# Phase A · 复核清单与证据索引

[English](REVIEW.md) · [总览](../../PHASE_A.zh-CN.md) · [归约草案](REDUCTION.zh-CN.md) · [范围与 G 项](../AUDIT_SCOPE.zh-CN.md)

**先看 [G-02 §4.1](../SECURITY_PROOF.zh-CN.md) 第二个不等式。** 在判断安全等级前，请逐项审阅[草案](REDUCTION.zh-CN.md)中的 S0–S3。下列五份记录为该判断提供依据。项目复核认可在所列前提下的加法路线候选证明。尚无外部评审结论。

## 1. 需要书面确认的前提

| 编号 | 前提 | 需要核对的边界 |
| --- | --- | --- |
| M1 | 经典 ROM | 每个精确输入对应同一条惰性 SHAKE256 流，前后缀一致，编程与查询显式计费。核对承诺和回显域、种子复用与挑战预查询。排除 QROM。 |
| M2 | [ExpandA](../../internal/fips204/sample.go) | §4.3 与 §4.8 使用独立、未编程的经典 SHAKE128 预言机。此时固定种子的边缘分布均匀，全种子并集处理选择。须审查建钥成功条件化和后续矩阵预言机变化。 |
| M3 | 建钥与腐化 | 半诚实 Mode A、系数限制、精确谱界及适用时的 (E)。本地校验无法证明对端合规。分别分析 0、1、2 方静态腐化。保留逐方公开 T、对手调度、重试与选择性交付。 |
| M4 | [G-08](../THREAT_MODEL.zh-CN.md) | 参与方与帧认证、含外部 `mu` 的授权绑定、持久原子预留和批次扣费、发出时的租约校验、跨副本抗回滚、可信元数据与 AEAD、新鲜熵及无额外可观察侧信道。内存守卫为参考实现。宿主证据待补。 |
| M5 | 声明与历史 | 从单条新鲜目标路径开始，已授权中止保留在授权集。关联路径、多用户、旧浮点掩码及历史未扣费开启另计。排除可用性、主动刷新、恶意建钥和在线密钥导出。 |

## 2. 五项复核记录

**先完成 §3 完整性核验**，再从解压根目录执行下列命令。使用 Python 3.11+ 标准库和 Go 1.25.0，依赖见 [go.mod](../../go.mod) 与 [go.sum](../../go.sum)。Go 需要模块缓存或网络。下列命令中的 `python` 按环境可换为 `python3`。

### A1 · 定理 1，有限精度迁移

[证明 §1–3](../SECURITY_PROOF.zh-CN.md) · [G-01 §1–4、7](../audit/G01_SAMPLER.zh-CN.md) · [掩码实现](../../g01_mask.go)

**前提。** M1、M3–M5。诚实方数 $h=3-t$，$M\le hL$，每方 $L=K\,\mathrm{MaxBatches}\,Q_{\rm sign}$。核对补齐的独立随机带、分段提议似然比、共享试验次数、定宽算术、单次判定及判定前可见信息。

**结论。** 取 $\kappa=1-1/1024$、$B=2^{-20}$ bit，得 $P(E)\le2^{\kappa B}\min(1,I(E)+\eta)^\kappa$。核对格胞积分，44 取 $\eta=2^{-144}$，两档 65 取 $2^{-208}$。熵源替换与延迟承诺在指数外计费。现行采样器采用分段提议，逆 CDF 仅为历史候选。

```sh
python -B scripts/audit/phase_a_budget.py
python -B -m unittest discover -s scripts/audit -p test_g01_go.py
go test -count=1 -tags g01proto -run 'G01|Oracle' -skip '^TestG01Measure$' .
```

### A2 · 在线模拟与第一式

[证明 §4.2–4.6 及 4.9](../SECURITY_PROOF.zh-CN.md) · [签名实现](../../sign.go) · [六组 v5 向量](../../testdata/sign_v5.json)

**前提。** M1–M5。首次本地导出时冻结腐化方承诺。诚实承诺在公开时编程。私下选择组种子，在最后一个必需帧前只对未占用输入编程挑战。计入无响应开启、重试和分叉。区分混合实验内部失败与协议归责。

**结论。** 接受分支先采 z，令 $W=Az_1+z_2-cT_i$。核对含缺失球冠质量的拒绝子测度恒等式。A3 与 A4 补全加法比较候选证明。绑定、例外矩阵和编程代价另计。有限抽样误差 $<2^{-234}$ 只计一次。向量只验证具体样本上的恒等式。

```sh
python -B scripts/audit/ideal_simulation.py
python -B -m unittest discover -s scripts/audit -p test_ideal_simulation.py
go test -count=1 -run 'TestG01SignV5Golden|TestSigningGuard|TestSignPerKeySequentialLease' .
```

### A3 · 平均球冠与条件 (E)

[证明 §4.7](../SECURITY_PROOF.zh-CN.md) · [根分片](../../dkg.go) · [子分片](../../derive.go) · [能量检查](../../keyshare.go) · [套件变更](../../CHANGELOG.md)

**前提。** M1、M3–M5。核对 Chen–Dafnis–Paouris 定理 1(i) 的高斯协方差序、有限种子表、全分片并集以及选择性交付前对所有潜在诚实方计费。每个 Default KS2 诚实分片满足 $U_1+36U_2\le174893$，其中 $U_i=\|s_i\|_2^2$。KS1 需逐分片、逐路径另证。

**结论。** 无条件单路径计算中，球冠项分别小于 $2^{-190}$（44）、$2^{-206}$（Default 满足 E）、$2^{-181}$（Default 通用）和 $2^{-213}$（ExportCompat）。这些数值只覆盖一个损失项。

```sh
python -B scripts/audit/average_cap.py
python -B -m unittest discover -s scripts/audit -p test_average_cap.py
go test -count=1 -run 'TestDefaultEnergy|TestG07' .
```

### A4 · A-R2 统计引理

[实验](../audit/A_R2.zh-CN.md) · [统计推导 §2–6](../audit/A_R2_STATISTICAL.zh-CN.md) · [证明 §4.8](../SECURITY_PROOF.zh-CN.md)

**前提。** M1–M5。目标抽样新鲜，平移量在插入前固定。使用完整舍入椭球及共同的强制拒绝后续流程。核对 CRT 联合投影、对偶间距、周期化、两段求和、全种子并集及条件化因子。§1 高斯估算不用于证明。

**结论。** 均匀 A 下卡方期望的共同上界为 $2^{-4000}$。无条件矩阵 ROM 下，$Mp\Delta\le Mp(\alpha_{r'}+\alpha_r)<2^{-981}$。该指数对应加权后的单路径项。此比较未覆盖按真实拒绝条件化或包含响应的联合分布。

```sh
python -B scripts/audit/a_r2_statistical.py
python -B -m unittest discover -s scripts/audit -p 'test_a_r2*.py'
```

### A5 · G-03 估值与条件化

[报告 §2–5](../audit/G03_ESTIMATES.zh-CN.md) · [锁定输入](../../scripts/audit/g03.lock) · [存档结果](../../scripts/audit/results/summary.json) · [独立复算说明](../../scripts/audit/README.md)

**前提。** 先核对两组标准对照，再核对门限模型。区分公开完整 T 与聚合代理。估值使用筛选前的独立系数模型。条件事件界需有依据的联合概率。历史通过率实验只覆盖谱筛选。

**证据。** 单分片经典 Core-SVP 估值按 44、Default、ExportCompat 顺序为 123.808、165.272、151.548。MATZOV、筛选损失和事件概率分别解释。评估同路径共享 A 的多目标和不同路径各自的矩阵展开。下列命令离线校验 17 份日志和汇总，未重跑 Sage，也无法证明底层优势界。

```sh
python -B scripts/audit/verify.py
```

## 3. 快照与复现

**实现基线。** `audit-prep` 的 `25575d76ebfe1f0b23aa9b91366900dbf469d959`。[运行 49086283303](https://github.com/C18519898242/threshold-mldsa/actions/runs/49086283303) 已成功完成。[CI.json](CI.json) 摘录 API 的运行、作业 ID、步骤与结论，来源请核对原运行。[工作流](../../.github/workflows/ci.yml)覆盖测试和两种竞态构建。该记录早于打包文件。

**清单。** ZIP 根目录的 `REVISION.json` 记录实现和材料提交，`SHA256SUMS` 覆盖自身以外的全部文件，包括版本记录。[FILES.txt](FILES.txt) 列出 165 个 Git 文件。[打包工具](../../scripts/phase_a_package.py)只读取已提交的原始字节。155 个基线文件中仅中英文台账和[进度简报](../PRE_AUDIT_MEMO.zh-CN.md)随交付更新，其余全部锁定。新增十个文件为本轮评审材料和打包脚本。历史 [BASELINE.json](../audit/BASELINE.json) 对应更早的快照。排除 `docs/opus-review/`、`docs/superpowers/` 及外部 `reviews/`。二进制测试样本使用公开测试输入。

**先验证再测试。** 从可信渠道取得压缩包摘要。同目录的 `.zip.sha256` 单独无法认证来源。交付目录中只有一个该类压缩包时，GNU coreutils 环境可执行第一条命令。PowerShell 可将 `(Get-FileHash -Algorithm SHA256 -Path .\threshold-mldsa-phase-a-*.zip).Hash` 与公布的摘要比较。解压到空目录，在解压根目录执行第二组命令。外层校验文件留在原目录。

```sh
sha256sum -c threshold-mldsa-phase-a-*.zip.sha256
```

```sh
python -B scripts/phase_a_package.py verify
python -B -m unittest discover -s scripts/audit
go mod verify
go test -count=1 -timeout=30m ./...
go test -count=1 -timeout=30m -tags mldsa_testing ./...
```

第一条命令离线检查精确文件集合和哈希，第二条运行 29 项检查。复现 CI 的竞态覆盖需支持 Go 竞态检测的平台、CGO 和 C 编译器。[互操作测试](../../internal/fips204/fips204_test.go)、[签名测试](../../sign_test.go)、[守卫测试](../../sign_guard_test.go)、[六组签名向量](../../testdata/sign_v5.json)和 [27 份旧版样本](../../testdata/legacy_v1/manifest.json)为辅助证据。Mode B 仅用于测试。

```sh
go test -race -count=1 -timeout=30m ./...
go test -race -count=1 -timeout=30m -tags mldsa_testing ./...
```

**重建。** 在具有实现提交的完整 Git 仓库中，检出 `REVISION.json` 中精确的 `materials` 提交，执行 `python -B scripts/phase_a_package.py build ../phase-a-rebuilt`。比较 ZIP 摘要和包内清单。PDF 为锁定的 Git 文件，重建压缩包无需字体、PDF 工具或本地工作区修改。本次未打标签。

## 4. 披露与反馈格式

大部分证明初稿及大量前期评审由 AI 完成，涉及代数推导、复算脚本和项目反馈后的修订。部分检查与正文共用公式和参数，请独立重推关键步骤并报告遗漏前提。项目复核和 CI 通过仅为辅助证据。裸机 x86-64 与实体 ARM64 时序验收、宿主集成、Phase B 实现审计及最终发布冻结均未完成，不属于本次委托。

请按每个问题、S0–S3 步骤或发现分别填写一行。若拒绝某项前提，请指出仍成立的结论。

| 编号及位置 | 结论 | 前提与范围 | 量化损失或缺口 | 优先级及最小修改 |
| --- | --- | --- | --- | --- |
|  |  |  |  |  |
