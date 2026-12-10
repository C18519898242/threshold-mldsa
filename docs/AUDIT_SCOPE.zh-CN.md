# 送审范围与证据台账

[English](AUDIT_SCOPE.md) | **简体中文**

## 1. 身份与状态

记录日期：2026-12-09。代码基线为 `27d0057`。`audit-prep` 分支从 `9210b84e063b7d379531adbd4bfcbfa141ef442b` 开始，该提交加入了受版本控制的执行简报 `docs/PRE_AUDIT_MEMO.zh-CN.md` v9。本文记录首批送审准备的基线，最终送审版本将另行确定提交和标签（§7）。

[audit/BASELINE.json](audit/BASELINE.json) 记录文件哈希和源码清点数量。备忘录／README 的历史测试记录不作为本次验证。本批次不宣称运行过测试、race、fuzz、benchmark 或 lattice-estimator。这是送审准备和有范围的源码核对，不是穷尽式漏洞审计。

## 2. 范围

审阅和加固根包 Go 源码、`internal/ring`、`internal/fips204`、测试／样本、`go.mod`／`go.sum`、`.github/workflows/ci.yml`、双语 README、双语规格和新增审计／证明材料。覆盖三个启用配置 `MLDSA44`、`MLDSA65Default`、`MLDSA65ExportCompat`；禁用的 `MLDSA87` 必须继续 fail closed。

禁止修改并排除出交付包：未跟踪的 `docs/opus-review/` 及外部 `reviews/`。`docs/superpowers/` 中的内部计划仅保留在本地。最终交付使用明确的文件清单，并纳入受版本控制的执行简报 `docs/PRE_AUDIT_MEMO.zh-CN.md`。宿主／SDK 实现、部署服务、生产密钥、付费 API 调用与发布不属于本次密码库准备范围；宿主义务仍是必要前提，排除其实现不代表已证明其合规。

## 3. 开放义务

下列各项是工程／证明义务，不是独立验证的漏洞或严重等级。**全部保持开放。** 写出契约不等于已提供实现证据。

| ID | 当前源码依据 | 闭合所需证据 |
| --- | --- | --- |
| G-01 | `sign.go` 的 `sampleDrop2Mask`、浮点残差及拒采；`internal/ring` 秘密运算 | 经评审的目标公开输出分布与显式支持集／绝对连续证明 `P_impl << Q_ideal`；精度界及一致的 Renyi 比特／纳特单位；支持平台常量时间分析；实现、诊断测试和版本化签名套件。 |
| G-02 | `PROTOCOL_SPEC` §7.3、§9 明示完整 transcript 开放 | 双语证明覆盖全部公开轮次、拒绝槽、重试、选槽、中止、静态腐化和精确 ROM/QROM 边界；显式自适应组合与事件概率转换。 |
| G-03 | §3.3 为未筛选简化 primal-uSVP/GSA 估值 | 锁定 estimator／Sage 版本；primal／dual／hybrid、零／一／两方腐化的完整输入与原始输出；条件分布分析区分经验与形式界；说明 SelfTargetMSIS／MSIS 假设。 |
| G-04 | `sign.go` 在 Round 2 公开掩码的公开像，Round 3 才预留／消费 | 将持久屏障前移到 Round 2 输出前，保持 fail closed 与不可退还消费；测试 guard 失败、重复／重启会话、非法消息和配额耗尽；同步双语规格。 |
| G-05 | `guard.go` 无显式租约 token 或持久化实现 | 选定接口；测试旧持有者预留／消费／释放和新持有者隔离；共享持久化事务契约；后续宿主恢复／防回滚证据。 |
| G-06 | `dkg.go` 的 Mode B 拆片函数；`keyshare.go` 的导入来源使用路径 | 默认构建隔离，加上序列化 Mode B 分片加载／签名的明确策略；带标签 CIRCL 对拍以及下游／API 影响记录。 |
| G-07 | `params.go` 密钥／签名参数耦合；`keyshare.go` v1 profile 查表与保存的 `KeyContext` | 冻结 legacy 字节与样本；明确新套件格式；根／子／恢复格式的校验边界；同钥配额连续与跨版本累计损失策略；下文规定的 `nu`／筛选重叠绑定与混跑策略／测试。`MLDSAXK1` 缺少重算根上下文所需钱包／chain code。 |
| G-08 | 纯库把认证传输、AEAD 和持久状态交给宿主 | [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md) 记录必要契约；后续验证身份绑定、需要时的全帧签名、防回滚及运行告警／隔离。 |
| G-09 | 基线没有原生 `Fuzz*` 或 fuzz CI 步骤 | 两种持久化解析器、签名帧解析以及 DKG／derive／sign 状态转换的有界 fuzz；包含 ML-DSA-44/65 诚实 transcript 种子、不变量和 CI 冒烟。 |
| G-10 | 未形成最终审计发行版或可复现交付清单 | 冻结准确 commit／tag、选定的受跟踪文件清单和哈希；真实命令输出／工具版本；排除审查归档与生产秘密。 |
| G-11 | `keyshare.go` 完整私钥导出接口；ExportCompat 可选 | 明确 opt-in 恢复／构建策略与 API 影响，降强度配置注释／文档，完整恢复材料的 AEAD 契约和回归检查。 |

分析时视 `T^(i)` 为公开值，不因 AEAD 落盘而自动假定密码学公开 transcript 保密。单目标格攻击估值是参考工作量，不是经证明的安全下限。顺序重复单目标算法两／三次是一条攻击路线，不保证增加一／1.6 bit 安全性。条件概率惩罚使用对应的联合筛选事件，通过率测量属于经验数据。

G-07 还要求 `KeyParameterHash` 与 `SignParameterHash` 都绑定 `nu`，并将谱筛选算法／版本、余量和 `1/nu^2` 权重冻结为建钥规则；签名启动必须检查密钥／签名套件兼容性。说明 legacy `"drop2-f64-v1"` 字节仅识别历史密钥套件，不代表活跃采样器。要求三方同步升级，或在帧中显式携带签名套件版本以尽早拒绝不匹配，并补充混跑版本拒绝测试。子分片样本必须覆盖无法独立重算根上下文的边界，不能把子 rho 关系当成套件认证。

## 4. 近期执行批次

1. 建立本次源码／证据基线及双语威胁／范围文档；修正依赖公开值暴露条件的表格措辞，不改估值数值。
2. 为隔离／fuzz 形成具体补丁计划并审阅；保留默认 DKG／签名覆盖与带标签 Mode B CIRCL 对拍；完整私钥导出策略不等同于单方可恢复私钥的主张。
3. 在修改敏感 API 前，定型显式 token guard、Round 2 前消费状态转换和 legacy 格式设计。本批文档不实现这些改动。
4. 建立可复现 estimator 模型及采样器／证明设计，供 Phase A 密码学评审；不能把不可运行的估值或未解决引理标成完成。
5. 实现经评审设计，验证所有启用构建组合；开放义务具备闭合证据后再冻结 Phase B 交付包。

## 5. 复现命令与缺失目标

基线 Go／模块要求以 `go.mod` 为准：Go 1.25.0、未修改 CIRCL v1.6.5。目标代码仅在适当隔离环境中执行：无外网、环境变量白名单、源码／工具链／依赖只读、仅 scratch 可写，且限制资源和运行时间。禁止模块／工具链自动下载，依赖需预置。本文不隐含授权安装依赖或下载 estimator。

已有 Linux 检查，**本批未运行**：

```sh
gofmt -l .
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1 go test -race -count=1 -timeout=10m ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -run=NONE -bench=. -benchtime=1x -timeout=10m ./...
```

`gofmt -l .` 必须输出空列表，仅退出码为零不足以通过。`-race` 需要受支持的 C 工具链。结果需附硬件、系统、Go 版本与构建标签。现有 CI 定义了格式、vet、race 与 benchmark 冒烟，但只在推送到 `main`／`dev` 或 PR 目标为 `main`／`dev` 时触发。单独推送 `audit-prep` 不会触发；代码阶段依赖 CI 前，须扩展触发范围或创建以已配置分支为目标的 PR，并确认实际运行记录。

计划目标，**基线中尚不存在／不可运行**：`FuzzUnmarshalKeyShare`、`FuzzUnmarshalExtendedRecoveryKey`、签名帧／状态机与 DKG／derive 状态机 fuzzer。补建后，在隔离环境中逐个用有界命令 `go test -run='^$' -fuzz='^TargetName$' -fuzztime=10s -parallel=1 .` 执行。解析器 round trip 只对接受的规范输入执行；状态机 fuzz 必须检查失败状态不变量，不能仅检查无 panic。

`scripts/audit/` 格估值、采样分布与计时测试尚不存在，其精确复现命令必须随实现交付。`mldsa_testing` 构建矩阵是计划要求，不是已支持的基线标签或本次测试结果。

## 6. 执行环境验证

初次在沙箱内读取 WSL 清单得到 `Wsl/E_ACCESSDENIED`；获准的只读查询随后发现 Ubuntu 24.04／22.04。在已检查的 Ubuntu 24.04 非 login shell 中存在 `prlimit`、`timeout`，PATH 中未找到 `bwrap`、`go`、`sage`；Docker Desktop Linux engine 管道不可用。这不证明其他位置没有工具，也不代表已建立隔离 runner。执行验证仍开放；没有启动仓库控制的构建／测试。

## 7. 冻结清单

- 最终准确代码 commit／tag、脏工作区声明、源码／依赖／样本哈希及选定的受跟踪文件清单。
- 将 `docs/PRE_AUDIT_MEMO.zh-CN.md` 纳入清单，排除 `docs/superpowers/`、`docs/opus-review/` 及外部 `reviews/`。
- 指向该最终版本的双语规格、威胁模型、证明、范围／缺口台账及格估值报告。
- 默认及 opt-in 构建测试、CIRCL 双向／VerifyMu 对拍、race、fuzz corpus／冒烟、benchmark、计时／分布诊断的实际输出。
- 采样／签名套件黄金向量和 legacy 根／子／恢复样本；配额／消费／fencing 回归。
- 全部 G-ID 以证据闭合，或由负责评审方明确接受为限制；不得隐含宣称生产安全。
