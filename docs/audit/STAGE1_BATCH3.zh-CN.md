# 阶段 1 第 3 批 · 签名配额、租约与密钥兼容设计

[English](STAGE1_BATCH3.md) | **简体中文** · [进度与证据](../AUDIT_SCOPE.zh-CN.md) · [现行规格](../PROTOCOL_SPEC.zh-CN.md) · [验收用例](BATCH3_TEST_PLAN.zh-CN.md)

2026-12-12 · `audit-prep` · 设计基线 `4154e3e`。G-04/G-05 和 G-07 库内复核完成。G-01 已为两代密钥启用 `drop2-fx-strip-v1` 和 v5，见[现行规格](../PROTOCOL_SPEC.zh-CN.md)。

| 决策 | `4154e3e` 行为 | 设计规则 |
| --- | --- | --- |
| G-05 方案 A | [guard.go](../../guard.go) 用会话 ID 标识持有者 | 每次取得租约返回新代次。预留、消费、释放都校验代次，跨轮再查有效性。 |
| G-04 选择 2 | [sign.go](../../sign.go) 在 Round 2 公开 `w`，到 Round 3 才记账 | 验完两份 Round 1 输入后，先持久化预留和消费，再返回含 `w` 的帧。 |
| G-07 方案 A | [params.go](../../params.go) 的 59 字节 `SuiteID` 同时决定根身份和签名域 | 固定旧套件，旧钥保留身份和配额。新 DKG 生成 v2，签名套件独立版本化。 |

## 1. G-05 · 谁可以更新账本

### 1.1 接口与所有权

以下签名替换现有 `SessionGuard`，会破坏现有 Go 实现的源码兼容性。两个签名构造函数仍要求非空共享 guard。每个 guard 绑定一个参与方的可信存储域，同一方的进程、副本和别名共用同一账本。

```go
type SessionGuard interface {
    AcquireKeyLease(kc [32]byte, path []byte, sid [32]byte) (leaseToken uint64, err error)
    CheckKeyLease(kc [32]byte, path []byte, sid [32]byte, leaseToken uint64) error
    ReserveSession(kc [32]byte, path []byte, sid [32]byte, leaseToken, maxQ uint64) error
    ConsumeBatch(kc [32]byte, path []byte, sid [32]byte, leaseToken uint64, batch uint32) error
    ReleaseKeyLease(kc [32]byte, path []byte, sid [32]byte, leaseToken uint64) error
}
```

构造时复制 `kc = KeyContext`、规范 `pathBytes`、`sid = sessionID` 及选定的套件参数。根路径固定为 `00000000`，子路径使用 §6 的 `EncodePathBytes`。每次调用和清理都使用同一份快照，禁止从可变的 `share.PathBytes` 重新取值。宿主在会话存续期间不得修改或清零分片。guard 保存路径时拥有自己的副本。

`signSession` 私有保存非零 token。它只标识本地租约，不参与分片、签名上下文、网络帧或计数键。宿主在本地 guard 适配器中把成功获取的代次绑定到**该次调用的发送句柄**，不得在发送时通过 `sid` 查找并代入最新代次。

### 1.2 持久化约束

同一参与方内设 `D = (kc, pathBytes)`、`S = (D, sid)`、`B = (S, batch)`。同一 `D` 的操作按可串行化事务或等价的条件写入排序。下表每行独立提交，只有确认持久提交后才能报告写入成功。

| 操作 | 事务内的前置条件和效果 |
| --- | --- |
| `AcquireKeyLease` | 锁定 `D` 的计数与租约行。存在有效持有者时返回 `ErrConcurrentSessionActive`，即使 `sid` 相同。否则递增持久高水位 `lastToken`，从 1 起，记录 `(sid, token, expiresAt)`。达到 uint64 上限时返回 `ErrCounterOverflow`，禁止回绕。 |
| `CheckKeyLease` | 读权威状态，要求 `token != 0`、持有者的 `sid` 和 token 均匹配、`now < expiresAt`。缺失、到期或错配返回拟新增 `ErrLeaseLost`。时间取存储侧在取得行锁后的有效时间，不能使用请求开始时的旧时间。 |
| `ReserveSession` | 在同一事务内先做上述校验，再查 `S`。已有预留则成功且不重扣。新预留要求 `used[D] < maxQ`，否则 `ErrQuotaExhausted`。唯一插入 `S` 与 `used[D]++` 一起提交。上限来自已核准的配置，禁止调用方通过切换套件提高上限。 |
| `ConsumeBatch` | 同事务重验租约，要求 `S` 存在，否则 `ErrInvalidMessage`。唯一插入 `B`，冲突报 `ErrSlotAlreadyConsumed`。一条记录消费全批。库强制 `batch < MaxBatches`，掌握可信 profile 的宿主也要检查。 |
| `ReleaseKeyLease` | 同事务校验并条件清除当前持有者。错代、过期或重复释放返回 `ErrLeaseLost` 且零写入。永久保留高水位、计数、预留及消费记录。 |

租约采用有限 TTL，会话内不续期、不重新获取。设 `T1`、`T2`、`T3` 为每批三轮各自的端到端超时上限，包含本地计算、guard 事务、等待对端和允许的重传。宿主按配置保证 `TTL ≥ MaxBatches × (T1 + T2 + T3) + Δ`。正余量 `Δ` 覆盖获取确认、调度延迟、最终清理等未计入轮次的开销。以存储侧授予时刻起算，重试批不重置期限。ML-DSA-44 按完整 32 批配置。超过预算仍按到期处理，不退还已用配额。

独立的 `CheckKeyLease` 只能检查当时的所有权，每次写入仍须在事务内校验。取得或校验租约、预留、消费等步骤发生存储错误、提交结果不明或时间不可信时，停止生成和发送新帧，禁止进入新批次，保留底层错误。超时不能视为回滚。仅终止清理阶段的释放失败按 §1.3 单独处理。恢复前核对外部防回滚锚点，高水位或消费历史无法确认时隔离该密钥。`NewInMemoryGuard` 仅模拟单进程语义，测试使用可控时钟。

### 1.3 发送和清理边界

库可检查到方法返回前。进程仍可能在检查后、网络发送前暂停。宿主须在受控发送端将原始租约校验和消息准入排在与换主相同的串行顺序中，丢弃尚未获准的旧代次消息。已获准的在途包仍需按会话、轮次和批次去重。禁止克隆或从快照继续运行中的签名状态。该边界由 G-08 验证，参见 [Kleppmann 对暂停与 fencing 的说明](https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html)。

终止时清除本批掩码、残差和私有响应缓冲区，持有原 token 时只尝试一次有超时上限的条件释放，然后清空本地持有标记。若获取确认丢失且没有可用 token，不得猜测 token 或按 `sid` 强制释放。`Zeroize()` 保持无返回值、可重复调用。禁止用旧适配器忽略 token。

**将签名结果与清理结果分开（P2-1）。** 在已交付 Round 3 响应、`Finalize` 已完成选槽和自验的路径上，即使释放超时、确认丢失或返回 `ErrLeaseLost`，仍返回原始 `(sig, false, nil)` 并终止。对收到相同有效帧的参与方，清理状态不影响签名字节。调用方不得据此重签。自验失败或协议中止时仍返回原错误和空签名。该例外仅涉及清理，不能授权失效租约产生新帧或启动重试。

宿主 guard 适配器在 `ReleaseKeyLease` 失败时通过独立运维通道报告一次 `ErrLeaseReleaseFailed`（拟议的非致命诊断，保留底层原因和本地关联标识）。该诊断不占用 `Finalize` 的 `err` 返回值，不进入对端归责遥测。释放结果不确定时，原租约若仍有效则由 TTL 回收。不得强删新租约、撤销预留或消费、改变高水位或覆盖原错误。

拟为 `SignSession` 增加只读 `CleanupErr() error`。会话在锁内保存首次条件释放的结果，内存 guard 和宿主适配器均可用。未尝试或释放成功时返回 `nil`。失败时返回可用 `errors.Is` 匹配 `ErrLeaseReleaseFailed` 及原始原因的错误。访问器不发事件、不重试释放，终止后和重复调用 `Zeroize()` 后读数保持不变。适配器仍只上报一次。新增方法会影响外部接口实现及测试替身，纳入升级说明。

## 2. G-04 · 何时允许公开签名数据

### 2.1 状态转换

沿用会话互斥锁。`Opened` 表示已消费并生成 Round 2，`Responded` 表示已生成 Round 3，取代把消费和响应合在一起的 `batchR3Consumed`。`Reserved`、`Consumed` 是持久化检查点，不提供从任意检查点恢复签名状态的入口。

| 入口与起点 | 成功路径，按执行顺序 | 返回值及下一状态 |
| --- | --- | --- |
| 构造 | 本地校验消息、`mu`、分片结构与范数、套件和 guard，固定身份 | 无帧，`Idle(0)` |
| `StartBatch` 从 `Idle(b)` | 检查上界。首次获取租约，重试批复核原租约。用 `crypto/rand` 重新采样各槽掩码及盐，生成承诺，返回前复核租约 | 仅 Round 1 承诺，`Committed(b)` |
| `AdvanceRound2` 从 `Committed(b)` | 检查双方 session、phase、身份、版本、长度、批号，计算回显。依次调用 `ReserveSession`、`ConsumeBatch`，再组装盐和 `w`，返回前复核租约 | Round 2，`Opened(b)` |
| `AdvanceRound3` 从 `Opened(b)` | 校验对端开启值、回显、承诺与编码，求挑战。读秘密做响应前复核租约，计算后清理掩码，返回前再查租约。不得再次预留或消费 | Round 3，`Responded(b)` |
| `Finalize` 从 `Responded(b)` | 校验对端输出，沿用 §7.4 确定性选槽与自验。成功时清理，释放异常按 §1.3 另报。无槽可用时清理本批，检查上界及原租约 | `(sig, false, nil)` 并终止，或 `retry=true` 转 `Idle(b+1)`。达到上限返回 `ErrMaxBatchesExhausted` 并终止 |

本地构造校验可读取分片，不发送任何帧。消费前禁止产生基于秘密分片的签名响应或向对端透露秘密相关信息。每次重启都从批 0 和新掩码开始。禁止用 `(key, sid)` 确定性生成掩码，禁止通过跳过重复批恢复会话。

### 2.2 失败、重放与预算

| 发生点 | 调用方可观察结果 | 账本与会话 |
| --- | --- | --- |
| 未取得租约、输入不合法 | 构造失败或租约忙均无帧。忙时可重试 `StartBatch` | 未取得租约不得释放他人租约 |
| 可重试的 `validatePeerMessages` 错误或调用乱序 | `ErrInvalidMessage`，不输出新帧。若重复调用已成功的本批 Round 2 或 Round 3，返回 `ErrSlotAlreadyConsumed` | 保持原步骤与已有记录。放弃须 `Zeroize()` |
| 双方版本冲突、错误长度或批号、回显不符、承诺校验失败 | 终止且无新输出。分别使用新 `ErrSuiteMismatch`、现有可归责错误或 `ErrEquivocationDetected`，不把版本错配或本地存储错误归责为作弊 | Round 2 记账前无新消费，之后不退还 |
| 预留、消费或继续协议所需的租约检查失败或结果不明（清理见 §1.3） | 本次返回空帧或空签名、`retry=false`（如适用），清理并终止。废弃未返回的临时帧 | 已提交的预留和消费都保留。确认只有预留成功时，同 `sid` 新会话可幂等预留，仍须消费成功才能公开 `w` |
| Round 2 后放弃会话、拒绝、中止、自验失败或同 ID 重启 | 终止后不补发，不回退。重复消费由 guard 拒绝 | `S` 和 `B` 继续有效，换 token 不改变唯一键。新签名请求使用新 `sid` |

**发送失败与重传。** `AdvanceRound2` 只生成一次帧。仅在原对象仍处于 `Opened(b)`、相同 `sid`、批次、接收方和原租约仍有效时，宿主才可重传保留在内存中的同一份不可变 `RoundMessage`。发送端每次重新校验原代次，接收端对同一发送方和轮次的逐字节相同副本去重，冲突帧拒绝。原样重传不调用状态机、不重新采样、不新增消费或开启。帧丢失且没有副本、步骤已推进、租约失效或进程重启时禁止补发。无法继续的会话须清零，新请求换 `sid`，原配额不退。

对固定的参与方和 `D`，记 `K = ParallelSlots`。每次新的 `w` 向量公开都需要一条唯一的已消费记录，每条记录覆盖至多 `K` 个槽。于是新流程有 `公开槽数 ≤ K × 已消费批数 ≤ K × MaxBatches × 已预留会话数 ≤ K × MaxBatches × MaxQSign`。该计数包括只进行到 Round 2 的中止和拒绝槽，允许已消费但没有输出的批次。

**G-02 证明前提。** 计数 `L` 限制不同的开启槽。仅发 Round 1 承诺就停止的尝试没有公开 `w`。要在模拟中排除这些尝试对采样误差的影响，须在 ROM 下论证 `comWForSlot` 对未开启 `w` 的隐藏性，假定每槽独立使用新鲜、未泄露的 32 字节随机盐。证明需单列自适应查询次数、未开启承诺数量、猜中预像或盐复用等坏事件的损失，不能用 `L` 界定这些尝试的数量。QROM 需独立论证。旧流程漏记的开启仍属历史损失分析。

## 3. G-07 · 旧钥继续使用原身份，新钥使用独立套件

| 用途 | 旧钥和旧流程 | 本次设计 |
| --- | --- | --- |
| 分片与恢复文件 | `MLDSAKS1` + 版本字节 1，`MLDSAXK1` 无独立版本字节 | 新钥用 `MLDSAKS1` + 版本字节 2、`MLDSAXK2`。旧钥保留原格式 |
| 密钥参数与套件 | 冻结的 59 字节 `SuiteID` | 新钥用 `key-params/v2`、`key-suite/v2` |
| 根上下文、建钥与派生域 | 旧钥保留 `key-ctx/v4` 及其余 `/v4` 域 | 新钥用 `key-ctx/v5` 及相应 `/v5` 域 |
| 签名上下文和三轮帧 | 旧流程使用 v4 签名域，无套件帧头 | 升级后两代密钥统一使用 `sign-ctx/v5`，帧首为 `u(5)` 和 `SignSuiteID` |

### 3.1 v1 的兼容边界

冻结 `27d0057` 的配置 1、2、3。`MLDSAKS1` 后的版本字节为 1，再按 profile 查表。`MLDSAXK1` 的魔数后直接是 profile，**没有独立版本字节**。两者均未序列化旧 `SuiteID`、`ParameterHash`，禁止用活动签名参数重建它们。保留 §2.4 的 41 字节参数输入、32 字节哈希、59 字节套件及所有原始 v4 域。升级后字符串 `drop2-f64-v1` 只标识历史密钥套件。

[公开测试向量](LEGACY_V1_VECTORS.json) 固定钱包字节 `batch3`、根 rho `00…1f`、chain code `20…3f`、参与方 `010203` 和子路径 `[7,42]`。字段为十六进制的原始字节，路径按 §6 编码。参数哈希和套件可与 [params_test.go](../../params_test.go) 的 `TestGetParamsAndGoldenVectors` 核对。根上下文和子 rho 是合成输入的预期值，完整分片与恢复文件另见验收方案。

| 输入 | 加载和恢复检查 | 不能独立证明的内容 |
| --- | --- | --- |
| v1 根分片 | 用旧 `SuiteID`、长度前缀钱包、`010203`、根 rho、chain code 按 `computeKeyContext` 重算 `wantKC`。核对本方 T、PK、TR 及存在时的种子与 `ShareCtr` | 未经外部认证的来源、其他方 T 的全部低位 |
| v1 子分片 | 保留继承的 `KeyContext`，校验规范路径、`computeDerivedRho(kc,pathBytes) == rho`、本方 T、PK、TR | 文件没有根 rho，不能独立重算根上下文。子 rho 关系不认证 profile 或套件 |
| `MLDSAXK1` 根或子 | 校验长度、系数范围、路径、适用时的子 rho，重构 T 并核对 T0 和 TR。只限离线恢复 | 没有钱包与 chain code，无法从文件独立重算根上下文，也无法仅凭代数关系认证 K |

所有格式拒绝未知版本、未知 profile、非法长度、非规范路径和尾随字节。旧记录读写保持原字节，旧根继续派生 v1 子分片。恢复按已保存的根或路径计数器重算并核对本方 T，不重新搜索 FFT 筛选边界。`RecoverRootShare`、`RecoverDerivedShare` 原入口固定解析 v1，新入口 `RecoverRootShareV2`、`RecoverDerivedShareV2` 要求明确的 v2 套件及可信恢复元信息。禁止试错式回退。

### 3.2 拟议编码

以下输入顺序固定。`H` 为 SHAKE256 输出 32 字节，`U` 为 uint32BE，`u` 为 uint8，`LP(x) = U(len(x)) || x`。字符串用无终止符的 ASCII，`||` 为拼接。`p` 是 profile ID，`k,l` 是环向量维度。`U(a,b,…)` 表示逐项编码再拼接，溢出即拒绝。

```text
KeyParameterHash = H("mldsa-tss/key-params/v2" || u(p) || U(k,l,EtaShare,BMax,Nu,Tau)
                     || LP(screeningID) || U(1,1000))
KeySuiteID       = H("mldsa-tss/key-suite/v2" || u(p) || KeyParameterHash)
SignParameterHash = H("mldsa-tss/sign-params/v5" || u(p) || U(k,l,Nu,R,RPrime,
                      ParallelSlots,MaxBatches,Log2QSign) || LP(samplerTag))
SignSuiteID       = H("mldsa-tss/sign-suite/v5" || u(p) || SignParameterHash)
keyContextV2      = H("mldsa-tss/key-ctx/v5" || KeySuiteID || u(rootOrigin) || LP(wallet)
                      || 0x010203 || rootRho || chainCode)
```

- `rootOrigin` 是根分片的来源字节。新 DKG 写入 `KeyOriginModeADKG`（1）。根加载和恢复从记录读取或由可信元信息取得该值，按相同顺序重算 `wantKC`，同时检查来源合法性。子分片沿用根 `kc`，不代入自身来源 2 重算。只有 v2 根上下文输入增加这一个字节，文件长度和 v1 向量不变。该绑定检查一致性，记录认证仍依赖宿主 AEAD。v2 目前唯一合法的根来源为 1，改成 2 已由根路径与来源的一致性校验拒绝。此字节用于将来区分多个合法根来源，当前不增加独立的防篡改能力。
- `fft-negacyclic-v1` 固定 [fft.go](../../internal/ring/fft.go) 在 `27d0057` 的方法，`s1` 权重为 `1/Nu²`，`s2` 权重为 1，`sqrt(Tau × max S_j) ≤ BMax − 1/1000`。`Tau` 对 65 为 49、44 为 39。`U(1,1000)` 编码余量的分子与分母。新筛选算法需新标识。
- `screeningID` 对 44 和 ExportCompat 取 `fft-negacyclic-v1`，对 Default 取 `fft-negacyclic-energy-v1`。后者在同一 FFT 外，额外强制每个根或子分片满足 $98(\|s_1\|^2+36\|s_2\|^2)\le36\cdot690^2$。此前开发版 Default KS2/XK2 标识停止使用，见[迁移说明](../../CHANGELOG.md)。KS1/XK1 与 `SignSuiteID` 均不变。
- v2 DKG 在 `dkg-p1`、`dkg-echo1` 中用 `KeySuiteID` 取代旧套件。v2 的 DKG、`rho`、`cc`、`share`、`hd-*`、`export-K` 域后缀统一改为 `/v5`，其余输入顺序沿用 §4–6。根建钥、加载与恢复共用一个上下文函数。子分片继承根身份，子 rho 使用对应版本的 `hd-rho`。混合版本禁止合并导出。
- 版本化配置表按白名单给出套件组合、完整验证参数和上限。签名构造检查 `p,k,l,Nu` 相等、筛选规则匹配、`MaxQSign = 2^Log2QSign`。本次升级对每个既有 `D` 固定 `Log2QSign`、`MaxBatches` 和 `ParallelSlots`，不得按新套件重算旧账。未来若要改变这些上限，须先评审分版本计数与累计损失。v1 使用冻结映射检验兼容性。仅换签名算法不会改变 `KeySuiteID` 或既有 `kc`。签名行为或验收阈值如需改变必须分配新签名套件版本。本轮采用 `drop2-fx-strip-v1`，见[签名黄金向量](../../testdata/sign_v5.json)，未登记组合拒绝启动。

### 3.3 持久化与 API

```text
KS2 = "MLDSAKS1" || u(2) || u(p) || u(origin) || KeySuiteID || KeyParameterHash
      || KS1_body_from_partyID
XK2 = "MLDSAXK2" || u(p) || u(origin) || KeySuiteID || KeyParameterHash
      || XK1_body_from_keyContext
```

这里两个 ID／哈希字段各 32 字节。后缀沿用 [keyshare.go](../../keyshare.go) 规定的顺序、长度和字节序。KS2 相对同内容 KS1 增加 64 字节，XK2 相对 XK1 增加 65 字节。`origin` 从三份一致的分片传给 XK2，v2 只允许根 `1` 与子 `2`，Mode B 保持测试标签下的 v1 路径。默认构建继续拒绝 Mode B 分片。拒绝未知标志、未登记套件、哈希不符、来源与路径或种子状态冲突的输入。

新增只读格式和密钥套件访问器，内部按格式分派。`KeyShare` 与 `ProfileParams` 旧 `SuiteID`、`ParameterHash` 字段只用于 v1，v2 不截断、不填入新套件，旧字段置零且不得参与校验决策。`GetParams` 保留 v1 映射，新 DKG 默认走单独的 v2 注册表。`NewDKGSession` 输出变化、恢复接口、guard 实现及宿主帧解析都须列入升级说明。签名构造函数保持参数列表，按受信任的活动配置选签名套件，不接受对端协商降级。

宿主对完整记录执行 AEAD，按固定顺序用 `LP` 分隔预期租户、钱包、记录 ID、类型、版本、profile、来源、参与方（恢复记录用独立标记）、密钥套件、`kc`、规范路径。预期值来自可信索引，先认证再解析，核对正文和索引。旧封装按原认证契约核验后再绑定新元数据，缺少可信来源则隔离。公开哈希不能认证 `origin`，旧有效密文的回滚由 G-08 独立处理。参见 [RFC 5116 §3.3](https://www.rfc-editor.org/rfc/rfc5116.html#section-3.3) 和 [§1.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-1.2)。

### 3.4 签名帧与切换

```text
keyRef     = u(keyFormat) || LP(legacySuiteID[59] or KeySuiteID[32])
signCtxV5  = "mldsa-tss/sign-ctx/v5" || keyRef || SignSuiteID || kc || pathBytes
             || pkHash || 0x010203 || u(msgMode) || mu || sid
PayloadV5  = u(5) || SignSuiteID[32] || PayloadV4
```

保留 `RoundMessage` 的四字段以及 phase 31、32、33，三轮 payload 都增加 33 字节，原批号从偏移 33 开始。`sign-r1`、`sign-echo` 使用 `/v5` 和 `signCtxV5`。各轮在校验外层身份后、解析正文前检查帧头。`AdvanceRound2` 必须先验完两份 Round 1 帧头再记账，后续轮次发现错配不退款。缺失、未知或不匹配时终止，不回退 v4。版本头只检查签名套件，密钥身份还由承诺和回显绑定。宿主认证整帧。最终 FIPS 204 签名、`mu` 与验证关系不变。

1. 停止接收新请求，结束或清零在途会话，阻断旧进程写入及发送。三方同步部署，校验套件清单和授权记录后再开放。
2. 按原 `D` 迁移 `used`、`S`、`B` 和租约高水位。初次从无 token 的版本升级须先证明旧写入端已全部隔离。禁止把 `SignSuiteID`、版本、token 或存储别名加入计数键。迁移前后核对每个根及子路径的计数、唯一记录与身份。禁止同一私钥换 `kc` 重新配额。
3. 历史浮点 transcript 与未计数的旧 Round 2 开启单独登记。保留计数不能推导历史总损失。缺少可信账本时停签，缺少历史误差论证时不得宣称满足新界。若要求无浮点历史，重新 DKG 并使用新公钥。回退部署也必须保留最新账本并隔离不识别新记录的旧进程。

## 4. 评审与后续

[前期评审](BATCH3_REVIEW.zh-CN.md)之后，`bba2c99` 的 G-04/G-05 通过复核。[验收矩阵](BATCH3_TEST_PLAN.zh-CN.md)区分 G-07 库内回归、G-01 联合切换和 G-08 宿主证据。
