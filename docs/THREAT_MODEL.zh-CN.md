# 威胁模型

[English](THREAT_MODEL.md) | **简体中文**

状态：送审前准备，更新于 2026-12-12。本文描述 `6b5c351`（含其后的阶段 1 第 2 批复审加固；`27d0057` 为初始基线，且在 `9210b84` 中未改动）。本文不是已完成的安全证明或独立审计结果。开放义务与验收证据见 [AUDIT_SCOPE.zh-CN.md](AUDIT_SCOPE.zh-CN.md)。

## 1. 资产与边界

保护各方的 `s1Share`、`s2Share`、`prfKeyShare`、`rootSeed`、临时签名掩码与舍入残差，以及任何重构后的完整私钥。同时保护密钥身份、派生元信息、配额记录、批次消费和租约所有权的完整性与连续性。公开签名必须通过未修改的 ML-DSA 验证器。

库是内存状态机，宿主负责认证传输、存储、授权、熵源可用性和持久化 `SessionGuard`。能修改进程内存或替换其 guard 的调用方不属于该进程能够保护的边界。含切片分片的浅拷贝不构成独立所有权；独立副本应通过序列化创建，并清理临时明文。

`PartyPublicT`、公钥、profile、路径及其他公开上下文不作为密码学分析中的保密前提。获得三个 `T^(i)` 的观察者可以尝试逐个恢复分片。它们位于 AEAD 保护的文件内部，并不意味着安全论证可以依赖这些值的机密性。

## 2. 敌手与建钥前提

| 阶段 | 目标模型 | 限制 |
| --- | --- | --- |
| Mode A DKG 与硬化派生 | 半诚实／可信逐方系数与谱界合规，具有承诺开启和回显检查 | 没有 ZK 范围或谱界证明；不宣称恶意安全 DKG。 |
| 签名 | 合法建钥后，最多静态腐化两方 | 完整 transcript 与有限精度归约仍开放；这是目标模型，不是已完成的定理。 |
| 可用性 | 三方全部参加 | 一方离线或作恶即可阻止签名。 |
| 腐化时序 | 静态 | 不承诺一般自适应腐化安全或主动分片刷新安全。 |

合法建钥要求 profile、上下文与聚合公钥正确，且各分片满足系数界与谱界。成功读取文件或通过本地构造函数检查，不足以证明所有恶意对端都生成了合规分片。

分别分析零、一、两方腐化，包括逐方 `T^(i)` 暴露。单节点失陷指敌手获得解密后分片或该节点的解密能力；仅窃取 AEAD 密文不等于获得明文分片。

## 3. 对端传输与归责

宿主必须认证对端（例如 mTLS 及证书到参与方的绑定），把认证身份绑定到 `RoundMessage.From`，执行 session／phase 检查并拒绝重放与跨会话替换。TLS 终止本身不能替代协议身份绑定。

承诺与回显不提供可靠广播或可转移的消息来源证明。Round 3 没有回显，恶意方 equivocation 可造成诚实方结果不一致。宿主必须终止并清零滞后会话，或协调已经完成的合法公开签名。需要第三方仲裁时，应认证并签署携带完整上下文的 Round 1/2/3 全帧。

`IdentifiableAbortError` 覆盖被检查发现的协议违规，不覆盖所有可用性攻击。界内 `z1` 尖峰、对齐、常量偏置或正交支撑的 `z2` 响应可以降低成功率而不触发可归责拒绝。`SuspectEvents()` 是遥测，不是恶意行为的密码学证明。告警或隔离属于宿主策略，不能改变诚实方局部拒采域或自动认定责任。

## 4. 持久化与恢复

宿主必须用 AEAD 保护完整的 `KeyShare`（`MLDSAKS1` v1）及 `ExtendedRecoveryKey`（`MLDSAXK1`）序列化输出，并以认证上下文绑定预期租户／钱包、参与方、密钥记录与格式。认证密钥和 nonce 管理由库外承担。恢复密钥包含完整私钥，不是一个门限分片。

本地代数校验不能认证全部落盘字段，也不能替代 AEAD，包括对端公开 `T` 的低位以及不能由本地分片确定的元信息。AEAD 不能阻止恢复旧的合法密文、配额数据库、备份或虚拟机快照。单有 ACID 事务也不能抵抗整个数据库回滚；宿主需要恢复／防回滚信任锚，并在恢复与克隆之间维持消费记录的单调性。

现行 v1 字节流没有存储 `SuiteID` 和 `ParameterHash`，而是由 profile 查表重建。根 `KeyShare` 可用钱包、rho 与 chain code 校验 `KeyContext`。派生子 `KeyShare` 存储子 rho 而非根 rho，无法仅凭该文件独立重算继承的 `KeyContext`；加载时检查 `computeDerivedRho(keyContext, pathBytes) == rho`，该关系本身不认证 `SuiteID` 或 `Profile`。`MLDSAXK1` 缺少钱包与 chain-code 输入，无法仅凭该文件独立重算根 `KeyContext`；其子密钥 rho 与私钥代数检查范围更窄。新套件格式必须显式识别套件，旧格式读取必须冻结原映射，见范围文档 `G-07`。

## 5. 配额、重放与租约

同一参与方／密钥身份 `(keyContext, pathBytes)` 的所有别名与会话必须共享持久化配额、预留和批次唯一性记录。同一 session 的预留幂等，消费键 `(keyContext, pathBytes, sessionID, batch)` 唯一。库的 `SignSession` 在启动每批前检查 `batch < MaxBatches`。`NewInMemoryGuard` 检查预留和唯一性，但不检查批次上界。持有对应 profile 上界的持久化 guard 也应拒绝越界批次，作为纵深防御。替换进程或 guard、恢复快照及迁移套件时都必须保留配额记录。

**当前行为：**`ReserveSession` 和 `ConsumeBatch` 在 `AdvanceRound3` 执行，此时 Round 2 已公开 `w`，所以现有 `MaxQSign` 不覆盖全部仅进行到 Round 2 的尝试。**计划行为：**在 `AdvanceRound2` 释放 `w` 前预留并消费，guard 错误时 fail closed，后续出错也不撤销消费。本文档不代表该改动已经实现。

[第 3 批设计](audit/STAGE1_BATCH3.zh-CN.md)选择显式单调递增租约 token。计划在共享持久状态中对预留、消费和释放分别做事务内校验。即使会话 ID 相同，换主也必须阻止旧持有者继续操作。Round 3 秘密响应前和返回前复核租约。库的检查与网络发送之间仍可能暂停，宿主必须在发送准入时校验原代次，禁止继续使用运行中会话的快照。相关[验收用例](audit/BATCH3_TEST_PLAN.zh-CN.md)区分库内检查和 G-08 宿主证据。`NewInMemoryGuard` 仅供测试／演示，不提供持久化防回滚或租约过期保证。

拟议 TTL 覆盖完整的 `MaxBatches` 轮次预算和正余量。只有同一有效租约的在途批次可原样重传已缓存的 Round 2 帧，接收端去重，禁止跨进程重启重放。新帧仍须通过发送准入。自验成功后的条件释放失败只产生本地运维诊断 `ErrLeaseReleaseFailed`，拟通过 `CleanupErr()` 供两类 guard 查询，不能撤销签名、触发重签或作为对端恶意证据。

每批掩码必须新鲜，包括复用 session 标识或重启的情况；当前实现使用 `crypto/rand`。不得仅从可复用的 `(key, sessionID)` 派生掩码。配额预留不授权掩码复用。跨采样器版本保持配额连续，也不能追溯证明旧浮点 transcript 的泄漏预算。

## 6. 侧信道与擦除

现有 Box-Muller 采样器和浮点拒采检查不承诺常量时间。定点采样器、秘密环运算、舍入／范数边界和生成的机器码需要按支持平台分析。预期公开的接受／拒绝结果可以控制后续公开行为；在得出该结果前，耗时不能额外泄漏秘密分量。分布统计与 Welch-t 计时检查是诊断工具，不是证明。

`clear()` 和 `Zeroize()` 仅作尽力软件覆盖，不保证清除编译器／运行时副本、崩溃转储、swap、快照、冷启动数据或推测执行泄漏。宿主必须避免把分片和恢复材料写入日志或诊断导出。

## 7. 实验与恢复接口

Mode B `SplitFromSeed`／`SplitStandardPrivateKey` 会向分片持有者泄漏条件信息，不得用于迁移真实资产私钥。Mode B 构造函数已隔离到 `//go:build mldsa_testing`，默认生产构建会拒绝任何序列化或内存中的 `KeyOriginModeBImport` 分片：在加载、序列化、签名与导出路径返回 `ErrInvalidMessage`（包装 `ErrModeBDisabled`），在派生路径对无 `rootSeed` 的合法 Mode B 分片返回 `ErrMissingRootSeed`（若伪造 `rootSeed` 标志则返回 `ErrInvalidMessage` + `ErrModeBDisabled`）。该默认构建拦截属于防止误用的 API 与格式策略，不构成密码学防篡改边界：`MLDSAKS1` v1 未将 `origin` 字节密码学绑定到 `KeyContext` 或代数校验（且允许不含 `rootSeed` 的 Mode A 根分片），因此能够修改明文分片的攻击者可把 `origin=3` 改写为 `origin=1`；防篡改仍然严格依赖宿主 AEAD（同时 `G-07` 已要求在未来 v2 格式中将 `origin` 纳入经认证的套件／元数据绑定）。

`CombineExportStandardPrivateKey` 与 `CombineExportExtendedKey` 需要全部三份合法分片，且有意在单机内存中重构完整私钥；它们并不证明单份分片可独立恢复完整私钥。按 `G-11` 选型策略，二者保留在默认构建中作为显式 opt-in 3-of-3 离线恢复接口，并强化高危边界注释；在线签名节点严禁调用，调用方必须在用后立即清零明文并在落盘时使用宿主 AEAD 加密（AEAD 不防回滚）。`MLDSA65ExportCompat` 是主动选择的降格强度导出兼容配置（`eta_share=1`），不是默认安全建议（`MLDSA65Default` 为主配置）。

## 8. 尚未完成的安全主张

验签兼容证明格式与验证关系兼容，不证明标准密钥分布等价或门限 EUF-CMA 安全。局部理想实数拒采界不覆盖有限精度、所有已开启承诺或完整自适应 transcript。[G-03](audit/G03_ESTIMATES.zh-CN.md)给出固定版本的 i.i.d. 估值和条件事件概率界。联合目标、完整 transcript 和筛选后模型适用性仍待分析。不能因为文档写完或回归测试通过，就把这些开放项升级为生产保证。
