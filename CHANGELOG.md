# Changelog

## v0.6.0 (unreleased) · Go API migration

This pre-v1 change breaks source compatibility for external guards and session mocks. Keep the module import path and Go toolchain directive unchanged.

### G-01 and G-07 · v5 migration

Use `FormatVersion()` to select metadata. `GetParams` and the original recovery functions remain v1-only. `GetParamsV2`, `KeySuiteID()`, `KeyParameterHash()` and authenticated `RecoveryContextV2` support KS2/XK2. Use `RecoverRootShareV2` or `RecoverDerivedShareV2` for the saved counter. Do not convert v1 shares. Children inherit their root format.

`NewDKGSession` now produces KS2. Both generations sign with `drop2-fx-strip-v1` using fresh `crypto/rand` per batch and exact integer rejection. `ErrSamplerExhausted` terminates before Round 1 output. There is no fallback. Phases 31–33 each prepend `0x05 || SignSuiteID[32]`. Update all three parties and frame limits together. A mismatched suite terminates with `ErrSuiteMismatch` without attribution. Preserve historical quotas, exposure records and generation high-water marks. FIPS 204 signature bytes retain their standard format. See [six vectors](testdata/sign_v5.json).

`NewDKGSession` 默认输出 KS2。旧钥原样读写，派生保留根格式。按 `FormatVersion()` 选择元数据，v2 使用 `GetParamsV2` 和经认证的 `RecoveryContextV2`，按原计数恢复。旧恢复入口只处理 v1。两代密钥统一用 `drop2-fx-strip-v1`、直接 `crypto/rand` 和整数拒采。`ErrSamplerExhausted` 在 Round 1 输出前终止，无回退。三轮均加 33 字节 v5 帧头，三方和帧长限制同步升级。套件冲突返回 `ErrSuiteMismatch` 且不归责。保留配额、历史公开量及代次高水位。FIPS 204 签名格式不变。

### Default KS2 screening change

Only MLDSA65Default v2 moves to `fft-negacyclic-energy-v1`. Root and child shares require the existing spectral test and an exact energy ceiling. This changes KeyParameterHash, KeySuiteID, key contexts and the Default KS2 signing vector. Earlier development Default KS2/XK2 files and recovery metadata are rejected with `ErrSuiteMismatch`. Keep their original build and authenticated backups for offline recovery. Never relabel records or reuse counters under a different suite. Use new DKG for the new suite. KS1/XK1, the other profiles and all v5 SignSuiteIDs are unchanged.

仅 MLDSA65Default v2 改用 `fft-negacyclic-energy-v1`。根和子分片在原谱筛选之外增加精确能量上限，改变 KeyParameterHash、KeySuiteID、密钥上下文及 Default KS2 签名向量。旧开发版 Default KS2/XK2 与恢复元数据返回 `ErrSuiteMismatch`。保留原构建与经认证的备份供离线恢复，不得改写套件标签或跨套件沿用计数器。新套件须重新建钥。KS1/XK1、另两档配置及全部 v5 SignSuiteID 不变。

### Format accessors and copying

Use `FormatVersion()`, `KeySuiteID()` and `KeyParameterHash()` on `ProfileParams`, `KeyShare` and `ExtendedRecoveryKey`. The v2 identifiers are zero on v1. `Origin()` reports provenance on both key types and returns zero for XK1. The new unexported fields on `ExtendedRecoveryKey` are retained by value assignment, but slice storage remains shared. Rebuilding a value from exported fields alone loses format information. Use a checked binary round trip for independent ownership and clear temporary plaintext.

`GetParamsV2` 提供 v2 参数。使用受信任的 `RecoveryContextV2` 调用 `RecoverRootShareV2` 或 `RecoverDerivedShareV2`。通过 `FormatVersion()`、`KeySuiteID()` 和 `KeyParameterHash()` 读取版本与套件信息。两类密钥均提供 `Origin()`，XK1 返回零。`ExtendedRecoveryKey` 值赋值会复制未导出字段，但切片仍共享底层数组。仅复制公开字段会丢失版本信息。独立副本须使用校验过的二进制往返，并清除临时明文。

### Guard migration

1. Implement all five [SessionGuard methods](guard.go). Acquire returns a nonzero, strictly increasing uint64 token per party and key/path, even on reacquisition by the same session ID. Fail on overflow. Check ownership and expiry against storage time under the lock. Repeat the check atomically for each reservation, consumption and release. Bound operation timeouts. Ignoring tokens in a compatibility wrapper is unsafe.
2. Before switching, drain old signers and send queues. Preserve counters, reservations and consumed batches. Add the durable token high-water mark, owner and deadline without adding the token to unique accounting keys. Reconcile unknown history before resuming. Earlier uncounted openings require separate analysis. Never let older writers operate on the upgraded ledger.
3. Size the nonrenewable TTL for all batches plus slack per [§2.2](docs/PROTOCOL_SPEC.md#22-state-quota--nonce-safety-boundaries). Bind each send handle to its acquisition token and validate it at admission. NewInMemoryGuard uses ten minutes for demos and loses state on restart.
4. Handle ErrQuotaExhausted and duplicate consumption at AdvanceRound2. Only ReplayRound2(batch) can retrieve an identical copy while the same batch remains open under the original lease. Keep the original recipients and deduplicate on receipt. Do not restore live sessions or refund any committed write.
5. Defer Zeroize and inspect CleanupErr after terminal cleanup. Report ErrLeaseReleaseFailed and its wrapped cause once through local operations. Preserve the original protocol outcome, including any verified signature. Do not re-sign. An unreleased lease expires by TTL.

### 中文升级说明

此版本变更 Go 接口，外部 guard 和会话替身需同步更新。

1. 按 [guard.go](guard.go) 实现五个方法。获取时按参与方和密钥路径分配严格递增的非零 uint64 代次，溢出即停止。每次写入和释放均在事务内按存储时间校验持有者、代次和期限。所有操作设置超时，禁止忽略 token。
2. 先停止旧写入方并排空在途发送队列。保留计数、预留与消费记录，持久化代次高水位、持有者和截止时间。唯一键中不加 token。账本历史不明时先隔离核对，旧版漏记的开启须单独分析。
3. 按[规格 §2.2](docs/PROTOCOL_SPEC.zh-CN.md)覆盖全部批次并留正余量，会话内不续租。发送句柄绑定原代次，准入时重新校验。内存 guard 的 10 分钟 TTL 只供演示，重启会丢失账本。
4. 在 AdvanceRound2 处理配额耗尽和重复消费。仅原租约仍有效且批次已开启时可用 ReplayRound2(batch) 取回原样副本。限定原接收方并对副本去重，禁止恢复运行中快照或退回已提交的消费。
5. 放弃时调用 Zeroize，终止清理后读取 CleanupErr。通过独立运维通道报告一次 ErrLeaseReleaseFailed 和底层原因。保留原签名或协议错误，禁止因清理失败重签，残留租约由 TTL 回收。
