# threshold-mldsa

[English](README.md) | **简体中文**

Go 语言的后量子 **3 签 3（3-of-3）门限 ML-DSA-44 与 ML-DSA-65（NIST FIPS 204）** 纯无 I/O 实验性密码库（模块路径 `github.com/C18519898242/threshold-mldsa`，协议规格见 [`v0.5-proto-ready`](docs/PROTOCOL_SPEC.zh-CN.md)）。

本库采用**纯状态机设计**，零网络、零数据库、零文件系统耦合，面向 [`mpc-node-api`](https://github.com/C18519898242/mpc-node-api) 与 [`go-mpc-sdk`](https://github.com/C18519898242/go-mpc-sdk) 集成，产出的签名为 **100% 标准 FIPS 204 格式**，可直接通过未修改的官方 [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)（`v1.6.5` `mldsa44` / `mldsa65`）验签。

---

> [!WARNING]
> **安全声明（Experimental Notice — 尚未获生产批准）**
>
> 本仓库目前处于 **Phase 2 实验原型阶段（`v0.5-proto-ready`）**，**尚未经过独立第三方密码学安全审计，严禁直接用于生产环境**。
> 上线前仍待闭合的密码学与宿主工程义务见 [PROTOCOL_SPEC.zh-CN.md §9](docs/PROTOCOL_SPEC.zh-CN.md#9-v05-多档位扩展范围与上线前待闭合义务)（含 `V-01` 常量时间采样与有限精度证明、完整 transcript 归约、`lattice-estimator` 全量估值、宿主持久化 `SessionGuard` 及 Round 1/2/3 全帧认证）。

---

## 核心特性与当前边界（`v0.5-proto-ready`）

- **纯 3-of-3 加法秘密共享**：每次签名由三方（$P_1, P_2, P_3$）共同完成，避免拉格朗日 / RSS 系数膨胀，结合 Mithril 不平衡超球面局部拒采（Drop-2 缩放：`MLDSA44` 取 $\nu = 2$，`MLDSA65*` 取 $\nu = 6$）。
- **100% 标准 FIPS 204 验证兼容**：支持 Pure ML-DSA 与 External-$\mu$ 双模式，产出标准 **2,420B（ML-DSA-44）** 与 **3,309B（ML-DSA-65）** 签名，并通过未修改 `circl`（`mldsa44.Verify` / `mldsa65.Verify`）与内置 `VerifyMu` 交叉验证。
- **三套已支持实验档位（`MLDSA87` 禁用）**：
  - **`MLDSA44`（面向 Solana `PQ Key Registry` / Tron `TIP-899`）**：$\eta_{\text{share}} = 2$，$B_{\max} = 580$，$\nu = 2$，$K = 32$，`MaxBatches = 32`；在未筛选简化 primal-uSVP/GSA 估算下 2 方共谋与标准 ML-DSA-44 同为 $\beta_{\text{BKZ}} \approx 424$（§9 尚未闭合，不作无条件总体安全等价声明），采用扩展格式 `MLDSAXK1` 导出（1,312B 公钥）。
  - **`MLDSA65Default`（ML-DSA-65 主配置）**：$\eta_{\text{share}} = 2$，$B_{\max} = 690$，$\nu = 6$，$K = 16$，`MaxBatches = 32`；导出采用无损扩展恢复格式（`MLDSAXK1`）。
  - **`MLDSA65ExportCompat`（ML-DSA-65 显式可选）**：三元分片（$\eta_{\text{share}} = 1$），$B_{\max} = 405$，$\nu = 6$，$K = 10$，`MaxBatches = 16`；支持直接导出标准 4,032B FIPS 204 私钥并与原生 `circl` 做双向 `SignTo`/`Verify` 闭环验证，但启发式强度降低（~151.5 bit 为未筛选单分片攻击参考，完整攻击评估仍开放）。~165.3 bit 的聚合秘密参考值不覆盖逐方 `PartyPublicT` 暴露。
  - **`MLDSA87`**：在 **`v0.5` 显式禁用**（返回 `ErrUnsupportedParameterSet`）。
- **模式 B（`SplitFromSeed(profile, ...)` / `SplitStandardPrivateKey(profile, ...)`）安全边界**：已隔离至 `//go:build mldsa_testing` 编译标签，仅限**功能测试与原生 `circl` 交叉验证**（`-tags mldsa_testing`）。作为防止误用的 API 与格式策略，默认生产构建不导出模式 B 拆片接口，且在加载、签名、派生与导出路径拒绝 `KeyOriginModeBImport` 分片（防止 `origin` 字节被明文篡改仍依赖宿主 AEAD）。将标准私钥均匀拆入 $[-2,2]^3$ 会使**单个参与方**获得显著条件秘密信息（如 ML-DSA-65 约 `992 bit`），**严禁用于导入或迁移真实生产资产私钥**。
- **硬化路径派生、AEAD 带认证持久化与内存安全**：
  - `DeriveSession` 支持基于 `rootSeed` 确定性派生子密钥，并配合 `RecoverRootShare` / `RecoverDerivedShare` 按持久化计数器恢复；
  - 宿主**必须**使用**认证加密（AEAD，如 AES-256-GCM / ChaCha20-Poly1305）**持久化保存 `(*KeyShare).MarshalBinary()`（`MLDSAKS1` v1/v2）：`UnmarshalKeyShare` 校验参数边界、规范路径、只读 `Origin()`、模式 B 强制 `ShareCtr == 0`、`KeyContext` / 子 `Rho`、`rootSeed` 重生成一致性、$A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$、`PK` 与 `TR`，而宿主 AEAD 进一步保护对端 `PartyPublicT` 低 13 位、派生子密钥 `Profile`/`WalletInstanceID`/`ChainCode`/`ShareCtr` 以及无 `rootSeed` 时的 `prfKeyShare`；
  - `v0.5` 起 `KeyShare` 内部持有切片字段，禁止按值浅拷贝（`*share`），需要独立副本时请通过 `MarshalBinary` / `UnmarshalKeyShare`。
- **`v0.5` Go API 不兼容变更说明** *（同时保持 `ML-DSA-65` 线协议帧与 `MLDSAKS1` v1 持久化编码 100% 向后兼容）*：
  - `KeyShare.PK` 由 `[1952]byte` 改为 `[]byte`，`(*KeyShare).PublicKeyBytes()` 返回 `[]byte`；
  - `CombineExportStandardPrivateKey(shares)` 返回值由 `([4032]byte, error)` 改为 `([]byte, error)`；
  - `SplitFromSeed(profile, seed, walletInstanceID)` 与 `SplitStandardPrivateKey(profile, skBytes, walletInstanceID)` 新增前置 `profile Profile` 参数。
- **同密钥严格串行、非中止遥测与配额屏障（`SessionGuard`）**：
  - 签名构造器全量校验 `KeyShare` 元信息与参数边界，并强制要求共享非空 `SessionGuard`（传入 `nil` 返回 `ErrMissingGuard`）；
  - [Go API v0.6.0 迁移说明](CHANGELOG.md)涵盖破坏性变更。每次租约带独立代次，Round 2 在公开 `w` 前预留会话并消费批次。原租约下通过 `ReplayRound2(batch)` 读取已开启帧副本，终止后通过 `CleanupErr()` 查询释放异常。保持线上 v4。
  - G-07 已支持两代密钥读取、恢复与派生。默认建钥和签名保持 v4，KS2 暂不能用于默认签名。v5 将与 G-01 一起启用。见[兼容性说明](CHANGELOG.md)。
  - `SuspectEvents()` 对 `z1` 超界或**未中心化余弦相似度** `z2_corr > 0.3`（`int64` 累加转 `float64` 防溢出）触发非中止遥测记录；
  - 提供单进程测试用 `NewInMemoryGuard()`（生产宿主必须在 ACID 数据库中落实租约 TTL 与 `(keyContext, pathBytes, sessionID, batch)` 唯一去重）。

---

## 支持的参数集对照

| 参数集 | 矩阵维度 $(k, \ell)$ | 公钥大小 | 展开私钥大小 | 签名大小 | `v0.5-proto-ready` 状态 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **ML-DSA-44** | $4 \times 4$ | 1,312 B | 2,560 B | 2,420 B | **已支持**（`MLDSA44`，$\eta_{\text{share}}=2$，$\nu=2$，$K=32$） |
| **ML-DSA-65** | $6 \times 5$ | 1,952 B | 4,032 B | 3,309 B | **已支持**（`MLDSA65Default` 为主配置；`MLDSA65ExportCompat` 支持导出 4032B） |
| **ML-DSA-87** | $8 \times 7$ | 2,592 B | 4,896 B | 4,627 B | **`v0.5` 禁用**（`ErrUnsupportedParameterSet`） |

---

## 当前仓库结构

```text
threshold-mldsa/
├── params.go                   # 参数档位定义（MLDSA44 / MLDSA65*）、SuiteID / ParameterHash 黄金编码
├── errors.go                   # PartyID 与哨兵错误 / IdentifiableAbortError
├── guard.go                    # SessionGuard 接口契约与 NewInMemoryGuard()
├── wire.go                     # RoundMessage、SuspectEvidence、EncodePathBytes 与公共工具
├── keyshare.go                 # KeyShare、Origin()、AEAD 静态持久化 MarshalBinary/UnmarshalKeyShare 与导出
├── dkg.go                      # 模式 A 四阶段 DKG 与 RecoverRootShare
├── modeb_disabled.go           # 默认构建禁用模式 B 开关（!mldsa_testing）
├── modeb_testing.go            # 仅限测试与 circl 交叉验证的模式 B 拆片导入（mldsa_testing）
├── derive.go                   # 2 阶段硬化路径派生与 RecoverDerivedShare
├── sign.go                     # 三轮签名状态机、Drop-2 采样器、未中心化余弦遥测与 R3-02 Combiner
├── bench_test.go               # 三方内存基准测试（ML-DSA-44 与 ML-DSA-65 耗时与通信量）
├── fuzz_test.go                # 持久化解析、Round 3 解码与 DKG/派生/签名状态机原生 Go fuzz 目标
├── *_test.go                   # 协议、对抗篡改、持久化、清零回归与 circl 闭环单测
├── internal/
│   ├── ring/                   # 切片版环算子、NTT、冻结 512 点 FFT 谱筛与 XOF 分片采样
│   └── fips204/                # scheme.go（MLDSA44()/MLDSA65()）、Power2Round、Decompose、MakeHint、ExpandA、VerifyMu
├── docs/
│   ├── PROTOCOL_SPEC.md        # 英文协议规格书（v0.5-proto-ready）
│   └── PROTOCOL_SPEC.zh-CN.md  # 中文协议规格书镜像
└── .github/workflows/ci.yml    # gofmt、go vet、CGO -race（默认 + mldsa_testing）、fuzz 冒烟与 benchmark 冒烟
```

---

## 快速上手示例

```go
package main

import (
	"bytes"
	"crypto/rand"
	"log"

	mldsa "github.com/C18519898242/threshold-mldsa"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func main() {
	walletID := []byte("example-wallet")
	var dkgSID, signSID [32]byte
	_, _ = rand.Read(dkgSID[:])
	_, _ = rand.Read(signSID[:])

	// 1. 三方 DKG 建钥（生产中三方分处不同节点，通过 mTLS 传输 RoundMessage）。
	var dkgSess [3]mldsa.DKGSession
	for i := 0; i < 3; i++ {
		s, err := mldsa.NewDKGSession(mldsa.MLDSA65Default, walletID, dkgSID, mldsa.PartyID(i+1), nil)
		if err != nil {
			log.Fatal(err)
		}
		dkgSess[i] = s
		defer s.Zeroize()
	}
	var p1, p2, p3, p4 [3]mldsa.RoundMessage
	for i := 0; i < 3; i++ {
		p1[i], _ = dkgSess[i].Phase1CommitSeeds()
	}
	for i := 0; i < 3; i++ {
		p2[i], _ = dkgSess[i].Phase2RevealSeeds([2]mldsa.RoundMessage{p1[(i+1)%3], p1[(i+2)%3]})
	}
	for i := 0; i < 3; i++ {
		p3[i], _ = dkgSess[i].Phase3CommitT([2]mldsa.RoundMessage{p2[(i+1)%3], p2[(i+2)%3]})
	}
	for i := 0; i < 3; i++ {
		p4[i], _ = dkgSess[i].Phase4RevealT([2]mldsa.RoundMessage{p3[(i+1)%3], p3[(i+2)%3]})
	}
	var shares [3]*mldsa.KeyShare
	for i := 0; i < 3; i++ {
		sh, err := dkgSess[i].Finalize([2]mldsa.RoundMessage{p4[(i+1)%3], p4[(i+2)%3]})
		if err != nil {
			log.Fatal(err)
		}
		// 宿主将 sh.MarshalBinary() 加密落盘，使用时通过 mldsa.UnmarshalKeyShare(...) 校验加载
		raw, _ := sh.MarshalBinary()
		shares[i], _ = mldsa.UnmarshalKeyShare(raw)
	}

	// 2. 同节点同密钥所有会话共享同一个持久化的 SessionGuard（NewInMemoryGuard 仅限演示/测试）。
	guards := [3]mldsa.SessionGuard{
		mldsa.NewInMemoryGuard(),
		mldsa.NewInMemoryGuard(),
		mldsa.NewInMemoryGuard(),
	}
	msg := []byte("hello post-quantum threshold ML-DSA-65")

	var signSess [3]mldsa.SignSession
	for i := 0; i < 3; i++ {
		s, err := mldsa.NewPureSignSession(shares[i], signSID, msg, nil, guards[i])
		if err != nil {
			log.Fatal(err)
		}
		signSess[i] = s
		defer s.Zeroize() // 放弃或结束会话时务必调用 Zeroize() 释放密钥租约
	}

	// 3. 按批串行重试直到 Finalize 返回 retry == false。
	var sig []byte
	for {
		var r1, r2, r3 [3]mldsa.RoundMessage
		for i := 0; i < 3; i++ {
			r1[i], _ = signSess[i].StartBatch()
		}
		for i := 0; i < 3; i++ {
			r2[i], _ = signSess[i].AdvanceRound2([2]mldsa.RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
		}
		for i := 0; i < 3; i++ {
			r3[i], _ = signSess[i].AdvanceRound3([2]mldsa.RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
		}
		var retry bool
		for i := 0; i < 3; i++ {
			s, r, err := signSess[i].Finalize([2]mldsa.RoundMessage{r3[(i+1)%3], r3[(i+2)%3]})
			if err != nil {
				log.Fatal(err)
			}
			sig, retry = s, r
		}
		if !retry {
			break
		}
	}

	// 4. 使用未修改的官方 cloudflare/circl 验签。
	var pk mldsa65.PublicKey
	_ = pk.UnmarshalBinary(shares[0].PublicKeyBytes())
	if !mldsa65.Verify(&pk, msg, nil, sig) || !bytes.Equal(shares[0].PublicKeyBytes(), shares[1].PublicKeyBytes()) {
		log.Fatal("verification failed")
	}
}
```

---

## 实测基准性能（内存三方总开销）

在 `go1.25.0 windows/amd64`（`Intel(R) Core(TM) i5-14600KF`）通过 `go test '-run=NONE' '-bench=.' '-benchmem' '-benchtime=1s' .` 实测。
每项均在单进程内顺序执行**全部三方的完整状态流转**，`wire_bytes/op` 统计三方在全部阶段/重试批次发出的 `RoundMessage.Payload` 总字节数：

| Benchmark | 单次平均耗时 | 平均批次数 | 三方发出总 Wire 字节 | 内存分配 / op |
| :--- | :---: | :---: | :---: | :---: |
| `BenchmarkDKG_Default` | `0.79 ms` | — | `19,584 B`（~19.1 KiB） | `516,102 B` / 135 allocs |
| `BenchmarkDKG_ExportCompat` | `0.76 ms` | — | `19,584 B`（~19.1 KiB） | `515,884 B` / 135 allocs |
| `BenchmarkDKG_MLDSA44` | `0.54 ms` | — | `13,440 B`（~13.1 KiB） | `339,224 B` / 129 allocs |
| `BenchmarkDerive_Default` | `0.79 ms` | — | `18,912 B`（~18.5 KiB） | `514,284 B` / 126 allocs |
| `BenchmarkDerive_MLDSA44` | `0.54 ms` | — | `12,768 B`（~12.5 KiB） | `337,497 B` / 120 allocs |
| `BenchmarkSignPure_Default` | `180.6 ms` | `5.00` | `2,361,427 B`（~2.25 MiB） | `44.65 MB` / 6,032 allocs |
| `BenchmarkSignPure_ExportCompat` | `49.7 ms` | `2.08` | `721,525 B`（~705 KiB） | `12.45 MB` / 1,802 allocs |
| `BenchmarkSignPure_MLDSA44` | `145.8 ms` | `2.80` | `1,740,478 B`（~1.66 MiB） | `34.88 MB` / 6,603 allocs |
| `BenchmarkKeyShareMarshalUnmarshal` | `0.18 ms` | — | — | `181,953 B` / 37 allocs |
| `BenchmarkKeyShareMarshalUnmarshal_MLDSA44` | `0.11 ms` | — | — | `118,673 B` / 35 allocs |

---

## 开发路线图（Roadmap）

- [x] **Phase 1 — 协议规格与安全 Review**
  - 完成 [PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md) / [PROTOCOL_SPEC.zh-CN.md](docs/PROTOCOL_SPEC.zh-CN.md)（`v0.4` -> `v0.5-proto-ready`）。
  - 完成多轮密码学与对抗审查，收敛承诺绑定、Parseval 谱界、`R2-02` 直接整数释放、`R3-01` 上下文校验、`R3-02` 全槽回退、`z1_inf`/未中心化余弦 `z2_corr` 遥测、`SessionGuard` 屏障以及 `ML-DSA-44` 参数/蒙特卡洛验算。
- [x] **Phase 2 — 核心密码库与交叉验证（`ML-DSA-44` + `ML-DSA-65`）**
  - 实现多档位 `internal/ring`、`internal/fips204`、DKG、硬化路径派生、`KeyShare` 持久化（AEAD 契约）、私钥导入导出与三轮签名状态机，完整覆盖 `MLDSA44`、`MLDSA65Default` 与 `MLDSA65ExportCompat`。
  - 历史验证覆盖原生 `github.com/cloudflare/circl v1.6.5`（`mldsa44` & `mldsa65`）逐字节双向闭环、`v0.4.4 -> v0.5` 线协议／持久化向后兼容、Linux/WSL `go test -race` 及三方 Benchmark。`27d0057` 源码清点为 **3 个包 32 个顶层测试**；本轮送审准备文档未重跑这些测试（见[审计范围](docs/AUDIT_SCOPE.zh-CN.md)）。
- [ ] **Phase 3 — 节点与 SDK 集成**
  - 接入 `mpc-node-api`（SQLite ACID `SessionGuard` 含租约 TTL 与 `(keyContext, pathBytes, sessionID, batch)` 唯一约束、AEAD 认证加密 `MarshalBinary`/`UnmarshalKeyShare` KeyStore、mTLS peer 传输与 DoS 告警隔离）与 `go-mpc-sdk` 联调（同步适配 `v0.5` 切片签名）。
- [ ] **Phase 4 — 上线前形式化加固与标准演进**
  - 闭合 §9 待办项（`V-01` 常量时间/定点数采样证明、完整 transcript 归约、ML-DSA-44/65 的 `lattice-estimator` hybrid/dual 估值），评估开放 `ML-DSA-87` 及通用 $t$-of-$n$ 门限，跟进 NIST IR 8214C（MPTS）。

---

## 送审前准备

当前前提与开放证据要求见[威胁模型](docs/THREAT_MODEL.zh-CN.md)和[审计范围](docs/AUDIT_SCOPE.zh-CN.md)。这些材料区分现有行为与计划加固，不构成生产安全认证。

```sh
# 默认生产构建测试 vs. 带标签模式 B 与 circl 交叉验证测试：
go test -count=1 ./...
go test -tags mldsa_testing -count=1 ./...

# 有界原生 fuzz 冒烟检查：
go test -run='^$' -fuzz='^FuzzUnmarshalKeyShare$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzUnmarshalExtendedRecoveryKey$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzDecodeRound3Payload$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzDKGAndDeriveStateMachine$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzSignStateMachine$' -fuzztime=5s -parallel=1 .
```

## 参考资料

- **NIST FIPS 204**: *Module-Lattice-Based Digital Signature Standard (ML-DSA)*
- **Mithril (ePrint 2026/013)**: *Efficient Threshold ML-DSA* (Sofía Celi, Rafaël del Pino, Thomas Espitau, Guilhem Niot, Thomas Prest)
- **Threshold Signatures Reloaded (ePrint 2025/1166)**: *ML-DSA and Enhanced Raccoon with Identifiable Aborts*
- **NIST IR 8214C**: *NIST First Call for Multi-Party Threshold Schemes (MPTS)*
- **Cloudflare CIRCL**: [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)
