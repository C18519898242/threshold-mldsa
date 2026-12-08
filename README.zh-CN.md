# threshold-mldsa

[English](README.md) | **简体中文**

Go 语言的后量子门限签名（**Threshold ML-DSA / NIST FIPS 204**）实验性密码库（计划模块路径 `github.com/C18519898242/threshold-mldsa`）。

本项目采用**纯无 I/O 状态机**设计，不耦合网络传输或持久化存储，既可作为独立的 Go 密码学库被其他项目引用与审计，也面向 [`mpc-node-api`](https://github.com/C18519898242/mpc-node-api) 与 [`go-mpc-sdk`](https://github.com/C18519898242/go-mpc-sdk) 的多方计算（MPC）节点集成。

---

> [!WARNING]
> **安全声明（Experimental Notice）**
>
> 本项目目前处于**早期实验与协议验证阶段**，**尚未经过独立第三方密码学安全审计，请勿直接用于生产环境**。
> 格密码多方计算对拒绝采样分布、承诺掩码防泄露以及单次随机数（Nonce）状态防复用高度敏感，当前版本仅用于协议研究、交叉验证与架构预研。

---

## 核心目标与设计定位

- **优先落地 3-of-3（3 签 3）门限 ML-DSA**：基于纯加法秘密共享（无拉格朗日系数膨胀），协议状态机清晰可控，产出的签名**与标准 FIPS 204 验证器逐比特兼容**（可直接使用未修改的官方 `github.com/cloudflare/circl/sign/mldsa` 进行验签）。
- **参数化支持 ML-DSA-44 / ML-DSA-65 / ML-DSA-87**：底层环算子与协议流程全参数化；其中 **ML-DSA-65**（$\eta = 4$）作为首选主验证档位，在无 Trusted Dealer 的 3-of-3 分布式建钥（DKG）下，三方短向量分片之和天然落入标准 $\eta$ 边界内，可直接导出标准展开私钥。
- **完整标准私钥导出与导入**：支持将三方分片聚合还原为标准 FIPS 204 展开私钥格式（以及支持 Trusted Dealer 拆片 / 外部标准私钥导入），方便使用原生 `cloudflare/circl` 进行双向交叉验证与离线灾难恢复。
- **分布式硬化路径派生（`chainPath`）与助记词根种子备份**：支持各节点基于独立助记词 / 根种子按路径确定性派生子分片，实现“一份根备份恢复全量历史子地址”（注：受格密码短向量范数约束，ML-DSA 不支持椭圆曲线 BIP32 非硬化 `xpub` 离线派生，首次查询新 `chainPath` 公钥需三方轻量聚合一次）。
- **纯无 I/O 状态机架构**：核心库零网络、零数据库依赖，只输入/输出协议轮次消息与状态对象，便于独立密码审查、单元测试压测及后续按标准演进平滑替换。

---

## 支持的参数集对照

| 参数集 | 矩阵维度 $(k, \ell)$ | NIST 安全等级 | $\eta$ | 公钥大小 | 展开私钥大小 | 签名大小 | 3-of-3 DKG + 导出标准私钥说明 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **ML-DSA-44** | $4 \times 4$ | Level 2 (≈128-bit) | 2 | 1,312 B | 2,560 B | 2,420 B | 支持标准签名/验签；Dealer/导入模式支持完整私钥导出 |
| **ML-DSA-65** | $6 \times 5$ | Level 3 (≈192-bit) | 4 | 1,952 B | 4,032 B | 3,309 B | **首选主档位**：天然支持无 Dealer 3-of-3 DKG 与标准私钥导出 |
| **ML-DSA-87** | $8 \times 7$ | Level 5 (≈256-bit) | 2 | 2,592 B | 4,896 B | 4,627 B | 支持标准签名/验签；Dealer/导入模式支持完整私钥导出 |

---

## 规划目录结构

> 当前仓库处于初始化阶段，以下模块将按路线图逐步落地：

```text
threshold-mldsa/
├── internal/ring/      # 最小 ML-DSA 环算子（NTT、Poly、Decompose、Hint、Pack/Unpack）
├── keygen/             # 3-of-3 DKG、Trusted Dealer 拆片、完整标准私钥导出与导入
├── derive/             # 分布式硬化路径派生（chainPath -> 子分片与子公钥聚合）
├── sign/               # 3-of-3 多轮签名状态机（并发尝试、局部拒绝采样、标准签名输出）
├── README.md           # English README
└── README.zh-CN.md     # 中文 README
```

---

## 开发路线图（Roadmap）

- [ ] **Phase 1 — 协议规格与安全 Review**
  - 编写 3-of-3 协议规格书（Spec），明确安全模型、参数表、轮次消息格式与拒绝采样边界；
  - 完成交叉审查（重点校验承诺防代数泄露、多轮分布安全性与并发重试 Nonce 单次消费保证）。
- [ ] **Phase 2 — 核心密码库与交叉验证**
  - 实现 `internal/ring`、`keygen`、`derive`、`sign` 纯状态机核心；
  - 完成内存三节点全流程测试，并使用原生 `github.com/cloudflare/circl/sign/mldsa` 对签名与导出私钥进行双向交叉验证及耗时/通信量基准测试。
- [ ] **Phase 3 — 节点与 SDK 集成**
  - 接入 `mpc-node-api` 的 peer mTLS 通信层与加密 KeyStore，扩展 `go-mpc-sdk` 客户端接口并完成真实三节点联调。
- [ ] **Phase 4 — 标准化跟进与扩展**
  - 持续跟踪 NIST 多方门限密码标准化（NIST IR 8214C / MPTS）与 *Mithril* 等学术进展，评估向通用 $t$-of-$n$ 门限方案演进。

---

## 参考资料

- **NIST FIPS 204**: *Module-Lattice-Based Digital Signature Standard (ML-DSA)*
- **Mithril (ePrint 2026/013)**: *Efficient Threshold ML-DSA* (Sofía Celi, Rafaël del Pino, Thomas Espitau, Guilhem Niot, Thomas Prest)
- **Threshold Signatures Reloaded (ePrint 2025/1166)**: *ML-DSA and Enhanced Raccoon with Identifiable Aborts*
- **NIST IR 8214C**: *NIST First Call for Multi-Party Threshold Schemes (MPTS)*
- **Cloudflare CIRCL**: [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)
