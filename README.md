# threshold-mldsa

**English** | [简体中文](README.zh-CN.md)

An experimental Go cryptography library for post-quantum **Threshold ML-DSA (NIST FIPS 204)** signatures (planned module path `github.com/C18519898242/threshold-mldsa`).

Designed as a **pure, I/O-free state machine** with no networking or storage coupling, it can be embedded and audited as a standalone Go library and is built to integrate with [`mpc-node-api`](https://github.com/C18519898242/mpc-node-api) and [`go-mpc-sdk`](https://github.com/C18519898242/go-mpc-sdk).

---

> [!WARNING]
> **Experimental Notice**
>
> This repository is in an **early experimental and protocol-validation stage**. It has **not undergone an independent third-party cryptographic security audit** and **must not be used in production**.
> Lattice-based MPC is highly sensitive to rejection-sampling distributions, commitment mask leakage, and single-use nonce state enforcement. Use only for research, cross-verification, and architecture prototyping.

---

## Goals & Design Scope

- **3-of-3 Threshold ML-DSA First**: Uses pure additive secret sharing (avoiding Lagrange coefficient blow-up) for a clean, controllable state machine. Output signatures are **bit-for-bit compatible with standard FIPS 204 verifiers** (verifiable directly by unmodified `github.com/cloudflare/circl/sign/mldsa`).
- **Parameterized Support for ML-DSA-44 / ML-DSA-65 / ML-DSA-87**: All ring arithmetic and protocol flows are parameterized across the three FIPS 204 security levels. **ML-DSA-65** ($\eta = 4$) is the primary target because summed 3-of-3 DKG short-vector shares naturally stay within the standard $\eta$ bound, allowing direct export to standard expanded private keys.
- **Standard Private Key Export & Import**: Supports aggregating the three shares into a standard FIPS 204 expanded private key (as well as Trusted Dealer splitting / external standard private key import) for two-way cross-verification against upstream `cloudflare/circl` and offline disaster recovery.
- **Distributed Hardened Derivation (`chainPath`) & Mnemonic Seed Backup**: Each party can deterministically derive child shares from its own mnemonic/root seed along a path so one root backup restores all historical addresses. *(Due to lattice short-vector norm bounds, ML-DSA does not support non-hardened BIP32 `xpub` offline derivation; querying a new `chainPath` public key for the first time requires a lightweight 3-party aggregation.)*
- **Pure I/O-Free State Machine**: Zero network or database dependencies—only protocol round messages and explicit state transitions, making independent security review, unit/benchmark testing, and future standard upgrades straightforward.

---

## Supported Parameter Sets

| Parameter Set | Matrix $(k, \ell)$ | NIST Security Level | $\eta$ | Public Key | Expanded Private Key | Signature | 3-of-3 DKG & Standard Key Export Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **ML-DSA-44** | $4 \times 4$ | Level 2 (≈128-bit) | 2 | 1,312 B | 2,560 B | 2,420 B | Standard sign/verify; full key export supported in Dealer/import mode |
| **ML-DSA-65** | $6 \times 5$ | Level 3 (≈192-bit) | 4 | 1,952 B | 4,032 B | 3,309 B | **Primary target**: native dealerless 3-of-3 DKG + standard private key export |
| **ML-DSA-87** | $8 \times 7$ | Level 5 (≈256-bit) | 2 | 2,592 B | 4,896 B | 4,627 B | Standard sign/verify; full key export supported in Dealer/import mode |

---

## Planned Repository Layout

> The repository is currently at initialization stage; modules below will be implemented progressively according to the roadmap:

```text
threshold-mldsa/
├── internal/ring/      # Minimal ML-DSA ring arithmetic (NTT, Poly, Decompose, Hint, Pack/Unpack)
├── keygen/             # 3-of-3 DKG, Trusted Dealer splitting, standard private key export/import
├── derive/             # Distributed hardened path derivation (chainPath -> child shares & pubkey aggregation)
├── sign/               # 3-of-3 multi-round signing state machine (parallel attempts, local rejection sampling)
├── README.md           # English README
└── README.zh-CN.md     # Chinese README
```

---

## Roadmap

- [ ] **Phase 1 — Protocol Specification & Security Review**
  - Author the 3-of-3 protocol specification covering security model, parameter tables, round message schemas, and rejection-sampling bounds.
  - Complete cross-review focusing on algebraic leakage resistance of commitments, multi-round distribution safety, and single-use nonce state enforcement under concurrent retries.
- [ ] **Phase 2 — Core Crypto Library & Cross-Verification**
  - Implement `internal/ring`, `keygen`, `derive`, and `sign` as a pure state-machine library.
  - Build in-memory 3-party tests with two-way cross-verification (signing and exported private keys) against unmodified `github.com/cloudflare/circl/sign/mldsa`, plus latency and bandwidth benchmarks.
- [ ] **Phase 3 — Node & SDK Integration**
  - Integrate with `mpc-node-api` (mTLS peer transport and encrypted KeyStore) and `go-mpc-sdk` for end-to-end 3-node testing.
- [ ] **Phase 4 — Standardization Tracking & Generalization**
  - Track NIST Multi-Party Threshold Schemes (NIST IR 8214C / MPTS) and *Mithril* developments, and evaluate generalizing to arbitrary $t$-of-$n$ thresholds.

---

## References

- **NIST FIPS 204**: *Module-Lattice-Based Digital Signature Standard (ML-DSA)*
- **Mithril (ePrint 2026/013)**: *Efficient Threshold ML-DSA* (Sofía Celi, Rafaël del Pino, Thomas Espitau, Guilhem Niot, Thomas Prest)
- **Threshold Signatures Reloaded (ePrint 2025/1166)**: *ML-DSA and Enhanced Raccoon with Identifiable Aborts*
- **NIST IR 8214C**: *NIST First Call for Multi-Party Threshold Schemes (MPTS)*
- **Cloudflare CIRCL**: [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)
