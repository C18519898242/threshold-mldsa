# Threshold ML-DSA (3-of-3) Protocol Specification

**English** | [简体中文](PROTOCOL_SPEC.zh-CN.md)

- **Document Status**: `v0.5-proto-ready` (extending the `v0.4.4-proto-ready` protocol specification to enable **ML-DSA-44** (`profileID = 3`) for Solana `PQ Key Registry` and Tron `TIP-899` compatibility alongside existing **ML-DSA-65** profiles, while keeping `ML-DSA-87` disabled; NOT approved for production—open pre-production obligations remain tracked in §9)
- **Target Module**: `github.com/C18519898242/threshold-mldsa` (Standalone, pure I/O-free Go state-machine library) · [Go API v0.6.0 migration](../CHANGELOG.md), wire v4 unchanged.
- **Integration Target**: Planned for `mpc-node-api` and `go-mpc-sdk`, with unmodified `github.com/cloudflare/circl/sign/mldsa` (`mldsa44` & `mldsa65`) as the reference verification oracle

---

## Changelog (`v0.4.2-proto-ready` -> `v0.5-proto-ready`)

| Review ID | Severity | Resolution Summary | Target Section |
| :--- | :---: | :--- | :--- |
| **`OP8-P2-1..6`** | P2 (`v0.5` Opus Code Review) | Promoted host at-rest `KeyShare` persistence in §4.3 to **mandatory authenticated encryption (AEAD, e.g., AES-256-GCM / ChaCha20-Poly1305)** clarifying that `UnmarshalKeyShare`'s algebraic checks do not cover peer `PartyPublicT` low 13 bits, derived-child `Profile`/`WalletInstanceID`/`ChainCode`/`ShareCtr`, or `prfKeyShare` without `rootSeed` (`OP8-P2-1`/`OP8-P2-2`), and enforced `ShareCtr == 0` for `KeyOriginModeBImport`; enforced full `KeyShare` metadata/suite/dimension/bound validation in `NewDeriveSession` and signing constructors (`OP8-P2-3`); zeroized remaining temporary mod-$q$ intermediates (`computePublicT`, `combineAndVerifySharesInto`) and `prfK` copy in `CombineExportExtendedKey` (`OP8-P2-4`); added fail-closed `Scheme.valid()`, explicit `W1Bits`, and immutable value-returning `fips204.MLDSA44()`/`MLDSA65()` accessors (`OP8-P2-5`/`OP8-P2-6`). | §4.3, `fips204`, `dkg`, `derive`, `sign`, `keyshare` |
| **`OP7-P2-1..4`** | P2 (`v0.5` Opus Review) | Unified ML-DSA-44 honest `p_fail_model(32)` to `~2.89e-5` (at `p_slot ≈ 0.0102`) across §3.3, §7.4, and §9 (`OP7-P2-1`); specified overflow-safe `uncenteredCosine` arithmetic (`int64` accumulation of `dot`/`normA2`/`normB2`, convert to `float64` BEFORE multiplying/square-rooting so `normA2*normB2` cannot overflow `int64`, return `0` if either norm is `0`) plus a `Z2L2Cap`-saturated boundary unit test (`OP7-P2-2`); corrected §7.4 centered Pearson constant-bias telemetry behavior to `mean ≈ 0, std ≈ 0.044 (< 0.3)` (`OP7-P2-3`); explicitly flagged §8 Go API signature changes (`PK`, `CombineExportStandardPrivateKey`, `SplitFromSeed`, `SplitStandardPrivateKey`) as **API Breaking** while preserving 100% `ML-DSA-65` wire & `MLDSAKS1` v1 persistence compatibility (`OP7-P2-4`). | §1, §7.4, §8 |
| **`44-P2-01..04`** | P2 (`v0.5` Review) | Disclosed centered Pearson blind spot to shared constant `z2` bias, upgraded `"z2_corr"` telemetry to non-aborting **uncentered cosine similarity** (`> 0.3`, isotropic std `1/sqrt(d2)`, false-positive `<= 2^-74.1`/slot on ML-DSA-44 and `<= 2^-109.3`/slot on ML-DSA-65), added the `8094`-constant-bias regression fixture, and clarified that neither `"z1_inf"` nor `"z2_corr"` excludes all hint-inflation DoS and telemetry never triggers `IdentifiableAbort` or tightens honest rejection (`44-P2-01`); parameterized §3.3 Parseval spectral proof from hardcoded `tau = 49` to `tau(profile)`, tagged `R2-01` as ML-DSA-65, and added ML-DSA-44 regression vector `s1[0]=2`, `c=1+X+...+X^38`, `nu=2` (`44-P2-02`); scoped ML-DSA-44 `beta_BKZ ≈ 424` strictly to the unconditioned simplified primal-uSVP/GSA model without unconditional security-equivalence claims (`44-P2-03`); froze exact `phi_min` / outward-rounded `phi` and `epsilon` formulas across all 3 profiles (`MLDSA44`: `phi = 3.029`, `log2(eps) <= -175.8`; `MLDSA65Default`: `phi = 3.547`, `log2(eps) <= -173.5`, Rényi `<= 2^-135.0`, A.1 `<= 2^-131.7`; `MLDSA65ExportCompat`: `phi = 3.527`, `log2(eps) <= -175.5`, Rényi `<= 2^-137.6`, A.1 `<= 2^-135.2`) (`44-P2-04`), plus unified `KiB` wire sizes, fixed §2.3 ML-DSA-65 Mode B prose arithmetic (`11.1%` / `2.12 bit/coeff`), and added §7.2 `f = gamma2 + 1` expected failure counts (`44` vs `16`). | §1–§8 |
| **`ML-DSA-44` Spec (`v0.5`)** | Feature + **API Breaking** (`v0.5`) | Added verified **`MLDSA44`** profile (`profileID = 3`, `eta_share = 2`, `B_max = 580`, `nu = 2`, `r = 305,000`, `r' = 305,192`, `K = 32`, `MaxBatches = 32`, `L = 2^40`): matches standard ML-DSA-44 under the unconditioned simplified primal-uSVP/GSA 2-party collusion estimate ($\beta_{\text{BKZ}} \approx 424$, no unconditional overall-security claim; §9 remains open), `p_fail_model(32) ≈ 2.89e-5`, local Rényi $\le 2^{-136.6}\text{ bits}$, golden `ParameterHash`/`SuiteID`, `gamma2 = 95,232` `MakeHint` vectors & exhaustive check, `z2_corr` / aligned-`z2` DoS metrics, and Mode B `I(s; s^(1))` disclosure; generalized wire sizes (`PackModQ = 4*k*n` B, R2/R3 frames, `MLDSAKS1` / `MLDSAXK1` persistence). **Go API Breaking Changes (`OP7-P2-4`)**: §8 Go signatures change `KeyShare.PublicKeyBytes() []byte` / `PK []byte`, `CombineExportStandardPrivateKey -> ([]byte, error)` (was `[4032]byte`), and `SplitFromSeed(profile, ...)` / `SplitStandardPrivateKey(profile, ...)` (downstream callers such as `go-mpc-sdk`/`mpc-node-api` require adaptation and appropriate module versioning), while existing `ML-DSA-65` wire frames & `MLDSAKS1` v1 persistence encodings remain 100% backward compatible. | §1–§9 |
| **`d0ce39f` P1/P2** | P1 + P2 (`v0.4.4`) | Disclosed Mode B single-party leakage (`0.352 bit/coeff`, ~992 bits on ML-DSA-65) and forbade real-asset migration (`P1-1`); added versioned `KeyShare` binary persistence with strict algebraic/metadata load checks (`P1-2`); added Mode B import `t0`/`tr` verification + 3-way XOR-split `K` preservation for byte-for-byte export parity (`P1-3`); documented lease-TTL / abandoned-`Zeroize()` and `ConsumeBatch` deduplication contracts (`P2-A/B`), Round 3 non-echo host divergence (`P2-H`), `PackModQ` & full DKG/Derive/Sign wire layouts (`P2-F`), segregated `Phase` numbers (`11..12`, `21..24`, `31..33`), and `ErrSessionTerminated` (`P2-I`). | §2.1–§2.4, §4–§8 |
| **OP3-W1** | Note (`v0.4.3`) | Clarified that `"near-100% ErrMaxBatchesExhausted"` applies specifically to `z1` spike attacks; 2 colluding parties aligning `z2` signs within the `400,000` component-$L_2$ cap substantially degrade slot acceptance (e.g., from ~61% to ~10–20% per slot) rather than guaranteeing ~100% failure. | §2.1, §7.4 |
| **OP3-W2 + Telemetry** | Note (`v0.4.3`) | Clarified that `z1_inf` `SuspectEvidence` triggers ONLY on `z1` infinity-norm rejections (hint inflation alone produces zero `z1_inf` events); added lightweight non-aborting **`z2` peer correlation telemetry** (`Reason: "z2_corr"`): honest receivers originally computed Pearson correlation between the two remote peers' `z2` vectors (upgraded to **uncentered cosine similarity** in `v0.5` per `44-P2-01`) and emit a `SuspectEvidence` event whenever `corr > 0.3`. | §2.1, §7.4, §8, §9 |
| **Host Guard API** | Design (`v0.4.3`) | Added required pure-Go `SessionGuard` interface (`AcquireKeyLease`, `ReleaseKeyLease`, `ReserveSession`, `ConsumeBatch`, returning `ErrMissingGuard` when `nil`) with an in-memory `NewInMemoryGuard()` implementation for unit tests/demos so hosts (e.g., `mpc-node-api` ACID transactions) enforce §2.2 sequential leases, non-rollbackable quota, and `Consumed` boundaries without adding I/O coupling. | §2.2, §8 |

*(Prior `v0.4.1 -> v0.4.2` (`OP2-P1-A`, `OP2-P2-4`), `v0.4 -> v0.4.1` (`OP-P1-B`, `OP-P2-1..3`), and `v0.3 -> v0.4` (`R3-01`, `R3-02`, frozen `v0.4` P2 contracts) fixes remain preserved below.)*

---

## 1. Scope & Goals

This specification defines a post-quantum **3-of-3** threshold signature protocol aligned with **NIST FIPS 204 (ML-DSA)**, specializing the **Mithril (IACR ePrint 2026/013, *Efficient Threshold ML-DSA*)** construction to pure 3-of-3 additive secret sharing with unbalanced hyperball local rejection sampling.

### Core Design Goals

1. **Pure 3-of-3 Additive Secret Sharing**: Every signature requires all three parties $P_1, P_2, P_3$. No Lagrange interpolation or Replicated Secret Sharing (RSS) subset mapping is needed, eliminating coefficient blow-up.
2. **100% Standard FIPS 204 Verifier Compatibility**: Output signatures are **bit-for-bit compatible** with single-party ML-DSA signatures and pass unmodified `github.com/cloudflare/circl/sign/mldsa` verification.
3. **Scoped Parameter Support (`v0.5`)**: Enables **`ML-DSA-44`** (`MLDSA44` with $\eta_{\text{share}} = 2$, targeting Solana `PQ Key Registry` & Tron `TIP-899`) and **`ML-DSA-65`** under two profiles (`ML-DSA-65-Default` primary with $\eta_{\text{share}} = 2$, and opt-in `ML-DSA-65-ExportCompat` with $\eta_{\text{share}} = 1$). **`ML-DSA-87`** remains **`UNSUPPORTED` in `v0.5`** (`ErrUnsupportedParameterSet`) until dedicated spectral bounds, Rényi budgets, and full `lattice-estimator` analyses are completed.
4. **Standard Private Key Export & Two-Way `circl` Cross-Verification**: Supported natively in `ML-DSA-65-ExportCompat` ($\eta_{\text{share}} = 1$, 4032 B) and Mode B (Trusted Dealer / Import for `ML-DSA-44` 2560 B and `ML-DSA-65` 4032 B), while `MLDSA44` and `ML-DSA-65-Default` ($\eta_{\text{share}} = 2$, $s \in [-6, 6]$) export an extended-format recovery key (`MLDSAXK1`) and verify 100% standard output signatures via unmodified `circl` (`mldsa44` / `mldsa65`).
5. **Distributed Hardened Path Derivation (`chainPath`) & Per-Party Mnemonic Backup**: Supports deterministic per-party path derivation bound to immutable key-instance context so one root backup + public context restores all historical child addresses.
6. **Pure I/O-Free State Machine**: Zero HTTP, TLS, database, or filesystem coupling—only in-memory protocol round frames and explicit state transitions.

---

## 2. Security Model, Matrix & Trust Boundaries

### 2.1 Explicit Security Matrix (`Go API v0.6.0`)

| Phase / Aspect | Security Model in `v0.5` | Explicit Scope & Caveats |
| :--- | :--- | :--- |
| **DKG (`Mode A`)** | **Semi-honest / trusted norm compliance** with Commit-Reveal + Echo rogue-key protection | Does **NOT** include lattice ZK range proofs for $\|s^{(i)}\|_\infty \le \eta_{\text{share}}$ or spectral compliance, and does **NOT** claim covert detection probability. Malicious DKG defense is deferred beyond `v0.5`. |
| **Signing (`Sign`)** | **Dishonest majority ($t_{\text{corrupt}} \le 2$)** active adversary (given valid `KeyShare` setup) | Combines 64-byte `EchoComHash` agreement-before-Round-3 (prevents false blame on equivocation between honest peers) with algebraic, component-$L_2$, and weighted-$L_2$ **Identifiable Abort** in Round 3. Per-party $\ell_\infty$ bounds (`650,000 / 110,000` for ML-DSA-65; `165,000 / 82,500` for ML-DSA-44) serve strictly as **overflow guards and malformed-response sanity bounds (NOT DoS protection)**; component-$L_2$ concentration bounds (`||z1^(j)||_2 <= 2,280,000`, `||z2^(j)||_2 <= 400,000` for ML-DSA-65; `<= 520,000 / 260,000` for ML-DSA-44) catch full-budget `flat-z2` norm-stuffing attacks (`IdentifiableAbort(j)`). **Round 3 Non-Echo Asymmetry**: Round 3 does not perform an echo-hash round, so a malicious party can send distinct Round 3 responses causing one honest party to finish with a valid signature while another honest party retries (drawing fresh masks without nonce reuse) or hits `IdentifiableAbort`. **Inherent Residual DoS Risk**: because $\gamma_1 - \beta \approx 9.7\sigma_1$ and honest $E[h]$ sits near $\omega$ (`53.3` vs. `55` on ML-DSA-65; `80.8` vs. `80` on ML-DSA-44), compliant responses cannot guarantee DoS attribution: `z1` spike attacks within the $\ell_\infty$ cap cause **near-100% `ErrMaxBatchesExhausted`**; for 2 colluding parties aligning `z2` signs within the component-$L_2$ cap, slot acceptance drops substantially on ML-DSA-65 (e.g., from ~61% to ~10–20% per slot) and collapses hint acceptance on ML-DSA-44 (e.g., with shared constant bias `y2 = 8094*1`, `||y2||_2 = 259,008`, $E[h] \approx 101.7$ and hint acceptance drops from `~49%` to **`~1.15%`**, raising ideal 32-batch failure to **`~3.9%`** since only the single honest party performs $1/M$ local rejection) without triggering `IdentifiableAbort`. Defense relies on `SuspectEvidence` telemetry (`"z1_inf"` and `"z2_corr"`) and concrete host failure-rate alerting/quarantine (§7.4, §9). Crucially, absence of both `"z1_inf"` and `"z2_corr"` still does NOT rule out all hint-inflation DoS (centered Pearson misses shared constant bias—addressed in `v0.5` via uncentered cosine—while orthogonal-support `z2` inflation remains unflagged), telemetry anomalies MUST NOT automatically trigger `IdentifiableAbort` or tighten honest rejection, and host failure-rate alerting/quarantine remains mandatory. Host-signed Round 1 frames provide Round 1 provenance/equivocation evidence only; if third-party arbitration verifiability of `(w^(j), z^(j))` is required, hosts MUST sign **Round 1, Round 2, and Round 3** frames (still NOT a reliable broadcast protocol). |
| **Concurrency** | **Strict per-key sequential signing** | Each party holds one exclusive finite lease per `(keyContext, pathBytes)`, even for the same `sessionID`. Hosts must serialize original-generation checks and prevent rollback. |
| **Query budget** | **Per-key session cap $Q_{\text{sign}} \le 2^{30}$** | Reserve the session and consume the batch before assembling Round 2, including openings followed by abort or rejection. With a durable ledger the number of distinct opened slots satisfies $L \le K \cdot \text{MaxBatches}\cdot Q_{\text{sign}}$. Account for commitment-only attempts separately. |
| **Side-Channel / Timing** | **Non-constant-time floating-point sampling caveat** | `float64` Box-Muller / division sampling in `v0.5` is **NOT constant-time**; fixed-point / constant-time hardening is required before production. |
| **Static vs Adaptive** | **Static corruption assumed** | General adaptive security reductions are not claimed in `v0.5`. |

### 2.2 State, Quota & Nonce Safety Boundaries

> The library implements G-04/G-05 from the [batch 3 design §§1–2](audit/STAGE1_BATCH3.md). The Go API changes incompatibly. Generations remain local. The v4 domains, frames and legacy key identities are unchanged.

- Each batch follows these local states. The durable consumption precedes `Opened`.
  $$\texttt{Idle} \longrightarrow \texttt{R1Committed} \longrightarrow \texttt{Opened} \longrightarrow \texttt{Responded}$$
- **Atomic Consumption, Quota & Rollback Boundary**:
  1. Snapshot `D = (keyContext, pathBytes)`, `sessionID` and parameters at construction. The root uses `uint32BE(0)`. `StartBatch` checks the cap and first acquires a nonzero increasing token (`ErrCounterOverflow` on overflow). Only contention permits another acquisition attempt. Retry batches check the original lease. Draw fresh entropy each batch and recheck before returning commitments.
  2. `AdvanceRound2` checks ownership, validates both commitment frames and computes the echo. `ReserveSession` idempotently inserts `(D, sessionID)` with its counter increment (`ErrQuotaExhausted` at the cap). `ConsumeBatch` requires that reservation and uniquely commits `(D, sessionID, batch)` (`ErrSlotAlreadyConsumed` on duplicates). Only then assemble salts and `w` and recheck before return. Neither key includes the token.
  3. Every write transaction checks the owner, generation and `now < expiresAt` using storage time, else `ErrLeaseLost`. Set a nonrenewable TTL of at least `MaxBatches × (T1 + T2 + T3) + Δ` for round timeouts and positive slack. Check at Round 3 entry, before secret computation and response return, and before permitting retry. Failed or uncertain authorization or accounting terminates without refunds.
  4. `ReplayRound2(batch)` returns a copy only in the original `Opened` state under the same live lease. Duplicate advances return `ErrSlotAlreadyConsumed`. Hosts must fence outbound admission with the original token, deduplicate identical frames and reject conflicts and live snapshot restores. Share durable rollback-resistant state per party. `NewInMemoryGuard` is a single-process demo with a ten-minute TTL.
  5. Wipe masks, residuals and local responses. Call `Zeroize()` on abandonment. Attempt one bounded conditional release on termination, retaining the generation high-water mark. `CleanupErr()` reports `ErrLeaseReleaseFailed` and its cause separately. Preserve verified signatures and original protocol errors. Never re-sign due to cleanup failure.

### 2.3 Trusted Dealer Splitting & External Key Import Boundary (`Mode B`)
- Splitting a standard FIPS 204 private key $(s_1, s_2) \in [-\eta, \eta]^D$ by drawing each coefficient triple uniformly from $\{(a, b, c) \in [-2, 2]^3 : a + b + c = s\}$ leaks conditional secret information **even to a single party**:
  - **ML-DSA-65** ($\eta = 4$, $D = 2816$, uniform $s \in [-4, 4]$): single-party $I(s; s^{(1)}) = \mathbf{0.352\text{ bit/coeff}}$ ($\approx \mathbf{992\text{ bits}}$ total, $\approx 11.1\%$ of prior entropy $\log_2(9) \approx 3.170\text{ bits}$, e.g., $s = 4 \implies \Pr[s^{(1)} = 2] = 1/2$), and $\approx 1.05\text{ bit/coeff}$ under 2-party collusion ($\approx 2.12\text{ bit/coeff}$ remaining).
  - **ML-DSA-44** ($\eta = 2$, $D = 2048$, uniform $s \in [-2, 2]$): single-party $I(s; s^{(1)}) = \mathbf{0.093\text{ bit/coeff}}$ ($\approx \mathbf{191\text{ bits}}$ total, $\approx 4.0\%$ of prior entropy $\log_2(5) \approx 2.322\text{ bits}$), and $\mathbf{0.471\text{ bit/coeff}}$ ($\approx 965\text{ bits}$, $\approx 1.85\text{ bit/coeff}$ remaining) under 2-party collusion.
  *(Note: These figures come from the simplified per-coefficient independent-uniform model; they are NOT lattice attack-cost subtractions and NOT full upper bounds under spectrally conditioned import distributions.)*
- Therefore, **`Mode B` MUST NOT be used to import or migrate real production asset keys**. In `v0.5`, `Mode B` (`SplitFromSeed` / `SplitStandardPrivateKey`) is strictly scoped to **functional testing and native `circl` cross-verification** under the `//go:build mldsa_testing` build tag; default production builds neither export Mode B splitters nor accept `KeyOriginModeBImport` shares during unmarshal, signing, derivation, or export (real keys MUST be generated via `Mode A` DKG unless a future wide-smudging profile is introduced).

### 2.4 Transport, Commitment Size & Canonical `suiteID` / `signCtx` Framing

> **Version boundary**. Default DKG emits KS1 and signing uses the v4 rules below. Both generations can be loaded and recovered per [versioned encodings §3](audit/STAGE1_BATCH3.md). Only tests exercise the new DKG and v5 frames under an isolated identifier. Until coordinated G-01 activation, the default signing constructors reject KS2 with `ErrSuiteMismatch` without downgrade.

- **Transport**: Assumes authenticated, integrity-protected, replay-resistant peer channels (mTLS 1.3 + certificate identity binding in `mpc-node-api`).
- **Commitment Size**: Every commitment and echo hash uses **`SHAKE256(..., 64)`** (64 bytes / 512 bits).
- **Segregated `RoundMessage.Phase` Values**:
  - Path Derivation (`DeriveSession`): `11` (`CommitT`), `12` (`RevealT`);
  - DKG (`DKGSession`): `21` (`CommitSeeds`), `22` (`RevealSeeds`), `23` (`CommitT`), `24` (`RevealT`);
  - Signing (`SignSession`): `31` (`CommitW`), `32` (`RevealW`), `33` (`Respond`) — note that inside the `comWForSlot` hash digest of §7.4 Round 1, the bound round byte remains fixed at `uint8(1)`.
- **Canonical Wire & Context Serialization**:
  - Lengths, counters, batch/slot indices, and path elements use `uint32BE` (`uint32BE(len(walletInstanceID)) || walletInstanceID`); `profileID`, `partyID`, `round`, `phase`, and `msgMode` use `uint8`; all party indices in DKG, Derive, and Sign hashes are encoded as `uint8(i)`; all commitment salts (`salt_seed^(i)`, `salt_T^(i)`, `salt^(i,m)`) are **32 bytes**; wire signed polynomial coefficients in `Round3Msg` use canonical `int32LE`; **`PackModQ(VecK)` encodes $k \cdot n$ canonical integers in $[0, q)$ as `uint32BE` (`4` bytes each: `4096` bytes total for ML-DSA-44 with $k=4$, `6144` bytes total for ML-DSA-65 with $k=6$)**.
  - **Layer Separation & Overflow Guards**: FIPS 204 `MPrime` strictly uses single-byte `uint8(len(ctx))` (with `len(ctx) <= 255`), NEVER general wire `uint32BE` length prefixes. Any `uint32` length or `ctr` overflow MUST return an error (`ErrCounterOverflow`), never truncate or wrap around.
- **Canonical `suiteID` & `parameterHash` Encoding (41-Byte Preimage -> 32-Byte Hash)**:
  $$\text{parameterHash} = \text{SHAKE256}\big(\text{uint8}(\text{profileID}) \parallel \text{uint32BE}(k) \parallel \text{uint32BE}(\ell) \parallel \text{uint32BE}(\eta_{\text{share}}) \parallel \text{uint32BE}(B_{\max}) \parallel \text{uint32BE}(\nu) \parallel \text{uint32BE}(r) \parallel \text{uint32BE}(r') \parallel \text{uint32BE}(K) \parallel \text{uint32BE}(\text{MaxBatches}) \parallel \text{uint32BE}(\log_2 Q_{\text{sign}}),\; 32\big)$$
  $$\text{suiteID} = \text{uint8}(\text{len}(\text{ver})) \parallel \text{"mldsa-tss/v4"} \parallel \text{uint8}(\text{profileID}) \parallel \text{uint8}(\text{len}(\text{samp})) \parallel \text{"drop2-f64-v1"} \parallel \text{parameterHash}$$
  where `"mldsa-tss/v4"` preserves 100% domain backward compatibility for `ML-DSA-65` profiles (`profileID` `1` and `2`), and `profileID = 3` (`MLDSA44`) completes the set. Each row starts with the 32-byte `parameterHash`. The [legacy public vectors](audit/LEGACY_V1_VECTORS.json) give all three complete 59-byte `suiteID` values.
  - `MLDSA65Default` (`profileID = 1`): `572fe8b3ebc13752cd8c07329d3945d7dcc2187544088f5114b77407198a6b54`
  - `MLDSA65ExportCompat` (`profileID = 2`): `021bbaeafdbcd2cbdf997353d71879ae1af10e78132456e4ed0ddb80a067be0e`
  - `MLDSA44` (`profileID = 3`): `b335773f5fe5d6e72b8b56773d3808db5163c7d0470edda9aaf04dfae7fddf7f` (59B `suiteID`: `0c6d6c6473612d7473732f7634030c64726f70322d6636342d7631b335773f5fe5d6e72b8b56773d3808db5163c7d0470edda9aaf04dfae7fddf7f`)
- **Canonical `signCtx` Encoding**:
  $$\text{signCtx} = \text{suiteID} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{pkHash} \parallel \text{orderedPartyIDs} \parallel \text{uint8}(\text{msgMode}) \parallel \mu \parallel \text{sessionID}$$
  where `pkHash = SHAKE256(pk, 64)` and `msgMode` distinguishes pure ML-DSA (`0x00`) vs external-$\mu$ (`0x01`). Every batch/slot commitment additionally binds `uint32BE(batch) || uint32BE(slot) || uint8(round) || uint8(fromParty)`.

---

## 3. Notation, Parameter Profiles & Verified Metrics

### 3.1 Notation & Algebraic Conventions

| Symbol | Meaning |
| :--- | :--- |
| $q$ | ML-DSA prime modulus, $q = 8380417 = 2^{23} - 2^{13} + 1$ |
| $n$ | Polynomial ring degree, $n = 256$ |
| $R, R_q$ | Cyclotomic rings $R = \mathbb{Z}[X]/(X^{256}+1)$ and $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ |
| $d$ | Dropped bits in `Power2Round`, fixed at $d = 13$ in FIPS 204 |
| $D$ | Total integer-coefficient dimension of secret pair $(s_1, s_2)$, $D = n(\ell + k)$ |
| Superscript $(i)$ | **Party index**, $i \in \{1, 2, 3\}$, e.g. $s_1^{(i)}, s_2^{(i)}, T^{(i)}, w^{(i)}, y_1^{(i)}, y_2^{(i)}, z_1^{(i)}, z_2^{(i)}$ |
| Subscripts $1, 2, 0$ | **ML-DSA component notation**, e.g. $s_1 \in R^\ell$, $s_2 \in R^k$, $t = t_1 \cdot 2^d + t_0$, $w = w_1 \cdot 2\gamma_2 + w_0$ |
| Superscript $(i,m)$ | Party $i$'s vector at parallel attempt slot $m \in \{0, \dots, K-1\}$ in the current batch |
| Centered residue | Exact $q$-element symmetric interval $\left[-\frac{q-1}{2}, \frac{q-1}{2}\right] = [-4190208, +4190208]$ |
| $\|\mathbf{v}\|_\infty$ | Infinity norm over exact integers (or centered residue in $[-(q-1)/2, (q-1)/2]$) |
| $\|\mathbf{v}\|_2$ | Euclidean $L_2$ norm, $\sqrt{\sum_j v_j^2}$ |
| $\|(a, b)\|_{\nu, 2}$ | Unbalanced hyperball weighted $L_2$ norm: $\sqrt{\|a\|_2^2 / \nu^2 + \|b\|_2^2}$ |
| $\text{SHAKE256}(x, B)$ | Domain-separated `SHAKE256` outputting exactly **$B$ bytes** |

> **Exact Integer Responses vs. Mod-$q$ Arithmetic**: In `Round3Msg`, partial responses $(z_1^{(i,m)}, z_2^{(i,m)})$ are **exact canonical signed integers** (not reduced mod $q$), encoded deterministically as canonical signed `int32` coefficients (or fixed-width bit-packed signed integers in future optimization). All norms and sums $z_1 = \sum z_1^{(i)}$, $z_2 = \sum z_2^{(i)}$ operate on exact integers; algebraic checks $A z_1^{(j)} + z_2^{(j)} \equiv w^{(j)} + c T^{(j)} \pmod q$ reduce those exact integers modulo $q$.

### 3.2 FIPS 204 Baseline Parameters (Supported vs. Deferred)

| Parameter | ML-DSA-44 (`v0.5` Supported) | ML-DSA-65 (`v0.5` Supported) | ML-DSA-87 (`v0.5` **UNSUPPORTED**) |
| :--- | :---: | :---: | :---: |
| Matrix dimensions $(k, \ell)$ | $(4, 4)$ | $(6, 5)$ | $(8, 7)$ |
| Total dimension $D = 256(\ell+k)$ | $2048$ ($d_1 = 1024, d_2 = 1024$) | $2816$ ($d_1 = 1280, d_2 = 1536$) | $3840$ |
| Standard secret bound $\eta$ | $2$ | $4$ | $2$ |
| Challenge weight $\tau$ | $39$ | $49$ | $60$ |
| $\beta = \tau \cdot \eta$ | $78$ | $196$ | $120$ |
| $\gamma_1$ | $2^{17} = 131072$ | $2^{19} = 524288$ | $2^{19} = 524288$ |
| $\gamma_2$ | $(q-1)/88 = 95232$ | $(q-1)/32 = 261888$ | $(q-1)/32 = 261888$ |
| Challenge seed size $|\tilde{c}|$ | $32\text{ B}$ | $48\text{ B}$ | $64\text{ B}$ |
| `PackW1` bit-width / size | $6\text{ bits/coeff}$ ($768\text{ B}$) | $4\text{ bits/coeff}$ ($768\text{ B}$) | $4\text{ bits/coeff}$ ($1024\text{ B}$) |
| Max hint weight $\omega$ | $80$ | $55$ | $75$ |
| `PublicKeySize` / `ExpandedSKSize` / `SignatureSize` | $1312\text{ B}$ / $2560\text{ B}$ / $2420\text{ B}$ | $1952\text{ B}$ / $4032\text{ B}$ / $3309\text{ B}$ | $2592\text{ B}$ / $4896\text{ B}$ / $4627\text{ B}$ |

> **`v0.5` Policy on `ML-DSA-87`**: Constructing/signing with `ML-DSA-87` MUST return `ErrUnsupportedParameterSet`.

### 3.3 `ML-DSA-44` & `ML-DSA-65` Verified 3-of-3 Parameter Profiles & Spectral Screening (`R2-01`)

> [G-03 estimates and raw outputs](audit/G03_ESTIMATES.md) compare the simplified values below against a pinned i.i.d. model. They separate standard controls, public-share targets and a hypothetical aggregate proxy. The screening argument bounds event probabilities under stated assumptions.

#### Corrected Negacyclic Roots & Parseval Spectral Screening (`R2-01` Fix)
Let the **$2n$-th primitive roots of $-1$** (i.e. all $n=256$ roots of $X^n + 1 = 0$) be:
$$\zeta_j = e^{i\pi(2j+1)/n}, \qquad j = 0, \dots, n-1 \qquad (\zeta_j^n = e^{i\pi(2j+1)} = -1)$$
*(Note: `v0.2` erroneously used $e^{i\pi(2j+1)/(2n)}$, which satisfies $\zeta_j^n = \pm i \neq -1$ and fails to diagonalize negacyclic multiplication.)*

With the unnormalized negacyclic evaluation $p(\zeta_j) = \sum_{u=0}^{n-1} p_u \zeta_j^u$, define per-frequency weighted energy:
$$S_j = \frac{1}{\nu^2} \sum_{a=0}^{\ell-1} |s_{1,a}^{(i)}(\zeta_j)|^2 + \sum_{b=0}^{k-1} |s_{2,b}^{(i)}(\zeta_j)|^2, \qquad B_{\text{spec}}(s^{(i)}) := \sqrt{\tau \cdot \max_{0 \le j < n} S_j}$$
Under exact arithmetic, Parseval's identity in $R = \mathbb{Z}[X]/(X^n + 1)$ guarantees that for **ALL** FIPS 204 challenges $c$ ($\|c\|_2^2 = \tau(\text{profile})$, where $\tau = 39$ for ML-DSA-44 and $\tau = 49$ for ML-DSA-65):
$$\|(c s_1^{(i)}, c s_2^{(i)})\|_{\nu, 2}^2 = \frac{1}{n} \sum_{j=0}^{n-1} |c(\zeta_j)|^2 S_j \le \left(\max_{0 \le j < n} S_j\right) \cdot \frac{1}{n}\sum_{j=0}^{n-1} |c(\zeta_j)|^2 = \tau(\text{profile}) \max_{0 \le j < n} S_j = B_{\text{spec}}(s^{(i)})^2$$

- **Deterministic Finite-Precision Screening & Cross-Build Recovery Contract**:
  - **Conservativeness**: Implementations compute $\widehat{B}_{\text{spec}}(s^{(i)})$ using a single frozen pure-Go IEEE-754 `float64` **length-$2n$ ($512$-point) zero-padded radix-2 Cooley-Tukey FFT evaluated at odd indices $2j+1$** with a precomputed frozen twiddle table and fixed butterfly order, enforcing $\widehat{B}_{\text{spec}}(s^{(i)}) \le B_{\max} - 10^{-3}$.
  - **Recovery Consistency**: Because future compilers/CPUs/FMA flags can alter floating-point rounding right near a boundary, **deterministic recovery MUST NOT rely solely on re-running FFT screening from `ctr = 0`**. Instead, `KeyShare` and backup metadata persist the selected `ctr` (`rootCtr` / per-path `ctr`), allowing recovery to regenerate the exact share at `ctr` and verify $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$ directly (alongside cross-build golden vectors for the frozen FFT).
- **Mandatory Spectral Regression Vectors**:
  - **`ML-DSA-65` (`R2-01`)** ($n=256, \tau=49, s_1=0$): single nonzero $s_2$ polynomial $s(X) = -2 + X^{64} - X^{128} - X^{192}$; challenge $c(X) = \sum_{j=0}^{15} X^j (-1 + X^{128} - X^{192}) + X^{16}$ (weight 49); exact negacyclic integer convolution norm $= \sqrt{599} \approx 24.474477 \le B_{\text{spec}} \approx 24.903531$ (whereas the broken `v0.2` formula gave $23.017165 < 24.474477$).
  - **`ML-DSA-44` (`44-P2-02`)** ($n=256, \tau=39, \nu=2$): constant polynomial $s_{1,0}(X) = 2$ with all remaining $s_1$ and $s_2$ polynomials zero; challenge $c(X) = 1 + X + \dots + X^{38}$ (weight 39); exact weighted negacyclic convolution norm squared $\|(c s_1, c s_2)\|_{\nu, 2}^2 = 39 \cdot 2^2 / 2^2 = 39 = B_{\text{spec}}^2$ (whereas misusing $\tau=49$ inflates $\widehat{B}_{\text{spec}}$ by $\sqrt{49/39} \approx 1.1209$).

#### Profile Comparison & Experimental Budgets ($Q_{\text{sign}} \le 2^{30}$)

| Property / Metric | `ML-DSA-44` (`MLDSA44`, Primary for Solana/Tron) | `ML-DSA-65-Default` (**Primary**) | `ML-DSA-65-ExportCompat` (**Opt-in**) |
| :--- | :--- | :--- | :--- |
| **Share distribution & deterministic screening** | Uniform $[-2, 2]$ ($\eta_{\text{share}} = 2$), $\widehat{B}_{\text{spec}} \le 580 - 10^{-3}$ ($\tau = 39$) | Uniform $[-2, 2]$ ($\eta_{\text{share}} = 2$), $\widehat{B}_{\text{spec}} \le 690 - 10^{-3}$ ($\tau = 49$) | Ternary $\{-1, 0, 1\}$ ($\eta_{\text{share}} = 1$), $\widehat{B}_{\text{spec}} \le 405 - 10^{-3}$ ($\tau = 49$) |
| **Screening rate / one-sided 99% lower limit p / −log₂ p (bits)** *([G-03 §4](audit/G03_ESTIMATES.md), 20,000 MC trials each, per-party estimates)* | 98.765% / 0.985709 / 0.02077 | 97.800% / 0.975466 / 0.03584 | 98.680% / 0.984799 / 0.02210 |
| **Standard single-party reference** *(same simplified primal-uSVP/GSA sanity check; leading $0.292\beta$ heuristic, NOT a direct NIST security-category conversion)* | $\beta_{\text{BKZ}} \approx 424$ (~123.8 bit classical core-SVP, $\eta=2$) | $\beta_{\text{BKZ}} \approx 624$ (~182.2 bit classical core-SVP, $\eta=4$) | $\beta_{\text{BKZ}} \approx 624$ (~182.2 bit classical core-SVP, $\eta=4$) |
| **Single-share, single-target workload reference** *(one remaining target with two colluding parties, also an individual target whenever $T^{(i)}$ is public; simplified unconditioned primal-uSVP/GSA, see G-03 for i.i.d. dual/hybrid results and conditioning limits)* | $\beta_{\text{BKZ}} \approx 424$ (~123.8 bit leading; matches standard ML-DSA-44 under this unconditioned simplified model only — NOT an unconditional overall-security equivalence claim) | $\beta_{\text{BKZ}} \approx 566$ (~165.3 bit leading, **~17 bit below standard ML-DSA-65** / ~179.6 bit w/ $\log_2(8d)$) | $\beta_{\text{BKZ}} \approx 519$ (~151.5 bit leading, **~31 bit below standard ML-DSA-65** / ~165.8 bit w/ $\log_2(8d)$ — **reduced security**) |
| **Single-share T, minimum log₂(rop) of six MATZOV/GSA methods** *([G-03 §3](audit/G03_ESTIMATES.md), no direct conversion from Core-SVP above)* | 148.044 (bdd) | 186.658 (dual_hybrid) | 172.050 (dual_hybrid) |
| **Aggregated-secret reference only if all individual $T^{(i)}$ are hidden** *(same primal-uSVP/GSA sanity check; NOT the public-transcript security claim)* | Sum of 3 uniform $[-2, 2]$ shares (variance $6$): **$\beta_{\text{BKZ}} \approx 466$ (~136.1 bit leading, +12.3 bit above standard ML-DSA-44 in this restricted model only)** | Sum of 3 uniform $[-2, 2]$ shares (variance $6$, close to standard $\eta=4$ variance $6.67$ in this restricted model only) | Sum of 3 ternary shares (variance $2$): **$\beta_{\text{BKZ}} \approx 566$ (~165.3 bit leading, ~17 bit below standard ML-DSA-65 in this restricted model only)** |
| **Unbalancing factor $\nu$** | $2$ | $6$ | $6$ |
| **Continuous rejection radius $r$ / outer sampling radius $r'$** | $r = 305{,}000$ / $r' = 305{,}192$ ($\Delta r = 192$) | $r = 480{,}000$ / $r' = 480{,}195$ ($\Delta r = 195$) | $r = 470{,}000$ / $r' = 470{,}115$ ($\Delta r = 115$) |
| **Parallel slots $K$ / `MaxBatches`** | $K = 32$ / `MaxBatches = 32` | $K = 16$ / `MaxBatches = 32` | $K = 10$ / `MaxBatches = 16` |
| **Round 3 local slot cap $L = \text{MaxBatches} \cdot K \cdot Q_{\text{sign}}$ ($Q_{\text{sign}} = 2^{30}$)** *(Round 2-only openings are outside the cap)* | $L = 1024 \cdot 2^{30} = 2^{40}$ | $L = 512 \cdot 2^{30} = 2^{39}$ | $L = 160 \cdot 2^{30}$ |
| **Ideal expansion $M = (r'/r)^D$ / ideal single-party accept $1/M$** | $M = 3.629$ ($1/M = 0.276$) | $M = 3.139$ ($1/M = 0.319$) | $M = 1.992$ ($1/M = 0.502$) |
| **Spherical-cap $\phi$ & $\log_2(\epsilon)$** *(unified conservative outward rounding)* | $\phi = 3.029$ ($\phi_{\min} \approx 3.0286$), $\log_2(\epsilon) \le -175.8$ | $\phi = 3.547$ ($\phi_{\min} \approx 3.5468$), $\log_2(\epsilon) \le -173.5$ | $\phi = 3.527$ ($\phi_{\min} \approx 3.5267$), $\log_2(\epsilon) \le -175.5$ |
| **Local ideal real-number $z$/ABORT composition bound for up to $L$ Round 3 slots** *(excludes all published $w$, including Round 2-only openings, and `float64` error)* | $L \log_2(1 + \epsilon/(M-1)) \le \mathbf{2^{-136.6}\text{ bits}}$ | $L \log_2(1 + \epsilon/(M-1)) \le \mathbf{2^{-135.0}\text{ bits}}$ | $L \log_2(1 + \epsilon/(M-1)) \le \mathbf{2^{-137.6}\text{ bits}}$ |
| **Theorem A.1 additive smoothing diagnostic** *(heuristic reference from Mithril Appendix A.1; NOT a complete bound)* | $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon} \le \mathbf{2^{-133.0}}$ | $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon} \le \mathbf{2^{-131.7}}$ | $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon} \le \mathbf{2^{-135.2}}$ |
| **Receiver integer norm bound** | $\delta_{\text{round}} = 17.8885$: Weighted $L_2$: $\|(z_1^{(j)}, z_2^{(j)})\|_{\nu, 2} \le 305{,}020$; Component $L_2$: $\|z_1^{(j)}\|_2 \le 520{,}000$ ($\le 2^{-176.0}$/slot), $\|z_2^{(j)}\|_2 \le 260{,}000$ ($\le 2^{-175.9}$/slot); Overflow/sanity $\ell_\infty$: $\|z_1^{(j)}\|_\infty \le 165{,}000$, $\|z_2^{(j)}\|_\infty \le 82{,}500$ (each $\le 2^{-106.23}$/slot); combined honest false-blame $\le 2^{-105.23}$/slot ($\le 2^{-65.23}$/lifetime) | $\delta_{\text{round}} = 19.8214$: Weighted $L_2$: $\|(z_1^{(j)}, z_2^{(j)})\|_{\nu, 2} \le 480{,}020$; Component $L_2$: $\|z_1^{(j)}\|_2 \le 2{,}280{,}000$ ($\le 2^{-128.7}$/slot), $\|z_2^{(j)}\|_2 \le 400{,}000$ ($\le 2^{-103.9}$/slot); Overflow/sanity $\ell_\infty$: $\|z_1^{(j)}\|_\infty \le 650{,}000$, $\|z_2^{(j)}\|_\infty \le 110{,}000$; combined honest false-blame $\le 2^{-99.60}$/slot ($\le 2^{-60.60}$/lifetime) | $\delta_{\text{round}} = 19.8214$: Weighted $L_2$: $\|(z_1^{(j)}, z_2^{(j)})\|_{\nu, 2} \le 470{,}020$; Component $L_2$: $\|z_1^{(j)}\|_2 \le 2{,}280{,}000$ ($\le 2^{-173.1}$/slot), $\|z_2^{(j)}\|_2 \le 400{,}000$ ($\le 2^{-152.4}$/slot); Overflow/sanity $\ell_\infty$: $\|z_1^{(j)}\|_\infty \le 650{,}000$, $\|z_2^{(j)}\|_\infty \le 110{,}000$; combined honest false-blame $\le 2^{-104.42}$/slot ($\le 2^{-67.10}$/lifetime) |
| **Honest-execution model extrapolation** *(ideal sphere + uniform $w, t_0$; NOT valid for malicious aborts)* | $E[h] \approx 80.8$, `p_slot ≈ 0.0102`, `p_batch ≈ 0.279` (~3.59 batches avg), `p_fail_model(32) ≈ 2.89e-5` | $E[h] \approx 53.3$, `p_slot ≈ 0.0200`, `p_batch ≈ 0.277`, `p_fail_model(32) ≈ 3.17e-5` | $E[h] \approx 52.8$, `p_slot ≈ 0.0820`, `p_batch ≈ 0.575`, `p_fail_model(16) ≈ 1.14e-6` |
| **Round 2 / Round 3 `int32` wire size per party per batch** | R2: `132,164 B` (`129.1 KiB`, `4096 B` `PackModQ`/slot); R3 (`8,192 B`/accepted slot): ~`70.6 KiB` avg / `262,180 B` (`256.0 KiB`) max per frame | R2: `98,884 B` (`96.6 KiB`, `6144 B` `PackModQ`/slot); R3 (`11,264 B`/accepted slot): ~`56.1 KiB` avg / `180,244 B` (`176.0 KiB`) max per frame | R2: `61,828 B` (`60.4 KiB`, `6144 B` `PackModQ`/slot); R3 (`11,264 B`/accepted slot): ~`55.2 KiB` avg / `112,654 B` (`110.0 KiB`) max per frame |
| **Standard FIPS 204 Verify compatibility** | **100% compatible** (`circl/sign/mldsa/mldsa44`) | **100% compatible** (`circl/sign/mldsa/mldsa65`) | **100% compatible** (`circl/sign/mldsa/mldsa65`) |
| **Standard `PackLeqEta` private key export** | Extended format `MLDSAXK1` for DKG ($s \in [-6, 6]$); 2560B Mode B for testing only | Extended format `MLDSAXK1` for DKG ($s \in [-6, 6]$); 4032B Mode B for testing only | **Native 4032B FIPS 204 export** ($s \in [-3, 3] \subseteq [-4, 4]$) |

> **Unified Spherical-Cap & Diagnostic Formula (`44-P2-04`)**: For every profile, exact threshold equality corresponds to $\phi_{\min} = \frac{2 r B_{\max}}{r'^2 - r^2 - B_{\max}^2}$. To ensure $r'^2 \ge r^2 + B_{\max}^2 + \frac{2 r B_{\max}}{\phi}$ holds strictly without truncation-direction error, the table freezes $\phi = \lceil 10^3 \phi_{\min} \rceil / 10^3$, computes $\epsilon = \frac{1}{2} I_{1 - 1/\phi^2}\!\left(\frac{D+1}{2}, \frac{1}{2}\right)$ at that conservative $\phi$, and evaluates both $L \log_2(1 + \epsilon/(M-1))$ and $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon}$ from the same $(\phi, \epsilon)$ with conservative outward rounding (toward $0$) to 1 decimal place.
>
> **Profile Design & Security Strength Note (`OP-P1-B` + `ML-DSA-44` + `44-P2-03`)**:
> - For **`ML-DSA-44`**, standard FIPS 204 has $\eta = 2$, so summing 3 ternary shares ($\{-1, 0, 1\}$) yields $[-3, 3] > \eta$, which still cannot be packed into a standard 2560-byte private key while degrading 2-party collusion strength to $\beta_{\text{BKZ}} \approx 387$ (~113.0 bit). Hence **`ML-DSA-44` defines only a single primary profile (`MLDSA44`, $\eta_{\text{share}} = 2$)**. In the unconditioned simplified primal-uSVP/GSA estimate, the residual 2-party-collusion instance yields the same $\beta_{\text{BKZ}} \approx 424$ (~123.8 bit leading core-SVP, NOT a direct NIST security-category conversion) as standard single-party ML-DSA-44; overall security for conditioned shares and full transcripts remains open (§9), so no unconditional zero-degradation claim is made.
> - For **`ML-DSA-65`**, neither 3-of-3 profile equals standard single-party ML-DSA-65 ($\eta=4, \beta_{\text{BKZ}} \approx 624, \sim 182.2\text{ bit}$). For `ML-DSA-65-ExportCompat` ($\eta_{\text{share}}=1$), ~165.3 bit is only an aggregate-secret reference assuming all individual $T^{(i)}$ are hidden; with public `PartyPublicT`, the unconditioned single-share single-target reference is ~151.5 bit (also the remaining target under 2-party collusion). These are simplified attack-workload estimates, not proven security lower bounds. `ML-DSA-65-Default` remains primary and `ExportCompat` is strictly opt-in for testing/migration; Mode B must not migrate real production asset keys (§2.3).

---

## 4. Key Generation Protocols (`KeyGen`)

The following formulas describe v1. V2 DKG substitutes `KeySuiteID`, changes domains to `/v5` and binds root origin byte 1 between suite and wallet in the root context. KS2 retains `MLDSAKS1` with version 2 and inserts the 32-byte suite and 32-byte parameter hash between origin and party. V2 excludes Mode B. V1 records retain their exact bytes.

### 4.1 Mode A: Dealerless 3-of-3 DKG (Explicit 4 Phases)

**Inputs**: `profile` (`MLDSA44`, `MLDSA65Default`, or `MLDSA65ExportCompat`), `walletInstanceID`, ordered `partyIDs = [1, 2, 3]`, `sessionID` (32B), party index $i \in \{1, 2, 3\}$, and optional `rootSeed^{(i)}` (32B).

- **Phase 1 — `CommitSeeds`**
  1. Generate fresh 32B $\rho^{(i)}$, $\text{cc}^{(i)}$, and 32B $\text{salt}_{\text{seed}}^{(i)}$. *(Do NOT sample secret shares yet.)*
  2. Broadcast 64-byte commitment:
     $$\text{com}_{\text{seed}}^{(i)} = \text{SHAKE256}\big(\text{"mldsa-tss/dkg-p1/v4"} \parallel \text{suiteID} \parallel \text{walletInstanceID} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_{\text{seed}}^{(i)} \parallel \rho^{(i)} \parallel \text{cc}^{(i)},\; 64\big)$$
  - *Receive Barrier*: Wait for all 3 `com_seed^{(j)}`.

- **Phase 2 — `RevealSeeds` (+ `EchoSeedComHash`)**
  1. Compute ordered commitment echo:
     $$\text{EchoSeedComHash} = \text{SHAKE256}\big(\text{"mldsa-tss/dkg-echo1/v4"} \parallel \text{suiteID} \parallel \text{walletInstanceID} \parallel \text{sessionID} \parallel \text{com}_{\text{seed}}^{(1)} \parallel \text{com}_{\text{seed}}^{(2)} \parallel \text{com}_{\text{seed}}^{(3)},\; 64\big)$$
  2. Broadcast $(\rho^{(i)}, \text{cc}^{(i)}, \text{salt}_{\text{seed}}^{(i)}, \text{EchoSeedComHash})$.
  - *Receive Barrier*: Wait for all 3 Phase 2 messages before advancing to Phase 3.

- **Phase 3 — `CommitT` (Verify Seeds, Lock `keyContext`, Sample Bounded Shares, Commit $T^{(i)}$)**
  1. Verify all 3 peers reported identical `EchoSeedComHash` (else `ErrEquivocationDetected`) and verify every $\text{com}_{\text{seed}}^{(j)}$ (else `IdentifiableAbort(j)`).
  2. Derive immutable seeds and key context:
     $$\rho = \text{SHAKE256}\big(\text{"mldsa-tss/rho/v4"} \parallel \rho^{(1)} \parallel \rho^{(2)} \parallel \rho^{(3)},\; 32\big)$$
     $$\text{chainCode} = \text{SHAKE256}\big(\text{"mldsa-tss/cc/v4"} \parallel \text{cc}^{(1)} \parallel \text{cc}^{(2)} \parallel \text{cc}^{(3)},\; 32\big)$$
     $$\text{keyContext} = \text{SHAKE256}\big(\text{"mldsa-tss/key-ctx/v4"} \parallel \text{suiteID} \parallel \text{walletInstanceID} \parallel \text{orderedPartyIDs} \parallel \rho \parallel \text{chainCode},\; 32\big)$$
  3. **Post-Context Secret Sampling (`F-01` Fix)**: Iterate $\text{ctr} = 0, 1, \dots$:
     - Open a **`SHAKE256-XOF` streaming reader** seeded with $\text{"mldsa-tss/share/v4"} \parallel \text{rootSeed}^{(i)} \parallel \text{uint8}(i) \parallel \text{keyContext} \parallel \text{uint32BE}(4) \parallel \text{"root"} \parallel \text{uint32BE}(\text{ctr})$ (or `crypto/rand` if non-mnemonic).
     - Deterministically sample coefficients in fixed **polynomial-major, coefficient-major** order ($s_{1,0},\dots,s_{1,\ell-1}$, then $s_{2,0},\dots,s_{2,k-1}$) using byte-wise rejection sampling:
       ```text
       b = xof.ReadByte()          // every byte including rejected bytes is consumed
       t = b & mask                // mask = 0x07 (eta_share=2) or 0x03 (eta_share=1)
       if t > 2*eta_share: reject and continue
       coeff = int32(eta_share) - int32(t)   // maps t=0..2*eta_share -> +eta_share..-eta_share
       ```
       followed by 32 bytes for $K^{(i)}$ from the same XOF stream. (If `ctr` overflows `uint32`, return `ErrCounterOverflow`.)
     - Accept the first $\text{ctr}$ satisfying $\widehat{B}_{\text{spec}}(s^{(i)}) \le B_{\max} - 10^{-3}$ (Section 3.3), and **record `rootCtr = ctr`** inside `KeyShare`.
  4. Expand $A = \text{ExpandA}(\rho)$, compute $T^{(i)} = A s_1^{(i)} + s_2^{(i)} \pmod q$, sample 32B $\text{salt}_T^{(i)}$, and broadcast:
     $$\text{com}_T^{(i)} = \text{SHAKE256}\big(\text{"mldsa-tss/dkg-p3/v4"} \parallel \text{keyContext} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_T^{(i)} \parallel \text{PackModQ}(T^{(i)}),\; 64\big)$$
  - *Receive Barrier*: Wait for all 3 `com_T^{(j)}`.

- **Phase 4 — `RevealT` (+ `EchoTComHash`) & `Finalize`**
  1. Compute echo digest:
     $$\text{EchoTComHash} = \text{SHAKE256}\big(\text{"mldsa-tss/dkg-echo3/v4"} \parallel \text{keyContext} \parallel \text{sessionID} \parallel \text{com}_T^{(1)} \parallel \text{com}_T^{(2)} \parallel \text{com}_T^{(3)},\; 64\big)$$
  2. Broadcast $(T^{(i)}, \text{salt}_T^{(i)}, \text{EchoTComHash})$.
  - *Receive Barrier & Finalize*: Verify `EchoTComHash` agreement (`ErrEquivocationDetected`), verify all $\text{com}_T^{(j)}$ (`IdentifiableAbort(j)`), aggregate $t = \sum T^{(i)} \pmod q$, compute $(t_1, t_0) = \text{Power2Round}(t, d)$, $\text{pk} = \rho \parallel \text{PackT1}(t_1)$, and $tr = \text{SHAKE256}(\text{pk}, 64)$.
- **DKG Wire `Payload` Layouts (`RoundMessage.Payload`)**:
  - `Phase 21` (`CommitSeeds`, `64 B`): `com_seed^(i) (64B)`
  - `Phase 22` (`RevealSeeds`, `160 B`): `rho^(i) (32B) || cc^(i) (32B) || salt_seed^(i) (32B) || EchoSeedComHash (64B)`
  - `Phase 23` (`CommitT`, `64 B`): `com_T^(i) (64B)`
  - `Phase 24` (`RevealT`, `4*k*n + 96 B` — `4192 B` for ML-DSA-44, `6240 B` for ML-DSA-65): `PackModQ(T^(i)) (4*k*n B) || salt_T^(i) (32B) || EchoTComHash (64B)`

> **Recovery Invariant (`F-01`)**: Mnemonic recovery MUST preserve the original public context (`suiteID, profileID, parameterHash, walletInstanceID, orderedPartyIDs, rho, chainCode`) stored with the wallet metadata.

### 4.2 Mode B: Trusted Dealer Splitting & External Standard Key Import
- Splits 32B seed $\xi$ or expanded FIPS 204 $\text{sk} = (\rho \parallel K \parallel tr \parallel s_1 \parallel s_2 \parallel t_0)$ (`2560 B` under `MLDSA44`; `4032 B` under `MLDSA65Default`) into 3 additive integer shares in $[-2, 2]$ passing the profile's spectral screening.
- **Import Validation & `K` Preservation**: `SplitStandardPrivateKey` MUST expand $A = \text{ExpandA}(\rho)$, recompute $t = A s_1 + s_2 \pmod q$, $(t_1, t_0') = \text{Power2Round}(t)$, $\text{pk}' = \text{PackPK}(\rho, t_1)$, and $tr' = \text{SHAKE256}(\text{pk}', 64)$, rejecting malformed keys if $t_0' \neq t_0$ or $tr' \neq tr$. It 3-way XOR-splits the original `K` into `prfKeyShare` ($K^{(1)}, K^{(2)} \xleftarrow{\$} \{0,1\}^{256}$, $K^{(3)} = K \oplus K^{(1)} \oplus K^{(2)}$) so re-exporting restores the exact original expanded key (`2560 B` or `4032 B`) byte-for-byte.
- **Scope**: Isolated behind `//go:build mldsa_testing` (`modeb_testing.go`); strictly limited to functional testing and `circl` cross-verification. Default production builds (`modeb_disabled.go`) fail closed on any serialized or in-memory `KeyOriginModeBImport` share and **MUST NOT** be used to migrate real production keys (Section 2.3).

### 4.3 Local Persistent `KeyShare` Structure & Binary Persistence
- **Secret Fields** (encrypted at rest; zeroized after use): `s1Share` ($\ell \times n$ signed integers), `s2Share` ($k \times n$ signed integers bounded by $\pm \eta_{\text{share}}$), `prfKeyShare` ($K^{(i)}$, 32B — **NOT used during MPC signing**, which draws fresh `crypto/rand` nonces; retained solely for FIPS 204 `K` synthesis/restoration on full private-key export), optional `rootSeed` (32B).
- **Public Metadata & Context**: `origin` (exposed read-only via `Origin() KeyOrigin`: `1=ModeADKG`, `2=ModeADerive`, `3=ModeBImport` [disabled in default builds, enabled only with `-tags mldsa_testing`]), `suiteID`, `profileID`, `parameterHash` (`[32]byte`), `walletInstanceID`, `orderedPartyIDs`, `partyID`, `shareCtr` (`uint32` — `rootCtr` for root shares, `pathCtr` for derived child shares), `path`, `pathBytes`, `rho`, `chainCode`, `keyContext`, `t1`, `t0`, `tr`, `pk` (`1312 B` for ML-DSA-44, `1952 B` for ML-DSA-65), `pkHash` (`SHAKE256(pk, 64)`), `partyPublicT` (`[3]VecK`, dimensions determined by `profile`).
- **Versioned Canonical Persistence (`MLDSAKS1` v1)**: Hosts **MUST** persist `(*KeyShare).MarshalBinary()` under **authenticated encryption (AEAD, e.g., AES-256-GCM or ChaCha20-Poly1305)** (`"MLDSAKS1" || uint8(1) || uint8(profile) || uint8(origin) || uint8(partyID) || uint8(flags) || uint32BE(shareCtr) || lenPrefixed(walletInstanceID) || lenPrefixed(pathBytes) || rho || chainCode || keyContext || pk (PKSize(profile)) || tr || PackModQ(T^(1..3)) (3*4*k*n B) || int8Vec(s1) (l*n B) || int8Vec(s2) (k*n B) || prfKeyShare [|| rootSeed if flags&1]`). Array dimensions are parameterized from `profile` while preserving 100% byte compatibility with `v0.4.4` `ML-DSA-65` blobs. `UnmarshalKeyShare` rejects trailing/truncated bytes, out-of-range coefficients (`> eta_share`), non-canonical paths, inconsistent origin/seed flags, any `KeyOriginModeBImport` share in default builds (or non-zero `ShareCtr` on `KeyOriginModeBImport` under `-tags mldsa_testing`), `keyContext` / child `rho` derivation mismatches, invalid `rootSeed` values that do not deterministically regenerate `(s1Share, s2Share, prfKeyShare)` at `ShareCtr`, $A s_1^{(i)} + s_2^{(i)} \not\equiv T^{(i)} \pmod q$, or mismatched `PK`/`TR`. **AEAD Scope Boundary**: `UnmarshalKeyShare`'s algebraic checks validate only the local share $T^{(i)}$ and public $(t_1, \text{PK}, \text{TR})$ (`Power2Round` top bits); without host AEAD integrity, bit flips in the low 13 bits of peers' `PartyPublicT`, derived-child `Profile`/`WalletInstanceID`/`ChainCode`/`ShareCtr`, or `prfKeyShare` (without `rootSeed`) cannot be detected by local algebra alone and can cause false abort attribution or mis-parameterized signing (`OP8-P2-1`/`OP8-P2-2`).

---

## 5. Private Key Export & Native `circl` Cross-Verification

Combine only matching generations and origins. XK1 places the profile directly after its magic. XK2 uses `MLDSAXK2 || profile || origin || KeySuiteID || KeyParameterHash` followed by the same body layout from `KeyContext` onward. V2 uses `export-K/v5`. Hosts authenticate the whole record and expected identity for both generations.

1. Gather $(s_1^{(i)}, s_2^{(i)}, K^{(i)})$, validate public-context consistency (including canonical `PathBytes`, `PK == Pack(rho, t1)`, `TR == SHAKE256(PK, 64) == PKHash`, root `keyContext` or child `rho_path` derivation), sum over $\mathbb{Z}$ ($s_1 = \sum s_1^{(i)}, s_2 = \sum s_2^{(i)}$), verify per-party $|s^{(i)}|_\infty \le \eta_{\text{share}}$, $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$, and $\text{Power2Round}(\sum T^{(i)}) == (t_1, t_0)$, and synthesize/restore the 32B FIPS 204 `K` field:
   - **Mode A (`KeyOriginModeADKG` / `KeyOriginModeADerive`)**:
     $$K = \text{SHAKE256}\big(\text{"mldsa-tss/export-K/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel K^{(1)} \parallel K^{(2)} \parallel K^{(3)},\; 32\big)$$
   - **Mode B (`KeyOriginModeBImport`)**:
     $$K = K^{(1)} \oplus K^{(2)} \oplus K^{(3)}$$
     guaranteeing bit-for-bit restoration of the originally imported FIPS 204 private key (`2560 B` for ML-DSA-44 or `4032 B` for ML-DSA-65, including deterministic `SignTo` parity).
2. If $\|s_1\|_\infty, \|s_2\|_\infty \le \eta$ (`ML-DSA-65-ExportCompat` opt-in profile, and `Mode B` under `-tags mldsa_testing` on ML-DSA-44/65), pack standard FIPS 204 expanded key $\text{sk}_{\text{std}}$ (`2560 B` for ML-DSA-44, `4032 B` for ML-DSA-65); otherwise reject standard encoding (`ErrExceedsStandardEta`) and export using the explicit signed-`int8` Extended Recovery Format (`"MLDSAXK1"`, strictly enforcing $|s| \le 3\eta_{\text{share}}$, $t_0 \in (-4096, 4096]$, canonical `PathBytes`, child $\rho$, and algebraic `t0`/`tr` consistency on unmarshal). Both `CombineExportStandardPrivateKey` and `CombineExportExtendedKey` are **opt-in 3-of-3 offline recovery APIs** that reconstruct the full secret key in single-host memory; online signing nodes MUST NOT invoke them, callers must zeroize returned key material immediately, and hosts MUST protect `MLDSAXK1` with AEAD (without assuming AEAD prevents storage rollback).
3. Verify 100% of MPC signatures via unmodified `circl` (`mldsa44.Verify` / `mldsa65.Verify`), plus full `UnmarshalBinary` + two-way `SignTo`/`Verify` loop for `ExportCompat` (default build) and `Mode B` (`-tags mldsa_testing`).

---

## 6. Distributed Hardened Path Derivation (`chainPath`) & Mnemonic Backup

Children inherit format, suite and `KeyContext` from the root. V1 retains the domains below. V2 uses `/v5` for `hd-*` and `share`. Restore at the saved counter and check the local public T without rescreening. Child blobs lack the root rho. Independent v2 recovery requires trusted root metadata.

Given a root `KeyShare` and `path []uint32`:
0. **Empty Path & Root Seed Check**: If `len(path) == 0`, return **`ErrEmptyPath`** immediately (preventing collision with the root key's `pathBytes = uint32BE(0)` quota key). If `share.rootSeed` is absent, return **`ErrMissingRootSeed`** immediately (NEVER substitute an all-zero seed; root signing remains unaffected).
1. $\text{pathBytes} = \text{uint32BE}(\text{len}(path)) \parallel \text{uint32BE}(path[0]) \parallel \dots$ (returning an error on `uint32` length overflow).
2. $\rho_{\text{path}} = \text{SHAKE256}(\text{"mldsa-tss/hd-rho/v4"} \parallel \text{keyContext} \parallel \text{pathBytes},\; 32)$; expand $A_{\text{path}} = \text{ExpandA}(\rho_{\text{path}})$.
3. Iterate $\text{ctr} = 0, 1, \dots$ opening a **`SHAKE256-XOF` streaming reader** seeded with $\text{"mldsa-tss/share/v4"} \parallel \text{rootSeed}^{(i)} \parallel \text{uint8}(i) \parallel \text{keyContext} \parallel \rho_{\text{path}} \parallel \text{pathBytes} \parallel \text{uint32BE}(\text{ctr})$ using the exact same polynomial-major, coefficient-major rejection order, `coeff = int32(eta_share) - int32(t)` mapping, and $K^{(i,\text{path})}$ draw as §4.1 until $\widehat{B}_{\text{spec}}(s^{(i,\text{path})}) \le B_{\max} - 10^{-3}$; persist `ShareCtr = ctr` (`pathCtr`) and public child context `(T_path, pk_path, tr_path)` (or serialize the child `KeyShare` directly).
4. **2-Phase Child Public-Key Aggregation (`Phase 11..12`)**:
   - **Phase 11 (`CommitT`)**: Sample 32B $\text{salt}_T^{(i)}$ and broadcast 64B commitment:
     $$\text{com}_{T,\text{path}}^{(i)} = \text{SHAKE256}\big(\text{"mldsa-tss/hd-p1/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{sessionID} \parallel \text{uint8}(i) \parallel \text{salt}_T^{(i)} \parallel \text{PackModQ}(T_{\text{path}}^{(i)}),\; 64\big)$$
     Wire `Payload` (`64 B`): `com_(T,path)^(i) (64B)`.
   - **Phase 12 (`RevealT` + `EchoTComHash`)**: Compute echo digest:
     $$\text{EchoTComHash}_{\text{path}} = \text{SHAKE256}\big(\text{"mldsa-tss/hd-echo/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel \text{sessionID} \parallel \text{com}_{T,\text{path}}^{(1)} \parallel \text{com}_{T,\text{path}}^{(2)} \parallel \text{com}_{T,\text{path}}^{(3)},\; 64\big)$$
     Broadcast wire `Payload` (`4*k*n + 96 B` — `4192 B` for ML-DSA-44, `6240 B` for ML-DSA-65): `PackModQ(T_path^(i)) (4*k*n B) || salt_T^(i) (32B) || EchoTComHash_path (64B)`.
   - **Finalize**: Verify `EchoTComHash_path` (`ErrEquivocationDetected`), verify all $\text{com}_{T,\text{path}}^{(j)}$ (`IdentifiableAbort(j)`), aggregate child `PK`, `T1`, `T0`, `TR`, and `PartyPublicT`.

---

## 7. 3-of-3 Threshold Signing (`Sign`)

The [G-07 §3.4](audit/STAGE1_BATCH3.md) v5 path binds both generations to `sign-ctx/v5`. Prefix phase 31–33 bodies with `0x05 || SignSuiteID[32]`. Validate both envelopes, then both headers, then bodies. A mismatch terminates without refund. Neither signing suite nor lease generation enters the quota key. Final sampler identity, signing vectors and activation await G-01.

### 7.1 Inputs, Pre-Protocol Domain Checks & Message Representative (`R3-01` Fix)
- **Mandatory Pre-Protocol Validation (Before `StartBatch()` / Nonce Sampling)**:
  - **Pure ML-DSA Mode (`NewPureSignSession(share, sessionID, msg, ctx)`)**: MUST validate **`len(ctx) <= 255`** immediately at session construction, returning **`ErrContextTooLong`** before sampling any nonce or emitting any Round 1 commitment or Round 3 partial response. *(Deferring this check to `Finalize` is strictly forbidden because a truncated `uint8(len(ctx))` aliases `ctx=256*'A', msg=""` with `ctx="", msg=256*'A'` to the exact same $\mu$, letting colluding peers combine a valid signature on the latter using partial responses emitted for the former.)*
  - **External-$\mu$ Mode (`NewExternalMuSignSession(share, sessionID, mu []byte)`)**: MUST accept raw `mu []byte`, validate **`len(mu) == 64`** directly inside the constructor (`ErrInvalidMuLength`, with NO prior slicing/truncation or zero-padding), and copy into an internal `[64]byte`, with NO implicit auto-switching or mixing with `msg`/`ctx`.
  - **Mandatory `R3-01` Acceptance Vectors**: Unit tests MUST verify `len(ctx) == 0` and `len(ctx) == 255` are accepted, while `len(ctx) == 256` fails immediately at construction before Round 1.
- **Message Representative $\mu$**:
  - Pure ML-DSA (`len(ctx) <= 255` guaranteed): $\mu = \text{SHAKE256}(tr \parallel \text{0x00} \parallel \text{uint8}(\text{len}(ctx)) \parallel ctx \parallel msg,\; 64)$.
  - External-$\mu$: $\mu$ is the supplied 64-byte slice directly.
- **Sequential Batches**: Batches of $K$ parallel slots run **strictly sequentially per key** (`b = 0, 1, ..., MaxBatches - 1`).

### 7.2 Algebraic Structure, `DecomposeFIPS`, and `MakeHint` Interfaces (`F-03`)
- Parties sample local masks $(y_1^{(i)}, y_2^{(i)}) \in \mathbb{Z}^{d_1} \times \mathbb{Z}^{d_2}$, set $w^{(i)} = A y_1^{(i)} + y_2^{(i)} \pmod q$, and respond with exact integers $z_1^{(i)} = y_1^{(i)} + c s_1^{(i)}$, $z_2^{(i)} = y_2^{(i)} + c s_2^{(i)}$.
- Per-party identity: $A z_1^{(i)} + z_2^{(i)} - w^{(i)} \equiv c T^{(i)} \pmod q$.
- Global FIPS 204 identity: for $f = z_2 - c t_0$, $w' = A z_1 - c t_1 \cdot 2^d \equiv w - f \pmod q$.
- **Distinct Canonical Interfaces**:
  - `DecomposeFIPS(r, gamma2) -> (r1, r0)` (FIPS 204 Algorithm 36, **high-first**).
  - `MakeHintFIPS(z, r, gamma2)` (FIPS 204 Algorithm 39): `z = f mod q`, `r = w'`.
  - `MakeHintFromLowBits(z0ModQ, w1, gamma2)` (`circl` optimization): strictly requires **canonical mod-$q$ integer `z0ModQ = (w0 - f) mod q` $\in [0, q)$** and original high bits `w1`, returning `0` iff $z_0 \le \gamma_2 \lor z_0 > q - \gamma_2 \lor (z_0 = q - \gamma_2 \land w_1 = 0)$, else `1`.
- **Mandatory Vectors**:
  - `ML-DSA-65` ($\gamma_2 = 261{,}888$): (1) `w=523776, (w1,w0)=(1,0), f=261888 => h=1`; (2) `w=8118529=q-gamma2, (w1,w0)=(0,-261888), f=0 => h=0`.
  - `ML-DSA-44` ($\gamma_2 = 95{,}232$): (1) `w=190464, (w1,w0)=(1,0), f=95232 => h=1`; (2) `w=8285185=q-gamma2, (w1,w0)=(0,-95232), f=0 => h=0`.
  - In addition, unit tests MUST run an exhaustive verification over all $q = 8{,}380{,}417$ values of $w \in \mathbb{Z}_q$ for **both** $\gamma_2 = 95{,}232$ (`w1` wrap-around `43 <-> 0`) and $\gamma_2 = 261{,}888$ (`w1` wrap-around `15 <-> 0`) confirming `MakeHintFromLowBits` matches `MakeHintFIPS` and `UseHint` (including boundary `z0 = q - gamma2` and negative control `f = gamma2 + 1`, which yields **`44`** recovery-failure points on `ML-DSA-44` vs. **`16`** on `ML-DSA-65`; implementations MUST NOT copy the `16` count or `& 15` wrap-around from ML-DSA-65 to ML-DSA-44).

### 7.3 Two-Layer Sampling & Rejection Specification (`R2-02`, `V-01` Remains Open)

To resolve `R2-02` cleanly without false finite-precision claims, the specification explicitly separates two layers:

- **Layer A — Ideal Real-Number Reference Model ($\mathbb{R}^D$)**
  - Sample $\tilde{y} \in \mathbb{R}^D$ uniformly from $\mathcal{E}_\nu(0, r')$ via exact continuous Drop-2 scaling.
  - Shift $\tilde{z} = \tilde{y} + v$ by exact integer $v = (c s_1^{(i)}, c s_2^{(i)}) \in \mathbb{Z}^D$; accept iff $\|\tilde{z}\|_{\nu,2} \le r$ (else emit `ABORT`).
  - Release deterministic rounded integer $z = \lfloor \tilde{z} + 0.5 \rfloor = \lfloor \tilde{y} + 0.5 \rfloor + v$. By the Data Processing Inequality, local $(z, \text{ABORT})$ satisfies the Table §3.3 Rényi composition bound.

- **Layer B — Executable `float64` Experimental Prototype (What the Go Code Runs)**
  1. **Round 1**: Draw $g_0, \dots, g_{D+1} \sim \mathcal{N}(0, 1)$ in `float64` via `crypto/rand` Box-Muller (rejecting $u_1 = 0$), normalize $x = g_{0:D} / \|g\|_2$, scale $\tilde{y}_1 = \nu r' x_{0:d_1}$, $\tilde{y}_2 = r' x_{d_1:D}$.
  2. **Round 1 Integer Split**: Compute exact integer mask via half-up floor rounding (`math.Floor(val + 0.5)`, never `RoundToEven`):
     $$y_j = \lfloor \tilde{y}_j + 0.5 \rfloor \in \mathbb{Z},\qquad \delta_{\text{frac}, j} = \tilde{y}_j - \text{float64}(y_j)$$
     Compute $w^{(i,m)} = A y_1^{(i,m)} + y_2^{(i,m)} \pmod q$ using integer $y^{(i,m)}$.
  3. **Round 3 Exact Integer Release & Finite-Precision Norm Check**:
     - After checking the lease for the already consumed batch, compute the **exact integer response directly**:
       $$z^{(i,m)} := y^{(i,m)} + v^{(i,m)} \in \mathbb{Z}^D$$
       *(The prototype **ALWAYS outputs $z^{(i,m)} = y^{(i,m)} + v^{(i,m)}$ directly and NEVER re-rounds `float64(z) + delta_frac`**; `v0.2`'s claim that `floor(float64(z) + delta_frac + 0.5) == y + v` was refuted in IEEE-754 at `y_tilde = nextafter(1.5, -inf)`.)*
     - Compute the finite-precision latent approximation $\tilde{z}_{\text{approx}}^{(i,m)} = \text{float64}(z^{(i,m)}) + \delta_{\text{frac}}^{(i,m)}$ solely for evaluating the norm test $\|\tilde{z}_{\text{approx}}^{(i,m)}\|_{\nu, 2} \le r$, then **immediately zeroize** $(y^{(i,m)}, \delta_{\text{frac}}^{(i,m)})$.
  4. **Receiver Bound**: Receivers check canonical integer weighted $L_2$ norm $\|z^{(j,m)}\|_{\nu, 2} \le R$ ($R = r + 20$), component $L_2$ concentration bounds (`Z1L2Cap`, `Z2L2Cap`), and overflow/sanity $\ell_\infty$ bounds (`Z1InfCap`, `Z2InfCap`: `650,000 / 110,000` & `2,280,000 / 400,000` for ML-DSA-65; `165,000 / 82,500` & `520,000 / 260,000` for ML-DSA-44) without altering honest parties' Round 3 hyperball rejection domain.

> **Open `V-01` Proof Status**: **Layer A (ideal real-number flow) is aligned; `V-01` remains OPEN at the finite-precision and full-transcript level.** Specifically, before any production claim: (1) PRNG discretization, Box-Muller `float64` approximation, and `float64` norm/sum rounding error must be formally bounded inside the total query budget; (2) full-transcript simulation must compose opened/rejected commitments $w^{(i)}$ (distinguishing rejected-commitment indistinguishability from posterior share Hint-MLWE) rather than citing only the local $z$/ABORT Rényi bound.

> **G-02 proof obligation**. The proposed batch 3 budget `L` counts distinct opened slots. For attempts ending at Round 1, separately establish ROM hiding of unopened commitments and account for independent 32-byte salts per slot, commitment and oracle query counts, and the associated loss. QROM requires a separate argument.

> [G-02 budget](SECURITY_PROOF.md) and [G-01 sampler criteria](audit/G01_SAMPLER.md) are Phase A proposals. The floating-point sampler and in-memory ledger are insufficient for their premises.

### 7.4 Complete 3-Round Signing Flow

1. **Round 1 (`Phase 31`: `CommitW`)**: Run Layer B Steps 1–2 for all $K$ slots, transition slots to `R1Committed`, sample 32-byte $\text{salt}^{(i,m)}$, and broadcast 64-byte commitments:
   $$\text{com}^{(i,m)} = \text{SHAKE256}\big(\text{"mldsa-tss/sign-r1/v4"} \parallel \text{signCtx} \parallel \text{uint32BE}(b) \parallel \text{uint32BE}(m) \parallel \text{uint8}(1) \parallel \text{uint8}(i) \parallel \text{salt}^{(i,m)} \parallel \text{PackModQ}(w^{(i,m)}),\; 64\big)$$
   Wire `Payload` (`4 + 64K B`): `uint32BE(b) || com^(i,0) || ... || com^(i,K-1)`.
2. **Round 2 (`Phase 32`: `RevealW + EchoComHash`)**: Validate both commitment frames and compute the echo. Reserve and consume under §2.2 before entering `Opened` and returning the opening with this 64-byte echo.
   $$\text{EchoComHash} = \text{SHAKE256}\big(\text{"mldsa-tss/sign-echo/v4"} \parallel \text{signCtx} \parallel \text{uint32BE}(b) \parallel \text{Commitments}^{(1)} \parallel \text{Commitments}^{(2)} \parallel \text{Commitments}^{(3)},\; 64\big)$$
   where $\text{Commitments}^{(j)} = \text{com}^{(j,0)} \parallel \dots \parallel \text{com}^{(j,K-1)}$ (exact concatenation of $K$ 64-byte commitments in ascending slot order, $64K$ bytes per party). Wire `Payload` (`68 + K*(32 + 4*k*n) B` — `68 + 4128K B` for ML-DSA-44, `68 + 6176K B` for ML-DSA-65): `uint32BE(b) || EchoComHash (64B) || slot[0..K-1]: (salt^(i,m) (32B) || PackModQ(w^(i,m)) (4*k*n B))`. Upon receiving peers' Round 2 messages: verify `EchoComHash` agreement (`ErrEquivocationDetected`), verify all $\text{com}^{(j,m)}$ (`IdentifiableAbort(j)`), aggregate $w^{(m)} = \sum w^{(j,m)} \pmod q$, compute $(w_1^{(m)}, w_0^{(m)}) = \text{DecomposeFIPS}(w^{(m)}, \gamma_2)$, and derive the **exact FIPS 204 $|\tilde{c}|$-byte challenge seed** (`32 B` / $\tau=39$ for ML-DSA-44; `48 B` / $\tau=49$ for ML-DSA-65; no custom fields appended!):
   $$\tilde{c}^{(m)} = \text{SHAKE256}\big(\mu \parallel \text{PackW1}(w_1^{(m)}),\; |\tilde{c}|\big),\qquad c^{(m)} = \text{SampleInBall}(\tilde{c}^{(m)}, \tau)$$
3. **Round 3 (`Phase 33`: `Respond & Reject`)**: Recheck the original lease without charging again. Compute exact integer $z^{(i,m)} = y^{(i,m)} + c^{(m)} s^{(i)}$, evaluate $\|\tilde{z}_{\text{approx}}^{(i,m)}\|_{\nu,2} \le r$, zeroize $(y^{(i,m)}, \delta_{\text{frac}}^{(i,m)})$, and broadcast wire `Payload`: `uint32BE(b) || slot[0..K-1]: (uint8(0) if rejected, OR uint8(1) || int32LE(z1^(i,m)) (4*l*n B) || int32LE(z2^(i,m)) (4*k*n B) if accepted)` (`4096B + 4096B = 8192B` for ML-DSA-44; `5120B + 6144B = 11264B` for ML-DSA-65).
   - *Round 3 Non-Echo Note (`P2-H`)*: Round 3 has no echo round; a malicious peer may send differing Round 3 frames so one honest peer finishes with a valid signature while another honest peer retries (re-sampling fresh masks—no nonce reuse) or triggers `IdentifiableAbort`. Hosts should either share the completed public signature or terminate/call `Zeroize()` on the lagging session.
4. **Finalize / Combine (`R3-02` & Overflow-Safe `int64` Norm Check)**:
   Iterate deterministically over **all** slots `m = 0 .. K-1`:
   ```text
   for m = 0 .. K-1:
       if any peer reported Accepted == false:
           continue // normal local rejection
       // Per-party overflow-safe integer norm check (R = r + 20) & algebraic check:
       // 1) Widen each int32 coeff to int64 FIRST (never abs(int32));
       // 2) Pre-check |z1_j| <= Z1InfCap and |z2_j| <= Z2InfCap for all coordinates
       //    (650k/110k for ML-DSA-65; 165k/82.5k for ML-DSA-44; overflow guard & sanity bound, NOT DoS protection);
       // 3) Check int64: sum1 = sum(z1_j^2) <= Z1L2Cap^2, sum2 = sum(z2_j^2) <= Z2L2Cap^2,
       //    and sum1 + nu^2*sum2 <= nu^2*R^2 (no int64 overflow; catches full-budget flat-z2 norm stuffing);
       // 4) Check A*z1^(j,m) + z2^(j,m) == w^(j,m) + c^(m)*T^(j) (mod q).
       if any per-party check fails for party j:
           return IdentifiableAbort(j)

       // Compute uncentered cosine similarity between the two remote peers' z2 vectors (non-aborting telemetry;
       // replaces centered Pearson in v0.5 because Pearson cancels shared constant biases).
       // Accumulate dot, normA2, normB2 in int64, then convert to float64 BEFORE multiplying/sqrt
       // (normA2 * normB2 overflows int64); return 0 if either norm is 0.
       if corr := uncenteredCosine(z2_peer1, z2_peer2); corr > 0.3 {
           record SuspectEvidence{Batch: b, Slot: m, Reason: "z2_corr", Z2Corr: corr}
       }

       // Aggregate exact integers z1^(m), z2^(m) and run global FIPS 204 checks:
       if ||z1^(m)||_inf >= gamma1 - beta:
           record SuspectEvidence{Batch: b, Slot: m, Reason: "z1_inf", Coord: argmax, PartyContribs: [3]int32{...}} // non-aborting telemetry
           continue // normal global rejection path, try slot m+1
       if ||z2^(m) - c^(m)*t0||_inf > gamma2:
           continue // normal global rejection, try slot m+1
       h^(m) = MakeHintFromLowBits((w0^(m) - (z2^(m) - c^(m)*t0)) mod q, w1^(m), gamma2)
       if weight(h^(m)) > omega:
           continue // normal global hint-weight rejection, try slot m+1

       sig = PackSig(cTilde^(m), z1^(m), h^(m))
       if !VerifyFIPS204(pk, msgOrMu, ctx, sig):
           return ErrInternalSelfVerifyFailed // internal consistency bug; keep Consumed state!
       return sig

   if batch + 1 < MaxBatches:
       return retry = true
   return ErrMaxBatchesExhausted
   ```
   *(Note: Normal global rejections in slot `m` are NOT per-party cheating and MUST continue to `m + 1`. Self-verification failure preserves `Consumed` state and NEVER reuses slot nonces.)*

   - **Receiver Bounds, False-Blame Rates & Inherent Unattributable DoS Risk (`OP2-P1-A`, `OP3-W1/W2`, `ML-DSA-44`)**:
     - The per-party $\ell_\infty$ limits (`650k / 110k` for ML-DSA-65; `165k / 82.5k` for ML-DSA-44) are strictly **overflow guards and malformed-response sanity bounds (NOT DoS protection)**: because $\gamma_1 - \beta \approx 9.7\sigma_1$, any $\ell_\infty$ cap high enough to avoid false-blaming honest parties permits single-coordinate spikes inside the cap. Component-$L_2$ concentration bounds (`||z1^(j)||_2 <= 2,280,000`, `||z2^(j)||_2 <= 400,000` for ML-DSA-65; `520,000 / 260,000` for ML-DSA-44) deterministically trigger `IdentifiableAbort(j)` on full-budget `flat-z2` norm-stuffing attacks.
     - Under Layer A (including $0.5$ rounding margin and spherical-cap terms), combined honest per-party false-blame across $\ell_\infty$ + component-$L_2$ checks is:
       - `ML-DSA-44`: $\le 2^{-106.23}$ ($\ell_\infty$ each), $\le 2^{-175.88}$ ($\|z_2\|_2$), $\le 2^{-175.95}$ ($\|z_1\|_2$) — combined **$\le 2^{-105.23}$/slot** and **$\le 2^{-65.23}$** over $L = 2^{40}$;
       - `ML-DSA-65-Default`: $\le 2^{-99.68}$ ($\ell_\infty$), $\le 2^{-103.87}$ ($\|z_2\|_2$), $\le 2^{-128.72}$ ($\|z_1\|_2$) — combined **$\le 2^{-99.60}$/slot** and **$\le 2^{-60.60}$** over $L = 2^{39}$;
       - `ML-DSA-65-ExportCompat`: $\le 2^{-104.42}$ ($\ell_\infty$), $\le 2^{-152.41}$ ($\|z_2\|_2$), $\le 2^{-173.09}$ ($\|z_1\|_2$) — combined **$\le 2^{-104.42}$/slot** and **$\le 2^{-67.10}$** over $L = 160 \cdot 2^{30}$.
     - **Inherent Residual DoS Risk, Telemetry Scope & `44-P2-01` Constant-Bias Upgrade**: Under 100%-compliant responses without triggering `IdentifiableAbort`, `z1` spike attacks within the $\ell_\infty$ cap cause **near-100% `ErrMaxBatchesExhausted`**. When 2 colluding parties align `z2` signs within the component-$L_2$ cap, slot acceptance drops substantially on ML-DSA-65 (e.g., from ~61% to ~10–20% per slot) and collapses hint acceptance on ML-DSA-44: if two colluding parties set `y1 = 0`, `y2 = 8094 * 1` (`||y2||_2 = 259,008`, `||z2||_2 <= 259,588 < 260,000`), they pass all per-party norm and algebraic checks, raise $E[h]$ from `~80.8` to `~101.7`, and drop hint acceptance from `~49%` to **`~1.15%`** (raising ideal 32-batch exhaustion from the honest baseline **`~2.89e-5`** at `p_slot ≈ 0.0102` to **`~3.9%`**, where only the single honest party incurs `1/M` local rejection), without triggering `IdentifiableAbort`. Crucially, **`"z1_inf"` `SuspectEvidence` triggers ONLY on `z1` infinity-norm rejections**, and **centered Pearson correlation subtracts per-vector means (`corr(c*1 + u, c*1 + v) = corr(u, v)`)**, yielding **`mean ≈ 0`, `std ≈ 0.044` (`< 0.3`)** across random challenges on that constant-bias attack. Therefore **`v0.5` upgrades `"z2_corr"` telemetry to uncentered cosine similarity** $\text{cos}(z_2^{(a)}, z_2^{(b)}) = \langle z_2^{(a)}, z_2^{(b)} \rangle / (\|z_2^{(a)}\|_2 \|z_2^{(b)}\|_2)$ (`~0.999999` on the `8094` constant-bias fixture). Implementations MUST accumulate `dot = sum(int64(a_j)*int64(b_j))`, `normA2 = sum(int64(a_j)^2)`, and `normB2 = sum(int64(b_j)^2)` in `int64` (`<= 1536 * 110,000^2 ≈ 1.86e13 << 2^63 - 1`), then convert to `float64` BEFORE computing `float64(dot) / (math.Sqrt(float64(normA2)) * math.Sqrt(float64(normB2)))` (never multiply `normA2 * normB2` in `int64`, which reaches `~2e21–2.56e22 >> 2^63 - 1`), returning `0` if `normA2 == 0 || normB2 == 0`. Under Layer A independent isotropic vectors of dimension $d_2$, uncentered cosine has mean $0$ and standard deviation $1/\sqrt{d_2}$ (`0.03125` for ML-DSA-44 with $d_2 = 1024$; `0.02552` for ML-DSA-65 with $d_2 = 1536$), placing the non-aborting `> 0.3` threshold at **`9.60σ`** (`<= 2^-74.1`/slot) on ML-DSA-44 and **`11.76σ`** (`<= 2^-109.3`/slot) on ML-DSA-65. **Residual Blind Spot & Non-Aborting Contract**: Even with uncentered cosine, absence of both `"z1_inf"` and `"z2_corr"` still does NOT exclude all hint-inflation DoS (e.g., two colluding parties inflating disjoint/orthogonal coordinate subsets where $\langle z_2^{(a)}, z_2^{(b)} \rangle = 0$). Telemetry events MUST NEVER automatically trigger `IdentifiableAbort` and MUST NEVER tighten honest parties' Round 3 rejection domain; host session failure-rate alerting/quarantine (§9) remains mandatory. Unit tests MUST include a **`44-P2-01` constant-bias regression fixture** on `ML-DSA-44` (`y1 = 0`, `y2 = 8094 * 1`) verifying per-party checks pass, centered Pearson stays `< 0.3`, `"z2_corr"` fires with uncentered cosine `> 0.99`, no `IdentifiableAbort` is raised, and honest rejection remains unchanged, **plus a max-cap overflow test** feeding `Z2L2Cap`-saturated vectors into `uncenteredCosine` asserting a finite non-overflowing result (`≈ 1.0`). If third-party arbitration verifiability of `(w^(j), z^(j))` is required, hosts must sign **Round 1, Round 2, and Round 3** frames.
   - **Self-Verification Interface (`OP2-P2-4`)**: Verified against locked `github.com/cloudflare/circl v1.6.5` (`sign/mldsa/mldsa44` and `sign/mldsa/mldsa65`) that `Verify(pk, msg, ctx, sig)` and `SignTo` are exported while **neither** `VerifyMu` nor `ComputeMu` is exported. Therefore `VerifyFIPS204` uses `circl`'s `mldsa44.Verify` / `mldsa65.Verify` for Pure ML-DSA mode and implements parameter-dispatched standard FIPS 204 `ComputeMu` and `VerifyMu(pk, mu, sig)` (`ML-DSA.Verify_internal`) internally for External-$\mu$ mode, cross-testing `VerifyMu(pk, ComputeMu(tr, msg, ctx), sig)` against `circl v1.6.5` to guarantee bit-exact equivalence.

---

## 8. Go Pure State-Machine API Draft

`GetParams` stays on v1 and `GetParamsV2` exposes v2. `ProfileParams`, `KeyShare` and `ExtendedRecoveryKey` return copies via `FormatVersion()`, `KeySuiteID()` and `KeyParameterHash()`. V1 returns zero v2 identifiers and v2 clears legacy fields. XK1 reports zero `Origin()`. Legacy recovery remains v1-only. `RecoverRootShareV2` and `RecoverDerivedShareV2` require an authenticated [RecoveryContextV2](../suite.go) including root rho, origin and expected context.

```go
package mldsa

import "errors"

type Profile uint8

const (
	MLDSA65Default Profile = iota + 1 // profileID=1: eta_share=2, B_max=690, nu=6, r=480000, r'=480195, K=16, MaxBatches=32
	MLDSA65ExportCompat               // profileID=2: eta_share=1, B_max=405, nu=6, r=470000, r'=470115, K=10, MaxBatches=16 (opt-in)
	MLDSA44                           // profileID=3: eta_share=2, B_max=580, nu=2, r=305000, r'=305192, K=32, MaxBatches=32
	MLDSA87                           // Returns ErrUnsupportedParameterSet in v0.5
)

var (
	ErrUnsupportedParameterSet   = errors.New("mldsa: parameter set unsupported")
	ErrContextTooLong            = errors.New("mldsa: context string exceeds 255 bytes")
	ErrInvalidMuLength           = errors.New("mldsa: external mu must be 64 bytes")
	ErrEquivocationDetected      = errors.New("mldsa: peer commitment echo mismatch (equivocation)")
	ErrSlotAlreadyConsumed       = errors.New("mldsa: signing slot already consumed")
	ErrQuotaExhausted            = errors.New("mldsa: per-key query quota exhausted")
	ErrMaxBatchesExhausted       = errors.New("mldsa: max signing batches exhausted")
	ErrInternalSelfVerifyFailed  = errors.New("mldsa: internal self-verify failed")
	ErrMissingRootSeed           = errors.New("mldsa: deterministic path derivation requires root seed")
	ErrEmptyPath                 = errors.New("mldsa: derivation path must not be empty")
	ErrCounterOverflow           = errors.New("mldsa: counter or length overflow")
	ErrSuiteMismatch = errors.New("mldsa: incompatible suite")
	ErrLeaseLost = errors.New("mldsa: key lease lost or expired")
	ErrLeaseReleaseFailed = errors.New("mldsa: key lease release failed")
	ErrExceedsStandardEta        = errors.New("mldsa: summed share exceeds standard FIPS 204 eta")
	ErrMissingGuard              = errors.New("mldsa: non-nil shared SessionGuard is required")
	ErrConcurrentSessionActive   = errors.New("mldsa: another signing session is already active for this key")
	ErrInvalidMessage            = errors.New("mldsa: invalid protocol message")
	ErrModeBDisabled             = errors.New("mldsa: Mode B key shares are disabled in default production builds (requires -tags mldsa_testing)")
	ErrSessionTerminated         = errors.New("mldsa: session already completed or aborted")
)

type KeyOrigin uint8

const (
	KeyOriginModeADKG    KeyOrigin = 1
	KeyOriginModeADerive KeyOrigin = 2
	KeyOriginModeBImport KeyOrigin = 3 // functional testing & circl cross-verify only (requires -tags mldsa_testing)
)

// Multi-profile public key & offline 3-of-3 recovery export API (v0.5 parameterizes slice-backed PK/SK across ML-DSA-44 and ML-DSA-65):
func (k *KeyShare) Origin() KeyOrigin
func (k *KeyShare) PublicKeyBytes() []byte                                                  // v0.5 API Breaking: KeyShare.PK changed from [1952]byte to []byte (1312B ML-DSA-44 / 1952B ML-DSA-65)
func (k *KeyShare) MarshalBinary() ([]byte, error)
func UnmarshalKeyShare(data []byte) (*KeyShare, error)
func CombineExportStandardPrivateKey(shares [3]*KeyShare) ([]byte, error)                   // Opt-in 3-of-3 offline recovery API (v0.5 API Breaking: return type changed to ([]byte, error))
func CombineExportExtendedKey(shares [3]*KeyShare) (*ExtendedRecoveryKey, error)             // Opt-in 3-of-3 offline recovery API (MLDSAXK1; AEAD required at rest)
// Testing-only build-tagged Mode B splitters (//go:build mldsa_testing):
func SplitFromSeed(profile Profile, seed [32]byte, walletInstanceID []byte) ([3]*KeyShare, error)          // v0.5 API Breaking: added leading profile parameter; -tags mldsa_testing only
func SplitStandardPrivateKey(profile Profile, skBytes []byte, walletInstanceID []byte) ([3]*KeyShare, error) // v0.5 API Breaking: added leading profile parameter; -tags mldsa_testing only

// SessionGuard enforces §2.2 per-key sequential lease, non-rollbackable quota reservation, and atomic batch consumption boundaries.
// Signing constructors REQUIRE a non-nil SessionGuard shared across all sessions for the same party/key
// (returning ErrMissingGuard if nil); SignSession acquires an exclusive key lease via AcquireKeyLease on StartBatch
// (returning ErrConcurrentSessionActive on concurrent sessions) and releases it on completion, fatal abort, or Zeroize.
// Hosts MUST call Zeroize() on abandoned sessions and durable guards MUST enforce a lease TTL.
// ReserveSession is idempotent per sessionID, so durable guards MUST enforce unique (keyContext, pathBytes, sessionID, batch)
// deduplication inside ConsumeBatch. batch < MaxBatches bounds are enforced by SignSession.
type SessionGuard interface {
	AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) (uint64, error)
	CheckKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64) error
	ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token, maxQ uint64) error
	ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64, batch uint32) error
	ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64) error
}

func NewInMemoryGuard() SessionGuard
func NewPureSignSession(share *KeyShare, sessionID [32]byte, msg, ctx []byte, guard SessionGuard) (SignSession, error)
func NewExternalMuSignSession(share *KeyShare, sessionID [32]byte, mu []byte, guard SessionGuard) (SignSession, error)

type PartyID uint8 // 1, 2, 3

type RoundMessage struct {
	SessionID [32]byte
	From      PartyID
	Phase     uint8
	Payload   []byte
}

// SuspectEvidence records non-aborting telemetry on rare global z1inf rejections or high z2 peer correlation.
type SuspectEvidence struct {
	Batch         uint32
	Slot          uint32
	Reason        string   // "z1_inf" or "z2_corr"
	Coord         uint16   // offending z1 coordinate index in [0, l*256) when Reason == "z1_inf" (1024 for ML-DSA-44, 1280 for ML-DSA-65)
	PartyContribs [3]int32 // exact per-party z1^(j)[Coord] values when Reason == "z1_inf"
	Z2Corr        float64  // remote peers' z2 uncentered cosine similarity when Reason == "z2_corr" (triggered at > 0.3; non-aborting)
}

// DKGSession drives the explicit 4-phase DKG state machine.
type DKGSession interface {
	Phase1CommitSeeds() (RoundMessage, error)                      // Broadcast com_seed
	Phase2RevealSeeds(p1 [2]RoundMessage) (RoundMessage, error)    // Compute EchoSeedComHash; reveal seeds & salts
	Phase3CommitT(p2 [2]RoundMessage) (RoundMessage, error)        // Verify echo & seed commitments, lock keyContext, sample bounded shares, broadcast com_T
	Phase4RevealT(p3 [2]RoundMessage) (RoundMessage, error)        // Compute EchoTComHash; reveal T & salt_T
	Finalize(p4 [2]RoundMessage) (*KeyShare, error)                // Verify echo & T commitments; aggregate pk, t0, tr
	Zeroize()
}

// SignSession drives strict per-key sequential 3-of-3 signing with atomic Consumed state.
type SignSession interface {
	StartBatch() (RoundMessage, error)                               // Round 1: CommitW
	AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error)
	ReplayRound2(batch uint32) (RoundMessage, error)
	AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error)
	CleanupErr() error
	Finalize(r3 [2]RoundMessage) (sig []byte, retry bool, err error) // Per-party verify + global check + fail-closed Verify
	SuspectEvents() []SuspectEvidence                                // Non-aborting host telemetry emitted on z1_inf or z2_corr > 0.3
	Zeroize()
}
```

---

## 9. `v0.5` Prototype Scope & Open Pre-Production Obligations

The source-based [threat model](THREAT_MODEL.md) and [pre-audit scope/evidence ledger](AUDIT_SCOPE.md) distinguish the current implementation from planned hardening. In particular, `PartyPublicT` is public for security analysis; the aggregate-only row in §3.3 does not establish zero-collusion strength when individual $T^{(i)}$ are available. The single-share estimates are attack-workload references, not proven security lower bounds. The library implements Round 2 accounting, lease fencing and native fuzz targets. Host evidence and audit confirmation remain open.

Building on the accepted `v0.4.4-proto-ready` `ML-DSA-65` implementation, `v0.5-proto-ready` extends the specification to **`ML-DSA-44`** (`MLDSA44`, targeting Solana `PQ Key Registry` and Tron `TIP-899`) with verified spectral screening, Rényi budgets, receiver norm bounds, exhaustive `MakeHint` contracts, and multi-profile wire/persistence layouts, ready for spec review and multi-profile Go implementation.

**Open Pre-Production Obligations** (must close before any production security claim):
1. Formal finite-precision `float64` / fixed-point sampling & norm rounding proof + constant-time sampling upgrade (`V-01`);
2. Full-transcript security composition covering opened/rejected commitments $w$;
3. Review [G-03](audit/G03_ESTIMATES.md) and justify the transfer of the i.i.d. primal/dual/hybrid estimates to **`ML-DSA-44`** ($\eta_{\text{share}} = 2$, $\widehat{B}_{\text{spec}} \le 580 - 10^{-3}$) and **`ML-DSA-65`** ($\eta_{\text{share}} \in \{1, 2\}$, $\widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$) spectrally conditioned share distributions;
4. End-to-end host verification of the durable non-rollbackable `Consumed` & `Q_sign` quota barrier (`ErrQuotaExhausted`, backed by a persistent `SessionGuard`), concrete DoS alerting/quarantine (**alert and isolate the party set on $N = 2$ or $3$ consecutive `ErrMaxBatchesExhausted` sessions** given honest `p_fail_model(32) ≈ 2.89e-5` on ML-DSA-44 and `3.17e-5` on ML-DSA-65-Default, or anomalous `"z1_inf"` / `"z2_corr"` `SuspectEvidence` rates), and Round 1/2/3 frame signing if transferable arbitration evidence is required.
