# Threshold ML-DSA (3-of-3) Protocol Specification

**English** | [简体中文](PROTOCOL_SPEC.zh-CN.md)

- **Document Status**: `v0.4.4-proto-ready` (incorporating Opus's fourth-round code-review acceptance `REVIEW-code-d0ce39f`: P1 fixes for Mode B single-party leakage boundary, versioned `KeyShare` persistence serialization, and Mode B `t0`/`tr` validation + XOR-split `K` byte-exact round-trip export; plus P2 guard/spec/cleanup hardening. Ready for Phase 3 host integration planning; NOT approved for production—open pre-production obligations remain tracked in §9)
- **Target Module**: `github.com/C18519898242/threshold-mldsa` (Standalone, pure I/O-free Go state-machine library)
- **Integration Target**: Planned for `mpc-node-api` and `go-mpc-sdk`, with unmodified `github.com/cloudflare/circl/sign/mldsa` as the reference verification oracle

---

## Changelog (`v0.4.2-proto-ready` -> `v0.4.4-proto-ready`)

| Review ID | Severity | Resolution Summary | Target Section |
| :--- | :---: | :--- | :--- |
| **`d0ce39f` P1/P2** | P1 + P2 (`v0.4.4`) | Disclosed Mode B single-party leakage (`0.352 bit/coeff`, ~992 bits) and forbade real-asset migration (`P1-1`); added versioned `KeyShare` binary persistence with strict algebraic/metadata load checks (`P1-2`); added Mode B import `t0`/`tr` verification + 3-way XOR-split `K` preservation for byte-for-byte export parity (`P1-3`); documented lease-TTL / abandoned-`Zeroize()` and `ConsumeBatch` deduplication contracts (`P2-A/B`), Round 3 non-echo host divergence (`P2-H`), `PackModQ` & full DKG/Derive/Sign wire layouts (`P2-F`), segregated `Phase` numbers (`11..12`, `21..24`, `31..33`), and `ErrSessionTerminated` (`P2-I`). | §2.1–§2.4, §4–§8 |
| **OP3-W1** | Note (`v0.4.3`) | Clarified that `"near-100% ErrMaxBatchesExhausted"` applies specifically to `z1` spike attacks; 2 colluding parties aligning `z2` signs within the `400,000` component-$L_2$ cap substantially degrade slot acceptance (e.g., from ~61% to ~10–20% per slot) rather than guaranteeing ~100% failure. | §2.1, §7.4 |
| **OP3-W2 + Telemetry** | Note (`v0.4.3`) | Clarified that `z1_inf` `SuspectEvidence` triggers ONLY on `z1` infinity-norm rejections (hint inflation alone produces zero `z1_inf` events); added lightweight non-aborting **`z2` peer correlation telemetry** (`Reason: "z2_corr"`): honest receivers compute the Pearson correlation coefficient between the two remote peers' `z2` vectors (honest std $\approx 0.026$) and emit a `SuspectEvidence` event whenever `corr > 0.3`. | §2.1, §7.4, §8, §9 |
| **Host Guard API** | Design (`v0.4.3`) | Added required pure-Go `SessionGuard` interface (`AcquireKeyLease`, `ReleaseKeyLease`, `ReserveSession`, `ConsumeBatch`, returning `ErrMissingGuard` when `nil`) with an in-memory `NewInMemoryGuard()` implementation for unit tests/demos so hosts (e.g., `mpc-node-api` ACID transactions) enforce §2.2 sequential leases, non-rollbackable quota, and `Consumed` boundaries without adding I/O coupling. | §2.2, §8 |

*(Prior `v0.4.1 -> v0.4.2` (`OP2-P1-A`, `OP2-P2-4`), `v0.4 -> v0.4.1` (`OP-P1-B`, `OP-P2-1..3`), and `v0.3 -> v0.4` (`R3-01`, `R3-02`, frozen `v0.4` P2 contracts) fixes remain preserved below.)*

---

## 1. Scope & Goals

This specification defines a post-quantum **3-of-3** threshold signature protocol aligned with **NIST FIPS 204 (ML-DSA)**, specializing the **Mithril (IACR ePrint 2026/013, *Efficient Threshold ML-DSA*)** construction to pure 3-of-3 additive secret sharing with unbalanced hyperball local rejection sampling.

### Core Design Goals

1. **Pure 3-of-3 Additive Secret Sharing**: Every signature requires all three parties $P_1, P_2, P_3$. No Lagrange interpolation or Replicated Secret Sharing (RSS) subset mapping is needed, eliminating coefficient blow-up.
2. **100% Standard FIPS 204 Verifier Compatibility**: Output signatures are **bit-for-bit compatible** with single-party ML-DSA signatures and pass unmodified `github.com/cloudflare/circl/sign/mldsa` verification.
3. **Scoped Parameter Support (`v0.4`)**: Enables **`ML-DSA-65`** under two experimental profiles (`ML-DSA-65-Default` with $\eta_{\text{share}}=2$, and opt-in `ML-DSA-65-ExportCompat` with $\eta_{\text{share}}=1$). `ML-DSA-44` and `ML-DSA-87` are **`UNSUPPORTED` in `v0.4`** until dedicated spectral bounds, Rényi budgets, and full `lattice-estimator` analyses are completed.
4. **Standard Private Key Export & Two-Way `circl` Cross-Verification**: Supported natively in `ML-DSA-65-ExportCompat` ($\eta_{\text{share}}=1$) and Mode B (Trusted Dealer / Import), while `ML-DSA-65-Default` exports an extended-format recovery key and verifies 100% standard output signatures via `circl`.
5. **Distributed Hardened Path Derivation (`chainPath`) & Per-Party Mnemonic Backup**: Supports deterministic per-party path derivation bound to immutable key-instance context so one root backup + public context restores all historical child addresses.
6. **Pure I/O-Free State Machine**: Zero HTTP, TLS, database, or filesystem coupling—only in-memory protocol round frames and explicit state transitions.

---

## 2. Security Model, Matrix & Trust Boundaries

### 2.1 Explicit Security Matrix (`v0.4`)

| Phase / Aspect | Security Model in `v0.4` | Explicit Scope & Caveats |
| :--- | :--- | :--- |
| **DKG (`Mode A`)** | **Semi-honest / trusted norm compliance** with Commit-Reveal + Echo rogue-key protection | Does **NOT** include lattice ZK range proofs for $\|s^{(i)}\|_\infty \le \eta_{\text{share}}$ or spectral compliance, and does **NOT** claim covert detection probability. Malicious DKG defense is deferred beyond `v0.4`. |
| **Signing (`Sign`)** | **Dishonest majority ($t_{\text{corrupt}} \le 2$)** active adversary (given valid `KeyShare` setup) | Combines 64-byte `EchoComHash` agreement-before-Round-3 (prevents false blame on equivocation between honest peers) with algebraic, component-$L_2$, and weighted-$L_2$ **Identifiable Abort** in Round 3. Per-party $\ell_\infty$ bounds (`650,000 / 110,000`) serve strictly as **overflow guards and malformed-response sanity bounds (NOT DoS protection)**; component-$L_2$ concentration bounds (`||z1^(j)||_2 <= 2,280,000`, `||z2^(j)||_2 <= 400,000`) catch full-budget `flat-z2` norm-stuffing attacks (`IdentifiableAbort(j)`). **Round 3 Non-Echo Asymmetry**: Round 3 does not perform an echo-hash round, so a malicious party can send distinct Round 3 responses causing one honest party to finish with a valid signature while another honest party retries (drawing fresh masks without nonce reuse) or hits `IdentifiableAbort`. **Inherent Residual DoS Risk**: because $\gamma_1 - \beta = 524{,}092 \approx 9.7\sigma_1$ and honest $E[h] \approx 53$ sits near $\omega = 55$, compliant responses cannot guarantee DoS attribution: `z1` spike attacks ($\le 649{,}999$) cause **near-100% `ErrMaxBatchesExhausted`**, while 2 colluding parties aligning `z2` signs within `||z2^(j)||_2 <= 400,000` **substantially degrade slot acceptance (e.g., from ~61% to ~10–20% per slot)** without triggering `IdentifiableAbort`. Defense relies on `SuspectEvidence` telemetry (`"z1_inf"` and `"z2_corr"`) and concrete host failure-rate alerting/quarantine (§7.4, §9). Host-signed Round 1 frames provide Round 1 provenance/equivocation evidence only; if third-party arbitration verifiability of `(w^(j), z^(j))` is required, hosts MUST sign **Round 1, Round 2, and Round 3** frames (still NOT a reliable broadcast protocol). |
| **Concurrency** | **Strict per-key sequential signing** | Concurrent signing sessions on the same `KeyShare` (or child `chainPath` share) are **disallowed in `v0.4`**. This restriction is enforced for **nonce / `Consumed` / quota state safety** (Commit-Reveal, `EchoComHash`, and self-computed $c$ already prevent ROS-style concurrency attacks). Same-process atomic `Consumed` state guards duplicate calls; rollback/snapshot/clone safety is conditional on a host-persisted non-rollbackable barrier. |
| **Query Budget** | **Per-key limit $Q_{\text{sign}} \le 2^{30}$ (Session-Reservation Model)** | Keyed independently by `(keyContext, pathBytes)` (using `pathBytes = uint32BE(0)` for the root key). Each new signing session atomically reserves **1 unit of $Q_{\text{sign}}$** (`ErrQuotaExhausted` if $\ge 2^{30}$) prior to Round 3; non-refundable across failures, disconnects, or restarts with a new `sessionID`. Up to `MaxBatches * K` slots inside one reserved session do NOT re-charge $Q_{\text{sign}}$, keeping $L \le \text{MaxBatches} \cdot K \cdot Q_{\text{sign}}$. |
| **Side-Channel / Timing** | **Non-constant-time floating-point sampling caveat** | `float64` Box-Muller / division sampling in `v0.4` is **NOT constant-time**; fixed-point / constant-time hardening is required before production. |
| **Static vs Adaptive** | **Static corruption assumed** | General adaptive security reductions are not claimed in `v0.4`. |

### 2.2 State, Quota & Nonce Safety Boundaries
- Every signing slot maintains a strict monotonic state machine:
  $$\texttt{Idle} \longrightarrow \texttt{R1Committed} \longrightarrow \texttt{R2Opened} \longrightarrow \texttt{Consumed}$$
- **Atomic Consumption, Quota & Rollback Boundary**:
  1. Each signing key identity `(keyContext, pathBytes)` (with `pathBytes = uint32BE(0)` for the root key) maintains its own non-rollbackable session counter capped at $Q_{\text{sign}} = 2^{30}$. Before emitting any Round 3 response in a session, the host **must reserve 1 unit of $Q_{\text{sign}}$** (`ErrQuotaExhausted` if exhausted; non-refundable across failures, disconnects, or new `sessionID` restarts).
  2. In addition, before reading $(s_1^{(i)}, s_2^{(i)})$ or computing $(z_1^{(i,m)}, z_2^{(i,m)})$ in Round 3 of any slot/batch inside that session, the slot state **must be atomically transitioned to `Consumed`**—session reservation NEVER permits reusing a consumed slot.
  3. **Idempotency vs. Batch Deduplication & Lease TTL**: `ReserveSession` is idempotent for the same `(keyContext, pathBytes, sessionID)` so retry batches within a session do not re-charge $Q_{\text{sign}}$; consequently, durable `SessionGuard` implementations **MUST** enforce uniqueness of `(keyContext, pathBytes, sessionID, batch)` inside `ConsumeBatch` (`ErrSlotAlreadyConsumed` on duplicates) and reject unreserved sessions—otherwise reusing a `sessionID` across sessions would bypass $Q_{\text{sign}}$. Moreover, retryable peer-validation failures leave an in-progress session open and its lease held; hosts **MUST** call `Zeroize()` on abandoned sessions and durable `SessionGuard` implementations **MUST** enforce a bounded lease TTL to avoid permanent key lockout after crashes.
  4. In-memory CAS/locks guard same-process reuse only; **preventing rollback, VM snapshot replay, process cloning, or alias/copy quota reset requires the host to commit durable non-rollbackable consumption and quota records keyed by `(keyContext, pathBytes)` before releasing Round 3 responses**.
- **Zeroizing $(y^{(i,m)}, \delta_{\text{frac}}^{(i,m)})$ is mandatory, NOT a substitute for `Consumed` state**.

### 2.3 Trusted Dealer Splitting & External Key Import Boundary (`Mode B`)
- Splitting a standard FIPS 204 private key $(s_1, s_2) \in [-4, 4]^D$ by drawing each coefficient triple uniformly from $\{(a, b, c) \in [-2, 2]^3 : a + b + c = s\}$ leaks conditional secret information **even to a single party**: assuming uniform $s \in [-4, 4]$, $I(s; s^{(1)}) = 0.352\text{ bit/coeff}$ ($\approx 992\text{ bits}$ across $D = 2816$ coefficients, roughly $1/3$ of the entropy, e.g., $s=4 \implies \Pr[s^{(1)}=2] = 1/2$), and $\approx 1.05\text{ bit/coeff}$ under 2-party collusion (roughly $2.8\text{ bit/coeff}$ remaining).
- Therefore, **`Mode B` MUST NOT be used to import or migrate real production asset keys**. In `v0.4`, `Mode B` is strictly scoped to **functional testing and native `circl` cross-verification** (real keys MUST be generated via `Mode A` DKG unless a future wide-smudging profile is introduced).

### 2.4 Transport, Commitment Size & Canonical `suiteID` / `signCtx` Framing
- **Transport**: Assumes authenticated, integrity-protected, replay-resistant peer channels (mTLS 1.3 + certificate identity binding in `mpc-node-api`).
- **Commitment Size**: Every commitment and echo hash uses **`SHAKE256(..., 64)`** (64 bytes / 512 bits).
- **Segregated `RoundMessage.Phase` Values**:
  - Path Derivation (`DeriveSession`): `11` (`CommitT`), `12` (`RevealT`);
  - DKG (`DKGSession`): `21` (`CommitSeeds`), `22` (`RevealSeeds`), `23` (`CommitT`), `24` (`RevealT`);
  - Signing (`SignSession`): `31` (`CommitW`), `32` (`RevealW`), `33` (`Respond`) — note that inside the `comWForSlot` hash digest of §7.4 Round 1, the bound round byte remains fixed at `uint8(1)`.
- **Canonical Wire & Context Serialization**:
  - Lengths, counters, batch/slot indices, and path elements use `uint32BE` (`uint32BE(len(walletInstanceID)) || walletInstanceID`); `profileID`, `partyID`, `round`, `phase`, and `msgMode` use `uint8`; all party indices in DKG, Derive, and Sign hashes are encoded as `uint8(i)`; all commitment salts (`salt_seed^(i)`, `salt_T^(i)`, `salt^(i,m)`) are **32 bytes**; wire signed polynomial coefficients in `Round3Msg` use canonical `int32LE`; **`PackModQ(VecK)` encodes $k \cdot n = 1536$ canonical integers in $[0, q)$ as `uint32BE` (`4` bytes each, `6144` bytes total)**.
  - **Layer Separation & Overflow Guards**: FIPS 204 `MPrime` strictly uses single-byte `uint8(len(ctx))` (with `len(ctx) <= 255`), NEVER general wire `uint32BE` length prefixes. Any `uint32` length or `ctr` overflow MUST return an error (`ErrCounterOverflow`), never truncate or wrap around.
- **Canonical `suiteID` & `parameterHash` Encoding (41-Byte Preimage -> 32-Byte Hash)**:
  $$\text{parameterHash} = \text{SHAKE256}\big(\text{uint8}(\text{profileID}) \parallel \text{uint32BE}(k) \parallel \text{uint32BE}(\ell) \parallel \text{uint32BE}(\eta_{\text{share}}) \parallel \text{uint32BE}(B_{\max}) \parallel \text{uint32BE}(\nu) \parallel \text{uint32BE}(r) \parallel \text{uint32BE}(r') \parallel \text{uint32BE}(K) \parallel \text{uint32BE}(\text{MaxBatches}) \parallel \text{uint32BE}(\log_2 Q_{\text{sign}}),\; 32\big)$$
  $$\text{suiteID} = \text{uint8}(\text{len}(\text{ver})) \parallel \text{"mldsa-tss/v4"} \parallel \text{uint8}(\text{profileID}) \parallel \text{uint8}(\text{len}(\text{samp})) \parallel \text{"drop2-f64-v1"} \parallel \text{parameterHash}$$
  where `profileID` is `1` (`MLDSA65Default`) or `2` (`MLDSA65ExportCompat`), producing 59-byte `suiteID`s with verified `parameterHash` golden vectors:
  - `MLDSA65Default`: `572fe8b3ebc13752cd8c07329d3945d7dcc2187544088f5114b77407198a6b54`
  - `MLDSA65ExportCompat`: `021bbaeafdbcd2cbdf997353d71879ae1af10e78132456e4ed0ddb80a067be0e`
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

| Parameter | ML-DSA-65 (`v0.4` Supported) | ML-DSA-44 (`v0.4` **UNSUPPORTED**) | ML-DSA-87 (`v0.4` **UNSUPPORTED**) |
| :--- | :---: | :---: | :---: |
| Matrix dimensions $(k, \ell)$ | $(6, 5)$ | $(4, 4)$ | $(8, 7)$ |
| Total dimension $D = 256(\ell+k)$ | $2816$ ($d_1 = 1280, d_2 = 1536$) | $2048$ | $3840$ |
| Standard secret bound $\eta$ | $4$ | $2$ | $2$ |
| Challenge weight $\tau$ | $49$ | $39$ | $60$ |
| $\beta = \tau \cdot \eta$ | $196$ | $78$ | $120$ |
| $\gamma_1$ | $2^{19} = 524288$ | $2^{17} = 131072$ | $2^{19} = 524288$ |
| $\gamma_2$ | $(q-1)/32 = 261888$ | $(q-1)/88 = 95232$ | $(q-1)/32 = 261888$ |
| Challenge seed size $|\tilde{c}|$ | $48\text{ B}$ | $32\text{ B}$ | $64\text{ B}$ |
| Max hint weight $\omega$ | $55$ | $80$ | $75$ |
| `PublicKeySize` / `SignatureSize` | $1952\text{ B}$ / $3309\text{ B}$ | $1312\text{ B}$ / $2420\text{ B}$ | $2592\text{ B}$ / $4627\text{ B}$ |

> **`v0.4` Policy on `ML-DSA-44` and `ML-DSA-87`**: Constructing/signing with `ML-DSA-44` or `ML-DSA-87` MUST return `ErrUnsupportedParameterSet`.

### 3.3 `ML-DSA-65` Verified 3-of-3 Parameter Profiles & Corrected Spectral Screening (`R2-01`)

#### Corrected Negacyclic Roots & Parseval Spectral Screening (`R2-01` Fix)
Let the **$2n$-th primitive roots of $-1$** (i.e. all $n=256$ roots of $X^n + 1 = 0$) be:
$$\zeta_j = e^{i\pi(2j+1)/n}, \qquad j = 0, \dots, n-1 \qquad (\zeta_j^n = e^{i\pi(2j+1)} = -1)$$
*(Note: `v0.2` erroneously used $e^{i\pi(2j+1)/(2n)}$, which satisfies $\zeta_j^n = \pm i \neq -1$ and fails to diagonalize negacyclic multiplication.)*

With the unnormalized negacyclic evaluation $p(\zeta_j) = \sum_{u=0}^{n-1} p_u \zeta_j^u$, define per-frequency weighted energy:
$$S_j = \frac{1}{\nu^2} \sum_{a=0}^{\ell-1} |s_{1,a}^{(i)}(\zeta_j)|^2 + \sum_{b=0}^{k-1} |s_{2,b}^{(i)}(\zeta_j)|^2, \qquad B_{\text{spec}}(s^{(i)}) := \sqrt{\tau \cdot \max_{0 \le j < n} S_j}$$
Under exact arithmetic, Parseval's identity in $R = \mathbb{Z}[X]/(X^n + 1)$ guarantees that for **ALL** FIPS 204 challenges $c$ ($\|c\|_2^2 = \tau = 49$):
$$\|(c s_1^{(i)}, c s_2^{(i)})\|_{\nu, 2}^2 = \frac{1}{n} \sum_{j=0}^{n-1} |c(\zeta_j)|^2 S_j \le \left(\max_{0 \le j < n} S_j\right) \cdot \frac{1}{n}\sum_{j=0}^{n-1} |c(\zeta_j)|^2 = \tau \max_{0 \le j < n} S_j = B_{\text{spec}}(s^{(i)})^2$$

- **Deterministic Finite-Precision Screening & Cross-Build Recovery Contract**:
  - **Conservativeness**: Implementations compute $\widehat{B}_{\text{spec}}(s^{(i)})$ using a single frozen pure-Go IEEE-754 `float64` **length-$2n$ ($512$-point) zero-padded radix-2 Cooley-Tukey FFT evaluated at odd indices $2j+1$** with a precomputed frozen twiddle table and fixed butterfly order, enforcing $\widehat{B}_{\text{spec}}(s^{(i)}) \le B_{\max} - 10^{-3}$.
  - **Recovery Consistency**: Because future compilers/CPUs/FMA flags can alter floating-point rounding right near a boundary, **deterministic recovery MUST NOT rely solely on re-running FFT screening from `ctr = 0`**. Instead, `KeyShare` and backup metadata persist the selected `ctr` (`rootCtr` / per-path `ctr`), allowing recovery to regenerate the exact share at `ctr` and verify $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$ directly (alongside cross-build golden vectors for the frozen FFT).
- **Mandatory `R2-01` Unit-Test Regression Vector** ($n=256, \tau=49, s_1=0$):
  - Single nonzero $s_2$ polynomial $s(X) = -2 + X^{64} - X^{128} - X^{192}$;
  - Challenge $c(X) = \sum_{j=0}^{15} X^j (-1 + X^{128} - X^{192}) + X^{16}$ (weight 49);
  - Exact negacyclic integer convolution norm $= \sqrt{599} \approx 24.474477 \le B_{\text{spec}} \approx 24.903531$ (whereas the broken `v0.2` formula gave $23.017165 < 24.474477$).

#### Profile Comparison & Experimental Budgets ($Q_{\text{sign}} \le 2^{30}$)

| Property / Metric | `ML-DSA-65-Default` (**Primary**) | `ML-DSA-65-ExportCompat` (**Opt-in**) |
| :--- | :--- | :--- |
| **Share distribution & deterministic screening** | Uniform $[-2, 2]$ ($\eta_{\text{share}} = 2$), $\widehat{B}_{\text{spec}} \le 690 - 10^{-3}$ | Ternary $\{-1, 0, 1\}$ ($\eta_{\text{share}} = 1$), $\widehat{B}_{\text{spec}} \le 405 - 10^{-3}$ |
| **Corrected-root screening pass rate & support min-entropy change** *(10k MC; NOT a full lattice bound)* | $98.03\%$ ($\approx 0.0287\text{ bits}$) | $98.72\%$ ($\approx 0.0186\text{ bits}$) |
| **Standard single-party ML-DSA-65 ($\eta=4$) reference** *(same simplified primal-uSVP/GSA sanity check)* | $\beta_{\text{BKZ}} \approx 624$ (~182.2 bit classical core-SVP) | $\beta_{\text{BKZ}} \approx 624$ (~182.2 bit classical core-SVP) |
| **2-party collusion heuristic workload** *(simplified primal-uSVP/GSA on unconditioned shares; dual/hybrid & conditioned-share `lattice-estimator` still pending)* | $\beta_{\text{BKZ}} \approx 566$ (~165.3 bit leading, **~17 bit below standard ML-DSA-65** / ~179.6 bit w/ $\log_2(8d)$) | $\beta_{\text{BKZ}} \approx 519$ (~151.5 bit leading, **~31 bit below standard ML-DSA-65** / ~165.8 bit w/ $\log_2(8d)$ — **reduced security**) |
| **No-collusion aggregated secret strength** *(same primal-uSVP/GSA sanity check against standard ML-DSA-65 ~182.2 bit)* | Sum of 3 uniform $[-2, 2]$ shares (variance $6$, close to standard $\eta=4$ variance $6.67$) | Sum of 3 ternary shares (variance $2$): **$\beta_{\text{BKZ}} \approx 566$ (~165.3 bit leading, ~17 bit below standard ML-DSA-65 even with zero collusion)** |
| **Unbalancing factor $\nu$** | $6$ | $6$ |
| **Continuous rejection radius $r$ / outer sampling radius $r'$** | $r = 480{,}000$ / $r' = 480{,}195$ | $r = 470{,}000$ / $r' = 470{,}115$ |
| **Parallel slots $K$ / `MaxBatches`** | $K = 16$ / `MaxBatches = 32` | $K = 10$ / `MaxBatches = 16` |
| **Max local attempts $L = \text{MaxBatches} \cdot K \cdot Q_{\text{sign}}$ ($Q_{\text{sign}} = 2^{30}$)** | $L = 512 \cdot 2^{30} = 2^{39}$ | $L = 160 \cdot 2^{30}$ |
| **Ideal expansion $M = (r'/r)^D$ / ideal single-party accept $1/M$** | $M = 3.139$ ($1/M = 0.319$) | $M = 1.992$ ($1/M = 0.502$) |
| **Spherical-cap $\phi$ & $\log_2(\epsilon)$** | $\phi = 3.547$, $\log_2(\epsilon) = -173.6$ | $\phi = 3.527$, $\log_2(\epsilon) = -175.6$ |
| **Local ideal real-number $z$/ABORT composition bound** *(does NOT cover opened/rejected $w$ or `float64` error)* | $L \log_2(1 + \epsilon/(M-1)) \approx \mathbf{2^{-135.1}\text{ bits}}$ | $L \log_2(1 + \epsilon/(M-1)) \approx \mathbf{2^{-137.7}\text{ bits}}$ |
| **Theorem A.1 additive smoothing diagnostic** *(heuristic reference from Mithril Appendix A.1; NOT a complete `v0.4` bound)* | $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon} \approx \mathbf{2^{-131.8}}$ | $L \cdot \frac{3M-2}{M-1} \cdot \frac{2\epsilon}{1-\epsilon} \approx \mathbf{2^{-135.2}}$ |
| **Receiver integer norm bound** ($\delta_{\text{round}} = 19.8214$) | Weighted $L_2$: $\|(z_1^{(j)}, z_2^{(j)})\|_{\nu, 2} \le 480{,}020$; Component $L_2$: $\|z_1^{(j)}\|_2 \le 2{,}280{,}000$ ($\le 2^{-128.7}$/slot), $\|z_2^{(j)}\|_2 \le 400{,}000$ ($\le 2^{-103.9}$/slot); Overflow/sanity $\ell_\infty$: $\|z_1^{(j)}\|_\infty \le 650{,}000$, $\|z_2^{(j)}\|_\infty \le 110{,}000$; combined honest false-blame $\le 2^{-99.60}$/slot ($\le 2^{-60.60}$/lifetime) | Weighted $L_2$: $\|(z_1^{(j)}, z_2^{(j)})\|_{\nu, 2} \le 470{,}020$; Component $L_2$: $\|z_1^{(j)}\|_2 \le 2{,}280{,}000$ ($\le 2^{-173.1}$/slot), $\|z_2^{(j)}\|_2 \le 400{,}000$ ($\le 2^{-152.4}$/slot); Overflow/sanity $\ell_\infty$: $\|z_1^{(j)}\|_\infty \le 650{,}000$, $\|z_2^{(j)}\|_\infty \le 110{,}000$; combined honest false-blame $\le 2^{-104.42}$/slot ($\le 2^{-67.10}$/lifetime) |
| **Honest-execution model extrapolation** *(ideal sphere + uniform $w, t_0$; NOT valid for malicious aborts)* | $E[h] \approx 53.3$, `p_slot ≈ 0.0200`, `p_batch ≈ 0.277`, `p_fail_model(32) ≈ 3.17e-5` | $E[h] \approx 52.8$, `p_slot ≈ 0.0820`, `p_batch ≈ 0.575`, `p_fail_model(16) ≈ 1.14e-6` |
| **Round 3 `int32` wire size** *(11,264 B / accepted slot)* | ~57.5 KB avg / 180.2 KB max per frame (~115 KB avg / 360 KB max 2-peer egress per batch) | ~56.5 KB avg / 112.6 KB max per frame (~113 KB avg / 225 KB max 2-peer egress per batch) |
| **Standard FIPS 204 Verify compatibility** | **100% compatible** | **100% compatible** |
| **4032B Standard `PackLeqEta` private key export** | Extended export format only ($s \in [-6, 6]$) | **Native 4032B FIPS 204 export** ($s \in [-3, 3] \subseteq [-4, 4]$) |

> **Security Strength Caveat (`OP-P1-B`)**: Neither 3-of-3 profile equals the full secret-key strength of standard single-party ML-DSA-65 ($\eta=4, \beta_{\text{BKZ}} \approx 624, \sim 182.2\text{ bit}$). In particular, `ML-DSA-65-ExportCompat` ($\eta_{\text{share}}=1$) drops to ~165.3 bit even against external attackers with zero collusion, and ~151.5 bit under 2-party collusion. Therefore, `ML-DSA-65-Default` remains the **primary** profile, while `ML-DSA-65-ExportCompat` is restricted strictly to testing and migration setups (not recommended as a default).

---

## 4. Key Generation Protocols (`KeyGen`)

### 4.1 Mode A: Dealerless 3-of-3 DKG (Explicit 4 Phases)

**Inputs**: `profile` (`MLDSA65Default` or `MLDSA65ExportCompat`), `walletInstanceID`, ordered `partyIDs = [1, 2, 3]`, `sessionID` (32B), party index $i \in \{1, 2, 3\}$, and optional `rootSeed^{(i)}` (32B).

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
  - `Phase 24` (`RevealT`, `6240 B`): `PackModQ(T^(i)) (6144B) || salt_T^(i) (32B) || EchoTComHash (64B)`

> **Recovery Invariant (`F-01`)**: Mnemonic recovery MUST preserve the original public context (`suiteID, profileID, parameterHash, walletInstanceID, orderedPartyIDs, rho, chainCode`) stored with the wallet metadata.

### 4.2 Mode B: Trusted Dealer Splitting & External Standard Key Import
- Splits 32B seed $\xi$ or 4032B expanded FIPS 204 $\text{sk} = (\rho \parallel K \parallel tr \parallel s_1 \parallel s_2 \parallel t_0)$ into 3 additive integer shares in $[-2, 2]$ passing `MLDSA65Default` spectral screening.
- **Import Validation & `K` Preservation**: `SplitStandardPrivateKey` MUST expand $A = \text{ExpandA}(\rho)$, recompute $t = A s_1 + s_2 \pmod q$, $(t_1, t_0') = \text{Power2Round}(t)$, $\text{pk}' = \text{PackPK}(\rho, t_1)$, and $tr' = \text{SHAKE256}(\text{pk}', 64)$, rejecting malformed keys if $t_0' \neq t_0$ or $tr' \neq tr$. It 3-way XOR-splits the original `K` into `prfKeyShare` ($K^{(1)}, K^{(2)} \xleftarrow{\$} \{0,1\}^{256}$, $K^{(3)} = K \oplus K^{(1)} \oplus K^{(2)}$) so re-exporting restores the exact original 4032B key byte-for-byte.
- **Scope**: Strictly limited to functional testing and `circl` cross-verification; **MUST NOT** be used to migrate real production keys (Section 2.3).

### 4.3 Local Persistent `KeyShare` Structure & Binary Persistence
- **Secret Fields** (encrypted at rest; zeroized after use): `s1Share`, `s2Share` (signed integers bounded by $\pm \eta_{\text{share}}$), `prfKeyShare` ($K^{(i)}$, 32B — **NOT used during MPC signing**, which draws fresh `crypto/rand` nonces; retained solely for FIPS 204 `K` synthesis/restoration on full private-key export), optional `rootSeed` (32B).
- **Public Metadata & Context**: `origin` (exposed read-only via `Origin() KeyOrigin`: `1=ModeADKG`, `2=ModeADerive`, `3=ModeBImport`), `suiteID`, `profileID`, `parameterHash` (`[32]byte`), `walletInstanceID`, `orderedPartyIDs`, `partyID`, `shareCtr` (`uint32` — `rootCtr` for root shares, `pathCtr` for derived child shares), `path`, `pathBytes`, `rho`, `chainCode`, `keyContext`, `t1`, `t0`, `tr`, `pk`, `pkHash` (`SHAKE256(pk, 64)`), `partyPublicT` (`[3]VecK`).
- **Versioned Canonical Persistence (`MLDSAKS1` v1)**: Hosts persist `(*KeyShare).MarshalBinary()` encrypted at rest (`"MLDSAKS1" || uint8(1) || uint8(profile) || uint8(origin) || uint8(partyID) || uint8(flags) || uint32BE(shareCtr) || lenPrefixed(walletInstanceID) || lenPrefixed(pathBytes) || rho || chainCode || keyContext || pk || tr || PackModQ(T^(1..3)) || int8Vec(s1) || int8Vec(s2) || prfKeyShare [|| rootSeed if flags&1]`). `UnmarshalKeyShare` rejects trailing/truncated bytes, out-of-range coefficients (`> eta_share`), non-canonical paths, inconsistent origin/seed flags, `keyContext` / child `rho` derivation mismatches, invalid `rootSeed` values that do not deterministically regenerate `(s1Share, s2Share, prfKeyShare)` at `ShareCtr`, $A s_1^{(i)} + s_2^{(i)} \not\equiv T^{(i)} \pmod q$, or mismatched `PK`/`TR`.

---

## 5. Private Key Export & Native `circl` Cross-Verification

1. Gather $(s_1^{(i)}, s_2^{(i)}, K^{(i)})$, validate public-context consistency (including canonical `PathBytes`, `PK == Pack(rho, t1)`, `TR == SHAKE256(PK, 64) == PKHash`, root `keyContext` or child `rho_path` derivation), sum over $\mathbb{Z}$ ($s_1 = \sum s_1^{(i)}, s_2 = \sum s_2^{(i)}$), verify per-party $|s^{(i)}|_\infty \le \eta_{\text{share}}$, $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$, and $\text{Power2Round}(\sum T^{(i)}) == (t_1, t_0)$, and synthesize/restore the 32B FIPS 204 `K` field:
   - **Mode A (`KeyOriginModeADKG` / `KeyOriginModeADerive`)**:
     $$K = \text{SHAKE256}\big(\text{"mldsa-tss/export-K/v4"} \parallel \text{keyContext} \parallel \text{pathBytes} \parallel K^{(1)} \parallel K^{(2)} \parallel K^{(3)},\; 32\big)$$
   - **Mode B (`KeyOriginModeBImport`)**:
     $$K = K^{(1)} \oplus K^{(2)} \oplus K^{(3)}$$
     guaranteeing bit-for-bit restoration of the originally imported 4032B FIPS 204 private key (including deterministic `SignTo` parity).
2. If $\|s_1\|_\infty, \|s_2\|_\infty \le \eta$ (`ML-DSA-65-ExportCompat` and `Mode B`), pack standard 4032B FIPS 204 expanded key $\text{sk}_{\text{std}}$; otherwise reject standard encoding (`ErrExceedsStandardEta`) and export using the explicit signed-`int8` Extended Recovery Format (`"MLDSAXK1"`, strictly enforcing $|s| \le 3\eta_{\text{share}}$, $t_0 \in (-4096, 4096]$, canonical `PathBytes`, child $\rho$, and algebraic `t0`/`tr` consistency on unmarshal).
3. Verify 100% of MPC signatures via unmodified `circl` `mldsa65.Verify`, plus full `UnmarshalBinary` + two-way `SignTo`/`Verify` loop for `ExportCompat` and `Mode B`.

---

## 6. Distributed Hardened Path Derivation (`chainPath`) & Mnemonic Backup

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
     Broadcast wire `Payload` (`6240 B`): `PackModQ(T_path^(i)) (6144B) || salt_T^(i) (32B) || EchoTComHash_path (64B)`.
   - **Finalize**: Verify `EchoTComHash_path` (`ErrEquivocationDetected`), verify all $\text{com}_{T,\text{path}}^{(j)}$ (`IdentifiableAbort(j)`), aggregate child `PK`, `T1`, `T0`, `TR`, and `PartyPublicT`.

---

## 7. 3-of-3 Threshold Signing (`Sign`)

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
- **Mandatory Vectors**: (1) `w=523776, (w1,w0)=(1,0), f=261888 => h=1`; (2) `w=8118529=q-gamma2, (w1,w0)=(0,-261888), f=0 => h=0`. In addition, Phase 2 unit tests MUST run an exhaustive verification over all $q = 8{,}380{,}417$ values of $w \in \mathbb{Z}_q$ confirming `MakeHintFromLowBits` matches `MakeHintFIPS` and `UseHint` (including `w1` wrap-around between `15` and `0`, boundary `z0 = q - gamma2`, and negative control `f = gamma2 + 1`).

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
     - After atomically marking the slot `Consumed`, compute the **exact integer response directly**:
       $$z^{(i,m)} := y^{(i,m)} + v^{(i,m)} \in \mathbb{Z}^D$$
       *(The prototype **ALWAYS outputs $z^{(i,m)} = y^{(i,m)} + v^{(i,m)}$ directly and NEVER re-rounds `float64(z) + delta_frac`**; `v0.2`'s claim that `floor(float64(z) + delta_frac + 0.5) == y + v` was refuted in IEEE-754 at `y_tilde = nextafter(1.5, -inf)`.)*
     - Compute the finite-precision latent approximation $\tilde{z}_{\text{approx}}^{(i,m)} = \text{float64}(z^{(i,m)}) + \delta_{\text{frac}}^{(i,m)}$ solely for evaluating the norm test $\|\tilde{z}_{\text{approx}}^{(i,m)}\|_{\nu, 2} \le r$, then **immediately zeroize** $(y^{(i,m)}, \delta_{\text{frac}}^{(i,m)})$.
  4. **Receiver Bound**: Receivers check canonical integer weighted $L_2$ norm $\|z^{(j,m)}\|_{\nu, 2} \le r + 20$, component $L_2$ concentration bounds $\|z_1^{(j,m)}\|_2 \le 2{,}280{,}000$ and $\|z_2^{(j,m)}\|_2 \le 400{,}000$, and overflow/sanity $\ell_\infty$ bounds $|z_1^{(j,m)}| \le 650{,}000$ and $|z_2^{(j,m)}| \le 110{,}000$ without altering honest parties' Round 3 hyperball rejection domain.

> **Open `V-01` Proof Status**: **Layer A (ideal real-number flow) is aligned; `V-01` remains OPEN at the finite-precision and full-transcript level.** Specifically, before any production claim: (1) PRNG discretization, Box-Muller `float64` approximation, and `float64` norm/sum rounding error must be formally bounded inside the total query budget; (2) full-transcript simulation must compose opened/rejected commitments $w^{(i)}$ (distinguishing rejected-commitment indistinguishability from posterior share Hint-MLWE) rather than citing only the local $z$/ABORT Rényi bound.

### 7.4 Complete 3-Round Signing Flow

1. **Round 1 (`Phase 31`: `CommitW`)**: Run Layer B Steps 1–2 for all $K$ slots, transition slots to `R1Committed`, sample 32-byte $\text{salt}^{(i,m)}$, and broadcast 64-byte commitments:
   $$\text{com}^{(i,m)} = \text{SHAKE256}\big(\text{"mldsa-tss/sign-r1/v4"} \parallel \text{signCtx} \parallel \text{uint32BE}(b) \parallel \text{uint32BE}(m) \parallel \text{uint8}(1) \parallel \text{uint8}(i) \parallel \text{salt}^{(i,m)} \parallel \text{PackModQ}(w^{(i,m)}),\; 64\big)$$
   Wire `Payload` (`4 + 64K B`): `uint32BE(b) || com^(i,0) || ... || com^(i,K-1)`.
2. **Round 2 (`Phase 32`: `RevealW + EchoComHash`)**: Compute and broadcast 64-byte echo:
   $$\text{EchoComHash} = \text{SHAKE256}\big(\text{"mldsa-tss/sign-echo/v4"} \parallel \text{signCtx} \parallel \text{uint32BE}(b) \parallel \text{Commitments}^{(1)} \parallel \text{Commitments}^{(2)} \parallel \text{Commitments}^{(3)},\; 64\big)$$
   where $\text{Commitments}^{(j)} = \text{com}^{(j,0)} \parallel \dots \parallel \text{com}^{(j,K-1)}$ (exact concatenation of $K$ 64-byte commitments in ascending slot order, $64K$ bytes per party). Wire `Payload` (`68 + 6176K B`): `uint32BE(b) || EchoComHash (64B) || slot[0..K-1]: (salt^(i,m) (32B) || PackModQ(w^(i,m)) (6144B))`. Upon receiving peers' Round 2 messages: verify `EchoComHash` agreement (`ErrEquivocationDetected`), verify all $\text{com}^{(j,m)}$ (`IdentifiableAbort(j)`), transition slots to `R2Opened`, aggregate $w^{(m)} = \sum w^{(j,m)} \pmod q$, compute $(w_1^{(m)}, w_0^{(m)}) = \text{DecomposeFIPS}(w^{(m)}, \gamma_2)$, and derive the **exact FIPS 204 48-byte challenge seed** (no custom fields appended!):
   $$\tilde{c}^{(m)} = \text{SHAKE256}\big(\mu \parallel \text{PackW1}(w_1^{(m)}),\; 48\big),\qquad c^{(m)} = \text{SampleInBall}(\tilde{c}^{(m)}, 49)$$
3. **Round 3 (`Phase 33`: `Respond & Reject`)**: Atomically transition batch slots to `Consumed` before reading secrets; compute exact integer $z^{(i,m)} = y^{(i,m)} + c^{(m)} s^{(i)}$, evaluate $\|\tilde{z}_{\text{approx}}^{(i,m)}\|_{\nu,2} \le r$, zeroize $(y^{(i,m)}, \delta_{\text{frac}}^{(i,m)})$, and broadcast wire `Payload`: `uint32BE(b) || slot[0..K-1]: (uint8(0) if rejected, OR uint8(1) || int32LE(z1^(i,m)) (5120B) || int32LE(z2^(i,m)) (6144B) if accepted)`.
   - *Round 3 Non-Echo Note (`P2-H`)*: Round 3 has no echo round; a malicious peer may send differing Round 3 frames so one honest peer finishes with a valid signature while another honest peer retries (re-sampling fresh masks—no nonce reuse) or triggers `IdentifiableAbort`. Hosts should either share the completed public signature or terminate/call `Zeroize()` on the lagging session.
4. **Finalize / Combine (`R3-02` & Overflow-Safe `int64` Norm Check)**:
   Iterate deterministically over **all** slots `m = 0 .. K-1`:
   ```text
   for m = 0 .. K-1:
       if any peer reported Accepted == false:
           continue // normal local rejection
       // Per-party overflow-safe integer norm check (R = r + 20) & algebraic check:
       // 1) Widen each int32 coeff to int64 FIRST (never abs(int32));
       // 2) Pre-check |z1_j| <= 650,000 and |z2_j| <= 110,000 for all coordinates
       //    (overflow guard & malformed-response sanity bound; NOT DoS protection);
       // 3) Check int64: sum1 = sum(z1_j^2) <= 2,280,000^2, sum2 = sum(z2_j^2) <= 400,000^2,
       //    and sum1 + 36*sum2 <= 36*R^2 (no int64 overflow; catches full-budget flat-z2 norm stuffing);
       // 4) Check A*z1^(j,m) + z2^(j,m) == w^(j,m) + c^(m)*T^(j) (mod q).
       if any per-party check fails for party j:
           return IdentifiableAbort(j)

       // Compute Pearson correlation between the two remote peers' z2 vectors (non-aborting telemetry):
       if corr := pearsonCorr(z2_peer1, z2_peer2); corr > 0.3 {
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

   - **Receiver Bounds, False-Blame Rates & Inherent Unattributable DoS Risk (`OP2-P1-A`, `OP3-W1/W2`)**:
     - The per-party $\ell_\infty$ limits (`650,000 / 110,000`) are strictly **overflow guards and malformed-response sanity bounds (NOT DoS protection)**: because $\gamma_1 - \beta = 524{,}092 \approx 9.7\sigma_1$, any $\ell_\infty$ cap high enough to avoid false-blaming honest parties permits single-coordinate spikes inside the cap. Component-$L_2$ concentration bounds (`||z1^(j)||_2 <= 2,280,000`, `||z2^(j)||_2 <= 400,000`) deterministically trigger `IdentifiableAbort(j)` on full-budget `flat-z2` norm-stuffing attacks.
     - Under Layer A (including $0.5$ rounding margin and spherical-cap terms), combined honest per-party false-blame across $\ell_\infty$ + component-$L_2$ checks is: `ML-DSA-65-Default`: $\le 2^{-99.68}$ ($\ell_\infty$), $\le 2^{-103.87}$ ($\|z_2\|_2$), $\le 2^{-128.72}$ ($\|z_1\|_2$) — combined **$\le 2^{-99.60}$/slot** and **$\le 2^{-60.60}$** over $L = 2^{39}$; `ML-DSA-65-ExportCompat`: $\le 2^{-104.42}$ ($\ell_\infty$), $\le 2^{-152.41}$ ($\|z_2\|_2$), $\le 2^{-173.09}$ ($\|z_1\|_2$) — combined **$\le 2^{-104.42}$/slot** and **$\le 2^{-67.10}$** over $L = 160 \cdot 2^{30}$.
     - **Inherent Residual DoS Risk & Telemetry Scope**: Under 100%-compliant responses without triggering `IdentifiableAbort`, `z1` spike attacks ($\le 649{,}999$) cause **near-100% `ErrMaxBatchesExhausted`**, whereas 2 colluding parties aligning `z2` signs within `||z2^(j)||_2 <= 400,000` substantially degrade slot acceptance (e.g., from ~61% to ~10–20% per slot). Crucially, **`"z1_inf"` `SuspectEvidence` triggers ONLY on `z1` infinity-norm rejections**—hint-weight inflation alone produces zero `"z1_inf"` events, so an absence of `"z1_inf"` events MUST NOT be interpreted as absence of attack. To help surface colluding hint-inflation attacks, honest receivers additionally compute the Pearson correlation coefficient between the two remote peers' `z2` vectors (honest std $\approx 0.026$) and emit non-aborting **`"z2_corr"` `SuspectEvidence`** whenever `corr > 0.3`. If third-party arbitration verifiability of `(w^(j), z^(j))` is required, hosts must sign **Round 1, Round 2, and Round 3** frames.
   - **Self-Verification Interface (`OP2-P2-4`)**: Verified against locked `github.com/cloudflare/circl v1.6.5` (`sign/mldsa/mldsa65/dilithium.go`) that `mldsa65.Verify(pk, msg, ctx, sig)` and `mldsa65.SignTo` are exported while **neither** `VerifyMu` nor `ComputeMu` is exported. Therefore `VerifyFIPS204` uses `mldsa65.Verify` for Pure ML-DSA mode and implements both standard FIPS 204 `ComputeMu` and `VerifyMu(pk, mu, sig)` (`ML-DSA.Verify_internal`) internally for External-$\mu$ mode, cross-testing `VerifyMu(pk, ComputeMu(tr, msg, ctx), sig)` against `circl v1.6.5`'s `mldsa65.Verify(pk, msg, ctx, sig)` to guarantee bit-exact equivalence.

---

## 8. Go Pure State-Machine API Draft

```go
package mldsa

import "errors"

type Profile uint8

const (
	MLDSA65Default Profile = iota + 1 // eta_share=2, B_max=690, r=480000, r'=480195, K=16, MaxBatches=32
	MLDSA65ExportCompat               // eta_share=1, B_max=405, r=470000, r'=470115, K=10, MaxBatches=16 (opt-in)
	MLDSA44                           // Returns ErrUnsupportedParameterSet in v0.4
	MLDSA87                           // Returns ErrUnsupportedParameterSet in v0.4
)

var (
	ErrUnsupportedParameterSet   = errors.New("mldsa: parameter set unsupported in v0.4")
	ErrContextTooLong            = errors.New("mldsa: context string exceeds 255 bytes")
	ErrInvalidMuLength           = errors.New("mldsa: external mu must be 64 bytes")
	ErrEquivocationDetected      = errors.New("mldsa: peer commitment echo mismatch (equivocation)")
	ErrSlotAlreadyConsumed       = errors.New("mldsa: signing slot already consumed")
	ErrQuotaExhausted            = errors.New("mldsa: per-key query quota exhausted")
	ErrMaxBatchesExhausted       = errors.New("mldsa: max signing batches exhausted")
	ErrInternalSelfVerifyFailed  = errors.New("mldsa: internal self-verify failed")
	ErrMissingRootSeed           = errors.New("mldsa: deterministic path derivation requires root seed")
	ErrEmptyPath                 = errors.New("mldsa: derivation path must not be empty")
	ErrCounterOverflow           = errors.New("mldsa: uint32 counter or length overflow")
	ErrExceedsStandardEta        = errors.New("mldsa: summed share exceeds standard FIPS 204 eta")
	ErrMissingGuard              = errors.New("mldsa: non-nil shared SessionGuard is required")
	ErrConcurrentSessionActive   = errors.New("mldsa: another signing session is already active for this key")
	ErrInvalidMessage            = errors.New("mldsa: invalid protocol message")
	ErrSessionTerminated         = errors.New("mldsa: session already completed or aborted")
)

type KeyOrigin uint8

const (
	KeyOriginModeADKG    KeyOrigin = 1
	KeyOriginModeADerive KeyOrigin = 2
	KeyOriginModeBImport KeyOrigin = 3 // functional testing & circl cross-verify only
)

func (k *KeyShare) Origin() KeyOrigin
func (k *KeyShare) MarshalBinary() ([]byte, error)
func UnmarshalKeyShare(data []byte) (*KeyShare, error)

// SessionGuard enforces §2.2 per-key sequential lease, non-rollbackable quota reservation, and atomic batch consumption boundaries.
// Signing constructors REQUIRE a non-nil SessionGuard shared across all sessions for the same party/key
// (returning ErrMissingGuard if nil); SignSession acquires an exclusive key lease via AcquireKeyLease on StartBatch
// (returning ErrConcurrentSessionActive on concurrent sessions) and releases it on completion, fatal abort, or Zeroize.
// Hosts MUST call Zeroize() on abandoned sessions and durable guards MUST enforce a lease TTL.
// ReserveSession is idempotent per sessionID, so durable guards MUST enforce unique (keyContext, pathBytes, sessionID, batch)
// deduplication inside ConsumeBatch. batch < MaxBatches bounds are enforced by SignSession.
type SessionGuard interface {
	AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) error
	ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte)
	ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, maxQ uint64) error
	ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, batch uint32) error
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
	Coord         uint16   // offending z1 coordinate index in [0, 1280) when Reason == "z1_inf"
	PartyContribs [3]int32 // exact per-party z1^(j)[Coord] values when Reason == "z1_inf"
	Z2Corr        float64  // remote peers' z2 Pearson correlation when Reason == "z2_corr" (triggered at > 0.3)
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
	AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error)          // Round 2: RevealW + EchoComHash
	AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error)          // Verify echo & coms, mark Consumed, zeroize y/delta, local check
	Finalize(r3 [2]RoundMessage) (sig []byte, retry bool, err error) // Per-party verify + global check + fail-closed Verify
	SuspectEvents() []SuspectEvidence                                // Non-aborting host telemetry emitted on z1_inf or z2_corr > 0.3
	Zeroize()
}
```

---

## 9. `v0.4.3` Phase 2 Prototype Scope & Open Pre-Production Obligations

Following `2026-12-08-crypto-review-v04` and Opus's three review rounds, `v0.4.3-proto-ready` resolves all identified P1 and P2 specification gaps (with `z1` vs `z2` residual DoS scope, `"z1_inf"` vs `"z2_corr"` telemetry boundaries, and `SessionGuard` cleanly defined) and is cleared for **Phase 2 synthetic-data Go prototyping** (ring arithmetic, deterministic state transitions, boundary/alias/overflow/exhaustive-`MakeHint` regression vectors, and `circl` interoperability).

**Open Pre-Production Obligations** (must close before any production security claim):
1. Formal finite-precision `float64` / fixed-point sampling & norm rounding proof + constant-time sampling upgrade (`V-01`);
2. Full-transcript security composition covering opened/rejected commitments $w$;
3. Fixed-version `lattice-estimator` primal/dual/hybrid evaluation—explicitly including hybrid and dual attacks on both ternary ($\eta_{\text{share}} = 1$) and $\eta_{\text{share}} = 2$ spectrally conditioned share distributions ($\widehat{B}_{\text{spec}} \le B_{\max} - 10^{-3}$);
4. End-to-end host verification of the durable non-rollbackable `Consumed` & `Q_sign` quota barrier (`ErrQuotaExhausted`, backed by a persistent `SessionGuard`), concrete DoS alerting/quarantine (**alert and isolate the party set on $N = 2$ or $3$ consecutive `ErrMaxBatchesExhausted` sessions** given honest `p_fail_model(32) ≈ 3.17e-5`, or anomalous `"z1_inf"` / `"z2_corr"` `SuspectEvidence` rates), and Round 1/2/3 frame signing if transferable arbitration evidence is required.
