# Threat model

**English** | [简体中文](THREAT_MODEL.zh-CN.md)

Status: pre-audit preparation, updated 2026-12-12. This document describes `6b5c351` (plus subsequent Stage 1 batch 2 follow-up hardening; `27d0057` was the initial baseline, unchanged in `9210b84`). It is not a completed security proof or an independent audit result. Open obligations and evidence requirements are tracked in [AUDIT_SCOPE.md](AUDIT_SCOPE.md).

## 1. Assets and boundaries

Protect each party's `s1Share`, `s2Share`, `prfKeyShare`, `rootSeed`, transient signing masks and rounding residuals, and any reconstructed private key. Protect the integrity and continuity of key identity, derivation metadata, quota records, batch consumption and lease ownership. Public signatures must satisfy the unmodified ML-DSA verifier.

The library is an in-memory state machine. The host supplies authenticated peer transport, storage, authorization, entropy availability and durable `SessionGuard` state. A caller able to modify a process's memory or replace its guard is outside that process's protection boundary. Shallow copies of slice-backed shares do not create independent ownership; use serialization for an independent copy and clear temporary plaintext.

`PartyPublicT`, the public key, profile, path and other public context are not confidentiality assumptions in the cryptographic analysis. An observer with all three `T^(i)` values can attempt recovery of individual shares. The fact that these values are stored inside an AEAD-protected blob does not make secrecy of these values part of the security argument.

## 2. Adversary and setup

| Phase | Intended model | Limit |
| --- | --- | --- |
| Mode A DKG and hardened derivation | Semi-honest / trusted per-party coefficient and spectral compliance, with commit-reveal and echo checks | There are no ZK range or spectral proofs; this is not a malicious-secure DKG claim. |
| Signing | Static corruption of at most two parties, conditional on a valid setup | Full-transcript and finite-precision reductions remain open; this is the intended model, not a completed theorem. |
| Availability | All three parties participate | One offline or malicious party can prevent signing. |
| Corruption schedule | Static | No general adaptive-corruption or proactive share-refresh guarantee. |

A valid setup requires correct profile, context and aggregate public key, and each share meeting the required coefficient and spectral constraints. Merely loading a blob or passing local constructor checks is not proof that all malicious peers generated valid shares.

Analyze zero, one and two corrupted parties separately, including individual `T^(i)` exposure. A node compromise means access to its decrypted share or its decryption capability. Theft of an AEAD ciphertext alone is not equivalent to obtaining the plaintext share.

## 3. Peer transport and attribution

The host MUST authenticate peers (for example mTLS with certificate-to-party binding), bind the authenticated peer to `RoundMessage.From`, enforce session/phase framing, and reject replay or cross-session substitution. TLS termination does not replace the binding to protocol identity.

Commitments and echoes do not supply reliable broadcast or transferable message provenance. Round 3 has no echo; honest parties can finish differently when a malicious peer equivocates. The host must terminate/zeroize a lagging session or reconcile a completed valid public signature. If third-party arbitration is required, authenticate and sign the complete Round 1/2/3 frames with their context.

`IdentifiableAbortError` covers checked protocol violations, not every availability attack. In-bound `z1` spikes and aligned, constant-biased or orthogonal-support `z2` responses can degrade signing without attributable rejection. `SuspectEvents()` is telemetry, not cryptographic proof of wrongdoing. Alerting or quarantine is host policy and must not change the honest local rejection domain or automatically assign blame.

## 4. Persistence and recovery

The host MUST protect the complete serialized `KeyShare` (`MLDSAKS1` v1) and `ExtendedRecoveryKey` (`MLDSAXK1`) with AEAD. Bind the ciphertext to the intended tenant/wallet, party, key record and format through authenticated context. Manage authentication keys and nonces outside this library. A recovery key contains the complete private key, not one threshold share.

Local algebraic validation does not authenticate every persisted field. It cannot replace AEAD, including for peers' low public-`T` bits and metadata not determined by the local share. AEAD does not prevent restoration of an older valid ciphertext, quota database, backup or VM snapshot. ACID transactions alone also do not resist rollback of the whole database; the host must supply a recovery/anti-rollback trust anchor and preserve monotonic consumption records across restores and clones.

In the current format, `SuiteID` and `ParameterHash` are reconstructed from the profile rather than stored in v1 bytes. A root `KeyShare` can validate `KeyContext` using its wallet, rho and chain code. A derived-child `KeyShare` stores child rho instead of root rho, so it cannot independently recompute the inherited `KeyContext` from the blob; loading checks `computeDerivedRho(keyContext, pathBytes) == rho`, a relation that does not itself authenticate `SuiteID` or `Profile`. `MLDSAXK1` lacks wallet and chain-code inputs, so its root `KeyContext` cannot be independently recomputed from that blob alone. Its child-rho and key algebra checks are narrower. New suite formats must explicitly identify the suite; legacy reads must freeze the old mapping. See `G-07` in the scope document.

## 5. Quota, replay and leases

All aliases and sessions for one party/key identity `(keyContext, pathBytes)` MUST share durable quota, reservation and batch-uniqueness records. Reservation is idempotent for one session and consumption is unique for `(keyContext, pathBytes, sessionID, batch)`. The library's `SignSession` enforces `batch < MaxBatches` before starting each batch. `NewInMemoryGuard` checks reservation and uniqueness without checking that limit. A persistent guard that has the applicable profile limit should also reject out-of-range batches as defense in depth. Preserve the budget across process and guard replacement, snapshot restores and suite migrations.

**Current behavior:** `ReserveSession` and `ConsumeBatch` execute in `AdvanceRound3`, after Round 2 has already revealed `w`. Consequently the current `MaxQSign` counter does not bound all Round 2-only attempts. **Planned behavior:** reserve and consume before `AdvanceRound2` releases `w`, fail closed on guard errors, and preserve consumption across later errors. This change is not implemented by this document.

The [batch 3 design](audit/STAGE1_BATCH3.md) selects explicit monotonic lease tokens. It requires a transactional check on every reservation, consumption and release in shared durable state. A previous holder loses authority even if the session ID is reused. Recheck before Round 3 secret computation and return. A process can still pause between library checks and transmission. Hosts must validate the original generation at outbound admission and prohibit resumption of live session snapshots. The [acceptance cases](audit/BATCH3_TEST_PLAN.md) separate library checks from G-08 host evidence. `NewInMemoryGuard` is for tests/demos; it has no persistent anti-rollback or lease-expiry guarantee.

The proposed TTL covers the full `MaxBatches` round budget plus a positive margin. Only an in-flight batch under the original active lease may retransmit an identical cached Round 2 frame. Receivers deduplicate copies. Reject replay across restarts. New frames still require outbound admission. Conditional release failure after successful self-verification produces a local `ErrLeaseReleaseFailed` diagnostic visible through the proposed `CleanupErr()` with either guard type. It cannot revoke a signature, trigger re-signing or establish peer misconduct.

Masks must be fresh for every batch, including reused session identifiers and restarts; the current implementation uses `crypto/rand`. Do not derive them solely from a reusable `(key, sessionID)`. Quota reservations do not authorize mask reuse. Quota continuity across sampler versions also does not retroactively prove the leakage budget of earlier floating-point transcripts.

## 6. Side channels and erasure

The current Box-Muller sampler and floating-point rejection checks are not claimed constant-time. The fixed-point sampler, secret ring operations, rounding/norm boundaries and generated machine code need a supported-platform analysis. The intended public accept/reject result may control subsequent public behavior; timing before that result must not disclose additional secret components. Statistical distribution checks and Welch-t timing checks are diagnostics, not proofs.

`clear()` and `Zeroize()` provide best-effort software overwriting. They do not guarantee removal of compiler/runtime copies, crash dumps, swap, snapshots, cold-boot data or speculative-execution leakage. The host must keep shares and recovery material out of logs and diagnostic exports.

## 7. Experimental and recovery APIs

Mode B `SplitFromSeed`/`SplitStandardPrivateKey` leaks conditional information to share holders and must not migrate real asset keys. Mode B constructors are isolated behind `//go:build mldsa_testing`, and default production builds reject any serialized or in-memory `KeyOriginModeBImport` share when loading, marshaling, signing, or exporting (`ErrModeBDisabled` wrapping `ErrInvalidMessage`), as well as when deriving from one (`ErrMissingRootSeed` for valid Mode B shares without a root seed, or `ErrInvalidMessage` + `ErrModeBDisabled` if root-seed metadata is forged). This default-build rejection is an API and format misuse-prevention policy, not a cryptographic barrier against plaintext tampering: `MLDSAKS1` v1 does not cryptographically bind the `origin` byte into `KeyContext` or algebraic checks (and Mode A root shares may omit `rootSeed`), so an attacker able to modify plaintext bytes could rewrite `origin=3` to `origin=1`. Plaintext tamper resistance still relies strictly on host AEAD (and `G-07` tracks binding `origin` into authenticated suite/metadata in the future v2 format).

`CombineExportStandardPrivateKey` and `CombineExportExtendedKey` require all three valid shares and deliberately reconstruct a full key in single-host memory; they do not imply single-party key recovery. Under the `G-11` policy, they remain in the default build as explicit opt-in 3-of-3 offline recovery APIs with strengthened security-boundary documentation and must not be invoked on online signing nodes; callers must zeroize returned key material immediately and encrypt exported recovery artifacts under AEAD (which does not prevent rollback). `MLDSA65ExportCompat` is an explicit opt-in reduced-lattice-strength profile (`eta_share=1`) trading security margin for 4032-byte export compatibility, not the default security recommendation (`MLDSA65Default` is primary).

## 8. Outstanding security claims

Verifier compatibility establishes format and verification-relation compatibility, not standard key-distribution equivalence or a threshold EUF-CMA proof. Local ideal-real-number rejection bounds do not cover finite-precision errors, all opened commitments or a full adaptive transcript. [G-03](audit/G03_ESTIMATES.md) reports pinned i.i.d. estimates and a conditional event bound. Joint targets, full transcripts and the applicability of the model to screened keys remain open. Do not promote these open items to production guarantees by completing documentation or passing regression tests.
