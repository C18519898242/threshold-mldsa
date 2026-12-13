# Stage 1 batch 3 · Signing quota, leases and key compatibility

**English** | [简体中文](STAGE1_BATCH3.zh-CN.md) · [Progress and evidence](../AUDIT_SCOPE.md) · [Current specification](../PROTOCOL_SPEC.md) · [Acceptance cases](BATCH3_TEST_PLAN.md)

2026-12-12 · `audit-prep` · Design baseline `4154e3e`. G-04/G-05 and G-07 library review complete. G-01 activates `drop2-fx-strip-v1` and v5 for both generations. See the [current specification](../PROTOCOL_SPEC.md).

| Decision | Behavior at `4154e3e` | Design rule |
| --- | --- | --- |
| G-05 option A | [guard.go](../../guard.go) identifies holders by session ID | Issue a fresh generation on acquisition. Validate it on reserve, consume and release. Recheck ownership across rounds. |
| G-04 choice 2 | [sign.go](../../sign.go) opens `w` in Round 2 and accounts in Round 3 | Validate both Round 1 inputs, durably reserve and consume, then return the frame containing `w`. |
| G-07 option A | The 59-byte `SuiteID` in [params.go](../../params.go) controls both root identity and signing domains | Freeze legacy suites and retain old key identities and quotas. Fresh DKG creates v2 keys. Version signing suites independently. |

## 1. G-05 · Authority over the ledger

### 1.1 Interface and ownership

The proposal replaces `SessionGuard` and breaks source compatibility for existing Go implementations. Both signing constructors still require a non-nil shared guard. Each guard is scoped to one party's trusted storage domain. All processes, replicas and aliases of that party share a ledger.

```go
type SessionGuard interface {
    AcquireKeyLease(kc [32]byte, path []byte, sid [32]byte) (leaseToken uint64, err error)
    CheckKeyLease(kc [32]byte, path []byte, sid [32]byte, leaseToken uint64) error
    ReserveSession(kc [32]byte, path []byte, sid [32]byte, leaseToken, maxQ uint64) error
    ConsumeBatch(kc [32]byte, path []byte, sid [32]byte, leaseToken uint64, batch uint32) error
    ReleaseKeyLease(kc [32]byte, path []byte, sid [32]byte, leaseToken uint64) error
}
```

On construction copy `kc = KeyContext`, canonical `pathBytes`, `sid = sessionID` and the selected parameters. Use `00000000` for the root and `EncodePathBytes` from §6 for children. Use this snapshot throughout the session and cleanup. Never reread mutable `share.PathBytes` for guard operations. Hosts must keep the share unchanged and live. A guard that retains the path owns a copy.

`signSession` privately stores the nonzero token. It identifies a local lease only. Exclude it from shares, signing contexts, peer frames and accounting keys. The host's guard adapter binds the acquired generation to **that invocation's outbound handle**. Looking up the latest token by `sid` at send time is forbidden.

### 1.2 Durable state

Within a party let `D = (kc, pathBytes)`, `S = (D, sid)` and `B = (S, batch)`. Order operations for the same `D` through serializable transactions or equivalent conditional writes. Each row below is a separate operation. Report write success only after confirmed durable commit.

| Operation | Conditions and effects in the transaction |
| --- | --- |
| `AcquireKeyLease` | Lock the counter and lease row for `D`. An active holder yields `ErrConcurrentSessionActive` even for the same `sid`. Otherwise increment persistent `lastToken` starting at 1 and store `(sid, token, expiresAt)`. At the uint64 limit return `ErrCounterOverflow` without wrapping. |
| `CheckKeyLease` | Read authoritative state. Require `token != 0`, matching `sid` and token, and `now < expiresAt`. Missing, expired or mismatched ownership yields the proposed `ErrLeaseLost`. Use effective storage time after obtaining the row lock. Request start time may be stale. |
| `ReserveSession` | Check ownership in this transaction before looking up `S`. An existing reservation succeeds without further charge. A new one requires `used[D] < maxQ`, otherwise return `ErrQuotaExhausted`. Commit the unique insert of `S` together with `used[D]++`. Take the cap from approved configuration. A suite switch cannot raise it. |
| `ConsumeBatch` | Revalidate ownership in the transaction. Require `S` or return `ErrInvalidMessage`. Insert unique `B` or return `ErrSlotAlreadyConsumed` on conflict. One row covers the entire batch. The library enforces `batch < MaxBatches`. A host with trusted profile data checks it too. |
| `ReleaseKeyLease` | Validate and conditionally clear the current holder in one transaction. Wrong generation, expiry or repeat release yields `ErrLeaseLost` and zero writes. Retain the high-water mark, counters, reservations and consumption records permanently. |

Use a finite TTL with no renewal or reacquisition within a session. Let `T1`, `T2` and `T3` bound the three rounds of each batch end to end, including computation, guard transactions, peer waits and permitted retransmissions. Configure `TTL ≥ MaxBatches × (T1 + T2 + T3) + Δ` per profile. The positive margin `Δ` covers acquisition acknowledgement, scheduling delays, final cleanup and other time outside the rounds. Start at the storage-side grant time. Batch retries never reset the deadline. Budget all 32 batches for ML-DSA-44. Expiry still applies on overrun without refunds.

A standalone `CheckKeyLease` establishes ownership at that instant only. Every write must validate inside its transaction. On storage failure, uncertain commit or untrusted time during acquisition, lease checks, reservation or consumption, stop generating and sending frames, bar new batches and preserve the underlying error. A timeout leaves commit status unknown. Handle terminal release failures separately under §1.3. Check the external rollback anchor before recovery and quarantine keys with unverifiable high-water marks or consumption history. `NewInMemoryGuard` models a single process only. Use a controlled clock in tests.

### 1.3 Outbound admission and cleanup

A library can check ownership before returning. A process can still pause before transmission. The host must serialize validation of the original generation and outbound admission with changes of ownership. Drop stale messages still awaiting admission. Deduplicate already admitted packets by session, phase and batch. Never clone or resume live signing state from snapshots. G-08 verifies this boundary. See [Kleppmann on pauses and fencing](https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html).

On termination wipe masks, residuals and private response buffers. With the original token attempt one time-bounded conditional release, then clear local ownership. If acquisition acknowledgement was lost and no token is available, never guess one or force release by `sid`. `Zeroize()` stays repeatable with no return value. Forbid legacy adapters that silently discard tokens.

**Separate the signature result from cleanup (P2-1).** Once the Round 3 response has been delivered and `Finalize` has selected and self-verified a signature, return the original `(sig, false, nil)` and terminate even on release timeout, lost acknowledgement or `ErrLeaseLost`. Cleanup cannot change signature bytes for parties with identical valid frames. Callers must not re-sign on that diagnostic. A failed self-check or protocol abort still returns the original error and no signature. This cleanup rule never authorizes a stale holder to generate new frames or start a retry.

On `ReleaseKeyLease` failure the host guard adapter reports one `ErrLeaseReleaseFailed` through a separate operational channel (proposed nonfatal diagnostic preserving the cause and a local correlation identifier). Keep it out of the `Finalize` return field `err` and peer misconduct telemetry. After uncertain release any surviving lease expires by TTL. Never forcibly remove a new lease, undo reservations or consumption, change the high-water mark or mask the primary error.

Add a proposed read-only `CleanupErr() error` to `SignSession`. Under the session lock retain the first conditional release outcome for both built-in guards and host adapters. Return `nil` before any attempt or after success. On failure `errors.Is` must match `ErrLeaseReleaseFailed` and the original cause. Reads never emit events or retry release. The result survives termination and repeated `Zeroize()`. The adapter still reports once. Include the source compatibility impact on external implementations and mocks in the upgrade notes.

## 2. G-04 · When signing data may be released

### 2.1 State transitions

Retain the session mutex. `Opened` means a consumed batch whose Round 2 frame has been generated. `Responded` means a Round 3 frame has been generated. These replace the conflated `batchR3Consumed` state. `Reserved` and `Consumed` are durable checkpoints. They provide no API for resuming live signing state.

| Entry and starting state | Ordered actions on success | Output and next state |
| --- | --- | --- |
| Constructor | Validate message, `mu`, share structure and norms, suites and guard locally. Fix the identity | No frame, `Idle(0)` |
| `StartBatch` from `Idle(b)` | Check the limit. Acquire on first use or check the original lease on retry. Draw fresh masks and salts per slot from `crypto/rand`, build commitments and recheck before return | Round 1 commitments only, `Committed(b)` |
| `AdvanceRound2` from `Committed(b)` | Validate both sessions, phases, identities, versions, lengths and batch numbers. Compute the echo. Call `ReserveSession` then `ConsumeBatch`, assemble salts and `w`, and recheck the lease before return | Round 2, `Opened(b)` |
| `AdvanceRound3` from `Opened(b)` | Validate openings, echo, commitments and encodings. Derive challenges. Recheck ownership before reading secrets for responses, wipe masks after use and check again before return. No repeat reservation or consumption | Round 3, `Responded(b)` |
| `Finalize` from `Responded(b)` | Validate peer outputs, apply deterministic selection and self-verification per §7.4. On success clean up and report release failures separately per §1.3. With no usable slot clear the batch, check the limit and the original lease | `(sig, false, nil)` and termination or `retry=true` to `Idle(b+1)`. Exhaustion terminates with `ErrMaxBatchesExhausted` |

Local validation can read shares without emitting frames. Before consumption, do not compute signing responses from secret shares or disclose secret-dependent information. Every restart begins at batch 0 with fresh masks. Never derive masks deterministically from `(key, sid)` or skip duplicate batches to resume a session.

### 2.2 Failures, replays and budget

| Event | Observable result | Ledger and session |
| --- | --- | --- |
| Invalid construction or unavailable lease | No frame. A busy lease permits retrying `StartBatch` | Never release another holder's lease |
| Retryable `validatePeerMessages` error or wrong step | `ErrInvalidMessage` and no new frame. Repeat of an already successful Round 2 or Round 3 in the same batch yields `ErrSlotAlreadyConsumed` | Preserve the step and records. Call `Zeroize()` on abandonment |
| Version conflict, wrong length or batch, echo or commitment failure | Terminate without new output. Use proposed `ErrSuiteMismatch`, existing attributable aborts or `ErrEquivocationDetected` as appropriate. Version conflict and local storage failure alone do not establish cheating | No new consumption before the Round 2 barrier. No refund afterwards |
| Failed or uncertain reservation, consumption or lease check required for continued signing (cleanup in §1.3) | Return an empty frame or signature and `retry=false` where applicable. Discard pending output, clean up and terminate | Preserve all committed rows. If only reservation succeeded, a new session with that `sid` can reserve idempotently and still must successfully consume before opening |
| Abandonment after Round 2, rejection, abort, failed self-check or same-ID restart | No retransmission after termination or rollback. The guard rejects duplicate consumption | `S` and `B` survive token changes. Use a fresh `sid` for a new request |

**Transmission failures and retries.** `AdvanceRound2` generates a frame once. Only while the original object is in `Opened(b)` with the same `sid`, batch, recipient and valid original lease may the host retransmit the identical immutable `RoundMessage` retained in memory. Revalidate the original generation at each outbound admission. Deduplicate byte-identical copies by sender and phase at the receiver and reject conflicting copies. Retransmission invokes no state transition, sampling, new consumption or distinct opening. Forbid replay after losing the only copy, advancing the step, lease loss or process restart. Wipe an abandoned session and use a fresh `sid` for a new request without refund.

For a fixed party and `D`, let `K = ParallelSlots`. Every new opening vector needs a unique consumed batch covering at most `K` slots. Thus `opened slots ≤ K × consumed batches ≤ K × MaxBatches × reserved sessions ≤ K × MaxBatches × MaxQSign`. This includes Round 2-only aborts and rejected slots. A charged batch may have no output.

**G-02 proof assumption.** The count `L` limits distinct opened slots. A Round 1-only attempt never reveals `w`. Excluding its sampling error from the simulation requires a ROM hiding argument for `comWForSlot` on unopened `w` with independent, fresh, undisclosed 32-byte salts per slot. Account separately for adaptive queries, the number of unopened commitments and losses from bad events such as preimage guesses or salt reuse. `L` cannot bound those attempts. QROM requires its own argument. Historical uncharged openings remain a separate loss obligation.

## 3. G-07 · Stable identities for legacy keys and separate suites for new keys

| Purpose | Legacy keys and flow | Proposed design |
| --- | --- | --- |
| Share and recovery records | `MLDSAKS1` with version byte 1, `MLDSAXK1` without a separate version byte | Fresh keys use `MLDSAKS1` with byte 2 and `MLDSAXK2`. Legacy records keep their format |
| Key parameters and suite | Frozen 59-byte `SuiteID` | Fresh keys use `key-params/v2` and `key-suite/v2` |
| Root context, generation and derivation | Legacy keys retain `key-ctx/v4` and other `/v4` domains | Fresh keys use `key-ctx/v5` and corresponding `/v5` domains |
| Signing context and all three frames | Legacy flow uses v4 signing domains without a suite header | Both key generations use `sign-ctx/v5` after cutover with `u(5)` and `SignSuiteID` at the start of each payload |

### 3.1 v1 compatibility

Freeze profiles 1, 2 and 3 at `27d0057`. For `MLDSAKS1`, read version byte 1 then look up the profile. For `MLDSAXK1`, the profile immediately follows the magic. **There is no separate version byte.** Neither format stores the old `SuiteID` or `ParameterHash`. Reconstruct them from the frozen table only. Preserve the 41-byte parameter input, 32-byte hash, 59-byte suite of §2.4 and all original v4 domains. After upgrade `drop2-f64-v1` identifies the historical key suite only.

The [public vectors](LEGACY_V1_VECTORS.json) use wallet bytes `batch3`, root rho `00…1f`, chain code `20…3f`, parties `010203` and child path `[7,42]`. Hex fields represent raw bytes. Encode the path per §6. Check the parameter hashes and suite IDs against `TestGetParamsAndGoldenVectors` in [params_test.go](../../params_test.go). Root contexts and child rho values use synthetic public inputs. The acceptance plan separately requires binary share and recovery fixtures.

| Input | Load and recovery checks | Beyond standalone validation |
| --- | --- | --- |
| v1 root share | Recompute `wantKC` using `computeKeyContext` with the legacy `SuiteID`, length-prefixed wallet, `010203`, root rho and chain code. Check local T, PK, TR and seed regeneration at `ShareCtr` when present | Origin without external authentication and all low bits of peer T |
| v1 child share | Retain inherited `KeyContext`. Validate canonical path, `computeDerivedRho(kc,pathBytes) == rho`, local T, PK and TR | No root rho for independent root context recomputation. The child rho relation cannot authenticate the profile or suite |
| Root or child `MLDSAXK1` | Check length, coefficient ranges, path and child rho when applicable. Recompute T and check T0 and TR. Offline recovery only | Missing wallet and chain code prevent independent root context recomputation. Algebra alone cannot authenticate K |

Reject unknown versions, unsupported profiles, invalid lengths, noncanonical paths and trailing bytes. Preserve exact old bytes on round trip. A v1 root continues to derive v1 children. Recover with saved root or path counters and verify local T without searching the FFT boundary again. Keep `RecoverRootShare` and `RecoverDerivedShare` pinned to v1. New `RecoverRootShareV2` and `RecoverDerivedShareV2` require the explicit v2 suite and trusted recovery metadata. Never probe alternate formats on failure.

### 3.2 Proposed encodings

Fix the input order below. `H` is SHAKE256 with 32 output bytes, `U` is uint32BE, `u` is uint8 and `LP(x) = U(len(x)) || x`. Use ASCII strings without terminators. `||` means concatenation. `p` is the profile ID and `k,l` are the ring vector dimensions. `U(a,b,…)` encodes each element in order. Reject overflow.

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

- `rootOrigin` is the root share's origin byte. Fresh DKG sets it to `KeyOriginModeADKG` (1). Root loading and recovery take it from the record or trusted metadata, recompute `wantKC` in this order and validate the allowed origin. Children inherit the root `kc` without substituting their own origin 2. The extra byte affects only the v2 root context input. File lengths and v1 vectors stay unchanged. This consistency check still requires host AEAD for record authentication. The sole valid v2 root origin is 1. Changing it to 2 already fails the root path and origin check. The byte separates future valid root origins and currently adds no independent tamper protection.
- `fft-negacyclic-v1` freezes [fft.go](../../internal/ring/fft.go) at `27d0057` with weight `1/Nu²` for `s1`, weight 1 for `s2` and `sqrt(Tau × max S_j) ≤ BMax − 1/1000`. `Tau` is 49 for 65 and 39 for 44. `U(1,1000)` encodes the margin numerator and denominator. A changed screening algorithm needs a new identifier.
- `screeningID` is `fft-negacyclic-v1` for 44 and ExportCompat and `fft-negacyclic-energy-v1` for Default. The latter keeps the FFT and additionally requires $98(\|s_1\|^2+36\|s_2\|^2)\le36\cdot690^2$ on each root and child share. The previous development Default KS2/XK2 identity is retired. See [migration](../../CHANGELOG.md). KS1/XK1 and `SignSuiteID` stay unchanged.
- v2 DKG uses `KeySuiteID` in place of the old suite in `dkg-p1` and `dkg-echo1`. Use `/v5` suffixes for v2 DKG, `rho`, `cc`, `share`, `hd-*` and `export-K` domains. Preserve the remaining input order from §§4–6. Share one context function across root generation, loading and recovery. Children inherit root identity and use the versioned `hd-rho` for child rho. Reject mixed-version exports.
- An allowlisted registry sets suite combinations, complete verifier parameters and caps. Signing startup checks matching `p,k,l,Nu`, screening compatibility and `MaxQSign = 2^Log2QSign`. This upgrade fixes `Log2QSign`, `MaxBatches` and `ParallelSlots` for each existing `D`. Preserve historical accounting under its original parameters. Future changes to those limits require review of version-specific counts and cumulative loss first. Use the frozen mapping for v1 compatibility. A signing-only change leaves `KeySuiteID` and `kc` stable. Changes to signing behavior or acceptance thresholds require a new signing suite version. The registered tag is `drop2-fx-strip-v1`. See [signing vectors](../../testdata/sign_v5.json). Reject unregistered combinations at startup.

### 3.3 Persistence and API

```text
KS2 = "MLDSAKS1" || u(2) || u(p) || u(origin) || KeySuiteID || KeyParameterHash
      || KS1_body_from_partyID
XK2 = "MLDSAXK2" || u(p) || u(origin) || KeySuiteID || KeyParameterHash
      || XK1_body_from_keyContext
```

The suite and hash fields each occupy 32 bytes. The suffixes retain the order, lengths and byte order in [keyshare.go](../../keyshare.go). Relative to equivalent bodies KS2 adds 64 bytes and XK2 adds 65 bytes. Take XK2 `origin` from three agreeing shares. v2 permits only root `1` and child `2`. Mode B remains on the tagged v1 test path. Default builds still reject Mode B shares. Reject unknown flags, unregistered suites, hash mismatches and inconsistent origin, path or seed state.

Add read-only format and key-suite accessors with version-specific dispatch. Legacy `SuiteID` and `ParameterHash` fields on `KeyShare` and `ProfileParams` serve v1 only. Leave them zero for v2, never truncate new identifiers into them or use them for v2 validation. `GetParams` preserves the v1 mapping. Fresh DKG defaults to a separate v2 registry. Document changes to `NewDKGSession` output, recovery APIs, guard implementations and host frame parsing. Signing constructor arguments stay unchanged. Select a trusted active signing suite locally and reject peer-negotiated downgrade.

Hosts apply AEAD to the full record. Apply `LP` separately to the expected tenant, wallet, record ID, type, version, profile, origin, party (distinct recovery marker), key suite, `kc` and canonical path in that order. Source expected values from a trusted index, authenticate before parsing and compare the body with the index. Verify legacy envelopes under the original authentication contract before binding new metadata. Quarantine records without trusted provenance. A public hash cannot authenticate `origin`. G-08 handles rollback of valid old ciphertexts separately. See [RFC 5116 §3.3](https://www.rfc-editor.org/rfc/rfc5116.html#section-3.3) and [§1.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-1.2).

### 3.4 Signing frames and cutover

```text
keyRef     = u(keyFormat) || LP(legacySuiteID[59] or KeySuiteID[32])
signCtxV5  = "mldsa-tss/sign-ctx/v5" || keyRef || SignSuiteID || kc || pathBytes
             || pkHash || 0x010203 || u(msgMode) || mu || sid
PayloadV5  = u(5) || SignSuiteID[32] || PayloadV4
```

Keep all four `RoundMessage` fields and phases 31, 32 and 33. Add 33 bytes to each signing payload. The old batch number starts at offset 33. Use `/v5` and `signCtxV5` for `sign-r1` and `sign-echo`. On each round check the header after envelope identity checks and before body parsing. `AdvanceRound2` validates both Round 1 headers before accounting. Later mismatches receive no refund. Abort on missing, unknown or mismatched headers without v4 fallback. The header checks the signing suite only. Commitments and echoes bind the key identity. The host authenticates the full frame. Final FIPS 204 signatures, `mu` and verification remain unchanged.

1. Stop intake, complete or wipe live sessions and bar old processes from writes and transmission. Upgrade all three parties together. Check suite lists and authorization records before reopening.
2. Migrate `used`, `S`, `B` and lease high-water marks under the original `D`. For the first upgrade from a tokenless version, establish that all old writers are isolated first. Keep `SignSuiteID`, version, token and storage aliases out of the accounting key. Compare counts, unique rows and identities for every root and child path before and after migration. Never reassign the same private key to a fresh `kc` for new quota.
3. Record historical floating-point transcripts and uncharged legacy Round 2 openings separately. Counter continuity alone gives no historical loss bound. Suspend signing without a trustworthy ledger. Withhold new security claims until past losses are accounted for. A zero-floating-point history requires new DKG and a new public key. Even a deployment rollback must preserve the newest ledger and isolate older clients unable to interpret it.

## 4. Review and follow-up

After the [design reviews](BATCH3_REVIEW.md), G-04/G-05 at `bba2c99` passed project review. The [acceptance matrix](BATCH3_TEST_PLAN.md) distinguishes G-07 library checks, G-01 activation and G-08 evidence.
