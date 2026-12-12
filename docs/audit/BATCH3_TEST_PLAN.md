# Batch 3 acceptance test plan

**English** | [简体中文](BATCH3_TEST_PLAN.zh-CN.md) · [Design](STAGE1_BATCH3.md) · [Evidence ledger](../AUDIT_SCOPE.md)

2026-12-12 · compared with `4154e3e` · **30 planned cases awaiting implementation and execution**. Case IDs can serve as Go subtest names or host report references. Expectations follow the batch 3 proposal. Review the observability of each precondition and failure result now. Collect execution evidence after implementation.

## 1. Harness and evaluation

- Cover all three enabled profiles, roots and nonempty child paths, Pure and ExternalMu. Run the full matrix for successful signing and upgrades. Inject each error on at least all three profiles. Reject `MLDSA87`, zero and unknown profiles. Check default and `mldsa_testing` builds. Mode B success cases run only under the tag.
- Isolate parties and share a guard within each party. Use a controllable clock, pre- and post-commit fault injection and concurrency barriers instead of sleeps. Trace method entry, commit, return, first secret response computation, frame delivery and cleanup. Log only test aliases, rounds, generations and counts. Never log secrets, masks or plaintext shares.
- Use `D`, `S` and `B` from design §1. `(q,c)` counts reserved sessions and consumed batches under one `D`. Start at `(0,0)` unless specified. Compare actual unique keys, counts, high-water marks and holder. Reopen storage before asserting persistence. Tighten quotas through a test guard without changing real profiles.
- For terminal errors assert no new frame, signature or retry, cleared original mask, residual and response buffers, and cleared local lease flag. On release failure verify conditional server-side cleanup or TTL recovery. Retryable errors preserve state. Use `errors.Is` or `errors.As` for errors.

## 2. G-04 · Accounting before disclosure

| ID | Stimulus | Required observation |
| --- | --- | --- |
| G04-01 | Pass a nil guard, invalid context or wrong-length `mu` at construction. Then construct correctly and start | Invalid inputs yield `ErrMissingGuard`, `ErrContextTooLong` or `ErrInvalidMuLength` respectively, without acquisition. Round 1 emits only commitments, `(0,0)` |
| G04-02 | Supply both valid Round 1 frames and progress to success | Reservation commits before consumption. Both precede return of `w`. Secret response computation follows. No Round 3 accounting writes. End at `(1,1)` with lease released |
| G04-03 | Try wrong session, phase or duplicate sender in Round 1, then correct them. Separately try bad body length and batch number | Envelope errors permit retry without accounting. Correction charges once. Malformed bodies cause attributable abort, `(0,0)` |
| G04-04 | Pre-fill `maxQ=1` with a different session, or fail before the reservation commit | `AdvanceRound2` returns `ErrQuotaExhausted` or storage error. No consumption call or `w`. Ledger unchanged |
| G04-05 | Commit reservation and fail before consumption commits. Start again with the same `sid` | First attempt leaves `(1,0)` without opening. Only fresh sampling, idempotent reservation and successful consumption permit `(1,1)` and one opening |
| G04-06 | Lose the acknowledgement after committing reservation and, separately, consumption. Reopen storage | Neither call opens. Keep `(1,0)` and `(1,1)` respectively. In the latter case a batch 0 retry gives `ErrSlotAlreadyConsumed` |
| G04-07 | Disconnect after Round 2 and `Zeroize`, or submit a bad echo, invalid commitment or noncanonical `w` | All retain `(1,1)` with no new response. Bad echo yields `ErrEquivocationDetected`. Attributable failures identify the correct party |
| G04-08 | Repeat successful Round 2 and Round 3 on one object. Restart with the same `sid` and trace masks and salts using distinct test entropy streams | Repeats yield `ErrSlotAlreadyConsumed`. Restart redraws masks as well as salts. Reject duplicate batch at Round 2, `(1,1)` |
| G04-09 | Force one fully rejected batch then success. Separately force rejection up to the limit | Expect `(1,2)` and `(1,MaxBatches)`. Batch indices start at 0. Exhaustion returns `ErrMaxBatchesExhausted`. Fresh entropy per batch. Opened slots obey design §2.2 |
| G04-10 | Fail sampling, the pre-response lease check, the pre-return response check and final self-verification separately | Sampling failure leaves `(0,0)`. Others retain `(1,1)`. No new output at failure. Wipe unsent response buffers. Failed self-verification yields `ErrInternalSelfVerifyFailed` |

## 3. G-05 · Leases and persistence

| ID | Stimulus | Required observation |
| --- | --- | --- |
| G05-01 | A acquires a lease. Compete using the same or a different `sid`. Acquire on independent paths and `kc` values concurrently | Only one winner for a given `D`. Others receive `ErrConcurrentSessionActive`. Distinct identities proceed independently. Mutating the caller's path slice cannot change session identity |
| G05-02 | Set `now` just before, at and after expiry. Reacquire with both identical and different `sid` values in separate runs | Valid only before expiry. New token strictly increases and is nonzero. Old checks, reservation, consumption and release all yield `ErrLeaseLost` without changing the new owner or ledger |
| G05-03 | Let a stale holder reserve an existing `S`. Separately transfer ownership between reservation and consumption | Validate generation before idempotent success. Reject expired consumption, `(1,0)`, no `w`. Old cleanup cannot release the new lease |
| G05-04 | Consume without reservation, reserve twice, consume twice, release twice as the owner, then restart the guard | Check `ErrInvalidMessage`, one charge, `ErrSlotAlreadyConsumed` and `ErrLeaseLost` on second release. Ledger and high-water mark survive restart |
| G05-05 | Race 32 claimants on one lease. With the winning token race repeated reservations and same-batch consumption. Then serialize owners competing for the last quota unit | One live lease. Charge reservation once. One consume win and 31 duplicate errors. Distinct sessions cannot exceed the cap. Go race detector reports no race |
| G05-06 | Inject token limit, lost acquisition acknowledgement, storage timeout, release failure and an older database snapshot. Repeat `Zeroize` | Never wrap or force release without a token. Stop the affected session after uncertain commit. Do not deliver a successful signature on release failure. Repeat cleanup safely. Host detects rollback and quarantines without rebuilding an empty ledger |
| G05-07 | Pause until takeover after Round 2, during Round 3 computation and before retry in separate runs | Old session cannot submit a new response or issue next-batch commitments. Preserve consumed batches. The new owner can use its lease |
| G05-08 | Joint G-08 case. Pause after library checks but before outbound admission. Reacquire with the same `sid`, then resume the old queue | Reject stale frames using the original generation and admit valid new ones. Old messages cannot borrow the new token. Also test in-flight deduplication and refusal to resume live snapshots |

## 4. G-07 · Formats, recovery and upgrades

Before implementation obtain synthetic fixtures from an isolated copy of `27d0057`. For each profile save at least three seeded root shares, three child shares, root and child `MLDSAXK1` records and a valid seedless root case. Use designated public test materials. Never use real wallet records or live backups. Record the source revision, toolchain, profile, path, party, counters, expected public key, context, lengths and SHA-256 in a manifest. Supply frozen files as read-only inputs. The new encoder cannot produce its own expected bytes.

| ID | Stimulus | Required observation |
| --- | --- | --- |
| G07-01 | Independently recompute the v1 inputs, suites, root contexts and child rho for all profiles using §2.4 and the [public vectors](LEGACY_V1_VECTORS.json). Then change the active signing tag | Exact matches for the 41-, 32- and 59-byte values and both 32-byte results. Legacy values stay fixed |
| G07-02 | Read and rewrite seeded and seedless roots. Change wallet, root rho, chain code, context and a seeded counter separately | Exact valid round trips. Reject a wrong `wantKC` or inconsistent seed regeneration without rescreening |
| G07-03 | Read children, change path, rho or local T. Separately replace independently unverifiable child wallet metadata | Exact valid round trip. Reject wrong child rho and algebraic mismatch. Host authentication catches metadata substitution. Do not require independent root context recomputation from child bytes |
| G07-04 | Read root and child XK1. Test T0, TR, out-of-range coefficients, child rho and isolated changes to root context or K | Exact valid round trips. Reject algebra, range or child rho violations. Require AEAD detection of root context or K substitution. Plaintext parsing alone has no such guarantee |
| G07-05 | Recover roots and children of both generations with saved `rootCtr` and `pathCtr`. Compare three-party export results | For the same version and path match T, PK, TR, context and export results to the original. Return `ErrExceedsStandardEta` on standard export above bounds |
| G07-06 | Fresh DKG, derivation and KS2/XK2 round trips. Compare with equivalent legacy bodies. Attempt export with mixed v1/v2 shares | Match header version, origin, ID and hash. Size differences are 64 and 65 bytes respectively. Children keep their root version. Reject mixed export |
| G07-07 | Mutate version, profile, flags, lengths, suffixes, suite and hash. Cross-parse KS and XK. Attempt fallback on v2 failure | No object, panic or downgrade on rejection. Interpret the first byte after XK1 magic as profile. Include disabled `MLDSA87` and Mode B build boundaries |
| G07-08 | Vary `Nu`, screening, `R` and `samplerTag` individually. Try an unregistered combination or changed quota, batch or slot cap | `Nu` affects both hashes. Screening changes only the key suite. Radius or tag changes only the signing suite. Refuse incompatible combinations before acquisition |
| G07-09 | Inject old frames, absent header, wrong version or wrong signing suite into phases 31, 32 and 33. Swap message modes or key contexts | Header mismatch yields `ErrSuiteMismatch`. A bad Round 1 header causes no charge. No later refunds. Commitments or echoes detect context mismatch. No successful signature |
| G07-10 | Preload `maxQ=2` with one consumed session per root and child path of one old key. After upgrade replay that batch and try two fresh sessions | Reject both replays. Each path has one fresh reservation left. The next fails with `ErrQuotaExhausted`. Restart, token change or signing suite change never resets the counter |
| G07-11 | Joint G-08 case. Substitute origin, tenant, party, path or record type. Restore older valid ciphertext. Remove historic ledger or floating-point records | Reject metadata substitution on authentication. External anchor detects rollback. Suspend signing when the ledger is untrusted. Withhold new loss claims if history is unknown. Zero-floating-point requirement leads to fresh DKG |
| G07-12 | After cutover run three-party signing and offline export interoperability for both key generations using an agreed suite | Parties agree. Unmodified CIRCL v1.6.5 `mldsa44` and `mldsa65` and internal `VerifyMu` verify applicable signatures. Include reverse signing checks where standard export is available. Signature format stays unchanged |

## 5. Test locations and acceptance criteria

1. In [params_test.go](../../params_test.go), acquire before the `TestInMemoryGuard*` quota and consumption races. Distinguish concurrent lease losers from serialized holders hitting quota. Update `maxQCappedGuard`, `TestSignPreProtocolValidationAndQuota` and `TestSignPerKeySequentialLease` in [sign_test.go](../../sign_test.go). Move exhaustion assertions to Round 2. Retain duplicate Round 3 and deterministic slot selection regressions.
2. In [fuzz_test.go](../../fuzz_test.go) make `cloneSignSessionForFuzz` obtain a fresh token in a separate test ledger. Rebuild current and previous consumption at both `Opened` and `Responded`. Adapt frame offsets and seeds. Preserve body decoder fuzzing. Cloning is test-only. Extend [dkg_derive_test.go](../../dkg_derive_test.go) for recovery, export and format coverage.
3. Follow [ledger §5](../AUDIT_SCOPE.md#5-reproduction-commands-and-missing-targets) on isolated Linux for formatting, vet and full race runs of both builds, five fuzz smoke targets and benchmark smoke. Host persistence, outbound isolation and rollback protection require additional host evidence for G05-04, G05-06, G05-08, G07-03, G07-04, G07-10 and G07-11.
4. Record revision, environment, profile, build tags, test name, actual event order, ledger deltas, outcome and evidence location per ID. Track unexecuted, failed, skipped or host-evidence-pending cases separately. Design review enables implementation preparation. Update formal G status only when regression evidence and the responsible reviewer's decision are available.
