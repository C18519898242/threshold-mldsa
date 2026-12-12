# Stage 1 batch 3 review record

**English** | [简体中文](BATCH3_REVIEW.zh-CN.md) · [Design](STAGE1_BATCH3.md) · [Acceptance cases](BATCH3_TEST_PLAN.md) · [Progress](../AUDIT_SCOPE.md#6-execution-status)

**2026-12-12 · Project review of `4154e3e..7a79762` · No stage 2 blockers.** The reviewer accepted the G-04 opening budget and G-07 signing context. G-05 received conditional acceptance with a required P2-1 revision before implementation. The changes below follow that review. Implementation and acceptance evidence remain pending for all three items.

**Second review of `7a79762..4b8137e`.** The project reviewer confirmed P2-1 and P3-1 through P3-5. Stage 2 starts with [G-03](G03_ESTIMATES.md). [Linux CI 48930673859](https://github.com/C18519898242/threshold-mldsa/actions/runs/48930673859) passed on `4b8137e`. It exercised the existing implementation. The batch 3 cases still await execution.

This revision addresses two nonblocking comments. G-07 spells out why `rootOrigin` is fixed at 1 today and AEAD must still authenticate origin. G-05 proposes a read-only `CleanupErr()` for both in-memory guards and host adapters. G05-06 covers repeated reads. Batch 32 in G05-02 has index 31.

## Disposition of findings

| ID | Decision | Acceptance evidence |
| --- | --- | --- |
| P2-1 | After successful self-verification a failed release still returns `(sig, false, nil)`. The host guard reports `ErrLeaseReleaseFailed` separately so callers retain valid signatures. Protocol failures keep the original error | G05-06 |
| P3-1 | Size TTL for the full batch limit, three round deadlines and a positive margin. Include slow ML-DSA-44 sessions | G05-02 |
| P3-2 | Keep duplicate call errors. Permit the host to retransmit identical cached Round 2 frames under the same active lease per §2.2. Abandon if no copy remains | G04-08 |
| P3-3 | Add a version table in design §3 for storage v2, protocol and signing domains v5 and v4 domains retained by legacy keys | G07-06, G07-09 |
| P3-4 | Adopt optional `u(rootOrigin)` binding in v2 root contexts. Children inherit the root identity. AEAD still authenticates complete records | G07-06, G07-11 |
| P3-5 | Record [Linux CI 48822762603](https://github.com/C18519898242/threshold-mldsa/actions/runs/48822762603) for `4154e3e` in ledger §6 | Default and tagged race tests passed |

Acceptance plan §5 adds the `FuzzSignStateMachine` consumption-before-disclosure invariant. G-02 now includes ROM hiding of unopened commitments and its proof loss.

## Original review scope

| Design and baseline source | Question | Priority cases |
| --- | --- | --- |
| G-04 · §2 · [sign.go](../../sign.go) | After both Round 1 inputs pass validation, reserve the session, durably consume the batch and only then reveal `w`. Can an uncertain commit permit an uncharged opening or a second session charge? | G04-04 through G04-09 |
| G-05 · §1 · [guard.go](../../guard.go) | Is the breaking Go interface change for an explicit `leaseToken` acceptable? After a takeover with the same `sessionID`, can the previous holder reserve, consume, release or send under a newer generation? Assess library checks and G-08 host admission separately. | G05-02, G05-03, G05-06 through G05-08 |
| G-07 · §3 · [params.go](../../params.go) and [keyshare.go](../../keyshare.go) | Do v1 root, child and recovery records preserve bytes, identity and quota? Check the v2 format for fresh keys, v5 signing frame rejection rules and host authentication of `origin`. | G07-01 through G07-06, G07-09 through G07-11 |

## Review scenarios

1. **Lost acknowledgement after consumption commits.** The party has returned no `w`. Storage holds one reservation and one consumption. After restart with the same `sessionID` and a fresh lease, batch 0 must be rejected. If only reservation committed, a restart may complete the first consumption with fresh masks. Can durable state distinguish these paths?
2. **Ownership transfer during upgrade.** The old process pauses after library validation and before outbound admission. Its outbound handle must be invalid when it resumes. The new process retains the limits and batch records for the original `(KeyContext, pathBytes)`. Can the cutover prevent the old writer from bypassing admission or the ledger?

## Evidence and limitations

The [public vectors for three profiles](LEGACY_V1_VECTORS.json) cover legacy parameters, suite IDs, root contexts and child rho. All 30 acceptance cases await execution. Full v0.5 binary fixtures, persistence and outbound integration evidence, and historical floating-point loss analysis remain outstanding. Production approval and a complete cryptographic proof are outside this review.

The reviewer called the library at `27d0057` to recompute parameter hashes, 59-byte suites, paths, root contexts and child rho for all three profiles. All matched the file. The reviewer also checked KS2 and XK2 size increases of 64 and 65 bytes respectively. These results cover the original review scope. The subsequent v2 root origin binding awaits implementation tests.
