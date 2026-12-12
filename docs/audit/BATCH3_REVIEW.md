# Stage 1 batch 3 review brief

**English** | [简体中文](BATCH3_REVIEW.zh-CN.md) · [Design](STAGE1_BATCH3.md) · [Acceptance cases](BATCH3_TEST_PLAN.md) · [Progress](../AUDIT_SCOPE.md#6-execution-status)

**Please assess whether stage 2 can rely on the proposed designs for G-04, G-05 and G-07.** The source baseline is `4154e3e` on `audit-prep`. This change covers documentation and public test vectors only. All three obligations remain open. Current code accounts in Round 3 and `SessionGuard` has no lease generation.

## Decisions for review

| Design and baseline source | Question | Priority cases |
| --- | --- | --- |
| G-04 · §2 · [sign.go](../../sign.go) | After both Round 1 inputs pass validation, reserve the session, durably consume the batch and only then reveal `w`. Can an uncertain commit permit an uncharged opening or a second session charge? | G04-04 through G04-09 |
| G-05 · §1 · [guard.go](../../guard.go) | Is the breaking Go interface change for an explicit `leaseToken` acceptable? After a takeover with the same `sessionID`, can the previous holder reserve, consume, release or send under a newer generation? Assess library checks and G-08 host admission separately. | G05-02, G05-03, G05-06 through G05-08 |
| G-07 · §3 · [params.go](../../params.go) and [keyshare.go](../../keyshare.go) | Do v1 root, child and recovery records preserve bytes, identity and quota? Check the v2 format for fresh keys, v5 signing frame rejection rules and host authentication of `origin`. | G07-01 through G07-06, G07-09 through G07-11 |

## Two scenarios to trace first

1. **Lost acknowledgement after consumption commits.** The party has returned no `w`. Storage holds one reservation and one consumption. After restart with the same `sessionID` and a fresh lease, batch 0 must be rejected. If only reservation committed, a restart may complete the first consumption with fresh masks. Can durable state distinguish these paths?
2. **Ownership transfer during upgrade.** The old process pauses after library validation and before outbound admission. Its outbound handle must be invalid when it resumes. The new process retains the limits and batch records for the original `(KeyContext, pathBytes)`. Can the cutover prevent the old writer from bypassing admission or the ledger?

## Evidence and feedback

The [public vectors for three profiles](LEGACY_V1_VECTORS.json) cover legacy parameters, suite IDs, root contexts and child rho. All 30 acceptance cases await execution. Full v0.5 binary fixtures, persistence and outbound integration evidence, and historical floating-point loss analysis remain outstanding. Production approval and a complete cryptographic proof are outside this review.

For each G item, indicate acceptance, changes requested or insufficient evidence. Include the design section, case ID, event order, expected and observed discrepancy, and suggested acceptance criteria. Flag any issue that prevents stage 2 from relying on the relevant assumption.
