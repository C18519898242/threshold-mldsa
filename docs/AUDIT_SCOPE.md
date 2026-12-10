# Pre-audit scope and evidence ledger

**English** | [简体中文](AUDIT_SCOPE.zh-CN.md)

## 1. Identity and status

Recorded date: 2026-12-09. The code baseline is `27d0057`. The `audit-prep` branch started at `9210b84e063b7d379531adbd4bfcbfa141ef442b`, which added the versioned execution brief `docs/PRE_AUDIT_MEMO.zh-CN.md` (v9). This document records the initial preparation baseline. The final audit release will have a separate commit and tag (§7).

[audit/BASELINE.json](audit/BASELINE.json) records file hashes and source-inventory counts. Historical test statements in the memo/README are not fresh verification. No test, race, fuzz, benchmark or lattice-estimator run is claimed by this documentation batch. This is preparation and focused source inspection, not an exhaustive vulnerability audit.

## 2. Scope

Review and harden root package Go sources, `internal/ring`, `internal/fips204`, their tests/fixtures, `go.mod`/`go.sum`, `.github/workflows/ci.yml`, both READMEs, both protocol specifications and new audit/proof material. All three enabled profiles are in scope: `MLDSA44`, `MLDSA65Default`, `MLDSA65ExportCompat`; disabled `MLDSA87` must continue to fail closed.

Excluded from modification and audit packaging: untracked `docs/opus-review/` and external `reviews/`. Keep internal plans in `docs/superpowers/` local. Build the final package from an explicit file manifest that includes the versioned execution brief `docs/PRE_AUDIT_MEMO.zh-CN.md`. Host/SDK implementation, deployed services, production keys, spending API quota and publication are outside this library-preparation scope. Host obligations remain required assumptions; excluding their implementation does not establish compliance.

## 3. Open obligations

The rows below are engineering/proof obligations, not independently validated vulnerability findings or severity ratings. **Every row remains open.** A written contract is not implementation evidence.

| ID | Current source evidence | Required closure evidence |
| --- | --- | --- |
| G-01 | `sign.go`: `sampleDrop2Mask`, floating-point residuals and rejection; `internal/ring` secret arithmetic | Reviewed target-output distribution and explicit support/absolute-continuity proof `P_impl << Q_ideal`; precision bounds with consistent Renyi bits/nats units; supported-platform constant-time analysis; implementation and diagnostic tests; versioned sign suite. |
| G-02 | `PROTOCOL_SPEC` §7.3 and §9 leave full transcript open | Bilingual proof covering all public rounds, rejected slots, retries, slot selection, aborts, static corruption and exact ROM/QROM scope; explicit adaptive composition and event-probability conversion. |
| G-03 | §3.3 uses simplified unconditioned primal-uSVP/GSA estimates | Pinned estimator/Sage versions; complete model inputs and raw outputs for primal/dual/hybrid and zero/one/two corruption; conditioned-distribution argument with empirical and formal bounds separated; SelfTargetMSIS/MSIS assumptions. |
| G-04 | `sign.go`: Round 2 reveals masks' public image before Round 3 reserves/consumes | Move the durable barrier before Round 2 output, preserve fail-closed transitions and nonrefundable consumption; test guard failure, duplicate/restarted sessions, invalid messages and quota exhaustion; synchronize both specifications. |
| G-05 | `guard.go`: no explicit lease token or persistent implementation | Select the guard API, test stale-holder reserve/consume/release and new-owner isolation; shared durable transaction contract; eventual host restore/rollback evidence. |
| G-06 | `dkg.go`: Mode B split functions; `keyshare.go`: imported-origin use | Default-build isolation plus an explicit policy for loading/signing serialized Mode B shares; tagged CIRCL cross-checks and downstream/API impact record. |
| G-07 | `params.go`: key/sign parameter coupling; `keyshare.go`: v1 profile lookup and saved `KeyContext` | Freeze legacy bytes and fixtures; explicit new suite format; root/child/recovery validation boundary; same-key quota continuity and cumulative cross-version loss policy; overlapping `nu`/screening binding and mixed-version policy/tests specified below. `MLDSAXK1` lacks wallet/chain code needed to recompute root context. |
| G-08 | Pure library delegates authenticated transport, AEAD and persistent state to hosts | [THREAT_MODEL.md](THREAT_MODEL.md) records required contracts; later integration evidence for identity binding, full-frame signatures where needed, anti-rollback and operational alert/quarantine. |
| G-09 | No native `Fuzz*` functions or fuzz CI step at baseline | Bounded fuzz targets for both persistence parsers, signing frame decoding and DKG/derive/sign state transitions, with honest seed transcripts for ML-DSA-44/65, invariants and CI smoke runs. |
| G-10 | No final audit release or reproducible delivery manifest | Freeze exact final commit/tag, selected tracked-file package manifest and hashes; actual command outputs/tool versions; no review archives or production secrets. |
| G-11 | `keyshare.go`: full-key export APIs; ExportCompat is available | Explicit opt-in recovery/build policy and API impact, reduced-strength profile comments/docs, complete recovery-material AEAD contract and regression checks. |

Analyze `T^(i)` as public; do not claim that AEAD storage automatically conceals the cryptographic public transcript. Single-target lattice attack estimates are reference workloads, not proven security lower bounds. Sequentially repeating a single-target algorithm two/three times is one attack route, not a guaranteed one/1.6-bit security gain. Conditional-probability penalties apply to the applicable joint screening event; measured acceptance rates are empirical.

G-07 additionally requires `nu` in both `KeyParameterHash` and `SignParameterHash`, with the spectral-screening algorithm/version, margin and `1/nu^2` weighting frozen as part of key generation; signing startup must check key/sign-suite compatibility. Explain that legacy `"drop2-f64-v1"` bytes identify the historical key suite, not the active sampler. Require synchronized three-party upgrades or an explicit sign-suite version in frames for early mismatch rejection, plus mixed-version rejection tests. Derived-child fixtures must test the lack of independent root-context recomputation, not treat the child-rho relation as suite authentication.

## 4. Immediate execution batches

1. Establish this source/evidence baseline and bilingual threat/scope documents; correct misleading exposure-dependent table labels without changing numerical estimates.
2. Produce and review a concrete isolation/fuzz patch plan. Preserve default DKG/signing coverage and tagged Mode B CIRCL coverage; keep full-key export policy separate from a claim that one party can reconstruct a key.
3. Resolve explicit-token guard design, pre-Round-2 consumption state transitions and legacy format design before changing these security-sensitive APIs. These are not implemented in batch 1.
4. Build the reproducible estimator models and sampler/proof design for Phase A cryptographic review. Do not label unavailable runs or unresolved lemmas as complete.
5. Implement the reviewed design, verify the complete enabled-build matrix, and freeze the Phase B package only after open obligations have closure evidence.

## 5. Reproduction commands and missing targets

Baseline Go/module requirements are defined by `go.mod`: Go 1.25.0, unmodified CIRCL v1.6.5. Run target code only in a suitable isolated test environment, with no external network, allowlisted environment, read-only source/toolchain/dependency inputs, scratch-only writes and explicit resource/time limits. Keep module/toolchain fetching disabled and provide preloaded dependencies. No installed-dependency or estimator-download command is implied here.

Existing Linux checks, **not run in this batch**:

```sh
gofmt -l .
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1 go test -race -count=1 -timeout=10m ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -run=NONE -bench=. -benchtime=1x -timeout=10m ./...
```

`gofmt -l .` must return an empty list; its exit code alone is insufficient. `-race` needs a supported C toolchain. Record hardware, OS, Go version and build tags with results. Current CI defines formatting, vet, race and benchmark smoke checks, but triggers only on pushes to `main`/`dev` or pull requests targeting `main`/`dev`. A push to `audit-prep` alone does not trigger it. Before relying on CI for code changes, extend the trigger or open a PR targeting a configured branch and confirm the actual run.

Planned targets, **not yet present/runnable at baseline**: `FuzzUnmarshalKeyShare`, `FuzzUnmarshalExtendedRecoveryKey`, signing frame/state-machine and DKG/derive state-machine fuzzers. After adding each target, invoke it separately with a bounded `go test -run='^$' -fuzz='^TargetName$' -fuzztime=10s -parallel=1 .` inside the isolated environment. Parser round trips must only run on accepted canonical input; state-machine fuzzing must check failure-state invariants, not merely absence of panics.

`scripts/audit/` estimator commands, sampler distribution tests and timing tests do not exist yet. Their exact reproducible commands must accompany their implementations. The required `mldsa_testing` build matrix is planned; it is not a supported baseline tag or a test result today.

## 6. Environment validation

The initial sandboxed WSL inventory failed with `Wsl/E_ACCESSDENIED`; a permitted read-only query subsequently found Ubuntu 24.04/22.04. In Ubuntu 24.04's checked non-login shell, `prlimit` and `timeout` were present; `bwrap`, `go` and `sage` were not found on PATH. Docker Desktop's Linux engine pipe was unavailable. These observations do not prove tools are absent everywhere, nor establish a working isolated runner. Execution validation remains open; no repository-controlled build/test was launched.

## 7. Freeze checklist

- Exact final code commit and tag, plus dirty-state declaration, source/dependency/fixture hashes and selected tracked-file manifest.
- Include `docs/PRE_AUDIT_MEMO.zh-CN.md` in the manifest. Exclude `docs/superpowers/`, `docs/opus-review/` and external `reviews/`.
- Bilingual specifications, threat model, proof, scope/gap ledger and estimator report referring to that final revision.
- Default and opted-in build tests, CIRCL bidirectional/VerifyMu checks, race, fuzz corpus/smoke results, benchmark and timing/distribution diagnostics, with actual outputs.
- Sampler/sign-suite golden vectors and legacy root/child/recovery fixtures; quota/consumption/fencing regressions.
- All G-IDs either closed by cited evidence or explicitly accepted as limitations by the responsible reviewer; no silent production-security claim.
