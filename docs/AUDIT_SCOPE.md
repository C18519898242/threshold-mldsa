# Pre-audit scope and evidence ledger

**English** | [简体中文](AUDIT_SCOPE.zh-CN.md)

## 1. Identity and status

First recorded on 2026-12-09. Progress updated on 2026-12-13. The `audit-prep` branch is based on `27d0057`. Its first commit, `9210b84e063b7d379531adbd4bfcbfa141ef442b`, added v9 of `docs/PRE_AUDIT_MEMO.zh-CN.md`. Use the current revision of that brief for implementation. The final audit release will have a separate commit and tag (§7).

**Phase A snapshot.** `25575d76ebfe1f0b23aa9b91366900dbf469d959` passed [run 49086283303](https://github.com/C18519898242/threshold-mldsa/actions/runs/49086283303) and project review of Default KS2. See the [brief](../PHASE_A.md), [review guide](phase-a/REVIEW.md) and [second inequality draft](phase-a/REDUCTION.md). The archive records the separate packaging commit in `REVISION.json` and covers the inventory and content in `SHA256SUMS`.

[audit/BASELINE.json](audit/BASELINE.json) records SHA-256 hashes of Git blob bytes and source-inventory counts. Use `code_baseline` for `files` and `memo.commit` for the historical input memo. From a byte-preserving shell such as Bash, run `git cat-file blob "$revision:$path" | sha256sum` with the recorded revision and path. This uses the same bytes on all platforms regardless of checkout line endings. Historical test results refer to earlier runs.

## 2. Scope

Review and harden root package Go sources, `internal/ring`, `internal/fips204`, their tests/fixtures, `go.mod`/`go.sum`, `.github/workflows/ci.yml`, both READMEs, both protocol specifications and new audit/proof material. All three enabled profiles are in scope: `MLDSA44`, `MLDSA65Default`, `MLDSA65ExportCompat`; disabled `MLDSA87` must continue to fail closed.

Excluded from modification and audit packaging: untracked `docs/opus-review/` and external `reviews/`. Keep internal plans in `docs/superpowers/` local. Build the final package from an explicit file manifest that includes the versioned execution brief `docs/PRE_AUDIT_MEMO.zh-CN.md`. Host/SDK implementation, deployed services, production keys, spending API quota and publication are outside this library-preparation scope. Host obligations remain required assumptions; excluding their implementation does not establish compliance.

## 3. Open obligations

The rows below are engineering/proof obligations, not independently validated vulnerability findings or severity ratings. **Every row remains open.** A written contract is not implementation evidence.

| ID | Current source evidence | Required closure evidence |
| --- | --- | --- |
| G-01 | [Fixed-width implementation](../g01_mask.go) with strips, direct `crypto/rand` and exact rejection in [sign.go](../sign.go) | Review the [hybrid lemma](audit/G01_SAMPLER.md), generated code, erasure and hardware timing. |
| G-02 | [Theorem 1 and online simulation](SECURITY_PROOF.md) | **Primary Phase A open question, second inequality of §4.1.** How does J reduce to MLWE and SelfTargetMSIS/MSIS with screened per-party T, shared matrices, corrupt shares and related paths? Review the §4.9 additive argument, historical losses and ROM/QROM boundaries. |
| G-03 | [Two controls and 12 cases](audit/G03_ESTIMATES.md) cleared for Phase A | **Open question. How much preprocessing can be shared across multiple targets using the same A on one path?** Assess other paths with their derived ρ separately. No security credit for sequential +1 or +1.585 bits. Review table differences, conditioning, aggregate proxy and forgery assumptions. |
| G-04 | `sign.go` reserves and consumes before returning Round 2 | **Library review passed.** Review [G04 cases](audit/BATCH3_TEST_PLAN.md) and actual commits in fuzz tests. Durable restart evidence remains with the host. |
| G-05 | `guard.go` monotonic tokens, atomic checks and expiry. `sign.go` conditional release and cleanup diagnostics | **Library review passed.** See [migration](../CHANGELOG.md) for host transaction and admission requirements. Rollback resistance and outbound fencing require G-08. |
| G-06 | `modeb_disabled.go`, `modeb_testing.go`, `errors.go`, `keyshare.go` | **Implemented; pending auditor sign-off.** Default build isolates Mode B constructors behind `//go:build mldsa_testing` and rejects `KeyOriginModeBImport` across unmarshal/marshal/sign/derive/export (`ErrModeBDisabled` wrapping `ErrInvalidMessage`; `ErrMissingRootSeed` for valid Mode B derivation without `rootSeed`; `TestModeB_RejectedInDefaultBuild`) as an API/format misuse policy (plaintext tamper protection relies on host AEAD). `-tags mldsa_testing` preserves Mode B + CIRCL cross-checks. Workspace check confirmed `go-mpc-sdk` and `mpc-node-api` do not yet import `threshold-mldsa`. Verified on Linux CI run `48820473874` (`6b5c351`, `ubuntu-latest`, `-race`); follow-up `ErrModeBDisabled` refinement verified locally on Windows Go 1.25.0. |
| G-07 | Frozen v1 mapping, KS2/XK2, default KS2 DKG and v5 signing for both generations | Repeat host migration and rollback checks with G-08. Preserve historical exposure and quota records. |
| G-08 | Pure library delegates authenticated transport, AEAD and persistent state to hosts | [THREAT_MODEL.md](THREAT_MODEL.md) records required contracts; later integration evidence for identity binding, full-frame signatures where needed, anti-rollback and operational alert/quarantine. |
| G-09 | `fuzz_test.go`, `sign.go`, `.github/workflows/ci.yml` | **Implemented; pending auditor sign-off.** Implemented 5 bounded native fuzz targets (`FuzzUnmarshalKeyShare`, `FuzzUnmarshalExtendedRecoveryKey`, `FuzzDecodeRound3Payload`, `FuzzDKGAndDeriveStateMachine`, `FuzzSignStateMachine`) with ML-DSA-44/65 deterministic seeds (calling production `startBatch`/`sampleMasks`), canonical round-trip and abort/lease-release/zeroize invariants, and 5s CI smoke step. Verified on Linux CI run `48820473874` (`6b5c351`, `ubuntu-latest`, `-race` + 5 fuzz targets); follow-up `startBatch` deduplication verified locally on Windows Go 1.25.0. |
| G-10 | No final audit release or reproducible delivery manifest | Freeze exact final commit/tag, selected tracked-file package manifest and hashes; actual command outputs/tool versions; no review archives or production secrets. |
| G-11 | `keyshare.go`, `params.go`, `dkg_derive_test.go` | **Implemented; pending auditor sign-off.** Documented `CombineExportStandardPrivateKey` / `CombineExportExtendedKey` as opt-in 3-of-3 offline recovery APIs (prohibited on online signing nodes; mandatory zeroization and AEAD-at-rest without rollback protection), `MLDSA65ExportCompat` as explicit opt-in reduced-strength profile, and added `TestCombineExport_RecoveryBoundariesAndZeroize`. Verified on Linux CI run `48820473874` (`6b5c351`, `ubuntu-latest`, `-race`). |

Analyze `T^(i)` as public; do not claim that AEAD storage automatically conceals the cryptographic public transcript. Single-target lattice attack estimates are reference workloads, not proven security lower bounds. Sequentially repeating a single-target algorithm two/three times is one attack route, not a guaranteed one/1.6-bit security gain. Conditional-probability penalties apply to the applicable joint screening event; measured acceptance rates are empirical.

G-07 additionally requires `nu` in both `KeyParameterHash` and `SignParameterHash`, with the spectral-screening algorithm/version, margin and `1/nu^2` weighting frozen as part of key generation; signing startup must check key/sign-suite compatibility. The new v2 format must also include `origin` in authenticated suite/metadata binding so `KeyOriginModeBImport` cannot be rewritten in plaintext to `KeyOriginModeADKG`. Explain that legacy `"drop2-f64-v1"` bytes identify the historical key suite, not the active sampler. Require synchronized three-party upgrades or an explicit sign-suite version in frames for early mismatch rejection, plus mixed-version rejection tests. Derived-child fixtures must test the lack of independent root-context recomputation, not treat the child-rho relation as suite authentication.

### G-02 premises for Phase A

- **Matrix oracle.** Confirm whether [ExpandA](../internal/fips204/sample.go) may use an independent, unprogrammed classical SHAKE128 random oracle. [FIPS 204, Algorithms 30 and 32](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf#page=48) specify expansion. Uniform streams are a proof premise. The all-seed bounds in §§4.3 and 4.8 do not certify a particular concrete A. Account for conditioning on setup success.
- **Schedule and fresh source.** Verify delayed commitments, shared SHAKE256 streams, one fresh target per opening, bounded queries and the single-path ledger. Keep related paths and historical exposure explicit.
- **Shares.** Require exact spectral compliance and coefficient bounds. For the 206-bit Default cap cost check (E) per honest share, including children. [Default KS2](../keyshare.go) enforces it locally. Unverified Default KS1 retains 181 bits. Neither a remote party's energy nor its provenance follows from a suite header.

## 4. Review sequence and scope

1. **Internal Phase B candidate.** Prepare the proof, implementation, test and hardware evidence in §7. Identify a reproducible candidate by commit and manifest, list every remaining assumption and keep the package untagged. The candidate is internal work in progress.
2. **First external engagement, Phase A only.** Request review of the design, assumptions, proof obligations and their correspondence to the implementation. Supply code and test records as supporting evidence. Prioritize the reduction from J. Independently review the [A-R2 statistical lemma](audit/A_R2_STATISTICAL.md), the [§4.7 average cap lemma](SECURITY_PROOF.md), matrix selection and finite simulation. Record written findings and their disposition.
3. **Early review trigger.** If completion would require adopting a new critical assumption or changing the protocol, bring the affected question to Phase A before further dependent validation. Drafting a candidate assumption does not adopt it.
4. **After Phase A.** Address findings and rerun affected checks. Decide the scope of formal Phase B implementation review and the final freeze separately. Phase A alone grants no release approval.

## 5. Reproduction commands and missing targets

Baseline Go/module requirements are defined by `go.mod`: Go 1.25.0, unmodified CIRCL v1.6.5. Run target code only in a suitable isolated test environment, with no external network, allowlisted environment, read-only source/toolchain/dependency inputs, scratch-only writes and explicit resource/time limits. Keep module/toolchain fetching disabled and provide preloaded dependencies. No installed-dependency or estimator-download command is implied here.

Linux CI checks (`.github/workflows/ci.yml` triggers on `main`, `dev`, and `audit-prep`; executed and passed on `ubuntu-latest` for commit `6b5c351` in GitHub Actions run `48820473874`):

```sh
gofmt -l .
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet -tags mldsa_testing ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1 go test -race -count=1 -timeout=10m ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1 go test -tags mldsa_testing -race -count=1 -timeout=10m ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -run=NONE -bench=. -benchtime=1x -timeout=10m ./...
```

`gofmt -l .` must return an empty list; its exit code alone is insufficient. `-race` needs a supported C toolchain. Record hardware, OS, Go version and build tags with results. `.github/workflows/ci.yml` triggers on `main`, `dev`, and `audit-prep` pushes/PRs, running formatting, vet, `-race` tests for both default and `-tags mldsa_testing` builds, bounded 5s fuzz smoke runs, and benchmark smoke checks.

Implemented native fuzz targets in `fuzz_test.go`: `FuzzUnmarshalKeyShare`, `FuzzUnmarshalExtendedRecoveryKey`, `FuzzDecodeRound3Payload`, `FuzzDKGAndDeriveStateMachine`, and `FuzzSignStateMachine`. Invoke each target separately with a bounded `go test -run='^$' -fuzz='^TargetName$' -fuzztime=5s -parallel=1 .` inside the isolated environment. Parser round trips run only on accepted canonical input; state-machine fuzzing verifies failure-state invariants (aborted/done state, lease release, and zeroized original backing buffers).

[Replay instructions](../scripts/audit/README.md) cover G-03 evidence, G-02 numerical bounds, A-R2 review inputs and statistical bounds and G-01 coordinate and mask timings. Full signing is outside these timings.

## 6. Execution status

### Progress on 2026-12-13

Stage 1 batch 3 started at `4154e3e` on `audit-prep`. Stage 2 uses the reviewed `4b8137e` source. Formal closure requires the evidence and review decisions in §3.

| Work item | Status | Next step or acceptance evidence |
| --- | --- | --- |
| Bilingual threat model, scope and baseline | Established | Preserve historical inputs and evidence |
| Security estimate wording in §3.3 | Revised | G-03 covers new estimates |
| G-06 Mode B isolation | Implemented, awaiting auditor review | Default rejection and tagged interoperability |
| G-09 Five native fuzz targets and CI | Implemented, awaiting auditor review | v5 regression passed on `1908737` |
| G-11 Private key export boundary | Implemented, awaiting auditor review | Check offline recovery restrictions |
| **G-04 Round 2 accounting** | **Library review passed** | Pre-opening commits, replay, lost acknowledgements and same-ID restart regressions |
| **G-05 SessionGuard leases** | **Library review passed** | Generations, expiry, contention and G05-06 diagnostic regressions |
| **G-07 Key suite compatibility** | **v5 activation reviewed** | [Legacy manifest](../testdata/legacy_v1/manifest.json), [matrix](audit/BATCH3_TEST_PLAN.md), [signing vectors](../testdata/sign_v5.json) |
| G-08 Host contracts | Documented, integration evidence pending | Authenticated transport, outbound lease enforcement, AEAD, rollback protection and alerts |
| G-03 Lattice modeling | [Review found no blocker](audit/G03_ESTIMATES.md) | Phase A review of same-matrix targets, controls, aggregate proxy and conditional bounds |
| G-01 V-01 fixed-point sampler | [v5 arithmetic reviewed, Windows diagnostics recorded](audit/G01_SAMPLER.md) | Validate on bare-metal x86-64 and physical ARM64 |
| G-02 Full security reduction | [§4.9 first inequality and additive R2-02 provisionally closed](SECURITY_PROOF.md), pending independent review | Project review covered [A-R2](audit/A_R2_STATISTICAL.md) and the cap bound. Default KS2 enforces (E). Second inequality and historical losses open. |
| G-10 Final audit freeze | [Phase A materials](../PHASE_A.md) prepared, no external submission | Hardware, host and formal §7 freeze remain separate. No tag. |

Batch 3 delivers the [review record](audit/BATCH3_REVIEW.md), [design](audit/STAGE1_BATCH3.md), [acceptance plan](audit/BATCH3_TEST_PLAN.md) and [legacy public vectors](audit/LEGACY_V1_VECTORS.json). Review of `4154e3e..7a79762` cleared the G-04 budget and G-07 signing context for stage 2. [CI 48929613919](https://github.com/C18519898242/threshold-mldsa/actions/runs/48929613919) passed on `7a79762`. That commit left Go behavior unchanged. CI did not execute the proposed batch 3 cases.

Re-review of `7a79762..4b8137e` accepted all six revisions. [CI 48930673859](https://github.com/C18519898242/threshold-mldsa/actions/runs/48930673859) passed for `4b8137e` on Linux, including formatting, vet and race tests for both builds, five fuzz smoke tests and the benchmark smoke test. The G-03 runs are separate local Linux evidence.

[CI 48933214189](https://github.com/C18519898242/threshold-mldsa/actions/runs/48933214189) passed for `29ad851`. The project reviewer checked the 20 manifest entries and 17 logs for `4b8137e..29ad851` and reported independent Go rates of 98.640%, 97.865% and 98.535%. These observations supplement the original G-03 data. The scripts, §3.3 and this ledger address all four P3 findings.

`29ad851..4d09f81` passed [CI 48969097557](https://github.com/C18519898242/threshold-mldsa/actions/runs/48969097557). P1-1 and P1-2 now use the transfer factor and profile λ for budgeting. P2-1 replaces the challenge union with per-cube integration without assuming salt ensures a fresh challenge. P2-2 separates the index law from boundary coupling. The P3 piecewise CDF and [cost calculation](../scripts/audit/phase_a_budget.py) await review and measurement.

`4d09f81..030db49` passed [CI 48971399175](https://github.com/C18519898242/threshold-mldsa/actions/runs/48971399175). The hybrid lemma can enter Phase A. P1 and P3 add full scan volumes, an isochronous rejection design and [same-host timings](../scripts/audit/sampler_bench.csv). G-02 profile budgets remain unchanged.

`030db49..a7aa074` passed [CI 48973729766](https://github.com/C18519898242/threshold-mldsa/actions/runs/48973729766). Project review accepted uniform proposals. Subsequent work added one Newton normalization per slot, strips and [initial timings](../scripts/audit/g01_go_welch.csv).

`a7aa074..82e36d1` passed [CI 48976120848](https://github.com/C18519898242/threshold-mldsa/actions/runs/48976120848). That CI did not cover the prototype. Project review accepted the Newton bound and weight cancellation. AES-CTR was dropped because the generic switching bound falls short of the target. SHAKE256 expansion showed no speed benefit and was removed too. CI now runs non-timing `g01proto` tests. [Direct-source replay](../scripts/audit/g01_direct_batch.csv) and [stratified Welch records](../scripts/audit/g01_direct_welch.csv) cover WSL only.

`0273266` passed [CI 48977792054](https://github.com/C18519898242/threshold-mldsa/actions/runs/48977792054) before the Go API change. G-04/G-05 subsequently added coverage in [guard_test.go](../guard_test.go), [sign_guard_test.go](../sign_guard_test.go), [sign_test.go](../sign_test.go) and [fuzz_test.go](../fuzz_test.go). Local Windows/amd64 Go 1.25.0 checks covered pre-opening accounting, same-ID takeover, replay and cleanup failures for all three profiles plus ML-DSA-44 success on batch 32 and full exhaustion. In-memory fault injection leaves database reopen, snapshot rollback and network admission to host integration.

`bba2c99` passed [CI 48979986092](https://github.com/C18519898242/threshold-mldsa/actions/runs/48979986092) and project review. Follow-up coverage includes exact replay after a retryable Round 3 envelope error. `3b5f096` separately froze 27 public synthetic fixtures.

`982bbcc` passed [CI 48982159417](https://github.com/C18519898242/threshold-mldsa/actions/runs/48982159417). Project review accepted G-07 with a reverse framing correction in `aff5774`. `TestG07FrameBoundary` checks both directions. `TestG07SignBothGenerations` exercises the active suite, roots and children in both message modes. `TestG01SignV5Golden` pins six public transcripts. G-08 host evidence and external review remain open.

### Stage 1 batch 2 verification record

Stage 1 batch 2 (`G-06`, `G-09`, `G-11`) is **implemented and awaiting auditor sign-off**, with Linux CI verification recorded in GitHub Actions run `48820473874` (`6b5c351` on `ubuntu-latest`: `gofmt`, default & `mldsa_testing` `go vet` + `-race`, 5 bounded fuzz smoke runs, and benchmark smoke passed). Follow-up hardening (`startBatch` deduplication and `ErrModeBDisabled`) is verified locally on Windows Go 1.25.0 (`go vet`, default & tagged `go test`, and 5s fuzz smoke). [CI 48822762603](https://github.com/C18519898242/threshold-mldsa/actions/runs/48822762603) passed on `4154e3e` under `ubuntu-latest`, including formatting, both builds of vet and `-race`, all five fuzz smoke checks and benchmark smoke.

`1908737` passed [CI 48985912600](https://github.com/C18519898242/threshold-mldsa/actions/runs/48985912600) and project review of G-01 arithmetic and G-07 activation. Follow-up checks cover overflow rejection, budget/configuration agreement and heap placement. Windows reported a hypervisor. Both hardware runs, host validation and the two inequalities in G-02 §4.1 remain open.

`9c36707` passed [CI 49051545473](https://github.com/C18519898242/threshold-mldsa/actions/runs/49051545473). Project review accepted all four G-01 follow-ups and Theorem 1 for external review. [G-02 §§4.2–4.6](SECURITY_PROOF.md) specify local extraction, delayed opening, challenge programming and reconstruction from accepted responses. [Exact arithmetic](../scripts/audit/ideal_simulation.py) gives additive cap bounds of 135, 134 and 137 bits in profile order. The latter two fall short of the 192-bit reference. The alternative multiplicative bound requires a separate conditional rejection assumption.

`1084364` passed [CI 49055300441](https://github.com/C18519898242/threshold-mldsa/actions/runs/49055300441). Project review accepted the structure of §§4.2–4.4 and the signed-measure identity in §4.5. The matrix expectation in §4.3 and finite sampling constants in §4.6 still need independent review. [Section 4.5](SECURITY_PROOF.md) now shows why the unconditional image gap alone leaves an additive cap term and distinguishes this probability bound from G-03 work estimates.

`0e9a3ff` passed [CI 49070384006](https://github.com/C18519898242/threshold-mldsa/actions/runs/49070384006). [G-02 §4.7](SECURITY_PROOF.md) gives a challenge tail bound and [average cap replay](../scripts/audit/average_cap.py). Under exact spectral compliance, coefficient bounds and the classical ROM, the single-path cap costs for 44, 65Default and 65ExportCompat are below $2^{-190}$, $2^{-181}$ and $2^{-213}$. Default reaches $2^{-206}$ under energy condition (E). The former estimate used candidate selection and conditioning. Current Default KS2 checks (E) directly. This cap bound addresses only the geometric loss.

`0c5bab8` passed [CI 49077263197](https://github.com/C18519898242/threshold-mldsa/actions/runs/49077263197). The [A-R2 review draft](audit/A_R2.md) defines the outer and inner comparisons for three profiles and relates them to the G-02 additive bound. That commit only defined the comparison target.

`0750aa5` passed [CI 49079129491](https://github.com/C18519898242/threshold-mldsa/actions/runs/49079129491). Project review reproduced §4.7 and checked the A-R2 games. Ask Phase A to confirm the covariance condition of Chen–Dafnis–Paouris Theorem 1(i) and its use in §4.7.1. The [§4.8 replay](../scripts/audit/a_r2_statistical.py) covers six cases. Prioritize the joint support sum, rounding and the game transition after seed selection.

`cdf689d` passed [CI 49081393397](https://github.com/C18519898242/threshold-mldsa/actions/runs/49081393397). Project review reproduced the six bounds and checked joint supports, dual spacing, both sums and the all-seed transfer. [Default KS2 tests](../energy_test.go) cover the exact boundary, excess energy despite FFT compliance, KS1 compatibility and retired KS2/XK2 identifiers.

## 7. Freeze checklist

For the internal candidate use the checklist below, reserving tags for a formal freeze. Identify missing evidence, outstanding reviews and dependencies explicitly.

- Exact final code commit and tag, plus dirty-state declaration, source/dependency/fixture hashes and selected tracked-file manifest.
- Include `docs/PRE_AUDIT_MEMO.zh-CN.md` in the manifest. Exclude `docs/superpowers/`, `docs/opus-review/`, `docs/opus-review.zip` and external `reviews/`.
- Bilingual specifications, threat model, proof, scope/gap ledger and estimator report referring to that final revision.
- Default and opted-in build tests, CIRCL bidirectional/VerifyMu checks, race, fuzz corpus/smoke results, benchmark and timing/distribution diagnostics, with actual outputs.
- Sampler/sign-suite golden vectors and legacy root/child/recovery fixtures; quota/consumption/fencing regressions.
- All G-IDs either closed by cited evidence or explicitly accepted as limitations by the responsible reviewer; no silent production-security claim.
