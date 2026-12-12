# threshold-mldsa

**English** | [简体中文](README.zh-CN.md)

An experimental, pure I/O-free Go cryptography library for post-quantum **3-of-3 Threshold ML-DSA-44 & ML-DSA-65 (NIST FIPS 204)** signatures (`github.com/C18519898242/threshold-mldsa`, specification [`v0.5-proto-ready`](docs/PROTOCOL_SPEC.md)).

Designed as a **pure state-machine library** with no network, database, or filesystem coupling, it targets integration with [`mpc-node-api`](https://github.com/C18519898242/mpc-node-api) and [`go-mpc-sdk`](https://github.com/C18519898242/go-mpc-sdk) while producing **100% standard FIPS 204 signatures** verifiable by unmodified [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) (`v1.6.5` `mldsa44` / `mldsa65`).

---

> [!WARNING]
> **Experimental Notice — Not Approved for Production**
>
> This repository implements the **v5 audit-preparation build**. It has **not undergone an independent third-party cryptographic security audit** and **must not be used in production**.
> Open pre-production obligations tracked in [PROTOCOL_SPEC.md §9](docs/PROTOCOL_SPEC.md#9-v05-prototype-scope--open-pre-production-obligations) include: fixed-point proof and platform timing validation (`V-01`), full-transcript simulation covering rejected commitments, fixed-version `lattice-estimator` hybrid/dual evaluations on spectrally conditioned shares, and durable host ACID `SessionGuard` + Round 1/2/3 frame authentication.

---

## Core Design & Current Scope (`v0.5-proto-ready`)

- **Pure 3-of-3 Additive Secret Sharing**: All 3 parties ($P_1, P_2, P_3$) participate in signing, avoiding Lagrange / RSS coefficient blow-up and using Mithril-style unbalanced hyperball local rejection sampling (Drop-2 scaling: $\nu = 2$ on `MLDSA44`, $\nu = 6$ on `MLDSA65*`).
- **100% Standard FIPS 204 Verifier Parity**: Outputs standard **2,420-byte (ML-DSA-44)** and **3,309-byte (ML-DSA-65)** signatures (Pure ML-DSA and External-$\mu$ modes) verified via unmodified `circl` (`mldsa44.Verify` / `mldsa65.Verify`) and internal `VerifyMu`.
- **Three Supported Profiles (`MLDSA87` Disabled)**:
  - **`MLDSA44` (Solana `PQ Key Registry` / Tron `TIP-899`)**: $\eta_{\text{share}} = 2$, $B_{\max} = 580$, $\nu = 2$, $K = 32$, `MaxBatches = 32`. Matches standard ML-DSA-44 under the unconditioned simplified primal-uSVP/GSA 2-party collusion estimate ($\beta_{\text{BKZ}} \approx 424$; no unconditional overall security claim while §9 remains open); exports via `MLDSAXK1` (1,312B PK).
  - **`MLDSA65Default` (Primary ML-DSA-65)**: $\eta_{\text{share}} = 2$, $B_{\max} = 690$, $\nu = 6$, $K = 16$, `MaxBatches = 32`. Exports via lossless extended recovery format (`MLDSAXK1`).
  - **`MLDSA65ExportCompat` (Opt-in ML-DSA-65)**: Ternary shares ($\eta_{\text{share}} = 1$), $B_{\max} = 405$, $\nu = 6$, $K = 10$, `MaxBatches = 16`. Enables native 4,032-byte FIPS 204 private key export & two-way `circl` closed-loop verification, at reduced heuristic strength (~151.5 bit unconditioned single-share attack reference; full attack evaluation remains open). The ~165.3 bit aggregate-only reference does not cover exposure of individual `PartyPublicT` values.
  - **`MLDSA87`**: Explicitly **`UNSUPPORTED` in `v0.5`** (returns `ErrUnsupportedParameterSet`).
- **Mode B (`SplitFromSeed(profile, ...)` / `SplitStandardPrivateKey(profile, ...)`) Boundary**: Isolated behind `//go:build mldsa_testing` and strictly scoped to **functional testing and `circl` cross-verification only** (`-tags mldsa_testing`). As a misuse-prevention API/format policy, default production builds neither export Mode B splitters nor accept `KeyOriginModeBImport` shares across unmarshal, signing, derivation, or export (tamper resistance against `origin` byte alteration still relies on host AEAD). Splitting standard secrets into uniform $[-2,2]^3$ shares leaks conditional information even to a single party ($I(s; s^{(1)}) > 0$, e.g., ~992 bits total on ML-DSA-65); **Mode B MUST NOT be used to migrate real production asset keys**.
- **Hardened `chainPath` Derivation, Versioned AEAD Persistence & Memory Safety**:
  - `DeriveSession` deterministically derives hardened child keys from `rootSeed` with `RecoverRootShare` / `RecoverDerivedShare` counter recovery;
  - Hosts **MUST** persist `(*KeyShare).MarshalBinary()` (`MLDSAKS1` v1/v2) under **authenticated encryption (AEAD, e.g., AES-256-GCM / ChaCha20-Poly1305)**: `UnmarshalKeyShare` strictly verifies profile bounds, canonical paths, read-only `Origin()`, Mode B `ShareCtr == 0`, root `KeyContext` / child `Rho`, `rootSeed` regeneration consistency, $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$, `PK`, and `TR`, while host AEAD covers peer `PartyPublicT` low 13 bits, derived-child `Profile`/`WalletInstanceID`/`ChainCode`/`ShareCtr`, and `prfKeyShare` without `rootSeed`;
  - Because `KeyShare` holds slice-backed vectors in `v0.5`, do not shallow-copy by value (`*share`); use `MarshalBinary` / `UnmarshalKeyShare` for independent copies.
- **`v0.5` Go API Breaking Changes vs. `v0.4.4`** *(while `ML-DSA-65` wire frames & `MLDSAKS1` v1 persistence remain 100% backward compatible)*:
  - `KeyShare.PK` changed from `[1952]byte` to `[]byte`, and `(*KeyShare).PublicKeyBytes()` returns `[]byte`;
  - `CombineExportStandardPrivateKey(shares)` returns `([]byte, error)` instead of `([4032]byte, error)`;
  - `SplitFromSeed(profile, seed, walletInstanceID)` and `SplitStandardPrivateKey(profile, skBytes, walletInstanceID)` take an explicit `profile Profile` first argument.
- **Strict Per-Key Sequential Signing, Non-Aborting Telemetry & Quota Barrier (`SessionGuard`)**:
  - Signing constructors validate full `KeyShare` metadata/bounds and require a non-nil shared `SessionGuard` (`ErrMissingGuard` if `nil`);
  - See the [breaking Go API v0.6.0 migration](CHANGELOG.md). A fresh generation fences each lease. Round 2 reserves and consumes before exposing `w`. Use `ReplayRound2(batch)` for an open batch on the original live lease and `CleanupErr()` for terminal release diagnostics.
  - New DKG emits KS2. KS1 and KS2 both use the fixed-width v5 signer. Update all three parties together, retain quota history and allow 33 extra bytes per signing frame. See [migration](CHANGELOG.md) and [test vectors](testdata/sign_v5.json).
  - `SuspectEvents()` emits non-aborting `"z1_inf"` and **uncentered cosine similarity** `"z2_corr"` (`> 0.3`, overflow-safe `int64 -> float64`) telemetry;
  - Includes `NewInMemoryGuard()` for unit tests/single-process demos (production hosts MUST inject a durable ACID DB implementation with bounded lease TTL and `(keyContext, pathBytes, sessionID, batch)` uniqueness).

---

## Supported Parameter Sets

| Parameter Set | Matrix $(k, \ell)$ | Public Key | Expanded Private Key | Signature | `v0.5-proto-ready` Status |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **ML-DSA-44** | $4 \times 4$ | 1,312 B | 2,560 B | 2,420 B | **Supported** (`MLDSA44`, $\eta_{\text{share}}=2$, $\nu=2$, $K=32$) |
| **ML-DSA-65** | $6 \times 5$ | 1,952 B | 4,032 B | 3,309 B | **Supported** (`MLDSA65Default` primary; `MLDSA65ExportCompat` opt-in for 4032B export) |
| **ML-DSA-87** | $8 \times 7$ | 2,592 B | 4,896 B | 4,627 B | **UNSUPPORTED in `v0.5`** (`ErrUnsupportedParameterSet`) |

---

## Repository Layout

```text
threshold-mldsa/
├── params.go                   # Parameter profiles (MLDSA44 / MLDSA65*), SuiteID / ParameterHash golden derivations
├── errors.go                   # PartyID and sentinel / IdentifiableAbortError definitions
├── guard.go                    # SessionGuard interface contract & NewInMemoryGuard()
├── wire.go                     # RoundMessage, SuspectEvidence, EncodePathBytes, common helpers
├── keyshare.go                 # KeyShare, Origin(), AEAD-at-rest MarshalBinary/UnmarshalKeyShare, key export
├── dkg.go                      # Mode A 4-phase DKG and RecoverRootShare
├── modeb_disabled.go           # Default build gate disabling Mode B (!mldsa_testing)
├── modeb_testing.go            # Mode B split/import for testing & circl cross-verify (mldsa_testing)
├── derive.go                   # 2-phase hardened chainPath derivation & RecoverDerivedShare
├── sign.go                     # 3-round signing state machine, Drop-2 sampler, uncentered cosine telemetry, R3-02 combiner
├── bench_test.go               # In-memory 3-party latency & wire-byte benchmarks (ML-DSA-44 & ML-DSA-65)
├── fuzz_test.go                # Native Go fuzz targets for parsers, Round 3 decoding, and DKG/derive/sign state machines
├── *_test.go                   # Protocol, adversarial, serialization, zeroization, and circl closed-loop tests
├── internal/
│   ├── ring/                   # Slice-backed Poly/Vec/Mat, NTT, frozen 512-pt Cooley-Tukey FFT screening, XOF sampler
│   └── fips204/                # scheme.go (MLDSA44()/MLDSA65()), Power2Round, Decompose, MakeHint, ExpandA, VerifyMu, packing
├── docs/
│   ├── PROTOCOL_SPEC.md        # English protocol specification (v0.5-proto-ready)
│   └── PROTOCOL_SPEC.zh-CN.md  # Chinese protocol specification mirror
└── .github/workflows/ci.yml    # gofmt, go vet, CGO -race (default + mldsa_testing), fuzz smoke, benchmark smoke
```

---

## Quick Start

```go
package main

import (
	"bytes"
	"crypto/rand"
	"log"

	mldsa "github.com/C18519898242/threshold-mldsa"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func main() {
	walletID := []byte("example-wallet")
	var dkgSID, signSID [32]byte
	_, _ = rand.Read(dkgSID[:])
	_, _ = rand.Read(signSID[:])

	// 1. Run 3-party DKG (in production, each party runs on a separate node over mTLS).
	var dkgSess [3]mldsa.DKGSession
	for i := 0; i < 3; i++ {
		s, err := mldsa.NewDKGSession(mldsa.MLDSA65Default, walletID, dkgSID, mldsa.PartyID(i+1), nil)
		if err != nil {
			log.Fatal(err)
		}
		dkgSess[i] = s
		defer s.Zeroize()
	}
	// Exchange Phase1CommitSeeds -> Phase2RevealSeeds -> Phase3CommitT -> Phase4RevealT -> Finalize ...
	var p1, p2, p3, p4 [3]mldsa.RoundMessage
	for i := 0; i < 3; i++ {
		p1[i], _ = dkgSess[i].Phase1CommitSeeds()
	}
	for i := 0; i < 3; i++ {
		p2[i], _ = dkgSess[i].Phase2RevealSeeds([2]mldsa.RoundMessage{p1[(i+1)%3], p1[(i+2)%3]})
	}
	for i := 0; i < 3; i++ {
		p3[i], _ = dkgSess[i].Phase3CommitT([2]mldsa.RoundMessage{p2[(i+1)%3], p2[(i+2)%3]})
	}
	for i := 0; i < 3; i++ {
		p4[i], _ = dkgSess[i].Phase4RevealT([2]mldsa.RoundMessage{p3[(i+1)%3], p3[(i+2)%3]})
	}
	var shares [3]*mldsa.KeyShare
	for i := 0; i < 3; i++ {
		sh, err := dkgSess[i].Finalize([2]mldsa.RoundMessage{p4[(i+1)%3], p4[(i+2)%3]})
		if err != nil {
			log.Fatal(err)
		}
		// Persist sh.MarshalBinary() encrypted at rest; reload via mldsa.UnmarshalKeyShare(...)
		raw, _ := sh.MarshalBinary()
		shares[i], _ = mldsa.UnmarshalKeyShare(raw)
	}

	// 2. Each party shares one durable SessionGuard across all sessions (NewInMemoryGuard for demos only).
	guards := [3]mldsa.SessionGuard{
		mldsa.NewInMemoryGuard(),
		mldsa.NewInMemoryGuard(),
		mldsa.NewInMemoryGuard(),
	}
	msg := []byte("hello post-quantum threshold ML-DSA-65")

	var signSess [3]mldsa.SignSession
	for i := 0; i < 3; i++ {
		s, err := mldsa.NewPureSignSession(shares[i], signSID, msg, nil, guards[i])
		if err != nil {
			log.Fatal(err)
		}
		signSess[i] = s
		defer s.Zeroize() // always call Zeroize on abandoned/finished sessions to release lease
	}

	// 3. Drive sequential retry batches until Finalize returns retry == false.
	var sig []byte
	for {
		var r1, r2, r3 [3]mldsa.RoundMessage
		for i := 0; i < 3; i++ {
			r1[i], _ = signSess[i].StartBatch()
		}
		for i := 0; i < 3; i++ {
			r2[i], _ = signSess[i].AdvanceRound2([2]mldsa.RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
		}
		for i := 0; i < 3; i++ {
			r3[i], _ = signSess[i].AdvanceRound3([2]mldsa.RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
		}
		var retry bool
		for i := 0; i < 3; i++ {
			s, r, err := signSess[i].Finalize([2]mldsa.RoundMessage{r3[(i+1)%3], r3[(i+2)%3]})
			if err != nil {
				log.Fatal(err)
			}
			sig, retry = s, r
		}
		if !retry {
			break
		}
	}

	// 4. Verify with unmodified cloudflare/circl.
	var pk mldsa65.PublicKey
	_ = pk.UnmarshalBinary(shares[0].PublicKeyBytes())
	if !mldsa65.Verify(&pk, msg, nil, sig) || !bytes.Equal(shares[0].PublicKeyBytes(), shares[1].PublicKeyBytes()) {
		log.Fatal("verification failed")
	}
}
```

---

## Benchmarks (In-Memory 3-Party Total Cost)

Measured locally via `go test '-run=NONE' '-bench=.' '-benchmem' '-benchtime=1s' .` on `go1.25.0 windows/amd64` (`Intel(R) Core(TM) i5-14600KF`).
Each benchmark executes **all 3 parties sequentially in one goroutine**, and `wire_bytes/op` reports the **combined `RoundMessage.Payload` bytes emitted by all 3 parties** across all phases/batches:

| Benchmark | Latency / op | Batches / op | Emitted Wire Bytes (All 3 Parties) | Allocations / op |
| :--- | :---: | :---: | :---: | :---: |
| `BenchmarkDKG_Default` | `0.79 ms` | — | `19,584 B` (~19.1 KiB) | `516,102 B` / 135 allocs |
| `BenchmarkDKG_ExportCompat` | `0.76 ms` | — | `19,584 B` (~19.1 KiB) | `515,884 B` / 135 allocs |
| `BenchmarkDKG_MLDSA44` | `0.54 ms` | — | `13,440 B` (~13.1 KiB) | `339,224 B` / 129 allocs |
| `BenchmarkDerive_Default` | `0.79 ms` | — | `18,912 B` (~18.5 KiB) | `514,284 B` / 126 allocs |
| `BenchmarkDerive_MLDSA44` | `0.54 ms` | — | `12,768 B` (~12.5 KiB) | `337,497 B` / 120 allocs |
| `BenchmarkSignPure_Default` | `180.6 ms` | `5.00` | `2,361,427 B` (~2.25 MiB) | `44.65 MB` / 6,032 allocs |
| `BenchmarkSignPure_ExportCompat` | `49.7 ms` | `2.08` | `721,525 B` (~705 KiB) | `12.45 MB` / 1,802 allocs |
| `BenchmarkSignPure_MLDSA44` | `145.8 ms` | `2.80` | `1,740,478 B` (~1.66 MiB) | `34.88 MB` / 6,603 allocs |
| `BenchmarkKeyShareMarshalUnmarshal` | `0.18 ms` | — | — | `181,953 B` / 37 allocs |
| `BenchmarkKeyShareMarshalUnmarshal_MLDSA44` | `0.11 ms` | — | — | `118,673 B` / 35 allocs |

---

## Roadmap

- [x] **Phase 1 — Protocol Specification & Security Review**
  - Authored [PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md) / [PROTOCOL_SPEC.zh-CN.md](docs/PROTOCOL_SPEC.zh-CN.md) (`v0.4` -> `v0.5-proto-ready`).
  - Completed adversarial specification & cryptographic cross-reviews covering commitments, Parseval spectral bounds, `R2-02` direct integer release, `R3-01` context binding, `R3-02` combiner fallback, `z1_inf`/uncentered-cosine `z2_corr` telemetry, `SessionGuard` barriers, and `ML-DSA-44` parameter/Monte-Carlo derivations.
- [x] **Phase 2 — Core Crypto Library & Cross-Verification (`ML-DSA-44` + `ML-DSA-65`)**
  - Implemented multi-profile `internal/ring`, `internal/fips204`, DKG, hardened path derivation, `KeyShare` binary persistence (AEAD contract), key export/import, and the 3-round signing state machine for `MLDSA44`, `MLDSA65Default`, and `MLDSA65ExportCompat`.
  - Historical validation covered bit-exact compatibility with unmodified `github.com/cloudflare/circl v1.6.5` (`mldsa44` & `mldsa65`), `v0.4.4 -> v0.5` backward wire/persistence interoperability, Linux/WSL `go test -race`, and 3-party benchmarks. The `27d0057` source inventory contains **32 top-level tests across 3 packages**; this pre-audit documentation batch did not rerun them (see [audit scope](docs/AUDIT_SCOPE.md)).
- [ ] **Phase 3 — Node & SDK Integration**
  - Integrate with `mpc-node-api` (SQLite ACID `SessionGuard` with lease TTL & unique `(keyContext, pathBytes, sessionID, batch)` enforcement, AEAD-encrypted `KeyStore` using `MarshalBinary`/`UnmarshalKeyShare`, mTLS peer transport, DoS alerting) and `go-mpc-sdk` (adapting to `v0.5` slice-based PK/SK API signatures).
- [ ] **Phase 4 — Pre-Production Proof Hardening & Standardization**
  - Close §9 pre-production obligations (`V-01` constant-time/fixed-point sampling proof, full-transcript proof, fixed-version `lattice-estimator` hybrid/dual runs on ML-DSA-44/65), evaluate `ML-DSA-87` and general $t$-of-$n$ thresholds, and track NIST IR 8214C (MPTS).

---

## Pre-Audit Preparation

Current assumptions and open evidence requirements are tracked in the [threat model](docs/THREAT_MODEL.md) and [audit scope](docs/AUDIT_SCOPE.md). They distinguish existing behavior from planned hardening and do not certify production security.

```sh
# Default build tests vs. Mode B testing/circl cross-verification build:
go test -count=1 ./...
go test -tags mldsa_testing -count=1 ./...

# Bounded native fuzz smoke checks:
go test -run='^$' -fuzz='^FuzzUnmarshalKeyShare$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzUnmarshalExtendedRecoveryKey$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzDecodeRound3Payload$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzDKGAndDeriveStateMachine$' -fuzztime=5s -parallel=1 .
go test -run='^$' -fuzz='^FuzzSignStateMachine$' -fuzztime=5s -parallel=1 .
```

## References

- **NIST FIPS 204**: *Module-Lattice-Based Digital Signature Standard (ML-DSA)*
- **Mithril (ePrint 2026/013)**: *Efficient Threshold ML-DSA* (Sofía Celi, Rafaël del Pino, Thomas Espitau, Guilhem Niot, Thomas Prest)
- **Threshold Signatures Reloaded (ePrint 2025/1166)**: *ML-DSA and Enhanced Raccoon with Identifiable Aborts*
- **NIST IR 8214C**: *NIST First Call for Multi-Party Threshold Schemes (MPTS)*
- **Cloudflare CIRCL**: [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)
