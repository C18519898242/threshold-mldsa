# threshold-mldsa

**English** | [简体中文](README.zh-CN.md)

An experimental, pure I/O-free Go cryptography library for post-quantum **3-of-3 Threshold ML-DSA-65 (NIST FIPS 204)** signatures (`github.com/C18519898242/threshold-mldsa`, specification [`v0.4.4-proto-ready`](docs/PROTOCOL_SPEC.md)).

Designed as a **pure state-machine library** with no network, database, or filesystem coupling, it targets integration with [`mpc-node-api`](https://github.com/C18519898242/mpc-node-api) and [`go-mpc-sdk`](https://github.com/C18519898242/go-mpc-sdk) while producing **100% standard FIPS 204 signatures** verifiable by unmodified [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) (`v1.6.5`).

---

> [!WARNING]
> **Experimental Notice — Not Approved for Production**
>
> This repository implements the **Phase 2 prototype (`v0.4.4-proto-ready`)**. It has **not undergone an independent third-party cryptographic security audit** and **must not be used in production**.
> Open pre-production obligations tracked in [PROTOCOL_SPEC.md §9](docs/PROTOCOL_SPEC.md#9-v043-phase-2-prototype-scope--open-pre-production-obligations) include: finite-precision / constant-time sampling upgrade (`V-01`), full-transcript simulation covering rejected commitments, full `lattice-estimator` hybrid/dual evaluations on spectrally conditioned shares, and durable host ACID `SessionGuard` + Round 1/2/3 frame authentication.

---

## Core Design & Current Scope (`v0.4.4-proto-ready`)

- **Pure 3-of-3 Additive Secret Sharing**: All 3 parties ($P_1, P_2, P_3$) participate in signing, avoiding Lagrange / RSS coefficient blow-up and using Mithril-style unbalanced hyperball local rejection sampling ($\nu = 6$, Drop-2 scaling).
- **100% Standard FIPS 204 Verifier Parity**: Outputs standard 3,309-byte ML-DSA-65 signatures (Pure ML-DSA and External-$\mu$ modes) verified via unmodified `circl` `mldsa65.Verify` and internal `VerifyMu`.
- **Two ML-DSA-65 Experimental Profiles**:
  - **`MLDSA65Default` (Primary)**: $\eta_{\text{share}} = 2$, $B_{\max} = 690$, $K = 16$, `MaxBatches = 32`. Exports via lossless extended recovery format (`MLDSAXK1`).
  - **`MLDSA65ExportCompat` (Opt-in)**: Ternary shares ($\eta_{\text{share}} = 1$), $B_{\max} = 405$, $K = 10$, `MaxBatches = 16`. Enables native 4,032-byte FIPS 204 private key export & two-way `circl` closed-loop verification, at reduced heuristic security (~165.3 bit zero-collusion / ~151.5 bit 2-party collusion).
  - **`MLDSA44` & `MLDSA87`**: Explicitly **`UNSUPPORTED` in `v0.4`** (return `ErrUnsupportedParameterSet`).
- **Mode B (`SplitFromSeed` / `SplitStandardPrivateKey`) Boundary**: Strictly scoped to **functional testing and `circl` cross-verification only**. Splitting $[-4,4]$ secrets into uniform $[-2,2]^3$ shares leaks conditional information even to a single party ($I(s; s^{(1)}) = 0.352\text{ bit/coeff}$, ~992 bits total); **Mode B MUST NOT be used to migrate real production asset keys**.
- **Hardened `chainPath` Derivation & Versioned Persistence**:
  - `DeriveSession` deterministically derives hardened child keys from `rootSeed` with `RecoverRootShare` / `RecoverDerivedShare` counter recovery;
  - `(*KeyShare).MarshalBinary` / `UnmarshalKeyShare` (`MLDSAKS1` v1) strictly verifies profile bounds, canonical paths, read-only `Origin()`, root `KeyContext` / child `Rho`, `rootSeed` regeneration consistency, $A s_1^{(i)} + s_2^{(i)} \equiv T^{(i)} \pmod q$, `PK`, and `TR`.
- **Strict Per-Key Sequential Signing & Quota Barrier (`SessionGuard`)**:
  - Signing constructors require a non-nil shared `SessionGuard` (`ErrMissingGuard` if `nil`);
  - Enforces exclusive per-key active lease (`ErrConcurrentSessionActive`), idempotent per-session `Q_sign` reservation (`ReserveSession`), and atomic per-batch `ConsumeBatch` prior to reading secrets;
  - Includes `NewInMemoryGuard()` for unit tests/single-process demos (production hosts MUST inject a durable ACID DB implementation with bounded lease TTL and `(keyContext, pathBytes, sessionID, batch)` uniqueness).

---

## Supported Parameter Sets

| Parameter Set | Matrix $(k, \ell)$ | Public Key | Expanded Private Key | Signature | `v0.4.4-proto-ready` Status |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **ML-DSA-44** | $4 \times 4$ | 1,312 B | 2,560 B | 2,420 B | **UNSUPPORTED in `v0.4`** (`ErrUnsupportedParameterSet`) |
| **ML-DSA-65** | $6 \times 5$ | 1,952 B | 4,032 B | 3,309 B | **Supported** (`MLDSA65Default` primary; `MLDSA65ExportCompat` opt-in for 4032B export) |
| **ML-DSA-87** | $8 \times 7$ | 2,592 B | 4,896 B | 4,627 B | **UNSUPPORTED in `v0.4`** (`ErrUnsupportedParameterSet`) |

---

## Repository Layout

```text
threshold-mldsa/
├── params.go                   # Parameter profiles, SuiteID / ParameterHash golden derivations
├── errors.go                   # PartyID and sentinel / IdentifiableAbortError definitions
├── guard.go                    # SessionGuard interface contract & NewInMemoryGuard()
├── wire.go                     # RoundMessage, SuspectEvidence, EncodePathBytes, common helpers
├── keyshare.go                 # KeyShare, Origin(), MarshalBinary/UnmarshalKeyShare, key export
├── dkg.go                      # Mode A 4-phase DKG, RecoverRootShare, Mode B split/import
├── derive.go                   # 2-phase hardened chainPath derivation & RecoverDerivedShare
├── sign.go                     # 3-round signing state machine, Drop-2 sampler, R3-02 combiner
├── bench_test.go               # In-memory 3-party latency & wire-byte benchmarks
├── *_test.go                   # Protocol, adversarial, serialization, and circl closed-loop tests
├── internal/
│   ├── ring/                   # Poly, NTT, frozen 512-pt Cooley-Tukey FFT screening, XOF sampler
│   └── fips204/                # Power2Round, Decompose, MakeHint, ExpandA, VerifyMu, packing
├── docs/
│   ├── PROTOCOL_SPEC.md        # English protocol specification (v0.4.4-proto-ready)
│   └── PROTOCOL_SPEC.zh-CN.md  # Chinese protocol specification mirror
└── .github/workflows/ci.yml    # gofmt, go vet, CGO -race tests, benchmark smoke check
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

Measured locally via `go test -run=NONE -bench=. -benchmem -benchtime=2s .` on `go1.25.0 windows/amd64` (`Intel(R) Core(TM) i5-14600KF`).
Each benchmark executes **all 3 parties sequentially in one goroutine**, and `wire_bytes/op` reports the **combined `RoundMessage.Payload` bytes emitted by all 3 parties** across all phases/batches:

| Benchmark | Latency / op | Batches / op | Emitted Wire Bytes (All 3 Parties) | Allocations / op |
| :--- | :---: | :---: | :---: | :---: |
| `BenchmarkDKG_Default` | `0.80 ms` | — | `19,584 B` (~19.1 KiB) | `226,371 B` / 45 allocs |
| `BenchmarkDKG_ExportCompat` | `0.75 ms` | — | `19,584 B` (~19.1 KiB) | `226,358 B` / 45 allocs |
| `BenchmarkDerive_Default` | `0.78 ms` | — | `18,912 B` (~18.5 KiB) | `223,774 B` / 36 allocs |
| `BenchmarkSignPure_Default` | `139.1 ms` | `3.86` | `1,824,150 B` (~1.74 MiB) | `14.53 MB` / 196 allocs |
| `BenchmarkSignPure_ExportCompat` | `39.4 ms` | `1.62` | `577,463 B` (~564 KiB) | `5.56 MB` / 120 allocs |
| `BenchmarkKeyShareMarshalUnmarshal` | `0.16 ms` | — | — | `74,096 B` / 8 allocs |

---

## Roadmap

- [x] **Phase 1 — Protocol Specification & Security Review**
  - Authored [PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md) / [PROTOCOL_SPEC.zh-CN.md](docs/PROTOCOL_SPEC.zh-CN.md) (`v0.4` -> `v0.4.4-proto-ready`).
  - Completed adversarial specification & cryptographic cross-reviews covering commitments, Parseval spectral bounds, `R2-02` direct integer release, `R3-01` context binding, `R3-02` combiner fallback, `z1_inf`/`z2_corr` telemetry, and `SessionGuard` barriers.
- [x] **Phase 2 — Core Crypto Library & Cross-Verification**
  - Implemented `internal/ring`, `internal/fips204`, DKG, hardened path derivation, `KeyShare` binary persistence, key export/import, and the 3-round signing state machine.
  - Verified bit-exact compatibility with unmodified `github.com/cloudflare/circl v1.6.5`, 26 unit/adversarial tests, ~28k mutated wire-input fuzz trials, `go test -race`, and 3-party benchmarks.
- [ ] **Phase 3 — Node & SDK Integration**
  - Integrate with `mpc-node-api` (SQLite ACID `SessionGuard` with lease TTL & unique `(keyContext, pathBytes, sessionID, batch)` enforcement, encrypted `KeyStore` using `MarshalBinary`/`UnmarshalKeyShare`, mTLS peer transport, DoS alerting) and `go-mpc-sdk`.
- [ ] **Phase 4 — Pre-Production Proof Hardening & Standardization**
  - Close §9 pre-production obligations (`V-01` constant-time/fixed-point sampling proof, full-transcript proof, fixed-version `lattice-estimator` hybrid/dual runs), evaluate `ML-DSA-44` / `ML-DSA-87` and general $t$-of-$n$ thresholds, and track NIST IR 8214C (MPTS).

---

## References

- **NIST FIPS 204**: *Module-Lattice-Based Digital Signature Standard (ML-DSA)*
- **Mithril (ePrint 2026/013)**: *Efficient Threshold ML-DSA* (Sofía Celi, Rafaël del Pino, Thomas Espitau, Guilhem Niot, Thomas Prest)
- **Threshold Signatures Reloaded (ePrint 2025/1166)**: *ML-DSA and Enhanced Raccoon with Identifiable Aborts*
- **NIST IR 8214C**: *NIST First Call for Multi-Party Threshold Schemes (MPTS)*
- **Cloudflare CIRCL**: [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)
