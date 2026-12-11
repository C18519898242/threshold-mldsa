//go:build mldsa_testing

package mldsa

import (
	"crypto/rand"
	"fmt"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const modeBEnabled = true

// --- Mode B: Trusted Dealer Splitting & External Standard Key Import (§4.2) ---

var splitTriplesBySum [9][][3]int32 // indexed by sum + 4 for sum in [-4, 4] (covers both eta=2 and eta=4)

func init() {
	const maxStdEta = 4
	for a := int32(-2); a <= 2; a++ {
		for b := int32(-2); b <= 2; b++ {
			for c := int32(-2); c <= 2; c++ {
				sum := a + b + c
				if sum >= -maxStdEta && sum <= maxStdEta {
					splitTriplesBySum[sum+maxStdEta] = append(splitTriplesBySum[sum+maxStdEta], [3]int32{a, b, c})
				}
			}
		}
	}
}

func randomChoiceIndex(n int) (int, error) {
	if n <= 1 {
		return 0, nil
	}
	limit := (256 / n) * n
	var b [1]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if int(b[0]) < limit {
			return int(b[0]) % n, nil
		}
	}
}

// SplitFromSeed derives a standard FIPS 204 keypair via circl (mldsa44 for MLDSA44,
// mldsa65 for MLDSA65Default) from seed and splits it into 3-of-3 additive KeyShares (§4.2 Mode B).
// Requires -tags mldsa_testing; disabled in default production builds.
//
// Security Boundary (§2.3): Mode B uniform [-2, 2]^3 splitting leaks conditional information
// about the underlying secret key to a single party (ML-DSA-65: 0.352 bit/coeff, ~992 bits;
// ML-DSA-44: 0.093 bit/coeff, ~191 bits). Mode B MUST NOT be used to import or migrate real
// production asset keys; it is strictly scoped for functional testing and circl cross-verification.
//
// v0.5 API Breaking: added leading profile parameter.
func SplitFromSeed(profile Profile, seed [32]byte, walletInstanceID []byte) ([3]*KeyShare, error) {
	defer clear(seed[:])
	if _, err := GetParams(profile); err != nil {
		return [3]*KeyShare{}, err
	}
	var skBytes []byte
	var err error
	switch profile {
	case MLDSA44:
		_, skCircl := mldsa44.NewKeyFromSeed(&seed)
		skBytes, err = skCircl.MarshalBinary()
	case MLDSA65Default:
		_, skCircl := mldsa65.NewKeyFromSeed(&seed)
		skBytes, err = skCircl.MarshalBinary()
	default:
		return [3]*KeyShare{}, fmt.Errorf("%w: Mode B requires MLDSA44 or MLDSA65Default", ErrInvalidMessage)
	}
	if err != nil {
		return [3]*KeyShare{}, err
	}
	defer clear(skBytes)
	return SplitStandardPrivateKey(profile, skBytes, walletInstanceID)
}

// SplitStandardPrivateKey splits a standard expanded FIPS 204 private key (2560B MLDSA44 or
// 4032B MLDSA65Default) into 3-of-3 additive shares in [-2, 2] passing spectral screening (§4.2 Mode B).
// It verifies internal consistency of the imported t0 and tr fields against (rho, s1, s2)
// and 3-way XOR-splits K into prfKeyShare so CombineExportStandardPrivateKey restores the
// original private key byte-for-byte.
// Requires -tags mldsa_testing; disabled in default production builds.
//
// Security Boundary (§2.3): Single-party leakage is I(s; s^(1)) = 0.352 bit/coeff (~992 bits)
// on ML-DSA-65 and 0.093 bit/coeff (~191 bits) on ML-DSA-44. Mode B MUST NOT be used to
// migrate real production asset keys; use Mode A DKG instead.
//
// v0.5 API Breaking: added leading profile parameter.
func SplitStandardPrivateKey(profile Profile, skBytes []byte, walletInstanceID []byte) (out [3]*KeyShare, err error) {
	params, err := GetParams(profile)
	if err != nil {
		return out, err
	}
	if !allowsModeB(profile) {
		return out, fmt.Errorf("%w: Mode B requires MLDSA44 or MLDSA65Default", ErrInvalidMessage)
	}
	sc := params.scheme

	rho, kStd, trStd, s1Std, s2Std, t0Std, err := sc.UnpackPrivateKey(skBytes)
	defer func() {
		clear(kStd[:])
		ring.ZeroizeIntVec(s1Std)
		ring.ZeroizeIntVec(s2Std)
	}()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrInvalidMessage, err)
	}

	matA := sc.ExpandA(rho)
	tFull := computePublicT(matA, s1Std, s2Std)
	t1Recomp := make(ring.Vec, sc.K)
	t0Recomp := make(ring.IntVec, sc.K)
	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1Recomp[b][u], t0Recomp[b][u] = fips204.Power2Round(tFull[b][u])
		}
	}
	if !ring.IntVecEqual(t0Recomp, t0Std) {
		return out, fmt.Errorf("%w: imported private key t0 mismatch", ErrInvalidMessage)
	}
	pkRecomp, err := sc.PackPublicKey(rho, t1Recomp)
	if err != nil {
		return out, err
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp)
	if trRecomp != trStd {
		return out, fmt.Errorf("%w: imported private key tr mismatch", ErrInvalidMessage)
	}

	var chainCode [32]byte
	if _, err := rand.Read(chainCode[:]); err != nil {
		return out, err
	}
	keyContext, err := computeKeyContext(params.SuiteID, walletInstanceID, rho, chainCode)
	if err != nil {
		return out, err
	}

	var s1Shares [3]ring.IntVec
	var s2Shares [3]ring.IntVec
	var prfKeys [3][32]byte
	for i := 0; i < 3; i++ {
		s1Shares[i] = ring.NewIntVec(sc.L)
		s2Shares[i] = ring.NewIntVec(sc.K)
	}
	defer func() {
		for i := 0; i < 3; i++ {
			ring.ZeroizeIntVec(s1Shares[i])
			ring.ZeroizeIntVec(s2Shares[i])
			clear(prfKeys[i][:])
		}
	}()

	const maxStdEta = 4
	for attempt := 0; attempt < 256; attempt++ {
		for a := 0; a < sc.L; a++ {
			for u := 0; u < ring.N; u++ {
				choices := splitTriplesBySum[s1Std[a][u]+maxStdEta]
				idx, rErr := randomChoiceIndex(len(choices))
				if rErr != nil {
					return out, rErr
				}
				tr := choices[idx]
				s1Shares[0][a][u] = tr[0]
				s1Shares[1][a][u] = tr[1]
				s1Shares[2][a][u] = tr[2]
			}
		}
		for b := 0; b < sc.K; b++ {
			for u := 0; u < ring.N; u++ {
				choices := splitTriplesBySum[s2Std[b][u]+maxStdEta]
				idx, rErr := randomChoiceIndex(len(choices))
				if rErr != nil {
					return out, rErr
				}
				tr := choices[idx]
				s2Shares[0][b][u] = tr[0]
				s2Shares[1][b][u] = tr[1]
				s2Shares[2][b][u] = tr[2]
			}
		}
		if ring.PassesSpectralScreening(s1Shares[0], s2Shares[0], int(params.Nu), sc.Tau, int(params.BMax)) &&
			ring.PassesSpectralScreening(s1Shares[1], s2Shares[1], int(params.Nu), sc.Tau, int(params.BMax)) &&
			ring.PassesSpectralScreening(s1Shares[2], s2Shares[2], int(params.Nu), sc.Tau, int(params.BMax)) {
			goto ok
		}
	}
	return out, ErrCounterOverflow

ok:
	if _, err := rand.Read(prfKeys[0][:]); err != nil {
		return out, err
	}
	if _, err := rand.Read(prfKeys[1][:]); err != nil {
		return out, err
	}
	for j := 0; j < 32; j++ {
		prfKeys[2][j] = kStd[j] ^ prfKeys[0][j] ^ prfKeys[1][j]
	}

	var partyPublicT [3]ring.Vec
	for i := 0; i < 3; i++ {
		partyPublicT[i] = computePublicT(matA, s1Shares[i], s2Shares[i])
	}
	for i := 0; i < 3; i++ {
		out[i], err = buildKeyShare(
			params,
			KeyOriginModeBImport,
			walletInstanceID,
			PartyID(i+1),
			0,
			nil,
			append([]byte(nil), rootPathBytes...),
			rho,
			chainCode,
			keyContext,
			s1Shares[i],
			s2Shares[i],
			prfKeys[i],
			false,
			[32]byte{},
			partyPublicT,
		)
		if err != nil {
			for j := 0; j < i; j++ {
				out[j].Zeroize()
				out[j] = nil
			}
			return out, err
		}
	}
	return out, nil
}
