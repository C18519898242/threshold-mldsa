package fips204

import (
	"crypto/sha3"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

// VerifyMu implements FIPS 204 ML-DSA.Verify_internal(pk, mu, sig) for ML-DSA-65 (§7.4 OP2-P2-4).
// Required because github.com/cloudflare/circl/sign/mldsa/mldsa65 does not export VerifyMu.
func VerifyMu(pkBytes []byte, mu [64]byte, sigBytes []byte) bool {
	rho, t1, err := UnpackPublicKey(pkBytes)
	if err != nil {
		return false
	}
	cTilde, z1, h, ok := UnpackSig(sigBytes)
	if !ok {
		return false
	}

	matA := ExpandA(rho)
	var zModQ ring.VecL
	for i := 0; i < ring.L; i++ {
		zModQ[i] = ring.IntPolyToPoly(z1[i])
	}
	az := ring.MatVecMulNTT(matA, zModQ)

	cPoly := ring.IntPolyToPoly(SampleInBall(cTilde))
	cHat := ring.NTT(cPoly)

	var wApprox ring.VecK
	for i := 0; i < ring.K; i++ {
		var t1Shifted ring.Poly
		for u := 0; u < ring.N; u++ {
			t1Shifted[u] = (t1[i][u] << ring.D) % ring.Q
		}
		ct1 := ring.InvNTT(ring.PointwiseMul(cHat, ring.NTT(t1Shifted)))
		for u := 0; u < ring.N; u++ {
			wApprox[i][u] = ring.SubModQ(az[i][u], ct1[u])
		}
	}

	var w1 ring.VecK
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			w1[i][u] = UseHintFIPS(uint8(h[i][u]), wApprox[i][u])
		}
	}

	w1Packed := PackW1(w1)
	var cPrime [CTildeSize]byte
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(mu[:])
	_, _ = xof.Write(w1Packed[:])
	_, _ = xof.Read(cPrime[:])

	return cPrime == cTilde
}
