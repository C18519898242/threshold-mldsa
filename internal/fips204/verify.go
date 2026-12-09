package fips204

import (
	"bytes"
	"crypto/sha3"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

// VerifyMu implements FIPS 204 ML-DSA.Verify_internal(pk, mu, sig) parameterized by s (§7.4 OP2-P2-4).
// Required because github.com/cloudflare/circl does not export VerifyMu.
func (s Scheme) VerifyMu(pkBytes []byte, mu [64]byte, sigBytes []byte) bool {
	if !s.valid() {
		return false
	}
	rho, t1, err := s.UnpackPublicKey(pkBytes)
	if err != nil {
		return false
	}
	cTilde, z1, h, ok := s.UnpackSig(sigBytes)
	if !ok {
		return false
	}

	matA := s.ExpandA(rho)
	zModQ := make(ring.Vec, s.L)
	for i := 0; i < s.L; i++ {
		zModQ[i] = ring.IntPolyToPoly(z1[i])
	}
	az := ring.MatVecMulNTT(matA, zModQ)

	cPoly := ring.IntPolyToPoly(s.SampleInBall(cTilde))
	cHat := ring.NTT(cPoly)

	wApprox := make(ring.Vec, s.K)
	for i := 0; i < s.K; i++ {
		var t1Shifted ring.Poly
		for u := 0; u < ring.N; u++ {
			t1Shifted[u] = (t1[i][u] << ring.D) % ring.Q
		}
		ct1 := ring.InvNTT(ring.PointwiseMul(cHat, ring.NTT(t1Shifted)))
		for u := 0; u < ring.N; u++ {
			wApprox[i][u] = ring.SubModQ(az[i][u], ct1[u])
		}
	}

	w1 := make(ring.Vec, s.K)
	for i := 0; i < s.K; i++ {
		for u := 0; u < ring.N; u++ {
			w1[i][u] = s.UseHintFIPS(uint8(h[i][u]), wApprox[i][u])
		}
	}

	w1Packed := s.PackW1(w1)
	cPrime := make([]byte, s.CTildeSize)
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(mu[:])
	_, _ = xof.Write(w1Packed)
	_, _ = xof.Read(cPrime)

	return bytes.Equal(cPrime, cTilde)
}
