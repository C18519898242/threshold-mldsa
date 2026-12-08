// Package fips204 implements ML-DSA-65 FIPS 204 rounding, MakeHint/UseHint, ExpandA,
// SampleInBall, ComputeMu, bit packing, and ML-DSA.Verify_internal (VerifyMu).
package fips204

import "github.com/C18519898242/threshold-mldsa/internal/ring"

// Power2Round implements FIPS 204 Algorithm 35 for d = 13:
// r = r1 * 2^13 + r0 mod Q with r0 in (-4096, 4096].
func Power2Round(r uint32) (r1 uint32, r0 int32) {
	rMod := int32(r % ring.Q)
	rem := rMod & ((1 << ring.D) - 1)
	if rem > (1 << (ring.D - 1)) {
		rem -= 1 << ring.D
	}
	return uint32((rMod - rem) >> ring.D), rem
}

// DecomposeFIPS implements FIPS 204 Algorithm 36 (high-first signature: r1, r0)
// for ML-DSA-65 (gamma2 = (Q-1)/32 = 261888, alpha = 2*gamma2 = 523776).
func DecomposeFIPS(r uint32) (r1 uint32, r0 int32) {
	rMod := int32(r % ring.Q)
	rem := rMod % ring.Alpha
	if rem > ring.Gamma2 {
		rem -= ring.Alpha
	}
	if rMod-rem == ring.Q-1 {
		return 0, rem - 1
	}
	return uint32((rMod - rem) / ring.Alpha), rem
}

// HighBitsFIPS returns r1 from DecomposeFIPS(r).
func HighBitsFIPS(r uint32) uint32 {
	r1, _ := DecomposeFIPS(r)
	return r1
}

// LowBitsFIPS returns r0 from DecomposeFIPS(r).
func LowBitsFIPS(r uint32) int32 {
	_, r0 := DecomposeFIPS(r)
	return r0
}

// MakeHintFIPS implements FIPS 204 Algorithm 39 given zModQ, rModQ in [0, Q).
func MakeHintFIPS(zModQ, rModQ uint32) uint8 {
	r1 := HighBitsFIPS(rModQ)
	v1 := HighBitsFIPS(ring.AddModQ(rModQ%ring.Q, zModQ%ring.Q))
	if r1 != v1 {
		return 1
	}
	return 0
}

// MakeHintFromLowBits implements circl's low-bit hint shortcut (§7.2).
// Precondition: z0ModQ = (w0 - f) mod Q in [0, Q) and w1 = HighBitsFIPS(w).
func MakeHintFromLowBits(z0ModQ, w1 uint32) uint8 {
	if z0ModQ <= ring.Gamma2 || z0ModQ > ring.Q-ring.Gamma2 || (z0ModQ == ring.Q-ring.Gamma2 && w1 == 0) {
		return 0
	}
	return 1
}

// UseHintFIPS implements FIPS 204 Algorithm 40 for ML-DSA-65 (m = 16).
func UseHintFIPS(h uint8, rModQ uint32) uint32 {
	r1, r0 := DecomposeFIPS(rModQ)
	if h == 0 {
		return r1
	}
	if r0 > 0 {
		return (r1 + 1) & 15
	}
	return (r1 + 15) & 15
}
