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
// parameterized by s.Gamma2 and s.Alpha = 2*s.Gamma2.
func (s Scheme) DecomposeFIPS(r uint32) (r1 uint32, r0 int32) {
	rMod := int32(r % ring.Q)
	rem := rMod % s.Alpha
	if rem > s.Gamma2 {
		rem -= s.Alpha
	}
	if rMod-rem == ring.Q-1 {
		return 0, rem - 1
	}
	return uint32((rMod - rem) / s.Alpha), rem
}

// HighBitsFIPS returns r1 from s.DecomposeFIPS(r).
func (s Scheme) HighBitsFIPS(r uint32) uint32 {
	r1, _ := s.DecomposeFIPS(r)
	return r1
}

// LowBitsFIPS returns r0 from s.DecomposeFIPS(r).
func (s Scheme) LowBitsFIPS(r uint32) int32 {
	_, r0 := s.DecomposeFIPS(r)
	return r0
}

// MakeHintFIPS implements FIPS 204 Algorithm 39 given zModQ, rModQ in [0, Q).
func (s Scheme) MakeHintFIPS(zModQ, rModQ uint32) uint8 {
	r1 := s.HighBitsFIPS(rModQ)
	v1 := s.HighBitsFIPS(ring.AddModQ(rModQ%ring.Q, zModQ%ring.Q))
	if r1 != v1 {
		return 1
	}
	return 0
}

// MakeHintFromLowBits implements circl's low-bit hint shortcut (§7.2).
// Precondition: z0ModQ = (w0 - f) mod Q in [0, Q) and w1 = s.HighBitsFIPS(w).
func (s Scheme) MakeHintFromLowBits(z0ModQ, w1 uint32) uint8 {
	qMinusG2 := uint32(ring.Q - s.Gamma2)
	if z0ModQ <= uint32(s.Gamma2) || z0ModQ > qMinusG2 || (z0ModQ == qMinusG2 && w1 == 0) {
		return 0
	}
	return 1
}

// UseHintFIPS implements FIPS 204 Algorithm 40 wrapping modulo s.HighBitsMod
// (44 for ML-DSA-44, 16 for ML-DSA-65).
func (s Scheme) UseHintFIPS(h uint8, rModQ uint32) uint32 {
	r1, r0 := s.DecomposeFIPS(rModQ)
	if h == 0 {
		return r1
	}
	if r0 > 0 {
		if r1+1 >= s.HighBitsMod {
			return 0
		}
		return r1 + 1
	}
	if r1 == 0 {
		return s.HighBitsMod - 1
	}
	return r1 - 1
}
