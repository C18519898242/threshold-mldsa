// Package ring implements exact Z_q, integer, NTT, frozen 512-point FFT spectral
// screening, and SHAKE256-XOF share sampling primitives for Threshold ML-DSA-65.
package ring

const (
	Q      = 8380417
	N      = 256
	K      = 6
	L      = 5
	D      = 13
	Eta    = 4
	Tau    = 49
	Beta   = Tau * Eta // 196
	Gamma1 = 1 << 19   // 524288
	Gamma2 = (Q - 1) / 32
	Alpha  = 2 * Gamma2 // 523776
	Omega  = 55
)

type (
	Poly    [N]uint32 // canonical coefficients in [0, Q)
	IntPoly [N]int32  // exact signed integer coefficients
	VecK    [K]Poly
	VecL    [L]Poly
	IntVecK [K]IntPoly
	IntVecL [L]IntPoly
	Mat     [K][L]Poly // A matrix in NTT domain
)

// ModQ reduces a signed int32 canonically into [0, Q).
func ModQ(x int32) uint32 {
	r := int64(x) % Q
	if r < 0 {
		r += Q
	}
	return uint32(r)
}

// ModQ64 reduces a signed int64 canonically into [0, Q).
func ModQ64(x int64) uint32 {
	r := x % Q
	if r < 0 {
		r += Q
	}
	return uint32(r)
}

// CenterModQ maps a canonical residue x in [0, Q) to [-(Q-1)/2, +(Q-1)/2].
func CenterModQ(x uint32) int32 {
	if x > (Q-1)/2 {
		return int32(x) - Q
	}
	return int32(x)
}

// AddModQ computes (a + b) mod Q for canonical a, b < Q.
func AddModQ(a, b uint32) uint32 {
	s := a + b
	if s >= Q {
		s -= Q
	}
	return s
}

// SubModQ computes (a - b) mod Q for canonical a, b < Q.
func SubModQ(a, b uint32) uint32 {
	if a >= b {
		return a - b
	}
	return a + Q - b
}

// IntPolyToPoly reduces an exact signed polynomial modulo Q.
func IntPolyToPoly(p IntPoly) (out Poly) {
	for i := 0; i < N; i++ {
		out[i] = ModQ(p[i])
	}
	return out
}

// VecKAddModQ computes element-wise (a + b) mod Q.
func VecKAddModQ(a, b VecK) (out VecK) {
	for i := 0; i < K; i++ {
		for j := 0; j < N; j++ {
			out[i][j] = AddModQ(a[i][j], b[i][j])
		}
	}
	return out
}

// VecKSubModQ computes element-wise (a - b) mod Q.
func VecKSubModQ(a, b VecK) (out VecK) {
	for i := 0; i < K; i++ {
		for j := 0; j < N; j++ {
			out[i][j] = SubModQ(a[i][j], b[i][j])
		}
	}
	return out
}

// InfNormIntVecL returns max |v[i][j]| over int64 without int32 MinInt ambiguity.
func InfNormIntVecL(v IntVecL) int64 {
	var mx int64
	for i := 0; i < L; i++ {
		for j := 0; j < N; j++ {
			c := int64(v[i][j])
			if c < 0 {
				c = -c
			}
			if c > mx {
				mx = c
			}
		}
	}
	return mx
}

// InfNormIntVecK returns max |v[i][j]| over int64 without int32 MinInt ambiguity.
func InfNormIntVecK(v IntVecK) int64 {
	var mx int64
	for i := 0; i < K; i++ {
		for j := 0; j < N; j++ {
			c := int64(v[i][j])
			if c < 0 {
				c = -c
			}
			if c > mx {
				mx = c
			}
		}
	}
	return mx
}

// ZeroizeIntVecL clears sensitive integer coefficients in place.
func ZeroizeIntVecL(v *IntVecL) {
	if v == nil {
		return
	}
	clear(v[:])
}

// ZeroizeIntVecK clears sensitive integer coefficients in place.
func ZeroizeIntVecK(v *IntVecK) {
	if v == nil {
		return
	}
	clear(v[:])
}
