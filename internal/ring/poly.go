// Package ring implements exact Z_q, integer, NTT, frozen 512-point FFT spectral
// screening, and SHAKE256-XOF share sampling primitives for Threshold ML-DSA.
package ring

import "fmt"

const (
	Q = 8380417
	N = 256
	D = 13
)

type (
	Poly    [N]uint32 // canonical coefficients in [0, Q)
	IntPoly [N]int32  // exact signed integer coefficients
	Vec     []Poly    // variable-length vector of canonical mod-Q polynomials
	IntVec  []IntPoly // variable-length vector of exact integer polynomials
	Mat     [][]Poly  // k x l matrix in NTT domain
)

// NewVec allocates a zeroed Vec of length n.
func NewVec(n int) Vec {
	return make(Vec, n)
}

// NewIntVec allocates a zeroed IntVec of length n.
func NewIntVec(n int) IntVec {
	return make(IntVec, n)
}

// CloneVec returns a deep copy of v.
func CloneVec(v Vec) Vec {
	if v == nil {
		return nil
	}
	out := make(Vec, len(v))
	copy(out, v)
	return out
}

// CloneIntVec returns a deep copy of v.
func CloneIntVec(v IntVec) IntVec {
	if v == nil {
		return nil
	}
	out := make(IntVec, len(v))
	copy(out, v)
	return out
}

// VecEqual reports whether two Vec values have equal length and identical coefficients.
func VecEqual(a, b Vec) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// IntVecEqual reports whether two IntVec values have equal length and identical coefficients.
func IntVecEqual(a, b IntVec) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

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

// VecAddModQ computes element-wise (a + b) mod Q.
func VecAddModQ(a, b Vec) Vec {
	if len(a) != len(b) {
		panic(fmt.Sprintf("ring: VecAddModQ length mismatch %d vs %d", len(a), len(b)))
	}
	out := make(Vec, len(a))
	for i := range a {
		for j := 0; j < N; j++ {
			out[i][j] = AddModQ(a[i][j], b[i][j])
		}
	}
	return out
}

// VecSubModQ computes element-wise (a - b) mod Q.
func VecSubModQ(a, b Vec) Vec {
	if len(a) != len(b) {
		panic(fmt.Sprintf("ring: VecSubModQ length mismatch %d vs %d", len(a), len(b)))
	}
	out := make(Vec, len(a))
	for i := range a {
		for j := 0; j < N; j++ {
			out[i][j] = SubModQ(a[i][j], b[i][j])
		}
	}
	return out
}

// InfNormIntVec returns max |v[i][j]| over int64 without int32 MinInt ambiguity.
func InfNormIntVec(v IntVec) int64 {
	var mx int64
	for i := range v {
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

// ZeroizeIntVec clears sensitive integer coefficients in place.
func ZeroizeIntVec(v IntVec) {
	for i := range v {
		clear(v[i][:])
	}
}
