package ring

import "fmt"

const (
	nttZetaRoot = 1753
	inv256ModQ  = 8347681 // 256^(-1) mod Q
)

var (
	nttZetas    [N]uint32
	invNTTZetas [N]uint32
)

func init() {
	for i := 0; i < N; i++ {
		brv := bitRev8(uint8(i))
		nttZetas[i] = modPow(nttZetaRoot, uint32(brv))
	}
	for i := 0; i < N; i++ {
		invNTTZetas[i] = SubModQ(0, nttZetas[255-i])
	}
}

func bitRev8(x uint8) uint8 {
	var r uint8
	for i := 0; i < 8; i++ {
		r = (r << 1) | ((x >> i) & 1)
	}
	return r
}

func modPow(base, exp uint32) uint32 {
	res := uint64(1)
	b := uint64(base % Q)
	for exp > 0 {
		if exp&1 == 1 {
			res = (res * b) % Q
		}
		b = (b * b) % Q
		exp >>= 1
	}
	return uint32(res)
}

// NTT implements FIPS 204 Algorithm 41, transforming a polynomial in [0, Q) to NTT domain.
func NTT(a Poly) Poly {
	w := a
	k := 0
	for length := N / 2; length >= 1; length >>= 1 {
		for start := 0; start < N; start += 2 * length {
			k++
			zeta := uint64(nttZetas[k])
			for j := start; j < start+length; j++ {
				t := uint32((zeta * uint64(w[j+length])) % Q)
				w[j+length] = SubModQ(w[j], t)
				w[j] = AddModQ(w[j], t)
			}
		}
	}
	return w
}

// InvNTT implements FIPS 204 Algorithm 42, returning canonical coefficients in [0, Q).
func InvNTT(a Poly) Poly {
	w := a
	k := N - 1
	for length := 1; length < N; length <<= 1 {
		for start := 0; start < N; start += 2 * length {
			zeta := uint64(Q - nttZetas[k])
			k--
			for j := start; j < start+length; j++ {
				t := w[j]
				w[j] = AddModQ(t, w[j+length])
				diff := SubModQ(t, w[j+length])
				w[j+length] = uint32((zeta * uint64(diff)) % Q)
			}
		}
	}
	for j := 0; j < N; j++ {
		w[j] = uint32((uint64(w[j]) * inv256ModQ) % Q)
	}
	return w
}

// PointwiseMul multiplies two NTT-domain polynomials coefficient-wise modulo Q.
func PointwiseMul(a, b Poly) (out Poly) {
	for i := 0; i < N; i++ {
		out[i] = uint32((uint64(a[i]) * uint64(b[i])) % Q)
	}
	return out
}

// PolyMulModQ computes a * b mod (X^256 + 1, Q) via NTT.
func PolyMulModQ(a, b Poly) Poly {
	return InvNTT(PointwiseMul(NTT(a), NTT(b)))
}

// MatVecMulNTT computes A * v mod (X^256 + 1, Q), assuming A is already in NTT domain.
func MatVecMulNTT(a Mat, v Vec) Vec {
	k := len(a)
	l := len(v)
	vh := make(Vec, l)
	for j := 0; j < l; j++ {
		vh[j] = NTT(v[j])
	}
	out := make(Vec, k)
	for i := 0; i < k; i++ {
		if len(a[i]) != l {
			panic(fmt.Sprintf("ring: MatVecMulNTT row %d length %d != %d", i, len(a[i]), l))
		}
		var acc Poly
		for j := 0; j < l; j++ {
			prod := PointwiseMul(a[i][j], vh[j])
			for u := 0; u < N; u++ {
				acc[u] = AddModQ(acc[u], prod[u])
			}
		}
		out[i] = InvNTT(acc)
	}
	return out
}

// NegacyclicMulInt computes exact integer product c * s in Z[X]/(X^256 + 1)
// using int64 accumulators. Scoped strictly to protocol operands (weight-39/49 {-1,0,1}
// challenge c multiplied by bounded secret shares <= 2 or t0 <= 4096, so |acc| <= 200,704);
// NOT a general-purpose checked multiplier for arbitrary full-width int32 pairs.
func NegacyclicMulInt(c, s IntPoly) (out IntPoly) {
	for i := 0; i < N; i++ {
		var acc int64
		for j := 0; j <= i; j++ {
			acc += int64(c[j]) * int64(s[i-j])
		}
		for j := i + 1; j < N; j++ {
			acc -= int64(c[j]) * int64(s[N+i-j])
		}
		if acc > (1<<31)-1 || acc < -(1<<31) {
			panic(fmt.Sprintf("ring: int32 overflow in NegacyclicMulInt at index %d: %d", i, acc))
		}
		out[i] = int32(acc)
	}
	return out
}

// unused helper silencer if invNTTZetas is kept aligned with table-based tests
var _ = invNTTZetas
