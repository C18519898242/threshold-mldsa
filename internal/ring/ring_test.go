package ring

import (
	"crypto/sha3"
	"math"
	"math/cmplx"
	"testing"
)

func TestNTTRoundTripAndNegacyclicMul(t *testing.T) {
	var a, b Poly
	for i := 0; i < N; i++ {
		a[i] = uint32((i*7919 + 12345) % Q)
		b[i] = uint32((i*104729 + 54321) % Q)
	}

	if got := InvNTT(NTT(a)); got != a {
		t.Fatalf("InvNTT(NTT(a)) mismatch")
	}

	got := PolyMulModQ(a, b)

	// Naive schoolbook negacyclic convolution mod Q.
	var want Poly
	for i := 0; i < N; i++ {
		var acc int64
		for j := 0; j <= i; j++ {
			acc += int64(a[j]) * int64(b[i-j])
		}
		for j := i + 1; j < N; j++ {
			acc -= int64(a[j]) * int64(b[N+i-j])
		}
		want[i] = ModQ64(acc)
	}
	if got != want {
		t.Fatalf("PolyMulModQ != naive negacyclic convolution")
	}
}

func TestEvalNegacyclicMagSqMatchesNaiveComplex(t *testing.T) {
	var p IntPoly
	for i := 0; i < N; i++ {
		p[i] = int32((i%5) - 2)
	}
	got := EvalNegacyclicMagSq(p)

	for j := 0; j < N; j++ {
		theta := math.Pi * float64(2*j+1) / float64(N)
		zeta := cmplx.Exp(complex(0, theta))
		val := complex(0, 0)
		zk := complex(1, 0)
		for u := 0; u < N; u++ {
			val += complex(float64(p[u]), 0) * zk
			zk *= zeta
		}
		want := real(val)*real(val) + imag(val)*imag(val)
		if math.Abs(got[j]-want) > 1e-8 {
			t.Fatalf("j=%d: EvalNegacyclicMagSq=%v, naive=%v", j, got[j], want)
		}
	}
}

func TestR201SpectralRegressionVector(t *testing.T) {
	// §3.3 mandatory R2-01 counterexample:
	// s2[0] = -2 + X^64 - X^128 - X^192, c = sum_{j=0..15} X^j(-1 + X^128 - X^192) + X^16
	var s1 IntVecL
	var s2 IntVecK
	s2[0][0] = -2
	s2[0][64] = 1
	s2[0][128] = -1
	s2[0][192] = -1

	var c IntPoly
	for j := 0; j < 16; j++ {
		c[j] += -1
		c[j+128] += 1
		c[j+192] += -1
	}
	c[16] += 1

	// Verify weight(c) == 49.
	weight := 0
	for i := 0; i < N; i++ {
		if c[i] != 0 {
			if c[i] != 1 && c[i] != -1 {
				t.Fatalf("unexpected c[%d]=%d", i, c[i])
			}
			weight++
		}
	}
	if weight != Tau {
		t.Fatalf("challenge weight = %d, want %d", weight, Tau)
	}

	prod := NegacyclicMulInt(c, s2[0])
	var normSq int64
	for i := 0; i < N; i++ {
		normSq += int64(prod[i]) * int64(prod[i])
	}
	if normSq != 599 {
		t.Fatalf("exact ||c*s||_2^2 = %d, want 599", normSq)
	}

	bSpec := SpectralBound(s1, s2, 6, Tau)
	if math.Abs(bSpec-24.903531) > 1e-5 {
		t.Fatalf("SpectralBound = %.6f, want ~24.903531", bSpec)
	}
	actual := math.Sqrt(float64(normSq))
	if bSpec < actual {
		t.Fatalf("Parseval spectral bound %f < actual norm %f", bSpec, actual)
	}
}

func TestSampleShareFromXOF(t *testing.T) {
	for _, eta := range []int{1, 2} {
		xof1 := sha3.NewSHAKE256()
		_, _ = xof1.Write([]byte("test-seed-vector"))
		s1a, s2a, ka, err := SampleShareFromXOF(xof1, eta)
		if err != nil {
			t.Fatalf("SampleShareFromXOF(eta=%d) error: %v", eta, err)
		}

		xof2 := sha3.NewSHAKE256()
		_, _ = xof2.Write([]byte("test-seed-vector"))
		s1b, s2b, kb, err := SampleShareFromXOF(xof2, eta)
		if err != nil {
			t.Fatalf("SampleShareFromXOF repeat(eta=%d) error: %v", eta, err)
		}
		if s1a != s1b || s2a != s2b || ka != kb {
			t.Fatalf("SampleShareFromXOF(eta=%d) is not deterministic", eta)
		}
		if InfNormIntVecL(s1a) > int64(eta) || InfNormIntVecK(s2a) > int64(eta) {
			t.Fatalf("sampled share exceeds eta=%d", eta)
		}
		if ka == ([32]byte{}) {
			t.Fatalf("unexpected zero prfKey")
		}
	}
}
