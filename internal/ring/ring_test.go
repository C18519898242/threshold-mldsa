package ring

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/cmplx"
	"testing"
)

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += k
	return k, err
}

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

	// Basis monomial check: X^255 * X = -1 in Z[X]/(X^256 + 1).
	var x255ModQ, x1ModQ Poly
	x255ModQ[255] = 1
	x1ModQ[1] = 1
	prodModQ := PolyMulModQ(x255ModQ, x1ModQ)
	var wantNegOne Poly
	wantNegOne[0] = Q - 1
	if prodModQ != wantNegOne {
		t.Fatalf("PolyMulModQ(X^255, X)[0] = %d, want %d", prodModQ[0], Q-1)
	}

	var x255Int, x1Int IntPoly
	x255Int[255] = 1
	x1Int[1] = 1
	prodInt := NegacyclicMulInt(x255Int, x1Int)
	if prodInt[0] != -1 {
		t.Fatalf("NegacyclicMulInt(X^255, X)[0] = %d, want -1", prodInt[0])
	}
	for i := 1; i < N; i++ {
		if prodInt[i] != 0 {
			t.Fatalf("NegacyclicMulInt(X^255, X)[%d] = %d, want 0", i, prodInt[i])
		}
	}
}

func TestIntegerBoundsAndMinInt32(t *testing.T) {
	if got := ModQ(math.MinInt32); got >= Q {
		t.Fatalf("ModQ(MinInt32) = %d >= Q", got)
	}
	if got := ModQ(-1); got != Q-1 {
		t.Fatalf("ModQ(-1) = %d, want %d", got, Q-1)
	}

	var vl IntVecL
	vl[L-1][N-1] = math.MinInt32
	if got := InfNormIntVecL(vl); got != 2147483648 {
		t.Fatalf("InfNormIntVecL(MinInt32) = %d, want 2147483648", got)
	}

	var vk IntVecK
	vk[K-1][N-1] = math.MinInt32
	if got := InfNormIntVecK(vk); got != 2147483648 {
		t.Fatalf("InfNormIntVecK(MinInt32) = %d, want 2147483648", got)
	}
}

func TestEvalNegacyclicMagSqMatchesNaiveComplex(t *testing.T) {
	var p IntPoly
	for i := 0; i < N; i++ {
		p[i] = int32((i % 5) - 2)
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

	// Verify s1 1/nu^2 scaling and PassesSpectralScreening boundary margin (B_max - 1e-3).
	// Constant polynomial s1[0][0] = 2 -> |s1(zeta_j)|^2 = 4 -> S_j = 4 / 36 -> B_spec = sqrt(49 * 4 / 36) = 7/3.
	var s1Only IntVecL
	s1Only[0][0] = 2
	bS1 := SpectralBound(s1Only, IntVecK{}, 6, Tau)
	if math.Abs(bS1-(7.0/3.0)) > 1e-10 {
		t.Fatalf("SpectralBound(s1 constant 2) = %.12f, want 7/3", bS1)
	}
	if PassesSpectralScreening(s1Only, IntVecK{}, 6, Tau, 2) {
		t.Fatalf("PassesSpectralScreening(bMax=2) should be false for 7/3")
	}
	if !PassesSpectralScreening(s1Only, IntVecK{}, 6, Tau, 3) {
		t.Fatalf("PassesSpectralScreening(bMax=3) should be true for 7/3")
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

func hashShareStream(s1 IntVecL, s2 IntVecK, prfKey [32]byte) string {
	h := sha256.New()
	var le [4]byte
	for a := 0; a < L; a++ {
		for u := 0; u < N; u++ {
			binary.LittleEndian.PutUint32(le[:], uint32(s1[a][u]))
			_, _ = h.Write(le[:])
		}
	}
	for b := 0; b < K; b++ {
		for u := 0; u < N; u++ {
			binary.LittleEndian.PutUint32(le[:], uint32(s2[b][u]))
			_, _ = h.Write(le[:])
		}
	}
	_, _ = h.Write(prfKey[:])
	return hex.EncodeToString(h.Sum(nil))
}

func TestSampleShareFromXOFGoldenVectorsAndBoundaries(t *testing.T) {
	// Golden vectors independently verified against SHAKE256("test-seed-vector") (M1-P2-02).
	cases := []struct {
		eta           int
		wantCoeffByte int
		wantPRFHex    string
		wantSHA256    string
		wantFirst16   [16]int32
	}{
		{
			eta:           1,
			wantCoeffByte: 3737,
			wantPRFHex:    "959e76f0aa4b41227f1bf189995838564406d4110be48fe8b951e23adf3c0e7f",
			wantSHA256:    "fa0d4ea32f54df19861ed94d683221f00c61498c7c263ed44b01739afd0e8235",
			wantFirst16:   [16]int32{-1, 0, 1, -1, -1, 1, 0, 0, 1, 0, 1, 1, 1, 1, 0, 0},
		},
		{
			eta:           2,
			wantCoeffByte: 4462,
			wantPRFHex:    "99baca1292a7809204c2acbc4e05cf733103a39cf3c2d732581710871e5dba08",
			wantSHA256:    "8ac509d0394b3dee7e4fb6d395ef61083e90b7c36ff8a0feb4fb31a9505bb5c8",
			wantFirst16:   [16]int32{-1, 1, 2, 0, -2, 1, -1, 2, 2, 2, 2, -1, -2, 1, 2, -2},
		},
	}

	for _, tc := range cases {
		xof := sha3.NewSHAKE256()
		_, _ = xof.Write([]byte("test-seed-vector"))
		cr := &countingReader{r: xof}

		s1, s2, prfKey, err := SampleShareFromXOF(cr, tc.eta)
		if err != nil {
			t.Fatalf("SampleShareFromXOF(eta=%d): %v", tc.eta, err)
		}
		if gotCoeffBytes := cr.n - 32; gotCoeffBytes != tc.wantCoeffByte {
			t.Fatalf("eta=%d consumed coeff bytes = %d, want %d", tc.eta, gotCoeffBytes, tc.wantCoeffByte)
		}
		if gotPRF := hex.EncodeToString(prfKey[:]); gotPRF != tc.wantPRFHex {
			t.Fatalf("eta=%d prfKey = %s, want %s", tc.eta, gotPRF, tc.wantPRFHex)
		}
		if gotDigest := hashShareStream(s1, s2, prfKey); gotDigest != tc.wantSHA256 {
			t.Fatalf("eta=%d stream SHA256 = %s, want %s", tc.eta, gotDigest, tc.wantSHA256)
		}
		for u := 0; u < 16; u++ {
			if s1[0][u] != tc.wantFirst16[u] {
				t.Fatalf("eta=%d s1[0][%d] = %d, want %d", tc.eta, u, s1[0][u], tc.wantFirst16[u])
			}
		}
	}

	// Synthetic stream: verify rejected bytes are consumed, s1->s2 transition, and final 32B PRF boundary.
	// With eta=2 (mask=0x07, limit=4): 0x05, 0x06, 0x07, 0x0f must be rejected;
	// 0x00 -> +2, 0x01 -> +1, 0x02 -> 0, 0x03 -> -1, 0x04 -> -2.
	stream := make([]byte, 0, L*N+K*N+4+32)
	stream = append(stream, 0x05, 0x06, 0x07, 0x0f) // rejected prefix
	stream = append(stream, 0x00, 0x01, 0x02, 0x03, 0x04)
	for len(stream) < 4+L*N {
		stream = append(stream, 0x02) // remaining s1 coeffs = 0
	}
	stream = append(stream, 0x04) // first s2[0][0] = -2 right at s1/s2 boundary
	for i := 1; i < K*N; i++ {
		stream = append(stream, 0x00) // remaining s2 coeffs = +2
	}
	wantSyntheticPRF := [32]byte{}
	for i := range wantSyntheticPRF {
		wantSyntheticPRF[i] = byte(0xA0 + i)
	}
	stream = append(stream, wantSyntheticPRF[:]...)

	s1Syn, s2Syn, prfSyn, err := SampleShareFromXOF(bytes.NewReader(stream), 2)
	if err != nil {
		t.Fatalf("synthetic SampleShareFromXOF: %v", err)
	}
	want5 := [5]int32{2, 1, 0, -1, -2}
	for u, w := range want5 {
		if s1Syn[0][u] != w {
			t.Fatalf("synthetic s1[0][%d] = %d, want %d", u, s1Syn[0][u], w)
		}
	}
	if s2Syn[0][0] != -2 || s2Syn[0][1] != 2 || s2Syn[K-1][N-1] != 2 {
		t.Fatalf("synthetic s2 boundary mismatch: s2[0][0]=%d, s2[0][1]=%d, s2[last]=%d",
			s2Syn[0][0], s2Syn[0][1], s2Syn[K-1][N-1])
	}
	if prfSyn != wantSyntheticPRF {
		t.Fatalf("synthetic PRF boundary mismatch")
	}

	// EOF / short-read errors: truncated in coefficients and truncated in PRF.
	if _, _, _, err := SampleShareFromXOF(bytes.NewReader(stream[:100]), 2); !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		t.Fatalf("truncated coeff stream err = %v, want EOF/ErrUnexpectedEOF", err)
	}
	if _, _, _, err := SampleShareFromXOF(bytes.NewReader(stream[:len(stream)-1]), 2); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated PRF stream err = %v, want io.ErrUnexpectedEOF", err)
	}
}
