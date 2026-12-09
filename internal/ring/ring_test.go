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

	vl := NewIntVec(5)
	vl[4][N-1] = math.MinInt32
	if got := InfNormIntVec(vl); got != 2147483648 {
		t.Fatalf("InfNormIntVec(vl MinInt32) = %d, want 2147483648", got)
	}

	vk := NewIntVec(6)
	vk[5][N-1] = math.MinInt32
	if got := InfNormIntVec(vk); got != 2147483648 {
		t.Fatalf("InfNormIntVec(vk MinInt32) = %d, want 2147483648", got)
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
	s1Only := NewIntVec(5)
	s1Only[0][0] = 2
	bS1 := SpectralBound(s1Only, NewIntVec(6), 6, 49)
	if math.Abs(bS1-(7.0/3.0)) > 1e-10 {
		t.Fatalf("SpectralBound(s1 constant 2) = %.12f, want 7/3", bS1)
	}
	if PassesSpectralScreening(s1Only, NewIntVec(6), 6, 49, 2) {
		t.Fatalf("PassesSpectralScreening(bMax=2) should be false for 7/3")
	}
	if !PassesSpectralScreening(s1Only, NewIntVec(6), 6, 49, 3) {
		t.Fatalf("PassesSpectralScreening(bMax=3) should be true for 7/3")
	}
}

func TestR201SpectralRegressionVector(t *testing.T) {
	// §3.3 mandatory ML-DSA-65 R2-01 counterexample:
	// s2[0] = -2 + X^64 - X^128 - X^192, c = sum_{j=0..15} X^j(-1 + X^128 - X^192) + X^16
	const tau65 = 49
	s1 := NewIntVec(5)
	s2 := NewIntVec(6)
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
	if weight != tau65 {
		t.Fatalf("challenge weight = %d, want %d", weight, tau65)
	}

	prod := NegacyclicMulInt(c, s2[0])
	var normSq int64
	for i := 0; i < N; i++ {
		normSq += int64(prod[i]) * int64(prod[i])
	}
	if normSq != 599 {
		t.Fatalf("exact ||c*s||_2^2 = %d, want 599", normSq)
	}

	bSpec := SpectralBound(s1, s2, 6, tau65)
	if math.Abs(bSpec-24.903531) > 1e-5 {
		t.Fatalf("SpectralBound = %.6f, want ~24.903531", bSpec)
	}
	actual := math.Sqrt(float64(normSq))
	if bSpec < actual {
		t.Fatalf("Parseval spectral bound %f < actual norm %f", bSpec, actual)
	}
}

func TestMLDSA44SpectralRegressionVector_44P202(t *testing.T) {
	// §3.3 mandatory ML-DSA-44 (44-P2-02) regression vector:
	// s1[0] = 2 (constant), rest 0; c = 1 + X + ... + X^38 (weight 39); nu = 2 => ||c*s||_{nu,2}^2 = 39 = B_spec^2.
	const (
		tau44 = 39
		nu44  = 2
	)
	s1 := NewIntVec(4)
	s2 := NewIntVec(4)
	s1[0][0] = 2

	var c IntPoly
	for i := 0; i < tau44; i++ {
		c[i] = 1
	}

	prod := NegacyclicMulInt(c, s1[0])
	var sum1Sq int64
	for i := 0; i < N; i++ {
		sum1Sq += int64(prod[i]) * int64(prod[i])
	}
	weightedSq := float64(sum1Sq) / float64(nu44*nu44)
	if weightedSq != 39.0 {
		t.Fatalf("weighted ||c*s||_{2,2}^2 = %v, want 39", weightedSq)
	}

	bSpec := SpectralBound(s1, s2, nu44, tau44)
	if math.Abs(bSpec*bSpec-39.0) > 1e-10 {
		t.Fatalf("SpectralBound^2 = %.12f, want 39.0", bSpec*bSpec)
	}

	// Verify misusing tau=49 inflates B_spec by sqrt(49/39).
	bSpec49 := SpectralBound(s1, s2, nu44, 49)
	wantRatio := math.Sqrt(49.0 / 39.0)
	if math.Abs((bSpec49/bSpec)-wantRatio) > 1e-12 {
		t.Fatalf("tau=49 inflation ratio = %.12f, want %.12f", bSpec49/bSpec, wantRatio)
	}
}

func hashShareStream(s1, s2 IntVec, prfKey [32]byte) string {
	h := sha256.New()
	var le [4]byte
	for a := range s1 {
		for u := 0; u < N; u++ {
			binary.LittleEndian.PutUint32(le[:], uint32(s1[a][u]))
			_, _ = h.Write(le[:])
		}
	}
	for b := range s2 {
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

		s1, s2, prfKey, err := SampleShareFromXOF(cr, 6, 5, tc.eta)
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

	// Verify ML-DSA-44 dimensions (k=4, l=4, eta=2) draw 2048 coefficients + 32B PRF without panic/shortfall.
	xof44 := sha3.NewSHAKE256()
	_, _ = xof44.Write([]byte("test-seed-vector-44"))
	s1_44, s2_44, _, err := SampleShareFromXOF(xof44, 4, 4, 2)
	if err != nil || len(s1_44) != 4 || len(s2_44) != 4 {
		t.Fatalf("SampleShareFromXOF(4,4,2) failed: len=(%d,%d) err=%v", len(s1_44), len(s2_44), err)
	}

	// Synthetic stream: verify rejected bytes are consumed, s1->s2 transition, and final 32B PRF boundary.
	// With eta=2 (mask=0x07, limit=4): 0x05, 0x06, 0x07, 0x0f must be rejected;
	// 0x00 -> +2, 0x01 -> +1, 0x02 -> 0, 0x03 -> -1, 0x04 -> -2.
	const kSyn, lSyn = 6, 5
	stream := make([]byte, 0, lSyn*N+kSyn*N+4+32)
	stream = append(stream, 0x05, 0x06, 0x07, 0x0f) // rejected prefix
	stream = append(stream, 0x00, 0x01, 0x02, 0x03, 0x04)
	for len(stream) < 4+lSyn*N {
		stream = append(stream, 0x02) // remaining s1 coeffs = 0
	}
	stream = append(stream, 0x04) // first s2[0][0] = -2 right at s1/s2 boundary
	for i := 1; i < kSyn*N; i++ {
		stream = append(stream, 0x00) // remaining s2 coeffs = +2
	}
	wantSyntheticPRF := [32]byte{}
	for i := range wantSyntheticPRF {
		wantSyntheticPRF[i] = byte(0xA0 + i)
	}
	stream = append(stream, wantSyntheticPRF[:]...)

	s1Syn, s2Syn, prfSyn, err := SampleShareFromXOF(bytes.NewReader(stream), kSyn, lSyn, 2)
	if err != nil {
		t.Fatalf("synthetic SampleShareFromXOF: %v", err)
	}
	want5 := [5]int32{2, 1, 0, -1, -2}
	for u, w := range want5 {
		if s1Syn[0][u] != w {
			t.Fatalf("synthetic s1[0][%d] = %d, want %d", u, s1Syn[0][u], w)
		}
	}
	if s2Syn[0][0] != -2 || s2Syn[0][1] != 2 || s2Syn[kSyn-1][N-1] != 2 {
		t.Fatalf("synthetic s2 boundary mismatch: s2[0][0]=%d, s2[0][1]=%d, s2[last]=%d",
			s2Syn[0][0], s2Syn[0][1], s2Syn[kSyn-1][N-1])
	}
	if prfSyn != wantSyntheticPRF {
		t.Fatalf("synthetic PRF boundary mismatch")
	}

	// EOF / short-read errors: truncated in coefficients and truncated in PRF.
	if _, _, _, err := SampleShareFromXOF(bytes.NewReader(stream[:100]), kSyn, lSyn, 2); !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		t.Fatalf("truncated coeff stream err = %v, want EOF/ErrUnexpectedEOF", err)
	}
	if _, _, _, err := SampleShareFromXOF(bytes.NewReader(stream[:len(stream)-1]), kSyn, lSyn, 2); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated PRF stream err = %v, want io.ErrUnexpectedEOF", err)
	}
}
