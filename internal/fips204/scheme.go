// Package fips204 implements ML-DSA-44 and ML-DSA-65 FIPS 204 rounding, MakeHint/UseHint,
// ExpandA, SampleInBall, ComputeMu, bit packing, and ML-DSA.Verify_internal (VerifyMu).
package fips204

import "github.com/C18519898242/threshold-mldsa/internal/ring"

// Scheme holds the FIPS 204 baseline constants for an ML-DSA parameter set.
type Scheme struct {
	Name             string
	K                int
	L                int
	Eta              int32
	DoubleEtaBits    int
	Tau              int
	Beta             int32
	Gamma1           int32
	Gamma1Bits       int
	Gamma2           int32
	Alpha            int32
	HighBitsMod      uint32
	W1Bits           int
	Omega            int
	CTildeSize       int
	PolyT1Size       int
	PolyT0Size       int
	PolyLeqEtaSize   int
	PolyLeGamma1Size int
	PolyW1Size       int
	W1PackedSize     int
	PublicKeySize    int
	PrivateKeySize   int
	SignatureSize    int
	PackedModQSize   int
}

func (s Scheme) valid() bool {
	if s.K <= 0 || s.L <= 0 || s.Eta <= 0 || s.Tau <= 0 || s.Tau > ring.N ||
		s.Beta <= 0 || s.Gamma1 <= s.Beta || s.Gamma2 <= 0 || s.Alpha != 2*s.Gamma2 ||
		s.HighBitsMod == 0 || s.Omega <= 0 || s.Omega > 255 || s.CTildeSize <= 0 {
		return false
	}
	if s.DoubleEtaBits != 3 && s.DoubleEtaBits != 4 {
		return false
	}
	if s.Gamma1Bits != 17 && s.Gamma1Bits != 19 {
		return false
	}
	if s.W1Bits != 4 && s.W1Bits != 6 {
		return false
	}
	return s.PolyT1Size == 320 &&
		s.PolyT0Size == 416 &&
		s.PolyLeqEtaSize == ring.N*s.DoubleEtaBits/8 &&
		s.PolyLeGamma1Size == ring.N*(s.Gamma1Bits+1)/8 &&
		s.PolyW1Size == ring.N*s.W1Bits/8 &&
		s.W1PackedSize == s.K*s.PolyW1Size &&
		s.PublicKeySize == 32+s.K*s.PolyT1Size &&
		s.PrivateKeySize == 128+(s.L+s.K)*s.PolyLeqEtaSize+s.K*s.PolyT0Size &&
		s.SignatureSize == s.CTildeSize+s.L*s.PolyLeGamma1Size+s.Omega+s.K &&
		s.PackedModQSize == s.K*ring.N*4
}

var (
	schemeMLDSA44 = Scheme{
		Name:             "ML-DSA-44",
		K:                4,
		L:                4,
		Eta:              2,
		DoubleEtaBits:    3,
		Tau:              39,
		Beta:             39 * 2,
		Gamma1:           1 << 17,
		Gamma1Bits:       17,
		Gamma2:           (ring.Q - 1) / 88, // 95232
		Alpha:            2 * ((ring.Q - 1) / 88),
		HighBitsMod:      44,
		W1Bits:           6,
		Omega:            80,
		CTildeSize:       32,
		PolyT1Size:       320,
		PolyT0Size:       416,
		PolyLeqEtaSize:   96,
		PolyLeGamma1Size: 576,
		PolyW1Size:       192,
		W1PackedSize:     4 * 192, // 768
		PublicKeySize:    1312,
		PrivateKeySize:   2560,
		SignatureSize:    2420,
		PackedModQSize:   4 * ring.N * 4, // 4096
	}

	schemeMLDSA65 = Scheme{
		Name:             "ML-DSA-65",
		K:                6,
		L:                5,
		Eta:              4,
		DoubleEtaBits:    4,
		Tau:              49,
		Beta:             49 * 4,
		Gamma1:           1 << 19,
		Gamma1Bits:       19,
		Gamma2:           (ring.Q - 1) / 32, // 261888
		Alpha:            2 * ((ring.Q - 1) / 32),
		HighBitsMod:      16,
		W1Bits:           4,
		Omega:            55,
		CTildeSize:       48,
		PolyT1Size:       320,
		PolyT0Size:       416,
		PolyLeqEtaSize:   128,
		PolyLeGamma1Size: 640,
		PolyW1Size:       128,
		W1PackedSize:     6 * 128, // 768
		PublicKeySize:    1952,
		PrivateKeySize:   4032,
		SignatureSize:    3309,
		PackedModQSize:   6 * ring.N * 4, // 6144
	}
)

// MLDSA44 returns a copy of the FIPS 204 ML-DSA-44 baseline parameters.
func MLDSA44() Scheme {
	return schemeMLDSA44
}

// MLDSA65 returns a copy of the FIPS 204 ML-DSA-65 baseline parameters.
func MLDSA65() Scheme {
	return schemeMLDSA65
}
