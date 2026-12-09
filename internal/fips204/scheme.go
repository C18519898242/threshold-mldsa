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

// Predefined FIPS 204 baseline parameter sets supported in v0.5.
var (
	MLDSA44 = Scheme{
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

	MLDSA65 = Scheme{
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
