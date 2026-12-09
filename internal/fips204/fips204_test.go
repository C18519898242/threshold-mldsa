package fips204

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestMandatoryMakeHintVectors(t *testing.T) {
	// ML-DSA-65 §7.2 vector 1: w=523776, (w1,w0)=(1,0), f=261888 => h=1
	w1A, w0A := MLDSA65().DecomposeFIPS(523776)
	if w1A != 1 || w0A != 0 {
		t.Fatalf("MLDSA65 Decompose(523776) = (%d, %d), want (1, 0)", w1A, w0A)
	}
	if h := MLDSA65().MakeHintFromLowBits(ring.ModQ(w0A-261888), w1A); h != 1 {
		t.Fatalf("MLDSA65 vector 1 MakeHintFromLowBits = %d, want 1", h)
	}

	// ML-DSA-65 §7.2 vector 2: w=8118529 = Q - Gamma2, (w1,w0)=(0,-261888), f=0 => h=0
	w1B, w0B := MLDSA65().DecomposeFIPS(uint32(ring.Q - MLDSA65().Gamma2))
	if w1B != 0 || w0B != -MLDSA65().Gamma2 {
		t.Fatalf("MLDSA65 Decompose(Q-Gamma2) = (%d, %d), want (0, %d)", w1B, w0B, -MLDSA65().Gamma2)
	}
	if h := MLDSA65().MakeHintFromLowBits(ring.ModQ(w0B), w1B); h != 0 {
		t.Fatalf("MLDSA65 vector 2 MakeHintFromLowBits = %d, want 0", h)
	}

	// ML-DSA-44 §7.2 vector 1: w=190464, (w1,w0)=(1,0), f=95232 => h=1
	w1C, w0C := MLDSA44().DecomposeFIPS(190464)
	if w1C != 1 || w0C != 0 {
		t.Fatalf("MLDSA44 Decompose(190464) = (%d, %d), want (1, 0)", w1C, w0C)
	}
	if h := MLDSA44().MakeHintFromLowBits(ring.ModQ(w0C-95232), w1C); h != 1 {
		t.Fatalf("MLDSA44 vector 1 MakeHintFromLowBits = %d, want 1", h)
	}

	// ML-DSA-44 §7.2 vector 2: w=8285185 = Q - Gamma2, (w1,w0)=(0,-95232), f=0 => h=0
	w1D, w0D := MLDSA44().DecomposeFIPS(uint32(ring.Q - MLDSA44().Gamma2))
	if w1D != 0 || w0D != -MLDSA44().Gamma2 {
		t.Fatalf("MLDSA44 Decompose(Q-Gamma2) = (%d, %d), want (0, %d)", w1D, w0D, -MLDSA44().Gamma2)
	}
	if h := MLDSA44().MakeHintFromLowBits(ring.ModQ(w0D), w1D); h != 0 {
		t.Fatalf("MLDSA44 vector 2 MakeHintFromLowBits = %d, want 0", h)
	}
}

func TestExhaustiveAllQAlgebraicInvariantsAndMakeHint(t *testing.T) {
	// Independent algebraic invariants across all q = 8,380,417 residues for BOTH MLDSA44 and MLDSA65.
	for _, sc := range []Scheme{MLDSA44(), MLDSA65()} {
		t.Run(sc.Name, func(t *testing.T) {
			validFs := []int32{0, 1, -1, sc.Gamma2, -sc.Gamma2, sc.Gamma2 - 1, -(sc.Gamma2 - 1)}

			w1Tab := make([]uint32, ring.Q)
			w0Tab := make([]int32, ring.Q)
			const halfD = 1 << (ring.D - 1) // 4096
			for w := uint32(0); w < ring.Q; w++ {
				if sc.Name == MLDSA44().Name {
					p1, p0 := Power2Round(w)
					if p0 <= -halfD || p0 > halfD {
						t.Fatalf("Power2Round(%d) r0=%d out of (-4096, 4096]", w, p0)
					}
					if rec := ring.ModQ(int32(p1<<ring.D) + p0); rec != w {
						t.Fatalf("Power2Round(%d) reconstructs %d", w, rec)
					}
				}

				r1, r0 := sc.DecomposeFIPS(w)
				if r1 >= sc.HighBitsMod || r0 < -sc.Gamma2 || r0 > sc.Gamma2 || (r0 == -sc.Gamma2 && r1 != 0) {
					t.Fatalf("DecomposeFIPS(%d) invalid (%d, %d)", w, r1, r0)
				}
				if rec := ring.ModQ64(int64(r1)*int64(sc.Alpha) + int64(r0)); rec != w {
					t.Fatalf("DecomposeFIPS(%d) reconstructs %d", w, rec)
				}
				w1Tab[w], w0Tab[w] = r1, r0
			}

			for _, f := range validFs {
				mismatches := 0
				recoveryFailures := 0
				fNegMod := ring.ModQ(-f)
				for w := uint32(0); w < ring.Q; w++ {
					w1, w0 := w1Tab[w], w0Tab[w]
					z0 := ring.ModQ(w0 - f)
					hLow := sc.MakeHintFromLowBits(z0, w1)
					hFIPS := sc.MakeHintFIPS(fNegMod, w)
					if hLow != hFIPS {
						mismatches++
					}
					rPrime := ring.AddModQ(w, fNegMod)
					if rec := sc.UseHintFIPS(hLow, rPrime); rec != w1 {
						recoveryFailures++
					}
				}
				if mismatches != 0 || recoveryFailures != 0 {
					t.Fatalf("f=%d: mismatches=%d, recoveryFailures=%d (want 0, 0)", f, mismatches, recoveryFailures)
				}
			}

			// Negative control: f = Gamma2 + 1 breaks ||f||_inf <= Gamma2 and must produce HighBitsMod failures (44 vs 16).
			badF := sc.Gamma2 + 1
			badFNegMod := ring.ModQ(-badF)
			badRecFailures := uint32(0)
			for w := uint32(0); w < ring.Q; w++ {
				w1, w0 := w1Tab[w], w0Tab[w]
				hLow := sc.MakeHintFromLowBits(ring.ModQ(w0-badF), w1)
				rPrime := ring.AddModQ(w, badFNegMod)
				if sc.UseHintFIPS(hLow, rPrime) != w1 {
					badRecFailures++
				}
			}
			if badRecFailures != sc.HighBitsMod {
				t.Fatalf("negative control f=Gamma2+1 failures = %d, want %d", badRecFailures, sc.HighBitsMod)
			}
		})
	}
}

type circlOracle interface {
	scheme() Scheme
	newKeyFromSeed(seed *[32]byte) (pkBytes, skBytes []byte, sign func(msg, ctx []byte, rand bool) ([]byte, error), verify func(msg, ctx, sig []byte) bool)
}

type oracle44 struct{}

func (oracle44) scheme() Scheme { return MLDSA44() }
func (oracle44) newKeyFromSeed(seed *[32]byte) ([]byte, []byte, func([]byte, []byte, bool) ([]byte, error), func([]byte, []byte, []byte) bool) {
	pk, sk := mldsa44.NewKeyFromSeed(seed)
	pkB, _ := pk.MarshalBinary()
	skB, _ := sk.MarshalBinary()
	signFn := func(msg, ctx []byte, randomized bool) ([]byte, error) {
		var sig [mldsa44.SignatureSize]byte
		err := mldsa44.SignTo(sk, msg, ctx, randomized, sig[:])
		return sig[:], err
	}
	verifyFn := func(msg, ctx, sig []byte) bool {
		return mldsa44.Verify(pk, msg, ctx, sig)
	}
	return pkB, skB, signFn, verifyFn
}

type oracle65 struct{}

func (oracle65) scheme() Scheme { return MLDSA65() }
func (oracle65) newKeyFromSeed(seed *[32]byte) ([]byte, []byte, func([]byte, []byte, bool) ([]byte, error), func([]byte, []byte, []byte) bool) {
	pk, sk := mldsa65.NewKeyFromSeed(seed)
	pkB, _ := pk.MarshalBinary()
	skB, _ := sk.MarshalBinary()
	signFn := func(msg, ctx []byte, randomized bool) ([]byte, error) {
		var sig [mldsa65.SignatureSize]byte
		err := mldsa65.SignTo(sk, msg, ctx, randomized, sig[:])
		return sig[:], err
	}
	verifyFn := func(msg, ctx, sig []byte) bool {
		return mldsa65.Verify(pk, msg, ctx, sig)
	}
	return pkB, skB, signFn, verifyFn
}

func TestCirclBitExactKeyAndVerifyMuCrossCheck(t *testing.T) {
	for _, oracle := range []circlOracle{oracle44{}, oracle65{}} {
		sc := oracle.scheme()
		t.Run(sc.Name, func(t *testing.T) {
			for trial := 0; trial < 3; trial++ {
				var seed [32]byte
				seed[0] = byte(trial + 1)
				seed[31] = 0xA5

				pkBytes, skBytes, signFn, verifyFn := oracle.newKeyFromSeed(&seed)

				// 1. Unpack circl sk, recompute t = A*s1 + s2, Power2Round(t), pk, tr, and re-pack sk.
				rho, key, tr, s1, s2, t0, err := sc.UnpackPrivateKey(skBytes)
				if err != nil {
					t.Fatalf("UnpackPrivateKey: %v", err)
				}
				matA := sc.ExpandA(rho)
				s1ModQ := make(ring.Vec, sc.L)
				for i := 0; i < sc.L; i++ {
					s1ModQ[i] = ring.IntPolyToPoly(s1[i])
				}
				as1 := ring.MatVecMulNTT(matA, s1ModQ)

				t1Recomp := make(ring.Vec, sc.K)
				t0Recomp := make(ring.IntVec, sc.K)
				for i := 0; i < sc.K; i++ {
					for u := 0; u < ring.N; u++ {
						tCoeff := ring.AddModQ(as1[i][u], ring.ModQ(s2[i][u]))
						t1Recomp[i][u], t0Recomp[i][u] = Power2Round(tCoeff)
					}
				}
				if !ring.IntVecEqual(t0Recomp, t0) {
					t.Fatalf("recomputed t0 mismatches circl sk t0")
				}

				pkRecomp, err := sc.PackPublicKey(rho, t1Recomp)
				if err != nil {
					t.Fatalf("PackPublicKey: %v", err)
				}
				if !bytes.Equal(pkRecomp, pkBytes) {
					t.Fatalf("recomputed pk does not match circl pk bit-for-bit")
				}

				var trRecomp [64]byte
				h := sha3.NewSHAKE256()
				_, _ = h.Write(pkRecomp)
				_, _ = h.Read(trRecomp[:])
				if trRecomp != tr {
					t.Fatalf("recomputed tr mismatches circl tr")
				}

				skRecomp, err := sc.PackPrivateKey(rho, key, trRecomp, s1, s2, t0Recomp)
				if err != nil {
					t.Fatalf("PackPrivateKey: %v", err)
				}
				if !bytes.Equal(skRecomp, skBytes) {
					t.Fatalf("recomputed sk does not match circl sk bit-for-bit")
				}

				// 2. Cross-test ComputeMu + VerifyMu against circl Verify
				// across ctx lengths 0, 17, 255 and both deterministic & randomized SignTo.
				msg := []byte("threshold-mldsa-v05-cross-verify")
				for _, ctx := range [][]byte{nil, []byte("context-17-bytes!"), bytes.Repeat([]byte{'C'}, 255)} {
					muOurs, err := ComputeMu(tr, msg, ctx)
					if err != nil {
						t.Fatalf("ComputeMu(len=%d): %v", len(ctx), err)
					}

					for _, randomized := range []bool{false, true} {
						sigCircl, err := signFn(msg, ctx, randomized)
						if err != nil {
							t.Fatalf("circl SignTo(randomized=%v): %v", randomized, err)
						}
						if !verifyFn(msg, ctx, sigCircl) {
							t.Fatalf("circl Verify unexpectedly failed")
						}
						if !sc.VerifyMu(pkBytes, muOurs, sigCircl) {
							t.Fatalf("VerifyMu returned false on valid circl signature (ctx len=%d, randomized=%v)", len(ctx), randomized)
						}

						badSig := append([]byte(nil), sigCircl...)
						badSig[0] ^= 0x01
						if sc.VerifyMu(pkBytes, muOurs, badSig) {
							t.Fatalf("VerifyMu accepted tampered cTilde")
						}
						badSig = append([]byte(nil), sigCircl...)
						badSig[sc.CTildeSize+10] ^= 0x80
						if sc.VerifyMu(pkBytes, muOurs, badSig) {
							t.Fatalf("VerifyMu accepted tampered z1")
						}
						badMu := muOurs
						badMu[63] ^= 0x01
						if sc.VerifyMu(pkBytes, badMu, sigCircl) {
							t.Fatalf("VerifyMu accepted wrong mu")
						}
					}
				}
			}
		})
	}

	if _, err := ComputeMu([64]byte{}, []byte("m"), make([]byte, 256)); err != ErrContextTooLong {
		t.Fatalf("ComputeMu(len=256) err = %v, want ErrContextTooLong", err)
	}
}

func TestMaliciousEncodingMatrixAndStrictZ1Bounds(t *testing.T) {
	for _, sc := range []Scheme{MLDSA44(), MLDSA65()} {
		t.Run(sc.Name, func(t *testing.T) {
			hintOff := sc.CTildeSize + sc.L*sc.PolyLeGamma1Size

			// 1. Strict z1 bounds: +-(Gamma1 - Beta) rejected; +-(Gamma1 - Beta - 1) accepted.
			for _, zVal := range []int32{sc.Gamma1 - sc.Beta - 1, -(sc.Gamma1 - sc.Beta - 1)} {
				z := ring.NewIntVec(sc.L)
				z[0][0] = zVal
				z[sc.L-1][ring.N-1] = -zVal
				sig, err := sc.PackSig(make([]byte, sc.CTildeSize), z, ring.NewVec(sc.K))
				if err != nil {
					t.Fatalf("PackSig(%d): %v", zVal, err)
				}
				if _, _, _, ok := sc.UnpackSig(sig); !ok {
					t.Fatalf("UnpackSig rejected valid boundary z1=%d", zVal)
				}
			}
			for _, zBad := range []int32{sc.Gamma1 - sc.Beta, -(sc.Gamma1 - sc.Beta)} {
				z := ring.NewIntVec(sc.L)
				z[sc.L-1][ring.N-1] = zBad
				sig, err := sc.PackSig(make([]byte, sc.CTildeSize), z, ring.NewVec(sc.K))
				if err != nil {
					t.Fatalf("PackSig(%d): %v", zBad, err)
				}
				if _, _, _, ok := sc.UnpackSig(sig); ok {
					t.Fatalf("UnpackSig accepted out-of-range boundary z1=%d", zBad)
				}
			}

			// 2. Signature wrong lengths.
			for _, badLen := range []int{sc.SignatureSize - 1, sc.SignatureSize + 1} {
				if _, _, _, ok := sc.UnpackSig(make([]byte, badLen)); ok {
					t.Fatalf("UnpackSig accepted invalid length %d", badLen)
				}
			}

			// 3. Malicious hint encodings in UnpackSig:
			makeZeroSig := func() []byte {
				sig, _ := sc.PackSig(make([]byte, sc.CTildeSize), ring.NewIntVec(sc.L), ring.NewVec(sc.K))
				return sig
			}

			// (a) Duplicate index inside poly 0.
			dupSig := makeZeroSig()
			dupSig[hintOff+0] = 7
			dupSig[hintOff+1] = 7
			for k := 0; k < sc.K; k++ {
				dupSig[hintOff+sc.Omega+k] = 2
			}
			if _, _, _, ok := sc.UnpackSig(dupSig); ok {
				t.Fatalf("UnpackSig accepted duplicate hint index")
			}

			// (b) Descending index inside poly 0.
			descSig := makeZeroSig()
			descSig[hintOff+0] = 9
			descSig[hintOff+1] = 4
			for k := 0; k < sc.K; k++ {
				descSig[hintOff+sc.Omega+k] = 2
			}
			if _, _, _, ok := sc.UnpackSig(descSig); ok {
				t.Fatalf("UnpackSig accepted descending hint index")
			}

			// (c) Decreasing SOP.
			decSOPSig := makeZeroSig()
			decSOPSig[hintOff+0] = 3
			decSOPSig[hintOff+sc.Omega+0] = 1
			decSOPSig[hintOff+sc.Omega+1] = 0
			for k := 2; k < sc.K; k++ {
				decSOPSig[hintOff+sc.Omega+k] = 1
			}
			if _, _, _, ok := sc.UnpackSig(decSOPSig); ok {
				t.Fatalf("UnpackSig accepted decreasing SOP")
			}

			// (d) Out-of-range SOP = Omega+1 and 255.
			for _, badSOP := range []byte{byte(sc.Omega + 1), 255} {
				sopSig := makeZeroSig()
				sopSig[hintOff+sc.Omega+sc.K-1] = badSOP
				if _, _, _, ok := sc.UnpackSig(sopSig); ok {
					t.Fatalf("UnpackSig accepted SOP=%d > Omega=%d", badSOP, sc.Omega)
				}
			}

			// (e) Non-zero trailing padding in hint area.
			padSig := makeZeroSig()
			padSig[hintOff+0] = 1 // SOP=0, so index 0 is padding
			if _, _, _, ok := sc.UnpackSig(padSig); ok {
				t.Fatalf("UnpackSig accepted non-zero hint padding")
			}

			// 4. PublicKey / PrivateKey / ModQ invalid lengths & values.
			for _, badLen := range []int{sc.PublicKeySize - 1, sc.PublicKeySize + 1} {
				if _, _, err := sc.UnpackPublicKey(make([]byte, badLen)); err == nil {
					t.Fatalf("UnpackPublicKey accepted length %d", badLen)
				}
			}
			for _, badLen := range []int{sc.PrivateKeySize - 1, sc.PrivateKeySize + 1} {
				if _, _, _, _, _, _, err := sc.UnpackPrivateKey(make([]byte, badLen)); err == nil {
					t.Fatalf("UnpackPrivateKey accepted length %d", badLen)
				}
			}
			if sc.DoubleEtaBits == 4 {
				for _, badNibble := range []byte{9, 15} {
					badSK := make([]byte, sc.PrivateKeySize)
					badSK[128] = badNibble
					if _, _, _, _, _, _, err := sc.UnpackPrivateKey(badSK); err == nil {
						t.Fatalf("UnpackPrivateKey accepted invalid low eta nibble %d", badNibble)
					}
					badSK[128] = badNibble << 4
					if _, _, _, _, _, _, err := sc.UnpackPrivateKey(badSK); err == nil {
						t.Fatalf("UnpackPrivateKey accepted invalid high eta nibble %d", badNibble)
					}
				}
			} else if sc.DoubleEtaBits == 3 {
				for _, bad3Bit := range []byte{5, 6, 7} {
					badSK := make([]byte, sc.PrivateKeySize)
					badSK[128] = bad3Bit // coeff 0 > 2*Eta = 4
					if _, _, _, _, _, _, err := sc.UnpackPrivateKey(badSK); err == nil {
						t.Fatalf("UnpackPrivateKey accepted invalid 3-bit eta value %d", bad3Bit)
					}
					badSK[128] = bad3Bit << 3 // coeff 1 > 2*Eta = 4
					if _, _, _, _, _, _, err := sc.UnpackPrivateKey(badSK); err == nil {
						t.Fatalf("UnpackPrivateKey accepted invalid second 3-bit eta value %d", bad3Bit)
					}
				}
			}
			for _, badLen := range []int{sc.PackedModQSize - 1, sc.PackedModQSize + 1} {
				if _, err := sc.UnpackModQ(make([]byte, badLen)); err == nil {
					t.Fatalf("UnpackModQ accepted length %d", badLen)
				}
			}
			for _, badCoeff := range []uint32{ring.Q, 0xffffffff} {
				badModQ := make([]byte, sc.PackedModQSize)
				binary.BigEndian.PutUint32(badModQ[0:4], badCoeff)
				if _, err := sc.UnpackModQ(badModQ); err == nil {
					t.Fatalf("UnpackModQ accepted non-canonical coeff %#x", badCoeff)
				}
			}
		})
	}
}

func TestUnpackPrivateKeyZeroizesOnErrorAndPreservesOnSuccess(t *testing.T) {
	for _, sc := range []Scheme{MLDSA44(), MLDSA65()} {
		t.Run(sc.Name, func(t *testing.T) {
			var rho, key [32]byte
			var tr [64]byte
			for i := range rho {
				rho[i] = byte(i + 1)
				key[i] = 0xA5
			}
			for i := range tr {
				tr[i] = byte(0x50 + i)
			}

			s1In := ring.NewIntVec(sc.L)
			for i := range s1In {
				for u := range s1In[i] {
					s1In[i][u] = 1
				}
			}
			s2In := ring.NewIntVec(sc.K)
			for i := range s2In {
				for u := range s2In[i] {
					s2In[i][u] = -1
				}
			}
			t0In := ring.NewIntVec(sc.K)

			validSK, err := sc.PackPrivateKey(rho, key, tr, s1In, s2In, t0In)
			if err != nil {
				t.Fatalf("PackPrivateKey: %v", err)
			}

			// Success path: caller's unpacked secrets must be preserved.
			s1 := ring.NewIntVec(sc.L)
			s2 := ring.NewIntVec(sc.K)
			t0 := ring.NewIntVec(sc.K)
			_, gotKey, _, err := sc.unpackPrivateKeyInto(validSK, s1, s2, t0)
			if err != nil {
				t.Fatalf("unpackPrivateKeyInto(valid): %v", err)
			}
			if gotKey != key {
				t.Fatalf("gotKey mismatch on valid unpack")
			}
			if s1[0][0] != 1 || s2[0][0] != -1 {
				t.Fatalf("unexpected unpacked coeffs: s1[0][0]=%d, s2[0][0]=%d", s1[0][0], s2[0][0])
			}

			// Error path: inject malformed s2 coeff so s1 is fully decoded before failure,
			// and verify the original s1/s2 backing arrays and returned key are zeroized.
			badSK := append([]byte(nil), validSK...)
			s2Off := 128 + sc.L*sc.PolyLeqEtaSize
			if sc.DoubleEtaBits == 3 {
				badSK[s2Off] = 5
			} else {
				badSK[s2Off] = 9
			}
			s1Err := ring.NewIntVec(sc.L)
			s2Err := ring.NewIntVec(sc.K)
			t0Err := ring.NewIntVec(sc.K)
			_, gotKeyErr, _, err := sc.unpackPrivateKeyInto(badSK, s1Err, s2Err, t0Err)
			if err == nil {
				t.Fatalf("expected error unpacking malformed private key")
			}
			if gotKeyErr != ([32]byte{}) {
				t.Fatalf("expected zero key on error, got %x", gotKeyErr)
			}
			for i := range s1Err {
				for u := range s1Err[i] {
					if s1Err[i][u] != 0 {
						t.Fatalf("s1Err[%d][%d] = %d after error, want 0", i, u, s1Err[i][u])
					}
				}
			}
			for i := range s2Err {
				for u := range s2Err[i] {
					if s2Err[i][u] != 0 {
						t.Fatalf("s2Err[%d][%d] = %d after error, want 0", i, u, s2Err[i][u])
					}
				}
			}
		})
	}
}

func TestZeroSchemeFailsClosedAndImmutableAccessors(t *testing.T) {
	var zero Scheme
	var rho, key [32]byte
	var tr, mu [64]byte

	if _, err := zero.PackPublicKey(rho, nil); err == nil {
		t.Fatalf("zero.PackPublicKey succeeded")
	}
	if _, _, err := zero.UnpackPublicKey([]byte{}); err == nil {
		t.Fatalf("zero.UnpackPublicKey succeeded")
	}
	if _, err := zero.PackPrivateKey(rho, key, tr, nil, nil, nil); err == nil {
		t.Fatalf("zero.PackPrivateKey succeeded")
	}
	if _, _, _, _, _, _, err := zero.UnpackPrivateKey([]byte{}); err == nil {
		t.Fatalf("zero.UnpackPrivateKey succeeded")
	}
	if _, err := zero.PackSig(nil, nil, nil); err == nil {
		t.Fatalf("zero.PackSig succeeded")
	}
	if _, _, _, ok := zero.UnpackSig([]byte{}); ok {
		t.Fatalf("zero.UnpackSig succeeded")
	}
	if _, err := zero.UnpackModQ([]byte{}); err == nil {
		t.Fatalf("zero.UnpackModQ succeeded")
	}
	if zero.VerifyMu([]byte{}, mu, []byte{}) {
		t.Fatalf("zero.VerifyMu returned true")
	}

	// Mutating returned Scheme copies must not affect canonical definitions.
	copy44 := MLDSA44()
	copy44.K = 99
	copy44.W1Bits = 0
	if MLDSA44().K != 4 || MLDSA44().W1Bits != 6 {
		t.Fatalf("MLDSA44() mutated globally: K=%d, W1Bits=%d", MLDSA44().K, MLDSA44().W1Bits)
	}
	copy65 := MLDSA65()
	copy65.L = 99
	copy65.W1Bits = 0
	if MLDSA65().L != 5 || MLDSA65().W1Bits != 4 {
		t.Fatalf("MLDSA65() mutated globally: L=%d, W1Bits=%d", MLDSA65().L, MLDSA65().W1Bits)
	}
}
