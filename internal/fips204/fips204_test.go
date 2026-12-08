package fips204

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestMandatoryMakeHintVectors(t *testing.T) {
	// §7.2 vector 1: w=523776, (w1,w0)=(1,0), f=261888 => h=1
	w1A, w0A := DecomposeFIPS(523776)
	if w1A != 1 || w0A != 0 {
		t.Fatalf("Decompose(523776) = (%d, %d), want (1, 0)", w1A, w0A)
	}
	z0A := ring.ModQ(w0A - 261888)
	if h := MakeHintFromLowBits(z0A, w1A); h != 1 {
		t.Fatalf("vector 1 MakeHintFromLowBits = %d, want 1", h)
	}

	// §7.2 vector 2: w=8118529 = Q - Gamma2, (w1,w0)=(0,-261888), f=0 => h=0
	w1B, w0B := DecomposeFIPS(ring.Q - ring.Gamma2)
	if w1B != 0 || w0B != -ring.Gamma2 {
		t.Fatalf("Decompose(Q-Gamma2) = (%d, %d), want (0, %d)", w1B, w0B, -ring.Gamma2)
	}
	z0B := ring.ModQ(w0B)
	if h := MakeHintFromLowBits(z0B, w1B); h != 0 {
		t.Fatalf("vector 2 MakeHintFromLowBits = %d, want 0", h)
	}
}

func TestExhaustiveAllQAlgebraicInvariantsAndMakeHint(t *testing.T) {
	// Independent algebraic invariants across all q = 8,380,417 residues for Power2Round & DecomposeFIPS,
	// plus exhaustive MakeHintFromLowBits vs MakeHintFIPS & UseHintFIPS verification.
	validFs := []int32{0, 1, -1, ring.Gamma2, -ring.Gamma2, 123456, -200000}

	var w1Tab [ring.Q]uint32
	var w0Tab [ring.Q]int32
	const halfD = 1 << (ring.D - 1) // 4096
	for w := uint32(0); w < ring.Q; w++ {
		// Check Power2Round invariant: r == r1*2^13 + r0 mod Q with r0 in (-4096, 4096].
		p1, p0 := Power2Round(w)
		if p0 <= -halfD || p0 > halfD {
			t.Fatalf("Power2Round(%d) r0=%d out of (-4096, 4096]", w, p0)
		}
		if rec := ring.ModQ(int32(p1<<ring.D) + p0); rec != w {
			t.Fatalf("Power2Round(%d) reconstructs %d", w, rec)
		}

		// Check DecomposeFIPS invariant: r == r1*Alpha + r0 mod Q, r1 in [0, 15], r0 in [-Gamma2, Gamma2]
		// (and r0 == Gamma2 is allowed unless r1 == 0 wraparound, and -Gamma2 only when r1 == 0 wraparound).
		r1, r0 := DecomposeFIPS(w)
		if r1 >= 16 || r0 < -ring.Gamma2 || r0 > ring.Gamma2 || (r0 == -ring.Gamma2 && r1 != 0) {
			t.Fatalf("DecomposeFIPS(%d) invalid (%d, %d)", w, r1, r0)
		}
		if rec := ring.ModQ64(int64(r1)*ring.Alpha + int64(r0)); rec != w {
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
			hLow := MakeHintFromLowBits(z0, w1)
			hFIPS := MakeHintFIPS(fNegMod, w)
			if hLow != hFIPS {
				mismatches++
			}
			rPrime := ring.AddModQ(w, fNegMod)
			if rec := UseHintFIPS(hLow, rPrime); rec != w1 {
				recoveryFailures++
			}
		}
		if mismatches != 0 || recoveryFailures != 0 {
			t.Fatalf("f=%d: mismatches=%d, recoveryFailures=%d (want 0, 0)", f, mismatches, recoveryFailures)
		}
	}

	// Negative control: f = Gamma2 + 1 breaks ||f||_inf <= Gamma2 and must produce 16 recovery failures.
	const badF = ring.Gamma2 + 1
	badFNegMod := ring.ModQ(-badF)
	badRecFailures := 0
	for w := uint32(0); w < ring.Q; w++ {
		w1, w0 := w1Tab[w], w0Tab[w]
		hLow := MakeHintFromLowBits(ring.ModQ(w0-badF), w1)
		rPrime := ring.AddModQ(w, badFNegMod)
		if UseHintFIPS(hLow, rPrime) != w1 {
			badRecFailures++
		}
	}
	if badRecFailures != 16 {
		t.Fatalf("negative control f=Gamma2+1 failures = %d, want 16", badRecFailures)
	}
}

func TestCirclBitExactKeyAndVerifyMuCrossCheck(t *testing.T) {
	for trial := 0; trial < 3; trial++ {
		var seed [32]byte
		seed[0] = byte(trial + 1)
		seed[31] = 0xA5

		pkCircl, skCircl := mldsa65.NewKeyFromSeed(&seed)
		pkBytes, err := pkCircl.MarshalBinary()
		if err != nil {
			t.Fatalf("pkCircl.MarshalBinary: %v", err)
		}
		skBytes, err := skCircl.MarshalBinary()
		if err != nil {
			t.Fatalf("skCircl.MarshalBinary: %v", err)
		}

		// 1. Unpack circl sk, recompute t = A*s1 + s2, Power2Round(t), pk, tr, and re-pack sk.
		rho, key, tr, s1, s2, t0, err := UnpackPrivateKey(skBytes)
		if err != nil {
			t.Fatalf("UnpackPrivateKey: %v", err)
		}
		matA := ExpandA(rho)
		var s1ModQ ring.VecL
		for i := 0; i < ring.L; i++ {
			s1ModQ[i] = ring.IntPolyToPoly(s1[i])
		}
		as1 := ring.MatVecMulNTT(matA, s1ModQ)

		var t1Recomp ring.VecK
		var t0Recomp ring.IntVecK
		for i := 0; i < ring.K; i++ {
			for u := 0; u < ring.N; u++ {
				tCoeff := ring.AddModQ(as1[i][u], ring.ModQ(s2[i][u]))
				t1Recomp[i][u], t0Recomp[i][u] = Power2Round(tCoeff)
			}
		}
		if t0Recomp != t0 {
			t.Fatalf("recomputed t0 mismatches circl sk t0")
		}

		pkRecomp, err := PackPublicKey(rho, t1Recomp)
		if err != nil {
			t.Fatalf("PackPublicKey: %v", err)
		}
		if !bytes.Equal(pkRecomp[:], pkBytes) {
			t.Fatalf("recomputed pk does not match circl pk bit-for-bit")
		}

		var trRecomp [64]byte
		h := sha3.NewSHAKE256()
		_, _ = h.Write(pkRecomp[:])
		_, _ = h.Read(trRecomp[:])
		if trRecomp != tr {
			t.Fatalf("recomputed tr mismatches circl tr")
		}

		skRecomp, err := PackPrivateKey(rho, key, trRecomp, s1, s2, t0Recomp)
		if err != nil {
			t.Fatalf("PackPrivateKey: %v", err)
		}
		if !bytes.Equal(skRecomp[:], skBytes) {
			t.Fatalf("recomputed sk does not match circl sk bit-for-bit")
		}

		// 2. Cross-test ComputeMu + VerifyMu against circl v1.6.5 mldsa65.Verify
		// across ctx lengths 0, 17, 255 and both deterministic & randomized SignTo.
		msg := []byte("threshold-mldsa-phase2-milestone1-cross-verify")
		for _, ctx := range [][]byte{nil, []byte("context-17-bytes!"), bytes.Repeat([]byte{'C'}, 255)} {
			muOurs, err := ComputeMu(tr, msg, ctx)
			if err != nil {
				t.Fatalf("ComputeMu(len=%d): %v", len(ctx), err)
			}

			for _, randomized := range []bool{false, true} {
				var sigCircl [mldsa65.SignatureSize]byte
				if err := mldsa65.SignTo(skCircl, msg, ctx, randomized, sigCircl[:]); err != nil {
					t.Fatalf("mldsa65.SignTo(randomized=%v): %v", randomized, err)
				}
				if !mldsa65.Verify(pkCircl, msg, ctx, sigCircl[:]) {
					t.Fatalf("circl Verify unexpectedly failed")
				}
				if !VerifyMu(pkBytes, muOurs, sigCircl[:]) {
					t.Fatalf("VerifyMu returned false on valid circl signature (ctx len=%d, randomized=%v)", len(ctx), randomized)
				}

				badSig := sigCircl
				badSig[0] ^= 0x01
				if VerifyMu(pkBytes, muOurs, badSig[:]) {
					t.Fatalf("VerifyMu accepted tampered cTilde")
				}
				badSig = sigCircl
				badSig[CTildeSize+10] ^= 0x80
				if VerifyMu(pkBytes, muOurs, badSig[:]) {
					t.Fatalf("VerifyMu accepted tampered z1")
				}
				badMu := muOurs
				badMu[63] ^= 0x01
				if VerifyMu(pkBytes, badMu, sigCircl[:]) {
					t.Fatalf("VerifyMu accepted wrong mu")
				}
			}
		}
	}

	if _, err := ComputeMu([64]byte{}, []byte("m"), make([]byte, 256)); err != ErrContextTooLong {
		t.Fatalf("ComputeMu(len=256) err = %v, want ErrContextTooLong", err)
	}
}

func TestMaliciousEncodingMatrixAndStrictZ1Bounds(t *testing.T) {
	const hintOff = CTildeSize + ring.L*PolyLeGamma1Size

	// 1. Strict z1 bounds: +-(Gamma1 - Beta) rejected; +-(Gamma1 - Beta - 1) accepted.
	for _, zVal := range []int32{ring.Gamma1 - ring.Beta - 1, -(ring.Gamma1 - ring.Beta - 1)} {
		var z ring.IntVecL
		z[0][0] = zVal
		z[ring.L-1][ring.N-1] = -zVal
		sig, err := PackSig([CTildeSize]byte{}, z, ring.VecK{})
		if err != nil {
			t.Fatalf("PackSig(%d): %v", zVal, err)
		}
		if _, _, _, ok := UnpackSig(sig[:]); !ok {
			t.Fatalf("UnpackSig rejected valid boundary z1=%d", zVal)
		}
	}
	for _, zBad := range []int32{ring.Gamma1 - ring.Beta, -(ring.Gamma1 - ring.Beta)} {
		var z ring.IntVecL
		z[ring.L-1][ring.N-1] = zBad
		sig, err := PackSig([CTildeSize]byte{}, z, ring.VecK{})
		if err != nil {
			t.Fatalf("PackSig(%d): %v", zBad, err)
		}
		if _, _, _, ok := UnpackSig(sig[:]); ok {
			t.Fatalf("UnpackSig accepted out-of-range boundary z1=%d", zBad)
		}
	}

	// 2. Signature wrong lengths.
	for _, badLen := range []int{SignatureSize - 1, SignatureSize + 1} {
		if _, _, _, ok := UnpackSig(make([]byte, badLen)); ok {
			t.Fatalf("UnpackSig accepted invalid length %d", badLen)
		}
	}

	// 3. Malicious hint encodings in UnpackSig:
	makeZeroSig := func() [SignatureSize]byte {
		sig, _ := PackSig([CTildeSize]byte{}, ring.IntVecL{}, ring.VecK{})
		return sig
	}

	// (a) Duplicate index inside poly 0.
	dupSig := makeZeroSig()
	dupSig[hintOff+0] = 7
	dupSig[hintOff+1] = 7
	for k := 0; k < ring.K; k++ {
		dupSig[hintOff+ring.Omega+k] = 2
	}
	if _, _, _, ok := UnpackSig(dupSig[:]); ok {
		t.Fatalf("UnpackSig accepted duplicate hint index")
	}

	// (b) Descending index inside poly 0.
	descSig := makeZeroSig()
	descSig[hintOff+0] = 9
	descSig[hintOff+1] = 4
	for k := 0; k < ring.K; k++ {
		descSig[hintOff+ring.Omega+k] = 2
	}
	if _, _, _, ok := UnpackSig(descSig[:]); ok {
		t.Fatalf("UnpackSig accepted descending hint index")
	}

	// (c) Decreasing SOP.
	decSOPSig := makeZeroSig()
	decSOPSig[hintOff+0] = 3
	decSOPSig[hintOff+ring.Omega+0] = 1
	decSOPSig[hintOff+ring.Omega+1] = 0
	for k := 2; k < ring.K; k++ {
		decSOPSig[hintOff+ring.Omega+k] = 1
	}
	if _, _, _, ok := UnpackSig(decSOPSig[:]); ok {
		t.Fatalf("UnpackSig accepted decreasing SOP")
	}

	// (d) Out-of-range SOP = 56 and 255.
	for _, badSOP := range []byte{56, 255} {
		sopSig := makeZeroSig()
		sopSig[hintOff+ring.Omega+ring.K-1] = badSOP
		if _, _, _, ok := UnpackSig(sopSig[:]); ok {
			t.Fatalf("UnpackSig accepted SOP=%d > Omega", badSOP)
		}
	}

	// (e) Non-zero trailing padding in hint area.
	padSig := makeZeroSig()
	padSig[hintOff+0] = 1 // SOP=0, so index 0 is padding
	if _, _, _, ok := UnpackSig(padSig[:]); ok {
		t.Fatalf("UnpackSig accepted non-zero hint padding")
	}

	// 4. PublicKey / PrivateKey / ModQ invalid lengths & values.
	for _, badLen := range []int{PublicKeySize - 1, PublicKeySize + 1} {
		if _, _, err := UnpackPublicKey(make([]byte, badLen)); err == nil {
			t.Fatalf("UnpackPublicKey accepted length %d", badLen)
		}
	}
	for _, badLen := range []int{PrivateKeySize - 1, PrivateKeySize + 1} {
		if _, _, _, _, _, _, err := UnpackPrivateKey(make([]byte, badLen)); err == nil {
			t.Fatalf("UnpackPrivateKey accepted length %d", badLen)
		}
	}
	for _, badNibble := range []byte{9, 15} {
		badSK := make([]byte, PrivateKeySize)
		badSK[128] = badNibble // low nibble > 2*Eta = 8
		if _, _, _, _, _, _, err := UnpackPrivateKey(badSK); err == nil {
			t.Fatalf("UnpackPrivateKey accepted invalid low eta nibble %d", badNibble)
		}
		badSK[128] = badNibble << 4 // high nibble > 2*Eta = 8
		if _, _, _, _, _, _, err := UnpackPrivateKey(badSK); err == nil {
			t.Fatalf("UnpackPrivateKey accepted invalid high eta nibble %d", badNibble)
		}
	}
	for _, badLen := range []int{PackedModQSize - 1, PackedModQSize + 1} {
		if _, err := UnpackModQ(make([]byte, badLen)); err == nil {
			t.Fatalf("UnpackModQ accepted length %d", badLen)
		}
	}
	for _, badCoeff := range []uint32{ring.Q, 0xffffffff} {
		badModQ := make([]byte, PackedModQSize)
		binary.BigEndian.PutUint32(badModQ[0:4], badCoeff)
		if _, err := UnpackModQ(badModQ); err == nil {
			t.Fatalf("UnpackModQ accepted non-canonical coeff %#x", badCoeff)
		}
	}
}
