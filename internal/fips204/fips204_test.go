package fips204

import (
	"bytes"
	"crypto/sha3"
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

func TestExhaustiveAllQMakeHintAndUseHint(t *testing.T) {
	// Port of check_hint.py (§7.2 exhaustive verification over all q = 8,380,417):
	// Verify MakeHintFromLowBits matches MakeHintFIPS and UseHintFIPS recovers w1 across all w in [0, Q).
	validFs := []int32{0, 1, -1, ring.Gamma2, -ring.Gamma2, 123456, -200000}

	var w1Tab [ring.Q]uint32
	var w0Tab [ring.Q]int32
	for w := uint32(0); w < ring.Q; w++ {
		w1Tab[w], w0Tab[w] = DecomposeFIPS(w)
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

				// Tamper checks must all fail closed.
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

				// Non-canonical hint padding check (when sop < Omega).
				hintOff := CTildeSize + ring.L*PolyLeGamma1Size
				sop := int(sigCircl[hintOff+ring.Omega+ring.K-1])
				if sop < ring.Omega {
					badHintSig := sigCircl
					badHintSig[hintOff+sop] = 1
					if VerifyMu(pkBytes, muOurs, badHintSig[:]) {
						t.Fatalf("VerifyMu accepted non-canonical hint padding")
					}
					if mldsa65.Verify(pkCircl, msg, ctx, badHintSig[:]) {
						t.Fatalf("circl Verify accepted non-canonical hint padding")
					}
				}
			}
		}
	}

	// Out-of-range z1 (>= Gamma1 - Beta) packed directly into a signature must fail UnpackSig and VerifyMu.
	var bigZ1 ring.IntVecL
	bigZ1[0][0] = ring.Gamma1 - ring.Beta
	badZ1Sig, err := PackSig([CTildeSize]byte{}, bigZ1, ring.VecK{})
	if err != nil {
		t.Fatalf("PackSig(Gamma1-Beta): %v", err)
	}
	if _, _, _, ok := UnpackSig(badZ1Sig[:]); ok {
		t.Fatalf("UnpackSig accepted out-of-range z1 == Gamma1 - Beta")
	}

	// Verify ComputeMu rejects len(ctx) == 256.
	if _, err := ComputeMu([64]byte{}, []byte("m"), make([]byte, 256)); err != ErrContextTooLong {
		t.Fatalf("ComputeMu(len=256) err = %v, want ErrContextTooLong", err)
	}
}
