package mldsa

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func runFullSignPure(t *testing.T, shares [3]*KeyShare, guards [3]SessionGuard, sessionID [32]byte, msg, ctx []byte) []byte {
	t.Helper()
	var sess [3]SignSession
	for i := 0; i < 3; i++ {
		s, err := NewPureSignSession(shares[i], sessionID, msg, ctx, guards[i])
		if err != nil {
			t.Fatalf("NewPureSignSession(p=%d): %v", i+1, err)
		}
		sess[i] = s
		defer s.Zeroize()
	}
	return driveSignSessionsToCompletion(t, sess)
}

func runFullSignExternalMu(t *testing.T, shares [3]*KeyShare, guards [3]SessionGuard, sessionID [32]byte, mu []byte) []byte {
	t.Helper()
	var sess [3]SignSession
	for i := 0; i < 3; i++ {
		s, err := NewExternalMuSignSession(shares[i], sessionID, mu, guards[i])
		if err != nil {
			t.Fatalf("NewExternalMuSignSession(p=%d): %v", i+1, err)
		}
		sess[i] = s
		defer s.Zeroize()
	}
	return driveSignSessionsToCompletion(t, sess)
}

func driveSignSessionsToCompletion(t *testing.T, sess [3]SignSession) []byte {
	t.Helper()
	for batch := 0; batch < 64; batch++ {
		var r1 [3]RoundMessage
		for i := 0; i < 3; i++ {
			m, err := sess[i].StartBatch()
			if err != nil {
				t.Fatalf("batch=%d StartBatch(p=%d): %v", batch, i+1, err)
			}
			r1[i] = m
		}
		var r2 [3]RoundMessage
		for i := 0; i < 3; i++ {
			m, err := sess[i].AdvanceRound2([2]RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
			if err != nil {
				t.Fatalf("batch=%d AdvanceRound2(p=%d): %v", batch, i+1, err)
			}
			r2[i] = m
		}
		var r3 [3]RoundMessage
		for i := 0; i < 3; i++ {
			m, err := sess[i].AdvanceRound3([2]RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
			if err != nil {
				t.Fatalf("batch=%d AdvanceRound3(p=%d): %v", batch, i+1, err)
			}
			r3[i] = m
		}
		var sigs [3][]byte
		var retries [3]bool
		for i := 0; i < 3; i++ {
			sig, retry, err := sess[i].Finalize([2]RoundMessage{r3[(i+1)%3], r3[(i+2)%3]})
			if err != nil {
				t.Fatalf("batch=%d Finalize(p=%d): %v", batch, i+1, err)
			}
			sigs[i] = sig
			retries[i] = retry
		}
		if retries[0] != retries[1] || retries[1] != retries[2] {
			t.Fatalf("batch=%d retry disagreement: %v", batch, retries)
		}
		if !retries[0] {
			if !bytes.Equal(sigs[0], sigs[1]) || !bytes.Equal(sigs[1], sigs[2]) {
				t.Fatalf("batch=%d party signature mismatch", batch)
			}
			return sigs[0]
		}
	}
	t.Fatalf("signing did not converge within safety cap")
	return nil
}

func makeThreeGuards() [3]SessionGuard {
	return [3]SessionGuard{NewInMemoryGuard(), NewInMemoryGuard(), NewInMemoryGuard()}
}

func TestSignEndToEnd_AllProfilesAndModes(t *testing.T) {
	walletID := []byte("e2e-sign-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0x10
	s1 := bytes.Repeat([]byte{0x21}, 32)
	s2 := bytes.Repeat([]byte{0x22}, 32)
	s3 := bytes.Repeat([]byte{0x23}, 32)

	defShares := runFullDKG(t, MLDSA65Default, walletID, dkgSID, [3][]byte{s1, s2, s3})
	guardsDef := makeThreeGuards()

	var pkDef mldsa65.PublicKey
	if err := pkDef.UnmarshalBinary(defShares[0].PK); err != nil {
		t.Fatalf("UnmarshalBinary PK: %v", err)
	}

	msg := []byte("hello threshold ML-DSA pure signing")
	for idx, ctx := range [][]byte{nil, []byte("ctx-17-bytes-ok!!"), bytes.Repeat([]byte{'A'}, 255)} {
		var sid [32]byte
		sid[0] = byte(idx + 1)
		sig := runFullSignPure(t, defShares, guardsDef, sid, msg, ctx)
		if !mldsa65.Verify(&pkDef, msg, ctx, sig) {
			t.Fatalf("Default pure signature (ctx len=%d) failed circl Verify", len(ctx))
		}
		mu, err := fips204.ComputeMu(defShares[0].TR, msg, ctx)
		if err != nil {
			t.Fatalf("ComputeMu: %v", err)
		}
		if !fips204.MLDSA65().VerifyMu(defShares[0].PK, mu, sig) {
			t.Fatalf("Default pure signature failed VerifyMu")
		}
	}

	// External-mu mode on Default: compute mu externally, verify with VerifyMu AND circl Verify!
	extCtx := []byte("external-mu-cross")
	extMu, err := fips204.ComputeMu(defShares[0].TR, msg, extCtx)
	if err != nil {
		t.Fatalf("ComputeMu: %v", err)
	}
	var extSID [32]byte
	extSID[0] = 0x40
	sigExtMu := runFullSignExternalMu(t, defShares, guardsDef, extSID, extMu[:])
	if !fips204.MLDSA65().VerifyMu(defShares[0].PK, extMu, sigExtMu) {
		t.Fatalf("Default external-mu signature failed VerifyMu")
	}
	if !mldsa65.Verify(&pkDef, msg, extCtx, sigExtMu) {
		t.Fatalf("Default external-mu signature failed circl Verify")
	}

	// ExportCompat profile + hardened child key derivation signing + circl verify.
	dkgSID[0] = 0x50
	expShares := runFullDKG(t, MLDSA65ExportCompat, walletID, dkgSID, [3][]byte{s1, s2, s3})
	guardsExp := makeThreeGuards()
	var childSID [32]byte
	childSID[0] = 0x51
	childShares := runFullDerive(t, expShares, []uint32{44, 0, 1}, childSID)
	var pkChild mldsa65.PublicKey
	if err := pkChild.UnmarshalBinary(childShares[0].PK); err != nil {
		t.Fatalf("child PK UnmarshalBinary: %v", err)
	}
	var signChildSID [32]byte
	signChildSID[0] = 0x52
	sigChild := runFullSignPure(t, childShares, guardsExp, signChildSID, msg, []byte("child-ctx"))
	if !mldsa65.Verify(&pkChild, msg, []byte("child-ctx"), sigChild) {
		t.Fatalf("ExportCompat derived child signature failed circl Verify")
	}

	// Mode B split key signing + circl verify (MLDSA65Default).
	var seed [32]byte
	seed[0] = 0x66
	modeBShares, err := SplitFromSeed(MLDSA65Default, seed, []byte("modeb-sign"))
	if err != nil {
		t.Fatalf("SplitFromSeed(MLDSA65Default): %v", err)
	}
	var pkModeB mldsa65.PublicKey
	_ = pkModeB.UnmarshalBinary(modeBShares[0].PK)
	var modeBSID [32]byte
	modeBSID[0] = 0x67
	sigModeB := runFullSignPure(t, modeBShares, makeThreeGuards(), modeBSID, msg, nil)
	if !mldsa65.Verify(&pkModeB, msg, nil, sigModeB) {
		t.Fatalf("Mode B MLDSA65 signature failed circl Verify")
	}

	// ML-DSA-44 profile (Solana / Tron): Pure ctx 0/17/255, External-mu, Derived child, Mode B.
	dkgSID[0] = 0x70
	m44Shares := runFullDKG(t, MLDSA44, walletID, dkgSID, [3][]byte{s1, s2, s3})
	guards44 := makeThreeGuards()
	var pk44 mldsa44.PublicKey
	if err := pk44.UnmarshalBinary(m44Shares[0].PK); err != nil {
		t.Fatalf("mldsa44 PK UnmarshalBinary: %v", err)
	}
	for idx, ctx := range [][]byte{nil, []byte("solana-pq-ctx!!"), bytes.Repeat([]byte{'S'}, 255)} {
		var sid [32]byte
		sid[0] = byte(0x80 + idx)
		sig := runFullSignPure(t, m44Shares, guards44, sid, msg, ctx)
		if len(sig) != fips204.MLDSA44().SignatureSize {
			t.Fatalf("MLDSA44 sig len = %d, want %d", len(sig), fips204.MLDSA44().SignatureSize)
		}
		if !mldsa44.Verify(&pk44, msg, ctx, sig) {
			t.Fatalf("MLDSA44 pure signature (ctx len=%d) failed circl mldsa44.Verify", len(ctx))
		}
		mu44, err := fips204.ComputeMu(m44Shares[0].TR, msg, ctx)
		if err != nil {
			t.Fatalf("MLDSA44 ComputeMu: %v", err)
		}
		if !fips204.MLDSA44().VerifyMu(m44Shares[0].PK, mu44, sig) {
			t.Fatalf("MLDSA44 pure signature failed VerifyMu")
		}
	}
	extMu44, _ := fips204.ComputeMu(m44Shares[0].TR, msg, extCtx)
	extSID[0] = 0x85
	sigExt44 := runFullSignExternalMu(t, m44Shares, guards44, extSID, extMu44[:])
	if !fips204.MLDSA44().VerifyMu(m44Shares[0].PK, extMu44, sigExt44) || !mldsa44.Verify(&pk44, msg, extCtx, sigExt44) {
		t.Fatalf("MLDSA44 external-mu signature failed VerifyMu / circl mldsa44.Verify")
	}
	childSID[0] = 0x86
	m44Child := runFullDerive(t, m44Shares, []uint32{44, 501, 0}, childSID)
	var pk44Child mldsa44.PublicKey
	_ = pk44Child.UnmarshalBinary(m44Child[0].PK)
	signChildSID[0] = 0x87
	sig44Child := runFullSignPure(t, m44Child, guards44, signChildSID, msg, []byte("tron-tip899"))
	if !mldsa44.Verify(&pk44Child, msg, []byte("tron-tip899"), sig44Child) {
		t.Fatalf("MLDSA44 derived child signature failed circl mldsa44.Verify")
	}
}

func TestSignPreProtocolValidationAndQuota(t *testing.T) {
	walletID := []byte("pre-check-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0x71
	shares := runFullDKG(t, MLDSA65ExportCompat, walletID, dkgSID, [3][]byte{nil, nil, nil})
	g := NewInMemoryGuard()
	var sid [32]byte
	sid[0] = 0x72

	// R3-01: len(ctx) = 0, 255 accepted; 256 rejected before Round 1.
	if _, err := NewPureSignSession(shares[0], sid, []byte("m"), nil, g); err != nil {
		t.Fatalf("ctx len=0 failed: %v", err)
	}
	if _, err := NewPureSignSession(shares[0], sid, []byte("m"), make([]byte, 255), g); err != nil {
		t.Fatalf("ctx len=255 failed: %v", err)
	}
	if _, err := NewPureSignSession(shares[0], sid, []byte("m"), make([]byte, 256), g); !errors.Is(err, ErrContextTooLong) {
		t.Fatalf("ctx len=256 err = %v, want ErrContextTooLong", err)
	}

	// External-mu length validation.
	if _, err := NewExternalMuSignSession(shares[0], sid, make([]byte, 63), g); !errors.Is(err, ErrInvalidMuLength) {
		t.Fatalf("mu len=63 err = %v, want ErrInvalidMuLength", err)
	}
	if _, err := NewExternalMuSignSession(shares[0], sid, make([]byte, 65), g); !errors.Is(err, ErrInvalidMuLength) {
		t.Fatalf("mu len=65 err = %v, want ErrInvalidMuLength", err)
	}

	// M1-P2-01: nil guard rejected immediately.
	if _, err := NewPureSignSession(shares[0], sid, []byte("m"), nil, nil); !errors.Is(err, ErrMissingGuard) {
		t.Fatalf("nil guard Pure err = %v, want ErrMissingGuard", err)
	}
	if _, err := NewExternalMuSignSession(shares[0], sid, make([]byte, 64), nil); !errors.Is(err, ErrMissingGuard) {
		t.Fatalf("nil guard ExternalMu err = %v, want ErrMissingGuard", err)
	}

	// Override MaxQSign = 1 test via direct guard sharing & duplicate AdvanceRound3 test.
	var r1 [3]RoundMessage
	var r2 [3]RoundMessage
	var sess [3]SignSession
	guards := makeThreeGuards()
	for i := 0; i < 3; i++ {
		s, err := NewPureSignSession(shares[i], sid, []byte("m"), nil, guards[i])
		if err != nil {
			t.Fatalf("NewPureSignSession: %v", err)
		}
		sess[i] = s
	}
	for i := 0; i < 3; i++ {
		r1[i], _ = sess[i].StartBatch()
	}
	for i := 0; i < 3; i++ {
		r2[i], _ = sess[i].AdvanceRound2([2]RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
	}
	if _, err := sess[0].AdvanceRound3([2]RoundMessage{r2[1], r2[2]}); err != nil {
		t.Fatalf("first AdvanceRound3: %v", err)
	}
	// Repeat AdvanceRound3 on consumed batch must fail with ErrSlotAlreadyConsumed.
	if _, err := sess[0].AdvanceRound3([2]RoundMessage{r2[1], r2[2]}); !errors.Is(err, ErrSlotAlreadyConsumed) {
		t.Fatalf("duplicate AdvanceRound3 err = %v, want ErrSlotAlreadyConsumed", err)
	}

	// Quota exhaustion via injected custom guard at MaxQSign=1:
	// First reserve session 1 on shared guard (maxQ=1), then launch a new SignSession whose AdvanceRound3 must hit ErrQuotaExhausted.
	sharedG := NewInMemoryGuard()
	var consumedSID [32]byte
	consumedSID[0] = 0xAA
	p := shares[0].PathBytes
	if err := sharedG.ReserveSession(shares[0].KeyContext, p, consumedSID, 1<<30); err != nil {
		t.Fatalf("seed reserve: %v", err)
	}
	// Wrap sharedG with maxQ capped to 1 for test.
	cappedGuard := &maxQCappedGuard{inner: sharedG, capQ: 1}
	sCapped, err := NewPureSignSession(shares[0], sid, []byte("m"), nil, cappedGuard)
	if err != nil {
		t.Fatalf("NewPureSignSession capped: %v", err)
	}
	s1, err := NewPureSignSession(shares[1], sid, []byte("m"), nil, NewInMemoryGuard())
	if err != nil {
		t.Fatalf("NewPureSignSession p2: %v", err)
	}
	s2, err := NewPureSignSession(shares[2], sid, []byte("m"), nil, NewInMemoryGuard())
	if err != nil {
		t.Fatalf("NewPureSignSession p3: %v", err)
	}
	m1_0, _ := sCapped.StartBatch()
	m1_1, _ := s1.StartBatch()
	m1_2, _ := s2.StartBatch()
	_, _ = sCapped.AdvanceRound2([2]RoundMessage{m1_1, m1_2})
	m2_1, _ := s1.AdvanceRound2([2]RoundMessage{m1_0, m1_2})
	m2_2, _ := s2.AdvanceRound2([2]RoundMessage{m1_0, m1_1})
	if _, err := sCapped.AdvanceRound3([2]RoundMessage{m2_1, m2_2}); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("capped guard AdvanceRound3 err = %v, want ErrQuotaExhausted", err)
	}
}

type maxQCappedGuard struct {
	inner SessionGuard
	capQ  uint64
}

func (g *maxQCappedGuard) AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) error {
	return g.inner.AcquireKeyLease(keyContext, pathBytes, sessionID)
}

func (g *maxQCappedGuard) ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) {
	g.inner.ReleaseKeyLease(keyContext, pathBytes, sessionID)
}

func (g *maxQCappedGuard) ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, _ uint64) error {
	return g.inner.ReserveSession(keyContext, pathBytes, sessionID, g.capQ)
}

func (g *maxQCappedGuard) ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, batch uint32) error {
	return g.inner.ConsumeBatch(keyContext, pathBytes, sessionID, batch)
}

func TestSignR202_DirectIntegerReleaseAtNextafter15(t *testing.T) {
	// §7.3 / R2-02 exact counterexample:
	// yTilde = nextafter(1.5, -inf), y = floor(yTilde + 0.5) = 1, deltaFrac = 0.4999999999999998, v = 1
	// Direct integer release: z = y + v = 2; re-rounding floor(float64(z) + deltaFrac + 0.5) wrongly gives 3.
	yTilde := math.Nextafter(1.5, 0)
	y := int32(math.Floor(yTilde + 0.5))
	if y != 1 {
		t.Fatalf("y = %d, want 1", y)
	}
	deltaFrac := yTilde - float64(y)
	v := int32(1)
	zDirect := y + v
	if zDirect != 2 {
		t.Fatalf("zDirect = %d, want 2", zDirect)
	}
	reRounded := int32(math.Floor(float64(zDirect) + deltaFrac + 0.5))
	if reRounded == zDirect {
		t.Fatalf("expected re-rounding at nextafter(1.5,-inf) to diverge from zDirect=2")
	}
}

func TestSignR302_CombinerSkipsHintRejectedSlot0AndAcceptsSlot1(t *testing.T) {
	// Deterministic white-box test (P1-T): replace only slot 0 with compliant masks that
	// pass all local and per-party checks while forcing global hint weight > Omega (55),
	// keeping slots 1..K-1 as real Drop-2 masks. Finalize must skip slot 0 and output a
	// valid circl-verified signature from a later slot.
	walletID := []byte("r302-combiner-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0x81
	shares := runFullDKG(t, MLDSA65Default, walletID, dkgSID, [3][]byte{nil, nil, nil})
	sc := fips204.MLDSA65()
	matA := sc.ExpandA(shares[0].Rho)

	msg := []byte("r302-slot-fallback-msg")
	guards := makeThreeGuards()

	const maxSessions = 64
	for sessNum := uint64(0); sessNum < maxSessions; sessNum++ {
		var sid [32]byte
		sid[0] = 0x82
		binary.BigEndian.PutUint64(sid[24:], sessNum)

		var sess [3]*signSession
		for i := 0; i < 3; i++ {
			s, err := NewPureSignSession(shares[i], sid, msg, nil, guards[i])
			if err != nil {
				t.Fatalf("NewPureSignSession(sess=%d, p=%d): %v", sessNum, i+1, err)
			}
			sess[i] = s.(*signSession)
		}
		zeroizeAll := func() {
			for i := 0; i < 3; i++ {
				if sess[i] != nil {
					sess[i].Zeroize()
				}
			}
		}

		for batch := 0; batch < int(sess[0].params.MaxBatches); batch++ {
			var r1 [3]RoundMessage
			for i := 0; i < 3; i++ {
				m, err := sess[i].StartBatch()
				if err != nil {
					zeroizeAll()
					t.Fatalf("sess=%d batch=%d StartBatch(p=%d): %v", sessNum, batch, i+1, err)
				}
				// Deterministically force slot 0 to a valid compliant mask with high hint count
				// (||y2||_2 ≈ 352,727 <= 400,000, weighted L2 << R, y2_agg ≈ +27,000 -> weight(h) > 55).
				y1 := ring.NewIntVec(sc.L)
				for a := 0; a < sc.L; a++ {
					for u := 0; u < ring.N; u++ {
						y1[a][u] = int32((sessNum*31+uint64(batch)*17+uint64(i)*7+uint64(a)*13+uint64(u))%2001) - 1000
					}
				}
				y2 := ring.NewIntVec(sc.K)
				for b := 0; b < sc.K; b++ {
					for u := 0; u < ring.N; u++ {
						y2[b][u] = 9000
					}
				}
				sess[i].slots[0].y1 = y1
				sess[i].slots[0].y2 = y2
				for a := range sess[i].slots[0].delta1 {
					clear(sess[i].slots[0].delta1[a][:])
				}
				for b := range sess[i].slots[0].delta2 {
					clear(sess[i].slots[0].delta2[b][:])
				}
				sess[i].slots[0].w = computePublicT(matA, y1, y2)
				sess[i].peerW[0][i] = sess[i].slots[0].w
				packedW := sc.PackModQ(sess[i].slots[0].w)
				com := sess[i].comWForSlot(sess[i].batch, 0, sess[i].share.PartyID, sess[i].slots[0].salt[:], packedW)
				sess[i].comW[0][i] = com
				copy(m.Payload[4:4+64], com[:])
				r1[i] = m
			}

			var r2 [3]RoundMessage
			for i := 0; i < 3; i++ {
				m, err := sess[i].AdvanceRound2([2]RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
				if err != nil {
					zeroizeAll()
					t.Fatalf("sess=%d batch=%d AdvanceRound2(p=%d): %v", sessNum, batch, i+1, err)
				}
				r2[i] = m
			}

			var r3 [3]RoundMessage
			for i := 0; i < 3; i++ {
				m, err := sess[i].AdvanceRound3([2]RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
				if err != nil {
					zeroizeAll()
					t.Fatalf("sess=%d batch=%d AdvanceRound3(p=%d): %v", sessNum, batch, i+1, err)
				}
				r3[i] = m
			}

			slot0AllLocal := sess[0].myAccepted[0] && sess[1].myAccepted[0] && sess[2].myAccepted[0]
			if !slot0AllLocal {
				zeroizeAll()
				t.Fatalf("sess=%d batch=%d expected deterministic slot 0 local accept on all parties", sessNum, batch)
			}
			slot0HW := countSlotHints(sess[0], sess[1], sess[2], 0)

			var sigs [3][]byte
			var retries [3]bool
			for i := 0; i < 3; i++ {
				sig, retry, err := sess[i].Finalize([2]RoundMessage{r3[(i+1)%3], r3[(i+2)%3]})
				if err != nil {
					zeroizeAll()
					t.Fatalf("sess=%d batch=%d Finalize(p=%d): %v", sessNum, batch, i+1, err)
				}
				sigs[i] = sig
				retries[i] = retry
			}
			if retries[0] != retries[1] || retries[1] != retries[2] {
				zeroizeAll()
				t.Fatalf("sess=%d batch=%d retry disagreement: %v", sessNum, batch, retries)
			}

			if !retries[0] {
				if !bytes.Equal(sigs[0], sigs[1]) || !bytes.Equal(sigs[1], sigs[2]) {
					zeroizeAll()
					t.Fatalf("sess=%d batch=%d party signature mismatch", sessNum, batch)
				}
				if !mldsa65.Verify(sess[0].circlPK65, msg, nil, sigs[0]) {
					zeroizeAll()
					t.Fatalf("signature failed circl Verify")
				}
				zeroizeAll()
				if slot0HW > sc.Omega {
					t.Logf("verified slot 0 hint rejection (weight=%d > %d) and combiner fallback at session=%d batch=%d", slot0HW, sc.Omega, sessNum, batch)
					return
				}
				break
			}
		}
		zeroizeAll()
	}
	t.Fatalf("did not observe slot 0 hint > %d fallback within %d sessions", sc.Omega, maxSessions)
}

func countSlotHints(s0, s1, s2 *signSession, slot int) int {
	sc := s0.params.scheme
	var z1Max int64
	for a := 0; a < sc.L; a++ {
		for u := 0; u < ring.N; u++ {
			sum := int64(s0.myZ1[slot][a][u]) + int64(s1.myZ1[slot][a][u]) + int64(s2.myZ1[slot][a][u])
			if sum < 0 {
				sum = -sum
			}
			if sum > z1Max {
				z1Max = sum
			}
		}
	}
	if z1Max >= int64(sc.Gamma1-sc.Beta) {
		return -1
	}
	hw := 0
	for b := 0; b < sc.K; b++ {
		ct0 := ring.NegacyclicMulInt(s0.cBall[slot], s0.share.T0[b])
		for u := 0; u < ring.N; u++ {
			z2Sum := int64(s0.myZ2[slot][b][u]) + int64(s1.myZ2[slot][b][u]) + int64(s2.myZ2[slot][b][u])
			f := z2Sum - int64(ct0[u])
			if f > int64(sc.Gamma2) || f < -int64(sc.Gamma2) {
				return -1
			}
			z0 := ring.ModQ64(int64(s0.w0[slot][b][u]) - f)
			hw += int(sc.MakeHintFromLowBits(z0, s0.w1[slot][b][u]))
		}
	}
	return hw
}

// runSingleBatchWithCustomPartyMasks replaces Round 1..3 payloads for a malicious party with valid algebraic
// commitments to custom (y1, y2) and computed z = y + c*s, exercising per-party & telemetry paths.
func runSingleBatchWithCustomPartyMasks(
	t *testing.T,
	shares [3]*KeyShare,
	msg []byte,
	customMask map[int]struct {
		y1 ring.IntVec
		y2 ring.IntVec
	},
) (sig []byte, retry bool, err error, p1Sess SignSession, peerZ2ForTelemetry [2]ring.IntVec) {
	t.Helper()
	var sid [32]byte
	_, _ = rand.Read(sid[:])
	guards := makeThreeGuards()
	params, err := GetParams(shares[0].Profile)
	if err != nil {
		t.Fatalf("GetParams: %v", err)
	}
	sc := params.scheme
	matA := sc.ExpandA(shares[0].Rho)

	var sess [3]*signSession
	for i := 0; i < 3; i++ {
		s, e := NewPureSignSession(shares[i], sid, msg, nil, guards[i])
		if e != nil {
			t.Fatalf("NewPureSignSession: %v", e)
		}
		sess[i] = s.(*signSession)
	}

	var r1 [3]RoundMessage
	for i := 0; i < 3; i++ {
		r1[i], _ = sess[i].StartBatch()
		if cm, ok := customMask[i]; ok {
			y1 := cm.y1
			if len(y1) == 0 {
				y1 = ring.NewIntVec(sc.L)
			}
			y2 := cm.y2
			if len(y2) == 0 {
				y2 = ring.NewIntVec(sc.K)
			}
			sess[i].slots[0].y1 = ring.CloneIntVec(y1)
			sess[i].slots[0].y2 = ring.CloneIntVec(y2)
			for a := range sess[i].slots[0].delta1 {
				clear(sess[i].slots[0].delta1[a][:])
			}
			for b := range sess[i].slots[0].delta2 {
				clear(sess[i].slots[0].delta2[b][:])
			}
			sess[i].slots[0].w = computePublicT(matA, y1, y2)
			sess[i].peerW[0][i] = sess[i].slots[0].w
			packedW := sc.PackModQ(sess[i].slots[0].w)
			com := sess[i].comWForSlot(sess[i].batch, 0, sess[i].share.PartyID, sess[i].slots[0].salt[:], packedW)
			sess[i].comW[0][i] = com
			copy(r1[i].Payload[4:4+64], com[:])
		}
	}

	var r2 [3]RoundMessage
	for i := 0; i < 3; i++ {
		m, e := sess[i].AdvanceRound2([2]RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
		if e != nil {
			t.Fatalf("AdvanceRound2(p=%d): %v", i+1, e)
		}
		r2[i] = m
	}

	var r3 [3]RoundMessage
	for i := 0; i < 3; i++ {
		m, e := sess[i].AdvanceRound3([2]RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
		if e != nil {
			t.Fatalf("AdvanceRound3(p=%d): %v", i+1, e)
		}
		if cm, ok := customMask[i]; ok {
			c0 := sess[i].cBall[0]
			z1 := ring.NewIntVec(sc.L)
			z2 := ring.NewIntVec(sc.K)
			for a := 0; a < sc.L; a++ {
				var base int32
				_ = base
				cs1 := ring.NegacyclicMulInt(c0, shares[i].s1Share[a])
				for u := 0; u < ring.N; u++ {
					var yVal int32
					if len(cm.y1) == sc.L {
						yVal = cm.y1[a][u]
					}
					z1[a][u] = yVal + cs1[u]
				}
			}
			for b := 0; b < sc.K; b++ {
				cs2 := ring.NegacyclicMulInt(c0, shares[i].s2Share[b])
				for u := 0; u < ring.N; u++ {
					var yVal int32
					if len(cm.y2) == sc.K {
						yVal = cm.y2[b][u]
					}
					z2[b][u] = yVal + cs2[u]
				}
			}
			if i == 1 || i == 2 {
				peerZ2ForTelemetry[i-1] = ring.CloneIntVec(z2)
			}
			var buf []byte
			buf = appendUint32BE(buf, sess[i].batch)
			buf = append(buf, 1)
			buf = appendIntVecLE(buf, z1)
			buf = appendIntVecLE(buf, z2)
			for slotIdx := 1; slotIdx < int(sess[i].params.ParallelSlots); slotIdx++ {
				buf = append(buf, 0)
			}
			m.Payload = buf
		}
		r3[i] = m
	}

	sig, retry, err = sess[0].Finalize([2]RoundMessage{r3[1], r3[2]})
	return sig, retry, err, sess[0], peerZ2ForTelemetry
}

func TestSignAdversarial_EquivocationCheatingFlatZ2SpikeAndZ2Corr(t *testing.T) {
	walletID := []byte("adv-sign-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0x91
	shares := runFullDKG(t, MLDSA65Default, walletID, dkgSID, [3][]byte{nil, nil, nil})
	msg := []byte("adversarial test message")

	// 1. Round 2 EchoComHash equivocation -> ErrEquivocationDetected + ErrSessionTerminated on subsequent Finalize.
	// Also verify segregated Phase numbers across Derive (11..12), DKG (21..24), and Sign (31..33).
	if derivePhase1CommitT != 11 || dkgPhase1CommitSeeds != 21 || signRound1CommitW != 31 {
		t.Fatalf("unexpected phase segregation: derive=%d dkg=%d sign=%d", derivePhase1CommitT, dkgPhase1CommitSeeds, signRound1CommitW)
	}
	{
		var sid [32]byte
		sid[0] = 0x92
		guards := makeThreeGuards()
		var sess [3]SignSession
		var r1 [3]RoundMessage
		for i := 0; i < 3; i++ {
			sess[i], _ = NewPureSignSession(shares[i], sid, msg, nil, guards[i])
			r1[i], _ = sess[i].StartBatch()
		}
		r1Bad := r1[1]
		r1Bad.Payload = append([]byte(nil), r1[1].Payload...)
		r1Bad.Payload[10] ^= 0xff // equivocate commitment shown to Party 3
		r2_1, _ := sess[1].AdvanceRound2([2]RoundMessage{r1[0], r1[2]})
		r2_2, _ := sess[2].AdvanceRound2([2]RoundMessage{r1[0], r1Bad})
		if _, err := sess[0].AdvanceRound2([2]RoundMessage{r1[1], r1[2]}); err != nil {
			t.Fatalf("sess[0] R2: %v", err)
		}
		if _, err := sess[0].AdvanceRound3([2]RoundMessage{r2_1, r2_2}); !errors.Is(err, ErrEquivocationDetected) {
			t.Fatalf("expected ErrEquivocationDetected on EchoComHash mismatch, got %v", err)
		}
		if _, _, err := sess[0].Finalize([2]RoundMessage{r2_1, r2_2}); !errors.Is(err, ErrSessionTerminated) {
			t.Fatalf("expected ErrSessionTerminated calling Finalize on R2-aborted session, got %v", err)
		}
	}

	// 2. Tampered Round 2 w -> IdentifiableAbortError(Party2).
	{
		var sid [32]byte
		sid[0] = 0x93
		guards := makeThreeGuards()
		var sess [3]SignSession
		var r1 [3]RoundMessage
		for i := 0; i < 3; i++ {
			sess[i], _ = NewPureSignSession(shares[i], sid, msg, nil, guards[i])
			r1[i], _ = sess[i].StartBatch()
		}
		_, _ = sess[0].AdvanceRound2([2]RoundMessage{r1[1], r1[2]})
		r2_1, _ := sess[1].AdvanceRound2([2]RoundMessage{r1[0], r1[2]})
		r2_2, _ := sess[2].AdvanceRound2([2]RoundMessage{r1[0], r1[1]})
		r2_1.Payload = append([]byte(nil), r2_1.Payload...)
		r2_1.Payload[120] ^= 0x01 // tamper w reveal for Party 2
		_, err := sess[0].AdvanceRound3([2]RoundMessage{r2_1, r2_2})
		var abortErr *IdentifiableAbortError
		if !errors.As(err, &abortErr) || abortErr.Party != Party2 {
			t.Fatalf("expected IdentifiableAbortError(Party2) on tampered R2 w, got %v", err)
		}
	}

	// 2b & 2c. Explicit Round 3 algebraic tamper (z1 + 1 without matching w) & |z1_j| > 650,000 overflow/sanity cap:
	for _, tc := range []struct {
		name      string
		z1Delta   int32
		withValid bool
	}{
		{name: "tampered_z1_algebraic", z1Delta: 1, withValid: false},
		{name: "exceeds_650000_cap", z1Delta: 650001, withValid: true},
	} {
		sc65 := fips204.MLDSA65()
		spikeY1 := ring.NewIntVec(sc65.L)
		if tc.withValid {
			spikeY1[0][0] = 650100 // valid commitment w, exceeds Z1InfCap=650000 -> IdentifiableAbort(Party2)
		}
		var err error
		if tc.withValid {
			_, _, err, _, _ = runSingleBatchWithCustomPartyMasks(t, shares, msg, map[int]struct {
				y1 ring.IntVec
				y2 ring.IntVec
			}{
				0: {},
				1: {y1: spikeY1},
				2: {},
			})
		} else {
			// Tamper z1[0][0] after AdvanceRound3 while keeping w from zero mask -> algebraic mismatch for Party 2
			var sid [32]byte
			sid[0] = 0x95
			guards := makeThreeGuards()
			matA := sc65.ExpandA(shares[0].Rho)
			var ts [3]*signSession
			var r1, r2, r3 [3]RoundMessage
			for i := 0; i < 3; i++ {
				s, _ := NewPureSignSession(shares[i], sid, msg, nil, guards[i])
				ts[i] = s.(*signSession)
				r1[i], _ = ts[i].StartBatch()
				ring.ZeroizeIntVec(ts[i].slots[0].y1)
				ring.ZeroizeIntVec(ts[i].slots[0].y2)
				for a := range ts[i].slots[0].delta1 {
					clear(ts[i].slots[0].delta1[a][:])
				}
				for b := range ts[i].slots[0].delta2 {
					clear(ts[i].slots[0].delta2[b][:])
				}
				ts[i].slots[0].w = computePublicT(matA, ts[i].slots[0].y1, ts[i].slots[0].y2)
				ts[i].peerW[0][i] = ts[i].slots[0].w
				pw := sc65.PackModQ(ts[i].slots[0].w)
				c := ts[i].comWForSlot(0, 0, ts[i].share.PartyID, ts[i].slots[0].salt[:], pw)
				ts[i].comW[0][i] = c
				copy(r1[i].Payload[4:4+64], c[:])
			}
			for i := 0; i < 3; i++ {
				r2[i], _ = ts[i].AdvanceRound2([2]RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
			}
			for i := 0; i < 3; i++ {
				r3[i], _ = ts[i].AdvanceRound3([2]RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
			}
			// Flip first int32 of slot 0 z1 in Party 2's Round 3 payload
			r3[1].Payload[4+1] ^= 0x01
			_, _, err = ts[0].Finalize([2]RoundMessage{r3[1], r3[2]})
		}
		var abortErr *IdentifiableAbortError
		if !errors.As(err, &abortErr) || abortErr.Party != Party2 {
			t.Fatalf("%s: expected IdentifiableAbortError(Party2), got %v", tc.name, err)
		}
	}

	// 3. Full-budget flat-z2 (||z2||_2 ~ 478k > 400,000, |z2_j| ~ 12,200 << 110,000, valid algebraic commitment):
	//    MUST trigger IdentifiableAbortError(Party2)!
	{
		sc65 := fips204.MLDSA65()
		flatY2 := ring.NewIntVec(sc65.K)
		for b := 0; b < sc65.K; b++ {
			for u := 0; u < ring.N; u++ {
				if (b*ring.N+u)%2 == 0 {
					flatY2[b][u] = 12200
				} else {
					flatY2[b][u] = -12200
				}
			}
		}
		var abortErr *IdentifiableAbortError
		for try := 0; try < 20; try++ {
			_, _, err, _, _ := runSingleBatchWithCustomPartyMasks(t, shares, msg, map[int]struct {
				y1 ring.IntVec
				y2 ring.IntVec
			}{
				0: {}, // force Party 1 slot 0 accepted with y=0 so slot 0 reaches Finalize per-party check!
				1: {y2: flatY2},
				2: {}, // force Party 3 slot 0 accepted with y=0
			})
			if errors.As(err, &abortErr) {
				break
			}
		}
		if abortErr == nil || abortErr.Party != Party2 {
			t.Fatalf("expected IdentifiableAbortError(Party2) on full-budget flat-z2, got %v", abortErr)
		}
	}

	// 4. Compliant z1 spike (y1[0][0] = 600,000 -> |z1| <= 650,000, ||z1||_{nu,2} <= 100,000 << R, valid algebraic commitment):
	//    Passes per-party checks, causes global z1_inf rejection, emits SuspectEvidence{Reason: "z1_inf", Coord: 0}!
	{
		spikeY1 := ring.NewIntVec(fips204.MLDSA65().L)
		spikeY1[0][0] = 600000
		_, retry, err, p1Sess, _ := runSingleBatchWithCustomPartyMasks(t, shares, msg, map[int]struct {
			y1 ring.IntVec
			y2 ring.IntVec
		}{
			0: {},
			1: {y1: spikeY1},
			2: {},
		})
		if err != nil || !retry {
			t.Fatalf("compliant spike should trigger retry without abort, got retry=%v err=%v", retry, err)
		}
		events := p1Sess.SuspectEvents()
		foundZ1Inf := false
		for _, ev := range events {
			if ev.Batch == 0 && ev.Slot == 0 && ev.Reason == "z1_inf" && ev.Coord == 0 {
				foundZ1Inf = true
				break
			}
		}
		if !foundZ1Inf {
			t.Fatalf("expected SuspectEvidence{Reason: z1_inf, Coord: 0}, got %+v", events)
		}
	}

	// 5. Colluding aligned-sign z2 within 400,000 cap (||z2||_2 ~ 352k <= 400k, identical signs from Party 2 & Party 3):
	//    Passes per-party checks, emits SuspectEvidence{Reason: "z2_corr", Z2Corr > 0.3} in Party 1!
	{
		sc65 := fips204.MLDSA65()
		alignedY2 := ring.NewIntVec(sc65.K)
		for b := 0; b < sc65.K; b++ {
			for u := 0; u < ring.N; u++ {
				if (b+u)%2 == 0 {
					alignedY2[b][u] = 9000
				} else {
					alignedY2[b][u] = -9000
				}
			}
		}
		_, _, err, p1Sess, _ := runSingleBatchWithCustomPartyMasks(t, shares, msg, map[int]struct {
			y1 ring.IntVec
			y2 ring.IntVec
		}{
			0: {},
			1: {y2: alignedY2},
			2: {y2: alignedY2},
		})
		if err != nil {
			t.Fatalf("compliant aligned-sign z2 should not abort, got err=%v", err)
		}
		events := p1Sess.SuspectEvents()
		foundZ2Corr := false
		for _, ev := range events {
			if ev.Batch == 0 && ev.Slot == 0 && ev.Reason == "z2_corr" && ev.Z2Corr > 0.9 {
				foundZ2Corr = true
				break
			}
		}
		if !foundZ2Corr {
			t.Fatalf("expected SuspectEvidence{Reason: z2_corr, Z2Corr > 0.9}, got %+v", events)
		}
	}
}

func TestSignPerKeySequentialLease(t *testing.T) {
	walletID := []byte("seq-lease-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0xA1
	s1 := bytes.Repeat([]byte{0x31}, 32)
	s2 := bytes.Repeat([]byte{0x32}, 32)
	s3 := bytes.Repeat([]byte{0x33}, 32)
	shares := runFullDKG(t, MLDSA65Default, walletID, dkgSID, [3][]byte{s1, s2, s3})

	msg := []byte("sequential signing lease test")
	sharedGuard := NewInMemoryGuard() // shared by Party 1 across sessions

	var sidA, sidB, sidC [32]byte
	sidA[0], sidB[0], sidC[0] = 1, 2, 3

	// 1. Session A starts Round 1 and remains active.
	sessA, err := NewPureSignSession(shares[0], sidA, msg, nil, sharedGuard)
	if err != nil {
		t.Fatalf("NewPureSignSession(A): %v", err)
	}
	if _, err := sessA.StartBatch(); err != nil {
		t.Fatalf("sessA.StartBatch(): %v", err)
	}

	// 2. Concurrent Session B (with different sessionID and aliased KeyShare copy) MUST be rejected.
	shareCopy := *shares[0]
	sessB, err := NewPureSignSession(&shareCopy, sidB, msg, nil, sharedGuard)
	if err != nil {
		t.Fatalf("NewPureSignSession(B): %v", err)
	}
	if _, err := sessB.StartBatch(); !errors.Is(err, ErrConcurrentSessionActive) {
		t.Fatalf("concurrent sessB.StartBatch() = %v, want ErrConcurrentSessionActive", err)
	}

	// 3. Rejected Session B calling Zeroize MUST NOT release A's lease.
	sessB.Zeroize()
	sessC, err := NewPureSignSession(shares[0], sidC, msg, nil, sharedGuard)
	if err != nil {
		t.Fatalf("NewPureSignSession(C): %v", err)
	}
	if _, err := sessC.StartBatch(); !errors.Is(err, ErrConcurrentSessionActive) {
		t.Fatalf("sessC.StartBatch() after B.Zeroize() = %v, want ErrConcurrentSessionActive", err)
	}

	// 4. Child derived key sharing the same sharedGuard MUST NOT be blocked by root active session A.
	var deriveSID, childSignSID [32]byte
	deriveSID[0], childSignSID[0] = 0xA2, 0xA3
	childShares := runFullDerive(t, shares, []uint32{44, 0, 1}, deriveSID)
	sessChild, err := NewPureSignSession(childShares[0], childSignSID, msg, nil, sharedGuard)
	if err != nil {
		t.Fatalf("NewPureSignSession(child): %v", err)
	}
	if _, err := sessChild.StartBatch(); err != nil {
		t.Fatalf("child StartBatch() blocked by root key: %v", err)
	}
	sessChild.Zeroize()

	// 5. After A.Zeroize(), new session B succeeds end-to-end and frees lease upon Finalize completion (before B.Zeroize()).
	sessA.Zeroize()
	sigB := runFullSignPure(t, shares, [3]SessionGuard{sharedGuard, NewInMemoryGuard(), NewInMemoryGuard()}, sidB, msg, nil)
	if len(sigB) != fips204.MLDSA65().SignatureSize {
		t.Fatalf("invalid sigB length %d", len(sigB))
	}

	// Because runFullSignPure called B.Zeroize via defer, test explicit Finalize release without calling Zeroize first:
	var sidD, sidE [32]byte
	sidD[0], sidE[0] = 4, 5
	var sD [3]SignSession
	g2, g3 := NewInMemoryGuard(), NewInMemoryGuard()
	for i, g := range []SessionGuard{sharedGuard, g2, g3} {
		sD[i], _ = NewPureSignSession(shares[i], sidD, msg, nil, g)
	}
	// Drive sD until completion without calling Zeroize() on sD[0]:
	_ = driveSignSessionsToCompletion(t, sD)
	// Before calling sD[0].Zeroize(), sidE MUST already be able to acquire the lease on sharedGuard!
	sessE, _ := NewPureSignSession(shares[0], sidE, msg, nil, sharedGuard)
	if _, err := sessE.StartBatch(); err != nil {
		t.Fatalf("sessE.StartBatch() after sD Finalize completion failed: %v", err)
	}
	sessE.Zeroize()
	sD[0].Zeroize()

	// 6. Fatal abort (ErrEquivocationDetected in Round 3) releases the lease cleanly.
	var sidAbort, sidAfterAbort [32]byte
	sidAbort[0], sidAfterAbort[0] = 6, 7
	var sa [3]SignSession
	var r1a [3]RoundMessage
	for i, g := range []SessionGuard{sharedGuard, NewInMemoryGuard(), NewInMemoryGuard()} {
		sa[i], _ = NewPureSignSession(shares[i], sidAbort, msg, nil, g)
		r1a[i], _ = sa[i].StartBatch()
	}
	r1Bad := r1a[1]
	r1Bad.Payload = append([]byte(nil), r1a[1].Payload...)
	r1Bad.Payload[10] ^= 0xff
	_, _ = sa[0].AdvanceRound2([2]RoundMessage{r1a[1], r1a[2]})
	r2_1, _ := sa[1].AdvanceRound2([2]RoundMessage{r1a[0], r1a[2]})
	r2_2, _ := sa[2].AdvanceRound2([2]RoundMessage{r1a[0], r1Bad})
	if _, err := sa[0].AdvanceRound3([2]RoundMessage{r2_1, r2_2}); !errors.Is(err, ErrEquivocationDetected) {
		t.Fatalf("expected ErrEquivocationDetected, got %v", err)
	}
	sessAfterAbort, _ := NewPureSignSession(shares[0], sidAfterAbort, msg, nil, sharedGuard)
	if _, err := sessAfterAbort.StartBatch(); err != nil {
		t.Fatalf("StartBatch after fatal abort failed: %v", err)
	}
	sessAfterAbort.Zeroize()

	// 7. Concurrent goroutine race: 32 sessions racing StartBatch() on the same key/guard -> exact 1 wins.
	const workers = 32
	wins := 0
	activeErrs := 0
	results := make(chan error, workers)
	start := make(chan struct{})
	raceSessions := make([]SignSession, workers)
	for i := 0; i < workers; i++ {
		var rsid [32]byte
		rsid[0] = byte(100 + i)
		s, err := NewPureSignSession(shares[0], rsid, msg, nil, sharedGuard)
		if err != nil {
			t.Fatalf("NewPureSignSession race %d: %v", i, err)
		}
		raceSessions[i] = s
	}
	for i := 0; i < workers; i++ {
		go func(idx int) {
			<-start
			_, err := raceSessions[idx].StartBatch()
			results <- err
		}(i)
	}
	close(start)
	for i := 0; i < workers; i++ {
		err := <-results
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ErrConcurrentSessionActive):
			activeErrs++
		default:
			t.Fatalf("unexpected concurrent StartBatch error: %v", err)
		}
	}
	for _, s := range raceSessions {
		s.Zeroize()
	}
	if wins != 1 || activeErrs != workers-1 {
		t.Fatalf("concurrent StartBatch wins=%d, ErrConcurrentSessionActive=%d (want 1, %d)", wins, activeErrs, workers-1)
	}
}

func assertClosedLoopAllThreeChecks(t *testing.T, label string, shares [3]*KeyShare) {
	t.Helper()

	skStd, err := CombineExportStandardPrivateKey(shares)
	if err != nil {
		t.Fatalf("%s CombineExportStandardPrivateKey: %v", label, err)
	}
	msg := []byte("three-way closed-loop verification: " + label)
	ctx := []byte("closed-loop-ctx")
	mu, err := fips204.ComputeMu(shares[0].TR, msg, ctx)
	if err != nil {
		t.Fatalf("%s ComputeMu: %v", label, err)
	}

	switch shares[0].Profile {
	case MLDSA44:
		var skCircl mldsa44.PrivateKey
		if err := skCircl.UnmarshalBinary(skStd); err != nil {
			t.Fatalf("%s circl mldsa44 PrivateKey.UnmarshalBinary: %v", label, err)
		}
		exportedPK := skCircl.Public().(*mldsa44.PublicKey)
		exportedPKBytes, err := exportedPK.MarshalBinary()
		if err != nil {
			t.Fatalf("%s exportedPK.MarshalBinary: %v", label, err)
		}
		if !bytes.Equal(exportedPKBytes, shares[0].PK) {
			t.Fatalf("%s Check 1 failed: exported SK public key != MPC PK", label)
		}
		var mpcPK mldsa44.PublicKey
		if err := mpcPK.UnmarshalBinary(shares[0].PK); err != nil {
			t.Fatalf("%s mpcPK.UnmarshalBinary: %v", label, err)
		}
		var circlSig [mldsa44.SignatureSize]byte
		if err := mldsa44.SignTo(&skCircl, msg, ctx, false, circlSig[:]); err != nil {
			t.Fatalf("%s Check 2 circl SignTo: %v", label, err)
		}
		if !mldsa44.Verify(&mpcPK, msg, ctx, circlSig[:]) {
			t.Fatalf("%s Check 2 failed: circl signature rejected by MPC PK", label)
		}
		if !fips204.MLDSA44().VerifyMu(shares[0].PK, mu, circlSig[:]) {
			t.Fatalf("%s Check 2 failed: circl signature rejected by VerifyMu", label)
		}
		var signSID [32]byte
		_, _ = rand.Read(signSID[:])
		mpcSig := runFullSignPure(t, shares, makeThreeGuards(), signSID, msg, ctx)
		if !mldsa44.Verify(exportedPK, msg, ctx, mpcSig) {
			t.Fatalf("%s Check 3 failed: 3-of-3 MPC signature rejected by exported sk.Public()", label)
		}
		if !fips204.MLDSA44().VerifyMu(exportedPKBytes, mu, mpcSig) {
			t.Fatalf("%s Check 3 failed: 3-of-3 MPC signature rejected by VerifyMu", label)
		}
	case MLDSA65Default, MLDSA65ExportCompat:
		var skCircl mldsa65.PrivateKey
		if err := skCircl.UnmarshalBinary(skStd); err != nil {
			t.Fatalf("%s circl mldsa65 PrivateKey.UnmarshalBinary: %v", label, err)
		}
		exportedPK := skCircl.Public().(*mldsa65.PublicKey)
		exportedPKBytes, err := exportedPK.MarshalBinary()
		if err != nil {
			t.Fatalf("%s exportedPK.MarshalBinary: %v", label, err)
		}
		if !bytes.Equal(exportedPKBytes, shares[0].PK) {
			t.Fatalf("%s Check 1 failed: exported SK public key != MPC PK", label)
		}
		var mpcPK mldsa65.PublicKey
		if err := mpcPK.UnmarshalBinary(shares[0].PK); err != nil {
			t.Fatalf("%s mpcPK.UnmarshalBinary: %v", label, err)
		}
		var circlSig [mldsa65.SignatureSize]byte
		if err := mldsa65.SignTo(&skCircl, msg, ctx, false, circlSig[:]); err != nil {
			t.Fatalf("%s Check 2 circl SignTo: %v", label, err)
		}
		if !mldsa65.Verify(&mpcPK, msg, ctx, circlSig[:]) {
			t.Fatalf("%s Check 2 failed: circl signature rejected by MPC PK", label)
		}
		if !fips204.MLDSA65().VerifyMu(shares[0].PK, mu, circlSig[:]) {
			t.Fatalf("%s Check 2 failed: circl signature rejected by VerifyMu", label)
		}
		var signSID [32]byte
		_, _ = rand.Read(signSID[:])
		mpcSig := runFullSignPure(t, shares, makeThreeGuards(), signSID, msg, ctx)
		if !mldsa65.Verify(exportedPK, msg, ctx, mpcSig) {
			t.Fatalf("%s Check 3 failed: 3-of-3 MPC signature rejected by exported sk.Public()", label)
		}
		if !fips204.MLDSA65().VerifyMu(exportedPKBytes, mu, mpcSig) {
			t.Fatalf("%s Check 3 failed: 3-of-3 MPC signature rejected by VerifyMu", label)
		}
	default:
		t.Fatalf("unsupported profile %d", shares[0].Profile)
	}
}

func TestThreeWayCirclClosedLoop_ExportCompatAndModeB(t *testing.T) {
	walletID := []byte("closed-loop-wallet")
	s1 := bytes.Repeat([]byte{0x41}, 32)
	s2 := bytes.Repeat([]byte{0x42}, 32)
	s3 := bytes.Repeat([]byte{0x43}, 32)

	// 1. MLDSA65ExportCompat dealerless 3-of-3 DKG root key.
	var sidRoot [32]byte
	sidRoot[0] = 0xB1
	expRoot := runFullDKG(t, MLDSA65ExportCompat, walletID, sidRoot, [3][]byte{s1, s2, s3})
	assertClosedLoopAllThreeChecks(t, "ExportCompat-Root", expRoot)

	// 2. MLDSA65ExportCompat hardened derived child key (chainPath = [44, 60, 0]).
	var sidChild [32]byte
	sidChild[0] = 0xB2
	expChild := runFullDerive(t, expRoot, []uint32{44, 60, 0}, sidChild)
	assertClosedLoopAllThreeChecks(t, "ExportCompat-Child", expChild)

	// 3. Mode B Trusted Dealer / SplitFromSeed imported key + byte-exact 4032B round-trip parity (MLDSA65Default).
	var dealerSeed [32]byte
	dealerSeed[0] = 0xB3
	dealerSeed[31] = 0x7E
	_, skOrigCircl := mldsa65.NewKeyFromSeed(&dealerSeed)
	skOrigBytes, err := skOrigCircl.MarshalBinary()
	if err != nil {
		t.Fatalf("skOrigCircl.MarshalBinary: %v", err)
	}
	modeBShares, err := SplitFromSeed(MLDSA65Default, dealerSeed, walletID)
	if err != nil {
		t.Fatalf("SplitFromSeed(MLDSA65Default): %v", err)
	}
	skExported, err := CombineExportStandardPrivateKey(modeBShares)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey(ModeB65): %v", err)
	}
	if !bytes.Equal(skExported, skOrigBytes) {
		t.Fatalf("ModeB65 round-trip SK != original 4032B SK")
	}
	assertClosedLoopAllThreeChecks(t, "ModeB65-Import", modeBShares)

	// 3b. Mode B Trusted Dealer / SplitFromSeed imported key + byte-exact 2560B round-trip parity (MLDSA44).
	_, skOrig44 := mldsa44.NewKeyFromSeed(&dealerSeed)
	skOrig44Bytes, err := skOrig44.MarshalBinary()
	if err != nil {
		t.Fatalf("skOrig44.MarshalBinary: %v", err)
	}
	modeB44Shares, err := SplitFromSeed(MLDSA44, dealerSeed, walletID)
	if err != nil {
		t.Fatalf("SplitFromSeed(MLDSA44): %v", err)
	}
	sk44Exported, err := CombineExportStandardPrivateKey(modeB44Shares)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey(ModeB44): %v", err)
	}
	if !bytes.Equal(sk44Exported, skOrig44Bytes) {
		t.Fatalf("ModeB44 round-trip SK != original 2560B SK")
	}
	assertClosedLoopAllThreeChecks(t, "ModeB44-Import", modeB44Shares)

	// 4. MLDSA65Default & MLDSA44 DKG exceed standard Eta (ErrExceedsStandardEta),
	//    while 3-of-3 MPC signatures on those exact keys still verify via unmodified circl.
	var sidDef [32]byte
	sidDef[0] = 0xB4
	defShares := runFullDKG(t, MLDSA65Default, walletID, sidDef, [3][]byte{s1, s2, s3})
	_, _, s1Agg, s2Agg, _, err := combineAndVerifyShares(defShares)
	if err != nil {
		t.Fatalf("combineAndVerifyShares(Default): %v", err)
	}
	if ring.InfNormIntVec(s1Agg) <= int64(fips204.MLDSA65().Eta) && ring.InfNormIntVec(s2Agg) <= int64(fips204.MLDSA65().Eta) {
		t.Fatalf("expected MLDSA65Default aggregated secret to exceed Eta=4")
	}
	if _, err := CombineExportStandardPrivateKey(defShares); !errors.Is(err, ErrExceedsStandardEta) {
		t.Fatalf("CombineExportStandardPrivateKey(Default) err = %v, want ErrExceedsStandardEta", err)
	}
	var pkDef mldsa65.PublicKey
	_ = pkDef.UnmarshalBinary(defShares[0].PK)
	var defSignSID [32]byte
	defSignSID[0] = 0xB5
	defSig := runFullSignPure(t, defShares, makeThreeGuards(), defSignSID, []byte("default-msg"), []byte("default-ctx"))
	if !mldsa65.Verify(&pkDef, []byte("default-msg"), []byte("default-ctx"), defSig) {
		t.Fatalf("Default 3-of-3 signature failed circl Verify")
	}

	sidDef[0] = 0xB6
	m44Shares := runFullDKG(t, MLDSA44, walletID, sidDef, [3][]byte{s1, s2, s3})
	_, _, s1Agg44, s2Agg44, _, err := combineAndVerifyShares(m44Shares)
	if err != nil {
		t.Fatalf("combineAndVerifyShares(MLDSA44): %v", err)
	}
	if ring.InfNormIntVec(s1Agg44) <= int64(fips204.MLDSA44().Eta) && ring.InfNormIntVec(s2Agg44) <= int64(fips204.MLDSA44().Eta) {
		t.Fatalf("expected MLDSA44 DKG aggregated secret to exceed Eta=2")
	}
	if _, err := CombineExportStandardPrivateKey(m44Shares); !errors.Is(err, ErrExceedsStandardEta) {
		t.Fatalf("CombineExportStandardPrivateKey(MLDSA44) err = %v, want ErrExceedsStandardEta", err)
	}
	var pk44 mldsa44.PublicKey
	_ = pk44.UnmarshalBinary(m44Shares[0].PK)
	defSignSID[0] = 0xB7
	m44Sig := runFullSignPure(t, m44Shares, makeThreeGuards(), defSignSID, []byte("m44-msg"), []byte("m44-ctx"))
	if !mldsa44.Verify(&pk44, []byte("m44-msg"), []byte("m44-ctx"), m44Sig) {
		t.Fatalf("MLDSA44 DKG 3-of-3 signature failed circl mldsa44.Verify")
	}
}

func centeredPearsonForTest(a, b ring.IntVec) float64 {
	d2 := float64(len(a) * ring.N)
	var sumA, sumB float64
	for c := range a {
		for u := 0; u < ring.N; u++ {
			sumA += float64(a[c][u])
			sumB += float64(b[c][u])
		}
	}
	meanA := sumA / d2
	meanB := sumB / d2
	var cov, varA, varB float64
	for c := range a {
		for u := 0; u < ring.N; u++ {
			da := float64(a[c][u]) - meanA
			db := float64(b[c][u]) - meanB
			cov += da * db
			varA += da * da
			varB += db * db
		}
	}
	denom := math.Sqrt(varA) * math.Sqrt(varB)
	if denom == 0 {
		return 0
	}
	return cov / denom
}

func TestSign44P201_ConstantBiasTelemetryAndMaxCapCosineOverflow(t *testing.T) {
	// 1. 44-P2-01 mandatory constant-bias regression fixture on ML-DSA-44:
	//    Party 2 and Party 3 set y1 = 0, y2 = 8094 * 1 (||y2||_2 = 259,008, ||z2||_2 <= 259,588 < 260,000),
	//    valid algebraic commitments. Per-party checks pass (no IdentifiableAbort), centered Pearson < 0.3,
	//    and upgraded uncentered cosine "z2_corr" telemetry fires (> 0.99)!
	walletID := []byte("44-p2-01-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0xE1
	s1 := bytes.Repeat([]byte{0x71}, 32)
	s2 := bytes.Repeat([]byte{0x72}, 32)
	s3 := bytes.Repeat([]byte{0x73}, 32)
	shares := runFullDKG(t, MLDSA44, walletID, dkgSID, [3][]byte{s1, s2, s3})

	sc44 := fips204.MLDSA44()
	biasY2 := ring.NewIntVec(sc44.K)
	for b := 0; b < sc44.K; b++ {
		for u := 0; u < ring.N; u++ {
			biasY2[b][u] = 8094
		}
	}

	_, _, err, p1Sess, peerZ2 := runSingleBatchWithCustomPartyMasks(t, shares, []byte("44-p2-01-constant-bias"), map[int]struct {
		y1 ring.IntVec
		y2 ring.IntVec
	}{
		0: {},
		1: {y2: biasY2},
		2: {y2: biasY2},
	})
	if err != nil {
		t.Fatalf("44-P2-01 constant-bias attack triggered unexpected error (expected compliant telemetry only): %v", err)
	}
	pearson := centeredPearsonForTest(peerZ2[0], peerZ2[1])
	if pearson >= 0.3 {
		t.Fatalf("expected centered Pearson < 0.3 on shared constant bias, got %v", pearson)
	}
	events := p1Sess.SuspectEvents()
	foundZ2Corr := false
	for _, ev := range events {
		if ev.Batch == 0 && ev.Slot == 0 && ev.Reason == "z2_corr" && ev.Z2Corr > 0.99 {
			foundZ2Corr = true
			break
		}
	}
	if !foundZ2Corr {
		t.Fatalf("expected SuspectEvidence{Reason: z2_corr, Z2Corr > 0.99}, got %+v (centered Pearson was %.4f)", events, pearson)
	}

	// 2. OP7-P2-2 max-cap overflow test on uncenteredCosineZ2:
	//    Saturate vectors near Z2InfCap / Z2L2Cap (normA2 * normB2 ~ 1e20..1e22 >> math.MaxInt64)
	//    across both k=4 (ML-DSA-44) and k=6 (ML-DSA-65), plus zero and opposite-sign boundary cases.
	for _, tc := range []struct {
		name  string
		k     int
		coeff int32
	}{
		{"MLDSA44_InfCap82500", 4, 82500},      // sumSq = 1024 * 82500^2 ~ 6.97e12; normSq^2 ~ 4.86e25 >> 2^63-1
		{"MLDSA65_InfCap110000", 6, 110000},    // sumSq = 1536 * 110000^2 ~ 1.86e13; normSq^2 ~ 3.45e26 >> 2^63-1
		{"MLDSA44_L2CapConstant8125", 4, 8125}, // ||z2||_2 = 260,000 exact Z2L2Cap
	} {
		a := ring.NewIntVec(tc.k)
		b := ring.NewIntVec(tc.k)
		negB := ring.NewIntVec(tc.k)
		for i := 0; i < tc.k; i++ {
			for u := 0; u < ring.N; u++ {
				a[i][u] = tc.coeff
				b[i][u] = tc.coeff
				negB[i][u] = -tc.coeff
			}
		}
		same := uncenteredCosineZ2(a, b)
		if math.IsNaN(same) || math.IsInf(same, 0) || math.Abs(same-1.0) > 1e-12 {
			t.Fatalf("%s uncenteredCosineZ2(a, a) = %v, want 1.0 (finite)", tc.name, same)
		}
		opp := uncenteredCosineZ2(a, negB)
		if math.IsNaN(opp) || math.IsInf(opp, 0) || math.Abs(opp+1.0) > 1e-12 {
			t.Fatalf("%s uncenteredCosineZ2(a, -a) = %v, want -1.0 (finite)", tc.name, opp)
		}
		zeroVec := ring.NewIntVec(tc.k)
		if z := uncenteredCosineZ2(a, zeroVec); z != 0 {
			t.Fatalf("%s uncenteredCosineZ2(a, 0) = %v, want 0", tc.name, z)
		}
	}
}
