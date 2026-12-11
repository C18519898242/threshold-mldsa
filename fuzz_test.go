package mldsa

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type fuzzProfileFixture struct {
	profile Profile

	rootBytes     []byte
	childBytes    []byte
	extRootBytes  []byte
	extChildBytes []byte

	rootShares [3]*KeyShare

	dkgP1 [3]RoundMessage
	dkgP2 [3]RoundMessage
	dkgP3 [3]RoundMessage
	dkgP4 [3]RoundMessage

	dkgStep1 *dkgSession
	dkgStep2 *dkgSession
	dkgStep3 *dkgSession
	dkgStep4 *dkgSession

	deriveP1 [3]RoundMessage
	deriveP2 [3]RoundMessage

	deriveStep1 *deriveSession
	deriveStep2 *deriveSession

	signR1 [3]RoundMessage
	signR2 [3]RoundMessage
	signR3 [3]RoundMessage

	signStepR1 *signSession
	signStepR2 *signSession
	signStepR3 *signSession

	expectedSig []byte
}

type fuzzBundle struct {
	byProfile      map[Profile]*fuzzProfileFixture
	exportBytes    []byte
	extExportBytes []byte
}

var (
	fuzzBundleOnce sync.Once
	cachedFuzz     *fuzzBundle
)

func getFuzzBundle() *fuzzBundle {
	fuzzBundleOnce.Do(func() {
		cachedFuzz = buildFuzzFixtures()
	})
	return cachedFuzz
}

func fuzzDeterministicBytes(dst []byte, domain string, prof Profile, party PartyID, extra uint32) {
	var hdr [6]byte
	hdr[0] = byte(prof)
	hdr[1] = byte(party)
	binary.BigEndian.PutUint32(hdr[2:6], extra)
	shake256Fixed(dst, []byte(domain), hdr[:])
}

func fuzzDeterministicUniformOpenZeroOne(xof *sha3.SHAKE) float64 {
	var b [8]byte
	for {
		_, _ = xof.Read(b[:])
		v := binary.LittleEndian.Uint64(b[:]) >> 11
		if v != 0 {
			return float64(v) / float64(uint64(1)<<53)
		}
	}
}

func fuzzDeterministicDrop2Mask(xof *sha3.SHAKE, k, l int, nu, rPrime uint32) slotMask {
	dim := (l + k) * ring.N
	totalG := dim + 2
	g := make([]float64, totalG)
	defer clear(g)
	var normSq float64

	for i := 0; i < totalG; i += 2 {
		u1 := fuzzDeterministicUniformOpenZeroOne(xof)
		u2 := fuzzDeterministicUniformOpenZeroOne(xof)
		mag := math.Sqrt(-2.0 * math.Log(u1))
		theta := 2.0 * math.Pi * u2
		g0 := mag * math.Cos(theta)
		g1 := mag * math.Sin(theta)
		g[i] = g0
		g[i+1] = g1
		normSq += g0*g0 + g1*g1
	}

	sm := slotMask{
		y1:     make(ring.IntVec, l),
		y2:     make(ring.IntVec, k),
		delta1: make([][ring.N]float64, l),
		delta2: make([][ring.N]float64, k),
	}

	invNorm := 1.0 / math.Sqrt(normSq)
	scale1 := float64(nu) * float64(rPrime) * invNorm
	scale2 := float64(rPrime) * invNorm

	idx := 0
	for a := 0; a < l; a++ {
		for u := 0; u < ring.N; u++ {
			yTilde := g[idx] * scale1
			yInt := int32(math.Floor(yTilde + 0.5))
			sm.y1[a][u] = yInt
			sm.delta1[a][u] = yTilde - float64(yInt)
			idx++
		}
	}
	for b := 0; b < k; b++ {
		for u := 0; u < ring.N; u++ {
			yTilde := g[idx] * scale2
			yInt := int32(math.Floor(yTilde + 0.5))
			sm.y2[b][u] = yInt
			sm.delta2[b][u] = yTilde - float64(yInt)
			idx++
		}
	}
	return sm
}

func startDeterministicSignBatchForFuzz(s *signSession, prof Profile) RoundMessage {
	if s.step != batchIdle {
		panic("startDeterministicSignBatchForFuzz called out of order")
	}
	if !s.leaseHeld {
		if err := s.guard.AcquireKeyLease(s.share.KeyContext, s.pathBytesOrRoot(), s.sessionID); err != nil {
			panic(err)
		}
		s.leaseHeld = true
	}

	sc := s.params.scheme
	slotsCount := int(s.params.ParallelSlots)
	payload := make([]byte, 4+slotsCount*64)
	binary.BigEndian.PutUint32(payload[0:4], s.batch)

	xof := sha3.NewSHAKE256()
	var hdr [6]byte
	hdr[0] = byte(prof)
	hdr[1] = byte(s.share.PartyID)
	binary.BigEndian.PutUint32(hdr[2:6], s.batch)
	_, _ = xof.Write([]byte("fuzz-sign-batch"))
	_, _ = xof.Write(hdr[:])

	selfIdx := int(s.share.PartyID) - 1
	for m := 0; m < slotsCount; m++ {
		sm := fuzzDeterministicDrop2Mask(xof, sc.K, sc.L, s.params.Nu, s.params.RPrime)
		_, _ = xof.Read(sm.salt[:])
		sm.w = computePublicT(s.matA, sm.y1, sm.y2)
		s.slots[m] = sm
		s.peerW[m][selfIdx] = sm.w

		packedW := sc.PackModQ(sm.w)
		com := s.comWForSlot(s.batch, uint32(m), s.share.PartyID, sm.salt[:], packedW)
		s.comW[m][selfIdx] = com
		copy(payload[4+m*64:4+(m+1)*64], com[:])
	}

	s.step = batchR1Committed
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.share.PartyID,
		Phase:     signRound1CommitW,
		Payload:   payload,
	}
}

func runDeterministicDKGForFuzz(
	prof Profile,
	walletID []byte,
	dkgSID [32]byte,
	seeds [3][]byte,
) (
	shares [3]*KeyShare,
	p1, p2, p3, p4 [3]RoundMessage,
	step1, step2, step3, step4 *dkgSession,
) {
	var dkgSess [3]*dkgSession
	for i := 0; i < 3; i++ {
		s, err := NewDKGSession(prof, walletID, dkgSID, PartyID(i+1), seeds[i])
		if err != nil {
			panic(err)
		}
		ds := s.(*dkgSession)
		fuzzDeterministicBytes(ds.rhoShare[:], "fuzz-dkg-rho", prof, ds.partyID, 0)
		fuzzDeterministicBytes(ds.ccShare[:], "fuzz-dkg-cc", prof, ds.partyID, 0)
		fuzzDeterministicBytes(ds.saltSeed[:], "fuzz-dkg-salt-seed", prof, ds.partyID, 0)
		com := ds.comSeed(ds.partyID, ds.saltSeed[:], ds.rhoShare[:], ds.ccShare[:])
		ds.comSeeds[i] = com
		ds.step = 1
		pl := make([]byte, 64)
		copy(pl, com[:])
		p1[i] = RoundMessage{
			SessionID: ds.sessionID,
			From:      ds.partyID,
			Phase:     dkgPhase1CommitSeeds,
			Payload:   pl,
		}
		dkgSess[i] = ds
	}
	step1 = cloneDKGSessionForFuzz(dkgSess[0])

	for i := 0; i < 3; i++ {
		m, err := dkgSess[i].Phase2RevealSeeds([2]RoundMessage{p1[(i+1)%3], p1[(i+2)%3]})
		if err != nil {
			panic(err)
		}
		p2[i] = m
	}
	step2 = cloneDKGSessionForFuzz(dkgSess[0])

	for i := 0; i < 3; i++ {
		if _, err := dkgSess[i].Phase3CommitT([2]RoundMessage{p2[(i+1)%3], p2[(i+2)%3]}); err != nil {
			panic(err)
		}
		fuzzDeterministicBytes(dkgSess[i].saltT[:], "fuzz-dkg-salt-t", prof, dkgSess[i].partyID, 0)
		packedT := dkgSess[i].params.scheme.PackModQ(dkgSess[i].myT)
		com := dkgSess[i].comTForParty(dkgSess[i].partyID, dkgSess[i].saltT[:], packedT)
		dkgSess[i].comT[i] = com
		pl := make([]byte, 64)
		copy(pl, com[:])
		p3[i] = RoundMessage{
			SessionID: dkgSess[i].sessionID,
			From:      dkgSess[i].partyID,
			Phase:     dkgPhase3CommitT,
			Payload:   pl,
		}
	}
	step3 = cloneDKGSessionForFuzz(dkgSess[0])

	for i := 0; i < 3; i++ {
		m, err := dkgSess[i].Phase4RevealT([2]RoundMessage{p3[(i+1)%3], p3[(i+2)%3]})
		if err != nil {
			panic(err)
		}
		p4[i] = m
	}
	step4 = cloneDKGSessionForFuzz(dkgSess[0])

	for i := 0; i < 3; i++ {
		ks, err := dkgSess[i].Finalize([2]RoundMessage{p4[(i+1)%3], p4[(i+2)%3]})
		if err != nil {
			panic(err)
		}
		shares[i] = ks
	}
	return shares, p1, p2, p3, p4, step1, step2, step3, step4
}

func buildFuzzFixtures() *fuzzBundle {
	bundle := &fuzzBundle{
		byProfile: make(map[Profile]*fuzzProfileFixture),
	}

	walletID := []byte("fuzz-fixture-wallet")
	var dkgSID, deriveSID, signSID [32]byte
	dkgSID[0] = 0xD0
	deriveSID[0] = 0xD1
	signSID[0] = 0xD2
	seeds := [3][]byte{
		bytes.Repeat([]byte{0x11}, 32),
		bytes.Repeat([]byte{0x22}, 32),
		bytes.Repeat([]byte{0x33}, 32),
	}
	derivePath := []uint32{44, 501, 0}

	for _, prof := range []Profile{MLDSA44, MLDSA65Default} {
		fix := &fuzzProfileFixture{profile: prof}

		fix.rootShares, fix.dkgP1, fix.dkgP2, fix.dkgP3, fix.dkgP4,
			fix.dkgStep1, fix.dkgStep2, fix.dkgStep3, fix.dkgStep4 =
			runDeterministicDKGForFuzz(prof, walletID, dkgSID, seeds)

		var err error
		fix.rootBytes, err = fix.rootShares[0].MarshalBinary()
		if err != nil {
			panic(err)
		}
		extRoot, err := CombineExportExtendedKey(fix.rootShares)
		if err != nil {
			panic(err)
		}
		fix.extRootBytes, err = extRoot.MarshalBinary()
		extRoot.Zeroize()
		if err != nil {
			panic(err)
		}

		var derSess [3]*deriveSession
		for i := 0; i < 3; i++ {
			ds, err := NewDeriveSession(fix.rootShares[i], derivePath, deriveSID)
			if err != nil {
				panic(err)
			}
			d := ds.(*deriveSession)
			fuzzDeterministicBytes(d.saltT[:], "fuzz-derive-salt-t", prof, d.root.PartyID, 0)
			packedT := d.params.scheme.PackModQ(d.myT)
			com := d.comTForParty(d.root.PartyID, d.saltT[:], packedT)
			d.comT[i] = com
			d.step = 1
			pl := make([]byte, 64)
			copy(pl, com[:])
			fix.deriveP1[i] = RoundMessage{
				SessionID: d.sessionID,
				From:      d.root.PartyID,
				Phase:     derivePhase1CommitT,
				Payload:   pl,
			}
			derSess[i] = d
		}
		fix.deriveStep1 = cloneDeriveSessionForFuzz(derSess[0])

		for i := 0; i < 3; i++ {
			m, err := derSess[i].Phase2RevealT([2]RoundMessage{fix.deriveP1[(i+1)%3], fix.deriveP1[(i+2)%3]})
			if err != nil {
				panic(err)
			}
			fix.deriveP2[i] = m
		}
		fix.deriveStep2 = cloneDeriveSessionForFuzz(derSess[0])

		var childShares [3]*KeyShare
		for i := 0; i < 3; i++ {
			ks, err := derSess[i].Finalize([2]RoundMessage{fix.deriveP2[(i+1)%3], fix.deriveP2[(i+2)%3]})
			if err != nil {
				panic(err)
			}
			childShares[i] = ks
		}
		fix.childBytes, err = childShares[0].MarshalBinary()
		if err != nil {
			panic(err)
		}
		extChild, err := CombineExportExtendedKey(childShares)
		if err != nil {
			panic(err)
		}
		fix.extChildBytes, err = extChild.MarshalBinary()
		extChild.Zeroize()
		if err != nil {
			panic(err)
		}
		for i := 0; i < 3; i++ {
			childShares[i].Zeroize()
		}

		msg := []byte("fuzz-sign-message")
		ctx := []byte("fuzz-ctx")
		var signSess [3]*signSession
		for i := 0; i < 3; i++ {
			ss, err := NewPureSignSession(fix.rootShares[i], signSID, msg, ctx, NewInMemoryGuard())
			if err != nil {
				panic(err)
			}
			signSess[i] = ss.(*signSession)
		}

		params := signSess[0].params
		var foundSig []byte
		for batch := uint32(0); batch < params.MaxBatches; batch++ {
			var r1, r2, r3 [3]RoundMessage
			for i := 0; i < 3; i++ {
				r1[i] = startDeterministicSignBatchForFuzz(signSess[i], prof)
			}
			snapR1 := cloneSignSessionForFuzz(signSess[0], NewInMemoryGuard())

			for i := 0; i < 3; i++ {
				m, err := signSess[i].AdvanceRound2([2]RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
				if err != nil {
					panic(err)
				}
				r2[i] = m
			}
			snapR2 := cloneSignSessionForFuzz(signSess[0], NewInMemoryGuard())

			for i := 0; i < 3; i++ {
				m, err := signSess[i].AdvanceRound3([2]RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
				if err != nil {
					panic(err)
				}
				r3[i] = m
			}
			snapR3 := cloneSignSessionForFuzz(signSess[0], NewInMemoryGuard())

			var sigs [3][]byte
			var retries [3]bool
			for i := 0; i < 3; i++ {
				sig, retry, err := signSess[i].Finalize([2]RoundMessage{r3[(i+1)%3], r3[(i+2)%3]})
				if err != nil {
					panic(err)
				}
				sigs[i] = sig
				retries[i] = retry
			}
			if !retries[0] {
				if !bytes.Equal(sigs[0], sigs[1]) || !bytes.Equal(sigs[1], sigs[2]) {
					panic("deterministic fuzz sign parties disagreed on signature")
				}
				fix.signR1 = r1
				fix.signR2 = r2
				fix.signR3 = r3
				fix.signStepR1 = snapR1
				fix.signStepR2 = snapR2
				fix.signStepR3 = snapR3
				foundSig = sigs[0]
				break
			}
		}
		if len(foundSig) == 0 || !signSess[0].selfVerify(foundSig) {
			panic("deterministic fuzz sign failed to produce a valid signature")
		}
		fix.expectedSig = foundSig
		for i := 0; i < 3; i++ {
			signSess[i].Zeroize()
		}

		bundle.byProfile[prof] = fix
	}

	var expSID [32]byte
	expSID[0] = 0xD3
	expShares, _, _, _, _, _, _, _, _ := runDeterministicDKGForFuzz(MLDSA65ExportCompat, walletID, expSID, seeds)
	var err error
	bundle.exportBytes, err = expShares[0].MarshalBinary()
	if err != nil {
		panic(err)
	}
	extExp, err := CombineExportExtendedKey(expShares)
	if err != nil {
		panic(err)
	}
	bundle.extExportBytes, err = extExp.MarshalBinary()
	extExp.Zeroize()
	if err != nil {
		panic(err)
	}
	for i := 0; i < 3; i++ {
		expShares[i].Zeroize()
	}

	return bundle
}

func cloneDKGSessionForFuzz(tpl *dkgSession) *dkgSession {
	cp := *tpl
	cp.walletID = append([]byte(nil), tpl.walletID...)
	cp.walletPrefixed = append([]byte(nil), tpl.walletPrefixed...)
	cp.s1Share = ring.CloneIntVec(tpl.s1Share)
	cp.s2Share = ring.CloneIntVec(tpl.s2Share)
	cp.myT = ring.CloneVec(tpl.myT)
	return &cp
}

func cloneDeriveSessionForFuzz(tpl *deriveSession) *deriveSession {
	cp := *tpl
	cp.path = append([]uint32(nil), tpl.path...)
	cp.pathBytes = append([]byte(nil), tpl.pathBytes...)
	cp.s1Share = ring.CloneIntVec(tpl.s1Share)
	cp.s2Share = ring.CloneIntVec(tpl.s2Share)
	cp.myT = ring.CloneVec(tpl.myT)
	return &cp
}

func cloneSignSessionForFuzz(tpl *signSession, g SessionGuard) *signSession {
	cp := &signSession{
		share:       tpl.share,
		params:      tpl.params,
		guard:       g,
		matA:        tpl.matA,
		circlPK44:   tpl.circlPK44,
		circlPK65:   tpl.circlPK65,
		sessionID:   tpl.sessionID,
		msgMode:     tpl.msgMode,
		msg:         tpl.msg,
		ctx:         tpl.ctx,
		mu:          tpl.mu,
		signCtx:     tpl.signCtx,
		batch:       tpl.batch,
		step:        tpl.step,
		done:        tpl.done,
		exhausted:   tpl.exhausted,
		leaseHeld:   tpl.leaseHeld,
		echoComHash: tpl.echoComHash,
	}
	cp.slots = make([]slotMask, len(tpl.slots))
	for i := range tpl.slots {
		sm := tpl.slots[i]
		sm.y1 = ring.CloneIntVec(sm.y1)
		sm.y2 = ring.CloneIntVec(sm.y2)
		if sm.delta1 != nil {
			d1 := make([][ring.N]float64, len(sm.delta1))
			copy(d1, sm.delta1)
			sm.delta1 = d1
		}
		if sm.delta2 != nil {
			d2 := make([][ring.N]float64, len(sm.delta2))
			copy(d2, sm.delta2)
			sm.delta2 = d2
		}
		sm.w = ring.CloneVec(sm.w)
		cp.slots[i] = sm
	}
	cp.comW = make([][3][64]byte, len(tpl.comW))
	copy(cp.comW, tpl.comW)
	cp.wAgg = make([]ring.Vec, len(tpl.wAgg))
	for i := range tpl.wAgg {
		cp.wAgg[i] = ring.CloneVec(tpl.wAgg[i])
	}
	cp.w0 = make([]ring.IntVec, len(tpl.w0))
	for i := range tpl.w0 {
		cp.w0[i] = ring.CloneIntVec(tpl.w0[i])
	}
	cp.w1 = make([]ring.Vec, len(tpl.w1))
	for i := range tpl.w1 {
		cp.w1[i] = ring.CloneVec(tpl.w1[i])
	}
	cp.cTilde = make([][]byte, len(tpl.cTilde))
	for i := range tpl.cTilde {
		if tpl.cTilde[i] != nil {
			cp.cTilde[i] = append([]byte(nil), tpl.cTilde[i]...)
		}
	}
	cp.cBall = append([]ring.IntPoly(nil), tpl.cBall...)
	cp.peerW = make([][3]ring.Vec, len(tpl.peerW))
	for i := range tpl.peerW {
		for p := 0; p < 3; p++ {
			cp.peerW[i][p] = ring.CloneVec(tpl.peerW[i][p])
		}
	}
	cp.myAccepted = append([]bool(nil), tpl.myAccepted...)
	cp.myZ1 = make([]ring.IntVec, len(tpl.myZ1))
	for i := range tpl.myZ1 {
		cp.myZ1[i] = ring.CloneIntVec(tpl.myZ1[i])
	}
	cp.myZ2 = make([]ring.IntVec, len(tpl.myZ2))
	for i := range tpl.myZ2 {
		cp.myZ2[i] = ring.CloneIntVec(tpl.myZ2[i])
	}
	cp.suspects = append([]SuspectEvidence(nil), tpl.suspects...)

	pathBytes := cp.pathBytesOrRoot()
	if cp.leaseHeld {
		if err := g.AcquireKeyLease(cp.share.KeyContext, pathBytes, cp.sessionID); err != nil {
			panic(err)
		}
	}
	if cp.step == batchR3Consumed {
		if err := g.ReserveSession(cp.share.KeyContext, pathBytes, cp.sessionID, cp.params.MaxQSign); err != nil {
			panic(err)
		}
		if err := g.ConsumeBatch(cp.share.KeyContext, pathBytes, cp.sessionID, cp.batch); err != nil {
			panic(err)
		}
	}
	return cp
}

type dkgSecretRefs struct {
	s1 ring.IntVec
	s2 ring.IntVec
}

func captureDKGSecretRefs(s *dkgSession) dkgSecretRefs {
	return dkgSecretRefs{
		s1: s.s1Share,
		s2: s.s2Share,
	}
}

type deriveSecretRefs struct {
	s1 ring.IntVec
	s2 ring.IntVec
}

func captureDeriveSecretRefs(d *deriveSession) deriveSecretRefs {
	return deriveSecretRefs{
		s1: d.s1Share,
		s2: d.s2Share,
	}
}

type signSecretRefs struct {
	y1     []ring.IntVec
	y2     []ring.IntVec
	delta1 [][][ring.N]float64
	delta2 [][][ring.N]float64
	myZ1   []ring.IntVec
	myZ2   []ring.IntVec
}

func captureSignSecretRefs(s *signSession) signSecretRefs {
	n := len(s.slots)
	refs := signSecretRefs{
		y1:     make([]ring.IntVec, n),
		y2:     make([]ring.IntVec, n),
		delta1: make([][][ring.N]float64, n),
		delta2: make([][][ring.N]float64, n),
		myZ1:   make([]ring.IntVec, n),
		myZ2:   make([]ring.IntVec, n),
	}
	for m := 0; m < n; m++ {
		refs.y1[m] = s.slots[m].y1
		refs.y2[m] = s.slots[m].y2
		refs.delta1[m] = s.slots[m].delta1
		refs.delta2[m] = s.slots[m].delta2
		refs.myZ1[m] = s.myZ1[m]
		refs.myZ2[m] = s.myZ2[m]
	}
	return refs
}

func assertDKGSecretsZeroed(t testing.TB, s *dkgSession, step uint8, refs dkgSecretRefs) {
	t.Helper()
	if s.hasRootSeed || s.rootSeed != ([32]byte{}) || s.rhoShare != ([32]byte{}) ||
		s.ccShare != ([32]byte{}) || s.saltSeed != ([32]byte{}) ||
		s.prfKey != ([32]byte{}) || s.saltT != ([32]byte{}) {
		t.Fatalf("dkgSession secrets not zeroed after abort")
	}
	sc := s.params.scheme
	if step >= 2 && (len(refs.s1) != sc.L || len(refs.s2) != sc.K) {
		t.Fatalf("unexpected DKG secret ref dims (%d,%d), want (%d,%d)", len(refs.s1), len(refs.s2), sc.L, sc.K)
	}
	assertIntVecZero(t, "refs.s1", refs.s1)
	assertIntVecZero(t, "refs.s2", refs.s2)
	assertIntVecZero(t, "dkgSession.s1Share", s.s1Share)
	assertIntVecZero(t, "dkgSession.s2Share", s.s2Share)
}

func assertDeriveSecretsZeroed(t testing.TB, d *deriveSession, refs deriveSecretRefs) {
	t.Helper()
	if d.prfKey != ([32]byte{}) || d.saltT != ([32]byte{}) {
		t.Fatalf("deriveSession secrets not zeroed after abort")
	}
	sc := d.params.scheme
	if len(refs.s1) != sc.L || len(refs.s2) != sc.K {
		t.Fatalf("unexpected Derive secret ref dims (%d,%d), want (%d,%d)", len(refs.s1), len(refs.s2), sc.L, sc.K)
	}
	assertIntVecZero(t, "refs.s1", refs.s1)
	assertIntVecZero(t, "refs.s2", refs.s2)
	assertIntVecZero(t, "deriveSession.s1Share", d.s1Share)
	assertIntVecZero(t, "deriveSession.s2Share", d.s2Share)
}

func assertFloatVecZero(t testing.TB, name string, v [][ring.N]float64) {
	t.Helper()
	for a := range v {
		for u := 0; u < ring.N; u++ {
			if v[a][u] != 0 {
				t.Fatalf("%s[%d][%d] not zeroed", name, a, u)
			}
		}
	}
}

func assertSignSecretsZeroed(t testing.TB, s *signSession, refs signSecretRefs) {
	t.Helper()
	wantSlots := int(s.params.ParallelSlots)
	if len(refs.y1) != wantSlots {
		t.Fatalf("unexpected captured sign secret slot count %d, want %d", len(refs.y1), wantSlots)
	}
	for m := range refs.y1 {
		assertIntVecZero(t, "refs.y1", refs.y1[m])
		assertIntVecZero(t, "refs.y2", refs.y2[m])
		assertFloatVecZero(t, "refs.delta1", refs.delta1[m])
		assertFloatVecZero(t, "refs.delta2", refs.delta2[m])
		assertIntVecZero(t, "refs.myZ1", refs.myZ1[m])
		assertIntVecZero(t, "refs.myZ2", refs.myZ2[m])
	}
	for m := range s.slots {
		assertIntVecZero(t, "slot.y1", s.slots[m].y1)
		assertIntVecZero(t, "slot.y2", s.slots[m].y2)
		assertFloatVecZero(t, "slot.delta1", s.slots[m].delta1)
		assertFloatVecZero(t, "slot.delta2", s.slots[m].delta2)
	}
	for m := range s.myZ1 {
		assertIntVecZero(t, "myZ1", s.myZ1[m])
	}
	for m := range s.myZ2 {
		assertIntVecZero(t, "myZ2", s.myZ2[m])
	}
	for m := range s.myAccepted {
		if s.myAccepted[m] {
			t.Fatalf("myAccepted[%d] not cleared", m)
		}
	}
}

func assertIntVecZero(t testing.TB, name string, v ring.IntVec) {
	t.Helper()
	for i := range v {
		for u := 0; u < ring.N; u++ {
			if v[i][u] != 0 {
				t.Fatalf("%s[%d][%d] = %d, want 0", name, i, u, v[i][u])
			}
		}
	}
}

// TestFuzzFixtures_CrossProcessDeterminismAndHonestPaths builds fixtures twice independently
// in-process and compares bytes, then replays post-Round-1 phases from deterministic first-round
// snapshots (native -fuzz smoke runs exercise separate worker processes).
// Round 1 production entrypoints (Phase1CommitSeeds, Phase1CommitT, StartBatch, sampleDrop2Mask)
// are covered by the full-protocol unit tests in dkg_derive_test.go and sign_test.go.
func TestFuzzFixtures_CrossProcessDeterminismAndHonestPaths(t *testing.T) {
	b1 := buildFuzzFixtures()
	b2 := buildFuzzFixtures()
	if !bytes.Equal(b1.exportBytes, b2.exportBytes) || !bytes.Equal(b1.extExportBytes, b2.extExportBytes) {
		t.Fatalf("ExportCompat fuzz fixtures are non-deterministic")
	}

	for _, prof := range []Profile{MLDSA44, MLDSA65Default} {
		f1 := b1.byProfile[prof]
		f2 := b2.byProfile[prof]
		if !bytes.Equal(f1.rootBytes, f2.rootBytes) ||
			!bytes.Equal(f1.childBytes, f2.childBytes) ||
			!bytes.Equal(f1.extRootBytes, f2.extRootBytes) ||
			!bytes.Equal(f1.extChildBytes, f2.extChildBytes) ||
			!bytes.Equal(f1.expectedSig, f2.expectedSig) {
			t.Fatalf("profile=%d serialized fuzz fixtures are non-deterministic", prof)
		}
		for i := 0; i < 3; i++ {
			if !bytes.Equal(f1.dkgP1[i].Payload, f2.dkgP1[i].Payload) ||
				!bytes.Equal(f1.dkgP2[i].Payload, f2.dkgP2[i].Payload) ||
				!bytes.Equal(f1.dkgP3[i].Payload, f2.dkgP3[i].Payload) ||
				!bytes.Equal(f1.dkgP4[i].Payload, f2.dkgP4[i].Payload) ||
				!bytes.Equal(f1.deriveP1[i].Payload, f2.deriveP1[i].Payload) ||
				!bytes.Equal(f1.deriveP2[i].Payload, f2.deriveP2[i].Payload) ||
				!bytes.Equal(f1.signR1[i].Payload, f2.signR1[i].Payload) ||
				!bytes.Equal(f1.signR2[i].Payload, f2.signR2[i].Payload) ||
				!bytes.Equal(f1.signR3[i].Payload, f2.signR3[i].Payload) {
				t.Fatalf("profile=%d wire fixture[%d] is non-deterministic", prof, i)
			}
		}

		// Replay post-Round-1 honest DKG phases from deterministic snapshots.
		s1 := cloneDKGSessionForFuzz(f2.dkgStep1)
		if _, err := s1.Phase2RevealSeeds([2]RoundMessage{f1.dkgP1[1], f1.dkgP1[2]}); err != nil {
			t.Fatalf("profile=%d honest DKG Phase2 failed: %v", prof, err)
		}
		s2 := cloneDKGSessionForFuzz(f2.dkgStep2)
		if _, err := s2.Phase3CommitT([2]RoundMessage{f1.dkgP2[1], f1.dkgP2[2]}); err != nil {
			t.Fatalf("profile=%d honest DKG Phase3 failed: %v", prof, err)
		}
		s3 := cloneDKGSessionForFuzz(f2.dkgStep3)
		if _, err := s3.Phase4RevealT([2]RoundMessage{f1.dkgP3[1], f1.dkgP3[2]}); err != nil {
			t.Fatalf("profile=%d honest DKG Phase4 failed: %v", prof, err)
		}
		s4 := cloneDKGSessionForFuzz(f2.dkgStep4)
		s4Refs := captureDKGSecretRefs(s4)
		ksDKG, err := s4.Finalize([2]RoundMessage{f1.dkgP4[1], f1.dkgP4[2]})
		if err != nil {
			t.Fatalf("profile=%d honest DKG Finalize failed: %v", prof, err)
		}
		assertDKGSecretsZeroed(t, s4, 3, s4Refs)
		ksDKG.Zeroize()

		// Replay post-Round-1 honest Derive phases from deterministic snapshots.
		d1 := cloneDeriveSessionForFuzz(f2.deriveStep1)
		if _, err := d1.Phase2RevealT([2]RoundMessage{f1.deriveP1[1], f1.deriveP1[2]}); err != nil {
			t.Fatalf("profile=%d honest Derive Phase2 failed: %v", prof, err)
		}
		d2 := cloneDeriveSessionForFuzz(f2.deriveStep2)
		d2Refs := captureDeriveSecretRefs(d2)
		ksDer, err := d2.Finalize([2]RoundMessage{f1.deriveP2[1], f1.deriveP2[2]})
		if err != nil {
			t.Fatalf("profile=%d honest Derive Finalize failed: %v", prof, err)
		}
		assertDeriveSecretsZeroed(t, d2, d2Refs)
		ksDer.Zeroize()

		// Replay post-Round-1 honest Sign rounds from deterministic snapshots and verify signature / retry.
		g1 := NewInMemoryGuard()
		sr1 := cloneSignSessionForFuzz(f2.signStepR1, g1)
		if _, err := sr1.AdvanceRound2([2]RoundMessage{f1.signR1[1], f1.signR1[2]}); err != nil {
			t.Fatalf("profile=%d honest Sign AdvanceRound2 failed: %v", prof, err)
		}
		sr1.Zeroize()

		g2 := NewInMemoryGuard()
		sr2 := cloneSignSessionForFuzz(f2.signStepR2, g2)
		if _, err := sr2.AdvanceRound3([2]RoundMessage{f1.signR2[1], f1.signR2[2]}); err != nil {
			t.Fatalf("profile=%d honest Sign AdvanceRound3 failed: %v", prof, err)
		}
		sr2.Zeroize()

		g3 := NewInMemoryGuard()
		sr3 := cloneSignSessionForFuzz(f2.signStepR3, g3)
		sr3Refs := captureSignSecretRefs(sr3)
		sig, retry, err := sr3.Finalize([2]RoundMessage{f1.signR3[1], f1.signR3[2]})
		if err != nil || retry || len(sig) == 0 {
			t.Fatalf("profile=%d honest Sign Finalize got sigLen=%d retry=%v err=%v", prof, len(sig), retry, err)
		}
		if !bytes.Equal(sig, f1.expectedSig) || !sr3.params.scheme.VerifyMu(sr3.share.PK, sr3.mu, sig) {
			t.Fatalf("profile=%d honest Sign Finalize produced invalid/non-deterministic signature", prof)
		}
		if prof == MLDSA44 {
			var pk mldsa44.PublicKey
			_ = pk.UnmarshalBinary(sr3.share.PK)
			if !mldsa44.Verify(&pk, sr3.msg, sr3.ctx, sig) {
				t.Fatalf("MLDSA44 honest Sign Finalize failed circl Verify")
			}
		} else {
			var pk mldsa65.PublicKey
			_ = pk.UnmarshalBinary(sr3.share.PK)
			if !mldsa65.Verify(&pk, sr3.msg, sr3.ctx, sig) {
				t.Fatalf("MLDSA65 honest Sign Finalize failed circl Verify")
			}
		}
		if !sr3.done || sr3.leaseHeld {
			t.Fatalf("profile=%d honest Sign Finalize did not close/release lease", prof)
		}
		assertSignSecretsZeroed(t, sr3, sr3Refs)

		// Explicitly assert all-rejected Round 3 payload triggers retry=true (never premature exhaustion).
		if f1.signStepR3.batch+1 >= f1.signStepR3.params.MaxBatches {
			t.Fatalf("profile=%d signStepR3 batch=%d unexpectedly at MaxBatches=%d", prof, f1.signStepR3.batch, f1.signStepR3.params.MaxBatches)
		}
		gAllRej := NewInMemoryGuard()
		srAllRej := cloneSignSessionForFuzz(f2.signStepR3, gAllRej)
		srAllRejRefs := captureSignSecretRefs(srAllRej)
		allRejPayload := appendUint32BE(nil, f1.signStepR3.batch)
		allRejPayload = append(allRejPayload, make([]byte, int(f1.signStepR3.params.ParallelSlots))...)
		allRejPeer := f1.signR3[1]
		allRejPeer.Payload = allRejPayload
		rejSig, rejRetry, rejErr := srAllRej.Finalize([2]RoundMessage{allRejPeer, f1.signR3[2]})
		if rejErr != nil || !rejRetry || rejSig != nil {
			t.Fatalf("profile=%d all-rejected Round 3 Finalize got sigNil=%v retry=%v err=%v, want retry=true, err=nil",
				prof, rejSig == nil, rejRetry, rejErr)
		}
		if srAllRej.done || !srAllRej.leaseHeld || srAllRej.step != batchIdle || srAllRej.batch != f1.signStepR3.batch+1 {
			t.Fatalf("profile=%d all-rejected Round 3 Finalize state: done=%v lease=%v step=%d batch=%d",
				prof, srAllRej.done, srAllRej.leaseHeld, srAllRej.step, srAllRej.batch)
		}
		assertSignSecretsZeroed(t, srAllRej, srAllRejRefs)
		srAllRej.Zeroize()

		// Verify retryable outer-header ErrInvalidMessage leaves sessions open (non-aborted) until Zeroize.
		sRetry := cloneDKGSessionForFuzz(f1.dkgStep1)
		badPhase := f1.dkgP1[1]
		badPhase.Phase = 0xff
		if _, err := sRetry.Phase2RevealSeeds([2]RoundMessage{badPhase, f1.dkgP1[2]}); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("expected ErrInvalidMessage on bad DKG phase, got %v", err)
		}
		if sRetry.aborted {
			t.Fatalf("retryable ErrInvalidMessage unexpectedly aborted dkgSession")
		}
		sRetry.Zeroize()

		dRetry := cloneDeriveSessionForFuzz(f1.deriveStep1)
		badDerPhase := f1.deriveP1[1]
		badDerPhase.Phase = 0xff
		if _, err := dRetry.Phase2RevealT([2]RoundMessage{badDerPhase, f1.deriveP1[2]}); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("expected ErrInvalidMessage on bad Derive phase, got %v", err)
		}
		if dRetry.aborted {
			t.Fatalf("retryable ErrInvalidMessage unexpectedly aborted deriveSession")
		}
		dRetry.Zeroize()

		gRetry := NewInMemoryGuard()
		signRetry := cloneSignSessionForFuzz(f1.signStepR1, gRetry)
		badSignPhase := f1.signR1[1]
		badSignPhase.Phase = 0xff
		if _, err := signRetry.AdvanceRound2([2]RoundMessage{badSignPhase, f1.signR1[2]}); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("expected ErrInvalidMessage on bad Sign phase, got %v", err)
		}
		if signRetry.done || !signRetry.leaseHeld {
			t.Fatalf("retryable ErrInvalidMessage unexpectedly closed/released signSession")
		}
		signRetry.Zeroize()
		var otherSID [32]byte
		otherSID[0] = 0xEE
		if err := gRetry.AcquireKeyLease(signRetry.share.KeyContext, signRetry.pathBytesOrRoot(), otherSID); err != nil {
			t.Fatalf("Zeroize after retryable error did not release lease: %v", err)
		}
	}
}

func FuzzUnmarshalKeyShare(f *testing.F) {
	bundle := getFuzzBundle()
	f44 := bundle.byProfile[MLDSA44]
	f65 := bundle.byProfile[MLDSA65Default]

	f.Add([]byte(nil))
	f.Add([]byte("MLDSAKS1"))
	f.Add(f44.rootBytes)
	f.Add(f44.childBytes)
	f.Add(f65.rootBytes)
	f.Add(bundle.exportBytes)
	if len(f44.rootBytes) > 20 {
		badVer := append([]byte(nil), f44.rootBytes...)
		badVer[8] = 2
		f.Add(badVer)

		modeB := append([]byte(nil), f65.rootBytes...)
		modeB[10] = byte(KeyOriginModeBImport)
		binary.BigEndian.PutUint32(modeB[13:17], 0)
		f.Add(modeB)

		f.Add(f44.rootBytes[:len(f44.rootBytes)-1])
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		ks, err := UnmarshalKeyShare(data)
		if err != nil {
			if ks != nil {
				t.Fatalf("UnmarshalKeyShare returned non-nil KeyShare on error: %v", err)
			}
			return
		}
		defer ks.Zeroize()

		if !modeBEnabled && ks.Origin() == KeyOriginModeBImport {
			t.Fatalf("UnmarshalKeyShare accepted KeyOriginModeBImport in default build")
		}
		reencoded, mErr := ks.MarshalBinary()
		if mErr != nil {
			t.Fatalf("MarshalBinary on unmarshaled KeyShare failed: %v", mErr)
		}
		if !bytes.Equal(reencoded, data) {
			t.Fatalf("KeyShare round-trip mismatch: got %d bytes, input %d bytes", len(reencoded), len(data))
		}
		ks2, uErr := UnmarshalKeyShare(reencoded)
		if uErr != nil {
			t.Fatalf("re-unmarshal of canonical MarshalBinary failed: %v", uErr)
		}
		defer ks2.Zeroize()

		if ks2.Profile != ks.Profile || ks2.Origin() != ks.Origin() || ks2.HasRootSeed() != ks.HasRootSeed() ||
			ks2.KeyContext != ks.KeyContext || !bytes.Equal(ks2.PK, ks.PK) || ks2.TR != ks.TR {
			t.Fatalf("re-unmarshaled KeyShare metadata diverged")
		}
	})
}

func FuzzUnmarshalExtendedRecoveryKey(f *testing.F) {
	bundle := getFuzzBundle()
	f44 := bundle.byProfile[MLDSA44]
	f65 := bundle.byProfile[MLDSA65Default]

	f.Add([]byte(nil))
	f.Add([]byte("MLDSAXK1"))
	f.Add(f44.extRootBytes)
	f.Add(f44.extChildBytes)
	f.Add(f65.extRootBytes)
	f.Add(bundle.extExportBytes)
	if len(f44.extRootBytes) > 10 {
		f.Add(f44.extRootBytes[:len(f44.extRootBytes)-1])
		f.Add(append(append([]byte(nil), f44.extRootBytes...), 0))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		ext, err := UnmarshalExtendedRecoveryKey(data)
		if err != nil {
			if ext != nil {
				t.Fatalf("UnmarshalExtendedRecoveryKey returned non-nil on error: %v", err)
			}
			return
		}
		defer ext.Zeroize()

		reencoded, mErr := ext.MarshalBinary()
		if mErr != nil {
			t.Fatalf("ExtendedRecoveryKey.MarshalBinary failed on valid key: %v", mErr)
		}
		if !bytes.Equal(reencoded, data) {
			t.Fatalf("ExtendedRecoveryKey round-trip mismatch: got %d bytes, input %d bytes", len(reencoded), len(data))
		}

		origS1 := ext.S1
		origS2 := ext.S2
		if len(origS1) == 0 || len(origS2) == 0 {
			t.Fatalf("ExtendedRecoveryKey missing S1/S2 backing slices")
		}
		ext.Zeroize()
		if ext.K != ([32]byte{}) {
			t.Fatalf("ExtendedRecoveryKey.Zeroize did not clear K")
		}
		assertIntVecZero(t, "origS1", origS1)
		assertIntVecZero(t, "origS2", origS2)
	})
}

func FuzzDecodeRound3Payload(f *testing.F) {
	bundle := getFuzzBundle()
	f44 := bundle.byProfile[MLDSA44]
	f65 := bundle.byProfile[MLDSA65Default]

	f.Add(uint8(0), f44.signStepR3.batch, f44.signR3[1].Payload)
	f.Add(uint8(1), f65.signStepR3.batch, f65.signR3[1].Payload)

	p44, _ := GetParams(MLDSA44)
	allRejected := make([]byte, 4+int(p44.ParallelSlots))
	f.Add(uint8(0), uint32(0), allRejected)
	f.Add(uint8(0), uint32(0), []byte{0, 0, 0, 0, 2})
	f.Add(uint8(1), uint32(1), []byte{0, 0})

	f.Fuzz(func(t *testing.T, profileSel uint8, expectedBatch uint32, payload []byte) {
		prof := MLDSA44
		if profileSel&1 == 1 {
			prof = MLDSA65Default
		}
		params, err := GetParams(prof)
		if err != nil {
			t.Fatalf("GetParams: %v", err)
		}
		sc := params.scheme
		slotsCount := int(params.ParallelSlots)

		slots, dErr := decodeRound3Payload(Party2, expectedBatch, slotsCount, sc.K, sc.L, payload)
		if dErr != nil {
			var abortErr *IdentifiableAbortError
			if !errors.As(dErr, &abortErr) || abortErr.Party != Party2 {
				t.Fatalf("decodeRound3Payload error = %v, want IdentifiableAbortError(Party2)", dErr)
			}
			return
		}
		if len(slots) != slotsCount {
			t.Fatalf("decoded slot count = %d, want %d", len(slots), slotsCount)
		}

		reencoded := make([]byte, 0, len(payload))
		reencoded = appendUint32BE(reencoded, expectedBatch)
		for m, sl := range slots {
			if sl.accepted {
				if len(sl.z1) != sc.L || len(sl.z2) != sc.K {
					t.Fatalf("accepted slot %d dims=(%d,%d), want (%d,%d)", m, len(sl.z1), len(sl.z2), sc.L, sc.K)
				}
				reencoded = append(reencoded, 1)
				reencoded = appendIntVecLE(reencoded, sl.z1)
				reencoded = appendIntVecLE(reencoded, sl.z2)
			} else {
				if sl.z1 != nil || sl.z2 != nil {
					t.Fatalf("rejected slot %d retained non-nil z vectors", m)
				}
				reencoded = append(reencoded, 0)
			}
		}
		if !bytes.Equal(reencoded, payload) {
			t.Fatalf("Round 3 canonical re-encoding mismatch")
		}
	})
}

func FuzzDKGAndDeriveStateMachine(f *testing.F) {
	bundle := getFuzzBundle()
	f44 := bundle.byProfile[MLDSA44]
	f65 := bundle.byProfile[MLDSA65Default]

	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), f44.dkgP1[1].Payload)
	f.Add(uint8(0), uint8(0), uint8(1), uint8(0), f44.dkgP2[1].Payload)
	f.Add(uint8(0), uint8(0), uint8(2), uint8(0), f44.dkgP3[1].Payload)
	f.Add(uint8(0), uint8(0), uint8(3), uint8(0), f44.dkgP4[1].Payload)
	f.Add(uint8(1), uint8(0), uint8(0), uint8(1), f65.dkgP1[2].Payload)
	f.Add(uint8(1), uint8(0), uint8(1), uint8(0), f65.dkgP2[1].Payload)
	f.Add(uint8(1), uint8(0), uint8(2), uint8(1), f65.dkgP3[2].Payload)
	f.Add(uint8(1), uint8(0), uint8(3), uint8(0), f65.dkgP4[1].Payload)
	f.Add(uint8(0), uint8(1), uint8(0), uint8(0), f44.deriveP1[1].Payload)
	f.Add(uint8(0), uint8(1), uint8(1), uint8(0), f44.deriveP2[1].Payload)
	f.Add(uint8(1), uint8(1), uint8(0), uint8(1), f65.deriveP1[2].Payload)
	f.Add(uint8(1), uint8(1), uint8(1), uint8(1), f65.deriveP2[2].Payload)
	f.Add(uint8(0), uint8(0), uint8(3), uint8(0), []byte{0x01, 0x02})

	f.Fuzz(func(t *testing.T, profileSel, mode, stepSel, badIdx uint8, payload []byte) {
		fix := f44
		if profileSel&1 == 1 {
			fix = f65
		}
		peerIdx := int(badIdx%2) + 1 // Party2 (1) or Party3 (2)
		mutatedPeer := PartyID(peerIdx + 1)

		if mode&1 == 0 {
			// Mode A DKG state transitions from deterministic snapshots.
			step := stepSel % 4
			var s *dkgSession
			var peers [2]RoundMessage
			switch step {
			case 0:
				s = cloneDKGSessionForFuzz(fix.dkgStep1)
				refs := captureDKGSecretRefs(s)
				peers = [2]RoundMessage{fix.dkgP1[1], fix.dkgP1[2]}
				peers[peerIdx-1].Payload = payload
				_, err := s.Phase2RevealSeeds(peers)
				checkDKGFuzzPostState(t, s, step, refs, mutatedPeer, nil, err, func() error {
					_, e := s.Phase2RevealSeeds([2]RoundMessage{fix.dkgP1[1], fix.dkgP1[2]})
					return e
				})
			case 1:
				s = cloneDKGSessionForFuzz(fix.dkgStep2)
				refs := captureDKGSecretRefs(s)
				peers = [2]RoundMessage{fix.dkgP2[1], fix.dkgP2[2]}
				peers[peerIdx-1].Payload = payload
				_, err := s.Phase3CommitT(peers)
				checkDKGFuzzPostState(t, s, step, refs, mutatedPeer, nil, err, func() error {
					_, e := s.Phase3CommitT([2]RoundMessage{fix.dkgP2[1], fix.dkgP2[2]})
					return e
				})
			case 2:
				s = cloneDKGSessionForFuzz(fix.dkgStep3)
				refs := captureDKGSecretRefs(s)
				peers = [2]RoundMessage{fix.dkgP3[1], fix.dkgP3[2]}
				peers[peerIdx-1].Payload = payload
				_, err := s.Phase4RevealT(peers)
				checkDKGFuzzPostState(t, s, step, refs, mutatedPeer, nil, err, func() error {
					_, e := s.Phase4RevealT([2]RoundMessage{fix.dkgP3[1], fix.dkgP3[2]})
					return e
				})
			default:
				s = cloneDKGSessionForFuzz(fix.dkgStep4)
				refs := captureDKGSecretRefs(s)
				peers = [2]RoundMessage{fix.dkgP4[1], fix.dkgP4[2]}
				peers[peerIdx-1].Payload = payload
				ks, err := s.Finalize(peers)
				checkDKGFuzzPostState(t, s, step, refs, mutatedPeer, ks, err, func() error {
					_, e := s.Finalize([2]RoundMessage{fix.dkgP4[1], fix.dkgP4[2]})
					return e
				})
			}
			return
		}

		// Hardened path derivation state transitions from deterministic snapshots.
		if stepSel&1 == 0 {
			d := cloneDeriveSessionForFuzz(fix.deriveStep1)
			refs := captureDeriveSecretRefs(d)
			peers := [2]RoundMessage{fix.deriveP1[1], fix.deriveP1[2]}
			peers[peerIdx-1].Payload = payload
			_, err := d.Phase2RevealT(peers)
			checkDeriveFuzzPostState(t, d, false, refs, mutatedPeer, nil, err, func() error {
				_, e := d.Phase2RevealT([2]RoundMessage{fix.deriveP1[1], fix.deriveP1[2]})
				return e
			})
		} else {
			d := cloneDeriveSessionForFuzz(fix.deriveStep2)
			refs := captureDeriveSecretRefs(d)
			peers := [2]RoundMessage{fix.deriveP2[1], fix.deriveP2[2]}
			peers[peerIdx-1].Payload = payload
			ks, err := d.Finalize(peers)
			checkDeriveFuzzPostState(t, d, true, refs, mutatedPeer, ks, err, func() error {
				_, e := d.Finalize([2]RoundMessage{fix.deriveP2[1], fix.deriveP2[2]})
				return e
			})
		}
	})
}

func checkDKGFuzzPostState(t *testing.T, s *dkgSession, step uint8, refs dkgSecretRefs, mutatedPeer PartyID, ks *KeyShare, err error, retryCall func() error) {
	t.Helper()
	if err == nil {
		if step == 3 {
			if ks == nil {
				t.Fatalf("DKG Finalize returned nil KeyShare on nil error")
			}
			defer ks.Zeroize()
			if !s.aborted {
				t.Fatalf("DKG Finalize did not zeroize/close session")
			}
			assertDKGSecretsZeroed(t, s, step, refs)
			raw, mErr := ks.MarshalBinary()
			if mErr != nil {
				t.Fatalf("DKG Finalize KeyShare.MarshalBinary: %v", mErr)
			}
			reloaded, uErr := UnmarshalKeyShare(raw)
			if uErr != nil {
				t.Fatalf("DKG Finalize UnmarshalKeyShare: %v", uErr)
			}
			reloaded.Zeroize()
			if !errors.Is(retryCall(), ErrSessionTerminated) {
				t.Fatalf("expected ErrSessionTerminated after DKG Finalize")
			}
		}
		return
	}
	if ks != nil {
		t.Fatalf("DKG returned non-nil KeyShare on error: %v", err)
	}
	var abortErr *IdentifiableAbortError
	switch step {
	case 0, 2:
		if !errors.As(err, &abortErr) || abortErr.Party != mutatedPeer {
			t.Fatalf("unexpected DKG error at step %d: got %v, want IdentifiableAbortError(Party=%d)", step, err, mutatedPeer)
		}
	default:
		if !(errors.As(err, &abortErr) && abortErr.Party == mutatedPeer) && !errors.Is(err, ErrEquivocationDetected) {
			t.Fatalf("unexpected DKG error at step %d: got %v, want IdentifiableAbortError(Party=%d) or ErrEquivocationDetected", step, err, mutatedPeer)
		}
	}
	if !s.aborted {
		t.Fatalf("dkgSession not marked aborted on error %v", err)
	}
	assertDKGSecretsZeroed(t, s, step, refs)
	if got := retryCall(); !errors.Is(got, ErrSessionTerminated) {
		t.Fatalf("follow-up after DKG abort returned %v, want ErrSessionTerminated", got)
	}
}

func checkDeriveFuzzPostState(t *testing.T, d *deriveSession, isFinalize bool, refs deriveSecretRefs, mutatedPeer PartyID, ks *KeyShare, err error, retryCall func() error) {
	t.Helper()
	if err == nil {
		if isFinalize {
			if ks == nil {
				t.Fatalf("Derive Finalize returned nil KeyShare on nil error")
			}
			defer ks.Zeroize()
			if !d.aborted {
				t.Fatalf("Derive Finalize did not zeroize/close session")
			}
			assertDeriveSecretsZeroed(t, d, refs)
			raw, mErr := ks.MarshalBinary()
			if mErr != nil {
				t.Fatalf("Derive Finalize KeyShare.MarshalBinary: %v", mErr)
			}
			reloaded, uErr := UnmarshalKeyShare(raw)
			if uErr != nil {
				t.Fatalf("Derive Finalize UnmarshalKeyShare: %v", uErr)
			}
			reloaded.Zeroize()
			if !errors.Is(retryCall(), ErrSessionTerminated) {
				t.Fatalf("expected ErrSessionTerminated after Derive Finalize")
			}
		}
		return
	}
	if ks != nil {
		t.Fatalf("Derive returned non-nil KeyShare on error: %v", err)
	}
	var abortErr *IdentifiableAbortError
	if !isFinalize {
		if !errors.As(err, &abortErr) || abortErr.Party != mutatedPeer {
			t.Fatalf("unexpected Derive Phase2 error: got %v, want IdentifiableAbortError(Party=%d)", err, mutatedPeer)
		}
	} else {
		if !(errors.As(err, &abortErr) && abortErr.Party == mutatedPeer) && !errors.Is(err, ErrEquivocationDetected) {
			t.Fatalf("unexpected Derive Finalize error: got %v, want IdentifiableAbortError(Party=%d) or ErrEquivocationDetected", err, mutatedPeer)
		}
	}
	if !d.aborted {
		t.Fatalf("deriveSession not marked aborted on error %v", err)
	}
	assertDeriveSecretsZeroed(t, d, refs)
	if got := retryCall(); !errors.Is(got, ErrSessionTerminated) {
		t.Fatalf("follow-up after Derive abort returned %v, want ErrSessionTerminated", got)
	}
}

func FuzzSignStateMachine(f *testing.F) {
	bundle := getFuzzBundle()
	f44 := bundle.byProfile[MLDSA44]
	f65 := bundle.byProfile[MLDSA65Default]

	f.Add(uint8(0), uint8(0), uint8(0), f44.signR1[1].Payload)
	f.Add(uint8(0), uint8(1), uint8(0), f44.signR2[1].Payload)
	f.Add(uint8(0), uint8(2), uint8(0), f44.signR3[1].Payload)
	f.Add(uint8(1), uint8(0), uint8(1), f65.signR1[2].Payload)
	f.Add(uint8(1), uint8(1), uint8(1), f65.signR2[2].Payload)
	f.Add(uint8(1), uint8(2), uint8(1), f65.signR3[2].Payload)

	allRejected44 := appendUint32BE(nil, f44.signStepR3.batch)
	allRejected44 = append(allRejected44, make([]byte, int(f44.signStepR3.params.ParallelSlots))...)
	f.Add(uint8(0), uint8(2), uint8(0), allRejected44)

	allRejected65 := appendUint32BE(nil, f65.signStepR3.batch)
	allRejected65 = append(allRejected65, make([]byte, int(f65.signStepR3.params.ParallelSlots))...)
	f.Add(uint8(1), uint8(2), uint8(1), allRejected65)

	f.Add(uint8(0), uint8(2), uint8(0), []byte{0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, profileSel, roundSel, mutateIdx uint8, payload []byte) {
		fix := f44
		if profileSel&1 == 1 {
			fix = f65
		}
		peerIdx := int(mutateIdx%2) + 1 // Party2 (1) or Party3 (2)
		mutatedPeer := PartyID(peerIdx + 1)
		g := NewInMemoryGuard()

		var otherSID [32]byte
		otherSID[0] = 0xFE

		switch roundSel % 3 {
		case 0:
			s := cloneSignSessionForFuzz(fix.signStepR1, g)
			defer s.Zeroize()
			refs := captureSignSecretRefs(s)
			peers := [2]RoundMessage{fix.signR1[1], fix.signR1[2]}
			peers[peerIdx-1].Payload = payload

			_, err := s.AdvanceRound2(peers)
			if err == nil {
				if s.step != batchR2Opened || s.done || !s.leaseHeld {
					t.Fatalf("unexpected AdvanceRound2 success state: step=%d done=%v lease=%v", s.step, s.done, s.leaseHeld)
				}
				return
			}
			var abortErr *IdentifiableAbortError
			if !errors.As(err, &abortErr) || abortErr.Party != mutatedPeer {
				t.Fatalf("unexpected AdvanceRound2 error: got %v, want IdentifiableAbortError(Party=%d)", err, mutatedPeer)
			}
			if !s.done || s.leaseHeld {
				t.Fatalf("AdvanceRound2 abort did not close/release lease: done=%v lease=%v", s.done, s.leaseHeld)
			}
			assertSignSecretsZeroed(t, s, refs)
			if lErr := g.AcquireKeyLease(s.share.KeyContext, s.pathBytesOrRoot(), otherSID); lErr != nil {
				t.Fatalf("lease remained locked after AdvanceRound2 abort: %v", lErr)
			}
			if _, rErr := s.AdvanceRound2(peers); !errors.Is(rErr, ErrSessionTerminated) {
				t.Fatalf("follow-up after AdvanceRound2 abort = %v, want ErrSessionTerminated", rErr)
			}

		case 1:
			s := cloneSignSessionForFuzz(fix.signStepR2, g)
			defer s.Zeroize()
			refs := captureSignSecretRefs(s)
			peers := [2]RoundMessage{fix.signR2[1], fix.signR2[2]}
			peers[peerIdx-1].Payload = payload

			_, err := s.AdvanceRound3(peers)
			if err == nil {
				if s.step != batchR3Consumed || s.done || !s.leaseHeld {
					t.Fatalf("unexpected AdvanceRound3 success state: step=%d done=%v lease=%v", s.step, s.done, s.leaseHeld)
				}
				return
			}
			var abortErr *IdentifiableAbortError
			if !(errors.As(err, &abortErr) && abortErr.Party == mutatedPeer) && !errors.Is(err, ErrEquivocationDetected) {
				t.Fatalf("unexpected AdvanceRound3 error: got %v, want IdentifiableAbortError(Party=%d) or ErrEquivocationDetected", err, mutatedPeer)
			}
			if !s.done || s.leaseHeld {
				t.Fatalf("AdvanceRound3 abort did not close/release lease: done=%v lease=%v", s.done, s.leaseHeld)
			}
			assertSignSecretsZeroed(t, s, refs)
			if lErr := g.AcquireKeyLease(s.share.KeyContext, s.pathBytesOrRoot(), otherSID); lErr != nil {
				t.Fatalf("lease remained locked after AdvanceRound3 abort: %v", lErr)
			}
			if _, rErr := s.AdvanceRound3(peers); !errors.Is(rErr, ErrSessionTerminated) {
				t.Fatalf("follow-up after AdvanceRound3 abort = %v, want ErrSessionTerminated", rErr)
			}

		default:
			s := cloneSignSessionForFuzz(fix.signStepR3, g)
			defer s.Zeroize()
			refs := captureSignSecretRefs(s)
			peers := [2]RoundMessage{fix.signR3[1], fix.signR3[2]}
			peers[peerIdx-1].Payload = payload

			isLastBatch := fix.signStepR3.batch+1 >= fix.signStepR3.params.MaxBatches
			sig, retry, err := s.Finalize(peers)
			if err != nil {
				if sig != nil || retry {
					t.Fatalf("Finalize returned non-empty sig/retry on error: err=%v retry=%v", err, retry)
				}
				var abortErr *IdentifiableAbortError
				isExhausted := errors.Is(err, ErrMaxBatchesExhausted)
				if isExhausted && !isLastBatch {
					t.Fatalf("unexpected premature ErrMaxBatchesExhausted at batch=%d (MaxBatches=%d)",
						fix.signStepR3.batch, fix.signStepR3.params.MaxBatches)
				}
				if !(errors.As(err, &abortErr) && abortErr.Party == mutatedPeer) &&
					!errors.Is(err, ErrInternalSelfVerifyFailed) &&
					!isExhausted {
					t.Fatalf("unexpected Finalize error: got %v", err)
				}
				if !s.done || s.leaseHeld {
					t.Fatalf("Finalize abort did not close/release lease: done=%v lease=%v", s.done, s.leaseHeld)
				}
				assertSignSecretsZeroed(t, s, refs)
				if lErr := g.AcquireKeyLease(s.share.KeyContext, s.pathBytesOrRoot(), otherSID); lErr != nil {
					t.Fatalf("lease remained locked after Finalize abort: %v", lErr)
				}
				_, _, rErr := s.Finalize(peers)
				if isExhausted {
					if !errors.Is(rErr, ErrMaxBatchesExhausted) {
						t.Fatalf("follow-up after ErrMaxBatchesExhausted = %v, want ErrMaxBatchesExhausted", rErr)
					}
				} else if !errors.Is(rErr, ErrSessionTerminated) {
					t.Fatalf("follow-up after Finalize abort = %v, want ErrSessionTerminated", rErr)
				}
				return
			}

			if retry {
				if sig != nil || s.done || !s.leaseHeld || s.step != batchIdle || s.batch != fix.signStepR3.batch+1 {
					t.Fatalf("unexpected Finalize retry state: sigNil=%v done=%v lease=%v step=%d batch=%d",
						sig == nil, s.done, s.leaseHeld, s.step, s.batch)
				}
				assertSignSecretsZeroed(t, s, refs)
				return
			}

			if !s.done || s.leaseHeld {
				t.Fatalf("Finalize success did not close/release lease: done=%v lease=%v", s.done, s.leaseHeld)
			}
			assertSignSecretsZeroed(t, s, refs)
			if !s.params.scheme.VerifyMu(s.share.PK, s.mu, sig) {
				t.Fatalf("Finalize signature failed VerifyMu")
			}
			if fix.profile == MLDSA44 {
				var pk mldsa44.PublicKey
				_ = pk.UnmarshalBinary(s.share.PK)
				if !mldsa44.Verify(&pk, s.msg, s.ctx, sig) {
					t.Fatalf("Finalize signature failed circl mldsa44.Verify")
				}
			} else {
				var pk mldsa65.PublicKey
				_ = pk.UnmarshalBinary(s.share.PK)
				if !mldsa65.Verify(&pk, s.msg, s.ctx, sig) {
					t.Fatalf("Finalize signature failed circl mldsa65.Verify")
				}
			}
			if lErr := g.AcquireKeyLease(s.share.KeyContext, s.pathBytesOrRoot(), otherSID); lErr != nil {
				t.Fatalf("lease remained locked after Finalize success: %v", lErr)
			}
		}
	})
}
