package mldsa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func runFullDKG(t *testing.T, profile Profile, walletID []byte, sessionID [32]byte, seeds [3][]byte) [3]*KeyShare {
	t.Helper()
	var sess [3]DKGSession
	for i := 0; i < 3; i++ {
		s, err := NewDKGSession(profile, walletID, sessionID, PartyID(i+1), seeds[i])
		if err != nil {
			t.Fatalf("NewDKGSession(p=%d): %v", i+1, err)
		}
		sess[i] = s
	}

	var p1 [3]RoundMessage
	for i := 0; i < 3; i++ {
		msg, err := sess[i].Phase1CommitSeeds()
		if err != nil {
			t.Fatalf("Phase1(p=%d): %v", i+1, err)
		}
		p1[i] = msg
	}

	var p2 [3]RoundMessage
	for i := 0; i < 3; i++ {
		msg, err := sess[i].Phase2RevealSeeds([2]RoundMessage{p1[(i+1)%3], p1[(i+2)%3]})
		if err != nil {
			t.Fatalf("Phase2(p=%d): %v", i+1, err)
		}
		p2[i] = msg
	}

	var p3 [3]RoundMessage
	for i := 0; i < 3; i++ {
		msg, err := sess[i].Phase3CommitT([2]RoundMessage{p2[(i+1)%3], p2[(i+2)%3]})
		if err != nil {
			t.Fatalf("Phase3(p=%d): %v", i+1, err)
		}
		p3[i] = msg
	}

	var p4 [3]RoundMessage
	for i := 0; i < 3; i++ {
		msg, err := sess[i].Phase4RevealT([2]RoundMessage{p3[(i+1)%3], p3[(i+2)%3]})
		if err != nil {
			t.Fatalf("Phase4(p=%d): %v", i+1, err)
		}
		p4[i] = msg
	}

	var shares [3]*KeyShare
	for i := 0; i < 3; i++ {
		sh, err := sess[i].Finalize([2]RoundMessage{p4[(i+1)%3], p4[(i+2)%3]})
		if err != nil {
			t.Fatalf("Finalize(p=%d): %v", i+1, err)
		}
		shares[i] = sh
	}
	return shares
}

func runFullDerive(t *testing.T, roots [3]*KeyShare, path []uint32, sessionID [32]byte) [3]*KeyShare {
	t.Helper()
	var ds [3]DeriveSession
	for i := 0; i < 3; i++ {
		s, err := NewDeriveSession(roots[i], path, sessionID)
		if err != nil {
			t.Fatalf("NewDeriveSession(p=%d): %v", i+1, err)
		}
		ds[i] = s
	}

	var p1 [3]RoundMessage
	for i := 0; i < 3; i++ {
		msg, err := ds[i].Phase1CommitT()
		if err != nil {
			t.Fatalf("derive Phase1(p=%d): %v", i+1, err)
		}
		p1[i] = msg
	}

	var p2 [3]RoundMessage
	for i := 0; i < 3; i++ {
		msg, err := ds[i].Phase2RevealT([2]RoundMessage{p1[(i+1)%3], p1[(i+2)%3]})
		if err != nil {
			t.Fatalf("derive Phase2(p=%d): %v", i+1, err)
		}
		p2[i] = msg
	}

	var children [3]*KeyShare
	for i := 0; i < 3; i++ {
		sh, err := ds[i].Finalize([2]RoundMessage{p2[(i+1)%3], p2[(i+2)%3]})
		if err != nil {
			t.Fatalf("derive Finalize(p=%d): %v", i+1, err)
		}
		children[i] = sh
	}
	return children
}

func assertCirclStandardExportRoundTrip(t *testing.T, shares [3]*KeyShare) {
	t.Helper()
	skStd, err := CombineExportStandardPrivateKey(shares)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey: %v", err)
	}

	var skCircl mldsa65.PrivateKey
	if err := skCircl.UnmarshalBinary(skStd[:]); err != nil {
		t.Fatalf("circl PrivateKey.UnmarshalBinary: %v", err)
	}
	var pkCircl mldsa65.PublicKey
	if err := pkCircl.UnmarshalBinary(shares[0].PK[:]); err != nil {
		t.Fatalf("circl PublicKey.UnmarshalBinary: %v", err)
	}

	derivedPKBytes, err := skCircl.Public().(*mldsa65.PublicKey).MarshalBinary()
	if err != nil {
		t.Fatalf("skCircl.Public().MarshalBinary: %v", err)
	}
	if !bytes.Equal(derivedPKBytes, shares[0].PK[:]) {
		t.Fatalf("exported sk public key != threshold PK")
	}

	msg := []byte("two-way circl export loop verification")
	ctx := []byte("mldsa-ctx")
	var sig [mldsa65.SignatureSize]byte
	if err := mldsa65.SignTo(&skCircl, msg, ctx, false, sig[:]); err != nil {
		t.Fatalf("circl SignTo: %v", err)
	}
	if !mldsa65.Verify(&pkCircl, msg, ctx, sig[:]) {
		t.Fatalf("circl Verify failed on signature from exported key")
	}
	mu, err := fips204.ComputeMu(shares[0].TR, msg, ctx)
	if err != nil {
		t.Fatalf("fips204.ComputeMu: %v", err)
	}
	if !fips204.VerifyMu(shares[0].PK[:], mu, sig[:]) {
		t.Fatalf("fips204.VerifyMu failed on signature from exported key")
	}
}

func TestDKGModeA_DefaultAndExportCompat(t *testing.T) {
	walletID := []byte("wallet-instance-alpha-01")
	var sid [32]byte
	sid[0] = 0x11

	// 1. MLDSA65Default with mnemonic rootSeeds.
	s1 := bytes.Repeat([]byte{0x01}, 32)
	s2 := bytes.Repeat([]byte{0x02}, 32)
	s3 := bytes.Repeat([]byte{0x03}, 32)
	defShares := runFullDKG(t, MLDSA65Default, walletID, sid, [3][]byte{s1, s2, s3})

	for i := 1; i < 3; i++ {
		if defShares[i].KeyContext != defShares[0].KeyContext ||
			defShares[i].PK != defShares[0].PK ||
			defShares[i].TR != defShares[0].TR {
			t.Fatalf("Default DKG public context mismatch at party %d", i+1)
		}
	}

	// ExtendedRecoveryKey round-trip works for Default.
	ext, err := CombineExportExtendedKey(defShares)
	if err != nil {
		t.Fatalf("CombineExportExtendedKey: %v", err)
	}
	extBytes, err := ext.MarshalBinary()
	if err != nil {
		t.Fatalf("ExtendedRecoveryKey.MarshalBinary: %v", err)
	}
	ext2, err := UnmarshalExtendedRecoveryKey(extBytes)
	if err != nil {
		t.Fatalf("UnmarshalExtendedRecoveryKey: %v", err)
	}
	if ext2.KeyContext != ext.KeyContext || ext2.Rho != ext.Rho || ext2.K != ext.K || ext2.S1 != ext.S1 || ext2.S2 != ext.S2 || ext2.T0 != ext.T0 {
		t.Fatalf("ExtendedRecoveryKey round-trip mismatch")
	}

	// Verify ErrExceedsStandardEta if summed shares exceed [-4, 4] (guaranteed possible across Default keys; if lucky <=4, skip standard check).
	if _, stdErr := CombineExportStandardPrivateKey(defShares); stdErr != nil && !errors.Is(stdErr, ErrExceedsStandardEta) {
		t.Fatalf("unexpected CombineExportStandardPrivateKey error on Default: %v", stdErr)
	}

	// RecoverRootShare must reproduce Party 2's share bit-for-bit directly from persisted RootCtr.
	var seed2 [32]byte
	copy(seed2[:], s2)
	rec2, err := RecoverRootShare(
		MLDSA65Default,
		walletID,
		Party2,
		seed2,
		defShares[1].ShareCtr,
		defShares[1].Rho,
		defShares[1].ChainCode,
		defShares[1].PartyPublicT,
	)
	if err != nil {
		t.Fatalf("RecoverRootShare: %v", err)
	}
	if rec2.s1Share != defShares[1].s1Share || rec2.s2Share != defShares[1].s2Share || rec2.prfKeyShare != defShares[1].prfKeyShare || rec2.PK != defShares[1].PK {
		t.Fatalf("RecoverRootShare did not reproduce exact KeyShare")
	}

	// 2. Non-mnemonic Default DKG returns ErrMissingRootSeed on DeriveSession.
	sid[0] = 0x22
	nonMnem := runFullDKG(t, MLDSA65Default, walletID, sid, [3][]byte{nil, nil, nil})
	if nonMnem[0].HasRootSeed() {
		t.Fatalf("non-mnemonic DKG should not have rootSeed")
	}
	if _, err := NewDeriveSession(nonMnem[0], []uint32{1}, sid); !errors.Is(err, ErrMissingRootSeed) {
		t.Fatalf("non-mnemonic NewDeriveSession err = %v, want ErrMissingRootSeed", err)
	}

	// 3. MLDSA65ExportCompat: native 4032B export + two-way circl loop.
	sid[0] = 0x33
	expShares := runFullDKG(t, MLDSA65ExportCompat, walletID, sid, [3][]byte{s1, s2, s3})
	assertCirclStandardExportRoundTrip(t, expShares)
}

func TestDKGAdversarial_EquivocationAndCheating(t *testing.T) {
	walletID := []byte("wallet-adv-test")
	var sid [32]byte
	sid[0] = 0x77

	var sess [3]DKGSession
	for i := 0; i < 3; i++ {
		s, err := NewDKGSession(MLDSA65Default, walletID, sid, PartyID(i+1), nil)
		if err != nil {
			t.Fatalf("NewDKGSession: %v", err)
		}
		sess[i] = s
	}

	p1_1, _ := sess[0].Phase1CommitSeeds()
	p1_2, _ := sess[1].Phase1CommitSeeds()
	p1_3, _ := sess[2].Phase1CommitSeeds()

	// Equivocation in Phase 2 EchoSeedComHash: Party 3 sees modified commitment from Party 2.
	p1_2_equiv := p1_2
	p1_2_equiv.Payload = append([]byte(nil), p1_2.Payload...)
	p1_2_equiv.Payload[0] ^= 0xff

	_, _ = sess[0].Phase2RevealSeeds([2]RoundMessage{p1_2, p1_3})
	p2_2, _ := sess[1].Phase2RevealSeeds([2]RoundMessage{p1_1, p1_3})
	p2_3_equiv, _ := sess[2].Phase2RevealSeeds([2]RoundMessage{p1_1, p1_2_equiv})

	if _, err := sess[0].Phase3CommitT([2]RoundMessage{p2_2, p2_3_equiv}); !errors.Is(err, ErrEquivocationDetected) {
		t.Fatalf("expected ErrEquivocationDetected on EchoSeedComHash mismatch, got %v", err)
	}
	if _, err := sess[0].Phase4RevealT([2]RoundMessage{p2_2, p2_3_equiv}); !errors.Is(err, ErrSessionTerminated) {
		t.Fatalf("expected ErrSessionTerminated on aborted DKG session, got %v", err)
	}

	// Now continue an honest Phase 2 for Party 3 (fresh session) -> test tampered Phase 2 reveal -> IdentifiableAbort(Party2).
	sessClean := runDKGUpToPhase2(t, walletID, sid)
	p2Bad := sessClean.p2[1]
	p2Bad.Payload = append([]byte(nil), p2Bad.Payload...)
	p2Bad.Payload[0] ^= 0x01 // tamper rhoShare^(2) while keeping echo intact
	_, err := sessClean.sess[0].Phase3CommitT([2]RoundMessage{p2Bad, sessClean.p2[2]})
	var abortErr *IdentifiableAbortError
	if !errors.As(err, &abortErr) || abortErr.Party != Party2 {
		t.Fatalf("expected IdentifiableAbortError(Party2) on tampered Phase 2 seed reveal, got %v", err)
	}

	// Test Phase 4 EchoTComHash mismatch & tampered Phase 4 T reveal.
	sessP4 := runDKGUpToPhase3(t, walletID, sid)
	p3_1_equiv := sessP4.p3[0]
	p3_1_equiv.Payload = append([]byte(nil), p3_1_equiv.Payload...)
	p3_1_equiv.Payload[0] ^= 0xff

	_, _ = sessP4.sess[0].Phase4RevealT([2]RoundMessage{sessP4.p3[1], sessP4.p3[2]})
	p4_2, _ := sessP4.sess[1].Phase4RevealT([2]RoundMessage{sessP4.p3[0], sessP4.p3[2]})
	p4_3_equiv, _ := sessP4.sess[2].Phase4RevealT([2]RoundMessage{p3_1_equiv, sessP4.p3[1]})

	if _, err := sessP4.sess[0].Finalize([2]RoundMessage{p4_2, p4_3_equiv}); !errors.Is(err, ErrEquivocationDetected) {
		t.Fatalf("expected ErrEquivocationDetected on EchoTComHash mismatch, got %v", err)
	}

	// Tampered T^(3) in Phase 4 must blame Party3.
	sessP4Clean := runDKGUpToPhase3(t, walletID, sid)
	_, _ = sessP4Clean.sess[0].Phase4RevealT([2]RoundMessage{sessP4Clean.p3[1], sessP4Clean.p3[2]})
	p4c_2, _ := sessP4Clean.sess[1].Phase4RevealT([2]RoundMessage{sessP4Clean.p3[0], sessP4Clean.p3[2]})
	p4c_3, _ := sessP4Clean.sess[2].Phase4RevealT([2]RoundMessage{sessP4Clean.p3[0], sessP4Clean.p3[1]})
	p4c_3.Payload = append([]byte(nil), p4c_3.Payload...)
	p4c_3.Payload[3] ^= 0x01 // tamper T^(3)
	_, err = sessP4Clean.sess[0].Finalize([2]RoundMessage{p4c_2, p4c_3})
	abortErr = nil
	if !errors.As(err, &abortErr) || abortErr.Party != Party3 {
		t.Fatalf("expected IdentifiableAbortError(Party3) on tampered Phase 4 T reveal, got %v", err)
	}
}

type dkgState struct {
	sess [3]DKGSession
	p1   [3]RoundMessage
	p2   [3]RoundMessage
	p3   [3]RoundMessage
}

func runDKGUpToPhase2(t *testing.T, walletID []byte, sid [32]byte) dkgState {
	t.Helper()
	var st dkgState
	for i := 0; i < 3; i++ {
		st.sess[i], _ = NewDKGSession(MLDSA65Default, walletID, sid, PartyID(i+1), nil)
		st.p1[i], _ = st.sess[i].Phase1CommitSeeds()
	}
	for i := 0; i < 3; i++ {
		st.p2[i], _ = st.sess[i].Phase2RevealSeeds([2]RoundMessage{st.p1[(i+1)%3], st.p1[(i+2)%3]})
	}
	return st
}

func runDKGUpToPhase3(t *testing.T, walletID []byte, sid [32]byte) dkgState {
	t.Helper()
	st := runDKGUpToPhase2(t, walletID, sid)
	for i := 0; i < 3; i++ {
		st.p3[i], _ = st.sess[i].Phase3CommitT([2]RoundMessage{st.p2[(i+1)%3], st.p2[(i+2)%3]})
	}
	return st
}

func TestModeB_SplitStandardKeyAndCirclLoop(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x99
	seed[15] = 0x5A
	pkOrig, skOrig := mldsa65.NewKeyFromSeed(&seed)
	pkOrigBytes, err := pkOrig.MarshalBinary()
	if err != nil {
		t.Fatalf("pkOrig.MarshalBinary: %v", err)
	}
	skOrigBytes, err := skOrig.MarshalBinary()
	if err != nil {
		t.Fatalf("skOrig.MarshalBinary: %v", err)
	}

	// Tampered t0 or tr in imported skBytes must be rejected by SplitStandardPrivateKey.
	badTR := append([]byte(nil), skOrigBytes...)
	badTR[64] ^= 0x01 // tamper tr field
	if _, err := SplitStandardPrivateKey(badTR, []byte("mode-b-bad-tr")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage on tampered tr import, got %v", err)
	}
	badT0 := append([]byte(nil), skOrigBytes...)
	badT0[len(badT0)-1] ^= 0x01 // tamper t0 field
	if _, err := SplitStandardPrivateKey(badT0, []byte("mode-b-bad-t0")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage on tampered t0 import, got %v", err)
	}

	shares, err := SplitFromSeed(seed, []byte("mode-b-wallet"))
	if err != nil {
		t.Fatalf("SplitFromSeed: %v", err)
	}
	if !bytes.Equal(shares[0].PK[:], pkOrigBytes) {
		t.Fatalf("Mode B aggregated PK != original circl PK")
	}

	// Re-exported 4032B key must match skOrigBytes bit-for-bit (including K), yielding identical deterministic signatures.
	skExportedBytes, err := CombineExportStandardPrivateKey(shares)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey: %v", err)
	}
	if !bytes.Equal(skExportedBytes[:], skOrigBytes) {
		t.Fatalf("Mode B round-trip exported SK != original SK (K or field mismatch)")
	}
	var skReimported mldsa65.PrivateKey
	if err := skReimported.UnmarshalBinary(skExportedBytes[:]); err != nil {
		t.Fatalf("skReimported.UnmarshalBinary: %v", err)
	}
	var sigOrig, sigReimported [mldsa65.SignatureSize]byte
	if err := mldsa65.SignTo(skOrig, []byte("det-parity"), []byte("ctx"), false, sigOrig[:]); err != nil {
		t.Fatalf("orig SignTo: %v", err)
	}
	if err := mldsa65.SignTo(&skReimported, []byte("det-parity"), []byte("ctx"), false, sigReimported[:]); err != nil {
		t.Fatalf("reimported SignTo: %v", err)
	}
	if !bytes.Equal(sigOrig[:], sigReimported[:]) {
		t.Fatalf("Mode B deterministic signature diverged after split/export round-trip")
	}

	assertCirclStandardExportRoundTrip(t, shares)
}

func TestDeriveHardenedPathAndRecovery(t *testing.T) {
	walletID := []byte("hd-wallet-01")
	var sid [32]byte
	sid[0] = 0x55
	s1 := bytes.Repeat([]byte{0x11}, 32)
	s2 := bytes.Repeat([]byte{0x22}, 32)
	s3 := bytes.Repeat([]byte{0x33}, 32)

	// 1. Empty path must be rejected immediately with ErrEmptyPath.
	rootsExp := runFullDKG(t, MLDSA65ExportCompat, walletID, sid, [3][]byte{s1, s2, s3})
	if _, err := NewDeriveSession(rootsExp[0], nil, sid); !errors.Is(err, ErrEmptyPath) {
		t.Fatalf("NewDeriveSession(nil path) err = %v, want ErrEmptyPath", err)
	}
	if _, err := NewDeriveSession(rootsExp[0], []uint32{}, sid); !errors.Is(err, ErrEmptyPath) {
		t.Fatalf("NewDeriveSession(empty path) err = %v, want ErrEmptyPath", err)
	}

	// 2. Full 2-phase derivation on ExportCompat + circl 4032B export round-trip.
	var dsid [32]byte
	dsid[0] = 0x56
	pathA := []uint32{44, 0, 1}
	childExpA := runFullDerive(t, rootsExp, pathA, dsid)
	assertCirclStandardExportRoundTrip(t, childExpA)
	if childExpA[0].HasRootSeed() {
		t.Fatalf("derived child share must not retain rootSeed")
	}
	if childExpA[0].PK == rootsExp[0].PK {
		t.Fatalf("derived child PK unexpectedly equals root PK")
	}

	// 3. Distinct path yields distinct child PK.
	dsid[0] = 0x57
	childExpB := runFullDerive(t, rootsExp, []uint32{44, 0, 2}, dsid)
	if childExpA[0].PK == childExpB[0].PK {
		t.Fatalf("distinct paths produced identical child PK")
	}

	// 4. Deterministic child recovery from persisted pathCtr on Default profile.
	rootsDef := runFullDKG(t, MLDSA65Default, walletID, sid, [3][]byte{s1, s2, s3})
	childDef := runFullDerive(t, rootsDef, pathA, dsid)
	var seed3 [32]byte
	copy(seed3[:], s3)
	recChild3, err := RecoverDerivedShare(
		MLDSA65Default,
		walletID,
		Party3,
		seed3,
		rootsDef[2].KeyContext,
		rootsDef[2].ChainCode,
		pathA,
		childDef[2].ShareCtr,
		childDef[2].PartyPublicT,
	)
	if err != nil {
		t.Fatalf("RecoverDerivedShare: %v", err)
	}
	if recChild3.s1Share != childDef[2].s1Share || recChild3.s2Share != childDef[2].s2Share ||
		recChild3.prfKeyShare != childDef[2].prfKeyShare || recChild3.PK != childDef[2].PK {
		t.Fatalf("RecoverDerivedShare mismatch")
	}

	// 5. Tampered derive RevealT triggers IdentifiableAbortError.
	var ds [3]DeriveSession
	for i := 0; i < 3; i++ {
		ds[i], _ = NewDeriveSession(rootsDef[i], pathA, dsid)
	}
	dp1_1, _ := ds[0].Phase1CommitT()
	dp1_2, _ := ds[1].Phase1CommitT()
	dp1_3, _ := ds[2].Phase1CommitT()

	_, _ = ds[0].Phase2RevealT([2]RoundMessage{dp1_2, dp1_3})
	dp2_2, _ := ds[1].Phase2RevealT([2]RoundMessage{dp1_1, dp1_3})
	dp2_3, _ := ds[2].Phase2RevealT([2]RoundMessage{dp1_1, dp1_2})
	dp2_2.Payload = append([]byte(nil), dp2_2.Payload...)
	dp2_2.Payload[3] ^= 0x01 // tamper T_path^(2)

	_, err = ds[0].Finalize([2]RoundMessage{dp2_2, dp2_3})
	var abortErr *IdentifiableAbortError
	if !errors.As(err, &abortErr) || abortErr.Party != Party2 {
		t.Fatalf("expected IdentifiableAbortError(Party2) in derive Finalize, got %v", err)
	}
	if _, err := ds[0].Finalize([2]RoundMessage{dp2_2, dp2_3}); !errors.Is(err, ErrSessionTerminated) {
		t.Fatalf("expected ErrSessionTerminated on aborted derive session, got %v", err)
	}
}

func TestKeyShareMarshalUnmarshal_AllOriginsAndValidation(t *testing.T) {
	walletID := []byte("persist-wallet")
	var sid [32]byte
	sid[0] = 0xC1
	s1 := bytes.Repeat([]byte{0x51}, 32)
	s2 := bytes.Repeat([]byte{0x52}, 32)
	s3 := bytes.Repeat([]byte{0x53}, 32)

	// 1. Mode A mnemonic root, Mode A non-mnemonic root, Mode A derived child, Mode B import.
	mnemRoots := runFullDKG(t, MLDSA65ExportCompat, walletID, sid, [3][]byte{s1, s2, s3})
	sid[0] = 0xC2
	nonMnemRoots := runFullDKG(t, MLDSA65Default, walletID, sid, [3][]byte{nil, nil, nil})
	sid[0] = 0xC3
	childShares := runFullDerive(t, mnemRoots, []uint32{44, 0, 7}, sid)
	var dealerSeed [32]byte
	dealerSeed[0] = 0xC4
	modeBShares, err := SplitFromSeed(dealerSeed, walletID)
	if err != nil {
		t.Fatalf("SplitFromSeed: %v", err)
	}

	cases := []struct {
		name        string
		shares      [3]*KeyShare
		wantOrigin  KeyOrigin
		wantSeed    bool
		expectStdOK bool
	}{
		{"ModeA_MnemonicRoot", mnemRoots, KeyOriginModeADKG, true, true},
		{"ModeA_NonMnemRoot", nonMnemRoots, KeyOriginModeADKG, false, false},
		{"ModeA_DerivedChild", childShares, KeyOriginModeADerive, false, true},
		{"ModeB_Import", modeBShares, KeyOriginModeBImport, false, true},
	}

	for _, tc := range cases {
		var reloaded [3]*KeyShare
		for i := 0; i < 3; i++ {
			raw, err := tc.shares[i].MarshalBinary()
			if err != nil {
				t.Fatalf("%s[%d].MarshalBinary: %v", tc.name, i, err)
			}
			ks, err := UnmarshalKeyShare(raw)
			if err != nil {
				t.Fatalf("%s[%d] UnmarshalKeyShare: %v", tc.name, i, err)
			}
			if ks.Origin() != tc.wantOrigin || ks.HasRootSeed() != tc.wantSeed || ks.ShareCtr != tc.shares[i].ShareCtr ||
				ks.KeyContext != tc.shares[i].KeyContext || ks.PK != tc.shares[i].PK || ks.TR != tc.shares[i].TR {
				t.Fatalf("%s[%d] metadata mismatch after reload", tc.name, i)
			}
			reloaded[i] = ks
		}
		if tc.expectStdOK {
			assertCirclStandardExportRoundTrip(t, reloaded)
		}
	}

	// Mnemonic root reloaded from bytes must still derive the exact same child shares.
	rawMnem, _ := mnemRoots[0].MarshalBinary()
	rawMnemBadSeed := append([]byte(nil), rawMnem...)
	rawMnemBadSeed[len(rawMnemBadSeed)-1] ^= 0x01
	if _, err := UnmarshalKeyShare(rawMnemBadSeed); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage when mnemonic rootSeed is tampered, got %v", err)
	}
	reloadedMnem, err := UnmarshalKeyShare(rawMnem)
	if err != nil {
		t.Fatalf("UnmarshalKeyShare(mnemRoots[0]): %v", err)
	}
	sid[0] = 0xC5
	rederived := runFullDerive(t, [3]*KeyShare{reloadedMnem, mnemRoots[1], mnemRoots[2]}, []uint32{44, 0, 7}, sid)
	if rederived[0].PK != childShares[0].PK {
		t.Fatalf("reloaded mnemonic root derived mismatched child PK")
	}

	// 2. Negative / corrupted serialized KeyShare tests.
	baseRaw, err := nonMnemRoots[0].MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(nonMnem): %v", err)
	}
	wLen := int(binary.BigEndian.Uint32(baseRaw[17:21]))
	pLen := int(binary.BigEndian.Uint32(baseRaw[21+wLen : 21+wLen+4]))
	offAfterPath := 21 + wLen + 4 + pLen
	// Offsets after PathBytes: rho(32), chainCode(32), keyContext(32), PK(1952), TR(64), PartyPublicT(3*6144), s1(1280)
	offKeyCtx := offAfterPath + 64
	offPK := offAfterPath + 96
	offTR := offPK + fips204.PublicKeySize
	offT := offTR + 64
	offS1 := offT + 3*fips204.PackedModQSize

	corruptAndExpectErr := func(label string, mutate func([]byte) []byte) {
		b := mutate(append([]byte(nil), baseRaw...))
		if _, err := UnmarshalKeyShare(b); err == nil {
			t.Fatalf("expected UnmarshalKeyShare to fail for %s, got nil", label)
		}
	}
	corruptAndExpectErr("bad_magic", func(b []byte) []byte { b[0] = 'X'; return b })
	corruptAndExpectErr("bad_version", func(b []byte) []byte { b[8] = 2; return b })
	corruptAndExpectErr("bad_flags", func(b []byte) []byte { b[12] = 0x02; return b })
	corruptAndExpectErr("truncated", func(b []byte) []byte { return b[:len(b)-1] })
	corruptAndExpectErr("trailing_byte", func(b []byte) []byte { return append(b, 0) })
	corruptAndExpectErr("bad_keyContext", func(b []byte) []byte { b[offKeyCtx] ^= 0x01; return b })
	corruptAndExpectErr("bad_PK", func(b []byte) []byte { b[offPK] ^= 0x01; return b })
	corruptAndExpectErr("bad_TR", func(b []byte) []byte { b[offTR] ^= 0x01; return b })
	corruptAndExpectErr("non_canonical_PartyPublicT", func(b []byte) []byte {
		binary.BigEndian.PutUint32(b[offT:offT+4], ring.Q)
		return b
	})
	corruptAndExpectErr("s1_coeff_exceeds_eta_share", func(b []byte) []byte {
		b[offS1] = byte(int8(3)) // MLDSA65Default eta_share=2
		return b
	})
	corruptAndExpectErr("s1_coeff_minus_128", func(b []byte) []byte {
		b[offS1] = 0x80 // int8(-128)
		return b
	})
	corruptAndExpectErr("s1_wrong_for_T", func(b []byte) []byte {
		cur := int8(b[offS1])
		if cur > -2 {
			b[offS1] = byte(cur - 1)
		} else {
			b[offS1] = byte(cur + 1)
		}
		return b
	})

	// Derived child with illegal hasRootSeed=1 must fail.
	childRaw, _ := childShares[0].MarshalBinary()
	childRawBadSeed := append(append([]byte(nil), childRaw...), make([]byte, 32)...)
	childRawBadSeed[12] = 0x01
	if _, err := UnmarshalKeyShare(childRawBadSeed); err == nil {
		t.Fatalf("expected UnmarshalKeyShare to reject child share with hasRootSeed=1")
	}

	// Corrupt child Rho must fail.
	wLenC := int(binary.BigEndian.Uint32(childRaw[17:21]))
	pLenC := int(binary.BigEndian.Uint32(childRaw[21+wLenC : 21+wLenC+4]))
	childBadRho := append([]byte(nil), childRaw...)
	childBadRho[21+wLenC+4+pLenC] ^= 0x01
	if _, err := UnmarshalKeyShare(childBadRho); err == nil {
		t.Fatalf("expected UnmarshalKeyShare to reject child share with bad rho")
	}
}

func TestExportAndExtendedRecoveryKey_StrictValidation(t *testing.T) {
	walletID := []byte("export-strict-wallet")
	var sid [32]byte
	sid[0] = 0xD1
	s1 := bytes.Repeat([]byte{0x61}, 32)
	s2 := bytes.Repeat([]byte{0x62}, 32)
	s3 := bytes.Repeat([]byte{0x63}, 32)

	defShares := runFullDKG(t, MLDSA65Default, walletID, sid, [3][]byte{s1, s2, s3})

	// P2-D: Tampering PK & TR consistently across all 3 shares must still be rejected by CombineExport*.
	tampered := [3]*KeyShare{}
	for i := 0; i < 3; i++ {
		cp := *defShares[i]
		cp.PK[0] ^= 0x01
		var newTR [64]byte
		shake256Fixed(newTR[:], cp.PK[:])
		cp.TR = newTR
		cp.PKHash = newTR
		tampered[i] = &cp
	}
	if _, err := CombineExportExtendedKey(tampered); err == nil {
		t.Fatalf("expected CombineExportExtendedKey to reject tampered PK/TR")
	}

	// P2-E: ExtendedRecoveryKey strict unmarshal validation.
	ext, err := CombineExportExtendedKey(defShares)
	if err != nil {
		t.Fatalf("CombineExportExtendedKey: %v", err)
	}
	extBytes, err := ext.MarshalBinary()
	if err != nil {
		t.Fatalf("ext.MarshalBinary: %v", err)
	}

	pLenOff := len(extendedKeyMagic) + 1 + 32
	pLen := int(binary.BigEndian.Uint32(extBytes[pLenOff : pLenOff+4]))
	offRho := pLenOff + 4 + pLen
	offTR := offRho + 64
	offS1 := offTR + 64
	offT0 := offS1 + ring.L*ring.N + ring.K*ring.N

	expectBadExt := func(label string, b []byte) {
		if _, err := UnmarshalExtendedRecoveryKey(b); err == nil {
			t.Fatalf("expected UnmarshalExtendedRecoveryKey to reject %s", label)
		}
	}

	b128 := append([]byte(nil), extBytes...)
	b128[offS1] = 0x80 // int8(-128)
	expectBadExt("coeff_-128", b128)

	bOverS := append([]byte(nil), extBytes...)
	bOverS[offS1] = byte(int8(7)) // > 3*eta_share = 6 for Default
	expectBadExt("s1_gt_3_eta_share", bOverS)

	bBadT0Low := append([]byte(nil), extBytes...)
	neg4096 := int16(-4096)
	binary.LittleEndian.PutUint16(bBadT0Low[offT0:offT0+2], uint16(neg4096))
	expectBadExt("t0_eq_-4096", bBadT0Low)

	bBadT0High := append([]byte(nil), extBytes...)
	binary.LittleEndian.PutUint16(bBadT0High[offT0:offT0+2], uint16(int16(4097)))
	expectBadExt("t0_eq_4097", bBadT0High)

	bBadTR := append([]byte(nil), extBytes...)
	bBadTR[offTR] ^= 0x01
	expectBadExt("tampered_TR", bBadTR)

	// Invalid PathBytes (e.g., 1 byte 0xff): build adjusted buffer cleanly.
	var badPathBuf bytes.Buffer
	badPathBuf.Write(extBytes[:pLenOff])
	_ = binary.Write(&badPathBuf, binary.BigEndian, uint32(1))
	badPathBuf.WriteByte(0xff)
	badPathBuf.Write(extBytes[pLenOff+4+pLen:])
	expectBadExt("invalid_pathBytes_0xff", badPathBuf.Bytes())
}
