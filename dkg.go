package mldsa

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	dkgPhase1CommitSeeds uint8 = 21
	dkgPhase2RevealSeeds uint8 = 22
	dkgPhase3CommitT     uint8 = 23
	dkgPhase4RevealT     uint8 = 24
)

// DKGSession drives the explicit 4-phase 3-of-3 DKG state machine (§4.1, §8).
type DKGSession interface {
	Phase1CommitSeeds() (RoundMessage, error)
	Phase2RevealSeeds(p1 [2]RoundMessage) (RoundMessage, error)
	Phase3CommitT(p2 [2]RoundMessage) (RoundMessage, error)
	Phase4RevealT(p3 [2]RoundMessage) (RoundMessage, error)
	Finalize(p4 [2]RoundMessage) (*KeyShare, error)
	Zeroize()
}

type dkgSession struct {
	params         ProfileParams
	walletID       []byte
	walletPrefixed []byte
	sessionID      [32]byte
	partyID        PartyID

	hasRootSeed bool
	rootSeed    [32]byte

	step    uint8 // 0=init, 1=p1_done, 2=p2_done, 3=p3_done, 4=p4_done, 5=finalized
	aborted bool

	rhoShare        [32]byte
	ccShare         [32]byte
	saltSeed        [32]byte
	comSeeds        [3][64]byte
	echoSeedComHash [64]byte

	rho        [32]byte
	chainCode  [32]byte
	keyContext [32]byte
	rootCtr    uint32
	s1Share    ring.IntVec
	s2Share    ring.IntVec
	prfKey     [32]byte
	saltT      [32]byte
	myT        ring.Vec
	comT       [3][64]byte
	echoTCom   [64]byte
}

// NewDKGSession initializes an explicit 4-phase Mode A DKG state machine for one party (§4.1).
// Pass nil rootSeed for non-mnemonic random generation, or a 32-byte rootSeed to enable deterministic derivation and recovery.
func NewDKGSession(profile Profile, walletInstanceID []byte, sessionID [32]byte, partyID PartyID, rootSeed []byte) (DKGSession, error) {
	params, err := GetParams(profile)
	if err != nil {
		return nil, err
	}
	if !partyID.Valid() {
		return nil, fmt.Errorf("%w: invalid partyID %d", ErrInvalidMessage, partyID)
	}
	if len(rootSeed) != 0 && len(rootSeed) != 32 {
		return nil, fmt.Errorf("%w: rootSeed must be 0 or 32 bytes", ErrInvalidMessage)
	}
	walletPrefixed, err := encodeLenPrefixedBytes(walletInstanceID)
	if err != nil {
		return nil, err
	}

	s := &dkgSession{
		params:         params,
		walletID:       append([]byte(nil), walletInstanceID...),
		walletPrefixed: walletPrefixed,
		sessionID:      sessionID,
		partyID:        partyID,
	}
	if len(rootSeed) == 32 {
		s.hasRootSeed = true
		copy(s.rootSeed[:], rootSeed)
	}
	return s, nil
}

func (s *dkgSession) Zeroize() {
	if s == nil {
		return
	}
	clear(s.rootSeed[:])
	s.hasRootSeed = false
	clear(s.rhoShare[:])
	clear(s.ccShare[:])
	clear(s.saltSeed[:])
	ring.ZeroizeIntVec(s.s1Share)
	ring.ZeroizeIntVec(s.s2Share)
	clear(s.prfKey[:])
	clear(s.saltT[:])
	s.aborted = true
}

func (s *dkgSession) abort() {
	s.Zeroize()
}

func (s *dkgSession) comSeed(party PartyID, salt, rho, cc []byte) (com [64]byte) {
	pByte := [1]byte{byte(party)}
	shake256Fixed(
		com[:],
		[]byte("mldsa-tss/dkg-p1/v4"),
		s.params.SuiteID[:],
		s.walletPrefixed,
		s.sessionID[:],
		pByte[:],
		salt,
		rho,
		cc,
	)
	return com
}

func (s *dkgSession) comTForParty(party PartyID, salt, packedT []byte) (com [64]byte) {
	pByte := [1]byte{byte(party)}
	shake256Fixed(
		com[:],
		[]byte("mldsa-tss/dkg-p3/v4"),
		s.keyContext[:],
		s.sessionID[:],
		pByte[:],
		salt,
		packedT,
	)
	return com
}

func (s *dkgSession) Phase1CommitSeeds() (RoundMessage, error) {
	if s.aborted {
		return RoundMessage{}, ErrSessionTerminated
	}
	if s.step != 0 {
		return RoundMessage{}, fmt.Errorf("%w: Phase1 already executed", ErrInvalidMessage)
	}
	if _, err := rand.Read(s.rhoShare[:]); err != nil {
		s.abort()
		return RoundMessage{}, err
	}
	if _, err := rand.Read(s.ccShare[:]); err != nil {
		s.abort()
		return RoundMessage{}, err
	}
	if _, err := rand.Read(s.saltSeed[:]); err != nil {
		s.abort()
		return RoundMessage{}, err
	}

	com := s.comSeed(s.partyID, s.saltSeed[:], s.rhoShare[:], s.ccShare[:])
	s.comSeeds[int(s.partyID)-1] = com
	s.step = 1

	payload := make([]byte, 64)
	copy(payload, com[:])
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.partyID,
		Phase:     dkgPhase1CommitSeeds,
		Payload:   payload,
	}, nil
}

func (s *dkgSession) Phase2RevealSeeds(p1 [2]RoundMessage) (RoundMessage, error) {
	if s.aborted {
		return RoundMessage{}, ErrSessionTerminated
	}
	if s.step != 1 {
		return RoundMessage{}, fmt.Errorf("%w: Phase2 out of order", ErrInvalidMessage)
	}
	ordered, err := validatePeerMessages(s.sessionID, s.partyID, dkgPhase1CommitSeeds, p1)
	if err != nil {
		return RoundMessage{}, err
	}
	for _, m := range ordered {
		if len(m.Payload) != 64 {
			s.abort()
			return RoundMessage{}, &IdentifiableAbortError{Party: m.From, Reason: "invalid Phase 1 commitment length"}
		}
		copy(s.comSeeds[int(m.From)-1][:], m.Payload)
	}

	shake256Fixed(
		s.echoSeedComHash[:],
		[]byte("mldsa-tss/dkg-echo1/v4"),
		s.params.SuiteID[:],
		s.walletPrefixed,
		s.sessionID[:],
		s.comSeeds[0][:],
		s.comSeeds[1][:],
		s.comSeeds[2][:],
	)
	s.step = 2

	payload := make([]byte, 160)
	copy(payload[0:32], s.rhoShare[:])
	copy(payload[32:64], s.ccShare[:])
	copy(payload[64:96], s.saltSeed[:])
	copy(payload[96:160], s.echoSeedComHash[:])
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.partyID,
		Phase:     dkgPhase2RevealSeeds,
		Payload:   payload,
	}, nil
}

func (s *dkgSession) Phase3CommitT(p2 [2]RoundMessage) (RoundMessage, error) {
	if s.aborted {
		return RoundMessage{}, ErrSessionTerminated
	}
	if s.step != 2 {
		return RoundMessage{}, fmt.Errorf("%w: Phase3 out of order", ErrInvalidMessage)
	}
	ordered, err := validatePeerMessages(s.sessionID, s.partyID, dkgPhase2RevealSeeds, p2)
	if err != nil {
		return RoundMessage{}, err
	}

	var rhos, ccs [3][32]byte
	rhos[int(s.partyID)-1] = s.rhoShare
	ccs[int(s.partyID)-1] = s.ccShare

	for _, m := range ordered {
		if len(m.Payload) != 160 {
			s.abort()
			return RoundMessage{}, &IdentifiableAbortError{Party: m.From, Reason: "invalid Phase 2 payload length"}
		}
		var peerEcho [64]byte
		copy(peerEcho[:], m.Payload[96:160])
		if peerEcho != s.echoSeedComHash {
			s.abort()
			return RoundMessage{}, ErrEquivocationDetected
		}
		r := m.Payload[0:32]
		cc := m.Payload[32:64]
		salt := m.Payload[64:96]
		gotCom := s.comSeed(m.From, salt, r, cc)
		if gotCom != s.comSeeds[int(m.From)-1] {
			s.abort()
			return RoundMessage{}, &IdentifiableAbortError{Party: m.From, Reason: "Phase 2 seed commitment mismatch"}
		}
		copy(rhos[int(m.From)-1][:], r)
		copy(ccs[int(m.From)-1][:], cc)
	}

	// Lock keyContext before sampling bounded shares (F-01 fix).
	shake256Fixed(s.rho[:], []byte("mldsa-tss/rho/v4"), rhos[0][:], rhos[1][:], rhos[2][:])
	shake256Fixed(s.chainCode[:], []byte("mldsa-tss/cc/v4"), ccs[0][:], ccs[1][:], ccs[2][:])
	shake256Fixed(
		s.keyContext[:],
		[]byte("mldsa-tss/key-ctx/v4"),
		s.params.SuiteID[:],
		s.walletPrefixed,
		orderedPartyIDsBytes,
		s.rho[:],
		s.chainCode[:],
	)

	if err := s.sampleRootShare(); err != nil {
		s.abort()
		return RoundMessage{}, err
	}

	sc := s.params.scheme
	matA := sc.ExpandA(s.rho)
	s.myT = computePublicT(matA, s.s1Share, s.s2Share)

	if _, err := rand.Read(s.saltT[:]); err != nil {
		s.abort()
		return RoundMessage{}, err
	}
	packedT := sc.PackModQ(s.myT)
	com := s.comTForParty(s.partyID, s.saltT[:], packedT)
	s.comT[int(s.partyID)-1] = com
	s.step = 3

	payload := make([]byte, 64)
	copy(payload, com[:])
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.partyID,
		Phase:     dkgPhase3CommitT,
		Payload:   payload,
	}, nil
}

func (s *dkgSession) sampleRootShare() error {
	sc := s.params.scheme
	pByte := [1]byte{byte(s.partyID)}
	rootTag := appendUint32BE(nil, 4)
	rootTag = append(rootTag, []byte("root")...)

	for ctr := uint64(0); ctr <= math.MaxUint32; ctr++ {
		var rnd [32]byte
		var seedMat []byte
		if s.hasRootSeed {
			seedMat = s.rootSeed[:]
		} else {
			if _, err := rand.Read(rnd[:]); err != nil {
				clear(rnd[:])
				return err
			}
			seedMat = rnd[:]
		}

		xof := sha3.NewSHAKE256()
		_, _ = xof.Write([]byte("mldsa-tss/share/v4"))
		_, _ = xof.Write(seedMat)
		clear(rnd[:])
		_, _ = xof.Write(pByte[:])
		_, _ = xof.Write(s.keyContext[:])
		_, _ = xof.Write(rootTag)
		var ctrBE [4]byte
		binary.BigEndian.PutUint32(ctrBE[:], uint32(ctr))
		_, _ = xof.Write(ctrBE[:])

		s1, s2, prfK, err := ring.SampleShareFromXOF(xof, sc.K, sc.L, int(s.params.EtaShare))
		if err != nil {
			ring.ZeroizeIntVec(s1)
			ring.ZeroizeIntVec(s2)
			clear(prfK[:])
			return err
		}
		if ring.PassesSpectralScreening(s1, s2, int(s.params.Nu), sc.Tau, int(s.params.BMax)) {
			s.s1Share = s1
			s.s2Share = s2
			s.prfKey = prfK
			s.rootCtr = uint32(ctr)
			clear(prfK[:])
			return nil
		}
		ring.ZeroizeIntVec(s1)
		ring.ZeroizeIntVec(s2)
		clear(prfK[:])
	}
	return ErrCounterOverflow
}

func (s *dkgSession) Phase4RevealT(p3 [2]RoundMessage) (RoundMessage, error) {
	if s.aborted {
		return RoundMessage{}, ErrSessionTerminated
	}
	if s.step != 3 {
		return RoundMessage{}, fmt.Errorf("%w: Phase4 out of order", ErrInvalidMessage)
	}
	ordered, err := validatePeerMessages(s.sessionID, s.partyID, dkgPhase3CommitT, p3)
	if err != nil {
		return RoundMessage{}, err
	}
	for _, m := range ordered {
		if len(m.Payload) != 64 {
			s.abort()
			return RoundMessage{}, &IdentifiableAbortError{Party: m.From, Reason: "invalid Phase 3 commitment length"}
		}
		copy(s.comT[int(m.From)-1][:], m.Payload)
	}

	shake256Fixed(
		s.echoTCom[:],
		[]byte("mldsa-tss/dkg-echo3/v4"),
		s.keyContext[:],
		s.sessionID[:],
		s.comT[0][:],
		s.comT[1][:],
		s.comT[2][:],
	)
	s.step = 4

	sc := s.params.scheme
	packedT := sc.PackModQ(s.myT)
	payload := make([]byte, sc.PackedModQSize+32+64)
	copy(payload[:sc.PackedModQSize], packedT)
	copy(payload[sc.PackedModQSize:sc.PackedModQSize+32], s.saltT[:])
	copy(payload[sc.PackedModQSize+32:], s.echoTCom[:])
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.partyID,
		Phase:     dkgPhase4RevealT,
		Payload:   payload,
	}, nil
}

func (s *dkgSession) Finalize(p4 [2]RoundMessage) (*KeyShare, error) {
	if s.aborted {
		return nil, ErrSessionTerminated
	}
	if s.step != 4 {
		return nil, fmt.Errorf("%w: Finalize out of order", ErrInvalidMessage)
	}
	ordered, err := validatePeerMessages(s.sessionID, s.partyID, dkgPhase4RevealT, p4)
	if err != nil {
		return nil, err
	}

	sc := s.params.scheme
	var partyPublicT [3]ring.Vec
	partyPublicT[int(s.partyID)-1] = s.myT

	wantLen := sc.PackedModQSize + 32 + 64
	for _, m := range ordered {
		if len(m.Payload) != wantLen {
			s.abort()
			return nil, &IdentifiableAbortError{Party: m.From, Reason: "invalid Phase 4 payload length"}
		}
		var peerEcho [64]byte
		copy(peerEcho[:], m.Payload[sc.PackedModQSize+32:])
		if peerEcho != s.echoTCom {
			s.abort()
			return nil, ErrEquivocationDetected
		}
		packedT := m.Payload[:sc.PackedModQSize]
		salt := m.Payload[sc.PackedModQSize : sc.PackedModQSize+32]
		gotCom := s.comTForParty(m.From, salt, packedT)
		if gotCom != s.comT[int(m.From)-1] {
			s.abort()
			return nil, &IdentifiableAbortError{Party: m.From, Reason: "Phase 4 T commitment mismatch"}
		}
		peerT, err := sc.UnpackModQ(packedT)
		if err != nil {
			s.abort()
			return nil, &IdentifiableAbortError{Party: m.From, Reason: "non-canonical Phase 4 T encoding"}
		}
		partyPublicT[int(m.From)-1] = peerT
	}

	s.step = 5
	ks, err := buildKeyShare(
		s.params,
		KeyOriginModeADKG,
		s.walletID,
		s.partyID,
		s.rootCtr,
		nil,
		append([]byte(nil), rootPathBytes...),
		s.rho,
		s.chainCode,
		s.keyContext,
		s.s1Share,
		s.s2Share,
		s.prfKey,
		s.hasRootSeed,
		s.rootSeed,
		partyPublicT,
	)
	s.Zeroize()
	return ks, err
}

func computePublicT(matA ring.Mat, s1, s2 ring.IntVec) ring.Vec {
	k := len(matA)
	l := len(s1)
	s1ModQ := make(ring.Vec, l)
	for a := 0; a < l; a++ {
		s1ModQ[a] = ring.IntPolyToPoly(s1[a])
	}
	as1 := ring.MatVecMulNTT(matA, s1ModQ)
	clear(s1ModQ)
	t := make(ring.Vec, k)
	for b := 0; b < k; b++ {
		for u := 0; u < ring.N; u++ {
			t[b][u] = ring.AddModQ(as1[b][u], ring.ModQ(s2[b][u]))
		}
	}
	clear(as1)
	return t
}

func buildKeyShare(
	params ProfileParams,
	origin KeyOrigin,
	walletID []byte,
	partyID PartyID,
	ctr uint32,
	path []uint32,
	pathBytes []byte,
	rho [32]byte,
	chainCode [32]byte,
	keyContext [32]byte,
	s1, s2 ring.IntVec,
	prfKey [32]byte,
	hasRootSeed bool,
	rootSeed [32]byte,
	partyPublicT [3]ring.Vec,
) (*KeyShare, error) {
	sc := params.scheme
	if len(s1) != sc.L || len(s2) != sc.K {
		return nil, fmt.Errorf("%w: share secret dimensions (%d,%d) mismatch profile", ErrInvalidMessage, len(s1), len(s2))
	}
	tAgg := make(ring.Vec, sc.K)
	var clonedT [3]ring.Vec
	for idx := 0; idx < 3; idx++ {
		if len(partyPublicT[idx]) != sc.K {
			return nil, fmt.Errorf("%w: partyPublicT[%d] length %d mismatch profile", ErrInvalidMessage, idx, len(partyPublicT[idx]))
		}
		clonedT[idx] = ring.CloneVec(partyPublicT[idx])
		tAgg = ring.VecAddModQ(tAgg, clonedT[idx])
	}
	t1 := make(ring.Vec, sc.K)
	t0 := make(ring.IntVec, sc.K)
	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1[b][u], t0[b][u] = fips204.Power2Round(tAgg[b][u])
		}
	}
	pk, err := sc.PackPublicKey(rho, t1)
	if err != nil {
		return nil, err
	}
	var tr [64]byte
	shake256Fixed(tr[:], pk)

	ks := &KeyShare{
		s1Share:          ring.CloneIntVec(s1),
		s2Share:          ring.CloneIntVec(s2),
		prfKeyShare:      prfKey,
		hasRootSeed:      hasRootSeed,
		Profile:          params.Profile,
		origin:           origin,
		SuiteID:          params.SuiteID,
		ParameterHash:    params.ParameterHash,
		WalletInstanceID: append([]byte(nil), walletID...),
		OrderedPartyIDs:  orderedPartyIDsFixed,
		PartyID:          partyID,
		ShareCtr:         ctr,
		Path:             append([]uint32(nil), path...),
		PathBytes:        append([]byte(nil), pathBytes...),
		Rho:              rho,
		ChainCode:        chainCode,
		KeyContext:       keyContext,
		T1:               t1,
		T0:               t0,
		TR:               tr,
		PK:               append([]byte(nil), pk...),
		PKHash:           tr,
		PartyPublicT:     clonedT,
	}
	if hasRootSeed {
		ks.rootSeed = rootSeed
	}
	return ks, nil
}

// RecoverRootShare deterministically recovers a root KeyShare directly from the persisted ShareCtr (rootCtr)
// without relying on re-running float64 FFT screening near boundary (§3.3 Recovery Invariant),
// verifying A*s1 + s2 == partyPublicT[partyID-1] mod q.
func RecoverRootShare(
	profile Profile,
	walletInstanceID []byte,
	partyID PartyID,
	rootSeed [32]byte,
	rootCtr uint32,
	rho, chainCode [32]byte,
	partyPublicT [3]ring.Vec,
) (*KeyShare, error) {
	defer clear(rootSeed[:])

	params, err := GetParams(profile)
	if err != nil {
		return nil, err
	}
	sc := params.scheme
	if !partyID.Valid() {
		return nil, fmt.Errorf("%w: invalid partyID %d", ErrInvalidMessage, partyID)
	}
	if len(partyPublicT[int(partyID)-1]) != sc.K {
		return nil, fmt.Errorf("%w: partyPublicT length mismatch for profile", ErrInvalidMessage)
	}
	keyContext, err := computeKeyContext(params.SuiteID, walletInstanceID, rho, chainCode)
	if err != nil {
		return nil, err
	}

	s1, s2, prfKey, err := regenerateRootShareFromSeed(params, partyID, keyContext, rootSeed, rootCtr)
	defer func() {
		ring.ZeroizeIntVec(s1)
		ring.ZeroizeIntVec(s2)
		clear(prfKey[:])
	}()
	if err != nil {
		return nil, err
	}
	matA := sc.ExpandA(rho)
	tRecomp := computePublicT(matA, s1, s2)
	if !ring.VecEqual(tRecomp, partyPublicT[int(partyID)-1]) {
		return nil, fmt.Errorf("%w: recovered root share T mismatch at rootCtr=%d", ErrInvalidMessage, rootCtr)
	}

	return buildKeyShare(
		params,
		KeyOriginModeADKG,
		walletInstanceID,
		partyID,
		rootCtr,
		nil,
		append([]byte(nil), rootPathBytes...),
		rho,
		chainCode,
		keyContext,
		s1,
		s2,
		prfKey,
		true,
		rootSeed,
		partyPublicT,
	)
}

// --- Mode B: Trusted Dealer Splitting & External Standard Key Import (§4.2) ---

var splitTriplesBySum [9][][3]int32 // indexed by sum + 4 for sum in [-4, 4] (covers both eta=2 and eta=4)

func init() {
	const maxStdEta = 4
	for a := int32(-2); a <= 2; a++ {
		for b := int32(-2); b <= 2; b++ {
			for c := int32(-2); c <= 2; c++ {
				sum := a + b + c
				if sum >= -maxStdEta && sum <= maxStdEta {
					splitTriplesBySum[sum+maxStdEta] = append(splitTriplesBySum[sum+maxStdEta], [3]int32{a, b, c})
				}
			}
		}
	}
}

func randomChoiceIndex(n int) (int, error) {
	if n <= 1 {
		return 0, nil
	}
	limit := (256 / n) * n
	var b [1]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if int(b[0]) < limit {
			return int(b[0]) % n, nil
		}
	}
}

// SplitFromSeed derives a standard FIPS 204 keypair via circl (mldsa44 for MLDSA44,
// mldsa65 for MLDSA65Default) from seed and splits it into 3-of-3 additive KeyShares (§4.2 Mode B).
//
// Security Boundary (§2.3): Mode B uniform [-2, 2]^3 splitting leaks conditional information
// about the underlying secret key to a single party (ML-DSA-65: 0.352 bit/coeff, ~992 bits;
// ML-DSA-44: 0.093 bit/coeff, ~191 bits). Mode B MUST NOT be used to import or migrate real
// production asset keys; it is strictly scoped for functional testing and circl cross-verification.
//
// v0.5 API Breaking: added leading profile parameter.
func SplitFromSeed(profile Profile, seed [32]byte, walletInstanceID []byte) ([3]*KeyShare, error) {
	defer clear(seed[:])
	if _, err := GetParams(profile); err != nil {
		return [3]*KeyShare{}, err
	}
	var skBytes []byte
	var err error
	switch profile {
	case MLDSA44:
		_, skCircl := mldsa44.NewKeyFromSeed(&seed)
		skBytes, err = skCircl.MarshalBinary()
	case MLDSA65Default:
		_, skCircl := mldsa65.NewKeyFromSeed(&seed)
		skBytes, err = skCircl.MarshalBinary()
	default:
		return [3]*KeyShare{}, fmt.Errorf("%w: Mode B requires MLDSA44 or MLDSA65Default", ErrInvalidMessage)
	}
	if err != nil {
		return [3]*KeyShare{}, err
	}
	defer clear(skBytes)
	return SplitStandardPrivateKey(profile, skBytes, walletInstanceID)
}

// SplitStandardPrivateKey splits a standard expanded FIPS 204 private key (2560B MLDSA44 or
// 4032B MLDSA65Default) into 3-of-3 additive shares in [-2, 2] passing spectral screening (§4.2 Mode B).
// It verifies internal consistency of the imported t0 and tr fields against (rho, s1, s2)
// and 3-way XOR-splits K into prfKeyShare so CombineExportStandardPrivateKey restores the
// original private key byte-for-byte.
//
// Security Boundary (§2.3): Single-party leakage is I(s; s^(1)) = 0.352 bit/coeff (~992 bits)
// on ML-DSA-65 and 0.093 bit/coeff (~191 bits) on ML-DSA-44. Mode B MUST NOT be used to
// migrate real production asset keys; use Mode A DKG instead.
//
// v0.5 API Breaking: added leading profile parameter.
func SplitStandardPrivateKey(profile Profile, skBytes []byte, walletInstanceID []byte) (out [3]*KeyShare, err error) {
	params, err := GetParams(profile)
	if err != nil {
		return out, err
	}
	if !allowsModeB(profile) {
		return out, fmt.Errorf("%w: Mode B requires MLDSA44 or MLDSA65Default", ErrInvalidMessage)
	}
	sc := params.scheme

	rho, kStd, trStd, s1Std, s2Std, t0Std, err := sc.UnpackPrivateKey(skBytes)
	defer func() {
		clear(kStd[:])
		ring.ZeroizeIntVec(s1Std)
		ring.ZeroizeIntVec(s2Std)
	}()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrInvalidMessage, err)
	}

	matA := sc.ExpandA(rho)
	tFull := computePublicT(matA, s1Std, s2Std)
	t1Recomp := make(ring.Vec, sc.K)
	t0Recomp := make(ring.IntVec, sc.K)
	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1Recomp[b][u], t0Recomp[b][u] = fips204.Power2Round(tFull[b][u])
		}
	}
	if !ring.IntVecEqual(t0Recomp, t0Std) {
		return out, fmt.Errorf("%w: imported private key t0 mismatch", ErrInvalidMessage)
	}
	pkRecomp, err := sc.PackPublicKey(rho, t1Recomp)
	if err != nil {
		return out, err
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp)
	if trRecomp != trStd {
		return out, fmt.Errorf("%w: imported private key tr mismatch", ErrInvalidMessage)
	}

	var chainCode [32]byte
	if _, err := rand.Read(chainCode[:]); err != nil {
		return out, err
	}
	keyContext, err := computeKeyContext(params.SuiteID, walletInstanceID, rho, chainCode)
	if err != nil {
		return out, err
	}

	var s1Shares [3]ring.IntVec
	var s2Shares [3]ring.IntVec
	var prfKeys [3][32]byte
	for i := 0; i < 3; i++ {
		s1Shares[i] = ring.NewIntVec(sc.L)
		s2Shares[i] = ring.NewIntVec(sc.K)
	}
	defer func() {
		for i := 0; i < 3; i++ {
			ring.ZeroizeIntVec(s1Shares[i])
			ring.ZeroizeIntVec(s2Shares[i])
			clear(prfKeys[i][:])
		}
	}()

	const maxStdEta = 4
	for attempt := 0; attempt < 256; attempt++ {
		for a := 0; a < sc.L; a++ {
			for u := 0; u < ring.N; u++ {
				choices := splitTriplesBySum[s1Std[a][u]+maxStdEta]
				idx, rErr := randomChoiceIndex(len(choices))
				if rErr != nil {
					return out, rErr
				}
				tr := choices[idx]
				s1Shares[0][a][u] = tr[0]
				s1Shares[1][a][u] = tr[1]
				s1Shares[2][a][u] = tr[2]
			}
		}
		for b := 0; b < sc.K; b++ {
			for u := 0; u < ring.N; u++ {
				choices := splitTriplesBySum[s2Std[b][u]+maxStdEta]
				idx, rErr := randomChoiceIndex(len(choices))
				if rErr != nil {
					return out, rErr
				}
				tr := choices[idx]
				s2Shares[0][b][u] = tr[0]
				s2Shares[1][b][u] = tr[1]
				s2Shares[2][b][u] = tr[2]
			}
		}
		if ring.PassesSpectralScreening(s1Shares[0], s2Shares[0], int(params.Nu), sc.Tau, int(params.BMax)) &&
			ring.PassesSpectralScreening(s1Shares[1], s2Shares[1], int(params.Nu), sc.Tau, int(params.BMax)) &&
			ring.PassesSpectralScreening(s1Shares[2], s2Shares[2], int(params.Nu), sc.Tau, int(params.BMax)) {
			goto ok
		}
	}
	return out, ErrCounterOverflow

ok:
	if _, err := rand.Read(prfKeys[0][:]); err != nil {
		return out, err
	}
	if _, err := rand.Read(prfKeys[1][:]); err != nil {
		return out, err
	}
	for j := 0; j < 32; j++ {
		prfKeys[2][j] = kStd[j] ^ prfKeys[0][j] ^ prfKeys[1][j]
	}

	var partyPublicT [3]ring.Vec
	for i := 0; i < 3; i++ {
		partyPublicT[i] = computePublicT(matA, s1Shares[i], s2Shares[i])
	}
	for i := 0; i < 3; i++ {
		out[i], err = buildKeyShare(
			params,
			KeyOriginModeBImport,
			walletInstanceID,
			PartyID(i+1),
			0,
			nil,
			append([]byte(nil), rootPathBytes...),
			rho,
			chainCode,
			keyContext,
			s1Shares[i],
			s2Shares[i],
			prfKeys[i],
			false,
			[32]byte{},
			partyPublicT,
		)
		if err != nil {
			for j := 0; j < i; j++ {
				out[j].Zeroize()
				out[j] = nil
			}
			return out, err
		}
	}
	return out, nil
}
