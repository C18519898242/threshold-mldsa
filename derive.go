package mldsa

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

const (
	derivePhase1CommitT uint8 = 11
	derivePhase2RevealT uint8 = 12
)

// DeriveSession drives the 2-phase hardened child public-key aggregation for chainPath (§6).
type DeriveSession interface {
	Phase1CommitT() (RoundMessage, error)
	Phase2RevealT(p1 [2]RoundMessage) (RoundMessage, error)
	Finalize(p2 [2]RoundMessage) (*KeyShare, error)
	Zeroize()
}

type deriveSession struct {
	root      *KeyShare
	params    ProfileParams
	path      []uint32
	pathBytes []byte
	sessionID [32]byte
	rhoPath   [32]byte
	pathCtr   uint32

	step     uint8 // 0=init, 1=p1_done, 2=p2_done, 3=finalized
	aborted  bool
	s1Share  ring.IntVec
	s2Share  ring.IntVec
	prfKey   [32]byte
	saltT    [32]byte
	myT      ring.Vec
	comT     [3][64]byte
	echoTCom [64]byte
}

// NewDeriveSession starts deterministic hardened path derivation from a mnemonic root KeyShare (§6).
// Immediately returns ErrEmptyPath if len(path) == 0, or ErrMissingRootSeed if root has no rootSeed.
func NewDeriveSession(root *KeyShare, path []uint32, sessionID [32]byte) (DeriveSession, error) {
	if len(path) == 0 {
		return nil, ErrEmptyPath
	}
	if root == nil || !root.PartyID.Valid() {
		return nil, fmt.Errorf("%w: invalid root KeyShare", ErrInvalidMessage)
	}
	if !root.hasRootSeed {
		return nil, ErrMissingRootSeed
	}
	params, _, isRoot, err := validateKeyShareForUse(root, false)
	if err != nil {
		return nil, err
	}
	if !isRoot || root.origin != KeyOriginModeADKG {
		return nil, fmt.Errorf("%w: derivation requires a Mode A DKG root KeyShare", ErrInvalidMessage)
	}
	wantKC, err := params.rootContext(root.origin, root.WalletInstanceID, root.Rho, root.ChainCode)
	if err != nil {
		return nil, err
	}
	if wantKC != root.KeyContext {
		return nil, fmt.Errorf("%w: root KeyShare keyContext mismatch", ErrInvalidMessage)
	}
	pathBytes, err := EncodePathBytes(path)
	if err != nil {
		return nil, err
	}

	rhoPath := params.derivedRho(root.KeyContext, pathBytes)

	ds := &deriveSession{
		root:      root,
		params:    params,
		path:      append([]uint32(nil), path...),
		pathBytes: pathBytes,
		sessionID: sessionID,
		rhoPath:   rhoPath,
	}
	if err := ds.sampleChildShare(); err != nil {
		ds.abort()
		return nil, err
	}
	matA := params.scheme.ExpandA(ds.rhoPath)
	ds.myT = computePublicT(matA, ds.s1Share, ds.s2Share)
	return ds, nil
}

func (d *deriveSession) Zeroize() {
	if d == nil {
		return
	}
	ring.ZeroizeIntVec(d.s1Share)
	ring.ZeroizeIntVec(d.s2Share)
	clear(d.prfKey[:])
	clear(d.saltT[:])
	d.aborted = true
}

func (d *deriveSession) abort() {
	d.Zeroize()
}

func (d *deriveSession) sampleChildShare() error {
	sc := d.params.scheme
	pByte := [1]byte{byte(d.root.PartyID)}
	for ctr := uint64(0); ctr <= math.MaxUint32; ctr++ {
		var ctrBE [4]byte
		binary.BigEndian.PutUint32(ctrBE[:], uint32(ctr))

		xof := sha3.NewSHAKE256()
		_, _ = xof.Write(d.params.keyDomain("share"))
		_, _ = xof.Write(d.root.rootSeed[:])
		_, _ = xof.Write(pByte[:])
		_, _ = xof.Write(d.root.KeyContext[:])
		_, _ = xof.Write(d.rhoPath[:])
		_, _ = xof.Write(d.pathBytes)
		_, _ = xof.Write(ctrBE[:])

		s1, s2, prfK, err := ring.SampleShareFromXOF(xof, sc.K, sc.L, int(d.params.EtaShare))
		if err != nil {
			ring.ZeroizeIntVec(s1)
			ring.ZeroizeIntVec(s2)
			clear(prfK[:])
			return err
		}
		if ring.PassesSpectralScreening(s1, s2, int(d.params.Nu), sc.Tau, int(d.params.BMax)) {
			d.s1Share = s1
			d.s2Share = s2
			d.prfKey = prfK
			d.pathCtr = uint32(ctr)
			clear(prfK[:])
			return nil
		}
		ring.ZeroizeIntVec(s1)
		ring.ZeroizeIntVec(s2)
		clear(prfK[:])
	}
	return ErrCounterOverflow
}

func (d *deriveSession) comTForParty(party PartyID, salt, packedT []byte) (com [64]byte) {
	pByte := [1]byte{byte(party)}
	shake256Fixed(
		com[:],
		d.params.keyDomain("hd-p1"),
		d.root.KeyContext[:],
		d.pathBytes,
		d.sessionID[:],
		pByte[:],
		salt,
		packedT,
	)
	return com
}

func (d *deriveSession) Phase1CommitT() (RoundMessage, error) {
	if d.aborted {
		return RoundMessage{}, ErrSessionTerminated
	}
	if d.step != 0 {
		return RoundMessage{}, fmt.Errorf("%w: derive Phase1 already executed", ErrInvalidMessage)
	}
	if _, err := rand.Read(d.saltT[:]); err != nil {
		d.abort()
		return RoundMessage{}, err
	}
	packedT := d.params.scheme.PackModQ(d.myT)
	com := d.comTForParty(d.root.PartyID, d.saltT[:], packedT)
	d.comT[int(d.root.PartyID)-1] = com
	d.step = 1

	payload := make([]byte, 64)
	copy(payload, com[:])
	return RoundMessage{
		SessionID: d.sessionID,
		From:      d.root.PartyID,
		Phase:     derivePhase1CommitT,
		Payload:   payload,
	}, nil
}

func (d *deriveSession) Phase2RevealT(p1 [2]RoundMessage) (RoundMessage, error) {
	if d.aborted {
		return RoundMessage{}, ErrSessionTerminated
	}
	if d.step != 1 {
		return RoundMessage{}, fmt.Errorf("%w: derive Phase2 out of order", ErrInvalidMessage)
	}
	ordered, err := validatePeerMessages(d.sessionID, d.root.PartyID, derivePhase1CommitT, p1)
	if err != nil {
		return RoundMessage{}, err
	}
	for _, m := range ordered {
		if len(m.Payload) != 64 {
			d.abort()
			return RoundMessage{}, &IdentifiableAbortError{Party: m.From, Reason: "invalid derive Phase 1 commitment length"}
		}
		copy(d.comT[int(m.From)-1][:], m.Payload)
	}

	shake256Fixed(
		d.echoTCom[:],
		d.params.keyDomain("hd-echo"),
		d.root.KeyContext[:],
		d.pathBytes,
		d.sessionID[:],
		d.comT[0][:],
		d.comT[1][:],
		d.comT[2][:],
	)
	d.step = 2

	sc := d.params.scheme
	packedT := sc.PackModQ(d.myT)
	payload := make([]byte, sc.PackedModQSize+32+64)
	copy(payload[:sc.PackedModQSize], packedT)
	copy(payload[sc.PackedModQSize:sc.PackedModQSize+32], d.saltT[:])
	copy(payload[sc.PackedModQSize+32:], d.echoTCom[:])
	return RoundMessage{
		SessionID: d.sessionID,
		From:      d.root.PartyID,
		Phase:     derivePhase2RevealT,
		Payload:   payload,
	}, nil
}

func (d *deriveSession) Finalize(p2 [2]RoundMessage) (*KeyShare, error) {
	if d.aborted {
		return nil, ErrSessionTerminated
	}
	if d.step != 2 {
		return nil, fmt.Errorf("%w: derive Finalize out of order", ErrInvalidMessage)
	}
	ordered, err := validatePeerMessages(d.sessionID, d.root.PartyID, derivePhase2RevealT, p2)
	if err != nil {
		return nil, err
	}

	sc := d.params.scheme
	var partyPublicT [3]ring.Vec
	partyPublicT[int(d.root.PartyID)-1] = d.myT

	wantLen := sc.PackedModQSize + 32 + 64
	for _, m := range ordered {
		if len(m.Payload) != wantLen {
			d.abort()
			return nil, &IdentifiableAbortError{Party: m.From, Reason: "invalid derive Phase 2 payload length"}
		}
		var peerEcho [64]byte
		copy(peerEcho[:], m.Payload[sc.PackedModQSize+32:])
		if peerEcho != d.echoTCom {
			d.abort()
			return nil, ErrEquivocationDetected
		}
		packedT := m.Payload[:sc.PackedModQSize]
		salt := m.Payload[sc.PackedModQSize : sc.PackedModQSize+32]
		gotCom := d.comTForParty(m.From, salt, packedT)
		if gotCom != d.comT[int(m.From)-1] {
			d.abort()
			return nil, &IdentifiableAbortError{Party: m.From, Reason: "derive Phase 2 T commitment mismatch"}
		}
		peerT, err := sc.UnpackModQ(packedT)
		if err != nil {
			d.abort()
			return nil, &IdentifiableAbortError{Party: m.From, Reason: "non-canonical derive Phase 2 T encoding"}
		}
		partyPublicT[int(m.From)-1] = peerT
	}

	d.step = 3
	ks, err := buildKeyShare(
		d.params,
		KeyOriginModeADerive,
		d.root.WalletInstanceID,
		d.root.PartyID,
		d.pathCtr,
		d.path,
		d.pathBytes,
		d.rhoPath,
		d.root.ChainCode,
		d.root.KeyContext,
		d.s1Share,
		d.s2Share,
		d.prfKey,
		false,
		[32]byte{},
		partyPublicT,
	)
	d.Zeroize()
	return ks, err
}

// RecoverDerivedShare deterministically recovers a v1 child KeyShare directly from the persisted
// ShareCtr (pathCtr) without relying on re-running float64 FFT screening (§3.3, §6).
func RecoverDerivedShare(
	profile Profile,
	walletInstanceID []byte,
	partyID PartyID,
	rootSeed [32]byte,
	rootKeyContext, chainCode [32]byte,
	path []uint32,
	pathCtr uint32,
	partyPublicT [3]ring.Vec,
) (*KeyShare, error) {
	defer clear(rootSeed[:])

	if len(path) == 0 {
		return nil, ErrEmptyPath
	}
	params, err := GetParams(profile)
	if err != nil {
		return nil, err
	}
	return recoverDerivedShare(params, walletInstanceID, partyID, rootSeed, rootKeyContext, chainCode, path, pathCtr, partyPublicT)
}

// RecoverDerivedShareV2 verifies the root identity and restores the saved child counter.
func RecoverDerivedShareV2(meta RecoveryContextV2, partyID PartyID, rootSeed [32]byte, path []uint32, pathCtr uint32, partyPublicT [3]ring.Vec) (*KeyShare, error) {
	defer clear(rootSeed[:])
	p, err := meta.params()
	if err != nil {
		return nil, err
	}
	return recoverDerivedShare(p, meta.WalletInstanceID, partyID, rootSeed, meta.KeyContext, meta.ChainCode, path, pathCtr, partyPublicT)
}

func recoverDerivedShare(params ProfileParams, walletInstanceID []byte, partyID PartyID, rootSeed, rootKeyContext, chainCode [32]byte, path []uint32, pathCtr uint32, partyPublicT [3]ring.Vec) (*KeyShare, error) {
	defer clear(rootSeed[:])
	sc := params.scheme
	if !partyID.Valid() {
		return nil, fmt.Errorf("%w: invalid partyID %d", ErrInvalidMessage, partyID)
	}
	if len(partyPublicT[int(partyID)-1]) != sc.K {
		return nil, fmt.Errorf("%w: partyPublicT length mismatch for profile", ErrInvalidMessage)
	}
	pathBytes, err := EncodePathBytes(path)
	if err != nil {
		return nil, err
	}

	rhoPath := params.derivedRho(rootKeyContext, pathBytes)

	pByte := [1]byte{byte(partyID)}
	var ctrBE [4]byte
	binary.BigEndian.PutUint32(ctrBE[:], pathCtr)

	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(params.keyDomain("share"))
	_, _ = xof.Write(rootSeed[:])
	_, _ = xof.Write(pByte[:])
	_, _ = xof.Write(rootKeyContext[:])
	_, _ = xof.Write(rhoPath[:])
	_, _ = xof.Write(pathBytes)
	_, _ = xof.Write(ctrBE[:])

	s1, s2, prfKey, err := ring.SampleShareFromXOF(xof, sc.K, sc.L, int(params.EtaShare))
	defer func() {
		ring.ZeroizeIntVec(s1)
		ring.ZeroizeIntVec(s2)
		clear(prfKey[:])
	}()
	if err != nil {
		return nil, err
	}
	matA := sc.ExpandA(rhoPath)
	tRecomp := computePublicT(matA, s1, s2)
	if !ring.VecEqual(tRecomp, partyPublicT[int(partyID)-1]) {
		return nil, fmt.Errorf("%w: recovered derived share T mismatch at pathCtr=%d", ErrInvalidMessage, pathCtr)
	}

	return buildKeyShare(
		params,
		KeyOriginModeADerive,
		walletInstanceID,
		partyID,
		pathCtr,
		path,
		pathBytes,
		rhoPath,
		chainCode,
		rootKeyContext,
		s1,
		s2,
		prfKey,
		false,
		[32]byte{},
		partyPublicT,
	)
}
