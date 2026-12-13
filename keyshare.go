package mldsa

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

const (
	keyShareMagic      = "MLDSAKS1"
	extendedKeyMagicV2 = "MLDSAXK2"
	extendedKeyMagic   = "MLDSAXK1"
)

// KeyOrigin identifies how a KeyShare was created.
type KeyOrigin uint8

const (
	KeyOriginModeADKG    KeyOrigin = 1 // Dealerless 3-of-3 DKG root share
	KeyOriginModeADerive KeyOrigin = 2 // Hardened path derivation child share
	KeyOriginModeBImport KeyOrigin = 3 // Trusted Dealer split / external standard SK import (disabled in default production builds; requires -tags mldsa_testing)
)

// Valid reports whether o is a recognized KeyOrigin.
func (o KeyOrigin) Valid() bool {
	return o >= KeyOriginModeADKG && o <= KeyOriginModeBImport
}

func allowsModeB(p Profile) bool {
	return p == MLDSA44 || p == MLDSA65Default
}

// KeyShare stores one party's local secret share and immutable public context (§4.3).
// Because KeyShare holds slice-backed secret and public vectors, do not shallow-copy
// it by value (*share); callers needing an independent copy must use MarshalBinary
// and UnmarshalKeyShare.
type KeyShare struct {
	key keySuite
	// Secret fields (encrypted at rest by host via MarshalBinary; cleared via Zeroize).
	s1Share     ring.IntVec
	s2Share     ring.IntVec
	prfKeyShare [32]byte
	rootSeed    [32]byte
	hasRootSeed bool

	// Public metadata & context.
	Profile          Profile
	origin           KeyOrigin
	SuiteID          [59]byte
	ParameterHash    [32]byte
	WalletInstanceID []byte
	OrderedPartyIDs  [3]PartyID
	PartyID          PartyID
	ShareCtr         uint32 // rootCtr for Mode A root shares, pathCtr for Mode A derived child shares, 0 for Mode B
	Path             []uint32
	PathBytes        []byte
	Rho              [32]byte
	ChainCode        [32]byte
	KeyContext       [32]byte
	T1               ring.Vec
	T0               ring.IntVec
	TR               [64]byte
	PK               []byte // v0.5 API Breaking: variable length (1312B ML-DSA-44 / 1952B ML-DSA-65)
	PKHash           [64]byte
	PartyPublicT     [3]ring.Vec
}

// Zeroize overwrites all sensitive secret fields held in KeyShare.
func (k *KeyShare) Zeroize() {
	if k == nil {
		return
	}
	ring.ZeroizeIntVec(k.s1Share)
	ring.ZeroizeIntVec(k.s2Share)
	clear(k.prfKeyShare[:])
	clear(k.rootSeed[:])
	k.hasRootSeed = false
}

// PublicKeyBytes returns a defensive copy of the FIPS 204 public key bytes
// (1312 bytes for ML-DSA-44, 1952 bytes for ML-DSA-65).
func (k *KeyShare) PublicKeyBytes() []byte {
	if k == nil {
		return nil
	}
	out := make([]byte, len(k.PK))
	copy(out, k.PK)
	return out
}

// HasRootSeed reports whether deterministic chainPath derivation is enabled for this share.
func (k *KeyShare) HasRootSeed() bool {
	return k != nil && k.hasRootSeed
}

// Origin returns how this KeyShare was created (Mode A DKG, Mode A Derive, or Mode B Import).
func (k *KeyShare) Origin() KeyOrigin {
	if k == nil {
		return 0
	}
	return k.origin
}

func regenerateRootShareFromSeed(params ProfileParams, partyID PartyID, keyContext, rootSeed [32]byte, shareCtr uint32) (s1, s2 ring.IntVec, prfKey [32]byte, err error) {
	defer clear(rootSeed[:])

	pByte := [1]byte{byte(partyID)}
	rootTag := appendUint32BE(nil, 4)
	rootTag = append(rootTag, []byte("root")...)
	var ctrBE [4]byte
	binary.BigEndian.PutUint32(ctrBE[:], shareCtr)

	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(params.keyDomain("share"))
	_, _ = xof.Write(rootSeed[:])
	_, _ = xof.Write(pByte[:])
	_, _ = xof.Write(keyContext[:])
	_, _ = xof.Write(rootTag)
	_, _ = xof.Write(ctrBE[:])

	return ring.SampleShareFromXOF(xof, params.scheme.K, params.scheme.L, int(params.EtaShare))
}

func computeKeyContext(suiteID [59]byte, walletID []byte, rho, chainCode [32]byte) (kc [32]byte, err error) {
	walletPrefixed, err := encodeLenPrefixedBytes(walletID)
	if err != nil {
		return kc, err
	}
	shake256Fixed(
		kc[:],
		[]byte("mldsa-tss/key-ctx/v4"),
		suiteID[:],
		walletPrefixed,
		orderedPartyIDsBytes,
		rho[:],
		chainCode[:],
	)
	return kc, nil
}

func validateCanonicalPathBytes(pathBytes []byte) (path []uint32, isRoot bool, err error) {
	if bytes.Equal(pathBytes, rootPathBytes) {
		return nil, true, nil
	}
	if len(pathBytes) < 8 || len(pathBytes)%4 != 0 {
		return nil, false, fmt.Errorf("%w: non-canonical PathBytes length %d", ErrInvalidMessage, len(pathBytes))
	}
	n := binary.BigEndian.Uint32(pathBytes[:4])
	if n == 0 || uint64(4)+4*uint64(n) != uint64(len(pathBytes)) {
		return nil, false, fmt.Errorf("%w: non-canonical PathBytes element count", ErrInvalidMessage)
	}
	path = make([]uint32, n)
	for i := uint32(0); i < n; i++ {
		off := 4 + 4*int(i)
		path[i] = binary.BigEndian.Uint32(pathBytes[off : off+4])
	}
	return path, false, nil
}

func validateKeyShareDimensions(k *KeyShare, sc fips204.Scheme) error {
	if len(k.s1Share) != sc.L || len(k.s2Share) != sc.K || len(k.T1) != sc.K || len(k.T0) != sc.K || len(k.PK) != sc.PublicKeySize {
		return fmt.Errorf("%w: KeyShare vector/PK dimensions mismatch profile", ErrInvalidMessage)
	}
	for pIdx := 0; pIdx < 3; pIdx++ {
		if len(k.PartyPublicT[pIdx]) != sc.K {
			return fmt.Errorf("%w: KeyShare PartyPublicT[%d] dimensions mismatch profile", ErrInvalidMessage, pIdx)
		}
	}
	return nil
}

// meetsEnergyBound checks G-02 §4.7 (E) after sampling or coefficient validation.
// For Default, U1 + 36 U2 <= 5120 + 36*6144. Both products fit in uint64.
func (p ProfileParams) meetsEnergyBound(s1, s2 ring.IntVec) bool {
	squares := func(v ring.IntVec) uint64 {
		var sum uint64
		for i := range v {
			for j := range v[i] {
				x := int64(v[i][j])
				sum += uint64(x * x)
			}
		}
		return sum
	}
	nu, b, w := uint64(p.Nu), uint64(p.BMax), uint64(p.scheme.Tau)
	return 2*w*(squares(s1)+nu*nu*squares(s2)) <= nu*nu*b*b
}

func (p ProfileParams) allowsShareEnergy(s1, s2 ring.IntVec) bool {
	return p.key.format != KeyFormatV2 || p.screeningID() != energyScreeningID || p.meetsEnergyBound(s1, s2)
}

// Only fresh candidates run the FFT. A rejection advances the existing counter.
func (p ProfileParams) passesShareScreening(s1, s2 ring.IntVec) bool {
	return ring.PassesSpectralScreening(s1, s2, int(p.Nu), p.scheme.Tau, int(p.BMax)) &&
		p.allowsShareEnergy(s1, s2)
}

func (p ProfileParams) validateShareBounds(s1, s2 ring.IntVec) error {
	if ring.InfNormIntVec(s1) > int64(p.EtaShare) || ring.InfNormIntVec(s2) > int64(p.EtaShare) {
		return fmt.Errorf("%w: KeyShare secret exceeds profile eta_share", ErrInvalidMessage)
	}
	if !p.allowsShareEnergy(s1, s2) {
		return fmt.Errorf("%w: KeyShare exceeds profile energy bound", ErrInvalidMessage)
	}
	return nil
}

func validateKeyShareForUse(k *KeyShare, requireExplicitPathBytes bool) (ProfileParams, []byte, bool, error) {
	if k == nil {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: nil KeyShare", ErrInvalidMessage)
	}
	params, err := paramsForFormat(k.Profile, k.key.format)
	if err != nil {
		return ProfileParams{}, nil, false, err
	}
	sc := params.scheme
	if !k.origin.Valid() || !k.PartyID.Valid() {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: invalid Origin or PartyID in KeyShare", ErrInvalidMessage)
	}
	if k.origin == KeyOriginModeBImport && !modeBEnabled {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: %w", ErrInvalidMessage, ErrModeBDisabled)
	}
	if k.key != params.key || (k.key.format == KeyFormatV2 && k.origin == KeyOriginModeBImport) || k.OrderedPartyIDs != orderedPartyIDsFixed || k.SuiteID != params.SuiteID || k.ParameterHash != params.ParameterHash {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: KeyShare suite or party metadata mismatch", ErrInvalidMessage)
	}
	if err := validateKeyShareDimensions(k, sc); err != nil {
		return ProfileParams{}, nil, false, err
	}
	pathBytes := k.PathBytes
	if !requireExplicitPathBytes && len(pathBytes) == 0 && len(k.Path) == 0 {
		pathBytes = rootPathBytes
	}
	pathFromBytes, isRoot, err := validateCanonicalPathBytes(pathBytes)
	if err != nil {
		return ProfileParams{}, nil, false, err
	}
	if !slices.Equal(k.Path, pathFromBytes) {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: KeyShare Path and PathBytes mismatch", ErrInvalidMessage)
	}
	if (k.origin == KeyOriginModeADerive) == isRoot {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: KeyShare Origin %d inconsistent with PathBytes", ErrInvalidMessage, k.origin)
	}
	if k.origin == KeyOriginModeBImport && (!allowsModeB(k.Profile) || !isRoot || k.hasRootSeed || k.ShareCtr != 0) {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: invalid Mode B KeyShare metadata", ErrInvalidMessage)
	}
	if k.hasRootSeed && k.origin != KeyOriginModeADKG {
		return ProfileParams{}, nil, false, fmt.Errorf("%w: rootSeed only permitted on Mode A root KeyShare", ErrInvalidMessage)
	}
	if err := params.validateShareBounds(k.s1Share, k.s2Share); err != nil {
		return ProfileParams{}, nil, false, err
	}
	return params, pathBytes, isRoot, nil
}

// MarshalBinary encodes KeyShare into a versioned canonical binary format (§4.3).
// Hosts MUST store the returned bytes under authenticated encryption (AEAD, e.g., AES-256-GCM or ChaCha20-Poly1305),
// because unmarshaling checks individual share algebra/PK/TR rather than peer T low 13 bits or derived-child metadata bindings.
func (k *KeyShare) MarshalBinary() ([]byte, error) {
	params, _, _, err := validateKeyShareForUse(k, true)
	if err != nil {
		return nil, err
	}
	sc := params.scheme

	walletPrefixed, err := encodeLenPrefixedBytes(k.WalletInstanceID)
	if err != nil {
		return nil, err
	}
	pathPrefixed, err := encodeLenPrefixedBytes(k.PathBytes)
	if err != nil {
		return nil, err
	}

	var flags byte
	seedLen := 0
	if k.hasRootSeed {
		flags |= 0x01
		seedLen = 32
	}

	totalLen := len(keyShareMagic) + 1 + 1 + 1 + 1 + 1 + 4 +
		len(walletPrefixed) + len(pathPrefixed) +
		32 + 32 + 32 + sc.PublicKeySize + 64 +
		3*sc.PackedModQSize +
		sc.L*ring.N + sc.K*ring.N + 32 + seedLen

	if k.key.format == KeyFormatV2 {
		totalLen += 64
	}
	buf := make([]byte, 0, totalLen)
	buf = append(buf, keyShareMagic...)
	buf = append(buf, k.key.format, byte(k.Profile), byte(k.origin))
	if k.key.format == KeyFormatV2 {
		buf = append(buf, k.key.id[:]...)
		buf = append(buf, k.key.hash[:]...)
	}
	buf = append(buf, byte(k.PartyID), flags)
	buf = appendUint32BE(buf, k.ShareCtr)
	buf = append(buf, walletPrefixed...)
	buf = append(buf, pathPrefixed...)
	buf = append(buf, k.Rho[:]...)
	buf = append(buf, k.ChainCode[:]...)
	buf = append(buf, k.KeyContext[:]...)
	buf = append(buf, k.PK...)
	buf = append(buf, k.TR[:]...)
	for pIdx := 0; pIdx < 3; pIdx++ {
		buf = append(buf, sc.PackModQ(k.PartyPublicT[pIdx])...)
	}
	for a := 0; a < sc.L; a++ {
		for u := 0; u < ring.N; u++ {
			buf = append(buf, byte(int8(k.s1Share[a][u])))
		}
	}
	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			buf = append(buf, byte(int8(k.s2Share[b][u])))
		}
	}
	buf = append(buf, k.prfKeyShare[:]...)
	if k.hasRootSeed {
		buf = append(buf, k.rootSeed[:]...)
	}
	return buf, nil
}

// UnmarshalKeyShare decodes a versioned KeyShare serialized by MarshalBinary and strictly verifies
// profile bounds, path/context derivation, A*s1 + s2 == T^(i) mod q, PK, and TR before returning (§4.3).
// Production hosts MUST authenticate and decrypt persisted blobs via AEAD prior to calling UnmarshalKeyShare.
func UnmarshalKeyShare(data []byte) (*KeyShare, error) {
	// KS2 inserts 64 suite bytes between origin and the KS1 party field.
	const minHdr = len(keyShareMagic) + 1 + 1 + 1 + 1 + 1 + 4 + 4
	if len(data) < minHdr || string(data[:len(keyShareMagic)]) != keyShareMagic {
		return nil, fmt.Errorf("%w: invalid KeyShare header", ErrInvalidMessage)
	}
	off := len(keyShareMagic)
	version := data[off]
	off++
	if version == KeyFormatV2 && len(data) < minHdr+64 {
		return nil, fmt.Errorf("%w: truncated KS2 header", ErrInvalidMessage)
	}
	prof := Profile(data[off])
	off++
	params, err := paramsForFormat(prof, version)
	if err != nil {
		return nil, err
	}
	sc := params.scheme
	origin := KeyOrigin(data[off])
	off++
	if !origin.Valid() {
		return nil, fmt.Errorf("%w: invalid KeyOrigin %d", ErrInvalidMessage, origin)
	}
	if origin == KeyOriginModeBImport && !modeBEnabled {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMessage, ErrModeBDisabled)
	}
	if version == KeyFormatV2 {
		if !params.key.validHeader(origin, data[off:]) {
			return nil, ErrSuiteMismatch
		}
		off += 64
	}
	partyID := PartyID(data[off])
	off++
	if !partyID.Valid() {
		return nil, fmt.Errorf("%w: invalid PartyID %d", ErrInvalidMessage, partyID)
	}
	flags := data[off]
	off++
	if flags&^byte(0x01) != 0 {
		return nil, fmt.Errorf("%w: invalid KeyShare flags 0x%02x", ErrInvalidMessage, flags)
	}
	hasRootSeed := (flags & 0x01) != 0
	shareCtr := binary.BigEndian.Uint32(data[off : off+4])
	off += 4

	wLen := uint64(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	if wLen > uint64(len(data)-off) || uint64(len(data)-off)-wLen < 4 {
		return nil, fmt.Errorf("%w: truncated KeyShare walletInstanceID", ErrInvalidMessage)
	}
	walletID := append([]byte(nil), data[off:off+int(wLen)]...)
	off += int(wLen)

	pLen := uint64(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4

	seedLen := uint64(0)
	if hasRootSeed {
		seedLen = 32
	}
	fixedBody := uint64(32 + 32 + 32 + sc.PublicKeySize + 64 + 3*sc.PackedModQSize + sc.L*ring.N + sc.K*ring.N + 32)
	if pLen == 0 || pLen > uint64(len(data)-off) || uint64(len(data)-off)-pLen != fixedBody+seedLen {
		return nil, fmt.Errorf("%w: invalid KeyShare length", ErrInvalidMessage)
	}
	pathBytes := append([]byte(nil), data[off:off+int(pLen)]...)
	off += int(pLen)

	path, isRoot, err := validateCanonicalPathBytes(pathBytes)
	if err != nil {
		return nil, err
	}
	if (origin == KeyOriginModeADerive) == isRoot {
		return nil, fmt.Errorf("%w: KeyShare origin %d inconsistent with PathBytes", ErrInvalidMessage, origin)
	}
	if origin == KeyOriginModeBImport && (!allowsModeB(prof) || !isRoot || hasRootSeed || shareCtr != 0) {
		return nil, fmt.Errorf("%w: invalid Mode B KeyShare fields", ErrInvalidMessage)
	}
	if hasRootSeed && origin != KeyOriginModeADKG {
		return nil, fmt.Errorf("%w: rootSeed only permitted on Mode A root KeyShare", ErrInvalidMessage)
	}

	var rho, chainCode, keyContext [32]byte
	copy(rho[:], data[off:off+32])
	off += 32
	copy(chainCode[:], data[off:off+32])
	off += 32
	copy(keyContext[:], data[off:off+32])
	off += 32

	if isRoot {
		wantKC, kcErr := params.rootContext(origin, walletID, rho, chainCode)
		if kcErr != nil {
			return nil, kcErr
		}
		if wantKC != keyContext {
			return nil, fmt.Errorf("%w: root KeyShare keyContext mismatch", ErrInvalidMessage)
		}
	} else {
		if params.derivedRho(keyContext, pathBytes) != rho {
			return nil, fmt.Errorf("%w: child KeyShare rho mismatch", ErrInvalidMessage)
		}
	}

	storedPK := append([]byte(nil), data[off:off+sc.PublicKeySize]...)
	off += sc.PublicKeySize

	var storedTR [64]byte
	copy(storedTR[:], data[off:off+64])
	off += 64

	var partyPublicT [3]ring.Vec
	for pIdx := 0; pIdx < 3; pIdx++ {
		tVec, uErr := sc.UnpackModQ(data[off : off+sc.PackedModQSize])
		if uErr != nil {
			return nil, fmt.Errorf("%w: non-canonical PartyPublicT[%d]: %v", ErrInvalidMessage, pIdx, uErr)
		}
		partyPublicT[pIdx] = tVec
		off += sc.PackedModQSize
	}

	s1 := make(ring.IntVec, sc.L)
	s2 := make(ring.IntVec, sc.K)
	var prfKey, rootSeed [32]byte
	ok := false
	defer func() {
		if !ok {
			ring.ZeroizeIntVec(s1)
			ring.ZeroizeIntVec(s2)
			clear(prfKey[:])
			clear(rootSeed[:])
		}
	}()

	for a := 0; a < sc.L; a++ {
		for u := 0; u < ring.N; u++ {
			s1[a][u] = int32(int8(data[off]))
			off++
		}
	}
	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			s2[b][u] = int32(int8(data[off]))
			off++
		}
	}
	if err := params.validateShareBounds(s1, s2); err != nil {
		return nil, err
	}
	copy(prfKey[:], data[off:off+32])
	off += 32
	if hasRootSeed {
		copy(rootSeed[:], data[off:off+32])
		s1Rec, s2Rec, prfRec, rErr := regenerateRootShareFromSeed(params, partyID, keyContext, rootSeed, shareCtr)
		matched := rErr == nil && ring.IntVecEqual(s1Rec, s1) && ring.IntVecEqual(s2Rec, s2) && prfRec == prfKey
		ring.ZeroizeIntVec(s1Rec)
		ring.ZeroizeIntVec(s2Rec)
		clear(prfRec[:])
		if rErr != nil {
			return nil, rErr
		}
		if !matched {
			return nil, fmt.Errorf("%w: KeyShare rootSeed does not regenerate share at ShareCtr=%d", ErrInvalidMessage, shareCtr)
		}
	}

	matA := sc.ExpandA(rho)
	if !ring.VecEqual(computePublicT(matA, s1, s2), partyPublicT[int(partyID)-1]) {
		return nil, fmt.Errorf("%w: KeyShare fails A*s1 + s2 == T^(%d) mod q", ErrInvalidMessage, partyID)
	}

	tAgg := make(ring.Vec, sc.K)
	for pIdx := 0; pIdx < 3; pIdx++ {
		tAgg = ring.VecAddModQ(tAgg, partyPublicT[pIdx])
	}
	t1 := make(ring.Vec, sc.K)
	t0 := make(ring.IntVec, sc.K)
	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1[b][u], t0[b][u] = fips204.Power2Round(tAgg[b][u])
		}
	}
	pkRecomp, err := sc.PackPublicKey(rho, t1)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pkRecomp, storedPK) {
		return nil, fmt.Errorf("%w: KeyShare PK does not match aggregated PartyPublicT", ErrInvalidMessage)
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp)
	if trRecomp != storedTR {
		return nil, fmt.Errorf("%w: KeyShare TR does not match SHAKE256(PK)", ErrInvalidMessage)
	}

	ks := &KeyShare{
		key:              params.key,
		s1Share:          s1,
		s2Share:          s2,
		prfKeyShare:      prfKey,
		hasRootSeed:      hasRootSeed,
		Profile:          params.Profile,
		origin:           origin,
		SuiteID:          params.SuiteID,
		ParameterHash:    params.ParameterHash,
		WalletInstanceID: walletID,
		OrderedPartyIDs:  orderedPartyIDsFixed,
		PartyID:          partyID,
		ShareCtr:         shareCtr,
		Path:             path,
		PathBytes:        pathBytes,
		Rho:              rho,
		ChainCode:        chainCode,
		KeyContext:       keyContext,
		T1:               t1,
		T0:               t0,
		TR:               trRecomp,
		PK:               pkRecomp,
		PKHash:           trRecomp,
		PartyPublicT:     partyPublicT,
	}
	if hasRootSeed {
		ks.rootSeed = rootSeed
	}
	ok = true
	return ks, nil
}

// ExtendedRecoveryKey holds combined secret material when summed shares exceed standard Eta
// (e.g., MLDSA44 or MLDSA65Default where s in [-6, 6]), supporting lossless 3-of-3 offline recovery export (§5).
//
// Security Boundary: ExtendedRecoveryKey contains the COMPLETE reconstructed signing key (S1, S2, K),
// NOT a threshold share. Online signing nodes MUST NOT construct or retain it; call Zeroize() immediately
// after serialization, and hosts MUST encrypt serialized MLDSAXK1 blobs via AEAD with authenticated context
// (binding tenant/wallet/key/format). AEAD provides confidentiality and ciphertext integrity only, NOT anti-rollback.
type ExtendedRecoveryKey struct {
	key        keySuite
	origin     KeyOrigin
	Profile    Profile
	KeyContext [32]byte
	PathBytes  []byte
	Rho        [32]byte
	K          [32]byte
	TR         [64]byte
	S1         ring.IntVec
	S2         ring.IntVec
	T0         ring.IntVec
}

// Zeroize clears secret fields inside ExtendedRecoveryKey.
func (e *ExtendedRecoveryKey) Zeroize() {
	if e == nil {
		return
	}
	ring.ZeroizeIntVec(e.S1)
	ring.ZeroizeIntVec(e.S2)
	clear(e.K[:])
}

// MarshalBinary encodes ExtendedRecoveryKey using canonical signed-int8 shares and int16LE t0.
// Security Boundary: Hosts MUST store the returned MLDSAXK1 bytes under authenticated encryption (AEAD,
// e.g., AES-256-GCM or ChaCha20-Poly1305) bound to tenant/wallet/key/format context. This format holds the
// full private key (higher sensitivity than a single KeyShare); AEAD does NOT prevent storage rollback or snapshot replay.
func (e *ExtendedRecoveryKey) MarshalBinary() ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil ExtendedRecoveryKey", ErrInvalidMessage)
	}
	params, err := paramsForFormat(e.Profile, e.key.format)
	if err != nil {
		return nil, err
	}
	sc := params.scheme
	if len(e.S1) != sc.L || len(e.S2) != sc.K || len(e.T0) != sc.K {
		return nil, fmt.Errorf("%w: ExtendedRecoveryKey dimensions mismatch profile", ErrInvalidMessage)
	}
	_, isRoot, err := validateCanonicalPathBytes(e.PathBytes)
	if err != nil {
		return nil, err
	}
	pathPrefixed, err := encodeLenPrefixedBytes(e.PathBytes)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if e.key != params.key {
		return nil, ErrSuiteMismatch
	}
	if e.key.format == KeyFormatV2 {
		if (isRoot && e.origin != KeyOriginModeADKG) || (!isRoot && e.origin != KeyOriginModeADerive) {
			return nil, ErrInvalidMessage
		}
		buf.WriteString(extendedKeyMagicV2)
		buf.WriteByte(byte(e.Profile))
		buf.WriteByte(byte(e.origin))
		buf.Write(e.key.id[:])
		buf.Write(e.key.hash[:])
	} else {
		buf.WriteString(extendedKeyMagic)
		buf.WriteByte(byte(e.Profile))
	}
	buf.Write(e.KeyContext[:])
	buf.Write(pathPrefixed)
	buf.Write(e.Rho[:])
	buf.Write(e.K[:])
	buf.Write(e.TR[:])

	maxS := int32(3 * params.EtaShare)
	writeInt8Vec := func(c int32) error {
		if c < -maxS || c > maxS || c < -127 || c > 127 {
			return fmt.Errorf("mldsa: extended coeff %d out of [-%d, %d] range", c, maxS, maxS)
		}
		buf.WriteByte(byte(int8(c)))
		return nil
	}
	for i := 0; i < sc.L; i++ {
		for u := 0; u < ring.N; u++ {
			if err := writeInt8Vec(e.S1[i][u]); err != nil {
				return nil, err
			}
		}
	}
	for i := 0; i < sc.K; i++ {
		for u := 0; u < ring.N; u++ {
			if err := writeInt8Vec(e.S2[i][u]); err != nil {
				return nil, err
			}
		}
	}
	var le2 [2]byte
	for i := 0; i < sc.K; i++ {
		for u := 0; u < ring.N; u++ {
			if e.T0[i][u] <= -(1<<12) || e.T0[i][u] > (1<<12) {
				return nil, fmt.Errorf("mldsa: extended t0 coeff %d out of (-4096, 4096]", e.T0[i][u])
			}
			binary.LittleEndian.PutUint16(le2[:], uint16(int16(e.T0[i][u])))
			buf.Write(le2[:])
		}
	}
	return buf.Bytes(), nil
}

// UnmarshalExtendedRecoveryKey decodes a serialized ExtendedRecoveryKey and strictly validates
// canonical PathBytes, signed coefficient bounds ([-3*eta_share, +3*eta_share], t0 in (-4096, 4096]),
// child rho derivation, and algebraic consistency with T0 and TR.
// Security Boundary: Hosts MUST authenticate and decrypt persisted MLDSAXK1 blobs via AEAD prior to calling
// UnmarshalExtendedRecoveryKey; root KeyContext cannot be recomputed from MLDSAXK1 alone (missing wallet/chainCode).
func UnmarshalExtendedRecoveryKey(data []byte) (*ExtendedRecoveryKey, error) {
	const minHdr = len(extendedKeyMagic) + 1 + 32 + 4
	if len(data) < minHdr {
		return nil, ErrInvalidMessage
	}
	off := len(extendedKeyMagic)
	var format uint8
	switch string(data[:off]) {
	case extendedKeyMagic:
		format = KeyFormatV1
	case extendedKeyMagicV2:
		if len(data) < minHdr+65 {
			return nil, ErrInvalidMessage
		}
		format = KeyFormatV2
	default:
		return nil, ErrInvalidMessage
	}
	prof := Profile(data[off])
	off++
	params, err := paramsForFormat(prof, format)
	if err != nil {
		return nil, err
	}
	var origin KeyOrigin
	if format == KeyFormatV2 {
		origin = KeyOrigin(data[off])
		off++
		if !params.key.validHeader(origin, data[off:]) {
			return nil, ErrSuiteMismatch
		}
		off += 64
	}
	sc := params.scheme
	out := &ExtendedRecoveryKey{Profile: prof, key: params.key, origin: origin, S1: make(ring.IntVec, sc.L), S2: make(ring.IntVec, sc.K), T0: make(ring.IntVec, sc.K)}
	ok := false
	defer func() {
		if !ok {
			out.Zeroize()
		}
	}()

	copy(out.KeyContext[:], data[off:off+32])
	off += 32

	pLen := uint64(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	bodyFixed := uint64(32 + 32 + 64 + sc.L*ring.N + sc.K*ring.N + sc.K*ring.N*2)
	if pLen == 0 || pLen > uint64(len(data)-off) || uint64(len(data)-off)-pLen != bodyFixed {
		return nil, errors.New("mldsa: invalid extended recovery key length")
	}
	out.PathBytes = append([]byte(nil), data[off:off+int(pLen)]...)
	off += int(pLen)

	_, isRoot, err := validateCanonicalPathBytes(out.PathBytes)
	if err != nil {
		return nil, err
	}

	copy(out.Rho[:], data[off:off+32])
	off += 32
	if format == KeyFormatV2 && (origin == KeyOriginModeADKG) != isRoot {
		return nil, ErrInvalidMessage
	}
	if !isRoot && params.derivedRho(out.KeyContext, out.PathBytes) != out.Rho {
		return nil, fmt.Errorf("%w: extended recovery key child rho mismatch", ErrInvalidMessage)
	}
	copy(out.K[:], data[off:off+32])
	off += 32
	copy(out.TR[:], data[off:off+64])
	off += 64

	maxS := int32(3 * params.EtaShare)
	for i := 0; i < sc.L; i++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int8(data[off]))
			off++
			if c < -maxS || c > maxS {
				return nil, fmt.Errorf("mldsa: extended s1 coeff %d out of [-%d, %d]", c, maxS, maxS)
			}
			out.S1[i][u] = c
		}
	}
	for i := 0; i < sc.K; i++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int8(data[off]))
			off++
			if c < -maxS || c > maxS {
				return nil, fmt.Errorf("mldsa: extended s2 coeff %d out of [-%d, %d]", c, maxS, maxS)
			}
			out.S2[i][u] = c
		}
	}
	for i := 0; i < sc.K; i++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int16(binary.LittleEndian.Uint16(data[off : off+2])))
			off += 2
			if c <= -(1<<12) || c > (1<<12) {
				return nil, fmt.Errorf("mldsa: extended t0 coeff %d out of (-4096, 4096]", c)
			}
			out.T0[i][u] = c
		}
	}

	matA := sc.ExpandA(out.Rho)
	tFull := computePublicT(matA, out.S1, out.S2)
	t1Recomp := make(ring.Vec, sc.K)
	t0Recomp := make(ring.IntVec, sc.K)
	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1Recomp[b][u], t0Recomp[b][u] = fips204.Power2Round(tFull[b][u])
		}
	}
	if !ring.IntVecEqual(t0Recomp, out.T0) {
		return nil, fmt.Errorf("%w: extended recovery key t0 algebraic mismatch", ErrInvalidMessage)
	}
	pkRecomp, err := sc.PackPublicKey(out.Rho, t1Recomp)
	if err != nil {
		return nil, err
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp)
	if trRecomp != out.TR {
		return nil, fmt.Errorf("%w: extended recovery key tr mismatch", ErrInvalidMessage)
	}

	ok = true
	return out, nil
}

func combineAndVerifyShares(shares [3]*KeyShare) ([3]*KeyShare, ProfileParams, ring.IntVec, ring.IntVec, [32]byte, error) {
	var ordered [3]*KeyShare
	for _, sh := range shares {
		if sh == nil || !sh.PartyID.Valid() {
			return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, fmt.Errorf("%w: missing or invalid party share", ErrInvalidMessage)
		}
		idx := int(sh.PartyID) - 1
		if ordered[idx] != nil {
			return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, fmt.Errorf("%w: duplicate party ID %d", ErrInvalidMessage, sh.PartyID)
		}
		ordered[idx] = sh
	}

	ref := ordered[0]
	params, pathBytes, isRoot, err := validateKeyShareForUse(ref, false)
	if err != nil {
		return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, err
	}
	sc := params.scheme
	if isRoot {
		wantKC, kcErr := params.rootContext(ref.origin, ref.WalletInstanceID, ref.Rho, ref.ChainCode)
		if kcErr != nil {
			return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, kcErr
		}
		if wantKC != ref.KeyContext {
			return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, fmt.Errorf("%w: root share keyContext mismatch", ErrInvalidMessage)
		}
	} else {
		if params.derivedRho(ref.KeyContext, pathBytes) != ref.Rho {
			return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, fmt.Errorf("%w: derived child rho mismatch", ErrInvalidMessage)
		}
	}

	for idx := 1; idx < 3; idx++ {
		cur := ordered[idx]
		if cur.key != ref.key || cur.Profile != ref.Profile ||
			cur.origin != ref.origin ||
			cur.SuiteID != ref.SuiteID ||
			cur.ParameterHash != ref.ParameterHash ||
			!bytes.Equal(cur.WalletInstanceID, ref.WalletInstanceID) ||
			cur.OrderedPartyIDs != ref.OrderedPartyIDs ||
			cur.KeyContext != ref.KeyContext ||
			!slices.Equal(cur.Path, ref.Path) ||
			!bytes.Equal(cur.PathBytes, ref.PathBytes) ||
			cur.ChainCode != ref.ChainCode ||
			cur.Rho != ref.Rho ||
			cur.TR != ref.TR ||
			!bytes.Equal(cur.PK, ref.PK) ||
			cur.PKHash != ref.PKHash ||
			!ring.VecEqual(cur.T1, ref.T1) ||
			!ring.IntVecEqual(cur.T0, ref.T0) {
			return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, fmt.Errorf("%w: share public context mismatch", ErrInvalidMessage)
		}
		for p := 0; p < 3; p++ {
			if !ring.VecEqual(cur.PartyPublicT[p], ref.PartyPublicT[p]) {
				return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, fmt.Errorf("%w: share public context mismatch", ErrInvalidMessage)
			}
		}
		if err := validateKeyShareDimensions(cur, sc); err != nil {
			return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, err
		}
	}

	s1 := make(ring.IntVec, sc.L)
	s2 := make(ring.IntVec, sc.K)
	prfK, err := combineAndVerifySharesInto(ordered, params, pathBytes, s1, s2)
	if err != nil {
		return [3]*KeyShare{}, ProfileParams{}, nil, nil, [32]byte{}, err
	}
	return ordered, params, s1, s2, prfK, nil
}

func combineAndVerifySharesInto(ordered [3]*KeyShare, params ProfileParams, pathBytes []byte, s1, s2 ring.IntVec) ([32]byte, error) {
	sc := params.scheme
	if len(s1) != sc.L || len(s2) != sc.K {
		return [32]byte{}, fmt.Errorf("%w: invalid target share combine buffer dimensions", ErrInvalidMessage)
	}
	var prfK [32]byte
	ok := false
	defer func() {
		if !ok {
			ring.ZeroizeIntVec(s1)
			ring.ZeroizeIntVec(s2)
			clear(prfK[:])
		}
	}()

	ref := ordered[0]
	matA := sc.ExpandA(ref.Rho)
	tAgg := make(ring.Vec, sc.K)
	maxEta := int64(params.EtaShare)
	for idx := 0; idx < 3; idx++ {
		sh := ordered[idx]
		if ring.InfNormIntVec(sh.s1Share) > maxEta || ring.InfNormIntVec(sh.s2Share) > maxEta {
			return [32]byte{}, &IdentifiableAbortError{
				Party:  sh.PartyID,
				Reason: "share exceeds profile eta_share bound",
			}
		}
		s1ModQ := make(ring.Vec, sc.L)
		for a := 0; a < sc.L; a++ {
			s1ModQ[a] = ring.IntPolyToPoly(sh.s1Share[a])
		}
		as1 := ring.MatVecMulNTT(matA, s1ModQ)
		clear(s1ModQ)
		for b := 0; b < sc.K; b++ {
			for u := 0; u < ring.N; u++ {
				tRecomp := ring.AddModQ(as1[b][u], ring.ModQ(sh.s2Share[b][u]))
				if tRecomp != ref.PartyPublicT[idx][b][u] {
					clear(as1)
					return [32]byte{}, &IdentifiableAbortError{
						Party:  sh.PartyID,
						Reason: "share does not satisfy A*s1 + s2 == T^(i) mod q",
					}
				}
				tAgg[b][u] = ring.AddModQ(tAgg[b][u], tRecomp)
			}
		}
		clear(as1)
		for a := 0; a < sc.L; a++ {
			for u := 0; u < ring.N; u++ {
				s1[a][u] += sh.s1Share[a][u]
			}
		}
		for b := 0; b < sc.K; b++ {
			for u := 0; u < ring.N; u++ {
				s2[b][u] += sh.s2Share[b][u]
			}
		}
	}

	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1Got, t0Got := fips204.Power2Round(tAgg[b][u])
			if t1Got != ref.T1[b][u] || t0Got != ref.T0[b][u] {
				return [32]byte{}, fmt.Errorf("%w: aggregated t Power2Round mismatch", ErrInternalSelfVerifyFailed)
			}
		}
	}

	pkRecomp, pkErr := sc.PackPublicKey(ref.Rho, ref.T1)
	if pkErr != nil || !bytes.Equal(pkRecomp, ref.PK) {
		return [32]byte{}, fmt.Errorf("%w: share PK inconsistent with T1", ErrInternalSelfVerifyFailed)
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp)
	if trRecomp != ref.TR || ref.PKHash != ref.TR {
		return [32]byte{}, fmt.Errorf("%w: share TR/PKHash inconsistent with PK", ErrInternalSelfVerifyFailed)
	}

	if ref.origin == KeyOriginModeBImport {
		for j := 0; j < 32; j++ {
			prfK[j] = ordered[0].prfKeyShare[j] ^ ordered[1].prfKeyShare[j] ^ ordered[2].prfKeyShare[j]
		}
	} else {
		shake256Fixed(
			prfK[:],
			params.keyDomain("export-K"),
			ref.KeyContext[:],
			pathBytes,
			ordered[0].prfKeyShare[:],
			ordered[1].prfKeyShare[:],
			ordered[2].prfKeyShare[:],
		)
	}
	ok = true
	return prfK, nil
}

// CombineExportStandardPrivateKey is a high-risk opt-in 3-of-3 offline recovery API that combines
// 3 additive KeyShares into a standard FIPS 204 private key (2560B ML-DSA-44 / 4032B ML-DSA-65)
// in single-host memory if ||s1||_inf, ||s2||_inf <= eta (ExportCompat, or Mode B under -tags mldsa_testing).
// Returns ErrExceedsStandardEta when summed coefficients exceed [-eta, eta] (§5).
//
// Security Boundary: Requires all 3 valid shares (never implies single-party key recovery). Online threshold
// signing nodes MUST NOT call this function. Callers MUST clear the returned slice (`clear(sk)`) immediately
// after use and encrypt any exported artifact under AEAD (AEAD does NOT provide anti-rollback protection).
//
// v0.5 API Breaking: returns ([]byte, error) instead of ([4032]byte, error).
func CombineExportStandardPrivateKey(shares [3]*KeyShare) ([]byte, error) {
	ordered, params, s1, s2, prfK, err := combineAndVerifyShares(shares)
	defer func() {
		ring.ZeroizeIntVec(s1)
		ring.ZeroizeIntVec(s2)
		clear(prfK[:])
	}()
	if err != nil {
		return nil, err
	}

	sc := params.scheme
	if ring.InfNormIntVec(s1) > int64(sc.Eta) || ring.InfNormIntVec(s2) > int64(sc.Eta) {
		return nil, ErrExceedsStandardEta
	}
	ref := ordered[0]
	return sc.PackPrivateKey(ref.Rho, prfK, ref.TR, s1, s2, ref.T0)
}

// CombineExportExtendedKey is a high-risk opt-in 3-of-3 offline recovery API that combines
// 3 additive KeyShares into an ExtendedRecoveryKey in single-host memory (§5).
//
// Security Boundary: Requires all 3 valid shares (never implies single-party key recovery). The returned
// ExtendedRecoveryKey holds the complete reconstructed private key (S1, S2, K); online signing nodes MUST NOT
// call this function. Callers MUST call (*ExtendedRecoveryKey).Zeroize() immediately after use and persist
// serialized MLDSAXK1 bytes only under host AEAD (AEAD does NOT provide anti-rollback protection).
func CombineExportExtendedKey(shares [3]*KeyShare) (*ExtendedRecoveryKey, error) {
	ordered, _, s1, s2, prfK, err := combineAndVerifyShares(shares)
	if err != nil {
		return nil, err
	}
	ref := ordered[0]
	pathBytes := append([]byte(nil), ref.PathBytes...)
	if len(pathBytes) == 0 {
		pathBytes = append([]byte(nil), rootPathBytes...)
	}
	out := &ExtendedRecoveryKey{
		key:        ref.key,
		Profile:    ref.Profile,
		KeyContext: ref.KeyContext,
		PathBytes:  pathBytes,
		Rho:        ref.Rho,
		K:          prfK,
		TR:         ref.TR,
		S1:         s1,
		S2:         s2,
		T0:         ring.CloneIntVec(ref.T0),
	}
	if ref.key.format == KeyFormatV2 {
		out.origin = ref.origin
	}
	clear(prfK[:])
	return out, nil
}
