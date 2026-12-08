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
	keyShareMagic         = "MLDSAKS1"
	keyShareFormatVersion = uint8(1)
	extendedKeyMagic      = "MLDSAXK1"
)

// KeyOrigin identifies how a KeyShare was created.
type KeyOrigin uint8

const (
	KeyOriginModeADKG    KeyOrigin = 1 // Dealerless 3-of-3 DKG root share
	KeyOriginModeADerive KeyOrigin = 2 // Hardened path derivation child share
	KeyOriginModeBImport KeyOrigin = 3 // Trusted Dealer split / external standard SK import (testing & circl cross-verify only)
)

// Valid reports whether o is a recognized KeyOrigin.
func (o KeyOrigin) Valid() bool {
	return o >= KeyOriginModeADKG && o <= KeyOriginModeBImport
}

// KeyShare stores one party's local secret share and immutable public context (§4.3).
type KeyShare struct {
	// Secret fields (encrypted at rest by host via MarshalBinary; cleared via Zeroize).
	s1Share     ring.IntVecL
	s2Share     ring.IntVecK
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
	T1               ring.VecK
	T0               ring.IntVecK
	TR               [64]byte
	PK               [fips204.PublicKeySize]byte
	PKHash           [64]byte
	PartyPublicT     [3]ring.VecK
}

// Zeroize overwrites all sensitive secret fields held in KeyShare.
func (k *KeyShare) Zeroize() {
	if k == nil {
		return
	}
	ring.ZeroizeIntVecL(&k.s1Share)
	ring.ZeroizeIntVecK(&k.s2Share)
	clear(k.prfKeyShare[:])
	clear(k.rootSeed[:])
	k.hasRootSeed = false
}

// PublicKeyBytes returns a defensive copy of the 1952-byte FIPS 204 ML-DSA-65 public key.
func (k *KeyShare) PublicKeyBytes() []byte {
	out := make([]byte, len(k.PK))
	copy(out, k.PK[:])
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

func regenerateRootShareFromSeed(params ProfileParams, partyID PartyID, keyContext, rootSeed [32]byte, shareCtr uint32) (s1 ring.IntVecL, s2 ring.IntVecK, prfKey [32]byte, err error) {
	defer clear(rootSeed[:])

	pByte := [1]byte{byte(partyID)}
	rootTag := appendUint32BE(nil, 4)
	rootTag = append(rootTag, []byte("root")...)
	var ctrBE [4]byte
	binary.BigEndian.PutUint32(ctrBE[:], shareCtr)

	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("mldsa-tss/share/v4"))
	_, _ = xof.Write(rootSeed[:])
	_, _ = xof.Write(pByte[:])
	_, _ = xof.Write(keyContext[:])
	_, _ = xof.Write(rootTag)
	_, _ = xof.Write(ctrBE[:])

	return ring.SampleShareFromXOF(xof, int(params.EtaShare))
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

func computeDerivedRho(keyContext [32]byte, pathBytes []byte) (rho [32]byte) {
	shake256Fixed(rho[:], []byte("mldsa-tss/hd-rho/v4"), keyContext[:], pathBytes)
	return rho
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

// MarshalBinary encodes KeyShare into a versioned canonical binary format for host encrypted-at-rest storage (§4.3).
func (k *KeyShare) MarshalBinary() ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("%w: nil KeyShare", ErrInvalidMessage)
	}
	params, err := GetParams(k.Profile)
	if err != nil {
		return nil, err
	}
	if !k.origin.Valid() || !k.PartyID.Valid() {
		return nil, fmt.Errorf("%w: invalid Origin or PartyID in KeyShare", ErrInvalidMessage)
	}
	if k.OrderedPartyIDs != orderedPartyIDsFixed || k.SuiteID != params.SuiteID || k.ParameterHash != params.ParameterHash {
		return nil, fmt.Errorf("%w: KeyShare suite or party metadata mismatch", ErrInvalidMessage)
	}
	pathFromBytes, isRoot, err := validateCanonicalPathBytes(k.PathBytes)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(k.Path, pathFromBytes) {
		return nil, fmt.Errorf("%w: KeyShare Path and PathBytes mismatch", ErrInvalidMessage)
	}
	if (k.origin == KeyOriginModeADerive) == isRoot {
		return nil, fmt.Errorf("%w: KeyShare Origin %d inconsistent with PathBytes", ErrInvalidMessage, k.origin)
	}
	if k.origin == KeyOriginModeBImport && (k.Profile != MLDSA65Default || !isRoot || k.hasRootSeed) {
		return nil, fmt.Errorf("%w: invalid Mode B KeyShare metadata", ErrInvalidMessage)
	}
	if k.hasRootSeed && k.origin != KeyOriginModeADKG {
		return nil, fmt.Errorf("%w: rootSeed only permitted on Mode A root KeyShare", ErrInvalidMessage)
	}
	if ring.InfNormIntVecL(k.s1Share) > int64(params.EtaShare) || ring.InfNormIntVecK(k.s2Share) > int64(params.EtaShare) {
		return nil, fmt.Errorf("%w: KeyShare secret exceeds profile eta_share", ErrInvalidMessage)
	}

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
		32 + 32 + 32 + fips204.PublicKeySize + 64 +
		3*fips204.PackedModQSize +
		ring.L*ring.N + ring.K*ring.N + 32 + seedLen

	buf := make([]byte, 0, totalLen)
	buf = append(buf, keyShareMagic...)
	buf = append(buf, keyShareFormatVersion, byte(k.Profile), byte(k.origin), byte(k.PartyID), flags)
	buf = appendUint32BE(buf, k.ShareCtr)
	buf = append(buf, walletPrefixed...)
	buf = append(buf, pathPrefixed...)
	buf = append(buf, k.Rho[:]...)
	buf = append(buf, k.ChainCode[:]...)
	buf = append(buf, k.KeyContext[:]...)
	buf = append(buf, k.PK[:]...)
	buf = append(buf, k.TR[:]...)
	for pIdx := 0; pIdx < 3; pIdx++ {
		buf = append(buf, fips204.PackModQ(k.PartyPublicT[pIdx])...)
	}
	for a := 0; a < ring.L; a++ {
		for u := 0; u < ring.N; u++ {
			buf = append(buf, byte(int8(k.s1Share[a][u])))
		}
	}
	for b := 0; b < ring.K; b++ {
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
func UnmarshalKeyShare(data []byte) (*KeyShare, error) {
	// Header: magic(8) + version(1) + profile(1) + origin(1) + partyID(1) + flags(1) + shareCtr(4) + walletLen(4)
	const minHdr = len(keyShareMagic) + 1 + 1 + 1 + 1 + 1 + 4 + 4
	if len(data) < minHdr || string(data[:len(keyShareMagic)]) != keyShareMagic {
		return nil, fmt.Errorf("%w: invalid KeyShare header", ErrInvalidMessage)
	}
	off := len(keyShareMagic)
	version := data[off]
	off++
	if version != keyShareFormatVersion {
		return nil, fmt.Errorf("%w: unsupported KeyShare version %d", ErrInvalidMessage, version)
	}
	prof := Profile(data[off])
	off++
	params, err := GetParams(prof)
	if err != nil {
		return nil, err
	}
	origin := KeyOrigin(data[off])
	off++
	if !origin.Valid() {
		return nil, fmt.Errorf("%w: invalid KeyOrigin %d", ErrInvalidMessage, origin)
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
	const fixedBody = uint64(32 + 32 + 32 + fips204.PublicKeySize + 64 + 3*fips204.PackedModQSize + ring.L*ring.N + ring.K*ring.N + 32)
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
	if origin == KeyOriginModeBImport && (prof != MLDSA65Default || !isRoot || hasRootSeed) {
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
		wantKC, kcErr := computeKeyContext(params.SuiteID, walletID, rho, chainCode)
		if kcErr != nil {
			return nil, kcErr
		}
		if wantKC != keyContext {
			return nil, fmt.Errorf("%w: root KeyShare keyContext mismatch", ErrInvalidMessage)
		}
	} else {
		if computeDerivedRho(keyContext, pathBytes) != rho {
			return nil, fmt.Errorf("%w: child KeyShare rho mismatch", ErrInvalidMessage)
		}
	}

	var storedPK [fips204.PublicKeySize]byte
	copy(storedPK[:], data[off:off+fips204.PublicKeySize])
	off += fips204.PublicKeySize

	var storedTR [64]byte
	copy(storedTR[:], data[off:off+64])
	off += 64

	var partyPublicT [3]ring.VecK
	for pIdx := 0; pIdx < 3; pIdx++ {
		tVec, uErr := fips204.UnpackModQ(data[off : off+fips204.PackedModQSize])
		if uErr != nil {
			return nil, fmt.Errorf("%w: non-canonical PartyPublicT[%d]: %v", ErrInvalidMessage, pIdx, uErr)
		}
		partyPublicT[pIdx] = tVec
		off += fips204.PackedModQSize
	}

	var s1 ring.IntVecL
	var s2 ring.IntVecK
	var prfKey, rootSeed [32]byte
	defer func() {
		ring.ZeroizeIntVecL(&s1)
		ring.ZeroizeIntVecK(&s2)
		clear(prfKey[:])
		clear(rootSeed[:])
	}()

	maxEta := int32(params.EtaShare)
	for a := 0; a < ring.L; a++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int8(data[off]))
			off++
			if c < -maxEta || c > maxEta {
				return nil, fmt.Errorf("%w: KeyShare s1 coeff %d exceeds eta_share=%d", ErrInvalidMessage, c, maxEta)
			}
			s1[a][u] = c
		}
	}
	for b := 0; b < ring.K; b++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int8(data[off]))
			off++
			if c < -maxEta || c > maxEta {
				return nil, fmt.Errorf("%w: KeyShare s2 coeff %d exceeds eta_share=%d", ErrInvalidMessage, c, maxEta)
			}
			s2[b][u] = c
		}
	}
	copy(prfKey[:], data[off:off+32])
	off += 32
	if hasRootSeed {
		copy(rootSeed[:], data[off:off+32])
		s1Rec, s2Rec, prfRec, rErr := regenerateRootShareFromSeed(params, partyID, keyContext, rootSeed, shareCtr)
		matched := rErr == nil && s1Rec == s1 && s2Rec == s2 && prfRec == prfKey
		ring.ZeroizeIntVecL(&s1Rec)
		ring.ZeroizeIntVecK(&s2Rec)
		clear(prfRec[:])
		if rErr != nil {
			return nil, rErr
		}
		if !matched {
			return nil, fmt.Errorf("%w: KeyShare rootSeed does not regenerate share at ShareCtr=%d", ErrInvalidMessage, shareCtr)
		}
	}

	matA := fips204.ExpandA(rho)
	if computePublicT(matA, s1, s2) != partyPublicT[int(partyID)-1] {
		return nil, fmt.Errorf("%w: KeyShare fails A*s1 + s2 == T^(%d) mod q", ErrInvalidMessage, partyID)
	}

	var tAgg ring.VecK
	for pIdx := 0; pIdx < 3; pIdx++ {
		tAgg = ring.VecKAddModQ(tAgg, partyPublicT[pIdx])
	}
	var t1 ring.VecK
	var t0 ring.IntVecK
	for b := 0; b < ring.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1[b][u], t0[b][u] = fips204.Power2Round(tAgg[b][u])
		}
	}
	pkRecomp, err := fips204.PackPublicKey(rho, t1)
	if err != nil {
		return nil, err
	}
	if pkRecomp != storedPK {
		return nil, fmt.Errorf("%w: KeyShare PK does not match aggregated PartyPublicT", ErrInvalidMessage)
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp[:])
	if trRecomp != storedTR {
		return nil, fmt.Errorf("%w: KeyShare TR does not match SHAKE256(PK)", ErrInvalidMessage)
	}

	ks := &KeyShare{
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
	return ks, nil
}

// ExtendedRecoveryKey holds combined secret material when summed shares exceed standard Eta = 4
// (e.g., MLDSA65Default where s in [-6, 6]), supporting lossless recovery export (§5).
type ExtendedRecoveryKey struct {
	Profile    Profile
	KeyContext [32]byte
	PathBytes  []byte
	Rho        [32]byte
	K          [32]byte
	TR         [64]byte
	S1         ring.IntVecL
	S2         ring.IntVecK
	T0         ring.IntVecK
}

// Zeroize clears secret fields inside ExtendedRecoveryKey.
func (e *ExtendedRecoveryKey) Zeroize() {
	if e == nil {
		return
	}
	ring.ZeroizeIntVecL(&e.S1)
	ring.ZeroizeIntVecK(&e.S2)
	clear(e.K[:])
}

// MarshalBinary encodes ExtendedRecoveryKey using canonical signed-int8 shares and int16LE t0.
func (e *ExtendedRecoveryKey) MarshalBinary() ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil ExtendedRecoveryKey", ErrInvalidMessage)
	}
	params, err := GetParams(e.Profile)
	if err != nil {
		return nil, err
	}
	if _, _, err := validateCanonicalPathBytes(e.PathBytes); err != nil {
		return nil, err
	}
	pathPrefixed, err := encodeLenPrefixedBytes(e.PathBytes)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString(extendedKeyMagic)
	buf.WriteByte(byte(e.Profile))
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
	for i := 0; i < ring.L; i++ {
		for u := 0; u < ring.N; u++ {
			if err := writeInt8Vec(e.S1[i][u]); err != nil {
				return nil, err
			}
		}
	}
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			if err := writeInt8Vec(e.S2[i][u]); err != nil {
				return nil, err
			}
		}
	}
	var le2 [2]byte
	for i := 0; i < ring.K; i++ {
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
func UnmarshalExtendedRecoveryKey(data []byte) (*ExtendedRecoveryKey, error) {
	minHdr := len(extendedKeyMagic) + 1 + 32 + 4
	if len(data) < minHdr || string(data[:len(extendedKeyMagic)]) != extendedKeyMagic {
		return nil, errors.New("mldsa: invalid extended recovery key header")
	}
	off := len(extendedKeyMagic)
	prof := Profile(data[off])
	off++
	params, err := GetParams(prof)
	if err != nil {
		return nil, err
	}

	out := &ExtendedRecoveryKey{Profile: prof}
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
	const bodyFixed = uint64(32 + 32 + 64 + ring.L*ring.N + ring.K*ring.N + ring.K*ring.N*2)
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
	if !isRoot && computeDerivedRho(out.KeyContext, out.PathBytes) != out.Rho {
		return nil, fmt.Errorf("%w: extended recovery key child rho mismatch", ErrInvalidMessage)
	}
	copy(out.K[:], data[off:off+32])
	off += 32
	copy(out.TR[:], data[off:off+64])
	off += 64

	maxS := int32(3 * params.EtaShare)
	for i := 0; i < ring.L; i++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int8(data[off]))
			off++
			if c < -maxS || c > maxS {
				return nil, fmt.Errorf("mldsa: extended s1 coeff %d out of [-%d, %d]", c, maxS, maxS)
			}
			out.S1[i][u] = c
		}
	}
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int8(data[off]))
			off++
			if c < -maxS || c > maxS {
				return nil, fmt.Errorf("mldsa: extended s2 coeff %d out of [-%d, %d]", c, maxS, maxS)
			}
			out.S2[i][u] = c
		}
	}
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			c := int32(int16(binary.LittleEndian.Uint16(data[off : off+2])))
			off += 2
			if c <= -(1<<12) || c > (1<<12) {
				return nil, fmt.Errorf("mldsa: extended t0 coeff %d out of (-4096, 4096]", c)
			}
			out.T0[i][u] = c
		}
	}

	matA := fips204.ExpandA(out.Rho)
	tFull := computePublicT(matA, out.S1, out.S2)
	var t1Recomp ring.VecK
	var t0Recomp ring.IntVecK
	for b := 0; b < ring.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1Recomp[b][u], t0Recomp[b][u] = fips204.Power2Round(tFull[b][u])
		}
	}
	if t0Recomp != out.T0 {
		return nil, fmt.Errorf("%w: extended recovery key t0 algebraic mismatch", ErrInvalidMessage)
	}
	pkRecomp, err := fips204.PackPublicKey(out.Rho, t1Recomp)
	if err != nil {
		return nil, err
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp[:])
	if trRecomp != out.TR {
		return nil, fmt.Errorf("%w: extended recovery key tr mismatch", ErrInvalidMessage)
	}

	ok = true
	return out, nil
}

func combineAndVerifyShares(shares [3]*KeyShare) (ordered [3]*KeyShare, s1 ring.IntVecL, s2 ring.IntVecK, prfK [32]byte, err error) {
	ok := false
	defer func() {
		if !ok {
			ring.ZeroizeIntVecL(&s1)
			ring.ZeroizeIntVecK(&s2)
			clear(prfK[:])
		}
	}()

	for _, sh := range shares {
		if sh == nil || !sh.PartyID.Valid() {
			return ordered, s1, s2, prfK, fmt.Errorf("%w: missing or invalid party share", ErrInvalidMessage)
		}
		idx := int(sh.PartyID) - 1
		if ordered[idx] != nil {
			return ordered, s1, s2, prfK, fmt.Errorf("%w: duplicate party ID %d", ErrInvalidMessage, sh.PartyID)
		}
		ordered[idx] = sh
	}

	ref := ordered[0]
	params, err := GetParams(ref.Profile)
	if err != nil {
		return ordered, s1, s2, prfK, err
	}
	if !ref.origin.Valid() || ref.SuiteID != params.SuiteID || ref.ParameterHash != params.ParameterHash || ref.OrderedPartyIDs != orderedPartyIDsFixed {
		return ordered, s1, s2, prfK, fmt.Errorf("%w: invalid share origin or suite metadata", ErrInvalidMessage)
	}

	pathBytes := ref.PathBytes
	if len(pathBytes) == 0 && len(ref.Path) == 0 {
		pathBytes = rootPathBytes
	}
	pathFromBytes, isRoot, err := validateCanonicalPathBytes(pathBytes)
	if err != nil {
		return ordered, s1, s2, prfK, err
	}
	if !slices.Equal(ref.Path, pathFromBytes) || (ref.origin == KeyOriginModeADerive) == isRoot {
		return ordered, s1, s2, prfK, fmt.Errorf("%w: share path metadata mismatch", ErrInvalidMessage)
	}
	if ref.origin == KeyOriginModeBImport && (ref.Profile != MLDSA65Default || !isRoot) {
		return ordered, s1, s2, prfK, fmt.Errorf("%w: invalid Mode B share metadata", ErrInvalidMessage)
	}

	if isRoot {
		wantKC, kcErr := computeKeyContext(params.SuiteID, ref.WalletInstanceID, ref.Rho, ref.ChainCode)
		if kcErr != nil {
			return ordered, s1, s2, prfK, kcErr
		}
		if wantKC != ref.KeyContext {
			return ordered, s1, s2, prfK, fmt.Errorf("%w: root share keyContext mismatch", ErrInvalidMessage)
		}
	} else {
		if computeDerivedRho(ref.KeyContext, pathBytes) != ref.Rho {
			return ordered, s1, s2, prfK, fmt.Errorf("%w: derived child rho mismatch", ErrInvalidMessage)
		}
	}

	for idx := 1; idx < 3; idx++ {
		cur := ordered[idx]
		if cur.Profile != ref.Profile ||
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
			cur.PK != ref.PK ||
			cur.PKHash != ref.PKHash ||
			cur.T1 != ref.T1 ||
			cur.T0 != ref.T0 ||
			cur.PartyPublicT != ref.PartyPublicT {
			return ordered, s1, s2, prfK, fmt.Errorf("%w: share public context mismatch", ErrInvalidMessage)
		}
	}

	matA := fips204.ExpandA(ref.Rho)
	var tAgg ring.VecK
	maxEta := int64(params.EtaShare)
	for idx := 0; idx < 3; idx++ {
		sh := ordered[idx]
		if ring.InfNormIntVecL(sh.s1Share) > maxEta || ring.InfNormIntVecK(sh.s2Share) > maxEta {
			return ordered, s1, s2, prfK, &IdentifiableAbortError{
				Party:  sh.PartyID,
				Reason: "share exceeds profile eta_share bound",
			}
		}
		var s1ModQ ring.VecL
		for a := 0; a < ring.L; a++ {
			s1ModQ[a] = ring.IntPolyToPoly(sh.s1Share[a])
		}
		as1 := ring.MatVecMulNTT(matA, s1ModQ)
		for b := 0; b < ring.K; b++ {
			for u := 0; u < ring.N; u++ {
				tRecomp := ring.AddModQ(as1[b][u], ring.ModQ(sh.s2Share[b][u]))
				if tRecomp != ref.PartyPublicT[idx][b][u] {
					return ordered, s1, s2, prfK, &IdentifiableAbortError{
						Party:  sh.PartyID,
						Reason: "share does not satisfy A*s1 + s2 == T^(i) mod q",
					}
				}
				tAgg[b][u] = ring.AddModQ(tAgg[b][u], tRecomp)
			}
		}
		for a := 0; a < ring.L; a++ {
			for u := 0; u < ring.N; u++ {
				s1[a][u] += sh.s1Share[a][u]
			}
		}
		for b := 0; b < ring.K; b++ {
			for u := 0; u < ring.N; u++ {
				s2[b][u] += sh.s2Share[b][u]
			}
		}
	}

	for b := 0; b < ring.K; b++ {
		for u := 0; u < ring.N; u++ {
			t1Got, t0Got := fips204.Power2Round(tAgg[b][u])
			if t1Got != ref.T1[b][u] || t0Got != ref.T0[b][u] {
				return ordered, s1, s2, prfK, fmt.Errorf("%w: aggregated t Power2Round mismatch", ErrInternalSelfVerifyFailed)
			}
		}
	}

	pkRecomp, pkErr := fips204.PackPublicKey(ref.Rho, ref.T1)
	if pkErr != nil || pkRecomp != ref.PK {
		return ordered, s1, s2, prfK, fmt.Errorf("%w: share PK inconsistent with T1", ErrInternalSelfVerifyFailed)
	}
	var trRecomp [64]byte
	shake256Fixed(trRecomp[:], pkRecomp[:])
	if trRecomp != ref.TR || ref.PKHash != ref.TR {
		return ordered, s1, s2, prfK, fmt.Errorf("%w: share TR/PKHash inconsistent with PK", ErrInternalSelfVerifyFailed)
	}

	if ref.origin == KeyOriginModeBImport {
		for j := 0; j < 32; j++ {
			prfK[j] = ordered[0].prfKeyShare[j] ^ ordered[1].prfKeyShare[j] ^ ordered[2].prfKeyShare[j]
		}
	} else {
		shake256Fixed(
			prfK[:],
			[]byte("mldsa-tss/export-K/v4"),
			ref.KeyContext[:],
			pathBytes,
			ordered[0].prfKeyShare[:],
			ordered[1].prfKeyShare[:],
			ordered[2].prfKeyShare[:],
		)
	}
	ok = true
	return ordered, s1, s2, prfK, nil
}

// CombineExportStandardPrivateKey combines 3 additive KeyShares into a standard 4032-byte
// FIPS 204 ML-DSA-65 private key if ||s1||_inf, ||s2||_inf <= 4 (ExportCompat / Mode B).
// Returns ErrExceedsStandardEta when summed coefficients exceed [-4, 4] (§5).
// For Mode B shares, the restored key matches the originally imported private key byte-for-byte including K.
func CombineExportStandardPrivateKey(shares [3]*KeyShare) (sk [fips204.PrivateKeySize]byte, err error) {
	ordered, s1, s2, prfK, err := combineAndVerifyShares(shares)
	defer func() {
		ring.ZeroizeIntVecL(&s1)
		ring.ZeroizeIntVecK(&s2)
		clear(prfK[:])
	}()
	if err != nil {
		return sk, err
	}

	if ring.InfNormIntVecL(s1) > ring.Eta || ring.InfNormIntVecK(s2) > ring.Eta {
		return sk, ErrExceedsStandardEta
	}
	ref := ordered[0]
	return fips204.PackPrivateKey(ref.Rho, prfK, ref.TR, s1, s2, ref.T0)
}

// CombineExportExtendedKey combines 3 additive KeyShares into an ExtendedRecoveryKey (§5).
func CombineExportExtendedKey(shares [3]*KeyShare) (*ExtendedRecoveryKey, error) {
	ordered, s1, s2, prfK, err := combineAndVerifyShares(shares)
	if err != nil {
		return nil, err
	}
	ref := ordered[0]
	pathBytes := append([]byte(nil), ref.PathBytes...)
	if len(pathBytes) == 0 {
		pathBytes = append([]byte(nil), rootPathBytes...)
	}
	return &ExtendedRecoveryKey{
		Profile:    ref.Profile,
		KeyContext: ref.KeyContext,
		PathBytes:  pathBytes,
		Rho:        ref.Rho,
		K:          prfK,
		TR:         ref.TR,
		S1:         s1,
		S2:         s2,
		T0:         ref.T0,
	}, nil
}
