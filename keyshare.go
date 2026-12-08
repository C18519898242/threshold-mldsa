package mldsa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

const extendedKeyMagic = "MLDSAXK1"

// KeyShare stores one party's local secret share and immutable public context (§4.3).
type KeyShare struct {
	// Secret fields (encrypted at rest by host; cleared via Zeroize).
	s1Share     ring.IntVecL
	s2Share     ring.IntVecK
	prfKeyShare [32]byte
	rootSeed    [32]byte
	hasRootSeed bool

	// Public metadata & context.
	Profile          Profile
	SuiteID          [59]byte
	ParameterHash    [32]byte
	WalletInstanceID []byte
	OrderedPartyIDs  [3]PartyID
	PartyID          PartyID
	RootCtr          uint32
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
	if len(e.PathBytes) == 0 {
		return nil, ErrInvalidMessage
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

	writeInt8Vec := func(c int32) error {
		if c < -127 || c > 127 {
			return fmt.Errorf("mldsa: extended coeff %d out of int8 range", c)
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
			binary.LittleEndian.PutUint16(le2[:], uint16(int16(e.T0[i][u])))
			buf.Write(le2[:])
		}
	}
	return buf.Bytes(), nil
}

// UnmarshalExtendedRecoveryKey decodes a serialized ExtendedRecoveryKey.
func UnmarshalExtendedRecoveryKey(data []byte) (*ExtendedRecoveryKey, error) {
	minHdr := len(extendedKeyMagic) + 1 + 32 + 4
	if len(data) < minHdr || string(data[:len(extendedKeyMagic)]) != extendedKeyMagic {
		return nil, errors.New("mldsa: invalid extended recovery key header")
	}
	off := len(extendedKeyMagic)
	prof := Profile(data[off])
	off++
	if _, err := GetParams(prof); err != nil {
		return nil, err
	}

	out := &ExtendedRecoveryKey{Profile: prof}
	copy(out.KeyContext[:], data[off:off+32])
	off += 32

	pLen := int(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	bodyFixed := 32 + 32 + 64 + ring.L*ring.N + ring.K*ring.N + ring.K*ring.N*2
	if pLen <= 0 || off+pLen+bodyFixed != len(data) {
		return nil, errors.New("mldsa: invalid extended recovery key length")
	}
	out.PathBytes = append([]byte(nil), data[off:off+pLen]...)
	off += pLen

	copy(out.Rho[:], data[off:off+32])
	off += 32
	copy(out.K[:], data[off:off+32])
	off += 32
	copy(out.TR[:], data[off:off+64])
	off += 64

	for i := 0; i < ring.L; i++ {
		for u := 0; u < ring.N; u++ {
			out.S1[i][u] = int32(int8(data[off]))
			off++
		}
	}
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			out.S2[i][u] = int32(int8(data[off]))
			off++
		}
	}
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			out.T0[i][u] = int32(int16(binary.LittleEndian.Uint16(data[off : off+2])))
			off += 2
		}
	}
	return out, nil
}

func combineAndVerifyShares(shares [3]*KeyShare) (ordered [3]*KeyShare, s1 ring.IntVecL, s2 ring.IntVecK, prfK [32]byte, err error) {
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
	for idx := 1; idx < 3; idx++ {
		cur := ordered[idx]
		if cur.Profile != ref.Profile ||
			cur.SuiteID != ref.SuiteID ||
			cur.ParameterHash != ref.ParameterHash ||
			!bytes.Equal(cur.WalletInstanceID, ref.WalletInstanceID) ||
			cur.KeyContext != ref.KeyContext ||
			!bytes.Equal(cur.PathBytes, ref.PathBytes) ||
			cur.Rho != ref.Rho ||
			cur.TR != ref.TR ||
			cur.PK != ref.PK ||
			cur.T1 != ref.T1 ||
			cur.T0 != ref.T0 ||
			cur.PartyPublicT != ref.PartyPublicT {
			return ordered, s1, s2, prfK, fmt.Errorf("%w: share public context mismatch", ErrInvalidMessage)
		}
	}

	matA := fips204.ExpandA(ref.Rho)
	var tAgg ring.VecK
	for idx := 0; idx < 3; idx++ {
		sh := ordered[idx]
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

	pathBytes := ref.PathBytes
	if len(pathBytes) == 0 {
		pathBytes = rootPathBytes
	}
	shake256Fixed(
		prfK[:],
		[]byte("mldsa-tss/export-K/v4"),
		ref.KeyContext[:],
		pathBytes,
		ordered[0].prfKeyShare[:],
		ordered[1].prfKeyShare[:],
		ordered[2].prfKeyShare[:],
	)
	return ordered, s1, s2, prfK, nil
}

// CombineExportStandardPrivateKey combines 3 additive KeyShares into a standard 4032-byte
// FIPS 204 ML-DSA-65 private key if ||s1||_inf, ||s2||_inf <= 4 (ExportCompat / Mode B).
// Returns ErrExceedsStandardEta when summed coefficients exceed [-4, 4] (§5).
func CombineExportStandardPrivateKey(shares [3]*KeyShare) (sk [fips204.PrivateKeySize]byte, err error) {
	ordered, s1, s2, prfK, err := combineAndVerifyShares(shares)
	if err != nil {
		return sk, err
	}
	defer func() {
		ring.ZeroizeIntVecL(&s1)
		ring.ZeroizeIntVecK(&s2)
		clear(prfK[:])
	}()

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
