package mldsa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

func TestDefaultEnergyBoundary(t *testing.T) {
	k := g07Roots(MLDSA65Default)[0]
	defer k.Zeroize()
	if k.KeyParameterHash() != g07ID("c608f7caa326c3521209b095088b6172b68c66dc996c6e4714e9628644fd5dc9") {
		t.Error("unexpected KS2 Default screening parameters")
	}
	// 36*(1214*4 + 2) + 4 + 1 = 174893, the last admissible integer.
	ring.ZeroizeIntVec(k.s1Share)
	ring.ZeroizeIntVec(k.s2Share)
	for i := 0; i < 1214; i++ {
		k.s2Share[i/ring.N][i%ring.N] = -2
	}
	k.s2Share[5][0], k.s2Share[5][1] = 1, -1
	k.s1Share[0][0], k.s1Share[4][255] = 2, -1
	if _, _, _, err := validateKeyShareForUse(k, true); err != nil {
		t.Fatalf("last admissible energy rejected: %v", err)
	}
	k.s1Share[4][254] = 1
	if _, err := k.MarshalBinary(); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("energy 174894 accepted for storage: %v", err)
	}
	if _, err := NewPureSignSession(k, [32]byte{}, nil, nil, NewInMemoryGuard()); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("energy 174894 accepted for signing: %v", err)
	}
}

// Three complementary pairs have flat spectral power 6144. They pass the
// original FFT screen, but their weighted energy exceeds the new ceiling.
func flatDefaultShare() (ring.IntVec, ring.IntVec) {
	s2 := ring.NewIntVec(6)
	s2[0][0], s2[1][0] = 2, 2
	for n := 1; n < ring.N; n *= 2 {
		for i := 0; i < n; i++ {
			s2[0][n+i], s2[1][n+i] = s2[1][i], -s2[1][i]
			s2[1][i] = s2[0][i]
		}
	}
	copy(s2[2:4], s2[:2])
	copy(s2[4:], s2[:2])
	return ring.NewIntVec(5), s2
}

func TestDefaultEnergyStorageAndRecovery(t *testing.T) {
	legacy, _ := GetParams(MLDSA65Default)
	current, _ := GetParamsV2(MLDSA65Default)
	s1, s2 := flatDefaultShare()
	if !ring.PassesSpectralScreening(s1, s2, 6, 49, 690) {
		t.Fatal("fixture must pass the FFT screen alone")
	}
	if current.passesShareScreening(s1, s2) || !legacy.passesShareScreening(s1, s2) || legacy.meetsEnergyBound(s1, s2) {
		t.Error("only KS2 must resample this Default candidate")
	}
	// Synthetic unseeded root, with matching public T, PK and TR.
	var zero [32]byte
	var ts [3]ring.Vec
	for i := range ts {
		ts[i] = ring.NewVec(6)
	}
	ts[0] = computePublicT(current.scheme.ExpandA(zero), s1, s2)
	build := func(p ProfileParams) (*KeyShare, error) {
		kc, err := p.rootContext(KeyOriginModeADKG, nil, zero, zero)
		if err != nil {
			t.Fatal(err)
		}
		return buildKeyShare(p, KeyOriginModeADKG, nil, Party1, 0, nil, rootPathBytes,
			zero, zero, kc, s1, s2, zero, false, zero, ts)
	}
	v1, err := build(legacy)
	if err != nil {
		t.Fatal(err)
	}
	defer v1.Zeroize()
	raw := g07Marshal(t, v1)
	restored, err := UnmarshalKeyShare(raw)
	if err != nil || !bytes.Equal(raw, g07Marshal(t, restored)) {
		t.Fatal("KS1 must retain its universal cap row and exact encoding", err)
	}
	defer restored.Zeroize()
	if k, err := build(current); k != nil || !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("KS2 recovery constructor accepted high energy: %v", err)
	}

	// Encode the same synthetic body under the current suite with a valid KC.
	kc, err := current.rootContext(KeyOriginModeADKG, nil, zero, zero)
	if err != nil {
		t.Fatal(err)
	}
	header := append(bytes.Clone(raw[:11]), current.key.id[:]...)
	header = append(header, current.key.hash[:]...)
	header[8] = KeyFormatV2
	encoded := append(header, raw[11:]...)
	offset := 75 + 2 + 4 + 4 + 4 + len(rootPathBytes) + 64
	copy(encoded[offset:], kc[:])
	if k, err := UnmarshalKeyShare(encoded); k != nil || !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("KS2 decoded an otherwise valid high-energy share: %v", err)
	}
}

func TestDefaultEnergyRetiredSuite(t *testing.T) {
	roots := g07Roots(MLDSA65Default)
	for _, key := range roots {
		defer key.Zeroize()
	}
	k := roots[0]
	p, _ := GetParamsV2(k.Profile)
	old := keySuiteV2(p, "fft-negacyclic-v1")
	if old.id != g07ID("ee2c3546e81a23fb21d95c4692aa4fc0416e23e64a973a7ea195ab69e8817136") {
		t.Fatal("wrong development suite")
	}
	raw := g07Marshal(t, k)
	copy(raw[11:43], old.id[:])
	copy(raw[43:75], old.hash[:])
	if _, err := UnmarshalKeyShare(raw); !errors.Is(err, ErrSuiteMismatch) {
		t.Errorf("old KS2 header: %v", err)
	}
	x, err := CombineExportExtendedKey(roots)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Zeroize()
	xraw := g07Marshal(t, x)
	defer clear(xraw)
	copy(xraw[10:42], old.id[:])
	copy(xraw[42:74], old.hash[:])
	if _, err := UnmarshalExtendedRecoveryKey(xraw); !errors.Is(err, ErrSuiteMismatch) {
		t.Errorf("old XK2 header: %v", err)
	}
	meta := testRecoveryMeta(k)
	meta.KeySuiteID = old.id
	if _, err := RecoverRootShareV2(meta, Party1, k.rootSeed, k.ShareCtr, k.PartyPublicT); !errors.Is(err, ErrSuiteMismatch) {
		t.Errorf("old recovery suite: %v", err)
	}
}
