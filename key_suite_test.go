package mldsa

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
)

// The preview exercises framing with a distinct synthetic identifier. It
// never registers the float sampler as the production G-01 suite.
var previewV5 = protocol{samplerTag: "test-only-g07-f64", signIDs: [4][32]byte{
	MLDSA65Default:      g07ID("f860f709dc71002de72d8372ac85ffe4037eeb24b2ffefd0508a9a0a739de173"),
	MLDSA65ExportCompat: g07ID("a3d15f6381e158ed601e9688303dcb604fa8dfade545215c470269b0dc31ad6c"),
	MLDSA44:             g07ID("23c49cc03e2f153acadb56851a99c0008e0b21885620eb07064d71d6ee3b5306"),
}}

// Independent SHAKE256 vectors computed from the byte layouts in design §3.2.
func g07ID(s string) [32]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic("invalid suite test vector")
	}
	return [32]byte(b)
}

func g07Roots(p Profile) [3]*KeyShare {
	seeds := [3][]byte{bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32)}
	roots, _, _, _, _, _, _, _, _ := runDeterministicDKGForFuzz(previewV5.keyFormat(), p, []byte("batch3"), [32]byte{0xd0}, seeds)
	return roots
}

func g07Marshal(t testing.TB, obj interface{ MarshalBinary() ([]byte, error) }) []byte {
	t.Helper()
	b, err := obj.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func g07Read(t testing.TB, file string) []byte {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func frozenV1(t testing.TB, p Profile, part string) []byte {
	return g07Read(t, fmt.Sprintf("testdata/legacy_v1/p%d-%s.bin", p, part))
}
func legacyShares(t testing.TB, p Profile, kind string) (out [3]*KeyShare) {
	for i := range out {
		k, err := UnmarshalKeyShare(frozenV1(t, p, fmt.Sprintf("%s-ks%d", kind, i+1)))
		if err != nil {
			t.Fatal(err)
		}
		out[i] = k
	}
	return
}
func hx(v []byte) string { return hex.EncodeToString(v) }
func testHash(parts ...[]byte) [32]byte {
	return [32]byte(sha3.SumSHAKE256(bytes.Join(parts, nil), 32))
}

func TestG07LegacyVectors(t *testing.T) {
	var v struct {
		Wallet   string   `json:"wallet_hex"`
		Rho      string   `json:"root_rho_hex"`
		Chain    string   `json:"chain_code_hex"`
		Path     []uint32 `json:"child_path"`
		PathHex  string   `json:"child_path_hex"`
		Profiles []struct {
			ID      Profile `json:"profile_id"`
			Input   string  `json:"parameter_preimage_hex"`
			Hash    string  `json:"parameter_hash_hex"`
			Suite   string  `json:"suite_id_hex"`
			Context string  `json:"root_key_context_hex"`
			Child   string  `json:"child_rho_hex"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(g07Read(t, "docs/audit/LEGACY_V1_VECTORS.json"), &v); err != nil {
		t.Fatal(err)
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	path, err := EncodePathBytes(v.Path)
	if err != nil || hx(path) != v.PathHex || len(v.Profiles) != 3 {
		t.Fatal("bad legacy vector set")
	}
	for _, row := range v.Profiles {
		p, err := GetParams(row.ID)
		if err != nil {
			t.Fatal(err)
		}
		input := []byte{p.ProfileID}
		for _, n := range []uint32{p.K, p.L, p.EtaShare, p.BMax, p.Nu, p.R, p.RPrime, p.ParallelSlots, p.MaxBatches, p.Log2QSign} {
			input = binary.BigEndian.AppendUint32(input, n)
		}
		hash := testHash(input)
		suite := append([]byte("\x0cmldsa-tss/v4"), p.ProfileID)
		suite = append(suite, "\x0cdrop2-f64-v1"...)
		suite = append(suite, hash[:]...)
		kc, err := p.rootContext(KeyOriginModeADKG, decode(v.Wallet), [32]byte(decode(v.Rho)), [32]byte(decode(v.Chain)))
		child := p.derivedRho(kc, path)
		if err != nil || len(input) != 41 || hx(input) != row.Input || p.ParameterHash != hash || hx(hash[:]) != row.Hash || len(suite) != 59 || hx(suite) != row.Suite || !bytes.Equal(suite, p.SuiteID[:]) || hx(kc[:]) != row.Context || hx(child[:]) != row.Child {
			t.Fatalf("G07-01 profile %d", row.ID)
		}
	}
}

func TestG07FrozenManifest(t *testing.T) {
	var manifest struct {
		Source string
		Files  []struct {
			File                                         string
			Profile                                      Profile
			Party                                        PartyID
			PathHex, ContextHex, PublicKeySHA256, SHA256 string
			Counters                                     [3]uint32
			Length                                       int
		}
	}
	if err := json.Unmarshal(g07Read(t, "testdata/legacy_v1/manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Source != "bba2c990850b3d41d8e28c79fdf5708a53183a01" || len(manifest.Files) != 27 {
		t.Fatal("unexpected fixture source or count")
	}
	seen := map[string]bool{}
	for _, r := range manifest.Files {
		t.Run(r.File, func(t *testing.T) {
			b := g07Read(t, "testdata/legacy_v1/"+r.File)
			if seen[r.File] || len(b) != r.Length || fmt.Sprintf("%x", sha256.Sum256(b)) != r.SHA256 {
				t.Fatal("fixture digest")
			}
			seen[r.File] = true
			if r.Party == 0 {
				x, err := UnmarshalExtendedRecoveryKey(b)
				if err != nil {
					t.Fatal(err)
				}
				defer x.Zeroize()
				if x.Profile != r.Profile || x.FormatVersion() != 1 || x.Origin() != 0 || hx(x.PathBytes) != r.PathHex || hx(x.KeyContext[:]) != r.ContextHex || !bytes.Equal(g07Marshal(t, x), b) {
					t.Fatal("G07-04 XK1 changed")
				}
				return
			}
			k, err := UnmarshalKeyShare(b)
			if err != nil {
				t.Fatal(err)
			}
			defer k.Zeroize()
			if k.FormatVersion() != 1 || k.Profile != r.Profile || k.PartyID != r.Party || k.ShareCtr != r.Counters[r.Party-1] || hx(k.PathBytes) != r.PathHex || hx(k.KeyContext[:]) != r.ContextHex || fmt.Sprintf("%x", sha256.Sum256(k.PK)) != r.PublicKeySHA256 || !bytes.Equal(g07Marshal(t, k), b) {
				t.Fatal("G07-02/03 KS1 changed")
			}
		})
	}
}

func g07Recover(t *testing.T, roots, shares [3]*KeyShare) {
	t.Helper()
	var restored [3]*KeyShare
	for i, k := range shares {
		r := roots[i]
		meta := RecoveryContextV2{r.Profile, r.KeySuiteID(), r.Origin(), r.WalletInstanceID, r.Rho, r.ChainCode, r.KeyContext}
		var err error
		if k.FormatVersion() == 1 {
			if k.Origin() == KeyOriginModeADKG {
				restored[i], err = RecoverRootShare(k.Profile, k.WalletInstanceID, k.PartyID, r.rootSeed, k.ShareCtr, k.Rho, k.ChainCode, k.PartyPublicT)
			} else {
				restored[i], err = RecoverDerivedShare(k.Profile, k.WalletInstanceID, k.PartyID, r.rootSeed, k.KeyContext, k.ChainCode, k.Path, k.ShareCtr, k.PartyPublicT)
			}
		} else {
			if k.Origin() == KeyOriginModeADKG {
				restored[i], err = RecoverRootShareV2(meta, k.PartyID, r.rootSeed, k.ShareCtr, k.PartyPublicT)
				if _, e := RecoverRootShare(k.Profile, k.WalletInstanceID, k.PartyID, r.rootSeed, k.ShareCtr, k.Rho, k.ChainCode, k.PartyPublicT); e == nil {
					t.Fatal("v1 recovery accepted v2")
				}
			} else {
				restored[i], err = RecoverDerivedShareV2(meta, k.PartyID, r.rootSeed, k.Path, k.ShareCtr, k.PartyPublicT)
				meta.KeyContext[0] ^= 1
				if _, e := RecoverDerivedShareV2(meta, k.PartyID, r.rootSeed, k.Path, k.ShareCtr, k.PartyPublicT); e == nil {
					t.Fatal("wrong recovery context accepted")
				}
			}
			meta.KeySuiteID[0] ^= 1
			if _, e := RecoverRootShareV2(meta, k.PartyID, r.rootSeed, r.ShareCtr, r.PartyPublicT); !errors.Is(e, ErrSuiteMismatch) {
				t.Fatal("wrong recovery suite")
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		defer restored[i].Zeroize()
		if !bytes.Equal(g07Marshal(t, k), g07Marshal(t, restored[i])) {
			t.Fatal("G07-05 recovery diverged")
		}
	}
	x, err := CombineExportExtendedKey(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Zeroize()
	raw := g07Marshal(t, x)
	ref := shares[0]
	kind := "root"
	if len(ref.Path) > 0 {
		kind = "child"
	}
	frozen := frozenV1(t, ref.Profile, kind+"-xk")
	if ref.FormatVersion() == 1 {
		if !bytes.Equal(raw, frozen) {
			t.Fatal("legacy export changed")
		}
	} else {
		if len(raw) != len(frozen)+65 || string(raw[:8]) != "MLDSAXK2" || raw[8] != byte(ref.Profile) || raw[9] != byte(ref.Origin()) || !bytes.Equal(raw[10:42], ref.key.id[:]) || !bytes.Equal(raw[42:74], ref.key.hash[:]) {
			t.Fatal("XK2 header")
		}
		loaded, err := UnmarshalExtendedRecoveryKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		defer loaded.Zeroize()
		if loaded.Origin() != ref.Origin() || loaded.key != ref.key || !bytes.Equal(g07Marshal(t, loaded), raw) {
			t.Fatal("XK2 round trip")
		}
	}
	if ref.Profile == MLDSA65ExportCompat {
		assertCirclStandardExportRoundTrip(t, restored)
	} else {
		sk, err := CombineExportStandardPrivateKey(restored)
		defer clear(sk)
		if !errors.Is(err, ErrExceedsStandardEta) {
			t.Fatalf("expected eta rejection: %v", err)
		}
	}
}

func TestG07Versions(t *testing.T) {
	for _, p := range []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat} {
		t.Run(fmt.Sprint(p), func(t *testing.T) {
			old := legacyShares(t, p, "root")
			oldChild := legacyShares(t, p, "child")
			derived := runFullDerive(t, old, []uint32{7, 42}, [32]byte{0xd1})
			for i, k := range derived {
				if !bytes.Equal(g07Marshal(t, k), g07Marshal(t, oldChild[i])) {
					t.Fatal("legacy derivation changed")
				}
			}
			roots := g07Roots(p)
			kids := runFullDerive(t, roots, []uint32{7, 42}, [32]byte{0xd1})
			params, err := GetParamsV2(p)
			if err != nil {
				t.Fatal(err)
			}
			r := roots[0]
			lp := append(binary.BigEndian.AppendUint32(nil, uint32(len(r.WalletInstanceID))), r.WalletInstanceID...)
			want := testHash([]byte("mldsa-tss/key-ctx/v5"), r.key.id[:], []byte{1}, lp, []byte{1, 2, 3}, r.Rho[:], r.ChainCode[:])
			if want != r.KeyContext || want == old[0].KeyContext || want == testHash([]byte("mldsa-tss/key-ctx/v5"), r.key.id[:], lp, []byte{1, 2, 3}, r.Rho[:], r.ChainCode[:]) {
				t.Fatal("root binding")
			}
			for i, set := range [][3]*KeyShare{roots, kids} {
				legacy := [][3]*KeyShare{old, oldChild}[i]
				for j, k := range set {
					raw := g07Marshal(t, k)
					if len(raw) != len(g07Marshal(t, legacy[j]))+64 || !bytes.Equal(raw[:9], []byte("MLDSAKS1\x02")) || raw[9] != byte(p) || raw[10] != byte(i+1) || !bytes.Equal(raw[11:43], params.key.id[:]) || !bytes.Equal(raw[43:75], params.key.hash[:]) || k.SuiteID != [59]byte{} || k.ParameterHash != [32]byte{} || k.KeyContext != want {
						t.Fatal("KS2 header or context")
					}
					loaded, err := UnmarshalKeyShare(raw)
					if err != nil {
						t.Fatal(err)
					}
					if loaded.key != params.key || !bytes.Equal(raw, g07Marshal(t, loaded)) {
						t.Fatal("KS2 round trip")
					}
					set[j] = loaded
				}
				mixed := set
				mixed[1] = legacy[1]
				if _, err := CombineExportExtendedKey(mixed); err == nil {
					t.Fatal("mixed export")
				}
				g07Recover(t, old, legacy)
				g07Recover(t, roots, set)
			}
		})
	}
}

func TestG07MalformedRecords(t *testing.T) {
	for _, p := range []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat} {
		roots := g07Roots(p)
		children := runFullDerive(t, roots, []uint32{7, 42}, [32]byte{1})
		for _, set := range [][3]*KeyShare{legacyShares(t, p, "root"), legacyShares(t, p, "child"), roots, children} {
			k := set[0]
			t.Run(fmt.Sprintf("p%d/v%d/origin%d", p, k.FormatVersion(), k.Origin()), func(t *testing.T) {
				x, err := CombineExportExtendedKey(set)
				if err != nil {
					t.Fatal(err)
				}
				defer x.Zeroize()
				ks, xk := g07Marshal(t, k), g07Marshal(t, x)
				badKS := func(b []byte) {
					t.Helper()
					if out, err := UnmarshalKeyShare(b); err == nil || out != nil {
						t.Fatal("accepted malformed KS")
					}
				}
				badXK := func(b []byte) {
					t.Helper()
					if out, err := UnmarshalExtendedRecoveryKey(b); err == nil || out != nil {
						t.Fatal("accepted malformed XK")
					}
				}
				flip := func(b []byte, at int) []byte { c := bytes.Clone(b); c[at] ^= 0x80; return c }
				badKS(xk)
				badXK(ks)
				badKS(append(bytes.Clone(ks), 0))
				badXK(append(bytes.Clone(xk), 0))
				badKS(ks[:len(ks)-1])
				badXK(xk[:len(xk)-1])
				ko, xo := 0, 0
				if k.FormatVersion() == 2 {
					ko, xo = 64, 65
					for _, at := range []int{11, 42, 43, 74} {
						badKS(flip(ks, at))
					}
					for _, at := range []int{9, 10, 41, 42, 73} {
						badXK(flip(xk, at))
					}
					for _, origin := range []byte{3, byte(3 - k.Origin())} {
						a, b := bytes.Clone(ks), bytes.Clone(xk)
						a[10], b[9] = origin, origin
						badKS(a)
						badXK(b)
					}
					a, b := bytes.Clone(ks), bytes.Clone(xk)
					a[8], b[7] = 1, '1'
					badKS(a)
					badXK(b)
				}
				for i := range 21 + ko {
					badKS(ks[:i])
				}
				for i := range 45 + xo {
					badXK(xk[:i])
				}
				for _, id := range []byte{0, 4, 255} {
					a, b := bytes.Clone(ks), bytes.Clone(xk)
					a[9], b[8] = id, id
					badKS(a)
					badXK(b)
				}
				path := ko + 25 + len(k.WalletInstanceID)
				rho := path + len(k.PathBytes)
				for _, at := range []int{8, 10, ko + 12, ko + 17, path - 4, path, rho, rho + 64, rho + 96 + len(k.PK) + 64} {
					badKS(flip(ks, at))
				}
				if k.HasRootSeed() {
					for _, at := range []int{ko + 16, ko + 21, rho + 32, len(ks) - 1} {
						badKS(flip(ks, at))
					}
				} else {
					badKS(flip(ks, rho-1))
					// Child wallet bytes cannot authenticate the root.
					if _, err := UnmarshalKeyShare(flip(ks, ko+21)); err != nil {
						t.Fatal(err)
					}
				}
				xr := xo + 45 + len(k.PathBytes)
				for _, at := range []int{7, xo + 41, xr, xr + 64, xr + 128, len(xk) - 1} {
					badXK(flip(xk, at))
				}
				// K and an XK root's inherited context need host authentication.
				if _, err := UnmarshalExtendedRecoveryKey(flip(xk, xr+32)); err != nil {
					t.Fatal(err)
				}
				if len(k.Path) == 0 {
					if _, err := UnmarshalExtendedRecoveryKey(flip(xk, xo+9)); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}
