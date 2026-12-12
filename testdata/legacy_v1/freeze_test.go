// Run only as a test overlay at bba2c99 in a clean checkout.
// Every input is public. Never use the output outside tests.
package mldsa

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"testing"
)

func TestFreezeV1(t *testing.T) {
	const dir = "testdata/legacy_v1/"
	type record struct {
		File                        string
		Profile                     Profile
		Party                       PartyID
		PathHex                     string
		Counters                    [3]uint32
		ContextHex, PublicKeySHA256 string
		Length                      int
		SHA256                      string
	}
	var files []record
	write := func(name string, data []byte) {
		f, err := os.OpenFile(dir+name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(data); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	seeds := [3][]byte{bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32)}
	for _, p := range []Profile{MLDSA65Default, MLDSA65ExportCompat, MLDSA44} {
		roots, _, _, _, _, _, _, _, _ := runDeterministicDKGForFuzz(p, []byte("batch3"), [32]byte{0xd0}, seeds)
		children := runFullDerive(t, roots, []uint32{7, 42}, [32]byte{0xd1})
		for i, set := range [][3]*KeyShare{roots, children} {
			ref := set[0]
			base := fmt.Sprintf("p%d-%s", p, []string{"root", "child"}[i])
			emit := func(suffix string, party PartyID, obj interface{ MarshalBinary() ([]byte, error) }) {
				b, err := obj.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				name := base + suffix + ".bin"
				write(name, b)
				files = append(files, record{name, p, party, fmt.Sprintf("%x", ref.PathBytes), [3]uint32{set[0].ShareCtr, set[1].ShareCtr, set[2].ShareCtr}, fmt.Sprintf("%x", ref.KeyContext), fmt.Sprintf("%x", sha256.Sum256(ref.PK)), len(b), fmt.Sprintf("%x", sha256.Sum256(b))})
			}
			for _, k := range set {
				emit(fmt.Sprintf("-ks%d", k.PartyID), k.PartyID, k)
			}
			x, err := CombineExportExtendedKey(set)
			if err != nil {
				t.Fatal(err)
			}
			emit("-xk", 0, x)
			x.Zeroize()
			if i == 0 {
				ref.hasRootSeed = false
				clear(ref.rootSeed[:])
				emit("-seedless", 1, ref)
			}
		}
	}
	b, err := json.MarshalIndent(map[string]any{"source": "bba2c990850b3d41d8e28c79fdf5708a53183a01", "toolchain": runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH, "inputs": "PUBLIC TEST ONLY. wallet=batch3, DKG sid=d0||0^31, derive sid=d1||0^31, path=[7,42], party seeds 11/22/33 hex repeated 32 times. See freeze_test.go and runDeterministicDKGForFuzz. Party 0 denotes XK1.", "files": files}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	write("manifest.json", append(b, '\n'))
}
