//go:build !mldsa_testing

package mldsa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestModeB_RejectedInDefaultBuild(t *testing.T) {
	walletID := []byte("modeb-disabled-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0xAA

	for _, prof := range []Profile{MLDSA65Default, MLDSA44} {
		shares := runFullDKG(t, prof, walletID, dkgSID, [3][]byte{nil, nil, nil})
		defer func() {
			for i := range shares {
				shares[i].Zeroize()
			}
		}()

		// 1. Serialized MLDSAKS1 v1 blob with origin=KeyOriginModeBImport (and ShareCtr=0) MUST fail UnmarshalKeyShare.
		raw, err := shares[0].MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary(prof=%d): %v", prof, err)
		}
		defer clear(raw)

		mutated := append([]byte(nil), raw...)
		// Header: magic(8) + version(1) + profile(1) + origin(1) + partyID(1) + flags(1) + shareCtr(4)
		mutated[10] = byte(KeyOriginModeBImport)
		binary.BigEndian.PutUint32(mutated[13:17], 0)
		if _, err := UnmarshalKeyShare(mutated); !errors.Is(err, ErrInvalidMessage) || !errors.Is(err, ErrModeBDisabled) {
			t.Fatalf("UnmarshalKeyShare(ModeB origin, prof=%d) err = %v, want ErrInvalidMessage + ErrModeBDisabled", prof, err)
		}

		// 2. In-memory Mode B shares MUST fail MarshalBinary, Sign, Derive, and CombineExport* in default builds.
		var modeBShares [3]*KeyShare
		for i := 0; i < 3; i++ {
			cp := *shares[i]
			cp.origin = KeyOriginModeBImport
			cp.ShareCtr = 0
			cp.hasRootSeed = false
			cp.rootSeed = [32]byte{}
			modeBShares[i] = &cp
		}

		if _, err := modeBShares[0].MarshalBinary(); !errors.Is(err, ErrInvalidMessage) || !errors.Is(err, ErrModeBDisabled) {
			t.Fatalf("MarshalBinary(ModeB, prof=%d) err = %v, want ErrInvalidMessage + ErrModeBDisabled", prof, err)
		}
		var signSID [32]byte
		signSID[0] = 0xAB
		if _, err := NewPureSignSession(modeBShares[0], signSID, []byte("msg"), nil, NewInMemoryGuard()); !errors.Is(err, ErrInvalidMessage) || !errors.Is(err, ErrModeBDisabled) {
			t.Fatalf("NewPureSignSession(ModeB, prof=%d) err = %v, want ErrInvalidMessage + ErrModeBDisabled", prof, err)
		}
		if _, err := NewExternalMuSignSession(modeBShares[0], signSID, make([]byte, 64), NewInMemoryGuard()); !errors.Is(err, ErrInvalidMessage) || !errors.Is(err, ErrModeBDisabled) {
			t.Fatalf("NewExternalMuSignSession(ModeB, prof=%d) err = %v, want ErrInvalidMessage + ErrModeBDisabled", prof, err)
		}
		if _, err := NewDeriveSession(modeBShares[0], []uint32{1}, signSID); !errors.Is(err, ErrMissingRootSeed) {
			t.Fatalf("NewDeriveSession(ModeB, prof=%d) err = %v, want ErrMissingRootSeed", prof, err)
		}
		modeBWithSeed := *modeBShares[0]
		modeBWithSeed.hasRootSeed = true
		if _, err := NewDeriveSession(&modeBWithSeed, []uint32{1}, signSID); !errors.Is(err, ErrInvalidMessage) || !errors.Is(err, ErrModeBDisabled) {
			t.Fatalf("NewDeriveSession(ModeB+seed, prof=%d) err = %v, want ErrInvalidMessage + ErrModeBDisabled", prof, err)
		}
		if _, err := CombineExportStandardPrivateKey(modeBShares); !errors.Is(err, ErrInvalidMessage) || !errors.Is(err, ErrModeBDisabled) {
			t.Fatalf("CombineExportStandardPrivateKey(ModeB, prof=%d) err = %v, want ErrInvalidMessage + ErrModeBDisabled", prof, err)
		}
		if _, err := CombineExportExtendedKey(modeBShares); !errors.Is(err, ErrInvalidMessage) || !errors.Is(err, ErrModeBDisabled) {
			t.Fatalf("CombineExportExtendedKey(ModeB, prof=%d) err = %v, want ErrInvalidMessage + ErrModeBDisabled", prof, err)
		}

		// Confirm valid Mode A shares from the same DKG still marshal cleanly.
		if got, err := shares[0].MarshalBinary(); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("Mode A MarshalBinary sanity check failed (prof=%d): err=%v", prof, err)
		}
	}
}
