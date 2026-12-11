//go:build mldsa_testing

package mldsa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestModeB_SplitStandardKeyAndCirclLoop(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x99
	seed[15] = 0x5A

	// Mode B must reject MLDSA65ExportCompat and unsupported profiles.
	if _, err := SplitFromSeed(MLDSA65ExportCompat, seed, []byte("bad-modeb-profile")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage for ExportCompat Mode B, got %v", err)
	}
	if _, err := SplitFromSeed(MLDSA87, seed, []byte("unsupported-modeb")); !errors.Is(err, ErrUnsupportedParameterSet) {
		t.Fatalf("expected ErrUnsupportedParameterSet for MLDSA87 Mode B, got %v", err)
	}

	// 1. ML-DSA-65 Mode B (4032B byte-exact round-trip).
	pkOrig, skOrig := mldsa65.NewKeyFromSeed(&seed)
	pkOrigBytes, err := pkOrig.MarshalBinary()
	if err != nil {
		t.Fatalf("pkOrig.MarshalBinary: %v", err)
	}
	skOrigBytes, err := skOrig.MarshalBinary()
	if err != nil {
		t.Fatalf("skOrig.MarshalBinary: %v", err)
	}

	badTR := append([]byte(nil), skOrigBytes...)
	badTR[64] ^= 0x01
	if _, err := SplitStandardPrivateKey(MLDSA65Default, badTR, []byte("mode-b-bad-tr")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage on tampered tr import, got %v", err)
	}
	badT0 := append([]byte(nil), skOrigBytes...)
	badT0[len(badT0)-1] ^= 0x01
	if _, err := SplitStandardPrivateKey(MLDSA65Default, badT0, []byte("mode-b-bad-t0")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage on tampered t0 import, got %v", err)
	}
	// Passing ML-DSA-65 SK to MLDSA44 profile must be rejected.
	if _, err := SplitStandardPrivateKey(MLDSA44, skOrigBytes, []byte("cross-profile-sk")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage on cross-profile SK import, got %v", err)
	}

	shares, err := SplitFromSeed(MLDSA65Default, seed, []byte("mode-b-wallet"))
	if err != nil {
		t.Fatalf("SplitFromSeed(MLDSA65Default): %v", err)
	}
	if !bytes.Equal(shares[0].PK, pkOrigBytes) {
		t.Fatalf("Mode B MLDSA65 aggregated PK != original circl PK")
	}
	skExportedBytes, err := CombineExportStandardPrivateKey(shares)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey: %v", err)
	}
	if !bytes.Equal(skExportedBytes, skOrigBytes) {
		t.Fatalf("Mode B round-trip exported SK != original 4032B SK")
	}
	var skReimported mldsa65.PrivateKey
	if err := skReimported.UnmarshalBinary(skExportedBytes); err != nil {
		t.Fatalf("skReimported.UnmarshalBinary: %v", err)
	}
	var sigOrig, sigReimported [mldsa65.SignatureSize]byte
	_ = mldsa65.SignTo(skOrig, []byte("det-parity"), []byte("ctx"), false, sigOrig[:])
	_ = mldsa65.SignTo(&skReimported, []byte("det-parity"), []byte("ctx"), false, sigReimported[:])
	if !bytes.Equal(sigOrig[:], sigReimported[:]) {
		t.Fatalf("Mode B deterministic MLDSA65 signature diverged after split/export round-trip")
	}
	assertCirclStandardExportRoundTrip(t, shares)

	// 2. ML-DSA-44 Mode B (2560B byte-exact round-trip + deterministic mldsa44.SignTo parity).
	pk44Orig, sk44Orig := mldsa44.NewKeyFromSeed(&seed)
	pk44Bytes, _ := pk44Orig.MarshalBinary()
	sk44Bytes, _ := sk44Orig.MarshalBinary()
	if len(sk44Bytes) != fips204.MLDSA44().PrivateKeySize {
		t.Fatalf("unexpected circl mldsa44 SK len %d", len(sk44Bytes))
	}
	if _, err := SplitStandardPrivateKey(MLDSA65Default, sk44Bytes, []byte("cross-profile-44to65")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage on ML-DSA-44 SK imported into MLDSA65Default, got %v", err)
	}
	shares44, err := SplitFromSeed(MLDSA44, seed, []byte("mode-b-wallet-44"))
	if err != nil {
		t.Fatalf("SplitFromSeed(MLDSA44): %v", err)
	}
	if !bytes.Equal(shares44[0].PK, pk44Bytes) {
		t.Fatalf("Mode B MLDSA44 aggregated PK != original circl PK")
	}
	sk44Exported, err := CombineExportStandardPrivateKey(shares44)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey(MLDSA44): %v", err)
	}
	if !bytes.Equal(sk44Exported, sk44Bytes) {
		t.Fatalf("Mode B MLDSA44 round-trip exported SK != original 2560B SK")
	}
	var sk44Reimported mldsa44.PrivateKey
	if err := sk44Reimported.UnmarshalBinary(sk44Exported); err != nil {
		t.Fatalf("sk44Reimported.UnmarshalBinary: %v", err)
	}
	var sig44Orig, sig44Reimported [mldsa44.SignatureSize]byte
	_ = mldsa44.SignTo(sk44Orig, []byte("det-parity-44"), []byte("ctx"), false, sig44Orig[:])
	_ = mldsa44.SignTo(&sk44Reimported, []byte("det-parity-44"), []byte("ctx"), false, sig44Reimported[:])
	if !bytes.Equal(sig44Orig[:], sig44Reimported[:]) {
		t.Fatalf("Mode B deterministic MLDSA44 signature diverged after split/export round-trip")
	}
	assertCirclStandardExportRoundTrip(t, shares44)
}

func TestModeB_MarshalUnmarshalAndSigning(t *testing.T) {
	walletID := []byte("modeb-persist-sign-wallet")
	var dealerSeed [32]byte
	dealerSeed[0] = 0x7E
	dealerSeed[31] = 0x19

	msg := []byte("modeb-signing-payload")

	for _, prof := range []Profile{MLDSA65Default, MLDSA44} {
		shares, err := SplitFromSeed(prof, dealerSeed, walletID)
		if err != nil {
			t.Fatalf("SplitFromSeed(prof=%d): %v", prof, err)
		}

		var reloaded [3]*KeyShare
		for i := 0; i < 3; i++ {
			raw, mErr := shares[i].MarshalBinary()
			if mErr != nil {
				t.Fatalf("MarshalBinary(prof=%d, p=%d): %v", prof, i+1, mErr)
			}
			ks, uErr := UnmarshalKeyShare(raw)
			clear(raw)
			if uErr != nil {
				t.Fatalf("UnmarshalKeyShare(prof=%d, p=%d): %v", prof, i+1, uErr)
			}
			if ks.Origin() != KeyOriginModeBImport || ks.HasRootSeed() || ks.ShareCtr != 0 ||
				ks.KeyContext != shares[i].KeyContext || !bytes.Equal(ks.PK, shares[i].PK) || ks.TR != shares[i].TR {
				t.Fatalf("Mode B metadata mismatch after reload (prof=%d, p=%d)", prof, i+1)
			}
			reloaded[i] = ks
		}

		// Mode B ShareCtr MUST be 0 on MarshalBinary and UnmarshalKeyShare.
		rawModeB, err := reloaded[0].MarshalBinary()
		if err != nil {
			t.Fatalf("Mode B MarshalBinary(prof=%d): %v", prof, err)
		}
		badCtrShare := *reloaded[0]
		badCtrShare.ShareCtr = 1
		if _, err := badCtrShare.MarshalBinary(); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("Mode B MarshalBinary(ShareCtr=1, prof=%d) err = %v, want ErrInvalidMessage", prof, err)
		}
		badCtrBlob := append([]byte(nil), rawModeB...)
		binary.BigEndian.PutUint32(badCtrBlob[13:17], 1)
		if _, err := UnmarshalKeyShare(badCtrBlob); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("Mode B UnmarshalKeyShare(shareCtr=1, prof=%d) err = %v, want ErrInvalidMessage", prof, err)
		}
		clear(rawModeB)

		assertCirclStandardExportRoundTrip(t, reloaded)

		var sid [32]byte
		sid[0] = 0x67
		sid[1] = byte(prof)
		sig := runFullSignPure(t, reloaded, makeThreeGuards(), sid, msg, []byte("modeb-ctx"))
		switch prof {
		case MLDSA65Default:
			var pk mldsa65.PublicKey
			if err := pk.UnmarshalBinary(reloaded[0].PK); err != nil {
				t.Fatalf("mldsa65.PublicKey.UnmarshalBinary: %v", err)
			}
			if !mldsa65.Verify(&pk, msg, []byte("modeb-ctx"), sig) {
				t.Fatalf("Mode B MLDSA65 signature failed circl Verify")
			}
		case MLDSA44:
			var pk mldsa44.PublicKey
			if err := pk.UnmarshalBinary(reloaded[0].PK); err != nil {
				t.Fatalf("mldsa44.PublicKey.UnmarshalBinary: %v", err)
			}
			if !mldsa44.Verify(&pk, msg, []byte("modeb-ctx"), sig) {
				t.Fatalf("Mode B MLDSA44 signature failed circl Verify")
			}
		}

		for i := 0; i < 3; i++ {
			shares[i].Zeroize()
			reloaded[i].Zeroize()
		}
	}
}

func TestThreeWayCirclClosedLoop_ModeB(t *testing.T) {
	walletID := []byte("closed-loop-modeb-wallet")
	var dealerSeed [32]byte
	dealerSeed[0] = 0xB3
	dealerSeed[31] = 0x7E

	// 1. Mode B Trusted Dealer / SplitFromSeed imported key + byte-exact 4032B round-trip parity (MLDSA65Default).
	_, skOrigCircl := mldsa65.NewKeyFromSeed(&dealerSeed)
	skOrigBytes, err := skOrigCircl.MarshalBinary()
	if err != nil {
		t.Fatalf("skOrigCircl.MarshalBinary: %v", err)
	}
	modeBShares, err := SplitFromSeed(MLDSA65Default, dealerSeed, walletID)
	if err != nil {
		t.Fatalf("SplitFromSeed(MLDSA65Default): %v", err)
	}
	skExported, err := CombineExportStandardPrivateKey(modeBShares)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey(ModeB65): %v", err)
	}
	if !bytes.Equal(skExported, skOrigBytes) {
		t.Fatalf("ModeB65 round-trip SK != original 4032B SK")
	}
	assertClosedLoopAllThreeChecks(t, "ModeB65-Import", modeBShares)

	// 2. Mode B Trusted Dealer / SplitFromSeed imported key + byte-exact 2560B round-trip parity (MLDSA44).
	_, skOrig44 := mldsa44.NewKeyFromSeed(&dealerSeed)
	skOrig44Bytes, err := skOrig44.MarshalBinary()
	if err != nil {
		t.Fatalf("skOrig44.MarshalBinary: %v", err)
	}
	modeB44Shares, err := SplitFromSeed(MLDSA44, dealerSeed, walletID)
	if err != nil {
		t.Fatalf("SplitFromSeed(MLDSA44): %v", err)
	}
	sk44Exported, err := CombineExportStandardPrivateKey(modeB44Shares)
	if err != nil {
		t.Fatalf("CombineExportStandardPrivateKey(ModeB44): %v", err)
	}
	if !bytes.Equal(sk44Exported, skOrig44Bytes) {
		t.Fatalf("ModeB44 round-trip SK != original 2560B SK")
	}
	assertClosedLoopAllThreeChecks(t, "ModeB44-Import", modeB44Shares)
}
