package mldsa

import (
	"bytes"
	"fmt"
)

// Storage format and signing protocol versions are independent.
const (
	KeyFormatV1       uint8 = 1
	KeyFormatV2       uint8 = 2
	energyScreeningID       = "fft-negacyclic-energy-v1"
)

type keySuite struct {
	format   uint8
	id, hash [32]byte
}

// FormatVersion returns the persisted key format (1 or 2).
func (k *KeyShare) FormatVersion() uint8 { return k.key.format }

// KeySuiteID returns the v2 key identity. For v1 use SuiteID.
func (k *KeyShare) KeySuiteID() [32]byte { return k.key.id }

// KeyParameterHash returns the v2 parameter hash. For v1 use ParameterHash.
func (k *KeyShare) KeyParameterHash() [32]byte { return k.key.hash }

// FormatVersion returns the recovery file format (1 or 2).
func (e *ExtendedRecoveryKey) FormatVersion() uint8 { return e.key.format }

// KeySuiteID returns the v2 ID, or zero for XK1.
func (e *ExtendedRecoveryKey) KeySuiteID() [32]byte { return e.key.id }

// KeyParameterHash returns the v2 parameter hash, or zero for XK1.
func (e *ExtendedRecoveryKey) KeyParameterHash() [32]byte { return e.key.hash }

// Origin returns zero for XK1, which did not store provenance.
func (e *ExtendedRecoveryKey) Origin() KeyOrigin { return e.origin }

func suiteHashes(kind string, version string, profile byte, values []uint32, tag string, margin bool) (hash, id [32]byte) {
	data := []byte{profile}
	for _, n := range values {
		data = appendUint32BE(data, n)
	}
	data = appendUint32BE(data, uint32(len(tag)))
	data = append(data, tag...)
	if margin {
		data = appendUint32BE(data, 1)
		data = appendUint32BE(data, 1000)
	}
	shake256Fixed(hash[:], []byte("mldsa-tss/"+kind+"-params/"+version), data)
	shake256Fixed(id[:], []byte("mldsa-tss/"+kind+"-suite/"+version), []byte{profile}, hash[:])
	return
}

func (p ProfileParams) screeningID() string {
	if p.Profile == MLDSA65Default {
		return energyScreeningID
	}
	return "fft-negacyclic-v1"
}

func keySuiteV2(p ProfileParams, screen string) keySuite {
	h, id := suiteHashes("key", "v2", p.ProfileID, []uint32{p.K, p.L, p.EtaShare, p.BMax, p.Nu, uint32(p.scheme.Tau)}, screen, true)
	return keySuite{KeyFormatV2, id, h}
}

// Both generations share the approved dimensions and per-key caps.
// Never let a signing-suite update redefine the legacy mapping.
func paramsForFormat(profile Profile, format uint8) (ProfileParams, error) {
	p, err := GetParams(profile)
	if err != nil {
		return ProfileParams{}, err
	}
	switch format {
	case KeyFormatV1:
	case KeyFormatV2:
		p.key = keySuiteV2(p, p.screeningID())
		p.SuiteID = [59]byte{}
		p.ParameterHash = [32]byte{}
	default:
		return ProfileParams{}, fmt.Errorf("%w: unknown key format %d", ErrInvalidMessage, format)
	}
	return p, nil
}

// GetParamsV2 exposes the registered key suite for DKG and offline recovery.
// The legacy SuiteID and ParameterHash fields are zero.
func GetParamsV2(profile Profile) (ProfileParams, error) {
	return paramsForFormat(profile, KeyFormatV2)
}
func (p ProfileParams) KeySuiteID() [32]byte       { return p.key.id }
func (p ProfileParams) KeyParameterHash() [32]byte { return p.key.hash }
func (p ProfileParams) FormatVersion() uint8       { return p.key.format }

func (p ProfileParams) keyID() []byte {
	if p.key.format == KeyFormatV2 {
		return p.key.id[:]
	}
	return p.SuiteID[:]
}

func (p ProfileParams) keyDomain(name string) []byte {
	if p.key.format == KeyFormatV2 {
		return []byte("mldsa-tss/" + name + "/v5")
	}
	return []byte("mldsa-tss/" + name + "/v4")
}

func (p ProfileParams) rootContext(origin KeyOrigin, wallet []byte, rho, chain [32]byte) (kc [32]byte, err error) {
	if p.key.format == KeyFormatV1 {
		return computeKeyContext(p.SuiteID, wallet, rho, chain)
	}
	if origin != KeyOriginModeADKG {
		return kc, ErrInvalidMessage
	}
	lp, err := encodeLenPrefixedBytes(wallet)
	if err != nil {
		return kc, err
	}
	shake256Fixed(kc[:], p.keyDomain("key-ctx"), p.key.id[:], []byte{byte(origin)}, lp, orderedPartyIDsBytes, rho[:], chain[:])
	return kc, nil
}

func (p ProfileParams) derivedRho(kc [32]byte, path []byte) (rho [32]byte) {
	shake256Fixed(rho[:], p.keyDomain("hd-rho"), kc[:], path)
	return
}

func (k keySuite) validHeader(origin KeyOrigin, data []byte) bool {
	return (origin == KeyOriginModeADKG || origin == KeyOriginModeADerive) && len(data) >= 64 && bytes.Equal(data[:32], k.id[:]) && bytes.Equal(data[32:64], k.hash[:])
}

// RecoveryContextV2 must come from authenticated root metadata. The caller
// must authenticate the party, path, saved counter and public shares too.
type RecoveryContextV2 struct {
	Profile                        Profile
	KeySuiteID                     [32]byte
	RootOrigin                     KeyOrigin
	WalletInstanceID               []byte
	RootRho, ChainCode, KeyContext [32]byte
}

func (r RecoveryContextV2) params() (ProfileParams, error) {
	p, err := GetParamsV2(r.Profile)
	if err != nil {
		return ProfileParams{}, err
	}
	if p.key.id != r.KeySuiteID {
		return ProfileParams{}, ErrSuiteMismatch
	}
	kc, err := p.rootContext(r.RootOrigin, r.WalletInstanceID, r.RootRho, r.ChainCode)
	if err != nil {
		return ProfileParams{}, err
	}
	if kc != r.KeyContext {
		return ProfileParams{}, fmt.Errorf("%w: wrong recovery context", ErrInvalidMessage)
	}
	return p, nil
}
