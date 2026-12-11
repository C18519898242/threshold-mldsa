package mldsa

import (
	"crypto/sha3"
	"encoding/binary"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
)

// Profile selects an experimental 3-of-3 Threshold ML-DSA parameter profile.
type Profile uint8

const (
	MLDSA65Default      Profile = iota + 1 // profileID=1: primary ML-DSA-65 profile (eta_share=2, B_max=690, nu=6, r=480000, r'=480195, K=16, MaxBatches=32)
	MLDSA65ExportCompat                    // profileID=2: explicit opt-in reduced-lattice-strength profile (eta_share=1, B_max=405, nu=6, r=470000, r'=470115, K=10, MaxBatches=16) trading security margin for standard 4032B FIPS 204 export compatibility
	MLDSA44                                // profileID=3: primary ML-DSA-44 profile (eta_share=2, B_max=580, nu=2, r=305000, r'=305192, K=32, MaxBatches=32)
	MLDSA87                                // Returns ErrUnsupportedParameterSet in v0.5
)

const (
	protocolVersionTag = "mldsa-tss/v4"
	samplerTag         = "drop2-f64-v1"
)

// ProfileParams holds canonical protocol parameters, bounds, and golden domain tags.
type ProfileParams struct {
	Profile         Profile
	ProfileID       uint8
	K               uint32
	L               uint32
	EtaShare        uint32
	BMax            uint32
	Nu              uint32
	R               uint32
	RPrime          uint32
	ParallelSlots   uint32
	MaxBatches      uint32
	Log2QSign       uint32
	MaxQSign        uint64
	ReceiverR       uint32
	Z1InfCap        int64
	Z2InfCap        int64
	Z1L2Cap         int64
	Z2L2Cap         int64
	Z2CorrThreshold float64
	ParameterHash   [32]byte
	SuiteID         [59]byte
	scheme          fips204.Scheme
}

func computeParameterAndSuiteID(p ProfileParams) ProfileParams {
	var preimage [41]byte
	preimage[0] = p.ProfileID
	binary.BigEndian.PutUint32(preimage[1:5], p.K)
	binary.BigEndian.PutUint32(preimage[5:9], p.L)
	binary.BigEndian.PutUint32(preimage[9:13], p.EtaShare)
	binary.BigEndian.PutUint32(preimage[13:17], p.BMax)
	binary.BigEndian.PutUint32(preimage[17:21], p.Nu)
	binary.BigEndian.PutUint32(preimage[21:25], p.R)
	binary.BigEndian.PutUint32(preimage[25:29], p.RPrime)
	binary.BigEndian.PutUint32(preimage[29:33], p.ParallelSlots)
	binary.BigEndian.PutUint32(preimage[33:37], p.MaxBatches)
	binary.BigEndian.PutUint32(preimage[37:41], p.Log2QSign)

	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(preimage[:])
	_, _ = xof.Read(p.ParameterHash[:])

	// suiteID = uint8(len(ver)) || "mldsa-tss/v4" || uint8(profileID) || uint8(len(samp)) || "drop2-f64-v1" || parameterHash
	// len = 1 + 12 + 1 + 1 + 12 + 32 = 59 bytes.
	off := 0
	p.SuiteID[off] = uint8(len(protocolVersionTag))
	off++
	copy(p.SuiteID[off:], protocolVersionTag)
	off += len(protocolVersionTag)
	p.SuiteID[off] = p.ProfileID
	off++
	p.SuiteID[off] = uint8(len(samplerTag))
	off++
	copy(p.SuiteID[off:], samplerTag)
	off += len(samplerTag)
	copy(p.SuiteID[off:], p.ParameterHash[:])
	return p
}

var (
	paramsDefault = computeParameterAndSuiteID(ProfileParams{
		Profile:         MLDSA65Default,
		ProfileID:       1,
		K:               6,
		L:               5,
		EtaShare:        2,
		BMax:            690,
		Nu:              6,
		R:               480000,
		RPrime:          480195,
		ParallelSlots:   16,
		MaxBatches:      32,
		Log2QSign:       30,
		MaxQSign:        1 << 30,
		ReceiverR:       480020,
		Z1InfCap:        650000,
		Z2InfCap:        110000,
		Z1L2Cap:         2280000,
		Z2L2Cap:         400000,
		Z2CorrThreshold: 0.3,
		scheme:          fips204.MLDSA65(),
	})

	paramsExportCompat = computeParameterAndSuiteID(ProfileParams{
		Profile:         MLDSA65ExportCompat,
		ProfileID:       2,
		K:               6,
		L:               5,
		EtaShare:        1,
		BMax:            405,
		Nu:              6,
		R:               470000,
		RPrime:          470115,
		ParallelSlots:   10,
		MaxBatches:      16,
		Log2QSign:       30,
		MaxQSign:        1 << 30,
		ReceiverR:       470020,
		Z1InfCap:        650000,
		Z2InfCap:        110000,
		Z1L2Cap:         2280000,
		Z2L2Cap:         400000,
		Z2CorrThreshold: 0.3,
		scheme:          fips204.MLDSA65(),
	})

	paramsMLDSA44 = computeParameterAndSuiteID(ProfileParams{
		Profile:         MLDSA44,
		ProfileID:       3,
		K:               4,
		L:               4,
		EtaShare:        2,
		BMax:            580,
		Nu:              2,
		R:               305000,
		RPrime:          305192,
		ParallelSlots:   32,
		MaxBatches:      32,
		Log2QSign:       30,
		MaxQSign:        1 << 30,
		ReceiverR:       305020,
		Z1InfCap:        165000,
		Z2InfCap:        82500,
		Z1L2Cap:         520000,
		Z2L2Cap:         260000,
		Z2CorrThreshold: 0.3,
		scheme:          fips204.MLDSA44(),
	})
)

// GetParams returns the canonical parameters for supported profiles, or ErrUnsupportedParameterSet.
func GetParams(p Profile) (ProfileParams, error) {
	switch p {
	case MLDSA65Default:
		return paramsDefault, nil
	case MLDSA65ExportCompat:
		return paramsExportCompat, nil
	case MLDSA44:
		return paramsMLDSA44, nil
	default:
		return ProfileParams{}, ErrUnsupportedParameterSet
	}
}
