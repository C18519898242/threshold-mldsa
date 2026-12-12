package mldsa

import (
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
	key             keySuite
}

// Frozen byte constants from LEGACY_V1_VECTORS.json. Never derive a
// persisted v1 identity from the current signing algorithm.
func legacyIdentity(profile Profile) ([32]byte, [59]byte) {
	switch profile {
	case MLDSA65Default:
		return [32]byte{
				0x57, 0x2f, 0xe8, 0xb3, 0xeb, 0xc1, 0x37, 0x52,
				0xcd, 0x8c, 0x07, 0x32, 0x9d, 0x39, 0x45, 0xd7,
				0xdc, 0xc2, 0x18, 0x75, 0x44, 0x08, 0x8f, 0x51,
				0x14, 0xb7, 0x74, 0x07, 0x19, 0x8a, 0x6b, 0x54,
			}, [59]byte{
				0x0c, 0x6d, 0x6c, 0x64, 0x73, 0x61, 0x2d, 0x74,
				0x73, 0x73, 0x2f, 0x76, 0x34, 0x01, 0x0c, 0x64,
				0x72, 0x6f, 0x70, 0x32, 0x2d, 0x66, 0x36, 0x34,
				0x2d, 0x76, 0x31, 0x57, 0x2f, 0xe8, 0xb3, 0xeb,
				0xc1, 0x37, 0x52, 0xcd, 0x8c, 0x07, 0x32, 0x9d,
				0x39, 0x45, 0xd7, 0xdc, 0xc2, 0x18, 0x75, 0x44,
				0x08, 0x8f, 0x51, 0x14, 0xb7, 0x74, 0x07, 0x19,
				0x8a, 0x6b, 0x54,
			}
	case MLDSA65ExportCompat:
		return [32]byte{
				0x02, 0x1b, 0xba, 0xea, 0xfd, 0xbc, 0xd2, 0xcb,
				0xdf, 0x99, 0x73, 0x53, 0xd7, 0x18, 0x79, 0xae,
				0x1a, 0xf1, 0x0e, 0x78, 0x13, 0x24, 0x56, 0xe4,
				0xed, 0x0d, 0xdb, 0x80, 0xa0, 0x67, 0xbe, 0x0e,
			}, [59]byte{
				0x0c, 0x6d, 0x6c, 0x64, 0x73, 0x61, 0x2d, 0x74,
				0x73, 0x73, 0x2f, 0x76, 0x34, 0x02, 0x0c, 0x64,
				0x72, 0x6f, 0x70, 0x32, 0x2d, 0x66, 0x36, 0x34,
				0x2d, 0x76, 0x31, 0x02, 0x1b, 0xba, 0xea, 0xfd,
				0xbc, 0xd2, 0xcb, 0xdf, 0x99, 0x73, 0x53, 0xd7,
				0x18, 0x79, 0xae, 0x1a, 0xf1, 0x0e, 0x78, 0x13,
				0x24, 0x56, 0xe4, 0xed, 0x0d, 0xdb, 0x80, 0xa0,
				0x67, 0xbe, 0x0e,
			}
	case MLDSA44:
		return [32]byte{
				0xb3, 0x35, 0x77, 0x3f, 0x5f, 0xe5, 0xd6, 0xe7,
				0x2b, 0x8b, 0x56, 0x77, 0x3d, 0x38, 0x08, 0xdb,
				0x51, 0x63, 0xc7, 0xd0, 0x47, 0x0e, 0xdd, 0xa9,
				0xaa, 0xf0, 0x4d, 0xfa, 0xe7, 0xfd, 0xdf, 0x7f,
			}, [59]byte{
				0x0c, 0x6d, 0x6c, 0x64, 0x73, 0x61, 0x2d, 0x74,
				0x73, 0x73, 0x2f, 0x76, 0x34, 0x03, 0x0c, 0x64,
				0x72, 0x6f, 0x70, 0x32, 0x2d, 0x66, 0x36, 0x34,
				0x2d, 0x76, 0x31, 0xb3, 0x35, 0x77, 0x3f, 0x5f,
				0xe5, 0xd6, 0xe7, 0x2b, 0x8b, 0x56, 0x77, 0x3d,
				0x38, 0x08, 0xdb, 0x51, 0x63, 0xc7, 0xd0, 0x47,
				0x0e, 0xdd, 0xa9, 0xaa, 0xf0, 0x4d, 0xfa, 0xe7,
				0xfd, 0xdf, 0x7f,
			}
	default:
		panic("unregistered legacy profile")
	}
}

func legacyParams(p ProfileParams) ProfileParams {
	p.ParameterHash, p.SuiteID = legacyIdentity(p.Profile)
	p.key = keySuite{format: KeyFormatV1}
	return p
}

var (
	paramsDefault = legacyParams(ProfileParams{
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

	paramsExportCompat = legacyParams(ProfileParams{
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

	paramsMLDSA44 = legacyParams(ProfileParams{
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

// GetParams returns the frozen v1 parameters for supported profiles, or ErrUnsupportedParameterSet.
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
