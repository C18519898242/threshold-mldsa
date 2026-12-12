package mldsa

import (
	"bytes"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

// The release selects one protocol for DKG and signing. No peer input, API
// option or build flag may select it. The empty v4 descriptor is retained
// for compatibility tests only.
type protocol struct {
	samplerTag string
	// Pin each approved suite independently of the parameter calculation.
	signIDs [4][32]byte
}

const signHeaderSize = 33

// drop2-fx-strip-v1 binds the strip distribution, 4096-trial cap,
// F=256/320, Newton scaling, residue rounding and exact norm test.
func activeProtocol() protocol {
	return protocol{samplerTag: "drop2-fx-strip-v1", signIDs: [4][32]byte{
		MLDSA65Default: {
			0x51, 0x82, 0xbb, 0xcf, 0xda, 0xe2, 0xa4, 0x49,
			0xfb, 0x69, 0xca, 0x22, 0xbd, 0xf4, 0x60, 0x86,
			0xf8, 0x1e, 0x67, 0x61, 0xa7, 0xf0, 0x7d, 0x9e,
			0x5f, 0x6e, 0xc4, 0x04, 0x8a, 0x4b, 0x7d, 0x42,
		},
		MLDSA65ExportCompat: {
			0x43, 0x40, 0x07, 0x72, 0x18, 0xe3, 0xc3, 0x07,
			0x51, 0xb8, 0x8d, 0x29, 0xf0, 0x88, 0x21, 0x7c,
			0x8c, 0xbe, 0x4a, 0x37, 0x87, 0x88, 0xde, 0xef,
			0x74, 0xcf, 0x75, 0x77, 0x38, 0x03, 0x72, 0xf5,
		},
		MLDSA44: {
			0x42, 0x42, 0xb2, 0x84, 0xab, 0xbb, 0x52, 0x12,
			0x6f, 0x70, 0x23, 0x38, 0x0b, 0x64, 0x17, 0x98,
			0xf3, 0x61, 0x28, 0x27, 0xdf, 0x8d, 0x95, 0x2d,
			0xde, 0x54, 0x11, 0xc7, 0x6f, 0xe4, 0xca, 0xa1,
		},
	}}
}

func (p protocol) keyFormat() uint8 {
	if p.samplerTag == "" {
		return KeyFormatV1
	}
	return KeyFormatV2
}

func signHashesV5(p ProfileParams, tag string) (hash, id [32]byte) {
	return suiteHashes("sign", "v5", p.ProfileID, []uint32{p.K, p.L, p.Nu, p.R, p.RPrime, p.ParallelSlots, p.MaxBatches, p.Log2QSign}, tag, false)
}

// bind checks the complete registered parameter set before any guard call.
// This includes the verification caps which are not all encoded in the hash.
func (v protocol) bind(p ProfileParams) (prefix []byte, header []byte, err error) {
	registered, err := paramsForFormat(p.Profile, p.key.format)
	if err != nil || p != registered || p.Log2QSign >= 64 || p.MaxQSign != uint64(1)<<p.Log2QSign {
		return nil, nil, ErrSuiteMismatch
	}
	if v.samplerTag == "" {
		if p.key.format != KeyFormatV1 {
			return nil, nil, ErrSuiteMismatch
		}
		return bytes.Clone(p.SuiteID[:]), nil, nil
	}
	_, id := signHashesV5(p, v.samplerTag)
	if id != v.signIDs[p.Profile] {
		return nil, nil, ErrSuiteMismatch
	}
	ref := p.keyID()
	prefix = append([]byte("mldsa-tss/sign-ctx/v5"), p.key.format)
	prefix = appendUint32BE(prefix, uint32(len(ref)))
	prefix = append(prefix, ref...)
	prefix = append(prefix, id[:]...)
	return prefix, append([]byte{5}, id[:]...), nil
}

func (s *signSession) signDomain(name string) []byte {
	if len(s.frameHeader) != 0 {
		return []byte("mldsa-tss/" + name + "/v5")
	}
	return []byte("mldsa-tss/" + name + "/v4")
}

// Allocate the wire header and body together. The body starts at batch.
func (s *signSession) payload(length, capacity int) (wire, body []byte) {
	n := len(s.frameHeader)
	wire = make([]byte, n+length, n+capacity)
	copy(wire, s.frameHeader)
	return wire, wire[n:]
}

// A valid v4 batch cannot start with 0x05. Check the extra header and
// phase-specific length as well, so other malformed v4 bodies retain their
// existing attribution. Round 3 carries one flag per slot plus accepted vectors.
func (s *signSession) looksLikeV5(phase uint8, b []byte) bool {
	const header = signHeaderSize
	if len(b) < header || b[0] != 5 {
		return false
	}
	n := len(b) - header
	slots := int(s.params.ParallelSlots)
	sc := s.params.scheme
	switch phase {
	case signRound1CommitW:
		return n == 4+slots*64
	case signRound2RevealW:
		return n == 4+64+slots*(32+sc.PackedModQSize)
	case signRound3Respond:
		extra := n - 4 - slots
		pair := (sc.K + sc.L) * ring.N * 4
		return extra >= 0 && extra <= slots*pair && extra%pair == 0
	}
	return false
}

// Strip both headers only after checking the envelope. Unknown suites are
// terminal local incompatibilities and are never attributed to a party.
func (s *signSession) peerBodies(phase uint8, msgs [2]RoundMessage) ([2]RoundMessage, error) {
	ordered, err := validatePeerMessages(s.sessionID, s.share.PartyID, phase, msgs)
	if err != nil {
		return ordered, err
	}
	for i := range ordered {
		body := ordered[i].Payload
		if (len(s.frameHeader) == 0 && s.looksLikeV5(phase, body)) || !bytes.HasPrefix(body, s.frameHeader) {
			s.abortLocked()
			return [2]RoundMessage{}, ErrSuiteMismatch
		}
		ordered[i].Payload = ordered[i].Payload[len(s.frameHeader):]
	}
	return ordered, nil
}
