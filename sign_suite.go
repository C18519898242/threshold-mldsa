package mldsa

import (
	"bytes"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

// The release selects one protocol for DKG and signing. No peer input, API
// option or build flag may select it. Keep v4 until G-01 is activated.
// The v5 framing tests supply a separate, test-only sampler identity.
type protocol struct {
	samplerTag string
	// Pin each approved suite independently of the parameter calculation.
	signIDs [4][32]byte
}

func activeProtocol() protocol { return protocol{} }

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
	const header = 33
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
