package mldsa

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math"
)

// RoundMessage carries an authenticated in-memory protocol round frame between parties (§8).
type RoundMessage struct {
	SessionID [32]byte
	From      PartyID
	Phase     uint8
	Payload   []byte
}

// SuspectEvidence records non-aborting telemetry on rare global z1inf rejections
// or high z2 peer correlation (§7.4, §8).
type SuspectEvidence struct {
	Batch         uint32
	Slot          uint32
	Reason        string   // "z1_inf" or "z2_corr"
	Coord         uint16   // offending z1 coordinate index in [0, l*256) when Reason == "z1_inf" (1024 for ML-DSA-44, 1280 for ML-DSA-65)
	PartyContribs [3]int32 // exact per-party z1^(j)[Coord] values when Reason == "z1_inf"
	Z2Corr        float64  // remote peers' z2 uncentered cosine similarity when Reason == "z2_corr" (triggered at > 0.3; non-aborting)
}

var (
	rootPathBytes        = []byte{0, 0, 0, 0}
	orderedPartyIDsFixed = [3]PartyID{Party1, Party2, Party3}
	orderedPartyIDsBytes = []byte{byte(Party1), byte(Party2), byte(Party3)}
)

func shake256Fixed(out []byte, parts ...[]byte) {
	xof := sha3.NewSHAKE256()
	for _, p := range parts {
		if len(p) > 0 {
			_, _ = xof.Write(p)
		}
	}
	_, _ = xof.Read(out)
}

func encodeLenPrefixedBytes(b []byte) ([]byte, error) {
	if uint64(len(b)) > math.MaxUint32 {
		return nil, ErrCounterOverflow
	}
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out, nil
}

// EncodePathBytes encodes path []uint32 into canonical uint32BE(len(path)) || uint32BE(path[0]) || ... (§6).
// Returns ErrEmptyPath if len(path) == 0, or ErrCounterOverflow if len(path) exceeds uint32.
func EncodePathBytes(path []uint32) ([]byte, error) {
	if len(path) == 0 {
		return nil, ErrEmptyPath
	}
	if uint64(len(path)) > math.MaxUint32 {
		return nil, ErrCounterOverflow
	}
	out := make([]byte, 4+4*len(path))
	binary.BigEndian.PutUint32(out[:4], uint32(len(path)))
	for i, elem := range path {
		binary.BigEndian.PutUint32(out[4+4*i:8+4*i], elem)
	}
	return out, nil
}

// validatePeerMessages verifies sessionID, phase, valid distinct non-self peer IDs,
// and returns the two peer messages ordered by ascending PartyID.
func validatePeerMessages(expectedSessionID [32]byte, self PartyID, expectedPhase uint8, msgs [2]RoundMessage) (ordered [2]RoundMessage, err error) {
	if !self.Valid() {
		return ordered, fmt.Errorf("%w: invalid local party ID %d", ErrInvalidMessage, self)
	}
	seen := [4]bool{}
	for _, m := range msgs {
		if m.SessionID != expectedSessionID {
			return ordered, fmt.Errorf("%w: session ID mismatch", ErrInvalidMessage)
		}
		if m.Phase != expectedPhase {
			return ordered, fmt.Errorf("%w: unexpected phase %d (want %d)", ErrInvalidMessage, m.Phase, expectedPhase)
		}
		if !m.From.Valid() || m.From == self {
			return ordered, fmt.Errorf("%w: invalid peer party ID %d", ErrInvalidMessage, m.From)
		}
		if seen[m.From] {
			return ordered, fmt.Errorf("%w: duplicate message from party %d", ErrInvalidMessage, m.From)
		}
		seen[m.From] = true
	}
	if msgs[0].From < msgs[1].From {
		return [2]RoundMessage{msgs[0], msgs[1]}, nil
	}
	return [2]RoundMessage{msgs[1], msgs[0]}, nil
}

func appendUint32BE(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}
