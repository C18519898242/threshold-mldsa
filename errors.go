package mldsa

import (
	"errors"
	"fmt"
)

// PartyID identifies one of the 3-of-3 signing parties (1, 2, or 3).
type PartyID uint8

const (
	Party1 PartyID = 1
	Party2 PartyID = 2
	Party3 PartyID = 3
)

// Valid reports whether p is a valid 3-of-3 party index (1, 2, or 3).
func (p PartyID) Valid() bool {
	return p >= Party1 && p <= Party3
}

// Sentinel errors matching docs/PROTOCOL_SPEC.md §8.
var (
	ErrUnsupportedParameterSet  = errors.New("mldsa: parameter set unsupported")
	ErrContextTooLong           = errors.New("mldsa: context string exceeds 255 bytes")
	ErrInvalidMuLength          = errors.New("mldsa: external mu must be 64 bytes")
	ErrEquivocationDetected     = errors.New("mldsa: peer commitment echo mismatch (equivocation)")
	ErrSamplerExhausted         = errors.New("mldsa: fixed-point sampler trial limit reached")
	ErrSuiteMismatch            = errors.New("mldsa: incompatible suite")
	ErrSlotAlreadyConsumed      = errors.New("mldsa: signing slot already consumed")
	ErrQuotaExhausted           = errors.New("mldsa: per-key query quota exhausted")
	ErrMaxBatchesExhausted      = errors.New("mldsa: max signing batches exhausted")
	ErrInternalSelfVerifyFailed = errors.New("mldsa: internal self-verify failed")
	ErrMissingRootSeed          = errors.New("mldsa: deterministic path derivation requires root seed")
	ErrEmptyPath                = errors.New("mldsa: derivation path must not be empty")
	ErrCounterOverflow          = errors.New("mldsa: counter or length overflow")
	ErrExceedsStandardEta       = errors.New("mldsa: summed share exceeds standard FIPS 204 eta")
	ErrMissingGuard             = errors.New("mldsa: non-nil shared SessionGuard is required")
	ErrLeaseLost                = errors.New("mldsa: key lease lost or expired")
	ErrLeaseReleaseFailed       = errors.New("mldsa: key lease release failed")
	ErrConcurrentSessionActive  = errors.New("mldsa: another signing session is already active for this key")
	ErrInvalidMessage           = errors.New("mldsa: invalid protocol message")
	ErrModeBDisabled            = errors.New("mldsa: Mode B key shares are disabled in default production builds (requires -tags mldsa_testing)")
	ErrSessionTerminated        = errors.New("mldsa: session already completed or aborted")
)

// IdentifiableAbortError identifies a cheating party caught during commitment opening,
// algebraic verification, or per-party norm checks.
type IdentifiableAbortError struct {
	Party  PartyID
	Reason string
}

func (e *IdentifiableAbortError) Error() string {
	return fmt.Sprintf("mldsa: identifiable abort caused by party %d: %s", e.Party, e.Reason)
}
