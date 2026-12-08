package mldsa

import (
	"encoding/hex"
	"fmt"
	"sync"
)

// SessionGuard enforces §2.2 non-rollbackable quota reservation and atomic batch consumption boundaries.
// Pure state-machine callers may pass nil to use an isolated per-session InMemoryGuard,
// or supply a durable host implementation (e.g., backed by an ACID database transaction).
type SessionGuard interface {
	ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, maxQ uint64) error
	ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, batch uint32) error
}

type quotaKey struct {
	keyContext [32]byte
	pathHex    string
}

type consumeKey struct {
	keyContext [32]byte
	pathHex    string
	sessionID  [32]byte
	batch      uint32
}

type inMemoryGuard struct {
	mu       sync.Mutex
	counts   map[quotaKey]uint64
	reserved map[consumeKey]struct{} // keyed with batch=0 sentinel for session reservation idempotency
	consumed map[consumeKey]struct{}
}

// NewInMemoryGuard creates an isolated thread-safe in-memory SessionGuard.
// Note: As documented in §2.2, in-memory guards prevent same-process reuse only;
// production hosts must inject a durable non-rollbackable implementation.
func NewInMemoryGuard() SessionGuard {
	return &inMemoryGuard{
		counts:   make(map[quotaKey]uint64),
		reserved: make(map[consumeKey]struct{}),
		consumed: make(map[consumeKey]struct{}),
	}
}

func (g *inMemoryGuard) ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, maxQ uint64) error {
	pHex := hex.EncodeToString(pathBytes)
	sKey := consumeKey{keyContext: keyContext, pathHex: pHex, sessionID: sessionID}
	qKey := quotaKey{keyContext: keyContext, pathHex: pHex}

	g.mu.Lock()
	defer g.mu.Unlock()

	// Idempotent within the same session (multiple retry batches inside one reserved session do not re-charge Q_sign).
	if _, ok := g.reserved[sKey]; ok {
		return nil
	}
	cur := g.counts[qKey]
	if cur >= maxQ {
		return ErrQuotaExhausted
	}
	g.counts[qKey] = cur + 1
	g.reserved[sKey] = struct{}{}
	return nil
}

func (g *inMemoryGuard) ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, batch uint32) error {
	pHex := hex.EncodeToString(pathBytes)
	sKey := consumeKey{keyContext: keyContext, pathHex: pHex, sessionID: sessionID}
	cKey := consumeKey{keyContext: keyContext, pathHex: pHex, sessionID: sessionID, batch: batch}

	g.mu.Lock()
	defer g.mu.Unlock()

	if _, ok := g.reserved[sKey]; !ok {
		return fmt.Errorf("%w: session has not reserved quota before Round 3", ErrInvalidMessage)
	}
	if _, ok := g.consumed[cKey]; ok {
		return ErrSlotAlreadyConsumed
	}
	g.consumed[cKey] = struct{}{}
	return nil
}
