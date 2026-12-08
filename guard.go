package mldsa

import (
	"encoding/hex"
	"fmt"
	"sync"
)

// SessionGuard enforces §2.2 per-key sequential lease, non-rollbackable quota reservation,
// and atomic batch consumption boundaries.
//
// Signing constructors require a non-nil SessionGuard instance shared across all sessions of
// the same party/key identity (returning ErrMissingGuard if nil); creating a separate guard per
// session would reset Q_sign quota accounting and bypass per-key sequential exclusivity.
// AcquireKeyLease / ReleaseKeyLease enforce strict per-key sequential signing across independent
// SignSession instances (including aliased/copied KeyShare structs) keyed by (keyContext, pathBytes),
// while batch < MaxBatches bounds are enforced by SignSession. Production hosts must inject a
// durable non-rollbackable implementation (e.g., ACID DB).
//
// Host Lease Liveness & Abandoned Sessions:
// If a protocol call fails on a retryable input error (e.g., validatePeerMessages returning
// ErrInvalidMessage) or the host abandons an in-progress session prior to completion or fatal abort,
// the active key lease remains held. Hosts MUST call session.Zeroize() on every abandoned session
// (e.g., via defer sess.Zeroize()), and durable SessionGuard implementations MUST enforce a bounded
// lease TTL so crashes or missed Zeroize calls cannot permanently lock a key.
//
// Quota Idempotency & Batch Deduplication Contract:
// ReserveSession is idempotent for the same (keyContext, pathBytes, sessionID) so retry batches
// inside one reserved session do not re-charge Q_sign. Therefore, durable SessionGuard
// implementations MUST enforce uniqueness of (keyContext, pathBytes, sessionID, batch) in
// ConsumeBatch (returning ErrSlotAlreadyConsumed on duplicates) and MUST reject ConsumeBatch if
// the session was never reserved; otherwise reusing a sessionID across sessions would bypass Q_sign.
type SessionGuard interface {
	AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) error
	ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte)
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
	mu          sync.Mutex
	activeLease map[quotaKey][32]byte
	counts      map[quotaKey]uint64
	reserved    map[consumeKey]struct{} // keyed with batch=0 sentinel for session reservation idempotency
	consumed    map[consumeKey]struct{}
}

// NewInMemoryGuard creates an in-memory SessionGuard that is thread-safe within that single
// shared instance (intended for unit tests and single-process demos only).
// Note: As documented in §2.2, in-memory guards guard same-process reuse on that shared instance
// only; production hosts must inject a durable non-rollbackable implementation.
func NewInMemoryGuard() SessionGuard {
	return &inMemoryGuard{
		activeLease: make(map[quotaKey][32]byte),
		counts:      make(map[quotaKey]uint64),
		reserved:    make(map[consumeKey]struct{}),
		consumed:    make(map[consumeKey]struct{}),
	}
}

func (g *inMemoryGuard) AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) error {
	pHex := hex.EncodeToString(pathBytes)
	qKey := quotaKey{keyContext: keyContext, pathHex: pHex}

	g.mu.Lock()
	defer g.mu.Unlock()

	if holder, ok := g.activeLease[qKey]; ok && holder != sessionID {
		return ErrConcurrentSessionActive
	} else if ok && holder == sessionID {
		return ErrConcurrentSessionActive
	}
	g.activeLease[qKey] = sessionID
	return nil
}

func (g *inMemoryGuard) ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) {
	pHex := hex.EncodeToString(pathBytes)
	qKey := quotaKey{keyContext: keyContext, pathHex: pHex}

	g.mu.Lock()
	defer g.mu.Unlock()

	if holder, ok := g.activeLease[qKey]; ok && holder == sessionID {
		delete(g.activeLease, qKey)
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
