package mldsa

import (
	"fmt"
	"sync"
	"time"
)

// SessionGuard serializes signing for one party across every alias and replica of
// (keyContext, pathBytes). Production implementations must commit to durable,
// rollback-resistant storage before reporting success. Treat pathBytes as
// read-only and copy it if retained. Bound all calls, including release.
//
// AcquireKeyLease excludes even the same session ID. It grants a strictly
// increasing nonzero token with a finite, non-renewable TTL. CheckKeyLease
// verifies the owner, token and deadline against authoritative time. Every
// write must repeat that check atomically, including idempotent operations.
// ReleaseKeyLease clears only the matching live owner, never the high-water mark.
//
// ReserveSession charges once per session ID. ConsumeBatch requires a reservation
// and inserts a unique (session ID, batch) within the key/path. Neither identity
// includes the token. Retries never refund quota or reopen a consumed batch.
// The host must fence network sends with the original generation too (spec §2.2).
type SessionGuard interface {
	AcquireKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte) (uint64, error)
	CheckKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64) error
	ReserveSession(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token, maxQ uint64) error
	ConsumeBatch(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64, batch uint32) error
	ReleaseKeyLease(keyContext [32]byte, pathBytes []byte, sessionID [32]byte, token uint64) error
}

type quotaKey struct {
	keyContext [32]byte
	path       string
}

type reservationKey struct {
	quotaKey
	sessionID [32]byte
}

type consumeKey struct {
	reservationKey
	batch uint32
}

type keyLease struct {
	owner   [32]byte
	token   uint64 // high-water mark retained even after release
	expires time.Time
}

type inMemoryGuard struct {
	mu       sync.Mutex
	now      func() time.Time
	ttl      time.Duration
	leases   map[quotaKey]keyLease
	counts   map[quotaKey]uint64
	reserved map[reservationKey]struct{}
	consumed map[consumeKey]struct{}
}

// NewInMemoryGuard creates a thread-safe guard with a ten-minute lease for
// tests and single-process demos. Share one instance per party. All history
// disappears on restart. Never use this as a durable production guard.
func NewInMemoryGuard() SessionGuard {
	return newInMemoryGuard(time.Now, 10*time.Minute)
}

func newInMemoryGuard(now func() time.Time, ttl time.Duration) *inMemoryGuard {
	return &inMemoryGuard{
		now: now, ttl: ttl,
		leases:   make(map[quotaKey]keyLease),
		counts:   make(map[quotaKey]uint64),
		reserved: make(map[reservationKey]struct{}),
		consumed: make(map[consumeKey]struct{}),
	}
}

func (g *inMemoryGuard) AcquireKeyLease(kc [32]byte, path []byte, sid [32]byte) (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := quotaKey{kc, string(path)}
	l := g.leases[key]
	now := g.now()
	if now.Before(l.expires) {
		return 0, ErrConcurrentSessionActive
	}
	if l.token == ^uint64(0) {
		return 0, ErrCounterOverflow
	}
	g.leases[key] = keyLease{sid, l.token + 1, now.Add(g.ttl)}
	return l.token + 1, nil
}

func (g *inMemoryGuard) checkLocked(key quotaKey, sid [32]byte, token uint64) error {
	l := g.leases[key]
	if token == 0 || token != l.token || sid != l.owner || !g.now().Before(l.expires) {
		return ErrLeaseLost
	}
	return nil
}

func (g *inMemoryGuard) CheckKeyLease(kc [32]byte, path []byte, sid [32]byte, token uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.checkLocked(quotaKey{kc, string(path)}, sid, token)
}

func (g *inMemoryGuard) ReleaseKeyLease(kc [32]byte, path []byte, sid [32]byte, token uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := quotaKey{kc, string(path)}
	if err := g.checkLocked(key, sid, token); err != nil {
		return err
	}
	g.leases[key] = keyLease{token: token}
	return nil
}

func (g *inMemoryGuard) ReserveSession(kc [32]byte, path []byte, sid [32]byte, token, maxQ uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := quotaKey{kc, string(path)}
	if err := g.checkLocked(key, sid, token); err != nil {
		return err
	}
	sk := reservationKey{key, sid}
	if _, ok := g.reserved[sk]; ok {
		return nil
	}
	if g.counts[key] >= maxQ {
		return ErrQuotaExhausted
	}
	g.counts[key]++
	g.reserved[sk] = struct{}{}
	return nil
}

func (g *inMemoryGuard) ConsumeBatch(kc [32]byte, path []byte, sid [32]byte, token uint64, batch uint32) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := quotaKey{kc, string(path)}
	if err := g.checkLocked(key, sid, token); err != nil {
		return err
	}
	sk := reservationKey{key, sid}
	if _, ok := g.reserved[sk]; !ok {
		return fmt.Errorf("%w: session has no quota reservation", ErrInvalidMessage)
	}
	bk := consumeKey{sk, batch}
	if _, ok := g.consumed[bk]; ok {
		return ErrSlotAlreadyConsumed
	}
	g.consumed[bk] = struct{}{}
	return nil
}
