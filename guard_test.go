package mldsa

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func requireGuardError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("guard returned %v, want %v", got, want)
	}
}

func mustAcquire(t *testing.T, g SessionGuard, kc [32]byte, path []byte, sid [32]byte) uint64 {
	t.Helper()
	token, err := g.AcquireKeyLease(kc, path, sid)
	if err != nil || token == 0 {
		t.Fatalf("acquire token=%d err=%v", token, err)
	}
	return token
}

func TestInMemoryGuardLeaseAndQuota(t *testing.T) {
	kc, sid, other := [32]byte{1}, [32]byte{2}, [32]byte{3}
	path := []byte{0, 0, 0, 0}
	key := quotaKey{kc, string(path)}
	now := time.Unix(100, 0)
	g := newInMemoryGuard(func() time.Time { return now }, time.Minute)
	tok := mustAcquire(t, g, kc, path, sid)
	t.Run("G05-01", func(t *testing.T) {
		for _, id := range [][32]byte{sid, other} {
			_, err := g.AcquireKeyLease(kc, path, id)
			requireGuardError(t, err, ErrConcurrentSessionActive)
		}
		requireGuardError(t, g.ReleaseKeyLease(kc, path, other, tok), ErrLeaseLost)
		requireGuardError(t, g.CheckKeyLease(kc, path, sid, 0), ErrLeaseLost)
		mustAcquire(t, g, other, path, sid)
		child := []byte{0, 0, 0, 1, 0, 0, 0, 2}
		ct := mustAcquire(t, g, kc, child, sid)
		requireGuardError(t, g.ReserveSession(kc, child, sid, ct, 1), nil)
		child[7] = 3
		requireGuardError(t, g.CheckKeyLease(kc, child, sid, ct), ErrLeaseLost)
		child[7] = 2
		requireGuardError(t, g.CheckKeyLease(kc, child, sid, ct), nil)
	})
	t.Run("G05-04", func(t *testing.T) {
		requireGuardError(t, g.ConsumeBatch(kc, path, sid, tok, 0), ErrInvalidMessage)
		for range 2 {
			requireGuardError(t, g.ReserveSession(kc, path, sid, tok, 1), nil)
		}
		requireGuardError(t, g.ConsumeBatch(kc, path, sid, tok, 0), nil)
		requireGuardError(t, g.ConsumeBatch(kc, path, sid, tok, 1), nil)
		requireGuardError(t, g.ReleaseKeyLease(kc, path, sid, tok), nil)
		requireGuardError(t, g.ReleaseKeyLease(kc, path, sid, tok), ErrLeaseLost)
		next := mustAcquire(t, g, kc, path, sid)
		if next <= tok {
			t.Fatal("token reused after release")
		}
		tok = next
		requireGuardError(t, g.ReserveSession(kc, path, sid, tok, 1), nil)
		requireGuardError(t, g.ConsumeBatch(kc, path, sid, tok, 0), ErrSlotAlreadyConsumed)
	})
	t.Run("G05-02-and-G05-03", func(t *testing.T) {
		for _, id := range [][32]byte{sid, other} {
			now = now.Add(time.Minute)
			requireGuardError(t, g.CheckKeyLease(kc, path, sid, tok), ErrLeaseLost)
			next := mustAcquire(t, g, kc, path, id)
			if next <= tok {
				t.Fatal("token reused after expiry")
			}
			requireGuardError(t, g.CheckKeyLease(kc, path, sid, tok), ErrLeaseLost)
			requireGuardError(t, g.ReserveSession(kc, path, sid, tok, 1), ErrLeaseLost)
			requireGuardError(t, g.ConsumeBatch(kc, path, sid, tok, 2), ErrLeaseLost)
			requireGuardError(t, g.ReleaseKeyLease(kc, path, sid, tok), ErrLeaseLost)
			requireGuardError(t, g.CheckKeyLease(kc, path, id, next), nil)
			tok = next
		}
		requireGuardError(t, g.ReserveSession(kc, path, other, tok, 1), ErrQuotaExhausted)
		if g.counts[key] != 1 || len(g.consumed) != 2 {
			t.Fatal("stale write changed ledger")
		}
	})
	t.Run("G05-06-overflow", func(t *testing.T) {
		g.leases[key] = keyLease{token: ^uint64(0)}
		token, err := g.AcquireKeyLease(kc, path, sid)
		requireGuardError(t, err, ErrCounterOverflow)
		if token != 0 || g.leases[key].token != ^uint64(0) {
			t.Fatal("token wrapped")
		}
	})
}

func TestInMemoryGuardConcurrent(t *testing.T) {
	t.Run("G05-05", func(t *testing.T) {
		g := NewInMemoryGuard().(*inMemoryGuard)
		kc, sid := [32]byte{1}, [32]byte{2}
		path := []byte{0, 0, 0, 0}
		const workers = 32
		race := func(op func() error, want error, wins int) {
			t.Helper()
			var wg sync.WaitGroup
			start := make(chan struct{})
			var errs [workers]error
			for i := range workers {
				wg.Go(func() { <-start; errs[i] = op() })
			}
			close(start)
			wg.Wait()
			n := 0
			for _, err := range errs {
				if err == nil {
					n++
				} else {
					requireGuardError(t, err, want)
				}
			}
			if n != wins {
				t.Fatalf("successes=%d want %d", n, wins)
			}
		}
		race(func() error { _, err := g.AcquireKeyLease(kc, path, sid); return err }, ErrConcurrentSessionActive, 1)
		key := quotaKey{kc, string(path)}
		token := g.leases[key].token
		race(func() error { return g.ReserveSession(kc, path, sid, token, 2) }, nil, workers)
		race(func() error { return g.ConsumeBatch(kc, path, sid, token, 0) }, ErrSlotAlreadyConsumed, 1)
		requireGuardError(t, g.ReleaseKeyLease(kc, path, sid, token), nil)
		for i := range workers {
			id := [32]byte{byte(i), 1}
			token := mustAcquire(t, g, kc, path, id)
			var want error
			if i != 0 {
				want = ErrQuotaExhausted
			}
			requireGuardError(t, g.ReserveSession(kc, path, id, token, 2), want)
			requireGuardError(t, g.ReleaseKeyLease(kc, path, id, token), nil)
		}
		if g.counts[key] != 2 || len(g.reserved) != 2 || len(g.consumed) != 1 {
			t.Fatal("wrong ledger totals")
		}
	})
}
